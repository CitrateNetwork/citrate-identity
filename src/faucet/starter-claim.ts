/**
 * Starter SALT for testing the network (owner decision D1, 2026-12-14): a verified member's
 * PQAccount starts with nothing spendable on the TOK1B soak, so identity sends a fixed, small
 * amount once per verified person from a dedicated faucet PQAccount, as a paymaster-sponsored
 * UserOp. No classical-only key signs, pays or holds SALT on this path.
 *
 * Who may claim (all read fresh, all fail closed): the member's latest KYC case is verified, not
 * expired, adult, and bound to a live deduplicated person (`../sbt/eligibility.ts`, the
 * one-person check); the member has a PQAccount binding on this chain; that account has code;
 * and it holds a MemberSBTv2 token. The caller names neither the recipient nor the amount.
 *
 * One claim per person, at three levels: one row per person (and per sub and per account) in
 * `faucet_starter_claims`; the person's own EntryPoint nonce lane, used at sequence 0 only
 * (`starter-op.ts`), so two operations for one person can never both execute; and no resend
 * once that lane has moved.
 *
 * Limits: a fixed amount per claim, checked again when the claim is sent and when the operation
 * is built; sends per rolling 24 hours; a lifetime budget; a pause switch read before every
 * send. The faucet account's own balance is the hard bound. The daily and lifetime gates and the
 * place a send takes in them run in one database transaction under one lock, so they hold across
 * service instances.
 *
 * The record comes first: the operation's hash and an audit row naming it are written before the
 * operation is sent, and nothing is sent when either write fails. A claim settles from the
 * receipt of any recorded hash, and only once the person's lane sequence has moved. A claim
 * closed without a receipt is looked at again (hourly at first, then daily, for thirty days after
 * its last send) and recorded as sent when its receipt appears. No claim changes state without
 * its audit row.
 *
 * Audit: one hash-chained KYC audit row per transition, carrying only hashes and public values
 * (keccak of the person id, keccak of the member account, the UserOp and transaction hashes).
 *
 * Daily mode (`period: 'daily'`, FAUCET_STARTER_PERIOD=daily; lane FAUCET-064): the same claim,
 * once per person per rolling 24 hours instead of once ever. A person's claims are numbered
 * rounds; each round has its own nonce lane (`claimLaneKey`, round 0 being the first-claim lane
 * above), used at sequence 0 only, so one round never pays twice. A new round starts only when
 * the previous one is closed (paid, or closed for review) and 24 hours have passed since its
 * latest send (or since it was recorded, when it never sent); a request then turns the person's
 * row into the next round in one conditional write, so two requests start one round. The daily
 * cap, the lifetime budget (which keeps counting earlier rounds) and the pause switch apply to
 * every round. Every daily view carries `period: 'daily'`; a closed round also names
 * `nextEligibleAt` (ISO 8601) while it is still in the future. The once-per-person mode is the
 * default and its answers do not change.
 */
import { getAddress, isAddressEqual, keccak256, toHex, type Address, type Hex } from 'viem';

import type { KycCase } from '../kyc-cases-pg.js';
import type { PqAccountBindingStore } from '../pq-account/service.js';
import type { AttestorKeyBackend } from '../sbt/attestor-key.js';
import { readReceipt, type UserOpTransport } from '../sbt/chain.js';
import { checkKycPerson } from '../sbt/eligibility.js';
import { AmountOutOfBounds, LaneUsed, MAX_AMOUNT_WEI, SponsorBusy, buildStarterOp, claimLaneKey, laneSequence, submitStarterOp } from './starter-op.js';
import type { ClaimPatch, ClaimRow, StarterClaimStore } from './starter-store-pg.js';

/** What the member's app shows. `eligible`, `paused` and `empty` exist only before a claim is recorded. */
export type StarterState =
  | 'eligible'
  | 'not_verified'
  | 'no_account'
  | 'account_not_active'
  | 'not_member'
  | 'pending'
  | 'sent'
  | 'refused'
  | 'paused'
  | 'empty';

/** How often a person may claim: once ever (the default), or once per rolling 24 hours. */
export type StarterPeriod = 'once' | 'daily';

export interface StarterView {
  state: StarterState;
  /** Present in daily mode only. */
  period?: 'daily';
  /** Daily mode, after a closed round: when the next claim opens (ISO 8601), while that is still ahead. */
  nextEligibleAt?: string;
  /** The amount one claim pays (a recorded claim: the amount it was recorded with), decimal wei. */
  amountWei: string;
  account?: Address;
  userOpHash?: Hex;
  txHash?: Hex;
  reason?: string;
}

/** Why a member cannot claim now (never recorded as a claim). */
class NotEligible extends Error {
  constructor(
    readonly state: Exclude<StarterState, 'eligible' | 'pending' | 'sent'>,
    readonly reason?: string,
    readonly account?: Address,
  ) {
    super(reason ?? state);
    this.name = 'NotEligible';
  }
}

export interface StarterChain {
  /** MemberSBTv2.balanceOf(account). */
  memberTokens(account: Address): Promise<bigint>;
  /** eth_getCode(account). */
  getCode(account: Address): Promise<Hex>;
  /** eth_getBalance(account). */
  getBalance(account: Address): Promise<bigint>;
  getNonce(sender: Address, key: bigint): Promise<bigint>;
  fees(): Promise<{ maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }>;
}

export interface StarterClaimConfig {
  chainId: number;
  entryPoint: Address;
  /** The faucet's PQAccount, the UserOp sender and the only holder of faucet SALT. */
  faucet: Address;
  faucetFactoryData: Hex;
  paymaster: Address;
  signerIndex: number;
  /** What one claim pays. */
  amountWei: bigint;
  /** Claims that may take a place in any rolling 24 hours. */
  maxPerDay: number;
  /** The most this faucet ever pays in total. */
  totalBudgetWei: bigint;
  /** Once per person (default), or once per person per rolling 24 hours. */
  period?: StarterPeriod;
  /** A sent op without a receipt, on a lane still at sequence 0, is resent after this long. */
  resubmitAfterMs?: number;
  /** A lane that moved without a visible receipt is closed for review after this long. */
  unconfirmedAfterMs?: number;
  leaseMs?: number;
}

export interface StarterClaimDeps {
  config: StarterClaimConfig;
  cases: {
    getLatestCaseForUser(sub: string): Promise<KycCase | undefined>;
    getAdultCheck(caseId: string): Promise<'adult' | 'minor' | 'unknown' | null>;
  };
  dedup: {
    caseBinding(caseId: string): Promise<{ personId: string; status: 'live' | 'revoked' } | null>;
  };
  accounts: Pick<PqAccountBindingStore, 'get'>;
  store: StarterClaimStore;
  chain: StarterChain;
  transport: UserOpTransport;
  key: AttestorKeyBackend;
  audit: { record(entry: { actor: string; action: string; detail?: Record<string, unknown> }): Promise<unknown> };
  /** The pause switch, read on every request and before every send. */
  paused(): boolean;
  now?: () => number;
}

/** Compiled ceiling on one claim: 1,000 SALT (`starter-op.ts`, where it is enforced on every operation). */
export { MAX_AMOUNT_WEI };
export const MAX_CLAIMS_PER_DAY_CEILING = 10_000;
/** Sends per person before a claim that keeps failing is closed for review. */
export const MAX_SUBMISSIONS_PER_PERSON = 5;

const DAY = 86_400_000;
const BACKOFF_BASE_MS = 30_000;
const BACKOFF_MAX_MS = 6 * 3_600_000;
const QUEUE_WAIT_MS = 15 * 60_000;
const PAUSE_WAIT_MS = 60_000;
/** A closed claim is looked at again this long after it closed, then once a day. */
const RECHECK_FIRST_MS = 3_600_000;
const RECHECK_EVERY_MS = DAY;
/** How long after its last recorded send a closed claim is still looked at. */
export const RECHECK_FOR_MS = 30 * DAY;
/** Verification reasons (the `not_verified` state). The other member-side reasons are states of their own. */
const VERIFICATION_REASONS: ReadonlySet<string> = new Set(['kyc_not_verified', 'kyc_expired', 'not_adult', 'no_person', 'person_revoked']);
/** Refusals that a later, passing eligibility check reopens. */
const ELIGIBILITY_REASONS: ReadonlySet<string> = new Set([
  'kyc_not_verified',
  'kyc_expired',
  'not_adult',
  'no_person',
  'person_revoked',
  'no_account',
  'account_not_active',
  'not_member',
]);

export class StarterClaimService {
  /** Serialises the daily and lifetime gates with the reservation they guard. */
  private gate: Promise<unknown> = Promise.resolve();

  constructor(private readonly deps: StarterClaimDeps) {
    const c = deps.config;
    if (c.amountWei <= 0n || c.amountWei > MAX_AMOUNT_WEI) throw new Error('amountWei must be above 0 and at most 1,000 SALT');
    if (!Number.isInteger(c.maxPerDay) || c.maxPerDay < 1 || c.maxPerDay > MAX_CLAIMS_PER_DAY_CEILING) {
      throw new Error(`maxPerDay must be an integer in 1..${MAX_CLAIMS_PER_DAY_CEILING}`);
    }
    if (c.totalBudgetWei < c.amountWei) throw new Error('totalBudgetWei must cover at least one claim');
    if (!Number.isInteger(c.signerIndex) || c.signerIndex < 0 || c.signerIndex > 15) throw new Error('signerIndex out of range');
    if (c.period !== undefined && c.period !== 'once' && c.period !== 'daily') throw new Error('period must be "once" or "daily"');
  }

  private get daily(): boolean {
    return this.deps.config.period === 'daily';
  }

  /** A round that will not change on its own any more: paid, or closed for something other than the member's standing. */
  private static closedRound(r: ClaimRow): boolean {
    return r.status === 'sent' || (r.status === 'refused' && !ELIGIBILITY_REASONS.has(r.reason ?? ''));
  }

  /** Daily mode: when the person may claim again after this closed round (24 hours after its latest send or its start). */
  private static nextAt(r: ClaimRow): number {
    return Math.max(r.roundAt ?? r.createdAt, r.daySlotAt ?? 0, r.submittedAt ?? 0) + DAY;
  }

  /** Daily mode: the row is a closed round whose 24 hours have passed, so a request may start the next one. */
  private roundOver(r: ClaimRow): boolean {
    return this.daily && StarterClaimService.closedRound(r) && this.now() >= StarterClaimService.nextAt(r);
  }

  /** Marks a view as daily (daily mode only; the once-per-person answers stay as they were). */
  private tag(v: StarterView): StarterView {
    return this.daily ? { ...v, period: 'daily' } : v;
  }

  private now(): number {
    return (this.deps.now ?? Date.now)();
  }

  private view(r: ClaimRow): StarterView {
    if (r.status === 'refused' && ELIGIBILITY_REASONS.has(r.reason ?? '')) {
      // Closed for something the member can put right: the member-side state, on the request
      // that closed it as on every later read, never "refused".
      const reason = r.reason as string;
      const amountWei = this.deps.config.amountWei.toString();
      if (VERIFICATION_REASONS.has(reason)) return this.tag({ state: 'not_verified', amountWei, reason });
      return this.tag({ state: reason as StarterState, amountWei, ...(reason === 'no_account' ? {} : { account: getAddress(r.account) }) });
    }
    const state: StarterState = r.status === 'sent' ? 'sent' : r.status === 'refused' ? 'refused' : 'pending';
    const reason = state === 'pending' && !r.reason && this.deps.paused() ? 'paused' : r.reason;
    const next = this.daily && StarterClaimService.closedRound(r) ? StarterClaimService.nextAt(r) : undefined;
    return this.tag({
      state,
      amountWei: r.amountWei.toString(),
      account: getAddress(r.account),
      ...(r.userOpHash ? { userOpHash: r.userOpHash } : {}),
      ...(r.txHash ? { txHash: r.txHash } : {}),
      ...(reason ? { reason } : {}),
      ...(next !== undefined && next > this.now() ? { nextEligibleAt: new Date(next).toISOString() } : {}),
    });
  }

  private blocked(e: NotEligible): StarterView {
    return this.tag({
      state: e.state,
      amountWei: this.deps.config.amountWei.toString(),
      ...(e.account ? { account: e.account } : {}),
      ...(e.reason ? { reason: e.reason } : {}),
    });
  }

  /** The member-side checks for `sub`, read fresh each time (the worker re-runs them before every send). */
  private async eligibility(sub: string): Promise<{ personId: string; account: Address }> {
    const { cases, dedup, accounts, chain, config } = this.deps;
    const person = await checkKycPerson({ cases, dedup }, sub, this.now());
    if (!person.ok) throw new NotEligible('not_verified', person.code);
    const b = await accounts.get(sub);
    if (!b || b.chainId !== config.chainId) throw new NotEligible('no_account');
    const account = getAddress(b.account);
    if (isAddressEqual(account, config.faucet)) throw new NotEligible('refused', 'recipient_is_faucet', account);
    if (/^0x0*$/.test(await chain.getCode(account))) throw new NotEligible('account_not_active', undefined, account);
    if ((await chain.memberTokens(account)) === 0n) throw new NotEligible('not_member', undefined, account);
    return { personId: person.personId, account };
  }

  /** Whether the budget and the faucet account could cover one more first-time claim now. */
  private async canCover(): Promise<boolean> {
    const { store, chain, config } = this.deps;
    if ((await store.reservedTotalWei()) + config.amountWei > config.totalBudgetWei) return false;
    return (await chain.getBalance(config.faucet)) >= config.amountWei;
  }

  /** Where the member stands. Sends nothing and records nothing. */
  async status(sub: string): Promise<StarterView> {
    const row = await this.deps.store.getBySub(sub);
    // A daily round whose 24 hours have passed answers like no claim at all: a request starts the next round.
    if (row && !(row.status === 'refused' && ELIGIBILITY_REASONS.has(row.reason ?? '')) && !this.roundOver(row)) return this.view(row);
    try {
      await this.eligibility(sub);
    } catch (e) {
      if (e instanceof NotEligible) return this.blocked(e);
      throw e;
    }
    // No claim yet, one closed for a member-side reason that no longer holds (a request reopens
    // it), or a daily round whose 24 hours have passed (a request starts the next one).
    const amountWei = this.deps.config.amountWei.toString();
    if (this.deps.paused()) return this.tag({ state: 'paused', amountWei });
    if (!(await this.canCover())) return this.tag({ state: 'empty', amountWei });
    return this.tag({ state: 'eligible', amountWei });
  }

  /** Records the member's claim (idempotent) and runs one processing step. Never pays twice. */
  async request(sub: string): Promise<StarterView> {
    const { store, config } = this.deps;
    const now = this.now();
    const held = await store.getBySub(sub);
    const over = held !== null && this.roundOver(held);
    // A settled or in-flight claim answers for itself, whatever the member's standing is now
    // (in daily mode: until its 24 hours have passed).
    if (held && !(held.status === 'refused' && ELIGIBILITY_REASONS.has(held.reason ?? '')) && !over) {
      return this.view(held.status === 'sent' || held.status === 'refused' ? held : await this.process(held.personId));
    }
    let who: { personId: string; account: Address };
    try {
      who = await this.eligibility(sub);
    } catch (e) {
      if (e instanceof NotEligible) return this.blocked(e);
      throw e;
    }
    if (!held || over) {
      const amountWei = config.amountWei.toString();
      if (this.deps.paused()) return this.tag({ state: 'paused', amountWei });
      if (!(await this.canCover())) return this.tag({ state: 'empty', amountWei });
    }
    if (held && over) {
      // Daily: the next round, for the same person, sign-in and account as the closed one.
      if (held.personId !== who.personId || !isAddressEqual(held.account, who.account)) {
        return this.tag({ state: 'refused', amountWei: config.amountWei.toString(), reason: 'person_has_other_account' });
      }
      // What the closed round may have paid stays counted in the budget (a revert paid nothing).
      const paid = held.reservedAt !== undefined && !(held.status === 'refused' && held.reason === 'reverted');
      const next = await store.nextRound(held, { amountWei: config.amountWei, priorWei: held.priorWei + (paid ? held.amountWei : 0n) }, now);
      // Null: another request started this round first; it answers for itself.
      if (next) await this.audit('faucet.starter.next_round', next);
      return this.view(await this.process(held.personId));
    }
    let row = await store.insertIfAbsent({ personId: who.personId, sub, account: who.account, amountWei: config.amountWei }, now);
    if (!row || row.sub !== sub || !isAddressEqual(row.account, who.account)) {
      // One person, one sub, one account: this person (or this account) already claimed elsewhere.
      return this.tag({ state: 'refused', amountWei: config.amountWei.toString(), reason: 'person_has_other_account' });
    }
    if (row.createdAt === now && row.attempts === 0 && row.status === 'pending' && !row.reservedAt) {
      await this.audit('faucet.starter.requested', row);
    } else if (row.status === 'refused' && ELIGIBILITY_REASONS.has(row.reason ?? '')) {
      // Refused earlier for a member-side reason that no longer holds (eligibility passed just now).
      await this.audit('faucet.starter.reopened', { ...row, status: 'pending', reason: undefined });
      await store.update(row.personId, { status: 'pending', nextAttemptAt: now, reason: undefined }, now);
      row = (await store.get(row.personId)) as ClaimRow;
    }
    return this.view(await this.process(who.personId));
  }

  /** Processes every due claim, then looks again at closed ones (the worker loop). Returns how many were stepped. */
  async processDue(limit = 25): Promise<number> {
    const { store } = this.deps;
    const now = this.now();
    const ids = await store.due(now, limit);
    for (const id of ids) await this.process(id);
    const closed = await store.dueClosed(now, now - RECHECK_FOR_MS, limit);
    for (const id of closed) await this.recheck(id);
    return ids.length + closed.length;
  }

  /** One step for one person under a lease. Never throws for chain or bundler failures. */
  async process(personId: string): Promise<ClaimRow> {
    const { store, config } = this.deps;
    const now = this.now();
    const leased = await store.lease(personId, now, config.leaseMs ?? 120_000);
    if (!leased) {
      const r = await store.get(personId);
      if (!r) throw new Error('unknown claim row');
      return r;
    }
    try {
      return await this.step(leased);
    } catch (e) {
      const attempts = leased.attempts + 1;
      let wait = Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** Math.min(attempts - 1, 20));
      let reason = e instanceof Error ? `transient: ${e.name}` : 'transient';
      if (e instanceof SponsorBusy) {
        // The sponsor is limiting the faucet account: its own reason, and the wait it named.
        reason = 'sponsor_busy';
        wait = Math.min(BACKOFF_MAX_MS, Math.max(wait, e.retryAfterMs ?? 0));
      }
      // Whatever was recorded before the failure (an operation hash) stays in the row.
      return this.finish((await store.get(personId)) ?? leased, { attempts, nextAttemptAt: now + wait, reason });
    }
  }

  /**
   * Settles a claim from the receipts of its recorded operations, once its lane has moved.
   * Returns the settled row, or null when the claim cannot be settled yet. Only a receipt settles:
   * a recorded operation the bundler answers for without a receipt (waiting, held, dropped, or no
   * record of it) says nothing about the claim, and the next recorded operation is read. Nothing
   * is ever sent from here.
   */
  private async settle(row: ClaimRow, hashes: Hex[]): Promise<ClaimRow | null> {
    for (const h of hashes) {
      const rc = await readReceipt(this.deps.transport, h);
      if (rc.kind !== 'included') continue;
      if (rc.success) return this.finish(row, { status: 'sent', userOpHash: h, txHash: rc.txHash, reason: undefined });
      // Executed and reverted: the lane is spent and nothing was paid. Closed for review, never resent.
      return this.finish(row, { status: 'refused', userOpHash: h, txHash: rc.txHash, reason: 'reverted' });
    }
    return null;
  }

  private async laneMoved(row: ClaimRow): Promise<boolean> {
    return laneSequence(await this.deps.chain.getNonce(this.deps.config.faucet, claimLaneKey(row.personId, row.round))) !== 0n;
  }

  /** Closes a claim; it is looked at again later in case one of its operations executes after all. */
  private close(row: ClaimRow, reason: string): Promise<ClaimRow> {
    return this.finish(row, { status: 'refused', reason, nextAttemptAt: this.now() + RECHECK_FIRST_MS });
  }

  private async step(row: ClaimRow): Promise<ClaimRow> {
    const { chain, transport, store, config } = this.deps;
    const now = this.now();
    const member = getAddress(row.account);

    // The chain is authoritative: a lane past sequence 0 has carried this person's operation, and
    // only then is a receipt believed. Every hash ever recorded for the person can settle the claim.
    if (await this.laneMoved(row)) {
      const settled = await this.settle(row, await store.submissionsFor(row.personId, row.round));
      if (settled) return settled;
      const since = row.submittedAt ?? row.createdAt;
      if (now - since >= (config.unconfirmedAfterMs ?? 3_600_000)) return this.close(row, 'executed_unconfirmed');
      return this.finish(row, { nextAttemptAt: now + BACKOFF_BASE_MS });
    }
    if (row.status === 'submitted' && now - (row.submittedAt ?? 0) < (config.resubmitAfterMs ?? 10 * 60_000)) {
      return this.finish(row, { nextAttemptAt: now + BACKOFF_BASE_MS });
    }

    if (this.deps.paused()) return this.finish(row, { nextAttemptAt: now + PAUSE_WAIT_MS, reason: 'paused' });
    try {
      const e = await this.eligibility(row.sub);
      if (e.personId !== row.personId || !isAddressEqual(e.account, member)) return this.close(row, 'person_has_other_account');
    } catch (err) {
      if (err instanceof NotEligible) return this.close(row, err.reason ?? err.state);
      throw err;
    }
    // The amount is the one recorded with the claim, and it is held to the bound again here: a
    // row that names more than one claim pays is closed for review and nothing is signed for it.
    const bound = config.amountWei < MAX_AMOUNT_WEI ? config.amountWei : MAX_AMOUNT_WEI;
    if (row.amountWei <= 0n || row.amountWei > bound) return this.close(row, 'amount_out_of_bounds');
    if ((await store.countSubmissionsFor(row.personId, row.round)) >= MAX_SUBMISSIONS_PER_PERSON) return this.close(row, 'too_many_attempts');

    // Every send, a resend too, takes its place in the rolling day; the budget place is taken once.
    const held = await this.serial(async (): Promise<ClaimPatch | null> => {
      if ((await chain.getBalance(config.faucet)) < row.amountWei) return { nextAttemptAt: now + QUEUE_WAIT_MS, reason: 'faucet_empty' };
      const why = await store.reserve(row.personId, now, { since: now - DAY, maxPerDay: config.maxPerDay, totalBudgetWei: config.totalBudgetWei });
      return why ? { nextAttemptAt: now + QUEUE_WAIT_MS, reason: why } : null;
    });
    if (held) return this.finish(row, held);

    let built;
    try {
      built = await buildStarterOp({ config: { ...config, maxAmountWei: bound }, chain, transport, key: this.deps.key }, row.personId, member, row.amountWei, row.round);
    } catch (e) {
      // The lane moved between the read above and the signature: nothing was signed; settle next step.
      if (e instanceof LaneUsed) return this.finish(row, { nextAttemptAt: now + BACKOFF_BASE_MS });
      if (e instanceof AmountOutOfBounds) return this.close(row, 'amount_out_of_bounds');
      throw e;
    }
    // The record comes before the send: the hash, then the audit row naming it. When either write
    // fails this step ends here and nothing is sent.
    await store.recordSubmission(built.hash, row.personId, now, row.round);
    await store.update(row.personId, { userOpHash: built.hash }, now);
    await this.audit('faucet.starter.sending', { ...row, userOpHash: built.hash, txHash: undefined, reason: undefined });
    await submitStarterOp(transport, built);
    await store.markAccepted(built.hash, row.personId, now);
    return this.finish(
      row,
      { status: 'submitted', userOpHash: built.hash, submittedAt: now, attempts: row.attempts + 1, nextAttemptAt: now + BACKOFF_BASE_MS, reason: undefined },
      // The operation's audit row is already written; this second row is a courtesy.
      false,
    );
  }

  /** Another look at a closed claim: an operation recorded for it may have executed after it closed. */
  private async recheck(personId: string): Promise<void> {
    const { store, config } = this.deps;
    const now = this.now();
    const row = await store.lease(personId, now, config.leaseMs ?? 120_000, true);
    if (!row) return;
    try {
      if ((await this.laneMoved(row)) && (await this.settle(row, await store.submissionsFor(personId, row.round)))) return;
    } catch {
      // A failed read or a failed audit append: the claim stays closed and is looked at again soon.
      await store.update(personId, { leaseUntil: 0, nextAttemptAt: now + RECHECK_FIRST_MS }, now);
      return;
    }
    await store.update(personId, { leaseUntil: 0, nextAttemptAt: now + RECHECK_EVERY_MS }, now);
  }

  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.gate.then(fn, fn);
    this.gate = run.catch(() => undefined);
    return run;
  }

  /**
   * Writes a transition: the audit row first, then the state. A transition whose audit row
   * cannot be written does not happen (the caller retries). `strict` false is only for a row
   * whose operation already has its own audit row.
   */
  private async finish(row: ClaimRow, patch: ClaimPatch, strict = true): Promise<ClaimRow> {
    const now = this.now();
    const next: ClaimRow = { ...row, ...patch };
    const closedAnew = next.status === 'refused' && patch.reason !== undefined && patch.reason !== row.reason;
    if (next.status !== row.status || closedAnew || (patch.userOpHash && patch.userOpHash !== row.userOpHash)) {
      const write = this.audit(`faucet.starter.${next.status}`, next);
      if (strict) await write;
      else {
        await write.catch(() => {
          // eslint-disable-next-line no-console
          console.error('[faucet-starter] audit append failed');
        });
      }
    }
    await this.deps.store.update(row.personId, { ...patch, leaseUntil: 0 }, now);
    return (await this.deps.store.get(row.personId)) as ClaimRow;
  }

  private async audit(action: string, r: ClaimRow): Promise<void> {
    await this.deps.audit.record({
      actor: 'system',
      action,
      detail: {
        personRef: keccak256(toHex(r.personId)),
        accountRef: keccak256(getAddress(r.account)),
        amountWei: r.amountWei.toString(),
        ...(r.userOpHash ? { userOpHash: r.userOpHash } : {}),
        ...(r.txHash ? { txHash: r.txHash } : {}),
        ...(r.reason ? { reason: r.reason } : {}),
        ...(r.round > 0 ? { round: r.round } : {}),
      },
    });
  }
}
