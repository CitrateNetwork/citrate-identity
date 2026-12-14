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
 * Limits: a fixed amount per claim; claims per rolling 24 hours; a lifetime budget; a pause
 * switch read before every send. The faucet account's own balance is the hard bound. The daily
 * and lifetime gates are serialised inside one process; identity runs as one instance.
 *
 * Audit: one hash-chained KYC audit row per transition, carrying only hashes and public values
 * (keccak of the person id, keccak of the member account, the UserOp and transaction hashes).
 */
import { getAddress, isAddressEqual, keccak256, toHex, type Address, type Hex } from 'viem';

import type { KycCase } from '../kyc-cases-pg.js';
import type { PqAccountBindingStore } from '../pq-account/service.js';
import type { AttestorKeyBackend } from '../sbt/attestor-key.js';
import type { UserOpTransport } from '../sbt/chain.js';
import { checkKycPerson } from '../sbt/eligibility.js';
import { LaneUsed, laneSequence, sendStarterOp, starterLaneKey } from './starter-op.js';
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

export interface StarterView {
  state: StarterState;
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

/** Compiled ceiling on one claim: 1,000 SALT. */
export const MAX_AMOUNT_WEI = 1_000n * 10n ** 18n;
export const MAX_CLAIMS_PER_DAY_CEILING = 10_000;
/** Sends per person before a claim that keeps failing is closed for review. */
export const MAX_SUBMISSIONS_PER_PERSON = 5;

const DAY = 86_400_000;
const BACKOFF_BASE_MS = 30_000;
const BACKOFF_MAX_MS = 6 * 3_600_000;
const QUEUE_WAIT_MS = 15 * 60_000;
const PAUSE_WAIT_MS = 60_000;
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
  }

  private now(): number {
    return (this.deps.now ?? Date.now)();
  }

  private view(r: ClaimRow): StarterView {
    const state: StarterState = r.status === 'sent' ? 'sent' : r.status === 'refused' ? 'refused' : 'pending';
    const reason = state === 'pending' && !r.reason && this.deps.paused() ? 'paused' : r.reason;
    return {
      state,
      amountWei: r.amountWei.toString(),
      account: getAddress(r.account),
      ...(r.userOpHash ? { userOpHash: r.userOpHash } : {}),
      ...(r.txHash ? { txHash: r.txHash } : {}),
      ...(reason ? { reason } : {}),
    };
  }

  private blocked(e: NotEligible): StarterView {
    return {
      state: e.state,
      amountWei: this.deps.config.amountWei.toString(),
      ...(e.account ? { account: e.account } : {}),
      ...(e.reason ? { reason: e.reason } : {}),
    };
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
    if (row && !(row.status === 'refused' && ELIGIBILITY_REASONS.has(row.reason ?? ''))) return this.view(row);
    try {
      await this.eligibility(sub);
    } catch (e) {
      if (e instanceof NotEligible) return this.blocked(e);
      throw e;
    }
    // No claim yet, or one closed for a member-side reason that no longer holds (a request reopens it).
    const amountWei = this.deps.config.amountWei.toString();
    if (this.deps.paused()) return { state: 'paused', amountWei };
    if (!(await this.canCover())) return { state: 'empty', amountWei };
    return { state: 'eligible', amountWei };
  }

  /** Records the member's claim (idempotent) and runs one processing step. Never pays twice. */
  async request(sub: string): Promise<StarterView> {
    const { store, config } = this.deps;
    const now = this.now();
    const held = await store.getBySub(sub);
    // A settled or in-flight claim answers for itself, whatever the member's standing is now.
    if (held && !(held.status === 'refused' && ELIGIBILITY_REASONS.has(held.reason ?? ''))) {
      return this.view(held.status === 'sent' || held.status === 'refused' ? held : await this.process(held.personId));
    }
    let who: { personId: string; account: Address };
    try {
      who = await this.eligibility(sub);
    } catch (e) {
      if (e instanceof NotEligible) return this.blocked(e);
      throw e;
    }
    if (!held) {
      const amountWei = config.amountWei.toString();
      if (this.deps.paused()) return { state: 'paused', amountWei };
      if (!(await this.canCover())) return { state: 'empty', amountWei };
    }
    let row = await store.insertIfAbsent({ personId: who.personId, sub, account: who.account, amountWei: config.amountWei }, now);
    if (!row || row.sub !== sub || !isAddressEqual(row.account, who.account)) {
      // One person, one sub, one account: this person (or this account) already claimed elsewhere.
      return { state: 'refused', amountWei: config.amountWei.toString(), reason: 'person_has_other_account' };
    }
    if (row.createdAt === now && row.attempts === 0 && row.status === 'pending' && !row.reservedAt) {
      await this.audit('faucet.starter.requested', row);
    } else if (row.status === 'refused' && ELIGIBILITY_REASONS.has(row.reason ?? '')) {
      // Refused earlier for a member-side reason that no longer holds (eligibility passed just now).
      await store.update(row.personId, { status: 'pending', nextAttemptAt: now, reason: undefined }, now);
      row = (await store.get(row.personId)) as ClaimRow;
      await this.audit('faucet.starter.reopened', row);
    }
    return this.view(await this.process(who.personId));
  }

  /** Processes every due claim (the worker loop). Returns how many were stepped. */
  async processDue(limit = 25): Promise<number> {
    const ids = await this.deps.store.due(this.now(), limit);
    for (const id of ids) await this.process(id);
    return ids.length;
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
      const wait = Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** Math.min(attempts - 1, 20));
      const reason = e instanceof Error ? `transient: ${e.name}` : 'transient';
      return this.finish(leased, { attempts, nextAttemptAt: now + wait, reason });
    }
  }

  private async step(row: ClaimRow): Promise<ClaimRow> {
    const { chain, transport, store, config } = this.deps;
    const now = this.now();
    const member = getAddress(row.account);

    // Every operation ever sent for this person: a receipt settles the claim either way.
    const hashes = await store.submissionsFor(row.personId);
    for (const h of hashes) {
      const rc = await transport.receipt(h);
      if (rc?.success) return this.finish(row, { status: 'sent', userOpHash: h, txHash: rc.txHash, reason: undefined });
      // Executed and reverted: the lane is spent and nothing was paid. Closed for review, never resent.
      if (rc) return this.finish(row, { status: 'refused', userOpHash: h, txHash: rc.txHash, reason: 'reverted' });
    }
    // The chain is authoritative: a lane past sequence 0 has carried this person's operation.
    if (laneSequence(await chain.getNonce(config.faucet, starterLaneKey(row.personId))) !== 0n) {
      const since = row.submittedAt ?? row.createdAt;
      if (now - since >= (config.unconfirmedAfterMs ?? 3_600_000)) {
        return this.finish(row, { status: 'refused', reason: 'executed_unconfirmed' });
      }
      return this.finish(row, { nextAttemptAt: now + BACKOFF_BASE_MS });
    }
    if (row.status === 'submitted' && now - (row.submittedAt ?? 0) < (config.resubmitAfterMs ?? 10 * 60_000)) {
      return this.finish(row, { nextAttemptAt: now + BACKOFF_BASE_MS });
    }

    if (this.deps.paused()) return this.finish(row, { nextAttemptAt: now + PAUSE_WAIT_MS, reason: 'paused' });
    try {
      const e = await this.eligibility(row.sub);
      if (e.personId !== row.personId || !isAddressEqual(e.account, member)) {
        return this.finish(row, { status: 'refused', reason: 'person_has_other_account' });
      }
    } catch (err) {
      if (err instanceof NotEligible) return this.finish(row, { status: 'refused', reason: err.reason ?? err.state });
      throw err;
    }
    if ((await store.countSubmissionsFor(row.personId)) >= MAX_SUBMISSIONS_PER_PERSON) {
      return this.finish(row, { status: 'refused', reason: 'too_many_attempts' });
    }

    const held = await this.serial(async (): Promise<ClaimPatch | null> => {
      if (row.reservedAt === undefined) {
        if ((await store.countReservedSince(now - DAY)) >= config.maxPerDay) return { nextAttemptAt: now + QUEUE_WAIT_MS, reason: 'daily_limit' };
        if ((await store.reservedTotalWei()) + row.amountWei > config.totalBudgetWei) {
          return { nextAttemptAt: now + QUEUE_WAIT_MS, reason: 'faucet_empty' };
        }
      }
      if ((await chain.getBalance(config.faucet)) < row.amountWei) return { nextAttemptAt: now + QUEUE_WAIT_MS, reason: 'faucet_empty' };
      // The place is taken before the send, so the next claim's gates already count this one.
      if (row.reservedAt === undefined) await store.update(row.personId, { reservedAt: now }, now);
      return null;
    });
    if (held) return this.finish(row, held);

    let opHash: Hex;
    try {
      opHash = await sendStarterOp({ config, chain, transport, key: this.deps.key }, row.personId, member, row.amountWei);
    } catch (e) {
      // The lane moved between the read above and the signature: nothing was signed; settle next step.
      if (e instanceof LaneUsed) return this.finish(row, { nextAttemptAt: now + BACKOFF_BASE_MS });
      throw e;
    }
    await store.recordSubmission(opHash, row.personId, now);
    return this.finish(row, {
      status: 'submitted',
      userOpHash: opHash,
      submittedAt: now,
      attempts: row.attempts + 1,
      nextAttemptAt: now + BACKOFF_BASE_MS,
      reason: undefined,
    });
  }

  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.gate.then(fn, fn);
    this.gate = run.catch(() => undefined);
    return run;
  }

  private async finish(row: ClaimRow, patch: ClaimPatch): Promise<ClaimRow> {
    const now = this.now();
    await this.deps.store.update(row.personId, { ...patch, leaseUntil: 0 }, now);
    const next = (await this.deps.store.get(row.personId)) as ClaimRow;
    if (next.status !== row.status || (patch.userOpHash && patch.userOpHash !== row.userOpHash)) {
      // The state is already recorded; a failed audit append is reported, never silently lost.
      await this.audit(`faucet.starter.${next.status}`, next).catch(() => {
        // eslint-disable-next-line no-console
        console.error('[faucet-starter] audit append failed');
      });
    }
    return next;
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
      },
    });
  }
}
