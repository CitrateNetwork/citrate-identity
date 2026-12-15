/**
 * The AttestorRegistry fallback mint (owner round 7 item 5): when the soak genesis cuts
 * MemberSBTv2 in MODE_ATTESTOR, a member who passed KYC gets their MemberSBT through
 * `mintByAttestor(memberPQAccount, personTag)`, sent by the attestor's PQAccount as a
 * paymaster-sponsored UserOp. No classical EOA signs or pays anywhere on this path.
 *
 * Eligibility (the existing KYC tier logic, nothing new): the member's latest KYC case is
 * `verified`, not expired, adult; the case is bound to a live deduplicated person
 * (kyc-dedup.ts, the one-person check); that person has a person tag; the member has a
 * hybrid PQAccount binding on this chain (pq-account/). Institutions never reach here (KYB is
 * another flow and never yields a person).
 *
 * Idempotency, one SBT per person tag, at three levels: one row per person (and per sub and
 * per account) in `sbt_attestor_mints`; the chain is checked before every submission
 * (`tokenOfNullifier(attestorNullifier(tag))` and `balanceOf(member)`); and the UserOp nonce
 * lane is keyed by the tag, so two submissions for one person can never both execute. The
 * contract enforces the same (IdentityExists, WalletHasToken, the registry nullifier set).
 *
 * Rate limits: per member at the route (requests/hour); per attestor here (UserOps per hour,
 * at most the registry's on-chain cap per epoch); the sponsor applies its own per-account and
 * budget limits. Transient failures back off exponentially.
 *
 * Audit: one hash-chained KYC audit row per transition carrying only hashes and public ids
 * (keccak of the person tag, keccak of the member account, the UserOp and transaction hashes,
 * the token id). The person tag itself is on chain once minted (public calldata, a keyed PRF
 * output); nothing identifying goes on chain.
 */
import { getAddress, isAddressEqual, keccak256, type Address, type Hex } from 'viem';

import type { KycCase } from '../kyc-cases-pg.js';
import type { PqAccountBindingStore } from '../pq-account/service.js';
import type { AttestorKeyBackend } from './attestor-key.js';
import { sendAttestorOp } from './attestor-op.js';
import { checkKycPerson } from './eligibility.js';
import { MODE_ATTESTOR, readReceipt, type SbtChain, type UserOpTransport } from './chain.js';
import type { MintRow, MintStore } from './mint-store-pg.js';
import { attestorNullifier, personTagRef } from './person-tag.js';
import { attestorMintCallData, mintNonceKey } from './userop.js';

export { MAX_PM_POSTOP_GAS, MAX_PM_VERIFICATION_GAS } from './attestor-op.js';

export type MintRefusal =
  | 'kyc_not_verified'
  | 'kyc_expired'
  | 'not_adult'
  | 'no_person'
  | 'person_revoked'
  | 'no_person_tag'
  | 'no_pq_account'
  | 'pq_account_other_chain'
  | 'person_has_other_account';

export class MintRefused extends Error {
  constructor(
    readonly code: MintRefusal,
    readonly status: number,
  ) {
    super(code);
    this.name = 'MintRefused';
  }
}

export interface AttestorMintConfig {
  chainId: number;
  entryPoint: Address;
  sbt: Address;
  /** The attestor's PQAccount (role:InitialAttestor), the UserOp sender. */
  attestor: Address;
  /** `createAccount(cfg, userSalt)` calldata of the attestor account (sponsor origin proof). */
  attestorFactoryData: Hex;
  /** The block-0 Tok1bVerifyingPaymaster; the sponsor may name no other. */
  paymaster: Address;
  signerIndex: number;
  /** UserOps per hour this service submits; at most the registry's mint cap per epoch. */
  maxMintsPerHour: number;
  /** A submitted op without a receipt after this long is re-evaluated and may be resent. */
  resubmitAfterMs?: number;
  leaseMs?: number;
}

export interface AttestorMintDeps {
  config: AttestorMintConfig;
  cases: {
    getLatestCaseForUser(sub: string): Promise<KycCase | undefined>;
    getAdultCheck(caseId: string): Promise<'adult' | 'minor' | 'unknown' | null>;
  };
  dedup: {
    caseBinding(caseId: string): Promise<{ personId: string; status: 'live' | 'revoked' } | null>;
    sbtPersonTag(personId: string): Promise<Hex | null>;
  };
  accounts: Pick<PqAccountBindingStore, 'get'>;
  store: MintStore;
  chain: SbtChain;
  transport: UserOpTransport;
  key: AttestorKeyBackend;
  audit: { record(entry: { actor: string; action: string; detail?: Record<string, unknown> }): Promise<unknown> };
  now?: () => number;
}

export interface MintView {
  status: MintRow['status'];
  account: Address;
  tokenId?: string;
  userOpHash?: Hex;
  txHash?: Hex;
  reason?: string;
}

const HOUR = 3_600_000;
const ELIGIBILITY_REASONS: ReadonlySet<string> = new Set<MintRefusal>([
  'kyc_not_verified',
  'kyc_expired',
  'not_adult',
  'no_person',
  'person_revoked',
  'no_person_tag',
  'no_pq_account',
  'pq_account_other_chain',
]);
/** Sends per person before a mint that keeps reverting is refused for review. */
export const MAX_SUBMISSIONS_PER_PERSON = 5;
const BACKOFF_BASE_MS = 30_000;
const BACKOFF_MAX_MS = 6 * HOUR;

function view(r: MintRow): MintView {
  return {
    status: r.status,
    account: getAddress(r.account),
    ...(r.tokenId !== undefined ? { tokenId: r.tokenId.toString() } : {}),
    ...(r.userOpHash ? { userOpHash: r.userOpHash } : {}),
    ...(r.txHash ? { txHash: r.txHash } : {}),
    ...(r.reason ? { reason: r.reason } : {}),
  };
}

export class AttestorMintService {
  constructor(private readonly deps: AttestorMintDeps) {
    const c = deps.config;
    if (!Number.isInteger(c.maxMintsPerHour) || c.maxMintsPerHour < 1) throw new Error('maxMintsPerHour must be a positive integer');
    if (!Number.isInteger(c.signerIndex) || c.signerIndex < 0 || c.signerIndex > 15) throw new Error('signerIndex out of range');
  }

  private now(): number {
    return (this.deps.now ?? Date.now)();
  }

  /** The member's mint state, or null when none was requested. */
  async status(sub: string): Promise<MintView | null> {
    const r = await this.deps.store.getBySub(sub);
    return r ? view(r) : null;
  }

  /**
   * The existing KYC tier checks for `sub`, read fresh each time (the worker re-runs them before
   * every send, so a revocation or an expiry after the request stops the mint).
   */
  private async eligibility(sub: string): Promise<{ personId: string; account: Address }> {
    const { cases, dedup, accounts, config } = this.deps;
    const person = await checkKycPerson({ cases, dedup }, sub, this.now());
    if (!person.ok) throw new MintRefused(person.code, 403);
    if (!(await dedup.sbtPersonTag(person.personId))) throw new MintRefused('no_person_tag', 409);
    const b = await accounts.get(sub);
    if (!b) throw new MintRefused('no_pq_account', 409);
    if (b.chainId !== config.chainId) throw new MintRefused('pq_account_other_chain', 409);
    return { personId: person.personId, account: getAddress(b.account) };
  }

  /** Checks eligibility, records the request (idempotent) and runs one processing step. */
  async request(sub: string): Promise<MintView> {
    const { dedup, store } = this.deps;
    const now = this.now();
    const person = await this.eligibility(sub);
    const b = { account: person.account };
    let row = await store.insertIfAbsent({ personId: person.personId, sub, account: b.account }, now);
    if (!row || row.sub !== sub || !isAddressEqual(row.account, b.account)) {
      // One person, one sub, one account: the person (or this account) is already minting elsewhere.
      throw new MintRefused('person_has_other_account', 409);
    }
    if (row.createdAt === now && row.attempts === 0 && row.status === 'pending') {
      await this.audit('sbt.attestor-mint.requested', row, await dedup.sbtPersonTag(person.personId));
    } else if (row.status === 'refused' && ELIGIBILITY_REASONS.has(row.reason ?? '')) {
      // Refused earlier for a KYC reason that no longer holds (eligibility passed just now).
      await store.update(row.personId, { status: 'pending', nextAttemptAt: now, reason: undefined }, now);
      row = (await store.get(row.personId)) as MintRow;
      await this.audit('sbt.attestor-mint.reopened', row, await dedup.sbtPersonTag(person.personId));
    }
    return view(await this.process(person.personId));
  }

  /** Processes every due row (the worker loop). Returns how many were stepped. */
  async processDue(limit = 25): Promise<number> {
    const ids = await this.deps.store.due(this.now(), limit);
    for (const id of ids) await this.process(id);
    return ids.length;
  }

  /** One step for one person under a lease. Never throws for chain or bundler failures. */
  async process(personId: string): Promise<MintRow> {
    const { store, config } = this.deps;
    const now = this.now();
    const leased = await store.lease(personId, now, config.leaseMs ?? 120_000);
    if (!leased) {
      const r = await store.get(personId);
      if (!r) throw new Error('unknown mint row');
      return r;
    }
    let tag: Hex | null = null;
    try {
      tag = await this.deps.dedup.sbtPersonTag(personId);
      if (!tag) return await this.finish(leased, { status: 'refused', reason: 'no_person_tag' }, tag);
      return await this.step(leased, tag);
    } catch (e) {
      const attempts = leased.attempts + 1;
      const wait = Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** Math.min(attempts - 1, 20));
      const reason = e instanceof Error ? `transient: ${e.name}` : 'transient';
      return this.finish(leased, { attempts, nextAttemptAt: now + wait, reason }, tag);
    }
  }

  private async step(row: MintRow, tag: Hex): Promise<MintRow> {
    const { chain, transport, config } = this.deps;
    const now = this.now();
    const member = getAddress(row.account);

    // A previous submission: wait for it or settle it from its receipt.
    if (row.status === 'submitted' && row.userOpHash) {
      const rc = await readReceipt(transport, row.userOpHash);
      const wait = Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** Math.min(row.attempts, 20));
      if (rc.kind === 'included') {
        if (rc.success) {
          const id = await chain.mintedTokenIn(rc.txHash, member);
          if (id !== null) return this.finish(row, { status: 'minted', tokenId: id, txHash: rc.txHash, reason: undefined }, tag);
        } else {
          // Reverted on chain: back off before any resend (the chain is re-read then).
          return this.finish(row, { status: 'pending', txHash: rc.txHash, nextAttemptAt: now + wait, reason: 'reverted' }, tag);
        }
      } else if (rc.kind === 'dropped') {
        // The bundler will not send this operation again: back off, then the chain below decides
        // (a token there settles the mint; otherwise a new operation goes out on the same lane).
        return this.finish(row, { status: 'pending', nextAttemptAt: now + wait, reason: 'op_dropped' }, tag);
      } else if (now - (row.submittedAt ?? 0) < (config.resubmitAfterMs ?? 10 * 60_000)) {
        // Waiting, held by the bundler after a refused send, or no record of it at the bundler:
        // none is a failure or a success. The operation keeps its window.
        return this.finish(row, { nextAttemptAt: now + BACKOFF_BASE_MS }, tag);
      }
      // Lost: the chain below decides.
    }

    // The chain is authoritative: an existing token ends the request either way.
    const existing = await chain.tokenOfNullifier(attestorNullifier(tag));
    if (existing !== 0n) {
      const owner = await chain.ownerOf(existing);
      return isAddressEqual(owner, member)
        ? this.finish(row, { status: 'minted', tokenId: existing, reason: undefined }, tag)
        : this.finish(row, { status: 'refused', reason: 'person_has_token_elsewhere' }, tag);
    }
    if ((await chain.balanceOf(member)) > 0n) return this.finish(row, { status: 'refused', reason: 'account_has_token' }, tag);
    if ((await chain.membershipMode()) !== MODE_ATTESTOR) return this.wait(row, 'sbt_not_in_attestor_mode', tag);
    if (!(await chain.isSealed())) return this.wait(row, 'sbt_not_sealed', tag);
    if (!(await chain.attestorHasScope(config.attestor))) return this.wait(row, 'attestor_not_active', tag);
    try {
      const e = await this.eligibility(row.sub);
      if (e.personId !== row.personId || !isAddressEqual(e.account, member)) {
        return this.finish(row, { status: 'refused', reason: 'person_has_other_account' }, tag);
      }
    } catch (err) {
      if (err instanceof MintRefused) return this.finish(row, { status: 'refused', reason: err.code }, tag);
      throw err;
    }
    if ((await this.deps.store.countSubmissionsFor(row.personId)) >= MAX_SUBMISSIONS_PER_PERSON) {
      return this.finish(row, { status: 'refused', reason: 'too_many_attempts' }, tag);
    }
    if ((await this.deps.store.countSubmittedSince(now - HOUR)) >= config.maxMintsPerHour) {
      return this.finish(row, { nextAttemptAt: now + 5 * 60_000, reason: 'rate_limited' }, tag);
    }

    const opHash = await this.submit(member, tag);
    await this.deps.store.recordSubmission(opHash, row.personId, now);
    const submitted = await this.finish(
      row,
      { status: 'submitted', userOpHash: opHash, submittedAt: now, attempts: row.attempts + 1, nextAttemptAt: now + BACKOFF_BASE_MS, reason: undefined },
      tag,
    );
    return submitted;
  }

  /** Builds, sponsors, signs and sends the mint UserOp (`attestor-op.ts`). Returns the local UserOp hash. */
  async submit(member: Address, tag: Hex): Promise<Hex> {
    const { chain, transport, key, config } = this.deps;
    return sendAttestorOp({ config, chain, transport, key }, attestorMintCallData(config.sbt, member, tag), mintNonceKey(tag));
  }

  private wait(row: MintRow, reason: string, tag: Hex): Promise<MintRow> {
    return this.finish(row, { nextAttemptAt: this.now() + 15 * 60_000, reason }, tag);
  }

  private async finish(row: MintRow, patch: Partial<MintRow>, tag: Hex | null): Promise<MintRow> {
    const now = this.now();
    await this.deps.store.update(row.personId, { ...patch, leaseUntil: 0 }, now);
    const next = (await this.deps.store.get(row.personId)) as MintRow;
    if (next.status !== row.status || patch.userOpHash) {
      // The state is already recorded; a failed audit append is reported, never silently lost.
      await this.audit(`sbt.attestor-mint.${next.status}`, next, tag).catch(() => {
        // eslint-disable-next-line no-console
        console.error('[sbt-mint] audit append failed');
      });
    }
    return next;
  }

  private async audit(action: string, r: MintRow, tag: Hex | null): Promise<void> {
    await this.deps.audit.record({
        actor: 'system',
        action,
        detail: {
          personTagRef: tag ? personTagRef(tag) : null,
          accountRef: keccak256(getAddress(r.account)),
          ...(r.userOpHash ? { userOpHash: r.userOpHash } : {}),
          ...(r.txHash ? { txHash: r.txHash } : {}),
          ...(r.tokenId !== undefined ? { tokenId: r.tokenId.toString() } : {}),
          ...(r.reason ? { reason: r.reason } : {}),
        },
      });
  }
}
