/**
 * B21 / owner round 8 item 5: STARK-mode membership (TOK1B genesis with MemberSBTv2 in
 * MODE_STARK = 1). The member's app makes a secret and its commitment (citrate-stark
 * member::Secret::commitment, 48 bytes); identity, the KYC-individual attestor, checks the
 * caller's KYC and one-person record and adds the commitment to its member tree on chain
 * (AttestorRegistry.commit, sent as a UserOp from the role:InitialAttestor PQAccount). The member
 * then proves membership anonymously against the posted root in their own UserOp
 * (MemberSBTv2.mint -> precompile 0x0131). Identity never sees the secret, the proof or the
 * minting wallet.
 *
 * Rules:
 *  - KYC gate (`../sbt/eligibility.ts`): verified, unexpired, adult, a live deduplicated person.
 *    Owner decision 2026-12-09: KYC EXPIRY blocks new commits and renewals only. An expired
 *    member keeps their leaf (and any SBT); registration, renewal and the path service (the
 *    mint assist) refuse until they re-verify, and GET reports `kycStatus: 'kyc_expired'` so the
 *    app can say so. A dedup or fraud revoke (person no longer live) still removes the leaf.
 *  - One commitment per person; one person per commitment. A renewal (`replace`) revokes the old
 *    leaf and adds the new one in the next flush, at most once per `rotateMinMs`; a token proven
 *    from the old leaf then lapses at its next non-revocation re-proof.
 *  - A dedup person that is revoked (re-screening, duplicate) gets its leaf revoked at the next
 *    worker tick.
 *  - Root cadence: revocations flush at the next tick; additions flush when `batch` are pending or
 *    the oldest has waited `flushMs` (each root post supersedes the previous root, which the
 *    verifier accepts for its `rootGrace` only, so roots are not posted more often than needed).
 *
 * The row in {@link PgStarkCommitmentStore} is the truth; the outbox work it implies is written
 * after it and re-derived by the tick when a crash fell in between.
 *
 * Audit: one hash-chained KYC audit row per change with hashes only (keccak of the commitment,
 * keccak of the person id). Never logs a commitment next to a person.
 */
import { keccak256, toHex, type Address, type Hex } from 'viem';

import { checkKycPerson, type KycPersonDeps, type KycPersonRefusal } from '../sbt/eligibility.js';
import { NOT_PAID, paidRefusal, type PaidMembershipClient } from '../sbt/paid-membership.js';
import type { AttestorClient, AttestorOutbox, FlushReport } from './attestor-client.js';
import { SCOPE_KYC_INDIVIDUAL } from './registry-port.js';
import type { HandoverOutcome, PgStarkCommitmentStore, StarkCommitmentRow } from './stark-commitment-store.js';
import { canonicalCommitment } from './stark-tree.js';

export type StarkRefusal =
  | KycPersonRefusal
  | 'invalid_commitment'
  | 'commitment_in_use'
  | 'commitment_already_registered'
  | 'person_has_other_account'
  | 'rotate_too_soon'
  | 'membership_not_paid'
  | 'payment_status_unavailable';

export class StarkRefused extends Error {
  constructor(
    readonly code: StarkRefusal,
    readonly status: number,
  ) {
    super(code);
    this.name = 'StarkRefused';
  }
}

/** The caller's KYC standing right now: `verified`, or the gate's refusal code. */
export type KycStatus = 'verified' | KycPersonRefusal;

export interface StarkMembershipView {
  /** queued: waiting for the next root post; committed: in the current root; revoked. */
  status: 'queued' | 'committed' | 'revoked';
  /**
   * The caller's KYC standing now. Anything but `verified` means: re-verify before a new
   * commitment, a renewal or a mint; the path fields are then withheld (the leaf stays).
   */
  kycStatus: KycStatus;
  /** When the current verification expires (ms since epoch), when known. */
  kycExpiresAt?: number;
  commitment: Hex;
  /** The attestor the member names in MemberSBTv2.mint (its PQAccount). */
  attestor: Address;
  scope: number;
  /** For `committed`: the leaf index, the registry's current root and the path to it. */
  leafIndex?: number;
  root?: Hex;
  siblings?: Hex[];
  pathIndex?: number;
}

export interface StarkMembershipConfig {
  /** Commitments per root post (1..64). */
  batch: number;
  /** Longest a pending addition waits for a root post. */
  flushMs: number;
  /** Shortest interval between two renewals of one person. */
  rotateMinMs: number;
}

export interface StarkMembershipDeps extends KycPersonDeps {
  config: StarkMembershipConfig;
  client: AttestorClient;
  outbox: Pick<AttestorOutbox, 'pending' | 'oldest'>;
  store: PgStarkCommitmentStore;
  audit: { record(entry: { actor: string; action: string; detail?: Record<string, unknown> }): Promise<unknown> };
  /**
   * MEMBER-TOKEN-064 (owner 2026-12-20): core-membership's paid check (`paid-membership.ts`).
   * Required; null refuses every registration (fail closed: no leaf on an unknown payment).
   */
  paid: PaidMembershipClient | null;
  now?: () => number;
}

const KYC = SCOPE_KYC_INDIVIDUAL;
type KycView = { kycStatus: KycStatus; kycExpiresAt?: number };
const REFUSAL_STATUS: Record<KycPersonRefusal, number> = {
  kyc_not_verified: 403,
  kyc_expired: 403,
  not_adult: 403,
  no_person: 403,
  person_revoked: 403,
};

export class StarkMembershipService {
  constructor(private readonly deps: StarkMembershipDeps) {
    const c = deps.config;
    if (!Number.isInteger(c.batch) || c.batch < 1 || c.batch > 64) throw new RangeError('batch must be an integer in 1..64');
    if (!(c.flushMs > 0) || !(c.rotateMinMs >= 0)) throw new RangeError('flushMs must be > 0 and rotateMinMs >= 0');
  }

  private now(): number {
    return (this.deps.now ?? Date.now)();
  }

  /**
   * Registers (or, with `replace`, renews) the caller's commitment. Idempotent for the same
   * commitment. Throws {@link StarkRefused} for every refusal.
   */
  async register(sub: string, raw: unknown, replace: boolean): Promise<StarkMembershipView> {
    const { store, client } = this.deps;
    const commitment = canonicalCommitment(raw);
    if (!commitment) throw new StarkRefused('invalid_commitment', 400);
    const now = this.now();
    const person = await checkKycPerson(this.deps, sub, now);
    if (!person.ok) throw new StarkRefused(person.code, REFUSAL_STATUS[person.code]);
    // Paid and verified only (owner 2026-12-20): no commitment reaches AttestorRegistry without
    // a paid core-membership order. Unknown payment refuses too (503).
    const unpaid = await paidRefusal(this.deps.paid, sub);
    if (unpaid) throw new StarkRefused(unpaid === NOT_PAID ? 'membership_not_paid' : 'payment_status_unavailable', unpaid === NOT_PAID ? 403 : 503);

    let row = await store.getByPerson(person.personId);
    if (row && row.sub !== sub) throw new StarkRefused('person_has_other_account', 409);
    if (!row && (await store.getBySub(sub))) throw new StarkRefused('person_has_other_account', 409);
    if (row && !row.synced) {
      await this.sync(row);
      row = await store.getByPerson(person.personId);
    }

    const kyc: KycView = { kycStatus: 'verified', ...(person.expiresAt !== undefined ? { kycExpiresAt: person.expiresAt } : {}) };
    if (row && row.commitment === commitment && row.status === 'active') return this.view(row, kyc);

    // One person per commitment: never another person's, never one the tree already holds.
    const holder = await store.holderOf(commitment);
    if (holder !== null && holder !== person.personId) throw new StarkRefused('commitment_in_use', 409);
    if ((await client.status(KYC, commitment)).state !== 'absent') throw new StarkRefused('commitment_in_use', 409);

    if (!row) {
      if (!(await store.insert(person.personId, sub, commitment, now))) {
        // Lost a race (same person twice, or the commitment taken meanwhile): report what holds.
        const again = await store.getByPerson(person.personId);
        if (again && again.sub === sub && again.commitment === commitment) return this.view(again, kyc);
        throw new StarkRefused(again ? 'commitment_already_registered' : 'commitment_in_use', 409);
      }
      row = (await store.getByPerson(person.personId))!;
      await this.audit('membership.stark.commitment.registered', row);
    } else {
      if (!replace && row.status === 'active') throw new StarkRefused('commitment_already_registered', 409);
      const last = row.rotatedAt ?? row.createdAt;
      if (row.status === 'active' && now - last < this.deps.config.rotateMinMs) throw new StarkRefused('rotate_too_soon', 429);
      if (!(await store.replace(person.personId, row.commitment, commitment, now))) {
        throw new StarkRefused('commitment_already_registered', 409);
      }
      row = (await store.getByPerson(person.personId))!;
      await this.audit('membership.stark.commitment.replaced', row);
    }
    await this.sync(row);
    return this.view((await store.getByPerson(person.personId)) ?? row, kyc);
  }

  /** The caller's commitment and where it stands on chain, or null when none was registered. */
  async status(sub: string): Promise<StarkMembershipView | null> {
    const row = await this.deps.store.getBySub(sub);
    if (!row) return null;
    const k = await checkKycPerson(this.deps, sub, this.now());
    const kyc: KycView = k.ok
      ? { kycStatus: 'verified', ...(k.expiresAt !== undefined ? { kycExpiresAt: k.expiresAt } : {}) }
      : { kycStatus: k.code };
    return this.view(row, kyc);
  }

  /**
   * One worker pass: revoke the leaves of persons who are no longer live, record any outbox work
   * a crash left out, then post a root when the cadence says so. Returns the flush report, or
   * null when nothing was due.
   */
  async tick(limit = 200): Promise<FlushReport | null> {
    const { store, outbox, client, config } = this.deps;
    const now = this.now();
    for (const r of await store.activeWithRevokedPerson(limit)) {
      if (await store.markRevoked(r.personId, r.commitment, now)) {
        await this.audit('membership.stark.commitment.revoked', { ...r, status: 'revoked' });
      }
    }
    for (const r of await store.unsynced(limit)) await this.sync(r);

    // Issue #138: guard against a row marked synced=true whose outbox entry was dropped before
    // landing on chain. Re-enqueue any active synced commitment that is absent from both the
    // on-chain tree and the outbox.
    const pendingNow = await outbox.pending(KYC);
    const queuedAdds = new Set(pendingNow.adds.map((c) => c.toLowerCase()));
    for (const r of await store.syncedActive(limit)) {
      const key = r.commitment.toLowerCase();
      if (queuedAdds.has(key)) continue;
      const s = await client.status(KYC, r.commitment);
      if (s.state === 'absent') {
        await client.enqueueCommit(KYC, r.commitment);
        queuedAdds.add(key);
      }
    }

    const p = await outbox.pending(KYC);
    if (p.revokes.length === 0 && p.adds.length === 0) return null;
    const oldest = await outbox.oldest(KYC, 'commit');
    const due = p.revokes.length > 0 || p.adds.length >= config.batch || (oldest !== undefined && now - oldest >= config.flushMs);
    if (!due) return null;
    return client.flush(KYC);
  }

  /**
   * Revokes the leaf of the member `sub`, if it holds a live one (MEMBER-TOKEN-064, lead decision
   * 2026-12-20: a refund or chargeback revokes the member token through the revocation path). The
   * row turns `revoked` and unsynced, so the next {@link tick} enqueues the revoke and posts the
   * root at once (revocations never wait for a batch). The token minted from that leaf lapses at
   * its next non-revocation re-proof. Idempotent: no row, or a row already revoked, does nothing.
   * A later paid registration replaces the revoked row (the paid gate applies again).
   */
  async revokeForSub(sub: string): Promise<'revoked' | 'none'> {
    const { store } = this.deps;
    const row = await store.getBySub(sub);
    if (!row || row.status !== 'active') return 'none';
    if (!(await store.markRevoked(row.personId, row.commitment, this.now()))) return 'none';
    const after = await store.getByPerson(row.personId);
    await this.audit('membership.stark.commitment.revoked', after ?? { ...row, status: 'revoked' });
    return 'revoked';
  }

  /**
   * KYC-MOVE-065: a super admin confirms the old leaf revoke a verification move held
   * (`stark_member_handover_revokes`, written by the move's hand-over). For each held revoke of
   * the move (by the new account's case id), what the chain says decides:
   *   - `live`: the revoke is queued (`enqueueRevoke`, idempotent); the next tick posts it at once
   *     (revocations never wait for a batch);
   *   - `revoked`: nothing to send;
   *   - `absent` and not waiting as an addition: never on chain, nothing to send;
   *   - `absent` but still waiting as an addition: refused (`old_leaf_add_pending`) and nothing
   *     claimed, because a flush posts revocations before additions and would add the leaf after
   *     dropping the revoke. Confirm again once the addition is posted.
   * The outbox is read ONCE, BEFORE any chain status. The hand-over deleted the row, so no new
   * addition of a held commitment can be queued afterwards: an addition not waiting at that read
   * has either landed already (the later status read says `live`) or was never queued. Reading
   * the outbox after the status instead would let a worker flush in between turn a queued
   * addition into a live leaf that this confirm then records as `not_on_chain`.
   * Then each held row is claimed pending -> sent by compare-and-swap, so of two confirms at once
   * exactly one reports it (`confirmedNow`) and the outbox holds one revoke. A later confirm
   * reports `already` and sends nothing. Never returns a commitment: keccak refs only.
   */
  async confirmHandoverRevokes(
    toCaseId: string,
    actor: string,
  ): Promise<
    | {
        ok: true;
        fromSub: string;
        toSub: string;
        confirmedNow: { commitmentRef: Hex; outcome: HandoverOutcome }[];
        already: { commitmentRef: Hex; outcome: HandoverOutcome }[];
      }
    | { ok: false; error: 'no_pending_revoke' | 'old_leaf_add_pending' }
  > {
    const { store, client, outbox } = this.deps;
    const held = await store.handoverRevokes(toCaseId);
    if (held.length === 0) return { ok: false, error: 'no_pending_revoke' };
    const ref = (c: Hex): Hex => keccak256(c.toLowerCase() as Hex);
    const pending = held.filter((h) => h.status === 'pending');
    // First the outbox, then the chain (see above).
    const queuedAdds = new Set((await outbox.pending(KYC)).adds.map((c) => c.toLowerCase()));
    const plan: { commitment: Hex; outcome: HandoverOutcome }[] = [];
    for (const h of pending) {
      const s = await client.status(KYC, h.commitment);
      if (s.state === 'live') plan.push({ commitment: h.commitment, outcome: 'queued' });
      else if (s.state === 'revoked') plan.push({ commitment: h.commitment, outcome: 'already_revoked' });
      else if (queuedAdds.has(h.commitment.toLowerCase())) return { ok: false, error: 'old_leaf_add_pending' };
      else plan.push({ commitment: h.commitment, outcome: 'not_on_chain' });
    }
    const confirmedNow: { commitmentRef: Hex; outcome: HandoverOutcome }[] = [];
    for (const p of plan) {
      if (p.outcome === 'queued') await client.enqueueRevoke(KYC, p.commitment);
      if (await store.markHandoverSent(p.commitment, p.outcome, actor, this.now())) {
        confirmedNow.push({ commitmentRef: ref(p.commitment), outcome: p.outcome });
      }
    }
    const won = new Set(confirmedNow.map((c) => c.commitmentRef));
    const already = (await store.handoverRevokes(toCaseId))
      .filter((h) => h.status === 'sent' && !won.has(ref(h.commitment)))
      .map((h) => ({ commitmentRef: ref(h.commitment), outcome: h.outcome ?? 'queued' }));
    return { ok: true, fromSub: held[0]!.fromSub, toSub: held[0]!.toSub, confirmedNow, already };
  }

  /** Writes the outbox work a row implies, then marks the row synced. Idempotent. */
  private async sync(r: StarkCommitmentRow): Promise<void> {
    const { client, store } = this.deps;
    if (r.status === 'active') {
      if (r.prevCommitment) await client.enqueueRevoke(KYC, r.prevCommitment);
      await client.enqueueCommit(KYC, r.commitment);
    } else {
      await client.enqueueRevoke(KYC, r.commitment);
    }
    await store.markSynced(r, this.now());
  }

  private async view(r: StarkCommitmentRow, kyc: KycView): Promise<StarkMembershipView> {
    const base = { commitment: r.commitment, attestor: this.deps.client.attestor, scope: KYC, ...kyc };
    if (r.status === 'revoked') return { status: 'revoked', ...base };
    const s = await this.deps.client.status(KYC, r.commitment);
    // No mint assist without a current verification: the leaf stays, the path is withheld.
    if (s.state === 'live' && kyc.kycStatus !== 'verified') return { status: 'committed', ...base, leafIndex: s.index };
    if (s.state === 'live') {
      return { status: 'committed', ...base, leafIndex: s.index, root: s.root, siblings: s.path.siblings, pathIndex: s.path.index };
    }
    return { status: s.state === 'revoked' ? 'revoked' : 'queued', ...base };
  }

  private async audit(action: string, r: StarkCommitmentRow): Promise<void> {
    await this.deps.audit.record({
      actor: 'system',
      action,
      detail: {
        personRef: keccak256(toHex(r.personId)),
        commitmentRef: keccak256(r.commitment),
        ...(r.prevCommitment ? { replacedRef: keccak256(r.prevCommitment) } : {}),
        status: r.status,
      },
    });
  }
}
