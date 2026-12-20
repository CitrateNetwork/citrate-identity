/**
 * STARK-mode membership (owner round 8 item 5): the KYC-gated commitment register, renewal,
 * dedup revocation and the root cadence. Real code throughout: the Postgres commitment store and
 * attestor outbox (pg-mem, or real Postgres with IDENTITY_TEST_PG_URL), the kyc-dedup index, the
 * attestor client and the STARK tree; the registry is the in-memory contract model and the KYC
 * case store a double (TEST ONLY, Rule 1). Every expected root is a Rust citrate-stark vector.
 */
import { afterAll, beforeEach, describe, expect, it } from 'vitest';
import { getAddress, type Address, type Hex } from 'viem';

import { AttestorClient, AttestorHalted } from '../../src/attestor/attestor-client.js';
import { PgAttestorOutbox } from '../../src/attestor/outbox-pg.js';
import { SCOPE_KYC_INDIVIDUAL as KYC } from '../../src/attestor/registry-port.js';
import { PgStarkCommitmentStore } from '../../src/attestor/stark-commitment-store.js';
import { StarkMembershipService, StarkRefused } from '../../src/attestor/stark-membership.js';
import { ZERO_DIGEST, rootFromPath } from '../../src/attestor/stark-tree.js';
import type { KycCase } from '../../src/kyc-cases-pg.js';
import { DedupIndex } from '../../src/kyc-dedup.js';
import { AttestorRegistryModel } from '../helpers/attestor-registry-model.js';
import { testPg } from '../helpers/pg.js';
import { A, B, C, ROOT_A, ROOT_AB, ROOT_ABC, ROOT_ABC_B_REVOKED } from '../helpers/stark-vectors.js';

const ATT: Address = getAddress('0x00000000000000000000000000000000000a77e5');
const DAY = 86_400_000;
const db = testPg();
afterAll(() => db.close());
const pool = db.pool as never;

beforeEach(async () => {
  await db.reset(['stark_member_commitments', 'attestor_outbox', 'kyc_dedup_persons', 'kyc_dedup_tags', 'kyc_dedup_case_links', 'kyc_dedup_sbt_tags', 'kyc_dedup_issuers']);
});

interface Member {
  sub: string;
  caseId: string;
  personId: string;
  kyc: KycCase;
  adult: 'adult' | 'minor' | 'unknown';
}

async function world(opts: { batch?: number; flushMs?: number; rotateMinMs?: number; paidClient?: null } = {}) {
  let t = 1_000_000;
  const now = () => t;
  const model = new AttestorRegistryModel();
  model.addAttestor(ATT, KYC);
  const outbox = new PgAttestorOutbox(pool, ATT, now);
  await outbox.ensureSchema();
  const store = new PgStarkCommitmentStore(pool);
  await store.ensureSchema();
  const index = new DedupIndex(pool);
  await index.ensureSchema();
  const client = AttestorClient.create({ attestor: ATT, registry: model.port(ATT), outbox, options: { maxAttempts: 2, sleep: async () => undefined } });
  const members = new Map<string, Member>();
  const audit: { action: string; detail?: Record<string, unknown> }[] = [];
  // MEMBER-TOKEN-064: everyone has paid unless a test says otherwise.
  const unpaid = new Set<string>();
  const payment = { down: false };
  const svc = new StarkMembershipService({
    paid:
      opts.paidClient === null
        ? null
        : { check: async (sub) => (payment.down ? 'unavailable' : unpaid.has(sub) ? 'not_paid' : 'paid') },
    config: { batch: opts.batch ?? 2, flushMs: opts.flushMs ?? 600_000, rotateMinMs: opts.rotateMinMs ?? 30 * DAY },
    client,
    outbox,
    store,
    cases: {
      getLatestCaseForUser: async (sub) => members.get(sub)?.kyc,
      getAdultCheck: async (caseId) => [...members.values()].find((m) => m.caseId === caseId)?.adult ?? null,
    },
    dedup: {
      async caseBinding(caseId) {
        const personId = await index.personForCase(caseId);
        if (!personId) return null;
        const p = await index.getPerson(personId);
        return p ? { personId, status: p.status } : null;
      },
    },
    audit: { record: async (e) => void audit.push(e) },
    now,
  });
  const member = async (sub: string, over: Partial<KycCase> = {}, personId?: string): Promise<Member> => {
    const caseId = `case-${sub}`;
    const pid = personId ?? (await index.createPerson(undefined, t));
    await index.linkCase(caseId, pid, t);
    const kyc: KycCase = { caseId, externalUserId: sub, status: 'verified', wrappedDek: 'x', legalHold: false, expiresAt: t + 365 * DAY, createdAt: 1, updatedAt: 1, ...over };
    const m = { sub, caseId, personId: pid, kyc, adult: 'adult' as const };
    members.set(sub, m);
    return m;
  };
  return { svc, model, outbox, store, index, client, members, member, audit, unpaid, payment, advance: (ms: number) => (t += ms), now };
}

const refused = async (p: Promise<unknown>, code: string, status: number) => {
  const e = await p.then(
    () => undefined,
    (x: unknown) => x,
  );
  expect(e).toBeInstanceOf(StarkRefused);
  expect(e).toMatchObject({ code, status });
};

describe('KYC gate', () => {
  it('refuses unverified, expired, minor, unbound and revoked persons; nothing is queued', async () => {
    const w = await world();
    await refused(w.svc.register('nobody', A, false), 'kyc_not_verified', 403);
    await w.member('pending', { status: 'pending' as KycCase['status'] });
    await refused(w.svc.register('pending', A, false), 'kyc_not_verified', 403);
    await w.member('expired', { expiresAt: 10 });
    await refused(w.svc.register('expired', A, false), 'kyc_expired', 403);
    const minor = await w.member('minor');
    w.members.set('minor', { ...minor, adult: 'minor' });
    await refused(w.svc.register('minor', A, false), 'not_adult', 403);
    w.members.set('unbound', { ...(await w.member('unbound')), caseId: 'case-without-person', kyc: { ...minor.kyc, caseId: 'case-without-person' } });
    await refused(w.svc.register('unbound', A, false), 'no_person', 403);
    const rev = await w.member('revoked');
    await w.index.markRevoked(rev.personId, w.now());
    await refused(w.svc.register('revoked', A, false), 'person_revoked', 403);
    expect(await w.outbox.pending(KYC)).toEqual({ adds: [], revokes: [] });
  });

  it('MEMBER-TOKEN-064: refuses a verified member who has not paid (403) and an unknown payment (503); nothing is queued', async () => {
    const w = await world();
    await w.member('unpaid');
    w.unpaid.add('unpaid');
    await refused(w.svc.register('unpaid', A, false), 'membership_not_paid', 403);
    await w.member('down');
    w.payment.down = true;
    await refused(w.svc.register('down', A, false), 'payment_status_unavailable', 503);
    expect(await w.outbox.pending(KYC)).toEqual({ adds: [], revokes: [] });
  });

  it('MEMBER-TOKEN-064: with no payment check configured, a verified member is refused 503 (fail closed)', async () => {
    const off = await world({ paidClient: null });
    await off.member('paid-but-unknown');
    await refused(off.svc.register('paid-but-unknown', A, false), 'payment_status_unavailable', 503);
  });

  it('refuses a malformed, non-canonical or zero commitment with 400 before any KYC read', async () => {
    const w = await world();
    for (const bad of [ZERO_DIGEST, `0x7f000001${A.slice(10)}`, A.slice(0, 96), 42, null, `${A}00`]) {
      await refused(w.svc.register('x', bad, false), 'invalid_commitment', 400);
    }
  });
});

describe('register, cadence and status', () => {
  it('queues, posts the Rust root when the batch fills, and returns the path the member proves with', async () => {
    const w = await world({ batch: 2 });
    await w.member('ann');
    await w.member('ben');
    expect(await w.svc.register('ann', A, false)).toMatchObject({ status: 'queued', commitment: A, attestor: ATT, scope: 1 });
    expect(await w.svc.tick()).toBeNull(); // 1 < batch and not old enough
    expect(w.model.sent).toHaveLength(0);
    await w.svc.register('ben', B, false);
    const r = await w.svc.tick();
    expect(r?.landed).toEqual([expect.objectContaining({ fn: 'commit', size: 2, newRoot: ROOT_AB })]);
    const v = await w.svc.status('ben');
    expect(v).toMatchObject({ status: 'committed', leafIndex: 1, pathIndex: 1, root: ROOT_AB });
    expect(rootFromPath(B, { index: v!.pathIndex!, siblings: v!.siblings! })).toBe(ROOT_AB);
    expect(w.audit.map((a) => a.action)).toEqual(['membership.stark.commitment.registered', 'membership.stark.commitment.registered']);
    // Hashes only in the audit trail: never the commitment next to the person.
    expect(JSON.stringify(w.audit)).not.toContain(A.slice(2));
  });

  it('a lone addition waits at most flushMs, then gets its own root', async () => {
    const w = await world({ batch: 32, flushMs: 600_000 });
    await w.member('ann');
    await w.svc.register('ann', A, false);
    w.advance(599_999);
    expect(await w.svc.tick()).toBeNull();
    w.advance(1);
    expect((await w.svc.tick())?.landed[0]).toMatchObject({ newRoot: ROOT_A });
    expect(await w.svc.status('ann')).toMatchObject({ status: 'committed', root: ROOT_A });
  });

  it('is idempotent for the same commitment and answers status before and after', async () => {
    const w = await world({ batch: 1 });
    await w.member('ann');
    expect(await w.svc.status('ann')).toBeNull();
    await w.svc.register('ann', A, false);
    await w.svc.register('ann', A.toUpperCase().replace('0X', '0x'), false);
    await w.svc.tick();
    expect(await w.svc.register('ann', A, false)).toMatchObject({ status: 'committed' });
    expect(w.model.sent).toHaveLength(1);
  });
});

describe('one commitment per person, one person per commitment', () => {
  it("refuses another person's commitment, and one the tree already holds (even revoked)", async () => {
    const w = await world({ batch: 1 });
    await w.member('ann');
    await w.member('ben');
    await w.svc.register('ann', A, false);
    await refused(w.svc.register('ben', A, false), 'commitment_in_use', 409);
    await w.svc.tick();
    // A commitment already on chain (here: put there by another writer with the honest Rust
    // root of [A, B, C]) is never registered for anyone.
    w.model.execute(ATT, { fn: 'commit', scope: KYC, commitments: [B, C], newRoot: ROOT_ABC });
    await refused(w.svc.register('ben', C, false), 'commitment_in_use', 409);
    expect(await w.svc.status('ann')).toMatchObject({ status: 'committed', root: ROOT_ABC });
  });

  it('a second commitment needs replace, and a renewal waits rotateMinMs', async () => {
    const w = await world({ batch: 1, rotateMinMs: 30 * DAY });
    await w.member('ann');
    await w.svc.register('ann', A, false);
    await w.svc.tick();
    await refused(w.svc.register('ann', B, false), 'commitment_already_registered', 409);
    await refused(w.svc.register('ann', B, true), 'rotate_too_soon', 429);
    w.advance(30 * DAY);
    expect(await w.svc.register('ann', B, true)).toMatchObject({ status: 'queued', commitment: B });
    // The old leaf is revoked first (zero digest: it was the only live leaf), then B is added.
    const r = await w.svc.tick();
    expect(r?.landed.map((l) => [l.fn, l.newRoot])).toEqual([
      ['revoke', ZERO_DIGEST],
      ['commit', expect.stringMatching(/^0x[0-9a-f]{96}$/)],
    ]);
    expect(await w.svc.status('ann')).toMatchObject({ status: 'committed', commitment: B, leafIndex: 1 });
    expect(w.audit.at(-1)?.action).toBe('membership.stark.commitment.replaced');
    // The replaced commitment stays unusable for anyone.
    await w.member('ben');
    await refused(w.svc.register('ben', A, false), 'commitment_in_use', 409);
  });

  it('one person, one subject: the same person under another subject is refused', async () => {
    const w = await world();
    const ann = await w.member('ann');
    await w.svc.register('ann', A, false);
    await w.member('ann-2nd-account', {}, ann.personId);
    await refused(w.svc.register('ann-2nd-account', B, false), 'person_has_other_account', 409);
  });
});

describe('revocation and crash repair', () => {
  it('a dedup person revoked after commit loses the leaf at the next tick (Rust root)', async () => {
    const w = await world({ batch: 3 });
    for (const [s, c] of [
      ['ann', A],
      ['ben', B],
      ['cat', C],
    ] as const) {
      await w.member(s);
      await w.svc.register(s, c as Hex, false);
    }
    await w.svc.tick();
    expect(w.model.tree(ATT, KYC).state.root).toBe(ROOT_ABC);
    await w.index.markRevoked(w.members.get('ben')!.personId, w.now());
    const r = await w.svc.tick();
    expect(r?.landed).toEqual([expect.objectContaining({ fn: 'revoke', newRoot: ROOT_ABC_B_REVOKED })]);
    expect(await w.svc.status('ben')).toMatchObject({ status: 'revoked' });
    expect(await w.svc.status('ann')).toMatchObject({ status: 'committed', root: ROOT_ABC_B_REVOKED });
    expect(w.audit.some((a) => a.action === 'membership.stark.commitment.revoked')).toBe(true);
    expect(await w.svc.tick()).toBeNull(); // nothing left to do
  });

  it('MEMBER-TOKEN-064: revokeForSub (refund or chargeback) revokes the leaf at the next tick; idempotent; a new registration replaces it', async () => {
    const w = await world({ batch: 3 });
    for (const [s, c] of [
      ['ann', A],
      ['ben', B],
      ['cat', C],
    ] as const) {
      await w.member(s);
      await w.svc.register(s, c as Hex, false);
    }
    await w.svc.tick();
    expect(w.model.tree(ATT, KYC).state.root).toBe(ROOT_ABC);
    expect(await w.svc.revokeForSub('ben')).toBe('revoked');
    expect(await w.svc.revokeForSub('ben')).toBe('none'); // already revoked
    expect(await w.svc.revokeForSub('nobody')).toBe('none'); // no row
    expect(w.audit.at(-1)?.action).toBe('membership.stark.commitment.revoked');
    const r = await w.svc.tick();
    expect(r?.landed).toEqual([expect.objectContaining({ fn: 'revoke', newRoot: ROOT_ABC_B_REVOKED })]);
    expect(await w.svc.status('ben')).toMatchObject({ status: 'revoked' });
    expect(await w.svc.status('ann')).toMatchObject({ status: 'committed', root: ROOT_ABC_B_REVOKED });
    expect(await w.svc.tick()).toBeNull();
    // A fresh commitment after the member pays again replaces the revoked row (no rotate wait).
    const D = `0x${'00000001'.repeat(12)}` as Hex;
    expect(await w.svc.register('ben', D, false)).toMatchObject({ status: 'queued', commitment: D });
  });

  it('a row written before a crash (outbox not yet written) is repaired by the next tick', async () => {
    const w = await world({ batch: 1 });
    const ann = await w.member('ann');
    await w.store.insert(ann.personId, 'ann', A, w.now()); // the process died right here
    expect(await w.outbox.pending(KYC)).toEqual({ adds: [], revokes: [] });
    const r = await w.svc.tick();
    expect(r?.landed[0]).toMatchObject({ fn: 'commit', newRoot: ROOT_A });
    expect((await w.store.getBySub('ann'))?.synced).toBe(true);
  });

  it('a halted attestor (frozen) refuses new registrations with AttestorHalted', async () => {
    const w = await world({ batch: 1 });
    await w.member('ann');
    await w.member('ben');
    await w.svc.register('ann', A, false);
    w.model.frozen.add(ATT);
    await expect(w.svc.tick()).rejects.toThrow(AttestorHalted);
    await expect(w.svc.register('ben', B, false)).rejects.toThrow(AttestorHalted);
  });
});

describe('KYC expiry (owner decision 2026-12-09): blocks new commits and renewals only', () => {
  it('an expired member keeps the leaf; commit, replace and the path are refused until re-verification', async () => {
    const w = await world({ batch: 1, rotateMinMs: 0 });
    const ann = await w.member('ann');
    await w.svc.register('ann', A, false);
    await w.svc.tick();
    const fresh = await w.svc.status('ann');
    expect(fresh).toMatchObject({ status: 'committed', kycStatus: 'verified', kycExpiresAt: ann.kyc.expiresAt, root: ROOT_A });

    // The verification expires.
    w.members.set('ann', { ...ann, kyc: { ...ann.kyc, expiresAt: w.now() - 1 } });
    const v = await w.svc.status('ann');
    expect(v).toMatchObject({ status: 'committed', kycStatus: 'kyc_expired', leafIndex: 0, commitment: A });
    expect(v).not.toHaveProperty('root');
    expect(v).not.toHaveProperty('siblings');
    await refused(w.svc.register('ann', A, false), 'kyc_expired', 403);
    await refused(w.svc.register('ann', B, true), 'kyc_expired', 403);

    // The leaf stays: ticks never revoke for expiry, nothing is sent.
    expect(await w.svc.tick()).toBeNull();
    expect(w.model.sent).toHaveLength(1);
    expect(w.model.tree(ATT, KYC).state).toMatchObject({ root: ROOT_A, revoked: 0n });
    expect(await w.outbox.pending(KYC)).toEqual({ adds: [], revokes: [] });

    // Re-verification restores the path and renewals.
    w.members.set('ann', { ...ann, kyc: { ...ann.kyc, expiresAt: w.now() + 365 * DAY } });
    expect(await w.svc.status('ann')).toMatchObject({ status: 'committed', kycStatus: 'verified', root: ROOT_A, pathIndex: 0 });
    expect(await w.svc.register('ann', B, true)).toMatchObject({ status: 'queued', commitment: B, kycStatus: 'verified' });
  });

  it('an expired member whose dedup person is then revoked (fraud / duplicate) still loses the leaf', async () => {
    const w = await world({ batch: 2 });
    const ann = await w.member('ann');
    await w.member('ben');
    await w.svc.register('ann', A, false);
    await w.svc.register('ben', B, false);
    await w.svc.tick();
    expect(w.model.tree(ATT, KYC).state.root).toBe(ROOT_AB);
    w.members.set('ann', { ...ann, kyc: { ...ann.kyc, expiresAt: w.now() - 1 } });
    expect(await w.svc.tick()).toBeNull(); // expiry alone: nothing
    await w.index.markRevoked(ann.personId, w.now());
    const r = await w.svc.tick();
    expect(r?.landed).toEqual([expect.objectContaining({ fn: 'revoke', size: 1 })]);
    const gone = await w.svc.status('ann');
    expect(gone?.status).toBe('revoked');
    expect(gone?.kycStatus).not.toBe('verified');
    expect(await w.svc.status('ben')).toMatchObject({ status: 'committed', kycStatus: 'verified' });
  });
});
