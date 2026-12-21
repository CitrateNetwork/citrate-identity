/**
 * KYC-MOVE-065 (owner option a): a super-admin verification move hands the member registration
 * over to the new account. The old account's commitment row leaves `stark_member_commitments`
 * (one row per person), so the new account registers a fresh commitment; the old leaf's revoke
 * is HELD in `stark_member_handover_revokes` and reaches the outbox only when a super admin
 * confirms it, exactly once. Real code throughout: the Postgres stores and outbox (pg-mem, or
 * real Postgres with IDENTITY_TEST_PG_URL), the attestor client and the STARK tree; the registry
 * is the in-memory contract model and the KYC case store a double (TEST ONLY, Rule 1).
 */
import { afterAll, beforeEach, describe, expect, it } from 'vitest';
import { getAddress, keccak256, type Address } from 'viem';

import { AttestorClient } from '../../src/attestor/attestor-client.js';
import { PgAttestorOutbox } from '../../src/attestor/outbox-pg.js';
import { SCOPE_KYC_INDIVIDUAL as KYC } from '../../src/attestor/registry-port.js';
import { PgStarkCommitmentStore } from '../../src/attestor/stark-commitment-store.js';
import { StarkMembershipService } from '../../src/attestor/stark-membership.js';
import type { KycCase } from '../../src/kyc-cases-pg.js';
import { DedupIndex } from '../../src/kyc-dedup.js';
import { AttestorRegistryModel } from '../helpers/attestor-registry-model.js';
import { testPg } from '../helpers/pg.js';
import { A, B } from '../helpers/stark-vectors.js';

const ATT: Address = getAddress('0x00000000000000000000000000000000000a77e5');
const DAY = 86_400_000;
const db = testPg();
afterAll(() => db.close());
const pool = db.pool as never;

beforeEach(async () => {
  await db.reset([
    'stark_member_commitments',
    'stark_member_handover_revokes',
    'attestor_outbox',
    'kyc_dedup_persons',
    'kyc_dedup_tags',
    'kyc_dedup_case_links',
    'kyc_dedup_sbt_tags',
    'kyc_dedup_issuers',
  ]);
});

/** A hook run inside `client.status`, after the chain was read and before the answer returns. */
type StatusHook = (() => Promise<void>) | undefined;

async function world() {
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
  const real = AttestorClient.create({ attestor: ATT, registry: model.port(ATT), outbox, options: { maxAttempts: 2, sleep: async () => undefined } });
  const hook: { afterStatusRead: StatusHook } = { afterStatusRead: undefined };
  // TEST ONLY: the real client, with a seam to run the worker between a status read and its answer.
  const client = new Proxy(real, {
    get(target, prop, receiver) {
      if (prop === 'status') {
        return async (...args: Parameters<AttestorClient['status']>) => {
          const s = await target.status(...args);
          const h = hook.afterStatusRead;
          if (h) {
            hook.afterStatusRead = undefined;
            await h();
          }
          return s;
        };
      }
      const v = Reflect.get(target, prop, receiver);
      return typeof v === 'function' ? v.bind(target) : v;
    },
  });
  const kycOf = new Map<string, KycCase>();
  const svc = new StarkMembershipService({
    paid: { check: async () => 'paid' },
    config: { batch: 1, flushMs: 1, rotateMinMs: 30 * DAY },
    client,
    outbox,
    store,
    cases: { getLatestCaseForUser: async (sub) => kycOf.get(sub), getAdultCheck: async () => 'adult' },
    dedup: {
      async caseBinding(caseId) {
        const personId = await index.personForCase(caseId);
        if (!personId) return null;
        const p = await index.getPerson(personId);
        return p ? { personId, status: p.status } : null;
      },
    },
    audit: { record: async () => undefined },
    now,
  });
  const verified = (sub: string, caseId: string): KycCase => ({
    caseId,
    externalUserId: sub,
    status: 'verified',
    wrappedDek: 'x',
    legalHold: false,
    expiresAt: t + 365 * DAY,
    createdAt: 1,
    updatedAt: 1,
  });
  /** The old account, verified, its commitment A registered and (unless `flush` is false) on chain. */
  async function oldMember(flush = true) {
    const personId = await index.createPerson(undefined, t);
    await index.linkCase('case-old', personId, t);
    kycOf.set('sub-old', verified('sub-old', 'case-old'));
    await svc.register('sub-old', A, false);
    if (flush) await svc.tick();
    return personId;
  }
  /** What the move does to the KYC side: the person's link goes to the new case. */
  async function moveKyc(personId: string) {
    await index.linkCase('case-new', personId, t);
    kycOf.set('sub-old', { ...verified('sub-old', 'case-old'), status: 'revoked' });
    kycOf.set('sub-new', verified('sub-new', 'case-new'));
  }
  const handOver = (personId: string) =>
    store.handOverForMove(personId, 'sub-old', { fromCaseId: 'case-old', toCaseId: 'case-new', toSub: 'sub-new' }, t);
  return { svc, model, outbox, store, client, hook, oldMember, moveKyc, handOver, advance: (ms: number) => (t += ms) };
}

const leaf = (w: Awaited<ReturnType<typeof world>>, c: string) => w.model.tree(ATT, KYC).leaves.get(c.toLowerCase() as never);

describe('registration hand-over on a verification move (KYC-MOVE-065)', () => {
  it('hands the registration over: the old row leaves, the old leaf stays live, its revoke is held (not queued)', async () => {
    const w = await world();
    const personId = await w.oldMember();
    expect(leaf(w, A)).toEqual({ revoked: false });

    expect(await w.handOver(personId)).toEqual({ handedOver: true, pendingRevokes: 1 });
    expect(await w.store.getBySub('sub-old')).toBeNull();
    expect(await w.store.getByPerson(personId)).toBeNull();
    // Held, not queued: nothing in the outbox and the worker posts nothing.
    expect((await w.outbox.pending(KYC)).revokes).toEqual([]);
    await w.svc.tick();
    expect(leaf(w, A)).toEqual({ revoked: false });
    expect((await w.store.handoverRevokes('case-new')).map((h) => h.status)).toEqual(['pending']);
  });

  it('the new account can register a fresh commitment after the hand-over', async () => {
    const w = await world();
    const personId = await w.oldMember();
    await w.handOver(personId);
    await w.moveKyc(personId);
    const v = await w.svc.register('sub-new', B, false);
    expect(v.commitment.toLowerCase()).toBe(B.toLowerCase());
    expect(await w.store.getBySub('sub-new')).toMatchObject({ personId, status: 'active' });
    await w.svc.tick();
    expect(leaf(w, B)).toEqual({ revoked: false });
    // Registering the new account never posts the held revoke.
    expect(leaf(w, A)).toEqual({ revoked: false });
  });

  it('confirm queues the old leaf revoke and the worker posts it; a second confirm sends nothing more', async () => {
    const w = await world();
    const personId = await w.oldMember();
    await w.handOver(personId);
    await w.moveKyc(personId);
    await w.svc.register('sub-new', B, false);
    await w.svc.tick();

    const first = await w.svc.confirmHandoverRevokes('case-new', 'super-admin');
    expect(first).toMatchObject({ ok: true, fromSub: 'sub-old', toSub: 'sub-new', confirmedNow: [{ commitmentRef: keccak256(A.toLowerCase() as never), outcome: 'queued' }], already: [] });
    expect((await w.outbox.pending(KYC)).revokes.map((c) => c.toLowerCase())).toEqual([A.toLowerCase()]);
    await w.svc.tick();
    expect(leaf(w, A)).toEqual({ revoked: true });
    expect(w.model.tree(ATT, KYC).state.revoked).toBe(1n);

    const again = await w.svc.confirmHandoverRevokes('case-new', 'super-admin');
    expect(again).toMatchObject({ ok: true, confirmedNow: [], already: [{ outcome: 'queued' }] });
    expect((await w.outbox.pending(KYC)).revokes).toEqual([]);
    await w.svc.tick();
    expect(w.model.tree(ATT, KYC).state.revoked).toBe(1n);
    expect(await w.store.handoverRevokes('case-new')).toMatchObject([{ status: 'sent', outcome: 'queued', confirmedBy: 'super-admin' }]);
  });

  it('two confirms at once: exactly one confirms, one revoke is queued', async () => {
    const w = await world();
    const personId = await w.oldMember();
    await w.handOver(personId);
    const rs = await Promise.all([w.svc.confirmHandoverRevokes('case-new', 'a'), w.svc.confirmHandoverRevokes('case-new', 'b')]);
    const won = rs.flatMap((r) => (r.ok ? r.confirmedNow : []));
    expect(won.length).toBe(1);
    expect((await w.outbox.pending(KYC)).revokes.length).toBe(1);
  });

  it('refuses to confirm while the old leaf is still only queued as an addition (nothing claimed)', async () => {
    const w = await world();
    const personId = await w.oldMember(false); // A synced to the outbox, not on chain yet
    await w.handOver(personId);
    expect(await w.svc.confirmHandoverRevokes('case-new', 'super-admin')).toEqual({ ok: false, error: 'old_leaf_add_pending' });
    expect((await w.store.handoverRevokes('case-new')).map((h) => h.status)).toEqual(['pending']);
    // Once the addition is posted the confirm goes through.
    await w.svc.tick();
    expect(await w.svc.confirmHandoverRevokes('case-new', 'super-admin')).toMatchObject({ ok: true, confirmedNow: [{ outcome: 'queued' }] });
  });

  it('the worker posting the old leaf addition between the chain read and the outbox read cannot make the confirm miss it', async () => {
    const w = await world();
    const personId = await w.oldMember(false); // A queued as an addition, not on chain yet
    await w.handOver(personId);
    // The chain says `absent`; before that answer returns, the worker posts the queued addition.
    w.hook.afterStatusRead = async () => {
      await w.svc.tick();
    };
    expect(await w.svc.confirmHandoverRevokes('case-new', 'super-admin')).toEqual({ ok: false, error: 'old_leaf_add_pending' });
    // The leaf is live now and nothing was claimed: the held revoke is still pending.
    expect(leaf(w, A)).toEqual({ revoked: false });
    expect((await w.store.handoverRevokes('case-new')).map((h) => h.status)).toEqual(['pending']);
    // Confirming again queues it and the worker revokes it.
    expect(await w.svc.confirmHandoverRevokes('case-new', 'super-admin')).toMatchObject({ ok: true, confirmedNow: [{ outcome: 'queued' }] });
    await w.svc.tick();
    expect(leaf(w, A)).toEqual({ revoked: true });
  });

  it('no registration on the old account: nothing to hand over, nothing to confirm', async () => {
    const w = await world();
    const personId = await w.store.handOverForMove('p_none', 'sub-old', { fromCaseId: 'case-old', toCaseId: 'case-new', toSub: 'sub-new' }, 1);
    expect(personId).toEqual({ handedOver: false, pendingRevokes: 0 });
    expect(await w.svc.confirmHandoverRevokes('case-new', 'super-admin')).toEqual({ ok: false, error: 'no_pending_revoke' });
  });

  it('a row of another person under the old account is left alone', async () => {
    const w = await world();
    const personId = await w.oldMember();
    expect(await w.store.handOverForMove(`${personId}-other`, 'sub-old', { fromCaseId: 'case-old', toCaseId: 'case-new', toSub: 'sub-new' }, 1)).toEqual({ handedOver: false, pendingRevokes: 0 });
    expect(await w.store.getBySub('sub-old')).toMatchObject({ personId });
  });
});
