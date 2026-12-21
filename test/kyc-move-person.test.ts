import { recordEngineDecision } from './helpers/kyc-engine-decided.js';
import { describe, expect, it, beforeEach } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, openBytes, sealBytes, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import {
  adjudicateCase,
  casesWithHeldRevoke,
  confirmMoveRevoke,
  moveVerificationToAccount,
  MOVE_RATE_LIMIT,
  type AdjudicationOnePerson,
} from '../src/admin-kyc-actions.js';
import { DedupGate, DedupIndex, type DedupKeySource } from '../src/kyc-dedup.js';
import { declaredDobReaderOf, declaredIdentityReaderOf, documentReaderOf, type DocumentReading } from '../src/kyc-person-link.js';
import { checkKycPerson } from '../src/sbt/eligibility.js';
import { InMemoryRateLimiter } from '../src/auth/rate-limit.js';
import { PgStarkCommitmentStore } from '../src/attestor/stark-commitment-store.js';
import { deliverMoveDecisions, moveRefusalStatus, superAdminSelfMoveEnabled, superAdminSubs } from '../src/admin-kyc-routes.js';
import { renderAdminKycUI } from '../src/admin-kyc-ui.js';
import { getAddress, type Address, type Hex } from 'viem';
import { AttestorClient } from '../src/attestor/attestor-client.js';
import { PgAttestorOutbox } from '../src/attestor/outbox-pg.js';
import { SCOPE_KYC_INDIVIDUAL as KYC_SCOPE } from '../src/attestor/registry-port.js';
import { StarkMembershipService } from '../src/attestor/stark-membership.js';
import { AttestorRegistryModel } from './helpers/attestor-registry-model.js';
import { A, B } from './helpers/stark-vectors.js';

/**
 * KYC-MOVE-065: a super admin moves a member's verification from an old account to a new one.
 *
 * The support case: a verified member lost access to (or left) their old account and verified
 * again on a new one. The new case waits for review because the one-person rule (TOK1B I1-2) has
 * the same person bound to the old account. The move binds that person to the new account's case
 * through the same one-person path an approval uses, and the old account's verification stops
 * counting, in one transaction. Synthetic identities only.
 */
const KEY = randomBytes(32);
const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };

const ADA: DocumentReading = { name: 'Testa Personne', dob: '1988-08-08', docNumber: 'TT0000001', issuingCountry: 'FRA' };
const BOB: DocumentReading = { name: 'Other Sample', dob: '1990-01-02', docNumber: 'TT0000002', issuingCountry: 'FRA' };

const SUPER = 'super-admin-1';
const REASON = 'member lost access to the old account (support ticket)';

describe('super-admin move of a verification to a new account (KYC-MOVE-065)', () => {
  const master = randomBytes(32);
  let pool: InstanceType<ReturnType<ReturnType<typeof newDb>['adapters']['createPg']>['Pool']>;
  let store: KycCaseStore;
  let audit: KycAuditLog;
  let index: DedupIndex;
  let gate: DedupGate;
  const analyzerReads = new Map<string, { authentic: boolean; extracted?: DocumentReading }>();
  const analyzer = {
    async analyze({ docImage }: { docImage: Buffer }) {
      return analyzerReads.get(docImage.toString('utf8')) ?? { authentic: false };
    },
  };
  const getDek = async (id: string) => {
    const c = await store.getCase(id);
    return c ? unwrapDek(c.wrappedDek, master) : null;
  };

  beforeEach(async () => {
    const pg = newDb().adapters.createPg();
    pool = new pg.Pool();
    store = new KycCaseStore(pool);
    audit = new KycAuditLog(pool);
    index = new DedupIndex(pool);
    await store.ensureSchema();
    await audit.ensureSchema();
    await index.ensureSchema();
    gate = new DedupGate({ index, keySource });
    analyzerReads.clear();
  });

  const onePerson = (extra: Partial<AdjudicationOnePerson> = {}): AdjudicationOnePerson => ({
    gate,
    required: true,
    readDocument: documentReaderOf({ store, getDek, analyzer, openBytes }),
    declaredDob: declaredDobReaderOf({ store, getDek }),
    ...extra,
  });

  /** A case decided `needs-review` by the engine, with what the analyzer reads off its document. */
  async function pendingCase(sub: string, reads: DocumentReading, engineRow?: { person?: string; personReason?: string }) {
    const dek = newDek();
    const c = await store.createCase(sub, wrapDek(dek, master));
    await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name: 'typed', dob: '1970-01-01' }), dek));
    await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from(c.caseId), dek) });
    await store.addEvidence({ caseId: c.caseId, kind: 'other', tier: 3, ciphertext: 'consent' });
    await store.setDecision(c.caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: Date.now() + 864e5 });
    await recordEngineDecision(store, c.caseId);
    await store.setAdultCheck(c.caseId, 'adult', Date.now());
    analyzerReads.set(c.caseId, { authentic: true, extracted: reads });
    if (engineRow) {
      // What the engine records when the one-person check refuses the case (kyc-engine.ts).
      await audit.record({ actor: 'system', action: 'case.auto_decision', caseId: c.caseId, detail: { decision: 'needs-review', ...engineRow } });
    }
    return c.caseId;
  }

  /** The old account: verified by an approval, bound to its person. */
  async function verifiedOld(sub = 'sub-old', reads = ADA) {
    const id = await pendingCase(sub, reads);
    const r = await adjudicateCase(store, audit, { actor: 'admin-x', caseId: id, decision: 'verified', reason: 'ok', webhookSecret: 'wh', onePerson: onePerson() });
    expect(r.ok).toBe(true);
    return id;
  }
  /** The new account: same person, held by the one-person rule. */
  const duplicateNew = (sub = 'sub-new', reads: DocumentReading = { ...ADA, name: 'PERSONNE TESTA' }) =>
    pendingCase(sub, reads, { person: 'refused', personReason: 'duplicate-person' });

  type MoveOpts = Partial<Parameters<typeof moveVerificationToAccount>[2]>;
  const move = (toCaseId: string, extra: MoveOpts = {}) =>
    moveVerificationToAccount(store, audit, {
      actor: SUPER,
      superAdmins: [SUPER],
      allowSelfMove: false,
      fromSub: 'sub-old',
      toCaseId,
      reason: REASON,
      webhookSecret: 'wh',
      onePerson: onePerson(),
      ...extra,
    });

  const memberGate = (sub: string) => checkKycPerson({ cases: store, dedup: gate }, sub, Date.now());
  const persons = async () => Number((await pool.query('SELECT count(*)::int AS n FROM kyc_dedup_persons')).rows[0].n);
  const rows = async (caseId: string, action: string) => (await audit.list({ caseId })).filter((e) => e.action === action);

  it('moves the person and the verified standing: the new account passes the membership gate, the old one no longer does', async () => {
    const oldId = await verifiedOld();
    const personId = (await gate.caseBinding(oldId))!.personId;
    const before = (await store.getCase(oldId))!;
    const newId = await duplicateNew();
    expect((await memberGate('sub-old')).ok).toBe(true);
    expect(await memberGate('sub-new')).toEqual({ ok: false, code: 'kyc_not_verified' });

    const r = await move(newId);
    expect(r).toMatchObject({ ok: true, fromSub: 'sub-old', toSub: 'sub-new', fromCaseId: oldId, toCaseId: newId, readingSource: 'analyzer' });

    // The new case is verified and bound to the SAME person; no second person exists.
    const after = (await store.getCase(newId))!;
    expect(after.status).toBe('verified');
    expect(after.verifiedAt).toBeDefined();
    expect(await store.getAdultCheck(newId)).toBe('adult');
    expect((await gate.caseBinding(newId))?.personId).toBe(personId);
    expect(await persons()).toBe(1);
    // The old case: binding revoked, standing lapsed, record kept (not deleted), retention and hold untouched.
    const old = (await store.getCase(oldId))!;
    expect(old.status).toBe('revoked');
    expect(old.tombstonedAt).toBeUndefined();
    expect(old.retentionUntil).toBe(before.retentionUntil);
    expect(old.legalHold).toBe(before.legalHold);
    expect(await gate.caseBinding(oldId)).toBeNull();
    // The membership gate every member path reads (STARK registration, attestor mint, standing).
    expect(await memberGate('sub-old')).toEqual({ ok: false, code: 'kyc_not_verified' });
    expect(await memberGate('sub-new')).toMatchObject({ ok: true, personId });
    // Both decisions go to the entitlement path: the new account verified, the old one not.
    expect(r.ok && 'signedWebhooks' in r && r.signedWebhooks.map((w) => JSON.parse(w.body.toString()).kind)).toEqual(['verified', 'rejected']);
  });

  it('writes one audit row per case (kyc.person.move) with actor, subs, case ids and reason, no PII, and the chain verifies', async () => {
    const oldId = await verifiedOld();
    const personId = (await gate.caseBinding(oldId))!.personId;
    const newId = await duplicateNew();
    expect((await move(newId)).ok).toBe(true);
    for (const [caseId, side] of [[newId, 'to'], [oldId, 'from']] as const) {
      const [row, ...more] = await rows(caseId, 'kyc.person.move');
      expect(more).toEqual([]);
      expect(row!.actor).toBe(SUPER);
      expect(row!.detail).toMatchObject({ side, fromSub: 'sub-old', toSub: 'sub-new', fromCaseId: oldId, toCaseId: newId, reason: REASON, person: 'already-bound' });
      const text = JSON.stringify(row);
      expect(text).not.toContain('Testa');
      expect(text).not.toContain('PERSONNE');
      expect(text).not.toContain(personId);
    }
    expect((await audit.verifyChain()).ok).toBe(true);
  });

  it('only a super admin may move, and an unset super-admin list refuses everyone (fail closed)', async () => {
    await verifiedOld();
    const newId = await duplicateNew();
    expect(await move(newId, { actor: 'admin-x', superAdmins: [SUPER] })).toEqual({ ok: false, error: 'super_admin_required' });
    expect(await move(newId, { superAdmins: [] })).toEqual({ ok: false, error: 'super_admin_required' });
    expect((await store.getCase(newId))?.status).toBe('pending');
    expect((await rows(newId, 'kyc.person.move.refused')).map((r) => r.detail?.['error'])).toEqual(['super_admin_required', 'super_admin_required']);
  });

  it('a super admin cannot move to or from their own account unless KYC_SUPER_ADMIN_SELF_MOVE is on', async () => {
    await verifiedOld('sub-old');
    const newId = await duplicateNew('sub-new');
    expect(await move(newId, { actor: 'sub-old', superAdmins: ['sub-old'] })).toEqual({ ok: false, error: 'self_move_refused' });
    expect(await move(newId, { actor: 'sub-new', superAdmins: ['sub-new'] })).toEqual({ ok: false, error: 'self_move_refused' });
    expect((await store.getCase(newId))?.status).toBe('pending');

    const r = await move(newId, { actor: 'sub-new', superAdmins: ['sub-new'], allowSelfMove: true });
    expect(r.ok).toBe(true);
    expect((await rows(newId, 'kyc.person.move'))[0]!.detail).toMatchObject({ selfMove: true });
  });

  it('refuses a target case of another person: the unit rolls back and only the refusal row is written', async () => {
    // The in-memory database does not roll back across statements, so the rollback itself is
    // proven on a real Postgres (kyc-person-bind-real-pg.test.ts, "move"). Here: what is SENT.
    const oldId = await verifiedOld();
    // A different person's case, even one held as a duplicate (of a different verified person).
    await verifiedOld('sub-bob', BOB);
    const bobAgain = await pendingCase('sub-other', BOB, { person: 'refused', personReason: 'duplicate-person' });
    const log: string[] = [];
    const q = {
      async query(text: string, params?: unknown[]) {
        log.push(text.replace(/\s+/g, ' ').trim());
        return pool.query(text, params as never);
      },
    };
    const s = new KycCaseStore(q as never);
    const g = new DedupGate({ index: new DedupIndex(q as never), keySource });
    const r = await moveVerificationToAccount(s, new KycAuditLog(q as never), {
      actor: SUPER,
      superAdmins: [SUPER],
      allowSelfMove: false,
      fromSub: 'sub-old',
      toCaseId: bobAgain,
      reason: REASON,
      webhookSecret: 'wh',
      onePerson: onePerson({ gate: g }),
    });
    expect(r).toEqual({ ok: false, error: 'target_not_same_person' });
    const isWrite = (t: string) => /^(INSERT|UPDATE|DELETE)\b/i.test(t);
    const begin = log.indexOf('BEGIN');
    const rollback = log.indexOf('ROLLBACK');
    expect(begin).toBeGreaterThanOrEqual(0);
    expect(rollback).toBeGreaterThan(begin);
    expect(log).not.toContain('COMMIT');
    // Both case rows are locked before anything is written.
    const locks = log.slice(begin, rollback).filter((t) => /^SELECT case_id FROM kyc_cases WHERE case_id = \$1 FOR UPDATE$/.test(t));
    expect(locks.length).toBe(2);
    // No write before the unit; after the rollback only the refusal row.
    expect(log.slice(0, begin).filter(isWrite)).toEqual([]);
    expect(log.slice(rollback).filter(isWrite).length).toBe(1);
    expect(log[log.length - 1]).toMatch(/^INSERT INTO kyc_audit/);
    expect((await store.getCase(bobAgain))?.status).toBe('pending');
    expect((await store.getCase(oldId))?.status).toBe('verified');
    expect((await rows(bobAgain, 'kyc.person.move.refused')).map((x) => x.detail?.['error'])).toEqual(['target_not_same_person']);
  });

  it('a move is one unit: both case rows locked, every write between BEGIN and COMMIT, the audit rows last', async () => {
    await verifiedOld();
    const newId = await duplicateNew();
    const log: string[] = [];
    const q = {
      async query(text: string, params?: unknown[]) {
        log.push(text.replace(/\s+/g, ' ').trim());
        return pool.query(text, params as never);
      },
    };
    const s = new KycCaseStore(q as never);
    const g = new DedupGate({ index: new DedupIndex(q as never), keySource });
    const r = await moveVerificationToAccount(s, new KycAuditLog(q as never), {
      actor: SUPER,
      superAdmins: [SUPER],
      allowSelfMove: false,
      fromSub: 'sub-old',
      toCaseId: newId,
      reason: REASON,
      webhookSecret: 'wh',
      onePerson: onePerson({ gate: g }),
    });
    expect(r.ok).toBe(true);
    const isWrite = (t: string) => /^(INSERT|UPDATE|DELETE)\b/i.test(t);
    const begin = log.indexOf('BEGIN');
    const commit = log.indexOf('COMMIT');
    expect(commit).toBeGreaterThan(begin);
    expect(log).not.toContain('ROLLBACK');
    expect(log.filter((t, i) => isWrite(t) && (i < begin || i > commit))).toEqual([]);
    const writes = log.slice(begin, commit).filter(isWrite).map((t) => /^(?:INSERT INTO|UPDATE|DELETE FROM) (\w+)/i.exec(t)![1]);
    for (const table of ['kyc_dedup_case_links', 'kyc_adult_checks', 'kyc_cases', 'kyc_audit']) expect(writes, table).toContain(table);
    // Nothing new in the person or its tags: the one-person record stays one person.
    expect(writes).not.toContain('kyc_dedup_persons');
    expect(writes).not.toContain('kyc_dedup_tags');
    expect(writes.slice(-2)).toEqual(['kyc_audit', 'kyc_audit']);
  });

  it('refuses unrelated or malformed requests with clear codes', async () => {
    await verifiedOld();
    const newId = await duplicateNew();
    expect(await move('case_missing')).toEqual({ ok: false, error: 'case_not_found' });
    expect(await move(newId, { toSub: 'sub-someone-else' })).toEqual({ ok: false, error: 'target_case_not_owned_by_to_sub' });
    expect(await move(newId, { fromSub: 'sub-new' })).toEqual({ ok: false, error: 'same_account' });
    expect(await move(newId, { fromSub: 'sub-never-verified' })).toEqual({ ok: false, error: 'from_not_verified' });
    expect(await move(newId, { reason: 'short' })).toEqual({ ok: false, error: 'reason_required' });
    expect((await store.getCase(newId))?.status).toBe('pending');
  });

  it('refuses a target case that is not held by the one-person rule', async () => {
    await verifiedOld();
    // Waiting for review for another reason: the engine recorded no duplicate-person refusal.
    const other = await pendingCase('sub-new', { ...ADA, name: 'PERSONNE TESTA' });
    expect(await move(other)).toEqual({ ok: false, error: 'target_not_duplicate_person' });
    const held = await pendingCase('sub-new-2', { ...ADA, name: 'PERSONNE TESTA' }, { person: 'refused', personReason: 'possible-namesake' });
    expect(await move(held)).toEqual({ ok: false, error: 'target_not_duplicate_person' });
    expect((await memberGate('sub-old')).ok).toBe(true);
  });

  it('is idempotent: repeating the request is a no-op with the same result', async () => {
    const oldId = await verifiedOld();
    const newId = await duplicateNew();
    const first = await move(newId);
    expect(first.ok).toBe(true);
    const verifiedAt = (await store.getCase(newId))!.verifiedAt;
    const auditCount = (await audit.list({ limit: 1000 })).length;

    const again = await move(newId);
    expect(again).toMatchObject({ ok: true, alreadyMoved: true, fromSub: 'sub-old', toSub: 'sub-new', fromCaseId: oldId, toCaseId: newId });
    expect((await store.getCase(newId))!.verifiedAt).toBe(verifiedAt);
    expect((await store.getCase(oldId))!.status).toBe('revoked');
    expect((await audit.list({ limit: 1000 })).length).toBe(auditCount);
    expect((await memberGate('sub-new')).ok).toBe(true);
    expect((await audit.verifyChain()).ok).toBe(true);
  });

  it('is rate limited per super admin', async () => {
    await verifiedOld();
    const newId = await duplicateNew();
    const limiter = new InMemoryRateLimiter();
    for (let i = 0; i < MOVE_RATE_LIMIT; i++) {
      expect(await move(newId, { limiter, reason: 'short' })).toEqual({ ok: false, error: 'reason_required' });
    }
    expect(await move(newId, { limiter })).toEqual({ ok: false, error: 'rate_limited' });
    expect((await store.getCase(newId))?.status).toBe('pending');
  });

  it('a registration the old account makes after the first read (mid-move) is still handed over and reported', async () => {
    const oldId = await verifiedOld();
    const personId = (await gate.caseBinding(oldId))!.personId;
    const stark = new PgStarkCommitmentStore(pool);
    await stark.ensureSchema();
    const newId = await duplicateNew();
    // The old account registers between the move's first read (none) and its unit: the paid
    // check runs in between, so it is the seam here.
    let registered = false;
    const paid = {
      check: async (sub: string) => {
        if (sub === 'sub-old' && !registered) {
          registered = true;
          expect(await stark.insert(personId, 'sub-old', `0x${'cd'.repeat(48)}` as Hex, Date.now())).toBe(true);
        }
        return 'paid' as const;
      },
    };
    const r = await move(newId, { paid });
    expect(registered).toBe(true);
    expect(r).toMatchObject({
      ok: true,
      oldAccountMember: { registration: 'active' },
      registrationHandover: { handedOver: true, pendingRevokes: 1 },
      followUp: expect.arrayContaining(['registration_handed_over', 'old_account_leaf_revoke_pending_confirm']),
    });
    expect(await stark.getBySub('sub-old')).toBeNull();
    expect((await rows(newId, 'kyc.person.move'))[0]!.detail).toMatchObject({ oldAccountMember: { registration: 'active' } });
  });

  it('the case list flags only cases with a held revoke (the console shows "Revoke old leaf" only there)', async () => {
    const oldId = await verifiedOld();
    const personId = (await gate.caseBinding(oldId))!.personId;
    const stark = new PgStarkCommitmentStore(pool);
    await stark.ensureSchema();
    expect(await stark.insert(personId, 'sub-old', `0x${'ab'.repeat(48)}` as Hex, Date.now())).toBe(true);
    const newId = await duplicateNew();
    expect((await move(newId)).ok).toBe(true);
    expect([...(await casesWithHeldRevoke(store, [newId, oldId, 'case_other']))]).toEqual([newId]);
    // No hand-over table at all: nothing is flagged, nothing fails.
    const bare = new KycCaseStore(new (newDb().adapters.createPg().Pool)());
    expect([...(await casesWithHeldRevoke(bare, [newId]))]).toEqual([]);
    const html = renderAdminKycUI('tok', { superAdmin: true });
    expect(html).toContain('c.heldRevoke');
  });

  it('hands the old account registration over: its row leaves (one per person), the old leaf revoke is held, nothing on chain', async () => {
    const oldId = await verifiedOld();
    const personId = (await gate.caseBinding(oldId))!.personId;
    const stark = new PgStarkCommitmentStore(pool);
    await stark.ensureSchema();
    const commitment = `0x${'ab'.repeat(48)}` as Hex;
    expect(await stark.insert(personId, 'sub-old', commitment, Date.now())).toBe(true);
    const newId = await duplicateNew();

    const r = await move(newId);
    expect(r).toMatchObject({
      ok: true,
      oldAccountMember: { registration: 'active' },
      registrationHandover: { handedOver: true, pendingRevokes: 1 },
      followUp: expect.arrayContaining(['registration_handed_over', 'old_account_leaf_revoke_pending_confirm']),
    });
    expect(r.ok && 'followUp' in r && r.followUp).not.toContain('new_account_registration_held_by_old_account');
    // Nothing of the registration itself is in the response or the audit rows.
    const text = JSON.stringify(r) + JSON.stringify(await audit.list({ limit: 1000 }));
    expect(text).not.toContain('abab');
    expect(text).not.toContain(personId);
    expect((await rows(newId, 'kyc.person.move'))[0]!.detail).toMatchObject({ registrationHandover: { handedOver: true, pendingRevokes: 1 } });
    // The old row is gone, the revoke is held for a confirm, and nothing reached the outbox.
    expect(await stark.getBySub('sub-old')).toBeNull();
    expect((await stark.handoverRevokes(newId)).map((h) => h.status)).toEqual(['pending']);
  });

  describe('confirm the held revoke of the old leaf (POST /admin/kyc/move-person/confirm-revoke)', () => {
    const ATT: Address = getAddress('0x00000000000000000000000000000000000a77e5');
    /** The real STARK service over the same database, the registry an in-memory model (TEST ONLY). */
    async function attestor() {
      const model = new AttestorRegistryModel();
      model.addAttestor(ATT, KYC_SCOPE);
      const outbox = new PgAttestorOutbox(pool as never, ATT);
      await outbox.ensureSchema();
      const stark = new PgStarkCommitmentStore(pool);
      await stark.ensureSchema();
      const client = AttestorClient.create({ attestor: ATT, registry: model.port(ATT), outbox, options: { maxAttempts: 2, sleep: async () => undefined } });
      const svc = new StarkMembershipService({
        paid: { check: async () => 'paid' },
        config: { batch: 1, flushMs: 1, rotateMinMs: 0 },
        client,
        outbox,
        store: stark,
        cases: store,
        dedup: gate,
        audit,
      });
      return { svc, model, outbox, stark };
    }
    const confirm = (toCaseId: string, svc: StarkMembershipService | undefined, actor = SUPER) =>
      confirmMoveRevoke(store, audit, { actor, superAdmins: [SUPER], toCaseId, attestor: svc });

    it('the new account registers, the confirm queues the old leaf revoke once, the worker posts it once, all audited', async () => {
      const a = await attestor();
      const oldId = await verifiedOld();
      await a.svc.register('sub-old', A, false);
      await a.svc.tick();
      const newId = await duplicateNew();
      const moved = await move(newId);
      expect(moved).toMatchObject({ ok: true, registrationHandover: { handedOver: true, pendingRevokes: 1 } });
      void oldId;

      // The old token's standing lapses through the KYC gate; the new account registers fresh.
      expect(await memberGate('sub-old')).toEqual({ ok: false, code: 'kyc_not_verified' });
      await a.svc.register('sub-new', B, false);
      await a.svc.tick();
      const tree = () => a.model.tree(ATT, KYC_SCOPE);
      expect(tree().leaves.get(A.toLowerCase() as never)).toEqual({ revoked: false });
      expect(tree().state.revoked).toBe(0n);

      expect(await confirm(newId, a.svc, 'admin-x')).toEqual({ ok: false, error: 'super_admin_required' });
      const r = await confirm(newId, a.svc);
      expect(r).toMatchObject({ ok: true, alreadyConfirmed: false, fromSub: 'sub-old', toSub: 'sub-new', revokes: [{ outcome: 'queued' }] });
      await a.svc.tick();
      expect(tree().leaves.get(A.toLowerCase() as never)).toEqual({ revoked: true });
      expect(tree().state.revoked).toBe(1n);

      const again = await confirm(newId, a.svc);
      expect(again).toMatchObject({ ok: true, alreadyConfirmed: true, revokes: [{ outcome: 'queued' }] });
      await a.svc.tick();
      expect(tree().state.revoked).toBe(1n);
      expect(tree().leaves.get(B.toLowerCase() as never)).toEqual({ revoked: false });

      const confirmed = await rows(newId, 'kyc.person.move.revoke_confirmed');
      expect(confirmed.length).toBe(1);
      expect(confirmed[0]!.actor).toBe(SUPER);
      expect(confirmed[0]!.detail).toMatchObject({ fromSub: 'sub-old', toSub: 'sub-new', revokes: [{ outcome: 'queued' }] });
      const text = JSON.stringify(await audit.list({ limit: 1000 })) + JSON.stringify(r);
      expect(text).not.toContain(A.slice(2).toLowerCase());
      expect(text).not.toContain('Testa');
      expect((await audit.verifyChain()).ok).toBe(true);
    });

    it('refuses a case with no move on record, and answers attestor_unavailable when the attestor is not running', async () => {
      await verifiedOld();
      const newId = await duplicateNew();
      expect(await confirm(newId, undefined)).toEqual({ ok: false, error: 'no_move_on_record' });
      expect((await move(newId)).ok).toBe(true);
      expect(await confirm(newId, undefined)).toEqual({ ok: false, error: 'attestor_unavailable' });
      expect(await confirm('case_missing', undefined)).toEqual({ ok: false, error: 'case_not_found' });
    });
  });

  it('reports the old account member records as unknown when they cannot be read, and still moves', async () => {
    await verifiedOld();
    const newId = await duplicateNew();
    const r = await move(newId);
    expect(r).toMatchObject({ ok: true, oldAccountMember: { registration: 'unknown', tokenMint: 'unknown' } });
  });

  describe('review REV-065 hardening', () => {
    /** The new account's typed name and date of birth match the old account's document (the lenient fallback). */
    async function typedLikeAda(caseId: string) {
      const dek = (await getDek(caseId))!;
      await store.setIdentityCiphertext(caseId, sealField(JSON.stringify({ name: ADA.name, dob: ADA.dob }), dek));
    }
    const lenient = () => onePerson({ policy: 'lenient', declaredIdentity: declaredIdentityReaderOf({ store, getDek }) });

    it('refuses a move that would rest on a self-attested name and date of birth (lenient, unreadable document): nothing changes', async () => {
      const oldId = await verifiedOld();
      const personId = (await gate.caseBinding(oldId))!.personId;
      const newId = await duplicateNew();
      await typedLikeAda(newId);
      analyzerReads.set(newId, { authentic: false });
      expect(await move(newId, { onePerson: lenient() })).toEqual({ ok: false, error: 'move_requires_document_reading' });
      // Strict policy, unreadable document: the same code.
      expect(await move(newId)).toEqual({ ok: false, error: 'move_requires_document_reading' });
      expect((await store.getCase(newId))?.status).toBe('pending');
      expect((await store.getCase(oldId))?.status).toBe('verified');
      expect((await gate.caseBinding(oldId))?.personId).toBe(personId);
      expect(await gate.caseBinding(newId)).toBeNull();
      expect(await rows(newId, 'kyc.person.move')).toEqual([]);
      expect((await rows(newId, 'kyc.person.move.refused')).map((r) => r.detail?.['error'])).toEqual([
        'move_requires_document_reading',
        'move_requires_document_reading',
      ]);
      expect((await memberGate('sub-old')).ok).toBe(true);
    });

    it('lenient policy with a readable document: the move binds from the document reading (assurance standard)', async () => {
      await verifiedOld();
      const newId = await duplicateNew();
      await typedLikeAda(newId);
      const r = await move(newId, { onePerson: lenient() });
      expect(r).toMatchObject({ ok: true, readingSource: 'analyzer' });
      expect((await rows(newId, 'kyc.person.move'))[0]!.detail).toMatchObject({ readingSource: 'analyzer', policy: 'lenient', assurance: 'standard' });
      expect(await store.getAssurance(newId)).toMatchObject({ policy: 'lenient', assurance: 'standard' });
    });

    it('preview: reports the reading source, assurance, member records and paid standing; writes nothing and is not rate limited', async () => {
      const oldId = await verifiedOld();
      const newId = await duplicateNew();
      const before = (await audit.list({ limit: 1000 })).length;
      const limiter = new InMemoryRateLimiter();
      const paid = { check: async (sub: string) => (sub === 'sub-old' ? ('paid' as const) : ('not_paid' as const)) };
      for (let i = 0; i <= MOVE_RATE_LIMIT; i++) {
        const p = await move(newId, { preview: true, limiter, paid, reason: '' });
        expect(p).toEqual({
          ok: true,
          preview: true,
          fromSub: 'sub-old',
          toSub: 'sub-new',
          fromCaseId: oldId,
          toCaseId: newId,
          readingSource: 'analyzer',
          policy: 'strict',
          assurance: 'standard',
          oldAccountMember: { registration: 'unknown', tokenMint: 'unknown' },
          paidMembership: { oldAccount: 'paid', newAccount: 'not_paid' },
        });
      }
      expect((await audit.list({ limit: 1000 })).length).toBe(before);
      expect((await store.getCase(newId))?.status).toBe('pending');
      // A preview refusal is answered by code and not written either.
      analyzerReads.set(newId, { authentic: false });
      expect(await move(newId, { preview: true })).toEqual({ ok: false, error: 'move_requires_document_reading' });
      expect((await audit.list({ limit: 1000 })).length).toBe(before);
      // The previews did not use the limit up.
      analyzerReads.set(newId, { authentic: true, extracted: { ...ADA, name: 'PERSONNE TESTA' } });
      expect((await move(newId, { limiter })).ok).toBe(true);
    });

    it('reports (does not move) paid membership per account, in the result and the audit row', async () => {
      await verifiedOld();
      const newId = await duplicateNew();
      const paid = { check: async (sub: string) => (sub === 'sub-old' ? ('paid' as const) : ('not_paid' as const)) };
      const r = await move(newId, { paid });
      expect(r).toMatchObject({ ok: true, paidMembership: { oldAccount: 'paid', newAccount: 'not_paid' }, followUp: expect.arrayContaining(['paid_membership_not_moved']) });
      expect((await rows(newId, 'kyc.person.move'))[0]!.detail).toMatchObject({ paidMembership: { oldAccount: 'paid', newAccount: 'not_paid' } });
    });

    it('paid membership that cannot be read is reported as such; with no paid check configured it says so', async () => {
      await verifiedOld();
      const a = await duplicateNew('sub-new');
      const r = await move(a, { paid: { check: async () => 'unavailable' as const } });
      expect(r).toMatchObject({ ok: true, paidMembership: { oldAccount: 'unavailable', newAccount: 'unavailable' }, followUp: expect.arrayContaining(['paid_membership_unreadable']) });
      expect(r.ok && 'followUp' in r && r.followUp).not.toContain('paid_membership_not_moved');
      await verifiedOld('sub-old-2', BOB);
      const b = await pendingCase('sub-new-2', { ...BOB }, { person: 'refused', personReason: 'duplicate-person' });
      const r2 = await move(b, { fromSub: 'sub-old-2' });
      expect(r2).toMatchObject({ ok: true, paidMembership: { oldAccount: 'not_configured', newAccount: 'not_configured' } });
    });

    it('the two decision notices: both delivered in order, a failed delivery to either account is reported, and a repeat re-sends both', async () => {
      await verifiedOld();
      const newId = await duplicateNew();
      const r = await move(newId);
      if (!r.ok || !('signedWebhooks' in r)) throw new Error('move refused');
      const sent: string[] = [];
      const deliver = (fail: 'verified' | 'rejected' | null) => async (w: { body: Buffer }) => {
        const kind = JSON.parse(w.body.toString()).kind as string;
        sent.push(kind);
        return kind !== fail;
      };
      expect(await deliverMoveDecisions(r.signedWebhooks, deliver(null))).toEqual({ newAccount: true, oldAccount: true });
      expect(await deliverMoveDecisions(r.signedWebhooks, deliver('rejected'))).toEqual({ newAccount: true, oldAccount: false });
      expect(await deliverMoveDecisions(r.signedWebhooks, deliver('verified'))).toEqual({ newAccount: false, oldAccount: true });
      expect(sent).toEqual(['verified', 'rejected', 'verified', 'rejected', 'verified', 'rejected']);
      // The resend path: repeating the move answers alreadyMoved with both notices again.
      const again = await move(newId);
      expect(again.ok && 'signedWebhooks' in again && again.alreadyMoved && again.signedWebhooks.map((w) => JSON.parse(w.body.toString()).kind)).toEqual(['verified', 'rejected']);
      expect(await deliverMoveDecisions([], deliver(null))).toEqual({ newAccount: false, oldAccount: false });
    });

    it('status codes: a failed own-account check is a dependency failure (503); the document-reading refusal is a 400', () => {
      expect(moveRefusalStatus('self_move_check_unavailable')).toBe(503);
      expect(moveRefusalStatus('move_requires_document_reading')).toBe(400);
      expect(moveRefusalStatus('super_admin_required')).toBe(403);
      expect(moveRefusalStatus('case_not_found')).toBe(404);
    });

    it('the console script parses for a super admin and for a plain admin (the page is one template literal)', () => {
      for (const superAdmin of [true, false]) {
        const html = renderAdminKycUI('tok', { superAdmin });
        const script = html.slice(html.indexOf('<script>') + '<script>'.length, html.indexOf('</script>'));
        expect(() => new Function(script), `superAdmin=${superAdmin}`).not.toThrow();
      }
    });

    it('the console previews the move (reading source and assurance) before the confirm, and warns when either notice failed', () => {
      const html = renderAdminKycUI('tok', { superAdmin: true });
      expect(html).toContain('preview: true');
      expect(html).toContain('readingSource');
      expect(html).toContain('assurance');
      expect(html).toContain('move_requires_document_reading');
      expect(html).toContain('entitlementDelivered.oldAccount === false');
      expect(html).toContain('paid_membership_not_moved');
    });
  });
});

describe('super-admin configuration (KYC-MOVE-065)', () => {
  it('KYC_SUPER_ADMIN_SUBS parses like KYC_ADMIN_SUBS and is empty when unset', () => {
    expect(superAdminSubs({})).toEqual([]);
    expect(superAdminSubs({ KYC_SUPER_ADMIN_SUBS: ' a , ,b ' })).toEqual(['a', 'b']);
  });
  it('KYC_SUPER_ADMIN_SELF_MOVE is off unless exactly "on"; a malformed value is off', () => {
    expect(superAdminSelfMoveEnabled({})).toBe(false);
    expect(superAdminSelfMoveEnabled({ KYC_SUPER_ADMIN_SELF_MOVE: 'off' })).toBe(false);
    expect(superAdminSelfMoveEnabled({ KYC_SUPER_ADMIN_SELF_MOVE: ' ON ' })).toBe(true);
    expect(superAdminSelfMoveEnabled({ KYC_SUPER_ADMIN_SELF_MOVE: 'yes' })).toBe(false);
  });
  it('the console offers the move only to a super admin, with a confirm step and a reason', () => {
    expect(renderAdminKycUI('tok')).toContain('const SUPER_ADMIN = false;');
    const html = renderAdminKycUI('tok', { superAdmin: true });
    expect(html).toContain('const SUPER_ADMIN = true;');
    expect(html).toContain('/admin/kyc/move-person');
    expect(html).toContain('confirm(');
    expect(html).toContain('/admin/kyc/move-person/confirm-revoke');
    for (const code of ['super_admin_required', 'self_move_refused', 'target_not_duplicate_person', 'target_not_same_person', 'rate_limited', 'old_leaf_add_pending', 'attestor_unavailable']) {
      expect(html).toContain(code);
    }
  });

});
