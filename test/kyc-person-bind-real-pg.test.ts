/**
 * The person binding against a REAL Postgres (opt-in: set TEST_DATABASE_URL to a scratch
 * database; this file drops and recreates the KYC tables in it).
 *
 * The in-memory database has one shared session and ignores row locks, so it cannot show what
 * two separate connections do. Here every "process" is its own connection pool with its own
 * store, audit log and gate (the server and the backfill tool are two processes over one
 * database), and nothing but the database serialises them:
 *   - the case row lock makes two units for one case run one after the other;
 *   - a unit is one transaction: a failure leaves no person, link, tag, adult row or decision;
 *   - two cases presenting one document end as one person and one verified case.
 *
 * Run: TEST_DATABASE_URL=postgres://postgres:x@127.0.0.1:55432/postgres npx vitest run test/kyc-person-bind-real-pg.test.ts
 * (files that use the scratch database share its tables: run them with --no-file-parallelism)
 */
import { recordEngineDecision } from './helpers/kyc-engine-decided.js';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { KycCaseStore, type PgLike } from '../src/kyc-cases-pg.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, openBytes, sealBytes, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import { adjudicateCase, bindVerifiedCaseToPerson, moveVerificationToAccount, resetVerification, type AdjudicationOnePerson } from '../src/admin-kyc-actions.js';
import { PgStarkCommitmentStore } from '../src/attestor/stark-commitment-store.js';
import { DedupGate, DedupIndex, type DedupKeySource } from '../src/kyc-dedup.js';
import { documentReaderOf, type DocumentReading } from '../src/kyc-person-link.js';
import { checkKycPerson } from '../src/sbt/eligibility.js';

const URL = process.env.TEST_DATABASE_URL;
const KEY = randomBytes(32);
const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };
const TABLES = [
  'kyc_cases',
  'kyc_evidence',
  'kyc_unlock_requests',
  'kyc_dsar_requests',
  'kyc_adult_checks',
  'kyc_decision_evidence',
  'kyc_audit',
  'kyc_dedup_persons',
  'kyc_dedup_tags',
  'kyc_dedup_case_links',
  'kyc_dedup_issuers',
  'kyc_dedup_sbt_tags',
];

type Pool = PgLike & { connect(): Promise<PgLike & { release(): void }>; end(): Promise<void> };

describe.skipIf(!URL)('the person binding on real Postgres', () => {
  const master = randomBytes(32);
  const reads = new Map<string, DocumentReading>();
  const analyzer = {
    async analyze({ docImage }: { docImage: Buffer }) {
      const extracted = reads.get(docImage.toString('utf8'));
      return extracted ? { authentic: true, extracted } : { authentic: false };
    },
  };
  const pools: Pool[] = [];

  /** One "process": its own pool, store, audit log and gate over the shared database. */
  async function processOverDb() {
    const { Pool } = await import('pg');
    const pool = new Pool({ connectionString: URL, max: 6 }) as unknown as Pool;
    pools.push(pool);
    const store = new KycCaseStore(pool);
    const audit = new KycAuditLog(pool);
    const index = new DedupIndex(pool);
    const gate = new DedupGate({ index, keySource });
    const getDek = async (id: string) => {
      const c = await store.getCase(id);
      return c ? unwrapDek(c.wrappedDek, master) : null;
    };
    const onePerson = (): AdjudicationOnePerson => ({ gate, required: true, readDocument: documentReaderOf({ store, getDek, analyzer, openBytes }) });
    return {
      pool,
      store,
      audit,
      index,
      gate,
      approve: (caseId: string, actor: string, log: KycAuditLog = audit) =>
        adjudicateCase(store, log, { actor, caseId, decision: 'verified', reason: 'manual review', webhookSecret: 'wh', onePerson: onePerson() }),
      reject: (caseId: string, actor: string) =>
        adjudicateCase(store, audit, { actor, caseId, decision: 'rejected', reason: 'manual review', webhookSecret: 'wh', onePerson: onePerson() }),
      backfill: (caseId: string) => bindVerifiedCaseToPerson(store, audit, { actor: 'admin-operator', caseId, onePerson: onePerson() }),
      move: (fromSub: string, toCaseId: string) =>
        moveVerificationToAccount(store, audit, {
          actor: 'super-admin',
          superAdmins: ['super-admin'],
          allowSelfMove: false,
          fromSub,
          toCaseId,
          reason: 'member lost access to the old account',
          webhookSecret: 'wh',
          onePerson: onePerson(),
        }),
    };
  }
  type Proc = Awaited<ReturnType<typeof processOverDb>>;
  let p1: Proc;
  let p2: Proc;

  beforeAll(async () => {
    p1 = await processOverDb();
    for (const t of TABLES) await p1.pool.query(`DROP TABLE IF EXISTS ${t}`);
    await p1.store.ensureSchema();
    await p1.audit.ensureSchema();
    await p1.index.ensureSchema();
    p2 = await processOverDb();
  });
  afterAll(async () => {
    for (const p of pools) await p.end();
  });
  beforeEach(async () => {
    for (const t of TABLES) await p1.pool.query(`DELETE FROM ${t}`);
    reads.clear();
  });

  let n = 0;
  async function caseWithDocument(sub: string, status: 'pending' | 'verified', reading?: DocumentReading) {
    const dek = newDek();
    const c = await p1.store.createCase(sub, wrapDek(dek, master));
    await p1.store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name: 'typed by applicant', dob: '1970-01-01' }), dek));
    await p1.store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from(c.caseId), dek) });
    if (status === 'verified') {
      const t = Date.now() - 864e5;
      await p1.store.setDecision(c.caseId, { decision: 'verified', screeningResult: 'clear', verifiedAt: t, expiresAt: t + 365 * 864e5, retentionUntil: t + 365 * 864e5 });
      await p1.store.setAdultCheck(c.caseId, 'unknown', t);
    } else {
      await p1.store.setDecision(c.caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: Date.now() + 864e5 });
      await recordEngineDecision(p1.store, c.caseId);
    }
    n++;
    reads.set(c.caseId, reading ?? { name: `Sample Person${n}`, dob: '1988-08-08', docNumber: `TT${String(n).padStart(7, '0')}`, issuingCountry: 'FRA' });
    return c.caseId;
  }
  const count = async (sql: string) => Number((await p1.pool.query(sql)).rows[0].n);

  async function expectConsistent() {
    // Every person holds a name and date-of-birth tag and is linked from a case; every tag and
    // every link points at a person that exists.
    expect(await count(`SELECT count(*)::int AS n FROM kyc_dedup_persons p WHERE NOT EXISTS (SELECT 1 FROM kyc_dedup_tags t WHERE t.person_id = p.person_id AND t.kind = 'name_dob')`)).toBe(0);
    expect(await count(`SELECT count(*)::int AS n FROM kyc_dedup_persons p WHERE NOT EXISTS (SELECT 1 FROM kyc_dedup_case_links l WHERE l.person_id = p.person_id)`)).toBe(0);
    expect(await count(`SELECT count(*)::int AS n FROM kyc_dedup_tags t WHERE NOT EXISTS (SELECT 1 FROM kyc_dedup_persons p WHERE p.person_id = t.person_id)`)).toBe(0);
    expect(await count(`SELECT count(*)::int AS n FROM kyc_dedup_case_links l WHERE NOT EXISTS (SELECT 1 FROM kyc_dedup_persons p WHERE p.person_id = l.person_id)`)).toBe(0);
    // No verified case with a document is left without a person.
    expect(await count(`SELECT count(*)::int AS n FROM kyc_cases c WHERE c.status = 'verified' AND NOT EXISTS (SELECT 1 FROM kyc_dedup_case_links l WHERE l.case_id = c.case_id)`)).toBe(0);
  }

  it('the case row lock holds a second unit back until the first transaction ends', async () => {
    const id = await caseWithDocument('sub-lock', 'pending');
    const holder = await p2.pool.connect();
    let done = false;
    let approval: ReturnType<Proc['approve']>;
    try {
      await holder.query('BEGIN');
      await holder.query('SELECT case_id FROM kyc_cases WHERE case_id = $1 FOR UPDATE', [id]);
      approval = p1.approve(id, 'admin-1').then((r) => {
        done = true;
        return r;
      });
      await new Promise((r) => setTimeout(r, 500));
      const personsWhileHeld = await count('SELECT count(*)::int AS n FROM kyc_dedup_persons');
      expect(done).toBe(false); // still waiting for the row
      expect(personsWhileHeld).toBe(0);
    } finally {
      await holder.query('ROLLBACK').catch(() => undefined);
      holder.release();
    }
    expect((await approval).ok).toBe(true);
    await expectConsistent();
  });

  it('many concurrent approvals of one case from two processes: one person, one link, every approval ok', async () => {
    const id = await caseWithDocument('sub-many', 'pending');
    const results = await Promise.all(
      Array.from({ length: 12 }, (_, i) => (i % 2 === 0 ? p1 : p2).approve(id, `admin-${(i % 3) + 1}`)),
    );
    expect(results.every((r) => r.ok)).toBe(true);
    expect(await count('SELECT count(*)::int AS n FROM kyc_dedup_persons')).toBe(1);
    expect(await count('SELECT count(*)::int AS n FROM kyc_dedup_case_links')).toBe(1);
    expect((await checkKycPerson({ cases: p1.store, dedup: p1.gate }, 'sub-many', Date.now())).ok).toBe(true);
    await expectConsistent();
    // Units for ONE case are serialised, audit row included: exactly one says new-person.
    const rows = (await p1.audit.list({ caseId: id })).filter((r) => r.action === 'case.adjudicate');
    expect(rows.length).toBe(12);
    expect(rows.filter((r) => r.detail?.['person'] === 'new-person').length).toBe(1);
    expect(rows.filter((r) => r.detail?.['person'] === 'already-bound').length).toBe(11);
  });

  it('approvals and the backfill of the same verified cases, concurrently from two processes', async () => {
    const ids: string[] = [];
    for (let i = 0; i < 6; i++) ids.push(await caseWithDocument(`sub-bf-${i}`, 'verified'));
    const before = new Map<string, { verifiedAt?: number; expiresAt?: number }>();
    for (const id of ids) {
      const c = (await p1.store.getCase(id))!;
      before.set(id, { verifiedAt: c.verifiedAt, expiresAt: c.expiresAt });
    }
    const results = await Promise.all(ids.flatMap((id) => [p1.backfill(id), p2.approve(id, 'admin-2'), p2.backfill(id), p1.approve(id, 'admin-1')]));
    expect(results.every((r) => r.ok)).toBe(true);
    expect(await count('SELECT count(*)::int AS n FROM kyc_dedup_persons')).toBe(6);
    expect(await count('SELECT count(*)::int AS n FROM kyc_dedup_case_links')).toBe(6);
    await expectConsistent();
    for (const id of ids) {
      const c = (await p1.store.getCase(id))!;
      expect({ verifiedAt: c.verifiedAt, expiresAt: c.expiresAt }).toEqual(before.get(id));
      const rows = (await p1.audit.list({ caseId: id })).filter((r) => r.action === 'case.adjudicate' || r.action === 'case.person.backfill');
      expect(rows.filter((r) => r.detail?.['person'] === 'new-person').length).toBe(1);
    }
  });

  it('two cases presenting one document, approved at once from two processes: one person per document', async () => {
    const pairs: [string, string][] = [];
    for (let i = 0; i < 10; i++) {
      const doc: DocumentReading = { name: `Shared Document${i}`, dob: '1979-03-04', docNumber: `SD${String(i).padStart(7, '0')}`, issuingCountry: 'FRA' };
      pairs.push([await caseWithDocument(`sub-x-${i}`, 'pending', doc), await caseWithDocument(`sub-y-${i}`, 'pending', doc)]);
    }
    const results = await Promise.all(pairs.map(([a, b]) => Promise.all([p1.approve(a, 'admin-1'), p2.approve(b, 'admin-2')])));
    for (const [ra, rb] of results) {
      expect([ra.ok, rb.ok].filter(Boolean).length).toBe(1);
      expect([ra, rb].find((r) => !r.ok)).toEqual({ ok: false, error: 'one_person_check_refused:duplicate-person' });
    }
    expect(await count('SELECT count(*)::int AS n FROM kyc_dedup_persons')).toBe(10);
    expect(await count(`SELECT count(*)::int AS n FROM kyc_cases WHERE status = 'verified'`)).toBe(10);
    await expectConsistent();
  });

  it('a unit is one transaction: when its last write fails nothing of it is left, and a retry succeeds', async () => {
    const id = await caseWithDocument('sub-tx', 'pending');
    const failing = Object.create(p1.audit) as KycAuditLog;
    failing.on = (q) => {
      const inner = p1.audit.on(q);
      inner.record = async (entry) => {
        if (entry.action === 'case.adjudicate') throw new Error('audit store down');
        return KycAuditLog.prototype.record.call(inner, entry);
      };
      return inner;
    };
    await expect(p1.approve(id, 'admin-1', failing)).rejects.toThrow(/audit store down/);
    expect((await p1.store.getCase(id))?.status).toBe('pending');
    for (const t of ['kyc_dedup_persons', 'kyc_dedup_tags', 'kyc_dedup_case_links', 'kyc_dedup_sbt_tags', 'kyc_adult_checks']) {
      expect(await count(`SELECT count(*)::int AS n FROM ${t}`), t).toBe(0);
    }
    expect((await p2.approve(id, 'admin-2')).ok).toBe(true);
    await expectConsistent();
  });
  describe('reset of a verification (KYC-RESET-065)', () => {
    it('a reset is one transaction: when its last write fails, the cases, the person record and the member registration are all intact; a retry resets', async () => {
      const ada: DocumentReading = { name: 'Testa Personne', dob: '1988-08-08', docNumber: 'TT9000001', issuingCountry: 'FRA' };
      const id = await caseWithDocument('sub-reset', 'pending', ada);
      expect((await p1.approve(id, 'admin-1')).ok).toBe(true);
      const personId = (await p1.gate.caseBinding(id))!.personId;
      const stark = new PgStarkCommitmentStore(p1.pool);
      await p1.pool.query('DROP TABLE IF EXISTS stark_member_commitments');
      await p1.pool.query('DROP TABLE IF EXISTS stark_member_handover_revokes');
      await stark.ensureSchema();
      expect(await stark.insert(personId, 'sub-reset', `0x${'ab'.repeat(48)}`, Date.now())).toBe(true);
      const tables = ['kyc_dedup_persons', 'kyc_dedup_tags', 'kyc_dedup_case_links', 'kyc_dedup_issuers', 'kyc_dedup_sbt_tags', 'stark_member_commitments', 'stark_member_handover_revokes'];
      const snapshot = async () => Object.fromEntries(await Promise.all(tables.map(async (t) => [t, await count(`SELECT count(*)::int AS n FROM ${t}`)] as const)));
      const before = await snapshot();
      expect(before['stark_member_handover_revokes']).toBe(0);

      const failing = Object.create(p1.audit) as KycAuditLog;
      failing.on = (q) => {
        const inner = p1.audit.on(q);
        inner.record = async (entry, at) => {
          if (entry.action === 'kyc.person.reset') throw new Error('audit store down');
          return KycAuditLog.prototype.record.call(inner, entry, at);
        };
        return inner;
      };
      const reset = (store: KycCaseStore, audit: KycAuditLog, gate: DedupGate) =>
        resetVerification(store, audit, {
          actor: 'super-admin',
          superAdmins: ['super-admin'],
          identifier: 'sub-reset',
          reason: 'member asked to start over',
          webhookSecret: 'wh',
          gate,
          lookup: { subByEmail: async () => null, ownerOfWallet: async () => null },
        });
      await expect(reset(p1.store, failing, p1.gate)).rejects.toThrow(/audit store down/);
      expect((await p1.store.getCase(id))?.status).toBe('verified');
      expect((await p1.gate.caseBinding(id))?.personId).toBe(personId);
      expect(await stark.getBySub('sub-reset')).toMatchObject({ personId, status: 'active' });
      expect(await snapshot()).toEqual(before);
      expect(await count(`SELECT count(*)::int AS n FROM kyc_audit WHERE action = 'kyc.person.reset'`)).toBe(0);
      expect((await checkKycPerson({ cases: p1.store, dedup: p1.gate }, 'sub-reset', Date.now())).ok).toBe(true);
      await expectConsistent();

      // A retry from another process resets.
      expect(await reset(p2.store, p2.audit, p2.gate)).toMatchObject({ ok: true, casesReset: [id], registrationHandover: { handedOver: true, pendingRevokes: 1 } });
      expect((await p1.store.getCase(id))?.status).toBe('revoked');
      expect(await p1.gate.caseBinding(id)).toBeNull();
      expect(await stark.getBySub('sub-reset')).toBeNull();
      expect(await count('SELECT count(*)::int AS n FROM kyc_dedup_persons')).toBe(0);
      expect(await count('SELECT count(*)::int AS n FROM stark_member_handover_revokes')).toBe(1);
      expect((await p1.audit.verifyChain()).ok).toBe(true);
      await expectConsistent();
    });
  });

  describe('move of a verification to a new account (KYC-MOVE-065)', () => {
    /** The old account verified and bound; the new account's case held as a duplicate of that person. */
    async function oldAndNew(newReading: DocumentReading) {
      const ada: DocumentReading = { name: 'Testa Personne', dob: '1988-08-08', docNumber: 'TT9000001', issuingCountry: 'FRA' };
      const oldId = await caseWithDocument('sub-old', 'pending', ada);
      expect((await p1.approve(oldId, 'admin-1')).ok).toBe(true);
      const newId = await caseWithDocument('sub-new', 'pending', newReading);
      await p1.audit.record({ actor: 'system', action: 'case.auto_decision', caseId: newId, detail: { decision: 'needs-review', person: 'refused', personReason: 'duplicate-person' } });
      const personId = (await p1.gate.caseBinding(oldId))!.personId;
      return { oldId, newId, personId };
    }

    it('a refused move (the target is another person) leaves nothing: the old account keeps its link and its verification', async () => {
      const { oldId, newId, personId } = await oldAndNew({ name: 'Other Sample', dob: '1990-01-02', docNumber: 'TT9000002', issuingCountry: 'FRA' });
      expect(await p1.move('sub-old', newId)).toEqual({ ok: false, error: 'target_not_same_person' });
      expect((await p1.gate.caseBinding(oldId))?.personId).toBe(personId);
      expect(await p1.gate.caseBinding(newId)).toBeNull();
      expect((await p1.store.getCase(oldId))?.status).toBe('verified');
      expect((await p1.store.getCase(newId))?.status).toBe('pending');
      expect((await checkKycPerson({ cases: p1.store, dedup: p1.gate }, 'sub-old', Date.now())).ok).toBe(true);
      expect((await p1.audit.verifyChain()).ok).toBe(true);
      await expectConsistent();
    });

    it('a move commits as one: the new account verified with the same person, the old one revoked and unlinked', async () => {
      const { oldId, newId, personId } = await oldAndNew({ name: 'PERSONNE TESTA', dob: '880808', docNumber: 'TT9000001', issuingCountry: 'FRA' });
      // Two processes at once: one move commits, the other is answered as the idempotent repeat.
      const [a, b] = await Promise.all([p1.move('sub-old', newId), p2.move('sub-old', newId)]);
      expect(a.ok && b.ok).toBe(true);
      expect([a, b].filter((r) => r.ok && 'alreadyMoved' in r && r.alreadyMoved).length).toBe(1);
      expect((await p1.gate.caseBinding(newId))?.personId).toBe(personId);
      expect(await p1.gate.caseBinding(oldId)).toBeNull();
      expect((await p1.store.getCase(oldId))?.status).toBe('revoked');
      expect((await p1.store.getCase(newId))?.status).toBe('verified');
      expect(await count('SELECT count(*)::int AS n FROM kyc_dedup_persons')).toBe(1);
      expect(await count(`SELECT count(*)::int AS n FROM kyc_audit WHERE action = 'kyc.person.move'`)).toBe(2);
      expect((await checkKycPerson({ cases: p1.store, dedup: p1.gate }, 'sub-old', Date.now())).ok).toBe(false);
      expect((await checkKycPerson({ cases: p1.store, dedup: p1.gate }, 'sub-new', Date.now())).ok).toBe(true);
      expect((await p1.audit.verifyChain()).ok).toBe(true);
      await expectConsistent();
    });

    it('a move racing an approve or a reject of the target from another process: serialised, and the state is consistent either way', async () => {
      for (const other of ['approve', 'reject'] as const) {
        for (const t of TABLES) await p1.pool.query(`DELETE FROM ${t}`);
        const { oldId, newId, personId } = await oldAndNew({ name: 'PERSONNE TESTA', dob: '880808', docNumber: 'TT9000001', issuingCountry: 'FRA' });
        const [m, o] = await Promise.all([p1.move('sub-old', newId), other === 'approve' ? p2.approve(newId, 'admin-2') : p2.reject(newId, 'admin-2')]);
        const target = (await p1.store.getCase(newId))!;
        const old = (await p1.store.getCase(oldId))!;
        const oldPasses = (await checkKycPerson({ cases: p1.store, dedup: p1.gate }, 'sub-old', Date.now())).ok;
        const newPasses = (await checkKycPerson({ cases: p1.store, dedup: p1.gate }, 'sub-new', Date.now())).ok;
        // Never two verified accounts for one person, never a second person.
        expect(oldPasses && newPasses, other).toBe(false);
        expect(await count('SELECT count(*)::int AS n FROM kyc_dedup_persons')).toBe(1);
        if (m.ok) {
          // The move committed: the person is on the new case, the old case revoked and unlinked.
          expect(old.status).toBe('revoked');
          expect(await p1.gate.caseBinding(oldId)).toBeNull();
          expect((await p1.gate.caseBinding(newId))?.personId).toBe(personId);
        } else {
          // The other decision came first: the old account keeps its verification and its link.
          expect(old.status).toBe('verified');
          expect((await p1.gate.caseBinding(oldId))?.personId).toBe(personId);
          expect(target.status === 'rejected' || (target.status === 'pending' && !o.ok), other).toBe(true);
        }
        // An approve of a duplicate never binds the person twice.
        if (other === 'approve' && !m.ok) expect(o.ok).toBe(false);
        expect((await p1.audit.verifyChain()).ok).toBe(true);
        await expectConsistent();
      }
    });
  });
});
