/**
 * Capture units against a REAL Postgres (opt-in: set TEST_DATABASE_URL to a scratch database;
 * this file drops and recreates the KYC tables in it).
 *
 * The in-memory database has one shared session, so it cannot show what separate connections
 * do. Here two "processes" each hold their own pools for the case store and the audit log, and
 * only the database orders their writes:
 *   - captures for one step sent at once from two processes leave ONE readable capture;
 *   - the hourly cap holds exactly;
 *   - a retake and a hand approval of the same case at once: the case ends either verified on
 *     the evidence it was decided on (retake refused), or undecided with the new capture
 *     (approval refused). Never verified on evidence that was replaced;
 *   - a unit whose audit row cannot be written leaves nothing behind.
 *
 * Run: TEST_DATABASE_URL=postgres://postgres:x@127.0.0.1:55432/postgres npx vitest run --no-file-parallelism test/kyc-capture-real-pg.test.ts
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { KycCaseStore, captureEvidenceIds, type PgLike } from '../src/kyc-cases-pg.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, sealField, wrapDek } from '../src/kyc-crypto.js';
import { adjudicateCase } from '../src/admin-kyc-actions.js';
import { completeCapture, MAX_UPLOADS_PER_STEP, storeCapture } from '../src/kyc-capture.js';

const URL = process.env.TEST_DATABASE_URL;
const TABLES = ['kyc_cases', 'kyc_evidence', 'kyc_unlock_requests', 'kyc_dsar_requests', 'kyc_adult_checks', 'kyc_decision_evidence', 'kyc_audit', 'kyc_audit_lock'];
type Pool = PgLike & { end(): Promise<void> };

describe.skipIf(!URL)('capture units on real Postgres', () => {
  const master = randomBytes(32);
  const pools: Pool[] = [];
  async function processOverDb() {
    const { Pool } = await import('pg');
    const mk = () => {
      const p = new Pool({ connectionString: URL, max: 8 }) as unknown as Pool;
      pools.push(p);
      return p;
    };
    const storePool = mk();
    const store = new KycCaseStore(storePool);
    const audit = new KycAuditLog(mk());
    return { storePool, store, audit };
  }
  type Proc = Awaited<ReturnType<typeof processOverDb>>;
  let p1: Proc;
  let p2: Proc;

  beforeAll(async () => {
    p1 = await processOverDb();
    for (const t of TABLES) await p1.storePool.query(`DROP TABLE IF EXISTS ${t}`);
    await p1.store.ensureSchema();
    await p1.audit.ensureSchema();
    p2 = await processOverDb();
  });
  afterAll(async () => {
    for (const p of pools) await p.end();
  });
  beforeEach(async () => {
    for (const t of TABLES) if (t !== 'kyc_audit_lock') await p1.storePool.query(`DELETE FROM ${t}`);
  });

  async function newCase(sub: string): Promise<string> {
    const dek = newDek();
    const c = await p1.store.createCase(sub, wrapDek(dek, master));
    await p1.store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name: 'x', dob: '1970-01-01' }), dek));
    return c.caseId;
  }
  /** A case the engine sent to review with a passing face match. */
  async function inReview(sub: string): Promise<string> {
    const caseId = await newCase(sub);
    const s = p1.store;
    const doc = await s.addEvidence({ caseId, kind: 'document', tier: 3, ciphertext: 'DOC-DECIDED-ON' });
    await s.addEvidence({ caseId, kind: 'liveness', tier: 2, ciphertext: 'FACE' });
    const t = Date.now();
    await s.destroyBiometricsForCase(caseId, t);
    await s.setAdultCheck(caseId, 'adult', t);
    await s.setDecision(caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: t + 864e5 });
    await s.setDecisionEvidence(caseId, { evidenceIds: captureEvidenceIds(await s.listEvidence(caseId)), documentId: doc.evidenceId, faceMatch: 'pass' }, t);
    return caseId;
  }
  const unit = (p: Proc, caseId: string) => ({ store: p.store, audit: p.audit, caseId, actor: 'member-sub' });
  const readable = async (caseId: string, kind = 'document') =>
    (await p1.store.listEvidence(caseId)).filter((e) => e.kind === kind && e.ciphertext).map((e) => e.ciphertext);

  it('captures for one step sent at once from two processes leave one readable capture, each replacement audited', async () => {
    const caseId = await newCase('sub-c4');
    const rs = await Promise.all(
      Array.from({ length: 8 }, (_, i) => storeCapture(unit(i % 2 ? p1 : p2, caseId), { kind: 'document', ciphertext: `D${i}` })),
    );
    expect(rs.every((r) => r.ok)).toBe(true);
    expect(await readable(caseId)).toHaveLength(1);
    const supersedes = (await p1.audit.list({ caseId, limit: 100 })).filter((r) => r.action === 'evidence.supersede');
    expect(supersedes).toHaveLength(7);
    expect(supersedes.every((r) => (r.detail as { destroyed: number }).destroyed === 1)).toBe(true);
    expect(await p1.audit.verifyChain()).toMatchObject({ ok: true, breaks: 0 });
  });

  it('the hourly cap holds exactly when uploads arrive at once from two processes', async () => {
    const caseId = await newCase('sub-cap');
    const rs = await Promise.all(
      Array.from({ length: 24 }, (_, i) => storeCapture(unit(i % 2 ? p1 : p2, caseId), { kind: 'liveness', ciphertext: `F${i}` })),
    );
    expect(rs.filter((r) => r.ok)).toHaveLength(MAX_UPLOADS_PER_STEP);
    expect(rs.filter((r) => !r.ok && r.error === 'too_many_captures')).toHaveLength(24 - MAX_UPLOADS_PER_STEP);
    expect((await p1.store.listEvidence(caseId)).filter((e) => e.kind === 'liveness')).toHaveLength(MAX_UPLOADS_PER_STEP);
    expect(await readable(caseId, 'liveness')).toHaveLength(1);
  });

  it('a retake and a hand approval of one case at once: never verified on a replaced capture', async () => {
    const seen = new Set<string>();
    for (let round = 0; round < 12; round++) {
      const caseId = await inReview(`sub-race-${round}`);
      const approve = () =>
        adjudicateCase(p2.store, p2.audit, { actor: 'admin-1', caseId, decision: 'verified', reason: 'manual review', webhookSecret: 'wh', onePerson: { required: false } });
      const retake = () => storeCapture(unit(p1, caseId), { kind: 'document', ciphertext: 'DOC-RETAKEN' });
      // Start them in alternating order; only the database decides which goes first.
      const first = round % 2 ? approve() : retake();
      const second = round % 2 ? retake() : approve();
      const [x, y] = await Promise.all([first, second]);
      const a = (round % 2 ? x : y) as Awaited<ReturnType<typeof approve>>;
      const r = (round % 2 ? y : x) as Awaited<ReturnType<typeof retake>>;
      const c = (await p1.store.getCase(caseId))!;
      const docs = await readable(caseId);
      if (c.status === 'verified') {
        expect(a.ok).toBe(true);
        expect(r).toEqual({ ok: false, error: 'case_closed' });
        expect(docs).toEqual(['DOC-DECIDED-ON']);
        seen.add('approved');
      } else {
        expect(r).toMatchObject({ ok: true, replaced: 1, decisionCleared: true });
        expect(a).toEqual({ ok: false, error: 'engine_decision_required' });
        expect(c.status).toBe('pending');
        expect(c.decision).toBeUndefined();
        expect(docs).toEqual(['DOC-RETAKEN']);
        expect(await p1.store.getDecisionEvidence(caseId)).toBeNull();
        seen.add('retaken');
      }
    }
    expect(seen.size).toBeGreaterThan(0);
    expect(await p1.audit.verifyChain()).toMatchObject({ ok: true, breaks: 0 });
  });

  it('a completion and a hand approval at once leave a verified case verified', async () => {
    for (let round = 0; round < 6; round++) {
      const caseId = await inReview(`sub-done-${round}`);
      const [a, d] = await Promise.all([
        adjudicateCase(p2.store, p2.audit, { actor: 'admin-1', caseId, decision: 'verified', reason: 'manual review', webhookSecret: 'wh', onePerson: { required: false } }),
        completeCapture(unit(p1, caseId)),
      ]);
      expect(a.ok).toBe(true);
      expect(d.ok ? d.decide : d.error).toSatisfy((v: unknown) => v === false || v === 'case_closed');
      expect((await p1.store.getCase(caseId))?.status).toBe('verified');
    }
  });

  it('a replacement whose audit row cannot be written leaves the earlier capture readable and no new row', async () => {
    const caseId = await newCase('sub-audit');
    expect((await storeCapture(unit(p1, caseId), { kind: 'document', ciphertext: 'D1' })).ok).toBe(true);
    const failing = Object.create(p1.audit) as KycAuditLog;
    failing.on = (q) => {
      const inner = p1.audit.on(q);
      inner.record = async () => {
        throw new Error('audit unavailable');
      };
      return inner;
    };
    await expect(storeCapture({ ...unit(p1, caseId), audit: failing }, { kind: 'document', ciphertext: 'D2' })).rejects.toThrow('audit unavailable');
    await expect(storeCapture({ ...unit(p1, caseId), audit: undefined }, { kind: 'document', ciphertext: 'D2' })).rejects.toThrow(/audit log is required/);
    expect(await readable(caseId)).toEqual(['D1']);
    expect(await p1.store.listEvidence(caseId)).toHaveLength(1);
    expect((await storeCapture(unit(p2, caseId), { kind: 'document', ciphertext: 'D2' })).ok).toBe(true);
    expect(await readable(caseId)).toEqual(['D2']);
  });
});
