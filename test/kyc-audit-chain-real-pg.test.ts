/**
 * The audit chain and the case lock against a REAL Postgres (opt-in: set TEST_DATABASE_URL to a
 * scratch database; this file drops and recreates the KYC tables in it).
 *
 * The in-memory database has one shared session and ignores row locks, so it cannot show what
 * separate connections do. Here every "process" holds three connection pools of its own (the
 * case store, the audit log and the one-person index each have one, as the server builds them),
 * and nothing but the database orders their writes:
 *   - audit appends from any number of pools and processes form ONE chain: every row follows
 *     the row before it, also while a backfill and the console write at the same time;
 *   - an append made in a transaction that is rolled back leaves no row and no gap;
 *   - a case-bound unit waits a bounded time for the case row, then gives up having written
 *     nothing, and units of other cases are not held up by it.
 *
 * Run: TEST_DATABASE_URL=postgres://postgres:x@127.0.0.1:55432/postgres npx vitest run test/kyc-audit-chain-real-pg.test.ts
 * (files that use the scratch database share its tables: run them with --no-file-parallelism)
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { KycCaseStore, captureEvidenceIds, CaseBusyError, type PgLike } from '../src/kyc-cases-pg.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, openBytes, sealBytes, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import { adjudicateCase, bindVerifiedCaseToPerson, type AdjudicationOnePerson } from '../src/admin-kyc-actions.js';
import { DedupGate, DedupIndex, type DedupKeySource } from '../src/kyc-dedup.js';
import { documentReaderOf, type DocumentReading } from '../src/kyc-person-link.js';
import { verifyAuditChainReadOnly } from '../src/kyc-audit-verify.js';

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
  'kyc_audit_lock',
  'kyc_dedup_persons',
  'kyc_dedup_tags',
  'kyc_dedup_case_links',
  'kyc_dedup_issuers',
  'kyc_dedup_sbt_tags',
];
/** Short limits so a held lock is reported quickly in these tests. */
const LIMITS = { lockTimeoutMs: 700, statementTimeoutMs: 5_000, queueTimeoutMs: 5_000 };

type Pool = PgLike & { connect(): Promise<PgLike & { release(): void }>; end(): Promise<void> };

describe.skipIf(!URL)('the audit chain and the case lock on real Postgres', () => {
  const master = randomBytes(32);
  const reads = new Map<string, DocumentReading>();
  const analyzer = {
    async analyze({ docImage }: { docImage: Buffer }) {
      const extracted = reads.get(docImage.toString('utf8'));
      return extracted ? { authentic: true, extracted } : { authentic: false };
    },
  };
  const pools: Pool[] = [];

  /** One "process" in the server's shape: its own pool for the store, the audit log and the index. */
  async function processOverDb() {
    const { Pool } = await import('pg');
    const mkPool = () => {
      const p = new Pool({ connectionString: URL, max: 8 }) as unknown as Pool;
      pools.push(p);
      return p;
    };
    const storePool = mkPool();
    const auditPool = mkPool();
    const store = new KycCaseStore(storePool, LIMITS);
    const audit = new KycAuditLog(auditPool);
    const index = new DedupIndex(mkPool());
    const gate = new DedupGate({ index, keySource });
    const getDek = async (id: string) => {
      const c = await store.getCase(id);
      return c ? unwrapDek(c.wrappedDek, master) : null;
    };
    const onePerson = (): AdjudicationOnePerson => ({ gate, required: true, readDocument: documentReaderOf({ store, getDek, analyzer, openBytes }) });
    return {
      storePool,
      auditPool,
      store,
      audit,
      index,
      gate,
      approve: (caseId: string, actor: string) =>
        adjudicateCase(store, audit, { actor, caseId, decision: 'verified', reason: 'manual review', webhookSecret: 'wh', onePerson: onePerson() }),
      backfill: (caseId: string) => bindVerifiedCaseToPerson(store, audit, { actor: 'admin-operator', caseId, onePerson: onePerson() }),
    };
  }
  type Proc = Awaited<ReturnType<typeof processOverDb>>;
  let p1: Proc;
  let p2: Proc;

  beforeAll(async () => {
    p1 = await processOverDb();
    for (const t of TABLES) await p1.storePool.query(`DROP TABLE IF EXISTS ${t}`);
    await p1.store.ensureSchema();
    await p1.audit.ensureSchema();
    await p1.index.ensureSchema();
    p2 = await processOverDb();
    await p2.audit.ensureSchema(); // a second start: the lock row is not duplicated
  });
  afterAll(async () => {
    for (const p of pools) await p.end();
  });
  beforeEach(async () => {
    for (const t of TABLES) if (t !== 'kyc_audit_lock') await p1.storePool.query(`DELETE FROM ${t}`);
    reads.clear();
  });

  let n = 0;
  /** A case the engine decided: waiting for review with a passing face match, or already verified. */
  async function mk(sub: string, status: 'pending' | 'verified'): Promise<string> {
    const s = p1.store;
    const dek = newDek();
    const c = await s.createCase(sub, wrapDek(dek, master));
    await s.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name: 'x', dob: '1970-01-01' }), dek));
    const doc = await s.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from(c.caseId), dek) });
    const t = Date.now();
    if (status === 'verified') {
      await s.setDecision(c.caseId, { decision: 'verified', screeningResult: 'clear', verifiedAt: t, expiresAt: t + 365 * 864e5, retentionUntil: t + 365 * 864e5 });
    } else {
      await s.setDecision(c.caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: t + 864e5 });
    }
    await s.setAdultCheck(c.caseId, 'adult', t);
    await s.setDecisionEvidence(c.caseId, { evidenceIds: captureEvidenceIds(await s.listEvidence(c.caseId)), documentId: doc.evidenceId, faceMatch: 'pass' }, t);
    n++;
    reads.set(c.caseId, { name: `Chain Sample${n}`, dob: '1988-08-08', docNumber: `CC${n}00000`, issuingCountry: 'FRA' });
    return c.caseId;
  }
  const links = async () => Number((await p1.storePool.query('SELECT count(*)::int AS n FROM kyc_dedup_case_links')).rows[0].n);
  const auditCount = async () => Number((await p1.storePool.query('SELECT count(*)::int AS n FROM kyc_audit')).rows[0].n);

  it('the lock row exists exactly once after two starts', async () => {
    expect(Number((await p1.storePool.query('SELECT count(*)::int AS n FROM kyc_audit_lock')).rows[0].n)).toBe(1);
  });

  it('appends from four pools in two processes at once form one chain', async () => {
    const { Pool } = await import('pg');
    const extra = [new Pool({ connectionString: URL, max: 8 }), new Pool({ connectionString: URL, max: 8 })] as unknown as Pool[];
    pools.push(...extra);
    const logs = [p1.audit, p2.audit, new KycAuditLog(extra[0]), new KycAuditLog(extra[1])];
    const perLog = 30;
    await Promise.all(logs.flatMap((log, i) => Array.from({ length: perLog }, (_, k) => log.record({ actor: `writer-${i}`, action: 'case.view', caseId: `c-${i}-${k}` }))));
    const v = await p1.audit.verifyChain();
    expect(v).toEqual({ ok: true, count: logs.length * perLog, breaks: 0 });
    // Every row is later than the one before it, and no two rows share a predecessor.
    const rows = (await p1.storePool.query('SELECT at, prev_hash FROM kyc_audit ORDER BY at ASC, audit_id ASC')).rows as { at: string; prev_hash: string }[];
    for (let i = 1; i < rows.length; i++) expect(Number(rows[i].at)).toBeGreaterThan(Number(rows[i - 1].at));
    expect(new Set(rows.map((r) => r.prev_hash)).size).toBe(rows.length);
    expect(await verifyAuditChainReadOnly(p2.auditPool as never)).toEqual({ ok: true, count: logs.length * perLog, breaks: 0 });
  });

  it('a backfill in one process while the console is used in another: one chain, every bind in place', async () => {
    const rounds = 6;
    for (let i = 0; i < rounds; i++) {
      for (const t of TABLES) if (t !== 'kyc_audit_lock') await p1.storePool.query(`DELETE FROM ${t}`);
      const verified: string[] = [];
      const pending: string[] = [];
      for (let k = 0; k < 6; k++) verified.push(await mk(`sub-bf-${i}-${k}`, 'verified'));
      for (let k = 0; k < 6; k++) pending.push(await mk(`sub-ui-${i}-${k}`, 'pending'));
      const [bf, ui] = await Promise.all([
        (async () => {
          const out = [];
          for (const id of verified) out.push(await p2.backfill(id)); // the tool: one case after another
          return out;
        })(),
        (async () => {
          const out = [];
          for (const id of pending) {
            await p1.audit.record({ actor: 'admin-1', action: 'case.view', caseId: id });
            out.push(await p1.approve(id, 'admin-1'));
          }
          return out;
        })(),
      ]);
      expect(bf.every((r) => r.ok)).toBe(true);
      expect(ui.every((r) => r.ok)).toBe(true);
      expect(await links()).toBe(12);
      const v = await p1.audit.verifyChain();
      expect(v).toEqual({ ok: true, count: 18, breaks: 0 });
    }
  }, 180_000);

  it('concurrent approvals and reads in ONE process: one chain', async () => {
    const rounds = 6;
    for (let i = 0; i < rounds; i++) {
      for (const t of TABLES) if (t !== 'kyc_audit_lock') await p1.storePool.query(`DELETE FROM ${t}`);
      const ids: string[] = [];
      for (let k = 0; k < 8; k++) ids.push(await mk(`sub-one-${i}-${k}`, 'pending'));
      const res = await Promise.all(
        ids.map((id, k) => Promise.all([p1.approve(id, `admin-${(k % 2) + 1}`), p1.audit.record({ actor: 'admin-2', action: 'case.view', caseId: id })])),
      );
      expect(res.every(([r]) => r.ok)).toBe(true);
      expect(await p1.audit.verifyChain()).toEqual({ ok: true, count: 16, breaks: 0 });
    }
  }, 180_000);

  it('an append in a transaction that rolls back leaves no row, and later appends still chain', async () => {
    const id = await mk('sub-rollback', 'pending');
    await p1.audit.record({ actor: 'a', action: 'seed' });
    const waited = p1.store
      .withCaseLock(id, async (q) => {
        await p1.audit.on(q).record({ actor: 'admin-1', action: 'case.adjudicate', caseId: id, detail: { decision: 'verified' } });
        // While this transaction is open, an append from another process waits for it.
        const other = p2.audit.record({ actor: 'admin-2', action: 'case.view', caseId: id });
        await new Promise((r) => setTimeout(r, 150));
        return { commit: false, value: other };
      })
      .then((other) => other);
    await waited;
    await p1.audit.record({ actor: 'a', action: 'after' });
    const v = await p1.audit.verifyChain();
    expect(v).toEqual({ ok: true, count: 3, breaks: 0 });
    const actions = (await p1.audit.list({ limit: 10 })).map((r) => r.action).sort();
    expect(actions).toEqual(['after', 'case.view', 'seed']);
  });

  it('a held case row: the unit gives up in bounded time with nothing written; another case is not held up', async () => {
    const held = await mk('sub-held', 'pending');
    const free = await mk('sub-free', 'pending');
    const holder = await p2.storePool.connect();
    await holder.query('BEGIN');
    await holder.query('SELECT 1 FROM kyc_cases WHERE case_id = $1 FOR UPDATE', [held]);
    try {
      const t0 = Date.now();
      const blocked = p1.approve(held, 'admin-1');
      const other = await p1.approve(free, 'admin-1'); // completes while the first is still waiting
      expect(other.ok).toBe(true);
      const r = await blocked;
      const waitedMs = Date.now() - t0;
      expect(r).toEqual({ ok: false, error: 'case_busy_try_again' });
      expect(waitedMs).toBeLessThan(15_000);
      // The store reports the same condition as an error a caller can recognise.
      await expect(p1.store.withCaseLock(held, async () => ({ commit: true, value: 1 }))).rejects.toBeInstanceOf(CaseBusyError);
    } finally {
      await holder.query('ROLLBACK');
      holder.release();
    }
    expect((await p1.store.getCase(held))?.status).toBe('pending');
    expect(await links()).toBe(1);
    // Once the row is free the same approval goes through.
    expect((await p1.approve(held, 'admin-1')).ok).toBe(true);
    expect(await links()).toBe(2);
    expect((await p1.audit.verifyChain()).ok).toBe(true);
    expect(await auditCount()).toBe(2);
  }, 60_000);

  it('units of one case in one process run one after the other; a unit that waits too long is refused', async () => {
    const id = await mk('sub-queue', 'pending');
    const order: string[] = [];
    const slow = p1.store.withCaseLock(id, async () => {
      order.push('a-start');
      await new Promise((r) => setTimeout(r, 300));
      order.push('a-end');
      return { commit: true, value: 'a' };
    });
    const next = p1.store.withCaseLock(id, async () => {
      order.push('b-start');
      return { commit: true, value: 'b' };
    });
    expect(await Promise.all([slow, next])).toEqual(['a', 'b']);
    expect(order).toEqual(['a-start', 'a-end', 'b-start']);

    const impatient = new KycCaseStore(p1.storePool, { ...LIMITS, queueTimeoutMs: 100 });
    const long = impatient.withCaseLock(id, async () => {
      await new Promise((r) => setTimeout(r, 600));
      return { commit: true, value: 'long' };
    });
    await expect(impatient.withCaseLock(id, async () => ({ commit: true, value: 'never' }))).rejects.toBeInstanceOf(CaseBusyError);
    expect(await long).toBe('long');
  });
});
