/**
 * L9-WP17 against a REAL Postgres (opt-in: set TEST_DATABASE_URL): a case delete that fails part
 * way leaves the case AND its escrow row in place (one transaction), and a successful delete
 * removes both. pg-mem has no ROLLBACK, so this is the proof of atomicity.
 *
 * Run: TEST_DATABASE_URL=postgres://postgres@127.0.0.1:55432/postgres npx vitest run test/kyc-escrow-delete-real-pg.test.ts
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { PgPqEscrowStore } from '../src/kyc-pq-escrow.js';

const URL = process.env.TEST_DATABASE_URL;

describe.skipIf(!URL)('KYC escrow delete is atomic on real Postgres', () => {
  let pool: import('pg').Pool;
  let store: KycCaseStore;
  let escrow: PgPqEscrowStore;

  beforeAll(async () => {
    const { Pool } = await import('pg');
    pool = new Pool({ connectionString: URL, max: 4 });
    for (const t of ['kyc_adult_checks', 'kyc_evidence', 'kyc_pq_escrow', 'kyc_cases', 'kyc_unlock_requests', 'kyc_dsar_requests']) {
      await pool.query(`DROP TABLE IF EXISTS ${t}`);
    }
    store = new KycCaseStore(pool);
    await store.ensureSchema();
    escrow = new PgPqEscrowStore(pool);
    await escrow.ensureSchema();
  });

  afterAll(async () => {
    await pool?.end();
  });

  it('a failure inside the delete rolls back both rows', async () => {
    const c = await store.createCase('real-1', 'wrapped');
    await escrow.put(c.caseId, 'sealed', 'fp', 1);
    // A trigger makes the kyc_cases DELETE fail after the escrow row was deleted.
    await pool.query(`CREATE OR REPLACE FUNCTION kyc_fail_delete() RETURNS trigger AS $$
      BEGIN RAISE EXCEPTION 'disk full'; END $$ LANGUAGE plpgsql`);
    await pool.query(`CREATE TRIGGER kyc_fail_delete BEFORE DELETE ON kyc_cases FOR EACH ROW EXECUTE FUNCTION kyc_fail_delete()`);
    await expect(store.deleteCase(c.caseId)).rejects.toThrow(/disk full/);
    await pool.query(`DROP TRIGGER kyc_fail_delete ON kyc_cases`);
    expect(await escrow.get(c.caseId)).toBeDefined();
    expect(await store.getCase(c.caseId)).toBeDefined();
  });

  it('a successful delete removes both rows', async () => {
    const c = await store.createCase('real-2', 'wrapped');
    await escrow.put(c.caseId, 'sealed', 'fp', 1);
    expect(await store.deleteCase(c.caseId)).toBe('deleted');
    expect(await escrow.get(c.caseId)).toBeUndefined();
    expect(await store.getCase(c.caseId)).toBeUndefined();
  });
});
