import { describe, expect, it } from 'vitest';
import { newDb } from 'pg-mem';

import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { PgPqEscrowStore } from '../src/kyc-pq-escrow.js';

/**
 * L9-WP17 (before KYC_PQ_ESCROW can go on): deleting a case, or the retention purge, also
 * deletes its post-quantum escrow row, in the SAME transaction as the case row. A legal-hold
 * tombstone keeps both (the record is retained).
 */
const DAY = 864e5;

function db() {
  const mem = newDb();
  const pg = mem.adapters.createPg();
  return { pool: new pg.Pool() };
}

async function setup() {
  const { pool } = db();
  const store = new KycCaseStore(pool);
  await store.ensureSchema();
  const escrow = new PgPqEscrowStore(pool);
  await escrow.ensureSchema();
  return { pool, store, escrow };
}

describe('KYC escrow rows follow their case (L9-WP17)', () => {
  it('the case store creates the escrow table itself, so deletes work with escrow off', async () => {
    const { pool } = db();
    const store = new KycCaseStore(pool);
    await store.ensureSchema();
    const c = await store.createCase('u0', 'w');
    expect(await store.deleteCase(c.caseId)).toBe('deleted');
  });

  it('deleteCase removes the escrow row', async () => {
    const { store, escrow } = await setup();
    const c = await store.createCase('u1', 'wrapped');
    await escrow.put(c.caseId, 'sealed', 'fp', 1);
    expect(await store.deleteCase(c.caseId)).toBe('deleted');
    expect(await escrow.get(c.caseId)).toBeUndefined();
  });

  it('a legal-hold tombstone keeps the escrow row with the retained record', async () => {
    const { store, escrow } = await setup();
    const c = await store.createCase('u2', 'wrapped');
    await escrow.put(c.caseId, 'sealed', 'fp', 1);
    await store.setLegalHold(c.caseId, true);
    expect(await store.deleteCase(c.caseId)).toBe('tombstoned');
    expect(await escrow.get(c.caseId)).toBeDefined();
  });

  it('the retention purge removes the escrow rows of the purged cases only', async () => {
    const { store, escrow } = await setup();
    const now = Date.now();
    const due = await store.createCase('u3', 'w');
    const kept = await store.createCase('u4', 'w');
    await escrow.put(due.caseId, 'a', 'fp', 1);
    await escrow.put(kept.caseId, 'b', 'fp', 1);
    await store.setDecision(due.caseId, { decision: 'rejected', retentionUntil: now - DAY });
    const n = await store.purgeExpiredCases(now);
    expect(n).toBe(1);
    expect(await escrow.get(due.caseId)).toBeUndefined();
    expect(await escrow.get(kept.caseId)).toBeDefined();
  });

  it('one transaction: the case and its escrow row are deleted between BEGIN and COMMIT on one connection, and a failure rolls back', async () => {
    // pg-mem does not implement ROLLBACK, so this checks the statements the store sends on the
    // dedicated connection; kyc-escrow-delete-real-pg.test.ts proves the rollback on Postgres.
    const { pool, store, escrow } = await setup();
    const c = await store.createCase('u5', 'wrapped');
    await escrow.put(c.caseId, 'sealed', 'fp', 1);
    const seen: string[] = [];
    let released: unknown = 'not released';
    const realConnect = pool.connect.bind(pool);
    (pool as unknown as { connect: () => Promise<unknown> }).connect = async () => {
      const client = (await realConnect()) as {
        query: (t: string, v?: unknown[]) => Promise<unknown>;
        release: (e?: unknown) => void;
      };
      const q = client.query.bind(client);
      const rel = client.release.bind(client);
      client.query = async (t: string, v?: unknown[]) => {
        seen.push(t.replace(/\s+/g, ' ').trim().split(' WHERE')[0]!);
        if (/DELETE FROM kyc_cases/.test(t)) throw new Error('disk full');
        return q(t, v);
      };
      client.release = (e?: unknown) => {
        released = e;
        rel();
      };
      return client;
    };
    await expect(store.deleteCase(c.caseId)).rejects.toThrow('disk full');
    expect(seen).toEqual([
      'BEGIN',
      'DELETE FROM kyc_adult_checks',
      'DELETE FROM kyc_evidence',
      'DELETE FROM kyc_pq_escrow',
      'DELETE FROM kyc_cases',
      'ROLLBACK',
    ]);
    expect(released).toBeUndefined();
  });
});
