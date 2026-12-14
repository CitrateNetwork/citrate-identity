/**
 * Read-only check of the KYC audit chain (`kyc_audit`): recompute every row's hash from the
 * oldest row forward and report whether the chain holds.
 *
 * For an operator, before and after anything that appends many rows (a deploy, the person
 * backfill): the two outputs are compared. `breaks` is the number of rows where the chain does
 * not hold; it must not grow between the two runs.
 *
 * Usage (inside the identity container):
 *   node dist/kyc-audit-verify.js
 * Output: one JSON line `{ ok, count, breaks }` (and `brokenAt`, the id of the first such row:
 * an audit row id, not a case or a member). Exit code 0 when the chain holds, 3 when it does
 * not, 1 on an error. The whole check runs in a READ ONLY transaction and writes nothing.
 */

import { pathToFileURL } from 'node:url';

import { KycAuditLog, type PgLike } from './kyc-audit-pg.js';

export interface ChainReport {
  ok: boolean;
  count: number;
  breaks: number;
  brokenAt?: string;
}

/** Verify the chain inside a READ ONLY transaction on its own session (when the pool has sessions). */
export async function verifyAuditChainReadOnly(
  pool: PgLike & { connect?: () => Promise<PgLike & { release(): void }> },
): Promise<ChainReport> {
  const client = pool.connect ? await pool.connect() : undefined;
  const q: PgLike = client ?? pool;
  try {
    if (client) await q.query('BEGIN READ ONLY');
    const v = await new KycAuditLog(q).verifyChain();
    return { ok: v.ok, count: v.count, breaks: v.breaks, ...(v.brokenAt ? { brokenAt: v.brokenAt } : {}) };
  } finally {
    if (client) {
      await q.query('ROLLBACK').catch(() => undefined);
      client.release();
    }
  }
}

async function main(): Promise<number> {
  const db = process.env.DATABASE_URL?.trim();
  if (!db) throw new Error('DATABASE_URL is unset');
  const { Pool } = await import('pg');
  const pool = new Pool({ connectionString: db, max: 1 });
  try {
    const report = await verifyAuditChainReadOnly(pool);
    // eslint-disable-next-line no-console
    console.log(JSON.stringify(report));
    return report.ok ? 0 : 3;
  } finally {
    await pool.end();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().then(
    (code) => process.exit(code),
    (e: unknown) => {
      // eslint-disable-next-line no-console
      console.error(`[kyc-audit-verify] ${(e as Error).message}`);
      process.exit(1);
    },
  );
}
