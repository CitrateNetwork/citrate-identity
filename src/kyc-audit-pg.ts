/**
 * VERI immutable, tamper-evident KYC audit log (VERI-S4-WP5).
 *
 * Every admin action and every access to KYC PII writes one append-only row here.
 * Rows are **hash-chained** (`hash = SHA256(prev_hash || canonical(entry))`), so
 * altering or deleting any historical row breaks the chain from that point on —
 * `verifyChain()` detects it. This is the Rule-3 "audits are immutable" guarantee
 * and the accountability half of the NIST 800-171 mapping (S0 threat model).
 *
 * The log stores only NON-PII metadata: actor (admin sub), action, case id, and a
 * JSON detail blob the caller MUST keep PII-free (e.g. a reason string, a decision,
 * counts). It never holds identity fields or biometrics.
 *
 * pg-mem-safe schema (information_schema probe, like the other stores).
 *
 * Appends are serialised by the DATABASE, for any number of pools and processes: every append
 * takes the row lock of the single `kyc_audit_lock` row, then reads the tail and inserts, inside
 * one transaction. The lock is held until that transaction ends, so the next append (from this
 * process or any other) reads the committed tail. An append made inside a caller's transaction
 * (`on(q)`) holds the lock until the caller commits or rolls back; one made on its own runs in
 * its own short transaction. Each new row's time is later than the row before it, so the order
 * of the chain never depends on which process wrote a row.
 */

import { createHash } from 'node:crypto';
import type { Pool, QueryResult } from 'pg';
import { pgPoolOptions, serializeSchema } from './pg-schema.js';

export interface PgLike {
  query(text: string, params?: unknown[]): Promise<QueryResult>;
  end?(): Promise<void>;
}

export interface AuditEntry {
  /** Admin OIDC sub, or 'system' for engine/job actions. */
  actor: string;
  /** Dotted action, e.g. 'case.view' | 'case.adjudicate' | 'unlock.decrypt' | 'user.delete' | 'dsar.export'. */
  action: string;
  caseId?: string;
  /** PII-FREE structured metadata (reason, decision, counts…). */
  detail?: Record<string, unknown>;
}

export interface AuditRow extends AuditEntry {
  auditId: string;
  prevHash: string;
  hash: string;
  at: number;
}

const GENESIS = 'veri-audit-genesis';

const CREATE_SQL = `
CREATE TABLE IF NOT EXISTS kyc_audit (
  audit_id  text   PRIMARY KEY,
  case_id   text,
  actor     text   NOT NULL,
  action    text   NOT NULL,
  detail    text,
  prev_hash text   NOT NULL,
  hash      text   NOT NULL,
  at        bigint NOT NULL
)`;
const EXISTS_SQL = `SELECT 1 FROM information_schema.tables WHERE table_name = 'kyc_audit' LIMIT 1`;

/** One row, never changed: its row lock is the append lock of the chain. */
const CREATE_LOCK_SQL = `
CREATE TABLE IF NOT EXISTS kyc_audit_lock (
  id integer PRIMARY KEY
)`;
const LOCK_EXISTS_SQL = `SELECT 1 FROM information_schema.tables WHERE table_name = 'kyc_audit_lock' LIMIT 1`;

/** Longest wait for the append lock on the log's own transaction (milliseconds). */
const APPEND_LOCK_TIMEOUT_MS = 10_000;

type Releasable = PgLike & { release(destroy?: boolean): void };
/** True for a connection pool (`pg.Pool`): it hands out sessions; it is not one itself. */
function isPool(p: PgLike): p is PgLike & { connect(): Promise<Releasable> } {
  const o = p as { connect?: unknown; release?: unknown };
  return typeof o.connect === 'function' && typeof o.release !== 'function' && 'totalCount' in (p as object);
}

/** Appends of this process on one connection or pool, one at a time (bounds the sessions an append burst takes). */
const appendTails = new WeakMap<object, Promise<unknown>>();
function oneAtATime<T>(key: object, fn: () => Promise<T>): Promise<T> {
  const prev = appendTails.get(key) ?? Promise.resolve();
  const run = prev.then(fn, fn);
  appendTails.set(
    key,
    run.catch(() => undefined),
  );
  return run;
}

/** Canonical string hashed into the chain. Order + fields are fixed. */
function digest(prevHash: string, e: { actor: string; action: string; caseId?: string; detail?: unknown; at: number }): string {
  const canonical = JSON.stringify({
    prevHash,
    actor: e.actor,
    action: e.action,
    caseId: e.caseId ?? null,
    detail: e.detail ?? null,
    at: e.at,
  });
  return createHash('sha256').update(canonical).digest('hex');
}

let counter = 0;
/**
 * Fixed-width counter (36^4 > 1e6): rows written in the same millisecond sort by id in the
 * order they were written, so the chain tail and the chain walk agree on which row is last.
 */
function auditId(at: number): string {
  counter = (counter + 1) % 1e6;
  return `aud_${at.toString(36)}_${counter.toString(36).padStart(4, '0')}`;
}

export class KycAuditLog {
  /**
   * @param inTransaction the connection is a session inside a caller's transaction (`on(q)`):
   *   an append joins that transaction and holds the append lock until it ends.
   */
  constructor(
    private readonly pool: PgLike,
    private readonly inTransaction = false,
  ) {}

  static async connect(databaseUrl: string): Promise<KycAuditLog> {
    const { Pool } = await import('pg');
    const pool: Pool = new Pool(pgPoolOptions(databaseUrl));
    const log = new KycAuditLog(pool);
    await log.ensureSchema();
    return log;
  }

  /** This log over the session of a caller's transaction, so a row is written in that transaction. */
  on(q: PgLike): KycAuditLog {
    return new KycAuditLog(q, true);
  }

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      if ((await this.pool.query(EXISTS_SQL)).rows.length === 0) {
        await this.pool.query(CREATE_SQL);
      }
      if ((await this.pool.query(LOCK_EXISTS_SQL)).rows.length === 0) {
        await this.pool.query(CREATE_LOCK_SQL);
      }
      try {
        await this.pool.query('INSERT INTO kyc_audit_lock (id) SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM kyc_audit_lock WHERE id = 1)');
      } catch (e) {
        // Another process inserted the row at the same moment: it exists, which is all that is needed.
        if ((await this.pool.query('SELECT 1 FROM kyc_audit_lock WHERE id = 1')).rows.length === 0) throw e;
      }
    });
  }

  /**
   * Take the append lock, read the tail, insert. `q` is a session; the lock is held until its
   * transaction ends. Refuses (throws) when the lock row is missing: an append is never made
   * without the lock.
   */
  private async appendOn(q: PgLike, entry: AuditEntry, at: number | undefined): Promise<AuditRow> {
    const lock = await q.query('SELECT id FROM kyc_audit_lock WHERE id = 1 FOR UPDATE');
    if (lock.rows.length === 0) throw new Error('kyc-audit: the append lock row is missing (run ensureSchema); refusing to append');
    const res = await q.query('SELECT hash, at FROM kyc_audit ORDER BY at DESC, audit_id DESC LIMIT 1');
    const tail = res.rows[0] as { hash?: unknown; at?: unknown } | undefined;
    const prevHash = tail?.hash ? String(tail.hash) : GENESIS;
    // Later than the row before it, whatever clock or time the caller has.
    const tailAt = tail ? Number(tail.at) : undefined;
    const wanted = at ?? Date.now();
    const rowAt = tailAt !== undefined && Number.isFinite(tailAt) && wanted <= tailAt ? tailAt + 1 : wanted;
    const hash = digest(prevHash, { ...entry, at: rowAt });
    const id = auditId(rowAt);
    await q.query(
      `INSERT INTO kyc_audit (audit_id, case_id, actor, action, detail, prev_hash, hash, at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [id, entry.caseId ?? null, entry.actor, entry.action, entry.detail ? JSON.stringify(entry.detail) : null, prevHash, hash, rowAt],
    );
    return { auditId: id, prevHash, hash, at: rowAt, ...entry };
  }

  /**
   * Append one entry to the chain. Returns the written row. `at` is the time the caller asks
   * for; the row's time is that, or just after the previous row's when that would not be later.
   */
  async record(entry: AuditEntry, at?: number): Promise<AuditRow> {
    const pool = this.pool;
    if (this.inTransaction) return this.appendOn(pool, entry, at);
    return oneAtATime(pool, async () => {
      if (!isPool(pool)) return this.appendOn(pool, entry, at); // a single shared session
      const session = await pool.connect();
      let broken = false;
      try {
        await session.query('BEGIN');
        await session.query(`SET LOCAL lock_timeout = '${APPEND_LOCK_TIMEOUT_MS}ms'`);
        const row = await this.appendOn(session, entry, at);
        await session.query('COMMIT');
        return row;
      } catch (e) {
        try {
          await session.query('ROLLBACK');
        } catch {
          broken = true;
        }
        throw e;
      } finally {
        session.release(broken);
      }
    });
  }

  /** List entries (newest first), optionally filtered by case. */
  async list(opts: { caseId?: string; limit?: number } = {}): Promise<AuditRow[]> {
    const limit = Math.min(Math.max(1, opts.limit ?? 100), 1000);
    const res = opts.caseId
      ? await this.pool.query(`SELECT * FROM kyc_audit WHERE case_id = $1 ORDER BY at DESC, audit_id DESC LIMIT ${limit}`, [opts.caseId])
      : await this.pool.query(`SELECT * FROM kyc_audit ORDER BY at DESC, audit_id DESC LIMIT ${limit}`);
    return (res.rows as Record<string, unknown>[]).map((r) => ({
      auditId: String(r.audit_id),
      caseId: r.case_id ? String(r.case_id) : undefined,
      actor: String(r.actor),
      action: String(r.action),
      detail: r.detail ? (JSON.parse(String(r.detail)) as Record<string, unknown>) : undefined,
      prevHash: String(r.prev_hash),
      hash: String(r.hash),
      at: Number(r.at),
    }));
  }

  /**
   * Recompute the chain from the oldest row forward and confirm every stored hash matches.
   * Read-only. Returns { ok }, the audit_id of the first row where the chain does not hold, and
   * `breaks`, the number of rows where it does not (the walk continues from each such row's
   * stored hash, so two runs can be compared even when an old break exists).
   */
  async verifyChain(): Promise<{ ok: boolean; brokenAt?: string; count: number; breaks: number }> {
    const res = await this.pool.query('SELECT * FROM kyc_audit ORDER BY at ASC, audit_id ASC');
    const rows = res.rows as Record<string, unknown>[];
    let prev = GENESIS;
    let brokenAt: string | undefined;
    let breaks = 0;
    for (const r of rows) {
      const at = Number(r.at);
      const expect = digest(prev, {
        actor: String(r.actor),
        action: String(r.action),
        caseId: r.case_id ? String(r.case_id) : undefined,
        detail: r.detail ? JSON.parse(String(r.detail)) : null,
        at,
      });
      if (String(r.prev_hash) !== prev || String(r.hash) !== expect) {
        breaks++;
        brokenAt ??= String(r.audit_id);
      }
      prev = String(r.hash);
    }
    return { ok: breaks === 0, ...(brokenAt ? { brokenAt } : {}), count: rows.length, breaks };
  }

  async close(): Promise<void> {
    await this.pool.end?.();
  }
}

/** Process-wide audit-log singleton (mirrors the store/provider singletons). */
let liveAuditLog: KycAuditLog | undefined;
export function getKycAuditLog(): KycAuditLog | undefined {
  return liveAuditLog;
}
export function setKycAuditLog(log: KycAuditLog | undefined): void {
  liveAuditLog = log;
}
