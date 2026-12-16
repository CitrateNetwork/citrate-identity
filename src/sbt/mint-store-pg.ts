/**
 * Durable state of attestor-path SBT mints: one row per deduplicated person (idempotency: one
 * SBT per person tag), with a lease so two service instances never submit for one person at
 * once. Stores opaque ids, the member's public PQAccount address, hashes and status. No PII and
 * no person tag (the tag lives with the dedup index, kyc_dedup_sbt_tags).
 */
import type { Address, Hex } from 'viem';
import { serializeSchema } from '../pg-schema.js';

export interface PgLike {
  query(text: string, params?: unknown[]): Promise<{ rows: unknown[] }>;
}

export type MintStatus = 'pending' | 'submitted' | 'minted' | 'refused';

export interface MintRow {
  personId: string;
  sub: string;
  account: Address;
  status: MintStatus;
  attempts: number;
  nextAttemptAt: number;
  leaseUntil: number;
  userOpHash?: Hex;
  submittedAt?: number;
  txHash?: Hex;
  tokenId?: bigint;
  reason?: string;
  createdAt: number;
  updatedAt: number;
}

export interface MintStore {
  get(personId: string): Promise<MintRow | null>;
  getBySub(sub: string): Promise<MintRow | null>;
  /** Inserts a pending row unless the person, the sub or the account already has one; returns what holds. */
  insertIfAbsent(row: Pick<MintRow, 'personId' | 'sub' | 'account'>, now: number): Promise<MintRow | null>;
  /** Takes the lease when the row is due (pending/submitted, lease free, next attempt reached). */
  lease(personId: string, now: number, leaseMs: number): Promise<MintRow | null>;
  update(personId: string, patch: Partial<Omit<MintRow, 'personId' | 'sub' | 'account' | 'createdAt'>>, now: number): Promise<void>;
  /** Records one sent UserOp (the hourly budget counts sends, not persons). */
  recordSubmission(userOpHash: Hex, personId: string, at: number): Promise<void>;
  /** UserOps sent since `since` (all persons): the local hourly mint budget. */
  countSubmittedSince(since: number): Promise<number>;
  /** UserOps ever sent for one person. */
  countSubmissionsFor(personId: string): Promise<number>;
  /** Persons due for processing. */
  due(now: number, limit: number): Promise<string[]>;
}

const SCHEMA = `CREATE TABLE IF NOT EXISTS sbt_attestor_mints (
  person_id       text PRIMARY KEY,
  sub             text NOT NULL UNIQUE,
  account         text NOT NULL UNIQUE,
  status          text NOT NULL,
  attempts        integer NOT NULL,
  next_attempt_at bigint NOT NULL,
  lease_until     bigint NOT NULL,
  user_op_hash    text,
  submitted_at    bigint,
  tx_hash         text,
  token_id        text,
  reason          text,
  created_at      bigint NOT NULL,
  updated_at      bigint NOT NULL
)`;

const SUBMISSIONS = `CREATE TABLE IF NOT EXISTS sbt_attestor_submissions (
  user_op_hash text PRIMARY KEY,
  person_id    text NOT NULL,
  submitted_at bigint NOT NULL
)`;

const COLS =
  'person_id, sub, account, status, attempts, next_attempt_at, lease_until, user_op_hash, submitted_at, tx_hash, token_id, reason, created_at, updated_at';

const COLUMN: Record<string, string> = {
  status: 'status',
  attempts: 'attempts',
  nextAttemptAt: 'next_attempt_at',
  leaseUntil: 'lease_until',
  userOpHash: 'user_op_hash',
  submittedAt: 'submitted_at',
  txHash: 'tx_hash',
  tokenId: 'token_id',
  reason: 'reason',
};

function toRow(r: Record<string, unknown>): MintRow {
  const opt = <T>(v: unknown, f: (x: unknown) => T): T | undefined => (v === null || v === undefined ? undefined : f(v));
  return {
    personId: String(r.person_id),
    sub: String(r.sub),
    account: String(r.account) as Address,
    status: String(r.status) as MintStatus,
    attempts: Number(r.attempts),
    nextAttemptAt: Number(r.next_attempt_at),
    leaseUntil: Number(r.lease_until),
    userOpHash: opt(r.user_op_hash, (x) => String(x) as Hex),
    submittedAt: opt(r.submitted_at, Number),
    txHash: opt(r.tx_hash, (x) => String(x) as Hex),
    tokenId: opt(r.token_id, (x) => BigInt(String(x))),
    reason: opt(r.reason, String),
    createdAt: Number(r.created_at),
    updatedAt: Number(r.updated_at),
  };
}

export class PgMintStore implements MintStore {
  constructor(private readonly pool: PgLike) {}

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      await this.pool.query(SCHEMA);
      await this.pool.query(SUBMISSIONS);
    });
  }

  async recordSubmission(userOpHash: Hex, personId: string, at: number): Promise<void> {
    await this.pool.query(
      'INSERT INTO sbt_attestor_submissions (user_op_hash, person_id, submitted_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING',
      [userOpHash.toLowerCase(), personId, at],
    );
  }

  private async one(sql: string, params: unknown[]): Promise<MintRow | null> {
    const r = await this.pool.query(sql, params);
    const row = r.rows[0] as Record<string, unknown> | undefined;
    return row ? toRow(row) : null;
  }

  get(personId: string) {
    return this.one(`SELECT ${COLS} FROM sbt_attestor_mints WHERE person_id = $1`, [personId]);
  }

  getBySub(sub: string) {
    return this.one(`SELECT ${COLS} FROM sbt_attestor_mints WHERE sub = $1`, [sub]);
  }

  async insertIfAbsent(row: Pick<MintRow, 'personId' | 'sub' | 'account'>, now: number): Promise<MintRow | null> {
    await this.pool.query(
      `INSERT INTO sbt_attestor_mints (person_id, sub, account, status, attempts, next_attempt_at, lease_until, created_at, updated_at)
       VALUES ($1, $2, $3, 'pending', 0, $4, 0, $4, $4) ON CONFLICT DO NOTHING`,
      [row.personId, row.sub, row.account.toLowerCase(), now],
    );
    return this.get(row.personId);
  }

  async lease(personId: string, now: number, leaseMs: number): Promise<MintRow | null> {
    return this.one(
      `UPDATE sbt_attestor_mints SET lease_until = $3, updated_at = $2
       WHERE person_id = $1 AND status IN ('pending', 'submitted') AND lease_until <= $2 AND next_attempt_at <= $2
       RETURNING ${COLS}`,
      [personId, now, now + leaseMs],
    );
  }

  async update(personId: string, patch: Partial<Omit<MintRow, 'personId' | 'sub' | 'account' | 'createdAt'>>, now: number): Promise<void> {
    const sets: string[] = [];
    const params: unknown[] = [personId];
    for (const [k, v] of Object.entries(patch)) {
      const col = COLUMN[k];
      if (!col) continue;
      params.push(v === undefined ? null : typeof v === 'bigint' ? v.toString() : v);
      sets.push(`${col} = $${params.length}`);
    }
    params.push(now);
    sets.push(`updated_at = $${params.length}`);
    await this.pool.query(`UPDATE sbt_attestor_mints SET ${sets.join(', ')} WHERE person_id = $1`, params);
  }

  async countSubmittedSince(since: number): Promise<number> {
    const r = await this.pool.query('SELECT COUNT(*) AS n FROM sbt_attestor_submissions WHERE submitted_at >= $1', [since]);
    return Number((r.rows[0] as { n?: unknown } | undefined)?.n ?? 0);
  }

  async countSubmissionsFor(personId: string): Promise<number> {
    const r = await this.pool.query('SELECT COUNT(*) AS n FROM sbt_attestor_submissions WHERE person_id = $1', [personId]);
    return Number((r.rows[0] as { n?: unknown } | undefined)?.n ?? 0);
  }

  async due(now: number, limit: number): Promise<string[]> {
    const r = await this.pool.query(
      `SELECT person_id FROM sbt_attestor_mints
       WHERE status IN ('pending', 'submitted') AND lease_until <= $1 AND next_attempt_at <= $1
       ORDER BY next_attempt_at LIMIT ${Math.max(1, Math.min(1000, Math.floor(limit)))}`,
      [now],
    );
    return (r.rows as { person_id: string }[]).map((x) => String(x.person_id));
  }
}
