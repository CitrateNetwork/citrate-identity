/**
 * Durable state of starter claims: one row per deduplicated person (one claim per verified
 * person, ever), with a lease so two service instances never send for one person at once.
 * Stores opaque ids, the member's public PQAccount address, the amount, hashes and status. No
 * PII.
 *
 * Data source (Rule 7): Postgres tables `faucet_starter_claims` and
 * `faucet_starter_submissions`, written only by `starter-claim.ts`.
 */
import type { Address, Hex } from 'viem';

export interface PgLike {
  query(text: string, params?: unknown[]): Promise<{ rows: unknown[] }>;
}

export type ClaimStatus = 'pending' | 'submitted' | 'sent' | 'refused';

export interface ClaimRow {
  personId: string;
  sub: string;
  account: Address;
  /** The amount this claim pays, fixed when the claim was recorded. */
  amountWei: bigint;
  status: ClaimStatus;
  attempts: number;
  nextAttemptAt: number;
  leaseUntil: number;
  /** When the claim first took a place in the daily count and the lifetime budget. */
  reservedAt?: number;
  submittedAt?: number;
  userOpHash?: Hex;
  txHash?: Hex;
  reason?: string;
  createdAt: number;
  updatedAt: number;
}

export type ClaimPatch = Partial<Omit<ClaimRow, 'personId' | 'sub' | 'account' | 'amountWei' | 'createdAt'>>;

export interface StarterClaimStore {
  get(personId: string): Promise<ClaimRow | null>;
  getBySub(sub: string): Promise<ClaimRow | null>;
  /** Inserts a pending row unless the person, the sub or the account already has one; returns what the person holds. */
  insertIfAbsent(row: Pick<ClaimRow, 'personId' | 'sub' | 'account' | 'amountWei'>, now: number): Promise<ClaimRow | null>;
  /** Takes the lease when the row is due (pending/submitted, lease free, next attempt reached). */
  lease(personId: string, now: number, leaseMs: number): Promise<ClaimRow | null>;
  update(personId: string, patch: ClaimPatch, now: number): Promise<void>;
  /** Records one sent UserOp. */
  recordSubmission(userOpHash: Hex, personId: string, at: number): Promise<void>;
  /** Every distinct UserOp hash ever sent for one person, newest first. */
  submissionsFor(personId: string): Promise<Hex[]>;
  /** How many times an operation was sent for one person (resends of one hash count each time). */
  countSubmissionsFor(personId: string): Promise<number>;
  /** Claims that took a place since `since` (the rolling daily count). */
  countReservedSince(since: number): Promise<number>;
  /** Sum of every reserved claim that may have been paid (all but those known to have reverted). */
  reservedTotalWei(): Promise<bigint>;
  /** Persons due for processing. */
  due(now: number, limit: number): Promise<string[]>;
}

const SCHEMA = `CREATE TABLE IF NOT EXISTS faucet_starter_claims (
  person_id       text PRIMARY KEY,
  sub             text NOT NULL UNIQUE,
  account         text NOT NULL UNIQUE,
  amount_wei      text NOT NULL,
  status          text NOT NULL,
  attempts        integer NOT NULL,
  next_attempt_at bigint NOT NULL,
  lease_until     bigint NOT NULL,
  reserved_at     bigint,
  submitted_at    bigint,
  user_op_hash    text,
  tx_hash         text,
  reason          text,
  created_at      bigint NOT NULL,
  updated_at      bigint NOT NULL
)`;

// One row per send. A resend with unchanged fields has the same UserOp hash (the hash does not
// cover the signature), so the key is the hash with the time of the send.
const SUBMISSIONS = `CREATE TABLE IF NOT EXISTS faucet_starter_submissions (
  send_id      text PRIMARY KEY,
  user_op_hash text NOT NULL,
  person_id    text NOT NULL,
  submitted_at bigint NOT NULL
)`;

const COLS =
  'person_id, sub, account, amount_wei, status, attempts, next_attempt_at, lease_until, reserved_at, submitted_at, user_op_hash, tx_hash, reason, created_at, updated_at';

const COLUMN: Record<string, string> = {
  status: 'status',
  attempts: 'attempts',
  nextAttemptAt: 'next_attempt_at',
  leaseUntil: 'lease_until',
  reservedAt: 'reserved_at',
  submittedAt: 'submitted_at',
  userOpHash: 'user_op_hash',
  txHash: 'tx_hash',
  reason: 'reason',
};

function toRow(r: Record<string, unknown>): ClaimRow {
  const opt = <T>(v: unknown, f: (x: unknown) => T): T | undefined => (v === null || v === undefined ? undefined : f(v));
  return {
    personId: String(r.person_id),
    sub: String(r.sub),
    account: String(r.account) as Address,
    amountWei: BigInt(String(r.amount_wei)),
    status: String(r.status) as ClaimStatus,
    attempts: Number(r.attempts),
    nextAttemptAt: Number(r.next_attempt_at),
    leaseUntil: Number(r.lease_until),
    reservedAt: opt(r.reserved_at, Number),
    submittedAt: opt(r.submitted_at, Number),
    userOpHash: opt(r.user_op_hash, (x) => String(x) as Hex),
    txHash: opt(r.tx_hash, (x) => String(x) as Hex),
    reason: opt(r.reason, String),
    createdAt: Number(r.created_at),
    updatedAt: Number(r.updated_at),
  };
}

export class PgStarterClaimStore implements StarterClaimStore {
  constructor(private readonly pool: PgLike) {}

  async ensureSchema(): Promise<void> {
    await this.pool.query(SCHEMA);
    await this.pool.query(SUBMISSIONS);
  }

  private async one(sql: string, params: unknown[]): Promise<ClaimRow | null> {
    const r = await this.pool.query(sql, params);
    const row = r.rows[0] as Record<string, unknown> | undefined;
    return row ? toRow(row) : null;
  }

  get(personId: string) {
    return this.one(`SELECT ${COLS} FROM faucet_starter_claims WHERE person_id = $1`, [personId]);
  }

  getBySub(sub: string) {
    return this.one(`SELECT ${COLS} FROM faucet_starter_claims WHERE sub = $1`, [sub]);
  }

  async insertIfAbsent(row: Pick<ClaimRow, 'personId' | 'sub' | 'account' | 'amountWei'>, now: number): Promise<ClaimRow | null> {
    await this.pool.query(
      `INSERT INTO faucet_starter_claims (person_id, sub, account, amount_wei, status, attempts, next_attempt_at, lease_until, created_at, updated_at)
       VALUES ($1, $2, $3, $4, 'pending', 0, $5, 0, $5, $5) ON CONFLICT DO NOTHING`,
      [row.personId, row.sub, row.account.toLowerCase(), row.amountWei.toString(), now],
    );
    return this.get(row.personId);
  }

  async lease(personId: string, now: number, leaseMs: number): Promise<ClaimRow | null> {
    return this.one(
      `UPDATE faucet_starter_claims SET lease_until = $3, updated_at = $2
       WHERE person_id = $1 AND status IN ('pending', 'submitted') AND lease_until <= $2 AND next_attempt_at <= $2
       RETURNING ${COLS}`,
      [personId, now, now + leaseMs],
    );
  }

  async update(personId: string, patch: ClaimPatch, now: number): Promise<void> {
    const sets: string[] = [];
    const params: unknown[] = [personId];
    for (const [k, v] of Object.entries(patch)) {
      const col = COLUMN[k];
      if (!col) continue;
      params.push(v === undefined ? null : v);
      sets.push(`${col} = $${params.length}`);
    }
    params.push(now);
    sets.push(`updated_at = $${params.length}`);
    await this.pool.query(`UPDATE faucet_starter_claims SET ${sets.join(', ')} WHERE person_id = $1`, params);
  }

  async recordSubmission(userOpHash: Hex, personId: string, at: number): Promise<void> {
    await this.pool.query(
      'INSERT INTO faucet_starter_submissions (send_id, user_op_hash, person_id, submitted_at) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING',
      [`${userOpHash.toLowerCase()}:${at}`, userOpHash.toLowerCase(), personId, at],
    );
  }

  async submissionsFor(personId: string): Promise<Hex[]> {
    const r = await this.pool.query(
      'SELECT user_op_hash FROM faucet_starter_submissions WHERE person_id = $1 ORDER BY submitted_at DESC',
      [personId],
    );
    return [...new Set((r.rows as { user_op_hash: string }[]).map((x) => String(x.user_op_hash) as Hex))];
  }

  async countSubmissionsFor(personId: string): Promise<number> {
    const r = await this.pool.query('SELECT COUNT(*) AS n FROM faucet_starter_submissions WHERE person_id = $1', [personId]);
    return Number((r.rows[0] as { n?: unknown } | undefined)?.n ?? 0);
  }

  async countReservedSince(since: number): Promise<number> {
    const r = await this.pool.query('SELECT COUNT(*) AS n FROM faucet_starter_claims WHERE reserved_at >= $1', [since]);
    return Number((r.rows[0] as { n?: unknown } | undefined)?.n ?? 0);
  }

  async reservedTotalWei(): Promise<bigint> {
    // Amounts are decimal text (wei does not fit a bigint column safely across drivers); summed here.
    const r = await this.pool.query(
      `SELECT amount_wei FROM faucet_starter_claims
       WHERE reserved_at IS NOT NULL AND NOT (status = 'refused' AND COALESCE(reason, '') = 'reverted')`,
    );
    return (r.rows as { amount_wei: string }[]).reduce((sum, x) => sum + BigInt(String(x.amount_wei)), 0n);
  }

  async due(now: number, limit: number): Promise<string[]> {
    const r = await this.pool.query(
      `SELECT person_id FROM faucet_starter_claims
       WHERE status IN ('pending', 'submitted') AND lease_until <= $1 AND next_attempt_at <= $1
       ORDER BY next_attempt_at LIMIT ${Math.max(1, Math.min(1000, Math.floor(limit)))}`,
      [now],
    );
    return (r.rows as { person_id: string }[]).map((x) => String(x.person_id));
  }
}
