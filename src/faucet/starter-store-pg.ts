/**
 * Durable state of starter claims: one row per deduplicated person, with a lease so two service
 * instances never send for one person at once. In the once-per-person mode the row is the
 * person's one claim, ever. In daily mode the row is the person's current round: once a round is
 * closed and 24 hours have passed, {@link PgStarterClaimStore.nextRound} turns it into the next
 * round (`claim_round` + 1) and carries the amount the closed round may have paid into
 * `prior_wei`, so the lifetime budget still counts it.
 * Stores opaque ids, the member's public PQAccount address, the amount, hashes and status. No
 * PII.
 *
 * Every operation's hash is recorded here before the operation is sent, so a send whose answer
 * never arrives can still be settled from its receipt. The daily and lifetime gates and the
 * place a send takes in them run in one transaction under one advisory lock ({@link
 * PgStarterClaimStore.reserve}), so they hold across service instances, not only inside one.
 *
 * Data source (Rule 7): Postgres tables `faucet_starter_claims` and
 * `faucet_starter_submissions`, written only by `starter-claim.ts`.
 */
import type { Address, Hex } from 'viem';
import { serializeSchema } from '../pg-schema.js';

export interface PgLike {
  query(text: string, params?: unknown[]): Promise<{ rows: unknown[] }>;
}

/** One connection taken from the pool, for a transaction. */
export interface PgClientLike extends PgLike {
  release(): void;
}

/** A connection pool. `connect` is required: the gates need a transaction on one connection. */
export interface PgPoolLike extends PgLike {
  connect(): Promise<PgClientLike>;
}

/** What a send must pass to take its place. */
export interface ReserveLimits {
  /** Start of the rolling day (now minus 24 hours). */
  since: number;
  maxPerDay: number;
  totalBudgetWei: bigint;
}

/** Key of the transaction-level advisory lock around the gates (any fixed 64-bit number; this one is unused elsewhere). */
export const GATE_LOCK_KEY = 7226514001n;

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
  /** When the claim first took a place in the lifetime budget. */
  reservedAt?: number;
  /** The claim round: 0 for the person's first claim; each later daily round adds 1. */
  round: number;
  /** What the person's earlier rounds may have paid (all but those known to have reverted). */
  priorWei: bigint;
  /** When the current round was recorded (absent on a row from before rounds existed: `createdAt`). */
  roundAt?: number;
  /** When the claim last took a place in the rolling day: the time of its latest send. */
  daySlotAt?: number;
  submittedAt?: number;
  userOpHash?: Hex;
  txHash?: Hex;
  reason?: string;
  createdAt: number;
  updatedAt: number;
}

export type ClaimPatch = Partial<Omit<ClaimRow, 'personId' | 'sub' | 'account' | 'amountWei' | 'createdAt' | 'round' | 'priorWei' | 'roundAt'>>;

export interface StarterClaimStore {
  get(personId: string): Promise<ClaimRow | null>;
  getBySub(sub: string): Promise<ClaimRow | null>;
  /** Inserts a pending row unless the person, the sub or the account already has one; returns what the person holds. */
  insertIfAbsent(row: Pick<ClaimRow, 'personId' | 'sub' | 'account' | 'amountWei'>, now: number): Promise<ClaimRow | null>;
  /**
   * Takes the lease when the row is due (lease free, next attempt reached). By default only an
   * open claim (pending/submitted); with `closed`, only a claim closed without a known revert.
   */
  lease(personId: string, now: number, leaseMs: number, closed?: boolean): Promise<ClaimRow | null>;
  update(personId: string, patch: ClaimPatch, now: number): Promise<void>;
  /** Records the hash of an operation that is about to be sent, for the claim round. Called before the send. */
  recordSubmission(userOpHash: Hex, personId: string, at: number, round?: number): Promise<void>;
  /** Marks the operation recorded at `at` as taken by the bundler. */
  markAccepted(userOpHash: Hex, personId: string, at: number): Promise<void>;
  /** Every distinct UserOp hash ever recorded for one person's claim round (default 0), newest first. */
  submissionsFor(personId: string, round?: number): Promise<Hex[]>;
  /** How many sends the bundler took for one person's claim round (resends of one hash count each time). */
  countSubmissionsFor(personId: string, round?: number): Promise<number>;
  /**
   * Daily mode: turns a closed round into the next one, only if the row is still exactly as it was
   * read (same round, status and reason, not leased). Returns the new round, or null when another
   * request or the worker changed the row first.
   */
  nextRound(from: ClaimRow, next: { amountWei: bigint; priorWei: bigint }, now: number): Promise<ClaimRow | null>;
  /**
   * Atomically, across service instances: checks the rolling day (sends by other people since
   * `since`) and, for a claim that holds no place in the budget yet, the lifetime budget; then
   * takes the place (`reservedAt` once, `daySlotAt` now). Returns why not, or null when taken.
   */
  reserve(personId: string, now: number, limits: ReserveLimits): Promise<'daily_limit' | 'faucet_empty' | null>;
  /** People whose latest send was at or after `since` (the rolling daily count). */
  countSendsSince(since: number): Promise<number>;
  /** Sum of every reserved claim that may have been paid (all but those known to have reverted), earlier rounds included. */
  reservedTotalWei(): Promise<bigint>;
  /** Persons due for processing. */
  due(now: number, limit: number): Promise<string[]>;
  /** Closed claims (not known to have reverted) with an operation recorded at or after `sentSince`, due for another look. */
  dueClosed(now: number, sentSince: number, limit: number): Promise<string[]>;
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
  day_slot_at     bigint,
  submitted_at    bigint,
  user_op_hash    text,
  tx_hash         text,
  reason          text,
  created_at      bigint NOT NULL,
  updated_at      bigint NOT NULL,
  claim_round     integer,
  prior_wei       text,
  round_at        bigint
)`;

// One row per operation handed to the bundler, written before the send. A resend with unchanged
// fields has the same UserOp hash (the hash does not cover the signature), so the key is the hash
// with the time of the send. `accepted_at` is set once the bundler has taken the operation.
const SUBMISSIONS = `CREATE TABLE IF NOT EXISTS faucet_starter_submissions (
  send_id      text PRIMARY KEY,
  user_op_hash text NOT NULL,
  person_id    text NOT NULL,
  submitted_at bigint NOT NULL,
  accepted_at  bigint,
  claim_round  integer
)`;

const COLS =
  'person_id, sub, account, amount_wei, status, attempts, next_attempt_at, lease_until, reserved_at, day_slot_at, submitted_at, user_op_hash, tx_hash, reason, created_at, updated_at, claim_round, prior_wei, round_at';

const COLUMN: Record<string, string> = {
  status: 'status',
  attempts: 'attempts',
  nextAttemptAt: 'next_attempt_at',
  leaseUntil: 'lease_until',
  reservedAt: 'reserved_at',
  daySlotAt: 'day_slot_at',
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
    round: opt(r.claim_round, Number) ?? 0,
    priorWei: opt(r.prior_wei, (x) => BigInt(String(x))) ?? 0n,
    roundAt: opt(r.round_at, Number),
    daySlotAt: opt(r.day_slot_at, Number),
    submittedAt: opt(r.submitted_at, Number),
    userOpHash: opt(r.user_op_hash, (x) => String(x) as Hex),
    txHash: opt(r.tx_hash, (x) => String(x) as Hex),
    reason: opt(r.reason, String),
    createdAt: Number(r.created_at),
    updatedAt: Number(r.updated_at),
  };
}

export class PgStarterClaimStore implements StarterClaimStore {
  constructor(private readonly pool: PgPoolLike) {}

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      await this.pool.query(SCHEMA);
      await this.pool.query(SUBMISSIONS);
      // A database that held these tables in an earlier shape gains the later columns. Rows from
      // before claim rounds existed read as round 0 with nothing paid before it.
      await this.pool.query('ALTER TABLE faucet_starter_claims ADD COLUMN IF NOT EXISTS day_slot_at bigint');
      await this.pool.query('ALTER TABLE faucet_starter_submissions ADD COLUMN IF NOT EXISTS accepted_at bigint');
      await this.pool.query('ALTER TABLE faucet_starter_claims ADD COLUMN IF NOT EXISTS claim_round integer');
      await this.pool.query('ALTER TABLE faucet_starter_claims ADD COLUMN IF NOT EXISTS prior_wei text');
      await this.pool.query('ALTER TABLE faucet_starter_claims ADD COLUMN IF NOT EXISTS round_at bigint');
      await this.pool.query('ALTER TABLE faucet_starter_submissions ADD COLUMN IF NOT EXISTS claim_round integer');
    });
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

  async lease(personId: string, now: number, leaseMs: number, closed = false): Promise<ClaimRow | null> {
    const which = closed ? "status = 'refused' AND COALESCE(reason, '') <> 'reverted'" : "status IN ('pending', 'submitted')";
    return this.one(
      `UPDATE faucet_starter_claims SET lease_until = $3, updated_at = $2
       WHERE person_id = $1 AND ${which} AND lease_until <= $2 AND next_attempt_at <= $2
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

  async recordSubmission(userOpHash: Hex, personId: string, at: number, round = 0): Promise<void> {
    await this.pool.query(
      'INSERT INTO faucet_starter_submissions (send_id, user_op_hash, person_id, submitted_at, claim_round) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING',
      [`${userOpHash.toLowerCase()}:${at}`, userOpHash.toLowerCase(), personId, at, round],
    );
  }

  async markAccepted(userOpHash: Hex, personId: string, at: number): Promise<void> {
    await this.pool.query('UPDATE faucet_starter_submissions SET accepted_at = $3 WHERE send_id = $1 AND person_id = $2', [
      `${userOpHash.toLowerCase()}:${at}`,
      personId,
      at,
    ]);
  }

  async submissionsFor(personId: string, round = 0): Promise<Hex[]> {
    const r = await this.pool.query(
      'SELECT user_op_hash FROM faucet_starter_submissions WHERE person_id = $1 AND COALESCE(claim_round, 0) = $2 ORDER BY submitted_at DESC',
      [personId, round],
    );
    return [...new Set((r.rows as { user_op_hash: string }[]).map((x) => String(x.user_op_hash) as Hex))];
  }

  async countSubmissionsFor(personId: string, round = 0): Promise<number> {
    const r = await this.pool.query(
      'SELECT COUNT(*) AS n FROM faucet_starter_submissions WHERE person_id = $1 AND COALESCE(claim_round, 0) = $2 AND accepted_at IS NOT NULL',
      [personId, round],
    );
    return Number((r.rows[0] as { n?: unknown } | undefined)?.n ?? 0);
  }

  /** Runs `fn` in one transaction that holds the gate lock until it commits or rolls back. */
  private async locked<T>(fn: (tx: PgLike) => Promise<T>): Promise<T> {
    const c = await this.pool.connect();
    try {
      await c.query('BEGIN');
      await c.query(`SELECT pg_advisory_xact_lock(${GATE_LOCK_KEY})`);
      const out = await fn(c);
      await c.query('COMMIT');
      return out;
    } catch (e) {
      await c.query('ROLLBACK').catch(() => undefined);
      throw e;
    } finally {
      c.release();
    }
  }

  async reserve(personId: string, now: number, limits: ReserveLimits): Promise<'daily_limit' | 'faucet_empty' | null> {
    return this.locked(async (tx) => {
      const mine = (await tx.query(`SELECT ${COLS} FROM faucet_starter_claims WHERE person_id = $1`, [personId])).rows[0] as
        | Record<string, unknown>
        | undefined;
      if (!mine) throw new Error('unknown claim row');
      const row = toRow(mine);
      const day = await tx.query('SELECT COUNT(*) AS n FROM faucet_starter_claims WHERE day_slot_at >= $1 AND person_id <> $2', [limits.since, personId]);
      if (Number((day.rows[0] as { n?: unknown } | undefined)?.n ?? 0) >= limits.maxPerDay) return 'daily_limit';
      if (row.reservedAt === undefined && (await sumReserved(tx)) + row.amountWei > limits.totalBudgetWei) return 'faucet_empty';
      await tx.query(
        'UPDATE faucet_starter_claims SET reserved_at = COALESCE(reserved_at, $2), day_slot_at = $2, updated_at = $2 WHERE person_id = $1',
        [personId, now],
      );
      return null;
    });
  }

  nextRound(from: ClaimRow, next: { amountWei: bigint; priorWei: bigint }, now: number): Promise<ClaimRow | null> {
    // One statement: the closed round's amount moves into prior_wei as its place in the budget is
    // released, so the budget sum never drops a payment, even between two reads. day_slot_at stays:
    // the closed round's send is at least 24 hours old, outside the rolling day already.
    return this.one(
      `UPDATE faucet_starter_claims
       SET claim_round = $3, prior_wei = $4, amount_wei = $5, status = 'pending', attempts = 0, next_attempt_at = $2,
           lease_until = 0, reserved_at = NULL, submitted_at = NULL, user_op_hash = NULL, tx_hash = NULL, reason = NULL,
           round_at = $2, updated_at = $2
       WHERE person_id = $1 AND COALESCE(claim_round, 0) = $6 AND status = $7 AND COALESCE(reason, '') = $8 AND lease_until <= $2
       RETURNING ${COLS}`,
      [from.personId, now, from.round + 1, next.priorWei.toString(), next.amountWei.toString(), from.round, from.status, from.reason ?? ''],
    );
  }

  async countSendsSince(since: number): Promise<number> {
    const r = await this.pool.query('SELECT COUNT(*) AS n FROM faucet_starter_claims WHERE day_slot_at >= $1', [since]);
    return Number((r.rows[0] as { n?: unknown } | undefined)?.n ?? 0);
  }

  reservedTotalWei(): Promise<bigint> {
    return sumReserved(this.pool);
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

  async dueClosed(now: number, sentSince: number, limit: number): Promise<string[]> {
    const r = await this.pool.query(
      `SELECT person_id FROM faucet_starter_claims
       WHERE status = 'refused' AND COALESCE(reason, '') <> 'reverted' AND lease_until <= $1 AND next_attempt_at <= $1
         AND person_id IN (SELECT person_id FROM faucet_starter_submissions WHERE submitted_at >= $2)
       ORDER BY next_attempt_at LIMIT ${Math.max(1, Math.min(1000, Math.floor(limit)))}`,
      [now, sentSince],
    );
    return (r.rows as { person_id: string }[]).map((x) => String(x.person_id));
  }
}

/**
 * Amounts are decimal text (wei does not fit a bigint column safely across drivers); summed here:
 * every current round that holds a place in the budget, plus what earlier rounds may have paid.
 */
async function sumReserved(q: PgLike): Promise<bigint> {
  const r = await q.query(
    `SELECT amount_wei FROM faucet_starter_claims
     WHERE reserved_at IS NOT NULL AND NOT (status = 'refused' AND COALESCE(reason, '') = 'reverted')`,
  );
  const prior = await q.query('SELECT prior_wei FROM faucet_starter_claims WHERE prior_wei IS NOT NULL');
  const current = (r.rows as { amount_wei: string }[]).reduce((sum, x) => sum + BigInt(String(x.amount_wei)), 0n);
  return (prior.rows as { prior_wei: string }[]).reduce((sum, x) => sum + BigInt(String(x.prior_wei)), current);
}
