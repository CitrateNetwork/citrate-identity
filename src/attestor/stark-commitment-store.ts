/**
 * B21 / owner round 8 item 5: which STARK member commitment each deduplicated person
 * registered. One row per person (one commitment per person, INV one-person-one-SBT), the
 * caller's subject for status reads, and a `synced` flag: a row is the source of truth, and the
 * attestor outbox (registry commits / revocations) is derived from it, so a crash between the
 * two is repaired by the next worker tick ({@link PgStarkCommitmentStore.unsynced}).
 *
 * Stores opaque ids, the public 48-byte commitment (on chain once posted), the replaced
 * commitment during a renewal, status and times. No PII (INV-I1).
 */
import type { Hex } from 'viem';

import type { PgLike } from '../sbt/mint-store-pg.js';
import { serializeSchema } from '../pg-schema.js';

export type StarkRowStatus = 'active' | 'revoked';

export interface StarkCommitmentRow {
  personId: string;
  sub: string;
  commitment: Hex;
  /** The commitment a renewal replaced; revoked on chain with the next flush. */
  prevCommitment?: Hex;
  status: StarkRowStatus;
  /** False until the outbox holds what this row implies. */
  synced: boolean;
  createdAt: number;
  updatedAt: number;
  /** When the commitment was last replaced (renewal rate limit). */
  rotatedAt?: number;
}

const SCHEMA = `CREATE TABLE IF NOT EXISTS stark_member_commitments (
  person_id       text PRIMARY KEY,
  sub             text NOT NULL UNIQUE,
  commitment      text NOT NULL UNIQUE,
  prev_commitment text,
  status          text NOT NULL,
  synced          boolean NOT NULL,
  created_at      bigint NOT NULL,
  updated_at      bigint NOT NULL,
  rotated_at      bigint
)`;

const COLS = 'person_id, sub, commitment, prev_commitment, status, synced, created_at, updated_at, rotated_at';

/**
 * KYC-MOVE-065: the old leaf revokes a super-admin verification move HELD (one row per
 * commitment). `pending` until a super admin confirms; `sent` once the confirm queued it (or
 * found nothing left to revoke). The worker never reads this table: only the confirm moves a
 * revoke from here to the outbox (stark-membership.ts confirmHandoverRevokes).
 */
const HANDOVER_SCHEMA = `CREATE TABLE IF NOT EXISTS stark_member_handover_revokes (
  commitment   text PRIMARY KEY,
  person_id    text NOT NULL,
  from_sub     text NOT NULL,
  to_sub       text NOT NULL,
  from_case_id text NOT NULL,
  to_case_id   text NOT NULL,
  status       text NOT NULL,
  outcome      text,
  created_at   bigint NOT NULL,
  confirmed_at bigint,
  confirmed_by text
)`;

/** What the confirm found for a held revoke: queued to the outbox, already revoked, or never on chain. */
export type HandoverOutcome = 'queued' | 'already_revoked' | 'not_on_chain';

export interface HandoverRevoke {
  commitment: Hex;
  fromSub: string;
  toSub: string;
  fromCaseId: string;
  toCaseId: string;
  status: 'pending' | 'sent';
  outcome?: HandoverOutcome;
  createdAt: number;
  confirmedAt?: number;
  confirmedBy?: string;
}

type Raw = {
  person_id: string;
  sub: string;
  commitment: string;
  prev_commitment: string | null;
  status: string;
  synced: boolean;
  created_at: string | number;
  updated_at: string | number;
  rotated_at: string | number | null;
};

function row(r: Raw): StarkCommitmentRow {
  return {
    personId: r.person_id,
    sub: r.sub,
    commitment: r.commitment as Hex,
    ...(r.prev_commitment ? { prevCommitment: r.prev_commitment as Hex } : {}),
    status: r.status === 'revoked' ? 'revoked' : 'active',
    synced: r.synced === true,
    createdAt: Number(r.created_at),
    updatedAt: Number(r.updated_at),
    ...(r.rotated_at != null ? { rotatedAt: Number(r.rotated_at) } : {}),
  };
}

export class PgStarkCommitmentStore {
  constructor(private readonly pool: PgLike) {}

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      await this.pool.query(SCHEMA);
      await this.createHandoverTable();
    });
  }

  /**
   * CREATE ... IF NOT EXISTS for the hand-over table. The in-memory test database refuses that
   * statement once the table exists, so a failure is accepted when the table is there.
   */
  private async createHandoverTable(): Promise<void> {
    try {
      await this.pool.query(HANDOVER_SCHEMA);
    } catch (e) {
      const there = await this.pool.query(
        `SELECT 1 FROM information_schema.tables WHERE table_name = 'stark_member_handover_revokes' LIMIT 1`,
      );
      if (there.rows.length === 0) throw e;
    }
  }

  /** Only the hand-over table (the verification move creates it when the attestor has not booted). */
  async ensureHandoverSchema(): Promise<void> {
    await serializeSchema(async () => {
      await this.createHandoverTable();
    });
  }

  /**
   * KYC-MOVE-065: hand the person's registration over from `fromSub` for a verification move.
   * Run on the move's transaction session (`new PgStarkCommitmentStore(q)`). When `fromSub` holds
   * the person's row: every commitment of it that may be (or become) a leaf is recorded as a HELD
   * revoke (the current one unless its revoke was already queued, and a replaced one whose revoke
   * was not queued yet), and the row is deleted, so the person has no registration and the new
   * account registers a fresh commitment (one row per person). Nothing is queued here: the leaf
   * stays live on chain until a super admin confirms. A row of another person, or none, is left
   * alone. Idempotent per commitment.
   */
  async handOverForMove(
    personId: string,
    fromSub: string,
    ctx: { fromCaseId: string; toCaseId: string; toSub: string },
    now: number,
  ): Promise<{ handedOver: boolean; pendingRevokes: number }> {
    const r = await this.getBySub(fromSub);
    if (!r || r.personId !== personId) return { handedOver: false, pendingRevokes: 0 };
    return { handedOver: true, pendingRevokes: await this.holdAndRemove(r, ctx, now) };
  }

  /**
   * KYC-RESET-065: hand off the registration rows of an account that a super admin resets: the
   * row under `sub` and the row of each of the account's persons (one row per person; they are
   * usually the same row). Held exactly as a move holds them ({@link handOverForMove}): the old
   * leaf revokes wait in the hand-over table for the same confirm, keyed by `ctx.toCaseId`.
   * Run on the reset's transaction session.
   */
  async handOverForReset(
    sub: string,
    personIds: readonly string[],
    ctx: { caseId: string },
    now: number,
  ): Promise<{ handedOver: boolean; pendingRevokes: number }> {
    const rows = new Map<string, StarkCommitmentRow>();
    const bySub = await this.getBySub(sub);
    if (bySub) rows.set(bySub.personId, bySub);
    for (const p of personIds) {
      const r = await this.getByPerson(p);
      if (r) rows.set(r.personId, r);
    }
    let pendingRevokes = 0;
    for (const r of rows.values()) {
      pendingRevokes += await this.holdAndRemove(r, { fromCaseId: ctx.caseId, toCaseId: ctx.caseId, toSub: sub }, now);
    }
    return { handedOver: rows.size > 0, pendingRevokes };
  }

  /**
   * Record a row's possibly-live commitments as held revokes and remove the row. An active row:
   * its leaf is live or queued. A row not synced yet: its current (and replaced) commitment may
   * still become a leaf. A revoked row already synced: its revoke is queued, nothing to hold.
   */
  private async holdAndRemove(r: StarkCommitmentRow, ctx: { fromCaseId: string; toCaseId: string; toSub: string }, now: number): Promise<number> {
    const held = new Set<Hex>();
    if (r.status === 'active' || !r.synced) held.add(r.commitment);
    if (r.prevCommitment && !r.synced) held.add(r.prevCommitment);
    for (const c of held) {
      await this.pool.query(
        `INSERT INTO stark_member_handover_revokes
           (commitment, person_id, from_sub, to_sub, from_case_id, to_case_id, status, outcome, created_at, confirmed_at, confirmed_by)
         VALUES ($1, $2, $3, $4, $5, $6, 'pending', NULL, $7, NULL, NULL) ON CONFLICT DO NOTHING`,
        [c.toLowerCase(), r.personId, r.sub, ctx.toSub, ctx.fromCaseId, ctx.toCaseId, now],
      );
    }
    await this.pool.query('DELETE FROM stark_member_commitments WHERE person_id = $1 AND sub = $2', [r.personId, r.sub]);
    return held.size;
  }

  /** The held revokes of one move (by the new account's case), oldest first. */
  async handoverRevokes(toCaseId: string): Promise<HandoverRevoke[]> {
    const r = await this.pool.query(
      `SELECT commitment, from_sub, to_sub, from_case_id, to_case_id, status, outcome, created_at, confirmed_at, confirmed_by
         FROM stark_member_handover_revokes WHERE to_case_id = $1 ORDER BY created_at, commitment`,
      [toCaseId],
    );
    return (r.rows as Record<string, unknown>[]).map((x) => ({
      commitment: String(x.commitment) as Hex,
      fromSub: String(x.from_sub),
      toSub: String(x.to_sub),
      fromCaseId: String(x.from_case_id),
      toCaseId: String(x.to_case_id),
      status: x.status === 'sent' ? 'sent' : 'pending',
      ...(x.outcome != null ? { outcome: String(x.outcome) as HandoverOutcome } : {}),
      createdAt: Number(x.created_at),
      ...(x.confirmed_at != null ? { confirmedAt: Number(x.confirmed_at) } : {}),
      ...(x.confirmed_by != null ? { confirmedBy: String(x.confirmed_by) } : {}),
    }));
  }

  /** Of the given case ids, those with a held revoke still pending (the console's "Revoke old leaf"). */
  async casesWithPendingHandover(caseIds: readonly string[]): Promise<Set<string>> {
    if (caseIds.length === 0) return new Set();
    const ids = caseIds.slice(0, 1000);
    const r = await this.pool.query(
      `SELECT DISTINCT to_case_id FROM stark_member_handover_revokes WHERE status = 'pending' AND to_case_id IN (${ids.map((_, i) => `$${i + 1}`).join(', ')})`,
      ids,
    );
    return new Set((r.rows as Record<string, unknown>[]).map((x) => String(x.to_case_id)));
  }

  /** Compare-and-swap pending -> sent. True for exactly one caller per commitment. */
  async markHandoverSent(commitment: Hex, outcome: HandoverOutcome, actor: string, now: number): Promise<boolean> {
    const r = await this.pool.query(
      `UPDATE stark_member_handover_revokes SET status = 'sent', outcome = $2, confirmed_by = $3, confirmed_at = $4
        WHERE commitment = $1 AND status = 'pending' RETURNING commitment`,
      [commitment.toLowerCase(), outcome, actor, now],
    );
    return r.rows.length === 1;
  }

  async getByPerson(personId: string): Promise<StarkCommitmentRow | null> {
    const r = await this.pool.query(`SELECT ${COLS} FROM stark_member_commitments WHERE person_id = $1`, [personId]);
    const x = (r.rows as Raw[])[0];
    return x ? row(x) : null;
  }

  async getBySub(sub: string): Promise<StarkCommitmentRow | null> {
    const r = await this.pool.query(`SELECT ${COLS} FROM stark_member_commitments WHERE sub = $1`, [sub]);
    const x = (r.rows as Raw[])[0];
    return x ? row(x) : null;
  }

  /** The person holding `commitment` (current or being replaced), if any. */
  async holderOf(commitment: Hex): Promise<string | null> {
    const r = await this.pool.query(
      'SELECT person_id FROM stark_member_commitments WHERE commitment = $1 OR prev_commitment = $1',
      [commitment.toLowerCase()],
    );
    const x = (r.rows as { person_id: string }[])[0];
    return x ? x.person_id : null;
  }

  /** Inserts the person's first commitment; false when the person, sub or commitment already has a row. */
  async insert(personId: string, sub: string, commitment: Hex, now: number): Promise<boolean> {
    const r = await this.pool.query(
      `INSERT INTO stark_member_commitments (${COLS}) VALUES ($1, $2, $3, NULL, 'active', false, $4, $4, NULL)
       ON CONFLICT DO NOTHING RETURNING person_id`,
      [personId, sub, commitment.toLowerCase(), now],
    );
    return r.rows.length === 1;
  }

  /**
   * Compare-and-swap renewal: only when the person's current commitment is still `prev`. The
   * row turns active and unsynced; `prev` is kept until the sync enqueues its revocation (a
   * revoked row's `prev` is already revoked, so it is not kept).
   */
  async replace(personId: string, prev: Hex, next: Hex, now: number): Promise<boolean> {
    const r = await this.pool.query(
      `UPDATE stark_member_commitments
         SET commitment = $3,
             prev_commitment = CASE WHEN status = 'active' THEN $2 ELSE NULL END,
             status = 'active', synced = false, updated_at = $4, rotated_at = $4
       WHERE person_id = $1 AND commitment = $2 RETURNING person_id`,
      [personId, prev.toLowerCase(), next.toLowerCase(), now],
    );
    return r.rows.length === 1;
  }

  /** Marks the person's commitment for revocation (the dedup person was revoked). */
  async markRevoked(personId: string, commitment: Hex, now: number): Promise<boolean> {
    const r = await this.pool.query(
      `UPDATE stark_member_commitments SET status = 'revoked', synced = false, updated_at = $3
       WHERE person_id = $1 AND commitment = $2 AND status = 'active' RETURNING person_id`,
      [personId, commitment.toLowerCase(), now],
    );
    return r.rows.length === 1;
  }

  /** The outbox now holds what `r` implies: synced, and the replaced commitment forgotten. */
  async markSynced(r: StarkCommitmentRow, now: number): Promise<void> {
    await this.pool.query(
      `UPDATE stark_member_commitments SET synced = true, prev_commitment = NULL, updated_at = $4
       WHERE person_id = $1 AND commitment = $2 AND status = $3`,
      [r.personId, r.commitment, r.status, now],
    );
  }

  /** Rows whose outbox work is not recorded yet (oldest first). */
  async unsynced(limit: number): Promise<StarkCommitmentRow[]> {
    const r = await this.pool.query(
      `SELECT ${COLS} FROM stark_member_commitments WHERE synced = false ORDER BY updated_at LIMIT ${Math.max(1, Math.floor(limit))}`,
    );
    return (r.rows as Raw[]).map(row);
  }

  /** Active rows marked synced (oldest first), for verifying the chain or outbox still holds them (#138). */
  async syncedActive(limit: number): Promise<StarkCommitmentRow[]> {
    const r = await this.pool.query(
      `SELECT ${COLS} FROM stark_member_commitments WHERE status = 'active' AND synced = true ORDER BY updated_at LIMIT ${Math.max(1, Math.floor(limit))}`,
    );
    return (r.rows as Raw[]).map(row);
  }

  /** Active rows whose deduplicated person is no longer live (kyc-dedup.ts `kyc_dedup_persons`). */
  async activeWithRevokedPerson(limit: number): Promise<StarkCommitmentRow[]> {
    const r = await this.pool.query(
      `SELECT c.person_id, c.sub, c.commitment, c.prev_commitment, c.status, c.synced, c.created_at, c.updated_at, c.rotated_at
         FROM stark_member_commitments c JOIN kyc_dedup_persons p ON p.person_id = c.person_id
        WHERE c.status = 'active' AND p.status <> 'live'
        ORDER BY c.updated_at LIMIT ${Math.max(1, Math.floor(limit))}`,
    );
    return (r.rows as Raw[]).map(row);
  }
}
