/**
 * TOK1B I2-3 (B21 STARK model): the durable attestor outbox in Postgres. Pending commits and revocations stay
 * here until the client has seen them land on chain, so a restart loses nothing
 * (TOK-REV-6 on identity#76: revocations count against the revocation time limit d,
 * INV-W1 / INV-I7, and the X-2 sanctions path).
 *
 * Rows hold only the attestor address, the scope, the operation, the commitment (a hiding
 * 48-byte STARK member commitment as lowercase hex, public on chain once posted) and the
 * enqueue time. No identity data (INV-I1).
 *
 * `overdue` serves the alert the one-person-one-SBT ADR (section 4) requires: a decided
 * revocation that has not been published inside its limit.
 */

import { getAddress, type Address, type Hex } from 'viem';
import type { PgLike } from '../kyc-cases-pg.js';
import type { AttestorOutbox } from './attestor-client.js';
import { canonicalCommitment } from './stark-tree.js';
import type { RegistryCall, Scope } from './registry-port.js';
import { serializeSchema } from '../pg-schema.js';

const SCHEMA = `CREATE TABLE IF NOT EXISTS attestor_outbox (
  seq         bigserial,
  attestor    text     NOT NULL,
  scope       smallint NOT NULL,
  fn          text     NOT NULL,
  commitment  text     NOT NULL,
  enqueued_at bigint   NOT NULL,
  PRIMARY KEY (attestor, scope, fn, commitment)
)`;

const FNS: ReadonlySet<string> = new Set(['commit', 'revoke']);

export class PgAttestorOutbox implements AttestorOutbox {
  private readonly attestor: Address;

  constructor(
    private readonly pool: PgLike,
    attestor: Address,
    private readonly now: () => number = Date.now,
  ) {
    this.attestor = getAddress(attestor);
  }

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      await this.pool.query(SCHEMA);
    });
  }

  async pending(scope: Scope): Promise<{ adds: Hex[]; revokes: Hex[] }> {
    const r = await this.pool.query(
      'SELECT fn, commitment FROM attestor_outbox WHERE attestor = $1 AND scope = $2 ORDER BY seq',
      [this.attestor, scope],
    );
    const adds: Hex[] = [];
    const revokes: Hex[] = [];
    for (const row of r.rows as { fn: string; commitment: string }[]) {
      (row.fn === 'commit' ? adds : revokes).push(row.commitment as Hex);
    }
    return { adds, revokes };
  }

  /** Idempotent: a second enqueue of the same item keeps the first row and its time. */
  async add(scope: Scope, fn: RegistryCall['fn'], commitment: Hex): Promise<void> {
    if (!FNS.has(fn)) throw new TypeError(`unknown outbox operation ${fn}`);
    const c = canonicalCommitment(commitment);
    if (!c) throw new TypeError('not a canonical 48-byte commitment');
    await this.pool.query(
      `INSERT INTO attestor_outbox (attestor, scope, fn, commitment, enqueued_at)
       VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`,
      [this.attestor, scope, fn, c, this.now()],
    );
  }

  async remove(scope: Scope, fn: RegistryCall['fn'], commitments: readonly Hex[]): Promise<void> {
    if (commitments.length === 0) return;
    // Expanded IN list rather than `= ANY($n)`: portable across pg and the pg-mem test double.
    const list = commitments.map((_, i) => `$${i + 4}`).join(', ');
    await this.pool.query(
      `DELETE FROM attestor_outbox WHERE attestor = $1 AND scope = $2 AND fn = $3 AND commitment IN (${list})`,
      [this.attestor, scope, fn, ...commitments.map((c) => c.toLowerCase())],
    );
  }

  /** Enqueue time of the oldest pending item of `fn` in `scope` (the root cadence reads it). */
  async oldest(scope: Scope, fn: RegistryCall['fn']): Promise<number | undefined> {
    const r = await this.pool.query(
      'SELECT enqueued_at FROM attestor_outbox WHERE attestor = $1 AND scope = $2 AND fn = $3 ORDER BY enqueued_at, seq LIMIT 1',
      [this.attestor, scope, fn],
    );
    const row = (r.rows as { enqueued_at: string | number }[])[0];
    return row ? Number(row.enqueued_at) : undefined;
  }

  /** Items of `fn` waiting longer than `limitMs`, oldest first (for the revocation alert). */
  async overdue(fn: RegistryCall['fn'], limitMs: number): Promise<{ scope: Scope; commitment: Hex; waitedMs: number }[]> {
    const now = this.now();
    const r = await this.pool.query(
      'SELECT scope, commitment, enqueued_at FROM attestor_outbox WHERE attestor = $1 AND fn = $2 AND enqueued_at <= $3 ORDER BY enqueued_at, seq',
      [this.attestor, fn, now - limitMs],
    );
    return (r.rows as { scope: number; commitment: string; enqueued_at: string | number }[]).map((row) => ({
      scope: Number(row.scope) as Scope,
      commitment: row.commitment as Hex,
      waitedMs: now - Number(row.enqueued_at),
    }));
  }
}
