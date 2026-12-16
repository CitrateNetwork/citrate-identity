/**
 * Postgres-backed identity↔wallet registry.
 *
 * # Why this exists
 *
 * `InMemoryWalletRegistry` was the ONLY implementation, and `setWalletRegistry`
 * had no production caller — so in production the registry lived in process
 * memory and there was no wallet table at all. Every identity redeploy (four on
 * 2026-07-28 alone) silently wiped it.
 *
 * That is not cosmetic, because a link is now money-relevant: a proven CANONICAL
 * link sets `users.primary_wallet`, which is the `wallet_address` claim, which is
 * the address the membership treasury bond-funds. With an in-memory registry:
 *
 *   - `GET /identity/:sub/wallets` returned `[]` after any restart even though the
 *     member had linked, so the `wallets` claim vanished;
 *   - the cross-identity uniqueness guard ("wallet already linked to another
 *     identity") reset, so one wallet could be linked to a second identity;
 *   - worst: `canonicalFor` returned null, so a member linking a SECOND wallet
 *     after a restart made THAT wallet canonical — and the canonical-change hook
 *     repointed `primary_wallet` to it. A restart plus a second link silently
 *     moved the member's pay-to address.
 *
 * `primary_wallet` itself lives on `users` and was always durable; it is the
 * registry around it that was not. This closes that.
 *
 * # Ordering
 *
 * Canonical = FIRST linked (the ADR rule). Ordering is by a monotonic `seq`, not
 * `linked_at`, so two links inside the same clock tick still have a total order
 * and "first" cannot flip between reads.
 */

import type { LinkedWallet, WalletRegistry } from './identity-registry.js';
import { WalletRegistryError } from './identity-registry.js';
import { pgPoolOptions, serializeSchema } from './pg-schema.js';

/** The slice of `pg.Pool` this store needs (keeps tests off a real driver). */
export interface PgLike {
  query(text: string, values?: unknown[]): Promise<{ rows: Array<Record<string, unknown>> }>;
  /**
   * A dedicated connection, for work that must run in ONE transaction. `pg.Pool`
   * has it; the in-process test stand-ins don't, and `setCanonical` falls back
   * to a single atomic statement for them.
   */
  connect?(): Promise<PgClientLike>;
}

/** A checked-out `pg.PoolClient`. */
export interface PgClientLike {
  query(text: string, values?: unknown[]): Promise<{ rows: Array<Record<string, unknown>> }>;
  release(err?: Error | boolean): void;
}

const TABLE_EXISTS_SQL = `
  SELECT 1 FROM information_schema.tables
   WHERE table_schema = 'public' AND table_name = 'linked_wallets'`;

const CREATE_TABLE_SQL = `
  CREATE TABLE IF NOT EXISTS linked_wallets (
    seq        BIGSERIAL PRIMARY KEY,
    sub        TEXT        NOT NULL,
    address    TEXT        NOT NULL,
    linked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- One identity per wallet, enforced by the DB rather than by a read-then-write
    -- race in application code.
    CONSTRAINT linked_wallets_address_key UNIQUE (address)
  )`;

const CREATE_INDEX_SQL = `
  CREATE INDEX IF NOT EXISTS linked_wallets_sub_seq_idx ON linked_wallets (sub, seq)`;

/**
 * Explicit canonical override (2026-08-04). Additive and default-FALSE, so every
 * existing row keeps first-linked semantics until someone deliberately rebinds.
 *
 * `ADD COLUMN IF NOT EXISTS` because this repo has no migrations directory —
 * schema is `CREATE TABLE IF NOT EXISTS` executed at boot, so an ALTER is how an
 * already-deployed table gains a column.
 */
const ADD_CANONICAL_COLUMN_SQL = `
  ALTER TABLE linked_wallets ADD COLUMN IF NOT EXISTS is_canonical BOOLEAN NOT NULL DEFAULT FALSE`;

/**
 * At most ONE explicit canonical per sub, enforced by the DB rather than by a
 * read-then-write race. Rows with FALSE are unconstrained.
 *
 * It MUST be a DEFERRABLE constraint, not a plain partial UNIQUE INDEX.
 * Postgres checks a non-deferrable unique index row by row as an UPDATE runs,
 * not at the end of the statement. So `setCanonical`'s single clear-and-set
 * UPDATE fails with a duplicate-key error whenever it reaches the new row
 * before it has cleared the old canonical row. That happens any time the old
 * row's live version sits later in the heap, e.g. after it was itself
 * promoted. It was observed live on 2026-09-30 (sub 5e79ed53): the in-app
 * payout-wallet switch failed three times in a row.
 *
 * `DEFERRABLE INITIALLY IMMEDIATE` moves the check to the end of each
 * statement. A partial unique index can't be deferrable, hence the
 * equivalent EXCLUDE (sub WITH =) WHERE (is_canonical).
 *
 * Idempotent migration for already-deployed tables: it swaps the old index
 * for the constraint in one DO block, so no moment exists with neither in
 * place.
 */
const CREATE_CANONICAL_UNIQUE_SQL = `
  DO $$
  BEGIN
    IF NOT EXISTS (
      SELECT 1 FROM pg_constraint
       WHERE conname = 'linked_wallets_one_canonical_per_sub'
         AND conrelid = 'linked_wallets'::regclass
    ) THEN
      DROP INDEX IF EXISTS linked_wallets_one_canonical_per_sub;
      ALTER TABLE linked_wallets
        ADD CONSTRAINT linked_wallets_one_canonical_per_sub
        EXCLUDE USING btree (sub WITH =) WHERE (is_canonical)
        DEFERRABLE INITIALLY IMMEDIATE;
    END IF;
  END $$`;

/** Probe: is `users.primary_wallet` in this database? (See `setCanonical`.) */
const USERS_PRIMARY_WALLET_SQL = `
  SELECT 1 FROM information_schema.columns
   WHERE table_schema = 'public' AND table_name = 'users' AND column_name = 'primary_wallet'`;

/** Move the claim with the canonical wallet (same scope as the server hook). */
const SET_PRIMARY_WALLET_SQL = `
  UPDATE users SET primary_wallet = $2, updated_at = now() WHERE id::text = $1`;

/** Mirrors InMemoryWalletRegistry's cap so behaviour does not change with backing. */
const MAX_WALLETS_PER_SUB = 10;

export class PgWalletRegistry implements WalletRegistry {
  constructor(private readonly pool: PgLike) {}

  static async connect(databaseUrl: string): Promise<PgWalletRegistry> {
    const { Pool } = await import('pg');
    const pool = new Pool(pgPoolOptions(databaseUrl));
    const store = new PgWalletRegistry(pool as unknown as PgLike);
    await store.ensureSchema();
    return store;
  }

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      const probe = await this.pool.query(TABLE_EXISTS_SQL);
      if (probe.rows.length === 0) {
        await this.pool.query(CREATE_TABLE_SQL);
      }
      await this.pool.query(CREATE_INDEX_SQL);
      await this.pool.query(ADD_CANONICAL_COLUMN_SQL);
      await this.pool.query(CREATE_CANONICAL_UNIQUE_SQL);
    });
  }

  async link(sub: string, address: string): Promise<LinkedWallet> {
    const addr = address.toLowerCase();

    // Already linked to THIS sub → idempotent, return the existing row rather
    // than raising. Re-proving control of a wallet you already linked is not an
    // error, and making it one would strand a client that retried.
    const mine = await this.pool.query(
      'SELECT seq, address, linked_at FROM linked_wallets WHERE sub = $1 AND address = $2',
      [sub, addr],
    );
    if (mine.rows.length > 0) {
      return this.rowToLinked(mine.rows[0]!, await this.canonicalFor(sub));
    }

    const owner = await this.pool.query('SELECT sub FROM linked_wallets WHERE address = $1', [addr]);
    if (owner.rows.length > 0) {
      throw new WalletRegistryError('wallet is already linked to another identity');
    }

    const count = await this.pool.query('SELECT seq FROM linked_wallets WHERE sub = $1', [sub]);
    if (count.rows.length >= MAX_WALLETS_PER_SUB) {
      throw new WalletRegistryError(`a sub may link at most ${MAX_WALLETS_PER_SUB} wallets`);
    }

    let inserted;
    try {
      inserted = await this.pool.query(
        'INSERT INTO linked_wallets (sub, address) VALUES ($1, $2) RETURNING seq, address, linked_at',
        [sub, addr],
      );
    } catch {
      // The UNIQUE(address) constraint is the real guard — the SELECT above is a
      // courtesy that gives a better message. A concurrent linker that beat us
      // here surfaces as the same conflict rather than a 500.
      throw new WalletRegistryError('wallet is already linked to another identity');
    }

    return this.rowToLinked(inserted.rows[0]!, await this.canonicalFor(sub));
  }

  async ownerOf(address: string): Promise<string | null> {
    const r = await this.pool.query('SELECT sub FROM linked_wallets WHERE address = $1', [address.toLowerCase()]);
    const row = r.rows[0] as { sub?: unknown } | undefined;
    return typeof row?.sub === 'string' ? row.sub : null;
  }

  async unlink(sub: string, address: string): Promise<void> {
    await this.pool.query('DELETE FROM linked_wallets WHERE sub = $1 AND address = $2', [
      sub,
      address.toLowerCase(),
    ]);
  }

  async list(sub: string): Promise<LinkedWallet[]> {
    const res = await this.pool.query(
      'SELECT seq, address, linked_at FROM linked_wallets WHERE sub = $1 ORDER BY seq ASC',
      [sub],
    );
    // `i === 0` (first linked) was correct only while canonical was implicit.
    // With an explicit override it would report the WRONG wallet as canonical to
    // every client that lists — including the desktop, which decides whether the
    // member is blocked from that flag. Resolve through the same single source
    // of truth the claim uses.
    const canonical = await this.canonicalFor(sub);
    return res.rows.map((r) => ({
      address: String(r.address),
      canonical: String(r.address) === canonical,
      linkedAt: new Date(String(r.linked_at)),
    }));
  }

  async canonicalFor(sub: string): Promise<string | null> {
    // `is_canonical DESC` puts a deliberate choice first; `seq ASC` is the ADR
    // default when none was made. One query, so the two rules can never
    // disagree between reads.
    const res = await this.pool.query(
      'SELECT address FROM linked_wallets WHERE sub = $1 ORDER BY is_canonical DESC, seq ASC LIMIT 1',
      [sub],
    );
    return res.rows.length > 0 ? String(res.rows[0]!.address) : null;
  }

  async setCanonical(sub: string, address: string): Promise<void> {
    const addr = address.toLowerCase();
    const mirror = await this.hasUsersPrimaryWallet();
    if (this.pool.connect) {
      await this.setCanonicalInTransaction(sub, addr, mirror);
      return;
    }
    // No dedicated connection (test stand-ins): clear-then-set in ONE statement.
    // That is correct only because the one-canonical rule is a DEFERRABLE
    // constraint checked at end of statement (see CREATE_CANONICAL_UNIQUE_SQL).
    // Under a plain unique index Postgres checks per row, and this UPDATE fails
    // whenever the new row is visited first. `EXISTS` gates on the (sub,address)
    // pair, so it can only ever choose among wallets already PROVEN for this
    // identity. RETURNING rather than rowCount: PgLike exposes only `{ rows }`.
    const res = await this.pool.query(
      `UPDATE linked_wallets
          SET is_canonical = (address = $2)
        WHERE sub = $1
          AND EXISTS (SELECT 1 FROM linked_wallets WHERE sub = $1 AND address = $2)
        RETURNING address`,
      [sub, addr],
    );
    if (res.rows.length === 0) {
      throw new WalletRegistryError('wallet is not linked to this identity');
    }
    if (mirror) await this.pool.query(SET_PRIMARY_WALLET_SQL, [sub, addr]);
  }

  /**
   * The production path: ONE transaction that
   *   1. locks every wallet row of this sub in `seq` order;
   *   2. clears the old canonical, then sets the new one;
   *   3. moves `users.primary_wallet` in the same transaction.
   *
   * Step 1 is what makes concurrent switches safe. Two multi-row UPDATEs that
   * reach the same rows in different heap orders deadlock (observed with
   * concurrent switches, 40P01). Taking the row locks up front in a fixed order
   * makes them queue instead. Each later switch then re-reads the committed
   * state, and exactly one canonical is left, whoever wins.
   *
   * Step 3 means the claim can never disagree with the registry, even if the
   * process dies between the writes. `id::text = $1` matches nothing for a
   * non-UUID sub, the same scope as the server hook. That hook still runs
   * afterwards and re-writes the identical value.
   */
  private async setCanonicalInTransaction(sub: string, addr: string, mirror: boolean): Promise<void> {
    const client = await this.pool.connect!();
    let failed: Error | undefined;
    try {
      await client.query('BEGIN');
      const mine = await client.query(
        'SELECT address FROM linked_wallets WHERE sub = $1 ORDER BY seq FOR UPDATE',
        [sub],
      );
      if (!mine.rows.some((r) => String(r.address) === addr)) {
        throw new WalletRegistryError('wallet is not linked to this identity');
      }
      await client.query(
        'UPDATE linked_wallets SET is_canonical = FALSE WHERE sub = $1 AND is_canonical AND address <> $2',
        [sub, addr],
      );
      await client.query('UPDATE linked_wallets SET is_canonical = TRUE WHERE sub = $1 AND address = $2', [
        sub,
        addr,
      ]);
      if (mirror) await client.query(SET_PRIMARY_WALLET_SQL, [sub, addr]);
      await client.query('COMMIT');
    } catch (err) {
      failed = err as Error;
      await client.query('ROLLBACK').catch(() => undefined);
      throw err;
    } finally {
      // A connection whose ROLLBACK failed must not go back into the pool.
      client.release(failed && !(failed instanceof WalletRegistryError) ? failed : undefined);
    }
  }

  /**
   * Whether `users.primary_wallet` is in this database, so `setCanonical` can
   * move it atomically. A positive answer is cached. A negative one is
   * re-probed, because the user store may create `users` after this registry
   * connects on a fresh database.
   */
  private usersPrimaryWallet = false;
  private async hasUsersPrimaryWallet(): Promise<boolean> {
    if (this.usersPrimaryWallet) return true;
    const probe = await this.pool.query(USERS_PRIMARY_WALLET_SQL);
    this.usersPrimaryWallet = probe.rows.length > 0;
    return this.usersPrimaryWallet;
  }

  private rowToLinked(row: Record<string, unknown>, canonical: string | null): LinkedWallet {
    const address = String(row.address);
    return {
      address,
      canonical: canonical === null || canonical === address,
      linkedAt: new Date(String(row.linked_at)),
    };
  }
}

/**
 * Install the registry for this environment: Postgres when `DATABASE_URL` is set
 * (production), otherwise leave the in-memory default in place (dev/test).
 *
 * `assertProductionConfig` already refuses to boot in production without
 * `DATABASE_URL`, so the in-memory fallback is genuinely dev-only — but it warns
 * anyway, because "links do not survive a restart" is exactly the kind of thing
 * that should never be discovered from behaviour.
 */
export async function initWalletRegistryFromEnv(
  env: NodeJS.ProcessEnv,
  setRegistry: (r: WalletRegistry) => void,
): Promise<void> {
  const url = (env.DATABASE_URL ?? '').trim();
  if (!url) {
    // eslint-disable-next-line no-console
    console.warn(
      '[wallet-registry] DATABASE_URL unset — using the IN-MEMORY registry. Links will NOT ' +
        'survive a restart, and the one-identity-per-wallet guard resets with the process.',
    );
    return;
  }
  setRegistry(await PgWalletRegistry.connect(url));
}
