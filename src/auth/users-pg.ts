/**
 * Postgres-backed user account store (WP-6 of EW-S1).
 *
 * Per `ADR-2026-06-05-ew-auth-methods` §"Storage shape (Postgres)":
 *
 * ```sql
 * CREATE TABLE users (
 *   id              uuid PRIMARY KEY,
 *   email           text UNIQUE,
 *   email_verified  boolean NOT NULL DEFAULT false,
 *   password_hash   text,
 *   google_sub      text UNIQUE,
 *   primary_wallet  text UNIQUE,
 *   legacy_siwe_eoa text UNIQUE,
 *   created_at      timestamptz NOT NULL DEFAULT now(),
 *   updated_at      timestamptz NOT NULL DEFAULT now()
 * );
 * ```
 *
 * Mirrors the `PgKycStore` pattern: idempotent `ensureSchema`, a small
 * `PgLike` interface the constructor accepts so tests can drive pg-mem,
 * production helper `connect(databaseUrl)`.
 */

import { randomUUID } from 'node:crypto';
import { pgPoolOptions, serializeSchema } from '../pg-schema.js';

/** The minimal `pg`-compatible surface this store needs. */
export interface PgLike {
  query(text: string, params?: unknown[]): Promise<{ rows: unknown[] }>;
}

/** Stored user record. */
export interface UserRecord {
  id: string;
  email?: string;
  emailVerified: boolean;
  passwordHash?: string;
  googleSub?: string;
  primaryWallet?: string;
  legacySiweEoa?: string;
  /** Method of the most recent successful sign-in
   * (`email-pw` | `passkey` | `google`). Surfaced as the
   * `signing_method` OIDC claim (EW-S1 WP-6). */
  lastSigningMethod?: string;
  createdAt: Date;
  updatedAt: Date;
}

const CREATE_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS users (
  id                  uuid PRIMARY KEY,
  email               text UNIQUE,
  email_verified      boolean NOT NULL DEFAULT false,
  password_hash       text,
  google_sub          text UNIQUE,
  primary_wallet      text UNIQUE,
  legacy_siwe_eoa     text UNIQUE,
  last_signing_method text,
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now()
)`;

const TABLE_EXISTS_SQL =
  "SELECT 1 AS present FROM information_schema.tables WHERE table_name = 'users' LIMIT 1";

// Migration probe for deployments whose `users` table predates the
// `last_signing_method` column (EW-S1 WP-6, 2026-06-11).
const COLUMN_EXISTS_SQL =
  "SELECT 1 AS present FROM information_schema.columns WHERE table_name = 'users' AND column_name = 'last_signing_method' LIMIT 1";

const ADD_COLUMN_SQL =
  'ALTER TABLE users ADD COLUMN last_signing_method text';

interface RawRow {
  id: string;
  email: string | null;
  email_verified: boolean;
  password_hash: string | null;
  google_sub: string | null;
  primary_wallet: string | null;
  legacy_siwe_eoa: string | null;
  last_signing_method: string | null;
  created_at: Date;
  updated_at: Date;
}

function rowToRecord(row: RawRow): UserRecord {
  return {
    id: row.id,
    email: row.email ?? undefined,
    emailVerified: row.email_verified,
    passwordHash: row.password_hash ?? undefined,
    googleSub: row.google_sub ?? undefined,
    primaryWallet: row.primary_wallet ?? undefined,
    legacySiweEoa: row.legacy_siwe_eoa ?? undefined,
    lastSigningMethod: row.last_signing_method ?? undefined,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

// FWA #87.3: generic federated-identity map (GitHub / Discord / X, and any
// future OAuth provider). Google keeps its dedicated `users.google_sub` column;
// everything else lands here keyed by (provider, provider_sub) → user id. One
// portable `IF NOT EXISTS` statement (pg-mem supports it).
// No `IF NOT EXISTS` — pg-mem (users-pg.test.ts) doesn't support it; guard with
// the probe below, same discipline as the users table.
const FEDERATED_TABLE_SQL = `
CREATE TABLE federated_identities (
  federated_key text PRIMARY KEY,
  provider      text NOT NULL,
  provider_sub  text NOT NULL,
  user_id       uuid NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now()
)`;

const FEDERATED_TABLE_EXISTS_SQL =
  "SELECT 1 AS present FROM information_schema.tables WHERE table_name = 'federated_identities' LIMIT 1";

/** Composite lookup key: `<provider>:<provider_sub>` (single-column PK). */
function federatedKey(provider: string, providerSub: string): string {
  return `${provider}:${providerSub}`;
}

export class PgUserStore {
  constructor(private readonly pool: PgLike) {}

  static async connect(databaseUrl: string): Promise<PgUserStore> {
    const { Pool } = await import('pg');
    const pool = new Pool(pgPoolOptions(databaseUrl));
    const store = new PgUserStore(pool);
    await store.ensureSchema();
    return store;
  }

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      const probe = await this.pool.query(TABLE_EXISTS_SQL);
      if (probe.rows.length === 0) {
        await this.pool.query(CREATE_TABLE_SQL);
      } else {
        // Existing table: bring it up to the current shape. Column probe
        // (instead of `ADD COLUMN IF NOT EXISTS`) keeps pg-mem-driven tests
        // on the portable SQL subset.
        const col = await this.pool.query(COLUMN_EXISTS_SQL);
        if (col.rows.length === 0) {
          await this.pool.query(ADD_COLUMN_SQL);
        }
      }
      // FWA #87.3: the generic federated-identity table (probe-guarded, no
      // IF NOT EXISTS, for pg-mem portability), regardless of the users branch.
      const fed = await this.pool.query(FEDERATED_TABLE_EXISTS_SQL);
      if (fed.rows.length === 0) {
        await this.pool.query(FEDERATED_TABLE_SQL);
      }
    });
  }

  // ── Create ──────────────────────────────────────────────────────────

  /**
   * Create a brand-new user with email + password. `passwordHash` should
   * already be an Argon2id digest (`argon2.hashPassword` from
   * src/auth/password.ts).
   */
  async createWithEmailPassword(args: {
    email: string;
    passwordHash: string;
  }): Promise<UserRecord> {
    const id = randomUUID();
    const res = await this.pool.query(
      `INSERT INTO users (id, email, password_hash) VALUES ($1, $2, $3)
       RETURNING id, email, email_verified, password_hash, google_sub,
                 primary_wallet, legacy_siwe_eoa, last_signing_method,
                 created_at, updated_at`,
      [id, normalizeEmail(args.email), args.passwordHash],
    );
    return rowToRecord(res.rows[0] as RawRow);
  }

  /** Create a brand-new user from a Google federation. */
  async createWithGoogle(args: { googleSub: string; email?: string }): Promise<UserRecord> {
    const id = randomUUID();
    const res = await this.pool.query(
      `INSERT INTO users (id, email, email_verified, google_sub)
       VALUES ($1, $2, true, $3)
       RETURNING id, email, email_verified, password_hash, google_sub,
                 primary_wallet, legacy_siwe_eoa, last_signing_method,
                 created_at, updated_at`,
      [id, args.email ? normalizeEmail(args.email) : null, args.googleSub],
    );
    return rowToRecord(res.rows[0] as RawRow);
  }

  /**
   * Create a brand-new user from a non-Google federation (GitHub/Discord/X).
   * The email binds (and `email_verified=true`) ONLY when the caller has proven
   * ownership — same posture as {@link createWithGoogle} (FWA #87.3). A
   * provider that yields no proven email (e.g. X) creates an email-less account.
   */
  async createWithFederated(args: {
    provider: string;
    providerSub: string;
    email?: string;
  }): Promise<UserRecord> {
    const id = randomUUID();
    const res = await this.pool.query(
      `INSERT INTO users (id, email, email_verified)
       VALUES ($1, $2, $3)
       RETURNING id, email, email_verified, password_hash, google_sub,
                 primary_wallet, legacy_siwe_eoa, last_signing_method,
                 created_at, updated_at`,
      [id, args.email ? normalizeEmail(args.email) : null, args.email !== undefined],
    );
    await this.pool.query(
      'INSERT INTO federated_identities (federated_key, provider, provider_sub, user_id) VALUES ($1, $2, $3, $4)',
      [federatedKey(args.provider, args.providerSub), args.provider, args.providerSub, id],
    );
    return rowToRecord(res.rows[0] as RawRow);
  }

  /** Look up a user by a federated (provider, sub) pair. */
  async findByFederated(
    provider: string,
    providerSub: string,
  ): Promise<UserRecord | undefined> {
    const link = await this.pool.query(
      'SELECT user_id FROM federated_identities WHERE federated_key = $1',
      [federatedKey(provider, providerSub)],
    );
    const row = link.rows[0] as { user_id: string } | undefined;
    if (!row) return undefined;
    return this.findById(row.user_id);
  }

  /** Link a federated (provider, sub) onto an existing user. */
  async linkFederated(
    userId: string,
    provider: string,
    providerSub: string,
  ): Promise<void> {
    await this.pool.query(
      'INSERT INTO federated_identities (federated_key, provider, provider_sub, user_id) VALUES ($1, $2, $3, $4)',
      [federatedKey(provider, providerSub), provider, providerSub, userId],
    );
  }

  /**
   * Create a passkey user (no password, no Google federation). Used by WP-A's
   * `/auth/webauthn/signup-verify` for first-time enrollment, which passes the
   * email it verified; the caller MUST insert the WebAuthn credential
   * atomically afterwards.
   */
  async createWithPasskey(args: { id?: string; email?: string } = {}): Promise<UserRecord> {
    // `id` lets the signup route create the row under the user handle the
    // passkey was registered with.
    const id = args.id ?? randomUUID();
    // An email here was proven by the signup route's one-time code.
    const email = args.email ? normalizeEmail(args.email) : null;
    const res = await this.pool.query(
      `INSERT INTO users (id, email, email_verified)
       VALUES ($1, $2, $3)
       RETURNING id, email, email_verified, password_hash, google_sub,
                 primary_wallet, legacy_siwe_eoa, last_signing_method,
                 created_at, updated_at`,
      [id, email, email !== null],
    );
    return rowToRecord(res.rows[0] as RawRow);
  }

  /** Create a SIWE-only user (no email/password, only an EOA bind). */
  async createWithSiwe(args: { eoa: string }): Promise<UserRecord> {
    const id = randomUUID();
    const res = await this.pool.query(
      `INSERT INTO users (id, legacy_siwe_eoa)
       VALUES ($1, $2)
       RETURNING id, email, email_verified, password_hash, google_sub,
                 primary_wallet, legacy_siwe_eoa, last_signing_method,
                 created_at, updated_at`,
      [id, args.eoa.toLowerCase()],
    );
    return rowToRecord(res.rows[0] as RawRow);
  }

  // ── Read ─────────────────────────────────────────────────────────────

  async findById(id: string): Promise<UserRecord | undefined> {
    const res = await this.pool.query(
      'SELECT id, email, email_verified, password_hash, google_sub, primary_wallet, legacy_siwe_eoa, last_signing_method, created_at, updated_at FROM users WHERE id = $1',
      [id],
    );
    const row = res.rows[0] as RawRow | undefined;
    return row ? rowToRecord(row) : undefined;
  }

  async findByEmail(email: string): Promise<UserRecord | undefined> {
    const res = await this.pool.query(
      'SELECT id, email, email_verified, password_hash, google_sub, primary_wallet, legacy_siwe_eoa, last_signing_method, created_at, updated_at FROM users WHERE email = $1',
      [normalizeEmail(email)],
    );
    const row = res.rows[0] as RawRow | undefined;
    return row ? rowToRecord(row) : undefined;
  }

  async findByGoogleSub(googleSub: string): Promise<UserRecord | undefined> {
    const res = await this.pool.query(
      'SELECT id, email, email_verified, password_hash, google_sub, primary_wallet, legacy_siwe_eoa, last_signing_method, created_at, updated_at FROM users WHERE google_sub = $1',
      [googleSub],
    );
    const row = res.rows[0] as RawRow | undefined;
    return row ? rowToRecord(row) : undefined;
  }

  async findBySiweEoa(eoa: string): Promise<UserRecord | undefined> {
    const res = await this.pool.query(
      'SELECT id, email, email_verified, password_hash, google_sub, primary_wallet, legacy_siwe_eoa, last_signing_method, created_at, updated_at FROM users WHERE legacy_siwe_eoa = $1',
      [eoa.toLowerCase()],
    );
    const row = res.rows[0] as RawRow | undefined;
    return row ? rowToRecord(row) : undefined;
  }

  // ── Mutations ─────────────────────────────────────────────────────────

  async markEmailVerified(id: string): Promise<void> {
    await this.pool.query(
      'UPDATE users SET email_verified = true, updated_at = now() WHERE id = $1',
      [id],
    );
  }

  async setPrimaryWallet(id: string, walletAddress: string | null): Promise<void> {
    // NULL (not '') on a clear — readers use `?? predicted`, and an empty
    // string is not nullish, so '' would suppress the prediction fallback.
    await this.pool.query(
      'UPDATE users SET primary_wallet = $1, updated_at = now() WHERE id = $2',
      [walletAddress === null ? null : walletAddress.toLowerCase(), id],
    );
  }

  async linkGoogleSub(id: string, googleSub: string): Promise<void> {
    await this.pool.query(
      'UPDATE users SET google_sub = $1, email_verified = true, updated_at = now() WHERE id = $2',
      [googleSub, id],
    );
  }

  async rotatePasswordHash(id: string, passwordHash: string): Promise<void> {
    await this.pool.query(
      'UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2',
      [passwordHash, id],
    );
  }

  /** Record the method of the most recent successful sign-in
   * (`email-pw` | `passkey` | `google`) — surfaced as the
   * `signing_method` OIDC claim. */
  async setLastSigningMethod(id: string, method: string): Promise<void> {
    await this.pool.query(
      'UPDATE users SET last_signing_method = $1, updated_at = now() WHERE id = $2',
      [method, id],
    );
  }
}

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}
