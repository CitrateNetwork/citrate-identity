/**
 * Entitlements — the authority-side source for the `https://citrate.ai/entitlement`
 * claim (DGX_AUTHSPINE §3). Maps a verified identity (sub / email / wallet) to a
 * Citrate access tier so RPs (Atlas, memrizz, …) get a single, signed, centralized
 * entitlement instead of each resolving it themselves.
 *
 * Resolution is fail-safe and KYC-gated, mirroring the RP rule:
 *   - no record / expired           → no claim minted (RP falls back to Public)
 *   - non-public tier, NOT a role,
 *     and KYC not verified           → downgraded to Public (customers must KYC)
 *   - a role-bearing principal
 *     (admin/auditor/exec/…)         → authorized by the roster, KYC not required
 *
 * Backed by Postgres (`DATABASE_URL`, same store as KYC). When no DB is configured
 * (dev), resolution returns `null` and every token simply carries no entitlement
 * claim — exactly the current behaviour.
 */

/*
 * ─────────────────────────────────────────────────────────────────────────────
 * SECURITY DISPOSITION — column encryption for the `entitlements` table
 * ENCRYPT-S1 / WP-10 (inventory A16). Status: ASSESSED-AND-ACCEPTED (2026-07-04).
 * ADR: docs/ADR-2026-07-04-entitlements-plaintext-columns.md
 * ─────────────────────────────────────────────────────────────────────────────
 * WHAT IS STORED (see CREATE_TABLE_SQL below):
 *   - identity lookup keys:  sub (opaque OIDC subject), email, wallet (public addr)
 *   - authorization facts:   tier, org_id, citrate_role, milestone, expires_at
 *
 * WHY THESE COLUMNS ARE NOT ENCRYPTED (queryability):
 *   Every column here is a query predicate or a filter, not opaque payload.
 *   LOOKUP_SQL matches on `sub = $1`, `lower(wallet) = lower($2)`,
 *   `lower(email) = lower($3)` (all index-backed), and `resolveEntitlementClaim`
 *   branches on `tier` and `citrate_role`. Column-level encryption defeats the
 *   equality indexes and the authorization filter — you cannot WHERE/ORDER on a
 *   ciphertext. Making them queryable-while-sealed would require the blind-index +
 *   client-decrypt scheme KYC uses, for effectively zero confidentiality gain (see
 *   threat model). So encryption is declined on queryability grounds.
 *
 * WHY THIS IS LOW-SENSITIVITY (threat model — DB compromise):
 *   The authorization facts (tier / org_id / citrate_role / milestone) are NOT PII
 *   and NOT secrets/credentials — they are role/tier membership. This table is the
 *   authority-side MIRROR of the `https://citrate.ai/entitlement` claim, which is
 *   itself derivable from PUBLIC on-chain entitlement claims; a DB exfil therefore
 *   reveals "principal X holds tier/role Y" — information already public on-chain.
 *   `wallet` is a public chain-40204 address. `sub` is an opaque OIDC subject.
 *   `email` is the account identifier that is necessarily stored plaintext across
 *   the rest of the auth layer (OIDC accounts, sessions) and is case-insensitively
 *   looked up here; sealing this one mirror copy yields no protection while breaking
 *   the lookup. No key material and no KYC PII live in this table.
 *
 * CONTRAST — where encryption IS warranted:
 *   Genuine KYC PII (legal name, DOB, ID/selfie images, document numbers) lives in
 *   `kyc-cases-pg.ts`, sealed SERVER-BLIND via `kyc-crypto.ts` (AES-256-GCM DEK
 *   envelope wrapped by KYC_MASTER_KEY + HMAC blind index). That bar is met there
 *   because the data is sensitive AND not public. Entitlements are the inverse:
 *   non-PII authorization data that is already public and must stay queryable.
 *
 * DECISION: accepted risk; no column encryption. Optional future hardening — a
 * blind index over the email/wallet lookup keys — is noted in the ADR but is not
 * warranted at current sensitivity. Re-open this disposition if a genuinely
 * sensitive value (a secret, or PII beyond these identifiers) is ever added to a
 * column here; then seal just that column with the kyc-crypto envelope.
 * ─────────────────────────────────────────────────────────────────────────────
 */

import type { KycStatus } from './kyc.js';
import { pgPoolOptions, serializeSchema } from './pg-schema.js';

/** The claim body, matching the RP `Entitlement` shape Atlas consumes. */
export interface EntitlementClaim {
  tier: 'public' | 'commercial' | 'commercial.kyc' | 'academic' | 'confidential';
  orgId: string | null;
  citrateRole?: string;
  milestone?: string;
  /** epoch-ms; access past this instant collapses to Public RP-side. */
  expiresAt?: number | null;
}

export const ENTITLEMENT_CLAIM = 'https://citrate.ai/entitlement';

/** Minimal `pg.Pool`-compatible surface (also satisfied by pg-mem in tests). */
export interface PgLike {
  query(text: string, params?: unknown[]): Promise<{ rows: Record<string, unknown>[] }>;
}

const CREATE_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS entitlements (
  id            bigserial PRIMARY KEY,
  sub           text,
  email         text,
  wallet        text,
  tier          text NOT NULL,
  org_id        text,
  citrate_role  text,
  milestone     text,
  expires_at    timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
)`;
const CREATE_IDX_SQL = [
  `CREATE INDEX IF NOT EXISTS entitlements_sub_idx ON entitlements (sub)`,
  `CREATE INDEX IF NOT EXISTS entitlements_email_idx ON entitlements (lower(email))`,
  `CREATE INDEX IF NOT EXISTS entitlements_wallet_idx ON entitlements (lower(wallet))`,
];
const TABLE_EXISTS_SQL = `SELECT 1 AS present FROM information_schema.tables WHERE table_name = 'entitlements' LIMIT 1`;

const INSERT_BASELINE_SQL = `INSERT INTO entitlements (sub, tier) VALUES ($1, $2)`;
const INSERT_FULL_SQL = `INSERT INTO entitlements
  (sub, email, wallet, tier, org_id, citrate_role, milestone, expires_at)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`;

/** The tiers the authority recognizes (the RBAC ADR pins their meaning). */
export const TIERS: readonly EntitlementClaim['tier'][] = [
  'public', 'commercial', 'commercial.kyc', 'academic', 'confidential',
];

/** A full entitlement grant (admin API). At least one of sub/email/wallet is required. */
export interface EntitlementGrant {
  sub?: string | null;
  email?: string | null;
  wallet?: string | null;
  tier: EntitlementClaim['tier'];
  orgId?: string | null;
  citrateRole?: string | null;
  milestone?: string | null;
  /** ISO-8601 or null (no expiry). */
  expiresAt?: string | null;
}

/**
 * The tier a freshly KYC-verified principal is auto-granted (AUTHSPINE S1-WP2 / D2):
 * passing KYC OPENS ecosystem access. `commercial.kyc` = a verified, transacting
 * member (T1 actions: sell / withdraw / bulk-buy). Higher tiers (academic /
 * confidential) and roles remain explicit grants. Tunable via the RBAC ADR (S1-WP5).
 */
export const KYC_BASELINE_TIER: EntitlementClaim['tier'] = 'commercial.kyc';

/** Most specific match wins: sub, then wallet, then email; freshest row first. */
const LOOKUP_SQL = `
SELECT tier, org_id, citrate_role, milestone, expires_at
FROM entitlements
WHERE ($1::text IS NOT NULL AND sub = $1)
   OR ($2::text IS NOT NULL AND lower(wallet) = lower($2))
   OR ($3::text IS NOT NULL AND lower(email) = lower($3))
ORDER BY ((sub = $1) IS TRUE) DESC, ((lower(wallet) = lower($2)) IS TRUE) DESC, created_at DESC
LIMIT 1`;

export class EntitlementStore {
  constructor(private readonly pool: PgLike) {}

  /** Connect to `databaseUrl`, ensure the schema, return a ready store. */
  static async connect(databaseUrl: string): Promise<EntitlementStore> {
    const { Pool } = await import('pg');
    const pool = new Pool(pgPoolOptions(databaseUrl)) as unknown as PgLike;
    const store = new EntitlementStore(pool);
    await store.ensureSchema();
    return store;
  }

  /** Idempotent — safe on every boot. */
  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      const exists = await this.pool.query(TABLE_EXISTS_SQL);
      if (exists.rows.length === 0) {
        await this.pool.query(CREATE_TABLE_SQL);
      }
      for (const sql of CREATE_IDX_SQL) {
        await this.pool.query(sql);
      }
    });
  }

  async lookup(
    sub: string | null,
    wallet: string | null,
    email: string | null,
  ): Promise<EntitlementClaim | null> {
    const res = await this.pool.query(LOOKUP_SQL, [sub, wallet, email]);
    const row = res.rows[0];
    if (!row) return null;
    const expiresAt = row.expires_at ? new Date(row.expires_at as string).getTime() : null;
    return {
      tier: row.tier as EntitlementClaim['tier'],
      orgId: (row.org_id as string | null) ?? null,
      citrateRole: (row.citrate_role as string | null) ?? undefined,
      milestone: (row.milestone as string | null) ?? undefined,
      expiresAt,
    };
  }

  /**
   * Grant `tier` to `sub` ONLY if the principal has NO entitlement yet (by sub /
   * wallet / email). This never shadows or downgrades an existing — possibly
   * higher or role-bearing — grant (e.g. an owner's email-keyed `confidential`).
   * Returns true iff a baseline row was inserted. Idempotent across repeated
   * verified webhooks for the same principal.
   */
  async grantBaselineIfAbsent(
    sub: string,
    wallet: string | null,
    email: string | null,
    tier: EntitlementClaim['tier'],
  ): Promise<boolean> {
    const existing = await this.lookup(sub, wallet, email);
    if (existing) return false;
    await this.pool.query(INSERT_BASELINE_SQL, [sub, tier]);
    return true;
  }

  /**
   * Append a full entitlement row (admin grant/raise/revoke). The roster is
   * append-only and {@link lookup} takes the freshest matching row, so this both
   * grants and supersedes prior grants (revoke = grant `public`). The insert IS the
   * audit record (created_at). Higher tiers / roles are issued only through here.
   */
  async grant(g: EntitlementGrant): Promise<void> {
    await this.pool.query(INSERT_FULL_SQL, [
      g.sub ?? null,
      g.email ?? null,
      g.wallet ?? null,
      g.tier,
      g.orgId ?? null,
      g.citrateRole ?? null,
      g.milestone ?? null,
      g.expiresAt ?? null,
    ]);
  }
}

// --- lazy singleton over DATABASE_URL (mirrors the KYC store) ---------------
let storePromise: Promise<EntitlementStore | null> | null = null;

function getStore(): Promise<EntitlementStore | null> {
  if (storePromise) return storePromise;
  const url = process.env.DATABASE_URL;
  storePromise = url
    ? EntitlementStore.connect(url).catch((err) => {
        console.error('[entitlements] store unavailable; minting no entitlement claim:', err);
        return null;
      })
    : Promise.resolve(null);
  return storePromise;
}

/** Test seam: inject a store (e.g. pg-mem) and bypass the DATABASE_URL singleton. */
export function _setEntitlementStoreForTests(store: EntitlementStore | null): void {
  storePromise = Promise.resolve(store);
}

/**
 * Resolve the entitlement claim to mint for a principal, or `null` to mint none.
 * Applies expiry + the KYC gate (role-bearing principals bypass KYC).
 */
export async function resolveEntitlementClaim(
  sub: string | null,
  wallet: string | null,
  email: string | null,
  kycStatus: KycStatus | 'none' | 'expired' | undefined,
  emailVerified = false,
): Promise<EntitlementClaim | null> {
  const store = await getStore();
  if (!store) return null;
  // F-01 (ID-B-001): a self-asserted, UNVERIFIED email must not match any
  // entitlement grant — neither a tier nor a role. Only a verified email
  // participates in the lookup; `sub` is authenticated by the IdP and `wallet`
  // is SIWE-proven. Without this gate, registering a victim's email inherits
  // their tier and (because role grants bypass the KYC gate) their role.
  const ent = await store.lookup(sub, wallet, emailVerified === true ? email : null);
  if (!ent) return null;

  // Expired engagement → no entitlement (RP resolves Public).
  if (ent.expiresAt != null && Date.now() > ent.expiresAt) return null;

  // KYC gate (ADR-2026-07-25 payment-as-sybil): PAYMENT alone authorizes the
  // `commercial` tier — access is NOT KYC-gated here. KYC is required only for the
  // VERIFIED tier (`commercial.kyc`) and for the downstream KYC-gated ACTIONS (stake
  // withdrawal, commissary download), which re-check KYC at their own boundary. So an
  // unverified, role-less principal:
  //   - keeps `public` / `commercial` unchanged — a paid-but-unverified member gets
  //     access instead of being downgraded to Public (the "public despite paid" bug);
  //   - a `commercial.kyc` grant collapses to `commercial` (paid access preserved),
  //     never to `public`, so a lapsed-KYC member does not lose paid access;
  //   - any other consumer tier (academic / confidential) still requires verified KYC.
  // Role-bearing principals (admin/auditor/exec) bypass consumer KYC as before.
  if (!ent.citrateRole && kycStatus !== 'verified') {
    if (ent.tier === 'commercial.kyc') return { ...ent, tier: 'commercial' };
    if (ent.tier !== 'public' && ent.tier !== 'commercial') {
      return { tier: 'public', orgId: null, expiresAt: null };
    }
  }
  return ent;
}

/**
 * On verified KYC, ensure the principal has at least the baseline tier so passing
 * KYC OPENS ecosystem access (AUTHSPINE S1-WP2 / D2). No-op when no store is
 * configured (dev) or the principal already has an entitlement (their explicit
 * grant stands; the KYC gate in {@link resolveEntitlementClaim} keeps it effective).
 * Returns true iff a baseline row was granted. Best-effort: callers should not fail
 * the KYC webhook if this throws (the claim is already persisted).
 */
export async function grantKycBaseline(
  sub: string,
  wallet: string | null,
  email: string | null,
): Promise<boolean> {
  const store = await getStore();
  if (!store) return false;
  return store.grantBaselineIfAbsent(sub, wallet, email, KYC_BASELINE_TIER);
}

/**
 * Append an admin-issued entitlement grant. Returns false when no store is
 * configured (dev). Throws on a DB error so the admin caller sees the failure.
 */
export async function grantEntitlement(g: EntitlementGrant): Promise<boolean> {
  const store = await getStore();
  if (!store) return false;
  await store.grant(g);
  return true;
}
