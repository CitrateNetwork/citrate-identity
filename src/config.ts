import { ORCHARD_CLIENTS, ORCHARD_SIGNED_OUT_PATH } from './orchard-clients.js';
import { isRevokedByEpoch, tokenAuthSec } from './auth/account-epoch.js';
import { logoutSource, postLogoutSuccessSource } from './logout-ui.js';
import { sessionLifetimeFromEnv, sessionTtlSeconds } from './auth/session-lifetime.js';
import {
  readFileSync,
  writeFileSync,
  existsSync,
  mkdirSync,
  statSync,
  chmodSync,
} from 'node:fs';
import { randomUUID } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { exportJWK, generateKeyPair, type JWK } from 'jose';
import { getAddress, isAddress } from 'viem';
import { interactionPolicy, type Account, type Configuration, type FindAccount } from 'oidc-provider';
import { getKycStore, effectiveVerified, type KycStatus } from './kyc.js';
import { getUserStore } from './auth/stores.js';
import { resolveEntitlementClaim, ENTITLEMENT_CLAIM } from './entitlements.js';
import { predictedWalletForAccount } from './aa/wallet-claims.js';
import { getWalletRegistry } from './identity-registry.js';
import { createRedisAdapterFactory } from './redis-adapter.js';
import { DUAL_JWS_DISCOVERY } from './dual-jws.js';
import type { RedisLike } from './redis.js';
import { isProductionEnv } from './production-env.js';

/**
 * Public issuer URL. In production: https://auth.citrate.ai
 * For local dev / tests, defaults to http://localhost:3000.
 */
export const ISSUER_URL = process.env.ISSUER_URL ?? 'http://localhost:3000';

/** Listen port. */
export const PORT = Number(process.env.PORT ?? 3000);

/**
 * PBA-L3a-007: production never falls back to a dev origin. An RP origin left
 * unset in production resolves to `undefined`: that RP gets no CORS echo and no
 * redirect / post-logout URI (fail closed) instead of silently allowing
 * `http://localhost:*`. Outside production the localhost default keeps dev
 * working. A blank value (e.g. compose `${X:-}`) counts as unset.
 */
const IS_PRODUCTION_ENV = isProductionEnv(process.env);

function rpOrigin(value: string | undefined, devDefault: string): string | undefined {
  const v = value?.trim();
  if (v) return v;
  return IS_PRODUCTION_ENV ? undefined : devDefault;
}

/** `${origin}${path}` as a one-element list, or [] when the origin is unset. */
function originUris(origin: string | undefined, ...suffixes: string[]): string[] {
  return origin ? suffixes.map((sfx) => `${origin}${sfx}`) : [];
}

/**
 * The citrate-explorer relying party's web origin. The explorer completes login
 * by redirecting the browser to `${EXPLORER_ORIGIN}/auth/callback`, so that path
 * — NOT a bare `/callback` and NOT the authority's own origin — is what must be
 * registered as the redirect_uri. Configurable so a self-hosted / preview
 * explorer can point the authority at its own origin. Defaults to the local dev
 * explorer on :3001.
 */
export const EXPLORER_ORIGIN: string | undefined = rpOrigin(
  process.env.EXPLORER_ORIGIN,
  'http://localhost:3001',
);

/**
 * The citrate-dashboard relying party's web origin. Mirrors {@link EXPLORER_ORIGIN}:
 * the dashboard completes login by redirecting the browser to
 * `${DASHBOARD_ORIGIN}/auth/callback`, so that path is what must be registered as
 * a redirect_uri. Defaults to the local dev dashboard on :3002.
 */
export const DASHBOARD_ORIGIN: string | undefined = rpOrigin(
  process.env.DASHBOARD_ORIGIN,
  'http://localhost:3002',
);

/**
 * The memrizz relying party's web origin (the federated agent-memory webapp,
 * formerly "Mnemosyne"). Mirrors {@link EXPLORER_ORIGIN}: memrizz completes login
 * by redirecting the browser to `${MEMRIZZ_ORIGIN}/auth/callback`, so that path is
 * what must be registered as a redirect_uri (and echoed for CORS). Defaults to the
 * local dev memrizz on :3003; production sets MEMRIZZ_ORIGIN=https://memrizz.citrate.ai.
 */
export const MEMRIZZ_ORIGIN: string | undefined = rpOrigin(
  process.env.MEMRIZZ_ORIGIN,
  'http://localhost:3003',
);

/**
 * The citrate-buyer-webapp relying party's web origin (AUTHSPINE S3-WP1). Mirrors
 * {@link EXPLORER_ORIGIN}: the buyer app completes login by redirecting the browser
 * to `${BUYER_WEBAPP_ORIGIN}/auth/callback`, so that path must be a registered
 * redirect_uri. Dev default :3004 (explorer 3001 / dashboard 3002 / memrizz 3003);
 * production sets BUYER_WEBAPP_ORIGIN to the hosted origin.
 */
export const BUYER_WEBAPP_ORIGIN: string | undefined = rpOrigin(
  process.env.BUYER_WEBAPP_ORIGIN,
  'http://localhost:3004',
);

/**
 * The Citrate Atlas docs app's web origin (citrate-docs, deployed at
 * `docs.citrate.ai` / `citrate-atlas.vercel.app`). Atlas completes login by
 * redirecting the browser to `${ATLAS_ORIGIN}/api/auth/callback` — a Next.js API
 * route, so the path is `/api/auth/callback`, NOT the `/auth/callback` the other
 * web RPs use. Defaults to local dev on :3000; production sets
 * ATLAS_ORIGIN=https://docs.citrate.ai.
 */
export const ATLAS_ORIGIN: string | undefined = rpOrigin(
  process.env.ATLAS_ORIGIN,
  'http://localhost:3000',
);

/**
 * The investor data room's web origin (citrate-dataroom, deployed at
 * `dataroom.citrate.ai` / `citrate-dataroom.vercel.app`). The data room drives
 * the access flow on a custom path and completes login by redirecting the
 * browser to `${DATAROOM_ORIGIN}/access/callback` — NOT the `/auth/callback`
 * the other web RPs use, and NOT Atlas's `/api/auth/callback`. Defaults to local
 * dev on :3000; production sets DATAROOM_ORIGIN=https://dataroom.citrate.ai.
 */
export const DATAROOM_ORIGIN: string | undefined = rpOrigin(
  process.env.DATAROOM_ORIGIN,
  'http://localhost:3000',
);

/**
 * The American Learning Federation applicant flow's web origin. This lives on the
 * citrate-landing marketing site (`www.citrate.ai`), which drives the survey +
 * OIDC login and completes it by redirecting the browser to
 * `${FEDERATION_ORIGIN}/alf/callback` — a custom path, like the data room's
 * `/access/callback`. Defaults to local dev on :3000; production sets
 * FEDERATION_ORIGIN=https://www.citrate.ai.
 */
export const FEDERATION_ORIGIN: string | undefined = rpOrigin(
  process.env.FEDERATION_ORIGIN,
  'http://localhost:3000',
);

/**
 * The citrate-comms web client's origin (citrate-comms/webapp, the trusted-tier
 * responsive web version of the agentic team workspace, deployed at
 * `comms.citrate.ai` / `citrate-comms-web.vercel.app`). Mirrors {@link EXPLORER_ORIGIN}:
 * it completes login by redirecting the browser to `${COMMS_WEB_ORIGIN}/auth/callback`,
 * so that path is what must be registered as a redirect_uri (and echoed for CORS).
 * Defaults to local dev on :3004; production sets COMMS_WEB_ORIGIN=https://comms.citrate.ai.
 */
export const COMMS_WEB_ORIGIN: string | undefined = rpOrigin(
  process.env.COMMS_WEB_ORIGIN,
  'http://localhost:3004',
);

/**
 * The ALF member-portal web client's origin (citrate-alf-web, the American
 * Learning Federation cooperative portal, deployed at `alf.citrate.ai` /
 * `citrate-alf-web.vercel.app`). Mirrors {@link COMMS_WEB_ORIGIN}: it completes
 * login by redirecting the browser to `${ALF_PORTAL_ORIGIN}/auth/callback`, so
 * that path is what must be registered as a redirect_uri (and echoed for CORS).
 * Defaults to local dev on :3004; production sets ALF_PORTAL_ORIGIN=https://alf.citrate.ai.
 */
export const ALF_PORTAL_ORIGIN: string | undefined = rpOrigin(
  process.env.ALF_PORTAL_ORIGIN,
  'http://localhost:3004',
);

/**
 * citrate-radar relying party origin (RADAR handoff T-1) — the founder
 * reference dApp. Defaults to local dev on :3005; production sets
 * RADAR_ORIGIN to the deployed origin.
 */
export const RADAR_ORIGIN: string | undefined = rpOrigin(
  process.env.RADAR_ORIGIN,
  'http://localhost:3005',
);

/**
 * core-membership relying party origin (Phase-D handoff B.1) — the
 * membership money-path service (Next.js/Vercel). It completes login by
 * redirecting to `${CORE_MEMBERSHIP_ORIGIN}/auth/callback` (the path the
 * service's own auth config uses). Defaults to local dev on :3000;
 * production sets CORE_MEMBERSHIP_ORIGIN to the CANONICAL origin
 * `https://membership.citrate.ai` (the DNS CNAME fronting
 * core-membership.vercel.app). This resolved value is both a redirect_uri
 * (below) and a CORS-allowed origin (ALLOWED_CORS_ORIGINS).
 */
export const CORE_MEMBERSHIP_ORIGIN: string | undefined = rpOrigin(
  process.env.CORE_MEMBERSHIP_ORIGIN,
  'http://localhost:3000',
);

/**
 * Web origin of the citrate-studio relying party, when it runs as a hosted web
 * surface (the native shell uses loopback PKCE and needs no CORS). Optional —
 * only added to the CORS allow-list when set. No dev default: studio is native
 * first, so an unset value simply means "no studio web origin to allow".
 */
export const STUDIO_ORIGIN = process.env.STUDIO_ORIGIN;

/**
 * WalletConnect Cloud project id, surfaced to the SIWE interaction page so it can
 * initialise `@walletconnect/ethereum-provider` (the QR / mobile-wallet connector)
 * for chain {@link CITRATE_CHAIN_ID}. OPTIONAL and NOT fail-closed: when unset the
 * interaction page hides the WalletConnect button and only the injected
 * (`window.ethereum`) connector is offered — injected login keeps working. Get one
 * free at https://cloud.reown.com (formerly WalletConnect Cloud).
 */
export const WALLETCONNECT_PROJECT_ID = process.env.WALLETCONNECT_PROJECT_ID;

/**
 * The citrate-wallet-extension's Chrome-identity redirect URI (EW-S1
 * WP-9). `chrome.identity.launchWebAuthFlow` redirects to
 * `https://<extension-id>.chromiumapp.org/auth/callback`; the id is
 * install-specific, so the deployment registers the exact value here.
 * OPTIONAL and not fail-closed: unset simply means the extension RP
 * client is not registered on this authority instance.
 */
export const WALLET_EXTENSION_REDIRECT_URI =
  process.env.WALLET_EXTENSION_REDIRECT_URI;

/**
 * The RP web origins the authority echoes for CORS on its cross-origin routes
 * (`/siwe/*` Path B, `/sessions/events`, `/token`, `/userinfo`, `/jwks`,
 * `/me`, introspection/revocation). Only these exact origins are echoed back in
 * `Access-Control-Allow-Origin`; everything else gets no CORS headers (we never
 * open `*`). The authority's OWN origin is implicitly same-origin and does not
 * need to be listed. `STUDIO_ORIGIN` is included only when configured.
 *
 * Built once at module load from the resolved origin env vars.
 */
export const ALLOWED_CORS_ORIGINS: ReadonlySet<string> = new Set(
  [
    EXPLORER_ORIGIN,
    DASHBOARD_ORIGIN,
    STUDIO_ORIGIN,
    MEMRIZZ_ORIGIN,
    ATLAS_ORIGIN,
    DATAROOM_ORIGIN,
    FEDERATION_ORIGIN,
    BUYER_WEBAPP_ORIGIN,
    COMMS_WEB_ORIGIN,
    ALF_PORTAL_ORIGIN,
    // core-membership money-path RP: the env-resolved origin plus the canonical
    // domain literal, so browser calls to /me, /userinfo, /token, /sessions/events
    // from membership.citrate.ai are echoed for CORS regardless of env wiring.
    CORE_MEMBERSHIP_ORIGIN,
    'https://membership.citrate.ai',
  ].filter(
    (o): o is string => typeof o === 'string' && o.trim() !== '',
  ),
);

/** True iff `origin` is an allow-listed RP origin permitted to make CORS calls. */
export function isAllowedCorsOrigin(origin: string | undefined): boolean {
  return origin !== undefined && ALLOWED_CORS_ORIGINS.has(origin);
}

/** The shared OAuth callback path (where panva sends `code` + `state`). */
const CALLBACK_PATH = '/auth/callback';

/**
 * Loopback redirect placeholder for native/CLI clients (RFC 8252). The actual
 * loopback port is chosen by the native app at runtime; oidc-provider treats any
 * port on a registered 127.0.0.1 loopback redirect as valid, so this concrete
 * placeholder both documents intent and satisfies registration. It mirrors the
 * `/auth/callback` path so native flows and the web flow agree.
 */
const LOOPBACK_REDIRECT = `http://127.0.0.1:${PORT}${CALLBACK_PATH}`;

/**
 * TD-8 — trusted first-party relying parties. Consent for any client in this set
 * is auto-granted (a real persisted Grant with the requested scopes/claims; see
 * siwe-routes.ts), because Citrate owns these RPs end-to-end. Any client_id NOT
 * in this set falls through to the normal interactive consent prompt. This is the
 * single source of truth — there is no per-client hardcode anywhere else.
 */
export const TRUSTED_FIRST_PARTY_CLIENT_IDS: ReadonlySet<string> = new Set([
  'citrate-explorer',
  'citrate-dashboard',
  // citrate-studio — the native agent-harness shell (Rust + Slint). PUBLIC
  // native client using the loopback PKCE flow (RFC 8252). First-party,
  // Citrate-owned end-to-end, so consent is auto-granted like the web RPs.
  'citrate-studio',
  // memrizz — the federated agent-memory webapp (formerly "Mnemosyne"). PUBLIC
  // web client (Authorization Code + PKCE). First-party, Citrate-owned, so
  // consent is auto-granted like the other web RPs.
  'memrizz',
  // citrate-atlas — the Citrate Atlas documentation app (citrate-docs). PUBLIC web
  // client (Authorization Code + PKCE). First-party, Citrate-owned end-to-end.
  'citrate-atlas',
  // citrate-dataroom — the investor data room (dataroom.citrate.ai). PUBLIC web
  // client (Authorization Code + PKCE). First-party, Citrate-owned end-to-end, so
  // the investor is not shown a consent screen for our own room.
  'citrate-dataroom',
  // citrate-buyer-webapp — the marketplace buyer app (AUTHSPINE S3-WP1). PUBLIC web
  // client (Authorization Code + PKCE); identity on the spine, Privy kept only as the
  // wallet/signer. First-party, Citrate-owned end-to-end → consent auto-granted.
  'citrate-buyer-webapp',
  // citrate-comms-web — the trusted-tier web version of the agentic team workspace
  // (citrate-comms/webapp). PUBLIC web client (Authorization Code + PKCE).
  // First-party, Citrate-owned end-to-end, so consent is auto-granted like the
  // other web RPs. The web tier independently re-verifies the id_token (iss + aud
  // + exp, RS256) and enforces email_verified before trusting the email claim.
  'citrate-comms-web',
  // american-learning-federation — the public cooperative applicant flow on the
  // citrate-landing marketing site (www.citrate.ai). PUBLIC web client
  // (Authorization Code + PKCE). First-party, Citrate-owned end-to-end, so the
  // applicant is not shown a consent screen for our own flow.
  'american-learning-federation',
  // alf-portal-web — the ALF member portal (citrate-alf-web, alf.citrate.ai):
  // join/KYC, patronage dashboard, governance, transparency. PUBLIC web client
  // (Authorization Code + PKCE). First-party, Citrate-owned end-to-end, so
  // consent is auto-granted like the other web RPs.
  'alf-portal-web',
  // citrate-core — the member desktop app (Tauri; CORE-S1.1). PUBLIC native
  // client using the loopback PKCE flow (RFC 8252), same posture as
  // citrate-studio. First-party, Citrate-owned end-to-end, so consent is
  // auto-granted like the web RPs.
  'citrate-core',
  // citrate-account — auth.citrate.ai's own /account/reauth (sign in again
  // before adding a passkey). Same-origin with the issuer, openid only; its
  // client is registered in server.ts.
  'citrate-account',
  // core-membership — membership checkout (membership.citrate.ai). PUBLIC web
  // client (Authorization Code + PKCE, registered below). First-party, Citrate-owned, so a member
  // buying membership is not shown a consent page for our own checkout (E2E-PROOF-064
  // E-3, lead decision D3a).
  'core-membership',
]);

/** True iff `clientId` is a Citrate-owned trusted first-party RP (TD-8). */
export function isTrustedFirstPartyClient(clientId: string): boolean {
  return TRUSTED_FIRST_PARTY_CLIENT_IDS.has(clientId);
}

/**
 * Desktop clients that sign in through the system browser. Signing out of the
 * app revokes its token, but the browser keeps its auth.citrate.ai session, so
 * without a prompt every later sign-in would complete silently as that same
 * account and the member could never switch. For these clients the sign-in
 * page is always shown; completing it as any account finishes the request.
 */
export const ACCOUNT_CHOICE_CLIENT_IDS: ReadonlySet<string> = new Set([
  'citrate-core',
  'citrate-gui-native',
]);

/**
 * The interaction policy: panva's base prompts plus two login checks that show
 * the sign-in page even when a session exists:
 *   - desktop clients, always (they cannot otherwise switch accounts);
 *   - any client that sends `prompt=select_account` (2026-11-12; panva
 *     rejected the value before). The sign-in page is where a member picks an
 *     account (the current one or another), so it is the account chooser.
 *     `select_account` is registered as a requestable prompt only so panva
 *     accepts the value; it has no checks of its own, because the interaction
 *     page serves login and consent prompts only.
 * (`prompt=login` is panva's own login check.) Once this interaction has a
 * login result the checks are satisfied, so they cannot loop.
 *
 * `select_account` is behind OIDC_PROMPT_SELECT_ACCOUNT=1; unset, panva keeps
 * rejecting the value, as before.
 */
export function buildInteractionPolicy(
  opts: { selectAccount?: boolean } = { selectAccount: envFlag('OIDC_PROMPT_SELECT_ACCOUNT') },
): ReturnType<typeof interactionPolicy.base> {
  const policy = interactionPolicy.base();
  const login = policy.get('login');
  if (!login) throw new Error('interaction policy has no login prompt');
  addDesktopAccountChoice(login);
  if (opts.selectAccount) addSelectAccount(policy, login);
  return policy;
}

type LoginPrompt = NonNullable<ReturnType<ReturnType<typeof interactionPolicy.base>['get']>>;

function addSelectAccount(policy: ReturnType<typeof interactionPolicy.base>, login: LoginPrompt): void {
  const selectAccount = new interactionPolicy.Prompt({ name: 'select_account', requestable: true });
  selectAccount.checks.clear();
  policy.add(selectAccount);
  login.checks.add(
    new interactionPolicy.Check(
      'select_account_requested',
      'The relying party asks the member to choose the account',
      (ctx) => {
        const { oidc } = ctx;
        if (!oidc.session?.accountId) return interactionPolicy.Check.NO_NEED_TO_PROMPT;
        if (!oidc.prompts.has('select_account')) return interactionPolicy.Check.NO_NEED_TO_PROMPT;
        if (oidc.result?.login) return interactionPolicy.Check.NO_NEED_TO_PROMPT;
        return interactionPolicy.Check.REQUEST_PROMPT;
      },
    ),
  );
}

function addDesktopAccountChoice(login: LoginPrompt): void {
  login.checks.add(
    new interactionPolicy.Check(
      'desktop_account_choice',
      'The desktop app asks the member to choose the account',
      (ctx) => {
        const { oidc } = ctx;
        if (!oidc.session?.accountId) return interactionPolicy.Check.NO_NEED_TO_PROMPT;
        if (!oidc.client || !ACCOUNT_CHOICE_CLIENT_IDS.has(oidc.client.clientId)) {
          return interactionPolicy.Check.NO_NEED_TO_PROMPT;
        }
        if (oidc.result?.login) return interactionPolicy.Check.NO_NEED_TO_PROMPT;
        return interactionPolicy.Check.REQUEST_PROMPT;
      },
    ),
  );
}

/** The dev-default cookie key shipped in source — must never run in production. */
export const DEV_DEFAULT_COOKIE_KEY = 'citrate-identity-dev-cookie-key';

/** Minimum length (chars) for a production cookie signing key. */
export const MIN_COOKIE_KEY_LENGTH = 32;

/** A boolean env flag: `1` or `true` turns it on; anything else (or unset) is off. */
export function envFlag(name: string, env: Record<string, string | undefined> = process.env): boolean {
  const v = env[name]?.trim().toLowerCase();
  return v === '1' || v === 'true';
}

/** RP_LOGOUT_SEAMLESS=1|true turns on the seamless RP-initiated logout pages. */
export function rpLogoutSeamless(env: { RP_LOGOUT_SEAMLESS?: string } = process.env): boolean {
  return envFlag('RP_LOGOUT_SEAMLESS', env);
}

/** The cookie signing keys (COOKIE_KEYS, comma-separated; first signs). */
export function cookieKeys(env: { COOKIE_KEYS?: string } = process.env): string[] {
  return (env.COOKIE_KEYS ?? DEV_DEFAULT_COOKIE_KEY)
    .split(',')
    .map((k) => k.trim())
    .filter(Boolean);
}

/**
 * Where to persist the signing keys so they survive restarts in dev. If absent,
 * a fresh RS256 key is generated and written. Tests use ephemeral keys (either
 * via the explicit `path` argument or the `JWKS_PATH` env override). Read at
 * call time (not module load) so tests/ops can repoint it.
 */
function defaultJwksPath(): string {
  return process.env.JWKS_PATH
    ? resolve(process.env.JWKS_PATH)
    : resolve(process.cwd(), '.keys/jwks.json');
}

/** Private-key material on disk must be owner-read/write only. */
const JWKS_FILE_MODE = 0o600;

/**
 * How many JWKs stay published at once. Exactly two: the active signer
 * (`keys[0]`) plus one published-but-retiring verify-only key, giving every
 * rotation an overlap window in which tokens signed by the previous key still
 * verify against `/jwks` (FUA-IDENTITY-06).
 */
const MAX_PUBLISHED_JWKS = 2;

interface PersistedJwks {
  keys: JWK[];
}

/**
 * Assert the on-disk JWKS is mode 0600, repairing it when it is not.
 * FAIL CLOSED: if the mode cannot be restricted (chmod throws, or the
 * repaired mode still is not 0600) the authority must not boot with a
 * world/group-readable private key, so we throw. POSIX-only — Windows has
 * no comparable mode bits (ACLs govern access there).
 */
function assertJwksFileMode(path: string): void {
  if (process.platform === 'win32') return;
  const mode = statSync(path).mode & 0o777;
  if (mode === JWKS_FILE_MODE) return;
  chmodSync(path, JWKS_FILE_MODE); // throws → fail closed
  const repaired = statSync(path).mode & 0o777;
  if (repaired !== JWKS_FILE_MODE) {
    throw new Error(
      `JWKS file ${path} has mode 0${repaired.toString(8)} and could not be ` +
        `restricted to 0600 — refusing to use a readable signing key`,
    );
  }
}

/** Persist the private JWKS with 0600 enforced (create and rewrite paths). */
function persistJwks(jwks: PersistedJwks, path: string): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  // `mode` only applies when the file is created; assert/repair covers the
  // rewrite-of-existing-file path.
  writeFileSync(path, JSON.stringify(jwks, null, 2), {
    encoding: 'utf8',
    mode: JWKS_FILE_MODE,
  });
  assertJwksFileMode(path);
}

/**
 * The RSA modulus size for the authority's RS256 key (owner decision 2026-12-08: RSA-3072, up
 * from jose's 2048 default). Citrate verifiers refuse anything smaller.
 */
export const RSA_SIGNING_BITS = 3072;

/** Bit length of a JWK's base64url RSA modulus `n` (0 when absent). */
export function rsaModulusBits(jwk: JWK): number {
  if (typeof jwk.n !== 'string') return 0;
  const bytes = Buffer.from(jwk.n, 'base64url');
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i === bytes.length) return 0;
  return (bytes.length - i - 1) * 8 + (32 - Math.clz32(bytes[i]!));
}

/** Generate a fresh RS256 (RSA-3072) signing JWK with a unique `kid`. */
async function generateSigningJwk(): Promise<JWK> {
  const { privateKey } = await generateKeyPair('RS256', {
    extractable: true,
    modulusLength: RSA_SIGNING_BITS,
  });
  const jwk = await exportJWK(privateKey);
  jwk.use = 'sig';
  jwk.alg = 'RS256';
  // Date.now() alone can collide when a rotation happens in the same
  // millisecond as the original generation; suffix with randomness.
  jwk.kid = `citrate-${Date.now()}-${randomUUID().slice(0, 8)}`;
  return jwk;
}

/**
 * Load an RS256 JWKS from disk, or generate one and persist it. Returns the
 * private JWKS in the shape oidc-provider expects (`jwks.keys`).
 *
 * Invariants (FUA-IDENTITY-06):
 *  - `keys[0]` is the ACTIVE signing key (panva signs with the first suitable
 *    key; the SIWE direct path is handed `keys[0]` explicitly).
 *  - Any further keys are published-but-retiring: served by `/jwks` so
 *    outstanding tokens keep verifying, never used to sign.
 *  - The file is asserted/repaired to mode 0600 on every load, failing closed
 *    when it cannot be restricted.
 */
export async function loadOrCreateJwks(
  path: string = defaultJwksPath(),
): Promise<PersistedJwks> {
  if (existsSync(path)) {
    assertJwksFileMode(path);
    const raw = readFileSync(path, 'utf8');
    const parsed = JSON.parse(raw) as PersistedJwks;
    if (Array.isArray(parsed.keys) && parsed.keys.length > 0) {
      // AUTH-HARDEN: an active signer under RSA-3072 (every key generated before
      // 2026-12-08 is 2048) is rotated out on load. The old key stays published as the
      // retiring verify-only key, so tokens it already signed keep their overlap window.
      if (rsaModulusBits(parsed.keys[0]!) < RSA_SIGNING_BITS) {
        const next: PersistedJwks = {
          keys: [await generateSigningJwk(), parsed.keys[0]!],
        };
        persistJwks(next, path);
        return next;
      }
      return parsed;
    }
  }

  const jwks: PersistedJwks = { keys: [await generateSigningJwk()] };
  persistJwks(jwks, path);
  return jwks;
}

/**
 * Rotate the signing key with an overlap window (FUA-IDENTITY-06): a fresh
 * JWK becomes the active signer (`keys[0]`) while the previous signer stays
 * published as a verify-only retiring key. A subsequent rotation drops it —
 * the publish window is {@link MAX_PUBLISHED_JWKS} keys deep, so run two
 * rotations at least one ID-token TTL apart to fully retire a key. Ops
 * entrypoint: `npm run rotate-key` (see `docs/KEY_MANAGEMENT.md`).
 */
export async function rotateJwks(
  path: string = defaultJwksPath(),
): Promise<PersistedJwks> {
  const current = await loadOrCreateJwks(path);
  const next: PersistedJwks = {
    keys: [await generateSigningJwk(), ...current.keys].slice(
      0,
      MAX_PUBLISHED_JWKS,
    ),
  };
  persistJwks(next, path);
  return next;
}

/**
 * The host (authority) a SIWE message must be bound to (EIP-4361 `domain`),
 * derived from an issuer URL. For `https://auth.citrate.ai` this is
 * `auth.citrate.ai`; for `http://127.0.0.1:42817` it is `127.0.0.1:42817`.
 * Domain binding is the anti-phishing control: a message signed for some other
 * site cannot be replayed against this authority.
 */
export function siweDomainFromIssuer(issuer: string): string {
  return new URL(issuer).host;
}

/**
 * The environment surface {@link assertProductionConfig} inspects. Passed in
 * (rather than read from `process.env` inside) so the check is pure and
 * unit-testable: a test constructs each bad case explicitly.
 */
export interface ConfigEnv {
  NODE_ENV?: string;
  CITRATE_ENV?: string;
  COOKIE_KEYS?: string;
  ISSUER_URL?: string;
  EXPLORER_ORIGIN?: string;
  DASHBOARD_ORIGIN?: string;
  /** Hosted memrizz web origin (formerly Mnemosyne). Widens CORS and is the
   * memrizz RP redirect origin; validated for a local host like the others. */
  MEMRIZZ_ORIGIN?: string;
  /** Hosted Citrate Atlas web origin (docs.citrate.ai). Widens CORS + is the Atlas
   * RP redirect origin; validated for a local host like the others. */
  ATLAS_ORIGIN?: string;
  /** Hosted investor data-room web origin (dataroom.citrate.ai). Widens CORS + is
   * the data-room RP redirect origin; validated for a local host like the others. */
  DATAROOM_ORIGIN?: string;
  /** Hosted American Learning Federation applicant origin (www.citrate.ai). Widens
   * CORS + is the federation RP redirect origin; validated for a local host. */
  FEDERATION_ORIGIN?: string;
  /** Hosted citrate-comms web origin (comms.citrate.ai). Widens CORS + is the
   * comms-web RP redirect origin; validated for a local host like the others. */
  COMMS_WEB_ORIGIN?: string;
  /** Hosted ALF member-portal origin (alf.citrate.ai). Widens CORS + is the
   * alf-portal-web RP redirect origin; validated for a local host like the others. */
  ALF_PORTAL_ORIGIN?: string;
  /** Buyer webapp / radar / core-membership RP origins (PBA-L3a-007: validated too). */
  BUYER_WEBAPP_ORIGIN?: string;
  RADAR_ORIGIN?: string;
  CORE_MEMBERSHIP_ORIGIN?: string;
  /**
   * Optional hosted citrate-studio web origin. Only used to widen the CORS
   * allow-list; never required (studio is native-first). Validated for a local
   * host the same way the other RP origins are when present.
   */
  STUDIO_ORIGIN?: string;
  /**
   * Optional WalletConnect Cloud project id for the QR / mobile connector on the
   * SIWE interaction page. NOT fail-closed: unset simply hides the WalletConnect
   * button (injected login still works), so the prod gate never requires it.
   */
  WALLETCONNECT_PROJECT_ID?: string;
  /**
   * Postgres connection string backing the KYC claim store (TD-2). Unset is fine
   * in dev (in-memory store + a warning); in production it MUST be set or the
   * authority refuses to boot — see {@link assertProductionConfig}.
   */
  DATABASE_URL?: string;
  /** VERI in-house KYC provider selection + secrets (ADR-2026-07-01-kyc-inhouse-provider). */
  KYC_PROVIDER?: string;
  KYC_MASTER_KEY?: string;
  KYC_SESSION_SECRET?: string;
  KYC_INHOUSE_WEBHOOK_SECRET?: string;
  /** Master-key custody (AV-S7/ADR-AV-4): 'env' (default) or 'kms'. */
  KYC_MASTER_KEY_SOURCE?: string;
  /** Opt-in prod gate (default off): refuse the plaintext env master key in prod. */
  KYC_REQUIRE_KMS?: string;
  /** Self-hosted ONNX inference service (PAD/face-match/OCR). Unset → engine fails closed. */
  KYC_INFERENCE_URL?: string;
  /**
   * Redis connection string backing the HA / restart-safe authority state: the
   * panva persistent adapter (sessions/grants/tokens/interactions), the
   * single-use SIWE nonce store, and the cross-instance logout session bus.
   * Unset is fine in dev (in-memory nonce/bus + panva's in-memory adapter + a
   * warning); in production it MUST be set or the authority refuses to boot
   * (same posture as DATABASE_URL / COOKIE_KEYS) — see
   * {@link assertProductionConfig}.
   */
  REDIS_URL?: string;
}

/** A host is "local" if it is localhost / a loopback / `.local` / unspecified. */
function isLocalHost(host: string): boolean {
  const h = host.toLowerCase();
  // Strip any :port for the bare-host comparisons.
  const bare = h.includes(':') ? h.slice(0, h.indexOf(':')) : h;
  return (
    bare === 'localhost' ||
    bare === '127.0.0.1' ||
    bare === '::1' ||
    bare === '0.0.0.0' ||
    bare.endsWith('.local') ||
    bare.endsWith('.localhost')
  );
}

/** True iff `url` parses with the https: scheme. */
function isHttpsUrl(url: string): boolean {
  try {
    return new URL(url).protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * PBA-L3a-007: the RP origin env vars that feed CORS + redirect URIs and are
 * validated by {@link assertProductionConfig}.
 */
export const RP_ORIGIN_ENV_VARS = [
  'EXPLORER_ORIGIN',
  'DASHBOARD_ORIGIN',
  'MEMRIZZ_ORIGIN',
  'ATLAS_ORIGIN',
  'DATAROOM_ORIGIN',
  'FEDERATION_ORIGIN',
  'COMMS_WEB_ORIGIN',
  'ALF_PORTAL_ORIGIN',
  'BUYER_WEBAPP_ORIGIN',
  'RADAR_ORIGIN',
  'CORE_MEMBERSHIP_ORIGIN',
] as const;

/** True iff `url` is parseable and points at a local/loopback host. */
function isLocalUrl(url: string | undefined): boolean {
  if (!url) return false;
  try {
    return isLocalHost(new URL(url).host);
  } catch {
    // Unparseable → treat as local so production refuses to start on garbage.
    return true;
  }
}

/**
 * TD-1 — fail-closed production config gate.
 *
 * In production (`NODE_ENV==='production'` OR `CITRATE_ENV==='production'`) this
 * THROWS when any deploy-unsafe default is still in place, so the authority
 * refuses to boot rather than silently signing cookies / discovery with a known
 * dev secret. Production rejects when ANY of:
 *   - COOKIE_KEYS is unset, equals the dev default, or has any key < 32 chars;
 *   - ISSUER_URL is unset or points at a localhost / loopback host;
 *   - EXPLORER_ORIGIN or DASHBOARD_ORIGIN points at a localhost / loopback host;
 *   - DATABASE_URL is unset (TD-2: KYC claims would land in a volatile in-memory
 *     Map — data loss on restart, no multi-instance — instead of a database).
 *
 * Outside production it never throws; it collects the same problems and (if the
 * caller wants) returns them as warnings — the dev defaults stay usable.
 *
 * Pure: it reads only the passed-in `env`, so a unit test can drive every branch.
 */
export function assertProductionConfig(env: ConfigEnv): { warnings: string[] } {
  const isProd =
    isProductionEnv(env);

  const problems: string[] = [];
  /** Non-fatal production notices (PBA-L3a-007: unset RP origins). */
  const notices: string[] = [];

  // --- COOKIE_KEYS ---
  const rawCookieKeys = env.COOKIE_KEYS;
  if (rawCookieKeys === undefined || rawCookieKeys.trim() === '') {
    problems.push('COOKIE_KEYS is unset (cookie forgery if deployed unset)');
  } else {
    const keys = rawCookieKeys
      .split(',')
      .map((k) => k.trim())
      .filter(Boolean);
    if (keys.length === 0) {
      problems.push('COOKIE_KEYS contains no usable keys');
    } else {
      if (keys.includes(DEV_DEFAULT_COOKIE_KEY)) {
        problems.push(
          `COOKIE_KEYS still contains the dev-default key "${DEV_DEFAULT_COOKIE_KEY}"`,
        );
      }
      const tooShort = keys.filter((k) => k.length < MIN_COOKIE_KEY_LENGTH);
      if (tooShort.length > 0) {
        problems.push(
          `COOKIE_KEYS has ${tooShort.length} key(s) shorter than ${MIN_COOKIE_KEY_LENGTH} chars`,
        );
      }
    }
  }

  // --- ISSUER_URL ---
  if (!env.ISSUER_URL || env.ISSUER_URL.trim() === '') {
    problems.push('ISSUER_URL is unset');
  } else if (isLocalUrl(env.ISSUER_URL)) {
    problems.push(`ISSUER_URL points at a local host: ${env.ISSUER_URL}`);
  }

  // --- RP origins (PBA-L3a-007) ---
  // Every RP origin feeds the credentialed-CORS allowlist and that RP's
  // redirect / post-logout URIs. A SET origin must be https and non-local; an
  // UNSET one is dropped in production (rpOrigin → undefined: no CORS echo, no
  // redirect URI) and reported here so the omission is visible at boot.
  for (const name of RP_ORIGIN_ENV_VARS) {
    const raw = env[name];
    const value = raw?.trim();
    if (!value) {
      if (isProd) notices.push(`${name} is unset — that RP gets no CORS and no redirect URI (fail closed)`);
      continue;
    }
    if (isLocalUrl(value)) {
      problems.push(`${name} points at a local host: ${value}`);
    } else if (!isHttpsUrl(value)) {
      problems.push(`${name} must be an https origin in production: ${value}`);
    }
  }
  // STUDIO_ORIGIN is optional (studio is native-first). Only validated when set.
  if (env.STUDIO_ORIGIN && env.STUDIO_ORIGIN.trim() !== '') {
    if (isLocalUrl(env.STUDIO_ORIGIN)) {
      problems.push(`STUDIO_ORIGIN points at a local host: ${env.STUDIO_ORIGIN}`);
    } else if (!isHttpsUrl(env.STUDIO_ORIGIN)) {
      problems.push(`STUDIO_ORIGIN must be an https origin in production: ${env.STUDIO_ORIGIN}`);
    }
  }

  // --- DATABASE_URL (TD-2) ---
  // Fail closed in production when the KYC store has no database to back it: an
  // unset DATABASE_URL would silently fall back to the in-memory Map (data loss
  // on restart, no multi-instance). Same posture as COOKIE_KEYS.
  if (!env.DATABASE_URL || env.DATABASE_URL.trim() === '') {
    problems.push(
      'DATABASE_URL is unset (KYC claims would use the in-memory store — data ' +
        'loss on restart, no multi-instance; TD-2)',
    );
  }

  // --- REDIS_URL (HA / restart-safe) ---
  // Fail closed in production when there is no Redis to back the persistent panva
  // adapter + single-use nonce + cross-instance logout bus: an unset REDIS_URL
  // would silently fall back to in-memory state (sessions/grants/tokens lost on
  // restart, nonces only single-instance, logout not cascading across instances).
  // Same posture as DATABASE_URL / COOKIE_KEYS.
  if (!env.REDIS_URL || env.REDIS_URL.trim() === '') {
    problems.push(
      'REDIS_URL is unset (sessions/grants/tokens would use panva\'s in-memory ' +
        'adapter and nonces/logout-bus would be in-process — state lost on ' +
        'restart, not multi-instance / HA)',
    );
  }

  // --- In-house KYC provider (VERI) ---
  // When KYC_PROVIDER=inhouse, Citrate is the data controller and seals PII with
  // KYC_MASTER_KEY. Fail closed if the provider is selected without the secrets it
  // needs to be server-blind, or booting the store would throw at request time.
  // See ADR-2026-07-01-kyc-inhouse-provider / -kyc-data-controller-reversal.
  if (env.KYC_PROVIDER?.trim() === 'inhouse') {
    if (!env.KYC_MASTER_KEY || env.KYC_MASTER_KEY.trim() === '') {
      problems.push(
        'KYC_PROVIDER=inhouse but KYC_MASTER_KEY is unset (the in-house KYC store ' +
          'cannot seal PII without the 32-byte master key; `openssl rand -base64 32`)',
      );
    }
    if (!env.KYC_SESSION_SECRET || env.KYC_SESSION_SECRET.trim() === '') {
      problems.push('KYC_PROVIDER=inhouse but KYC_SESSION_SECRET is unset (capture tokens cannot be signed)');
    }
    if (!env.KYC_INHOUSE_WEBHOOK_SECRET || env.KYC_INHOUSE_WEBHOOK_SECRET.trim() === '') {
      problems.push('KYC_PROVIDER=inhouse but KYC_INHOUSE_WEBHOOK_SECRET is unset (decision webhook cannot be verified)');
    }
    // The inference service (if configured) must be a real, non-local https origin —
    // it processes decrypted ID + face images and must live on US infra (D5), not a
    // dev host. Unset is allowed: the engine then fails closed to needs-review.
    if (env.KYC_INFERENCE_URL && isLocalUrl(env.KYC_INFERENCE_URL)) {
      problems.push(`KYC_INFERENCE_URL points at a local host: ${env.KYC_INFERENCE_URL}`);
    }
    // Key custody (AV-S7 / HAR-244 / ADR-AV-4). OPT-IN prod gate: once KMS is wired,
    // set KYC_REQUIRE_KMS=true to REFUSE the plaintext env master key in prod. Default
    // (unset) preserves today's env-key behavior — the live decrypt path is unchanged
    // until the KMS backend (AV-S7 WP-2) is deployed and this flag is turned on.
    const requireKms = ['1', 'true', 'yes'].includes((env.KYC_REQUIRE_KMS ?? '').trim().toLowerCase());
    if (requireKms && (env.KYC_MASTER_KEY_SOURCE ?? 'env').trim().toLowerCase() !== 'kms') {
      problems.push(
        'KYC_REQUIRE_KMS is set but KYC_MASTER_KEY_SOURCE is not "kms" — refusing the ' +
          'plaintext env master key in production (HAR-244/ADR-AV-4). Wire the KMS backend ' +
          'and set KYC_MASTER_KEY_SOURCE=kms, or unset KYC_REQUIRE_KMS.',
      );
    }
  }

  if (isProd && problems.length > 0) {
    throw new Error(
      'Refusing to start in production with unsafe config (TD-1):\n  - ' +
        problems.join('\n  - '),
    );
  }

  return { warnings: [...problems, ...notices] };
}

/** Matches a canonical lowercase UUID (the shape `users.id` takes). */
const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/**
 * Live KYC claim fields for an OIDC accountId, read fresh at claims() time.
 *
 * The KYC store is keyed on the OIDC accountId — which `/kyc/start` (WP-C)
 * hands the vendor as `externalUserId`, and which the `/kyc/_set` webhook
 * writes back under. For SIWE subs the accountId IS the EIP-55 address; for
 * UUID-keyed subs (passkey / email-pw / Google) it is the user UUID. Either
 * way one human → one key → one KYC record, so both account shapes resolve
 * verification identically (COMP-S1 seam, unblocked once EW-S1 gave every
 * account shape a wallet). panva calls claims() afresh per /userinfo, so a
 * revoke or an expiry that lands after a token was minted is reflected on the
 * next call.
 */
async function kycClaimFields(accountId: string): Promise<{
  kyc_status: KycStatus | 'none' | 'expired';
  kyc_verified_at?: string;
  kyc_expires_at?: string;
}> {
  const claim = await getKycStore().get(accountId);
  const kyc_status: KycStatus | 'none' | 'expired' = claim
    ? effectiveVerified(claim)
      ? 'verified'
      : claim.status === 'verified'
        ? 'expired'
        : claim.status
    : 'none';
  return {
    kyc_status,
    kyc_verified_at: claim?.verified_at,
    kyc_expires_at: claim?.expires_at,
  };
}

/**
 * The `wallets` claim (IDP-S3): the identity's primary wallet first,
 * then every registry-linked wallet (proof-verified, in link order,
 * deduped). Read at claims() time so links/unlinks reflect on the next
 * /userinfo call without re-login.
 */
async function linkedWalletsFor(
  sub: string,
  primary: string | undefined,
): Promise<string[]> {
  const out: string[] = [];
  const seen = new Set<string>();
  if (primary) {
    out.push(primary);
    seen.add(primary.toLowerCase());
  }
  for (const w of await getWalletRegistry().list(sub)) {
    if (!seen.has(w.address)) {
      out.push(getAddress(w.address));
      seen.add(w.address);
    }
  }
  return out;
}

/**
 * Account resolver — both SIWE (wallet-bound) and password / WebAuthn
 * (user-UUID-bound).
 *
 * Two `sub` shapes flow through here:
 *
 *   - EIP-55 wallet address (SIWE, IDP-S1.5). The wallet IS the identity:
 *     `wallet_address` + `wallets` are populated from `sub`. KYC is keyed
 *     on the address.
 *   - User UUID (WP-6 email/password + WebAuthn). Identity is the user
 *     record; no wallet binding yet (the user enrolls a Citrate smart
 *     wallet later from the dashboard, after which `primary_wallet` will
 *     populate the wallet claims). `wallet_address` / `wallets` are
 *     omitted; KYC is not yet looked up for UUID subs (they have no
 *     wallet to key on).
 *
 * Both the OIDC interaction-resume path and the direct-token path call
 * this, so claims are identical regardless of how the login was driven.
 */
export const findAccount: FindAccount = async (_ctx, sub, token): Promise<Account | undefined> => {
  // PBA-L3a-008: a token (refresh grant, /userinfo, code exchange) issued before
  // the account's epoch (password reset / log-out-everywhere) resolves to no
  // account, which panva turns into invalid_grant / invalid_token.
  if (token && (await isRevokedByEpoch(sub, tokenAuthSec(token as { iiat?: unknown; iat?: unknown })))) {
    return undefined;
  }
  const isUuid = UUID_RE.test(sub);
  const accountId = isUuid ? sub : isAddress(sub) ? getAddress(sub) : sub;
  return {
    accountId,
    async claims() {
      if (isUuid) {
        // UUID-keyed user (passkey / email-pw / Google sign-in). Per
        // EW-S1 the smart wallet exists counterfactually from signup:
        // `wallet_address` is the CREATE2 prediction for this userId
        // (deployed lazily on the first UserOp), unless the user has
        // explicitly bound a wallet (`primary_wallet`), which wins.
        // When the AA env is not configured (dev), the claim is
        // omitted and RPs treat absence as "no wallet bound".
        // `signing_method` is the most recent successful sign-in
        // method persisted by the auth routes; per-session method
        // remains the standard `amr` claim. KYC is not yet keyed on
        // UUIDs (the vendor attaches verification to a wallet).
        const rec = await getUserStore().findById(accountId);
        // A BOUND wallet is one whose control the member PROVED (the identity↔wallet
        // registry's EIP-191 challenge). A predicted one is the counterfactual
        // CREATE2 smart-wallet address — well-formed, but no private key exists for
        // it and no contract is deployed there.
        //
        // `wallet_bound` exists because an RP CANNOT TELL THEM APART from the
        // address alone, and the difference is money: on 2026-07-28 the membership
        // treasury bond-funded an unspendable address and the SALT was lost. Any RP
        // that PAYS this address must require `wallet_bound: true`.
        const walletBound = Boolean(rec?.primaryWallet);
        const wallet = walletBound
          ? getAddress(rec!.primaryWallet!)
          : predictedWalletForAccount(accountId);
        const linked = await linkedWalletsFor(accountId, wallet);
        // KYC is keyed on the OIDC accountId (the UUID here), which is exactly
        // the `externalUserId` /kyc/start handed the vendor. Surface it live —
        // the smart wallet exists counterfactually from signup, so a UUID-keyed
        // user is as KYC-able as a SIWE one (COMP-S1 seam, post-EW-S1).
        const kyc = await kycClaimFields(accountId);
        // Centralized access tier (DGX_AUTHSPINE §3): mint the entitlement claim
        // from the entitlements roster (KYC-gated). Absent → RP resolves Public.
        const ent = await resolveEntitlementClaim(
          accountId,
          wallet ?? null,
          rec?.email ?? null,
          kyc.kyc_status,
          rec?.emailVerified ?? false, // F-01: only a verified email matches a grant
        );
        return {
          sub: accountId,
          // `email`/`email_verified` (OIDC standard, under the `profile` map) —
          // emitted for UUID accounts that have an email (email-pw / Google).
          // RPs (e.g. the data room) read these; absent for passkey-only or SIWE.
          ...(rec?.email
            ? { email: rec.email, email_verified: rec.emailVerified }
            : {}),
          ...(wallet ? { wallet_address: wallet, wallet_bound: walletBound } : {}),
          ...(linked.length > 0 ? { wallets: linked } : {}),
          ...(rec?.lastSigningMethod
            ? { signing_method: rec.lastSigningMethod }
            : {}),
          ...kyc,
          ...(ent ? { [ENTITLEMENT_CLAIM]: ent } : {}),
        };
      }
      // Wallet-bound path (SIWE). Same live KYC read as the UUID path, keyed
      // on the accountId (here the EIP-55 address).
      const kyc = await kycClaimFields(accountId);
      const ent = await resolveEntitlementClaim(
        accountId,
        accountId,
        null,
        kyc.kyc_status,
      );
      return {
        sub: accountId,
        wallet_address: accountId,
        // A SIWE sub IS its address — control was proven by the login signature.
        wallet_bound: true,
        wallets: await linkedWalletsFor(accountId, accountId),
        signing_method: 'siwe',
        ...kyc,
        ...(ent ? { [ENTITLEMENT_CLAIM]: ent } : {}),
      };
    },
  };
};

/**
 * Build the oidc-provider configuration for the Citrate authority.
 *
 * Reference relying party is `citrate-explorer` (IDP-S1). It is a PUBLIC client
 * (no secret) that uses Authorization Code + PKCE (S256). Refresh-token rotation
 * and token revocation are enabled per the security must-haves.
 *
 * @param redis when provided (REDIS_URL set), the persistent {@link RedisAdapter}
 *   is installed so sessions/grants/tokens/interactions survive restart and work
 *   multi-instance. When omitted (dev) panva's default in-memory adapter is used,
 *   leaving the existing single-instance behaviour unchanged.
 */
export async function buildConfiguration(
  redis?: RedisLike,
): Promise<Configuration> {
  const jwks = await loadOrCreateJwks();
  const orchardSignedOutUri = envFlag('ORCHARD_SIGNED_OUT_URI');
  // Read once per provider so a bad value refuses to boot.
  const sessionLifetime = sessionLifetimeFromEnv();

  return {
    jwks,
    // AUTH-HARDEN: advertise the dual RS256 + ML-DSA-65 signature (non-standard metadata;
    // Citrate RPs read it, others ignore it). The PQ key rides `/jwks` (src/dual-jws.ts).
    discovery: { ...DUAL_JWS_DISCOVERY },
    // HA / restart-safe: persist all authority state in Redis when configured.
    // Omitting `adapter` (dev, no REDIS_URL) keeps panva's in-memory adapter.
    ...(redis ? { adapter: createRedisAdapterFactory(redis) } : {}),
    // SIWE login resolves the authenticated wallet address → OIDC account, and
    // populates the `wallet_address` / `wallets` claims (IDP-S1.5).
    findAccount,
    clients: [
      {
        // Commons keeps authorization server-side. No refresh grant, wallet
        // operations, privileged consent bypass or wildcard redirect.
        client_id: 'citrate-commons',
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        grant_types: ['authorization_code'],
        response_types: ['code'],
        redirect_uris: ['https://commons.citrate.ai/auth/callback'],
        scope: 'openid',
      },
      {
        client_id: 'citrate-explorer',
        // Public client → no secret; PKCE carries the proof-of-possession.
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          // Web callback for the configured (local/dev) explorer origin. The
          // explorer redirects to `${EXPLORER_ORIGIN}/auth/callback` — this must
          // match byte-for-byte or panva rejects the /auth request.
          ...originUris(EXPLORER_ORIGIN, CALLBACK_PATH),
          // Hosted production explorer.
          `https://explorer.citrate.ai${CALLBACK_PATH}`,
          // Loopback for native/CLI flows (RFC 8252).
          LOOPBACK_REDIRECT,
        ],
        // `offline_access` lets the explorer request a refresh token; combined
        // with the `refresh_token` grant + rotateRefreshToken below that gives
        // rotating refresh tokens (a security must-have).
        scope: 'openid profile wallet kyc offline_access',
      },
      {
        // citrate-radar — founder reference dApp (RADAR handoff T-1,
        // handoffs/RADAR_IDENTITY_HANDOFF_2026-07-14.md). Same posture as
        // the explorer: PUBLIC client (no secret), Authorization Code +
        // PKCE (S256, enforced globally below), rotating refresh tokens.
        // Radar uses the token against /aa/enroll-validator and
        // /aa/register-wallet for the gasless passport mint.
        client_id: 'citrate-radar',
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          ...originUris(RADAR_ORIGIN, CALLBACK_PATH),
          `https://citrate-radar.vercel.app${CALLBACK_PATH}`,
          LOOPBACK_REDIRECT,
        ],
        scope: 'openid profile wallet offline_access',
      },
      {
        // core-membership — Phase-D membership money-path service (handoff
        // PHASE_D_DGX_OPERATOR_HANDOFF_2026-07-14 B.1). Same posture as the
        // explorer/radar: PUBLIC client (no secret), Authorization Code +
        // PKCE (S256, enforced globally below), rotating refresh tokens.
        //
        // Registered to match the SERVICE's own auth config (core-membership
        // src/lib/auth/config.ts): redirectPath `/auth/callback` and scope
        // `openid profile wallet kyc offline_access`. NOTE: the handoff prose
        // asked for `/api/auth/callback` + scope `...kyc entitlement...`, but
        // (a) the service code uses `/auth/callback`, and (b) the authority
        // exposes no `entitlement` scope — entitlement ships as an always-on
        // claim (`https://citrate.ai/entitlement`), so the code's scope is the
        // correct, working one. Registered against the code, not the prose.
        client_id: 'core-membership',
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          ...originUris(CORE_MEMBERSHIP_ORIGIN, CALLBACK_PATH),
          // Canonical production domain (DNS CNAME → core-membership.vercel.app).
          // Hardcoded so login works regardless of how CORE_MEMBERSHIP_ORIGIN is
          // set on a given authority instance.
          `https://membership.citrate.ai${CALLBACK_PATH}`,
          // Direct Vercel origin kept as a fallback (previews / pre-DNS).
          `https://core-membership.vercel.app${CALLBACK_PATH}`,
          LOOPBACK_REDIRECT,
        ],
        scope: 'openid profile wallet kyc offline_access',
      },
      {
        // kyc-admin-console — the operator console at /admin/kyc.
        //
        // The console authorises off the IdP's OWN session cookie
        // (`provider.Session.get`), NOT off this client's tokens. But a session
        // only exists once someone completes a login interaction HERE, and
        // nothing could start one for the console: it answered an unauthenticated
        // browser with a JSON 403 and no way forward, so an operator could never
        // reach it without first signing in to some unrelated app in the same
        // browser. This client exists purely so the console can bounce a visitor
        // through a normal authorization flow and land them back with a session.
        //
        // Same-origin with the issuer: the only redirect_uri is on the authority
        // itself, so this client cannot be used to ferry a code anywhere else.
        // No refresh_token grant — the console holds no long-lived credential and
        // re-authenticates whenever the IdP session lapses. Authorisation is still
        // the KYC_ADMIN_SUBS allowlist; logging in proves WHO you are, never that
        // you may adjudicate.
        client_id: 'kyc-admin-console',
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        grant_types: ['authorization_code'],
        response_types: ['code'],
        redirect_uris: [`${ISSUER_URL}/admin/kyc/callback`],
        scope: 'openid',
      },
      {
        // citrate-dashboard — second first-party relying party (IDP-S5b). Same
        // posture as the explorer: PUBLIC client (no secret), Authorization Code
        // + PKCE (S256, enforced globally below), rotating refresh tokens.
        client_id: 'citrate-dashboard',
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          // Web callback for the configured (local/dev) dashboard origin.
          ...originUris(DASHBOARD_ORIGIN, CALLBACK_PATH),
          // Hosted production dashboard.
          `https://dashboard.citrate.ai${CALLBACK_PATH}`,
          // Loopback for native/CLI flows (RFC 8252).
          LOOPBACK_REDIRECT,
        ],
        // `kyc` is available (advertised below) but NOT required for the
        // dashboard's baseline `openid profile wallet`; offline_access enables
        // the refresh_token grant the same way it does for the explorer.
        scope: 'openid profile wallet kyc offline_access',
      },
      {
        // citrate-buyer-webapp — the marketplace buyer app (AUTHSPINE S3-WP1).
        // Same posture as explorer/dashboard: PUBLIC client (no secret),
        // Authorization Code + PKCE (S256, enforced globally below), rotating
        // refresh tokens via offline_access. Identity is on the spine; Privy is
        // retained only as the in-app wallet/signer (it never talks to /token).
        client_id: 'citrate-buyer-webapp',
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          // Web callback for the configured (local/dev) buyer-webapp origin.
          ...originUris(BUYER_WEBAPP_ORIGIN, CALLBACK_PATH),
          // Hosted buyer-webapp (Vercel) — replace/extend when a custom
          // *.citrate.ai domain lands (set BUYER_WEBAPP_ORIGIN to it).
          `https://citrate-buyer-webapp.vercel.app${CALLBACK_PATH}`,
          // Loopback for native/CLI flows (RFC 8252).
          LOOPBACK_REDIRECT,
        ],
        post_logout_redirect_uris: [
          ...originUris(BUYER_WEBAPP_ORIGIN, ''),
          ...originUris(BUYER_WEBAPP_ORIGIN, '/'),
          'https://citrate-buyer-webapp.vercel.app',
          'https://citrate-buyer-webapp.vercel.app/',
        ],
        scope: 'openid profile wallet kyc offline_access',
      },
      {
        // memrizz — the federated agent-memory webapp (formerly "Mnemosyne").
        // Hosted web RP, same posture as explorer/dashboard: PUBLIC client (no
        // secret), Authorization Code + PKCE (S256, enforced globally below),
        // rotating refresh tokens via offline_access. The Vercel BFF forwards the
        // user's id_token (aud = client_id `memrizz`) to mem-gateway, which
        // independently re-verifies it (iss + aud + exp, RS256) — so this
        // client_id and the gateway's OIDC_AUDIENCE must stay in lockstep.
        client_id: 'memrizz',
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        // device_code added for headless agents (RFC 8628); keeps aud=memrizz so
        // the mem-gateway OIDC verifier accepts device-obtained id_tokens as-is.
        grant_types: [
          'authorization_code',
          'refresh_token',
          'urn:ietf:params:oauth:grant-type:device_code',
        ],
        response_types: ['code'],
        redirect_uris: [
          // Web callback for the configured (local/dev) memrizz origin.
          ...originUris(MEMRIZZ_ORIGIN, CALLBACK_PATH),
          // Hosted production memrizz.
          `https://memrizz.citrate.ai${CALLBACK_PATH}`,
          // Loopback for native/CLI flows (RFC 8252).
          LOOPBACK_REDIRECT,
        ],
        // RP-initiated logout (GET /session/end, or the /logout alias) lands the
        // browser back on memrizz once the session ends. panva matches these
        // exactly, so register the bare origins (with + without trailing slash).
        post_logout_redirect_uris: [
          ...originUris(MEMRIZZ_ORIGIN, ''),
          ...originUris(MEMRIZZ_ORIGIN, '/'),
          'https://memrizz.citrate.ai',
          'https://memrizz.citrate.ai/',
        ],
        scope: 'openid profile wallet kyc offline_access',
      },
      {
        // citrate-comms-web — the trusted-tier web version of the agentic team
        // workspace (citrate-comms/webapp), hosted at comms.citrate.ai (+
        // citrate-comms-web.vercel.app). Hosted web RP, same posture as
        // explorer/dashboard/memrizz: PUBLIC client (no secret), Authorization Code
        // + PKCE (S256, enforced globally below), rotating refresh tokens via
        // offline_access. The Vercel BFF re-verifies the id_token (iss + aud =
        // client_id `citrate-comms-web`, exp, RS256) on every request AND enforces
        // email_verified before trusting the email claim (FWA-C6-01) — so this
        // client_id and the web app's OIDC_AUDIENCE must stay in lockstep.
        client_id: 'citrate-comms-web',
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          // Web callback for the configured (local/dev) comms-web origin.
          ...originUris(COMMS_WEB_ORIGIN, CALLBACK_PATH),
          // Hosted production comms-web.
          `https://comms.citrate.ai${CALLBACK_PATH}`,
          `https://citrate-comms-web.vercel.app${CALLBACK_PATH}`,
          // Loopback for native/CLI flows (RFC 8252).
          LOOPBACK_REDIRECT,
        ],
        post_logout_redirect_uris: [
          ...originUris(COMMS_WEB_ORIGIN, ''),
          ...originUris(COMMS_WEB_ORIGIN, '/'),
          'https://comms.citrate.ai',
          'https://comms.citrate.ai/',
        ],
        scope: 'openid profile wallet kyc offline_access',
      },
      {
        // citrate-atlas — the Citrate Atlas documentation app (citrate-docs),
        // hosted at docs.citrate.ai (+ citrate-atlas.vercel.app). Hosted web RP,
        // PUBLIC client (no secret), Authorization Code + PKCE (S256), rotating
        // refresh tokens via offline_access. NOTE the callback is the Next.js API
        // route `/api/auth/callback`, NOT the `/auth/callback` the other web RPs
        // use. Its `aud` is the client_id `citrate-atlas` (Atlas enforces aud).
        client_id: 'citrate-atlas',
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          // Configured (local/dev) Atlas origin.
          ...originUris(ATLAS_ORIGIN, '/api/auth/callback'),
          // Hosted production Atlas — custom domain + the Vercel alias.
          'https://docs.citrate.ai/api/auth/callback',
          'https://citrate-atlas.vercel.app/api/auth/callback',
        ],
        post_logout_redirect_uris: [
          ...originUris(ATLAS_ORIGIN, ''),
          ...originUris(ATLAS_ORIGIN, '/'),
          'https://docs.citrate.ai',
          'https://docs.citrate.ai/',
          'https://citrate-atlas.vercel.app',
          'https://citrate-atlas.vercel.app/',
        ],
        scope: 'openid profile wallet kyc offline_access',
      },
      {
        // citrate-dataroom — the investor data room, hosted at dataroom.citrate.ai
        // (+ the citrate-dataroom.vercel.app alias, kept for pre-DNS / preview
        // testing). Hosted web RP, PUBLIC client (no secret), Authorization Code +
        // PKCE (S256), rotating refresh tokens via offline_access. NOTE the callback
        // is the data room's custom path `/access/callback` — NOT `/auth/callback`
        // (the other web RPs) and NOT `/api/auth/callback` (atlas). Its `aud` is the
        // client_id `citrate-dataroom`, which the room re-verifies server-side.
        client_id: 'citrate-dataroom',
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          // Configured (local/dev) data-room origin.
          ...originUris(DATAROOM_ORIGIN, '/access/callback'),
          // Hosted production data room — custom domain + the Vercel alias.
          'https://dataroom.citrate.ai/access/callback',
          'https://citrate-dataroom.vercel.app/access/callback',
        ],
        post_logout_redirect_uris: [
          ...originUris(DATAROOM_ORIGIN, ''),
          ...originUris(DATAROOM_ORIGIN, '/'),
          'https://dataroom.citrate.ai',
          'https://dataroom.citrate.ai/',
          'https://citrate-dataroom.vercel.app',
          'https://citrate-dataroom.vercel.app/',
        ],
        scope: 'openid profile wallet kyc offline_access',
      },
      ...Object.entries(ORCHARD_CLIENTS).map(([client_id, origins]) => ({
        client_id,
        token_endpoint_auth_method: 'none' as const,
        application_type: client_id === 'citrate-orchard-preview' ? 'native' as const : 'web' as const,
        grant_types: ['authorization_code'],
        response_types: ['code' as const],
        redirect_uris: origins.map(origin => `${origin}/auth/callback`),
        // `/join?signed_out=1` is where the landing app's /auth/logout sends a
        // member after RP-initiated logout (exact match, query included).
        // Behind ORCHARD_SIGNED_OUT_URI=1; unset registers only `<origin>/`.
        post_logout_redirect_uris: origins.flatMap((origin) => [
          `${origin}/`,
          ...(orchardSignedOutUri ? [`${origin}${ORCHARD_SIGNED_OUT_PATH}`] : []),
        ]),
        scope: 'openid profile wallet',
      })),
      {
        // american-learning-federation — the public cooperative applicant flow on
        // the citrate-landing marketing site, hosted at www.citrate.ai (+ the
        // citrate.ai apex and the citrate-landing.vercel.app alias, kept for
        // pre-DNS / preview testing). Hosted web RP, PUBLIC client (no secret),
        // Authorization Code + PKCE (S256), rotating refresh tokens via
        // offline_access. NOTE the callback is the custom path `/alf/callback` —
        // NOT `/auth/callback` (the other web RPs), `/api/auth/callback` (atlas),
        // or `/access/callback` (dataroom). Its `aud` is the client_id
        // `american-learning-federation`, which the landing app re-verifies.
        client_id: 'american-learning-federation',
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          // Configured (local/dev) federation origin.
          ...originUris(FEDERATION_ORIGIN, '/alf/callback'),
          // Hosted production landing — www, apex, and the Vercel alias.
          'https://www.citrate.ai/alf/callback',
          'https://citrate.ai/alf/callback',
          'https://citrate-landing.vercel.app/alf/callback',
        ],
        post_logout_redirect_uris: [
          ...originUris(FEDERATION_ORIGIN, ''),
          ...originUris(FEDERATION_ORIGIN, '/'),
          'https://www.citrate.ai',
          'https://www.citrate.ai/',
          'https://citrate.ai',
          'https://citrate.ai/',
          'https://citrate-landing.vercel.app',
          'https://citrate-landing.vercel.app/',
        ],
        scope: 'openid profile wallet kyc offline_access',
      },
      {
        // alf-portal-web — the ALF member portal (citrate-alf-web), hosted at
        // alf.citrate.ai (+ citrate-alf-web.vercel.app for previews). Hosted web
        // RP, same posture as explorer/dashboard/comms-web: PUBLIC client (no
        // secret), Authorization Code + PKCE (S256, enforced globally below),
        // rotating refresh tokens via offline_access. Distinct from the
        // `american-learning-federation` applicant flow on the landing site —
        // this is the member portal app itself. Its `aud` is the client_id
        // `alf-portal-web`, which the portal BFF re-verifies on every request.
        client_id: 'alf-portal-web',
        token_endpoint_auth_method: 'none',
        application_type: 'web',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          // Configured (local/dev) portal origin.
          ...originUris(ALF_PORTAL_ORIGIN, CALLBACK_PATH),
          // Hosted production portal + the Vercel preview alias.
          `https://alf.citrate.ai${CALLBACK_PATH}`,
          `https://citrate-alf-web.vercel.app${CALLBACK_PATH}`,
          // Loopback for native/CLI flows (RFC 8252).
          LOOPBACK_REDIRECT,
        ],
        post_logout_redirect_uris: [
          ...originUris(ALF_PORTAL_ORIGIN, ''),
          ...originUris(ALF_PORTAL_ORIGIN, '/'),
          'https://alf.citrate.ai',
          'https://alf.citrate.ai/',
        ],
        scope: 'openid profile wallet kyc offline_access',
      },
      {
        // citrate-studio — the native agent-harness shell (Rust + Slint).
        // application_type: 'native' tells panva to apply RFC 8252 loopback
        // rules: a 127.0.0.1 / localhost redirect matches regardless of the
        // ephemeral port the app binds at runtime, which is exactly the native
        // loopback PKCE flow (see ADR-2026-06-04-auth-oidc-siwe in
        // citrate-studio). PUBLIC client (no secret), PKCE S256 enforced
        // globally below, rotating refresh tokens via offline_access.
        client_id: 'citrate-studio',
        token_endpoint_auth_method: 'none',
        application_type: 'native',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          // RFC 8252 loopback — panva matches any ephemeral port for these
          // 127.0.0.1 / localhost hosts when application_type is 'native'.
          `http://127.0.0.1${CALLBACK_PATH}`,
          `http://localhost${CALLBACK_PATH}`,
          // The fixed-port loopback (shared with the web RPs) as a fallback.
          LOOPBACK_REDIRECT,
        ],
        scope: 'openid profile wallet kyc offline_access',
      },
      {
        // citrate-core — the member desktop app (Tauri; citrate-core CORE-S1.1).
        // Same RFC 8252 native posture as citrate-studio: PUBLIC client (no
        // secret), application_type 'native' so panva matches the 127.0.0.1 /
        // localhost loopback redirects on whatever ephemeral port the app binds
        // at runtime, PKCE S256 enforced globally below, rotating refresh
        // tokens via offline_access. Loopback ONLY — no custom-scheme redirect
        // is registered (no existing native client uses one; the app's
        // `citrate-core://` deep-link scheme is a shell concern, not an OAuth
        // redirect).
        client_id: 'citrate-core',
        token_endpoint_auth_method: 'none',
        application_type: 'native',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          // RFC 8252 loopback — panva matches any ephemeral port for these
          // 127.0.0.1 / localhost hosts when application_type is 'native'.
          `http://127.0.0.1${CALLBACK_PATH}`,
          `http://localhost${CALLBACK_PATH}`,
          // The fixed-port loopback (shared with the web RPs) as a fallback.
          LOOPBACK_REDIRECT,
        ],
        scope: 'openid profile wallet kyc offline_access',
      },
      {
        // citrate-gui-native — the Tauri/Slint desktop wallet (EW-S1
        // WP-8 "Link this device"). Same RFC 8252 native posture as
        // citrate-studio: PUBLIC client, loopback redirects on any
        // ephemeral port, PKCE S256 enforced globally, rotating
        // refresh tokens via offline_access.
        client_id: 'citrate-gui-native',
        token_endpoint_auth_method: 'none',
        application_type: 'native',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: [
          `http://127.0.0.1${CALLBACK_PATH}`,
          `http://localhost${CALLBACK_PATH}`,
          LOOPBACK_REDIRECT,
        ],
        scope: 'openid profile wallet kyc offline_access',
      },
      // citrate-wallet-extension — Chrome MV3 popup (EW-S1 WP-9 "Link
      // this wallet"). chrome.identity.launchWebAuthFlow redirects to
      // the install-specific https://<ext-id>.chromiumapp.org URI, so
      // the client only registers when the deployment pins that URI
      // via WALLET_EXTENSION_REDIRECT_URI. PUBLIC client + PKCE S256.
      ...(WALLET_EXTENSION_REDIRECT_URI
        ? [
            {
              client_id: 'citrate-wallet-extension',
              token_endpoint_auth_method: 'none' as const,
              application_type: 'web' as const,
              grant_types: ['authorization_code', 'refresh_token'],
              response_types: ['code' as const],
              redirect_uris: [WALLET_EXTENSION_REDIRECT_URI],
              scope: 'openid profile wallet kyc offline_access',
            },
          ]
        : []),
    ],
    // `offline_access` is what turns on the `refresh_token` grant_type in panva
    // (lib/helpers/configuration.js): without a refresh-capable scope the
    // provider rejects a client that declares grant_types: ['…','refresh_token'].
    scopes: ['openid', 'profile', 'wallet', 'kyc', 'offline_access'],
    claims: {
      // `https://citrate.ai/entitlement` rides under `openid` (always granted) so
      // every RP gets the centralized access tier in the id_token without having
      // to request an extra scope. Minted only when the principal is on the
      // entitlements roster; absent otherwise (RP falls back to Public).
      // `acr` / `amr` (OIDC Core §2) are the login's own values, set by each
      // sign-in route (webauthn → ['webauthn'], password → ['pwd'], …). Listing
      // them under `openid` lets panva's claim mask keep them in every ID token
      // and advertises them in discovery; RPs that require a passkey or MFA
      // sign-in (the landing admin check) read `amr`. `auth_time` unchanged.
      openid: ['sub', 'acr', 'amr', ENTITLEMENT_CLAIM],
      profile: ['name', 'email', 'email_verified'],
      // Citrate extension: canonical wallet + linked wallets + the most
      // recent signing method, surfaced under the `wallet` scope (EW-S1
      // WP-6 seam — explorer/dashboard RPs + Lane B's PIN-S4 consume this
      // shape; keep it stable). Linked-wallets list grows in IDP-S3.
      wallet: ['wallet_address', 'wallet_bound', 'wallets', 'signing_method'],
      // IDP-KYC: live, revocable KYC status under its own `kyc` scope. These are
      // read from the KYC store at claims() time so /userinfo reflects the
      // CURRENT record (revocation/expiry), not a stale token snapshot. Record
      // holds NO PII — only status + dates (vendor holds PII; ADR-2026-06-03).
      kyc: ['kyc_status', 'kyc_verified_at', 'kyc_expires_at'],
    },
    cookies: {
      // Keys for signing/verifying interaction + session cookies so tampered
      // cookies are detected and ignored. In production set COOKIE_KEYS to a
      // comma-separated list of high-entropy secrets (supports rotation).
      keys: cookieKeys(),
      // panva defaults `_interaction` to `path=/interaction/<uid>` and
      // `_interaction_resume` to `path=/auth/<uid>`. That breaks every
      // sign-in flow whose form-submit hits a NON-`/interaction/<uid>/...`
      // route: a browser respects cookie path, so a `POST /siwe/verify` or
      // `POST /auth/password/register` from the interaction page arrives
      // *without* the cookie — `provider.interactionDetails` returns
      // `undefined`, the route bails with "no active interaction", sign-in
      // fails. Widening the path to `/` lets the cookie ride every same-
      // origin request to `auth.citrate.ai`.
      //
      // PBA-L3a-001: panva's DEFAULT for the long-lived `_session` cookie is
      // `SameSite=None` (lib/helpers/defaults.js) — this comment used to claim
      // `lax` while only `path` was overridden, so a cross-site form POST carried
      // the session. It is now pinned to `lax`: top-level GET navigations from an
      // RP to /auth and /session/end still carry it (SSO keeps working), while
      // cross-site POSTs, iframes and subresource requests do not. No Citrate RP
      // uses iframe silent-auth / check_session, which would need `none`. The
      // admin console adds its own SameSite=Strict cookie + CSRF token on top
      // (admin-kyc-routes.ts).
      long: { path: '/', sameSite: 'lax' },
      short: { path: '/' },
    },
    pkce: {
      // PKCE is MANDATORY for every client (red-team security must-have).
      required: () => true,
    },
    interactions: {
      policy: buildInteractionPolicy(),
      // Replace panva's generic dev login page (which cannot speak SIWE) with
      // our own SIWE interaction view, mounted at /interaction/:uid by
      // mountSiweRoutes. panva 303s the browser here when an /auth request needs
      // authentication; the page drives /siwe/challenge + /siwe/verify (Path A),
      // which resolves the interaction via provider.interactionResult.
      url(_ctx, interaction) {
        return `/interaction/${interaction.uid}`;
      },
    },
    features: {
      // Spec-compliant discovery is on by default; refresh + revocation explicit.
      revocation: { enabled: true },
      // IDP-S2 / TD-5: token introspection is how a relying party (and our logout
      // test) asks the authority whether a token is still active. After /logout
      // revokes a token, introspection reports { active: false } — that is the
      // "invalidates a token immediately" guarantee the cascade depends on.
      //
      // FUA-IDENTITY-08 (SECREM-02): every RP is a PUBLIC client
      // (token_endpoint_auth_method 'none'), so we cannot rely on client-secret
      // auth to scope introspection. Pin an explicit allowedPolicy: a client may
      // introspect ONLY tokens issued to itself — a caller asserting another
      // client's id gets { active: false }, closing the cross-client
      // token-activity probe. An RP checking its own token (the logout cascade)
      // is unaffected, since there token.clientId === client.clientId.
      introspection: {
        enabled: true,
        allowedPolicy: async (
          _ctx: unknown,
          client: { clientId: string },
          token: { clientId?: string },
        ): Promise<boolean> => token.clientId === client.clientId,
      },
      // devInteractions OFF: panva's built-in dev login page cannot perform a
      // SIWE signature. We serve our own interaction view (see interactions.url).
      devInteractions: { enabled: false },
      // RP-initiated logout (`/session/end`). RP_LOGOUT_SEAMLESS=1: a valid
      // id_token_hint for the browser's own account signs out with no extra
      // click, and confirming always ends the whole browser session (see
      // logout-ui.ts). Unset: panva's default pages, as before 2026-11-12.
      ...(rpLogoutSeamless()
        ? {
            rpInitiatedLogout: {
              enabled: true,
              logoutSource: logoutSource as never,
              postLogoutSuccessSource: postLogoutSuccessSource as never,
            },
          }
        : {}),
      // RFC 8628 Device Authorization Grant — for headless / server-side agents
      // (e.g. Hermes on citrate-agent-runtime) that cannot open a loopback
      // browser. The device POSTs /device/auth for a user_code, the human enters
      // it at the verification URI and completes the SAME SIWE/password login via
      // our interaction view, and the device polls /token with the device_code.
      // digits charset so a user can read the code aloud / type it easily.
      deviceFlow: {
        enabled: true,
        charset: 'digits',
        mask: '****-****',
      },
    },
    // Put scope-requested claims (notably `wallet_address` / `wallets`) directly
    // in the ID token even when an access token is co-issued. With the default
    // (true), the Authorization-Code flow would push those non-`sub` claims to
    // the userinfo endpoint only; relying parties like the explorer expect the
    // wallet identity inside the verifiable ID token, so we conform to that.
    conformIdTokenClaims: false,
    // Rotating refresh tokens: issue a fresh refresh token on every use.
    rotateRefreshToken: true,
    ttl: {
      AccessToken: 60 * 60,
      AuthorizationCode: 10 * 60,
      IdToken: 60 * 60,
      RefreshToken: 14 * 24 * 60 * 60,
      // PBA-L3a-013: pinned explicitly instead of inheriting library defaults.
      // A grant lasts as long as a refresh token; a login/consent interaction
      // one hour. The browser session: an idle window (SESSION_IDLE_TTL_SECONDS,
      // default 14 days, no longer than a refresh token) and an optional limit
      // from the last sign-in (SESSION_ABSOLUTE_TTL_SECONDS); see
      // auth/session-lifetime.ts. panva calls this on every save.
      Session: (_ctx: unknown, session: { loginTs?: number }) =>
        sessionTtlSeconds(sessionLifetime, session),
      Grant: 14 * 24 * 60 * 60,
      Interaction: 60 * 60,
    },
  };
}
