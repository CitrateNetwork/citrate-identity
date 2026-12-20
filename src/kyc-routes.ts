/**
 * KYC vendor-webhook routes (IDP-KYC).
 *
 * These two routes STAND IN for the real CLEAR/Sumsub webhook (which fires when a
 * user finishes — or loses — verification). In production the vendor POSTs here
 * (or to an equivalent handler) and we persist ONLY the claim record into the KYC
 * store; the vendor keeps the PII (ADR-2026-06-03 data-controller boundary).
 *
 *   POST /kyc/_set     → upsert {status, verified_at, expires_at, vendor_ref}
 *   POST /kyc/_revoke  → mark a wallet's KYC revoked immediately
 *
 * AUTH: both are guarded by a shared secret carried in `Authorization: Bearer
 * <KYC_WEBHOOK_SECRET>` (or the `X-KYC-Webhook-Secret` header). Without the
 * secret the request is rejected 401 and the store is NOT touched. The compare is
 * constant-time. Real vendors additionally HMAC-sign the body; the bearer shared
 * secret is the minimal real guard for this internal stand-in and the HMAC path
 * slots in at the same checkpoint.
 *
 * NO PII is ever accepted: only status/dates/vendor_ref are read off the body; any
 * other field is ignored, and the type system + store keep PII out.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import { timingSafeEqual } from 'node:crypto';
import type Provider from 'oidc-provider';
import {
  getKycStore,
  effectiveVerified,
  parseKycChecks,
  type KycClaim,
  type KycStatus,
} from './kyc.js';
import { getKycProvider } from './kyc-providers/index.js';
import { KYC_LEVELS, type KycLevel } from './kyc-providers/level-hints.js';
import { grantKycBaseline } from './entitlements.js';
import { sendKycApprovedEmail } from './kyc-mailer.js';
import { getUserStore } from './auth/stores.js';
import { predictedWalletForAccount } from './aa/wallet-claims.js';
import type { HandoffStore } from './handoff-store.js';
import { randomBytes } from 'node:crypto';
import { CAPTURE_BINDING_COOKIE, InhouseKycProvider } from './kyc-providers/inhouse.js';
import { CaseBusyError } from './kyc-cases-pg.js';

function toArray(h: number | string | string[] | undefined): string[] {
  if (h === undefined) return [];
  return Array.isArray(h) ? h : [String(h)];
}

export interface KycRouteOptions {
  /**
   * Shared secret the vendor webhook must present. Defaults to
   * `process.env.KYC_WEBHOOK_SECRET`. When neither is set the endpoints fail
   * CLOSED (every request is rejected) so a misconfigured deploy can't be driven
   * by an unauthenticated caller.
   */
  webhookSecret?: string;
}

/** Cookie that carries the post-KYC return URL from /kyc/start to /kyc/return. */
const KYC_RETURN_COOKIE = 'kyc_return';

/**
 * Explicit extra origins allowed to receive the user after KYC — for NON-`citrate.ai`
 * hosts (Vercel previews, local dev). Any https `citrate.ai` subdomain (and the apex)
 * is allowed automatically by {@link isAllowedReturnOrigin}, so new subdomains work
 * without a code change. Env `KYC_RETURN_ALLOWED_ORIGINS` (comma-separated https
 * origins) overrides this list. Validated on the way IN (/kyc/start) AND OUT
 * (/kyc/return), so a tampered cookie can only ever redirect to an allowed origin.
 */
function returnAllowlist(): string[] {
  // The authority's own origin is always allowed so the Account Hub (/account)
  // can round-trip through KYC (S1-WP3).
  const self = (process.env.ISSUER_URL || 'https://auth.citrate.ai').replace(/\/+$/, '');
  const env = process.env.KYC_RETURN_ALLOWED_ORIGINS;
  const base = env && env.trim()
    ? env.split(',').map((s) => s.trim()).filter(Boolean)
    : [
        'https://citrate-dataroom.vercel.app',
        'https://citrate-landing.vercel.app',
      ];
  return base.includes(self) ? base : [...base, self];
}

/**
 * True if `origin` may receive the user after KYC: any https `citrate.ai` subdomain
 * (or the apex) — all first-party Citrate properties — plus the explicit allowlist
 * (env override / Vercel previews / the authority's own origin).
 */
function isAllowedReturnOrigin(origin: string): boolean {
  if (returnAllowlist().includes(origin)) return true;
  try {
    const u = new URL(origin);
    if (u.protocol !== 'https:') return false;
    return u.hostname === 'citrate.ai' || u.hostname.endsWith('.citrate.ai');
  } catch {
    return false;
  }
}

/** A `return_to` is accepted only if it is an absolute https URL on an allowed origin. */
function validatedReturnTo(v: unknown): string | undefined {
  if (typeof v !== 'string' || v.length === 0) return undefined;
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    return undefined;
  }
  if (u.protocol !== 'https:') return undefined;
  return isAllowedReturnOrigin(u.origin) ? v : undefined;
}

/**
 * Fall back to the referring site's origin when a caller didn't pass `return_to`, so
 * the user still lands back on the subdomain they came from (e.g. docs.citrate.ai).
 * Only honored if the Referer origin is an allowed origin.
 */
function refererReturn(req: IncomingMessage): string | undefined {
  const ref = req.headers['referer'];
  if (typeof ref !== 'string' || !ref) return undefined;
  try {
    const origin = new URL(ref).origin;
    return isAllowedReturnOrigin(origin) ? origin : undefined;
  } catch {
    return undefined;
  }
}

/** This service's own /account page (where a member who is already verified is sent). */
function accountPage(): string {
  return `${(process.env.ISSUER_URL || 'https://auth.citrate.ai').replace(/\/+$/, '')}/account`;
}

/** Generic home when we can't tell where the user came from. */
function defaultReturn(): string {
  return process.env.KYC_DEFAULT_RETURN || 'https://citrate.ai';
}

/** Options for {@link mountKycStartRoute}. */
export interface KycStartRouteOptions {
  /**
   * Active vendor name — drives the SDK URL pattern when the provider's
   * `mintClientSession` doesn't return a hosted `redirectUrl` (Sumsub).
   * Defaults to `process.env.KYC_PROVIDER`. For `clear` the provider's
   * own `redirectUrl` is preferred; for `mock` a deterministic
   * `kyc-mock.invalid` URL is built; for `sumsub` the Sumsub idensic
   * URL is built from the token.
   */
  vendor?: string;
  /** TTL the WebSDK token is requested with (seconds). Default 600. */
  ttlSec?: number;
  /**
   * Authenticated hand-off store (item 2, 2026-08-06). When present, a
   * `?handoff=<nonce>` on `/kyc/start` is consumed to resolve the acting subject
   * from the nonce the app minted at `POST /kyc/handoff`, IGNORING the browser
   * cookie. This is what makes the page open for the app's user rather than for
   * whichever account the browser happens to hold. Omitted → cookie-only
   * behaviour, unchanged (no regression for web RPs).
   */
  handoffStore?: HandoffStore;
}

async function readJson(
  req: IncomingMessage,
  maxBytes = 64 * 1024,
): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    size += buf.length;
    if (size > maxBytes) throw new Error('payload too large');
    chunks.push(buf);
  }
  if (chunks.length === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(JSON.stringify(body));
}

/** Constant-time string compare that never short-circuits on length. */
export function secretMatches(presented: string, expected: string): boolean {
  const a = Buffer.from(presented, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) {
    // Still run a compare against `b` to keep timing flat for unequal lengths.
    timingSafeEqual(b, b);
    return false;
  }
  return timingSafeEqual(a, b);
}

/** Extract the presented secret from `Authorization: Bearer` or the header. */
export function presentedSecret(req: IncomingMessage): string | undefined {
  const auth = req.headers['authorization'];
  if (typeof auth === 'string' && auth.startsWith('Bearer ')) {
    return auth.slice('Bearer '.length).trim();
  }
  const header = req.headers['x-kyc-webhook-secret'];
  if (typeof header === 'string' && header.length > 0) return header;
  return undefined;
}

const VALID_STATUSES: readonly KycStatus[] = ['verified', 'pending', 'revoked'];

function isKycStatus(v: unknown): v is KycStatus {
  return typeof v === 'string' && (VALID_STATUSES as readonly string[]).includes(v);
}

/**
 * Mount `/kyc/_set` and `/kyc/_revoke` on the provider's Koa app. Both reject any
 * request that does not carry the shared secret. Updates land in the live KYC
 * store, so the very next `/userinfo` reflects them.
 */
export function mountKycRoutes(
  provider: Provider,
  options: KycRouteOptions = {},
): void {
  const expectedSecret = options.webhookSecret ?? process.env.KYC_WEBHOOK_SECRET;

  provider.use(async (ctx, next) => {
    const { method, path } = ctx;
    if (
      method !== 'POST' ||
      (path !== '/kyc/_set' && path !== '/kyc/_revoke')
    ) {
      await next();
      return;
    }

    // Fail CLOSED when no secret is configured: an unguarded webhook would let
    // anyone forge KYC status. Reject rather than silently accept.
    if (!expectedSecret) {
      sendJson(ctx.res, 503, {
        error: 'kyc_webhook_unconfigured',
        reason: 'KYC_WEBHOOK_SECRET is not set; endpoint disabled',
      });
      return;
    }

    const presented = presentedSecret(ctx.req);
    if (!presented || !secretMatches(presented, expectedSecret)) {
      sendJson(ctx.res, 401, {
        error: 'unauthorized',
        reason: 'missing or invalid webhook secret',
      });
      return;
    }

    let body: Record<string, unknown>;
    try {
      body = (await readJson(ctx.req)) as Record<string, unknown>;
    } catch {
      sendJson(ctx.res, 400, { error: 'invalid_request', reason: 'bad_body' });
      return;
    }

    const address = body['address'];
    if (typeof address !== 'string' || address.length === 0) {
      sendJson(ctx.res, 400, {
        error: 'invalid_request',
        reason: 'address is required',
      });
      return;
    }

    if (path === '/kyc/_revoke') {
      await getKycStore().revoke(address);
      sendJson(ctx.res, 200, { address, kyc_status: 'revoked' });
      return;
    }

    // POST /kyc/_set — build a claim record. We read ONLY the four allowed
    // fields; any extra (PII or otherwise) on the body is ignored on purpose.
    const status = body['status'];
    if (!isKycStatus(status)) {
      sendJson(ctx.res, 400, {
        error: 'invalid_request',
        reason: `status must be one of ${VALID_STATUSES.join(', ')}`,
      });
      return;
    }
    const vendor_ref = body['vendor_ref'];
    if (typeof vendor_ref !== 'string' || vendor_ref.length === 0) {
      sendJson(ctx.res, 400, {
        error: 'invalid_request',
        reason: 'vendor_ref is required',
      });
      return;
    }

    const verified_at =
      typeof body['verified_at'] === 'string'
        ? (body['verified_at'] as string)
        : undefined;
    const expires_at =
      typeof body['expires_at'] === 'string'
        ? (body['expires_at'] as string)
        : undefined;

    const claim: KycClaim = { status, vendor_ref, verified_at, expires_at };
    await getKycStore().set(address, claim);
    sendJson(ctx.res, 200, { address, kyc_status: status });
  });
}

/** Read the raw request body as a Buffer (HMAC needs the exact bytes). */
async function readRaw(
  req: IncomingMessage,
  maxBytes = 256 * 1024,
): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    size += buf.length;
    if (size > maxBytes) throw new Error('payload too large');
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

/** Lower-case every header name so adapters can read them case-insensitively. */
function lowerHeaders(req: IncomingMessage): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (typeof v === 'string') out[k.toLowerCase()] = v;
    else if (Array.isArray(v)) out[k.toLowerCase()] = v.join(',');
  }
  return out;
}

/** Options for {@link mountKycWebhookRoute}. */
export interface KycWebhookRouteOptions {
  /** Verified-claim validity. Default 365 days; override via KYC_VERIFIED_TTL_MS. */
  verifiedTtlMs?: number;
}

/**
 * Mount `POST /kyc/webhook` — the REAL vendor webhook (Sumsub/CLEAR), as opposed
 * to the `/kyc/_set` bearer stand-in. The active {@link KycProvider} verifies the
 * vendor's signature over the RAW body (Sumsub: HMAC in `x-payload-digest`, keyed
 * by `SUMSUB_WEBHOOK_SECRET`), then `parseWebhookEvent` decodes it to the
 * vendor-neutral four-state {@link KycEventKind}. We persist ONLY the closed
 * {@link KycClaim} (no PII, ADR-2026-06-03), keyed on `externalUserId` — which IS
 * the OIDC accountId we handed Sumsub at `/kyc/start`, so `/userinfo` reflects it.
 *
 * Fails CLOSED: 503 when no provider is configured, 401 on a bad/missing
 * signature. Acks 2xx for events it can't key/act on so the vendor stops retrying.
 */
export function mountKycWebhookRoute(
  provider: Provider,
  options: KycWebhookRouteOptions = {},
): void {
  const verifiedTtlMs =
    options.verifiedTtlMs ??
    (Number(process.env.KYC_VERIFIED_TTL_MS) || 365 * 24 * 60 * 60 * 1000);

  provider.use(async (ctx, next) => {
    if (ctx.method !== 'POST' || ctx.path !== '/kyc/webhook') return next();

    const kycProvider = getKycProvider();
    if (!kycProvider) {
      sendJson(ctx.res, 503, {
        error: 'kyc_unconfigured',
        reason: 'KYC_PROVIDER is not set; webhook disabled',
      });
      return;
    }

    let raw: Buffer;
    try {
      raw = await readRaw(ctx.req);
    } catch {
      sendJson(ctx.res, 400, { error: 'invalid_request', reason: 'bad_body' });
      return;
    }

    // Authenticity FIRST: an unverified body is never parsed for effect.
    if (!kycProvider.verifyWebhook(lowerHeaders(ctx.req), raw)) {
      sendJson(ctx.res, 401, {
        error: 'unauthorized',
        reason: 'invalid or missing webhook signature',
      });
      return;
    }

    let event;
    try {
      event = await kycProvider.parseWebhookEvent(raw);
    } catch (e) {
      if (e instanceof CaseBusyError) {
        // Nothing was written; the sender may deliver again.
        sendJson(ctx.res, 503, { error: 'case_busy', reason: 'try again' });
        return;
      }
      sendJson(ctx.res, 400, { error: 'invalid_request', reason: 'unparseable_event' });
      return;
    }

    // externalUserId IS our OIDC accountId (set at /kyc/start). Without it we
    // can't key the claim — ack so the vendor stops retrying, but change nothing.
    const key = event.externalUserId;
    if (!key) {
      sendJson(ctx.res, 202, { ok: true, ignored: 'no externalUserId on event' });
      return;
    }

    // Defense-in-depth: `occurred` MUST be a finite epoch-ms number, or
    // `occurred + verifiedTtlMs` below becomes a string concat that collapses the
    // verified TTL to 0 (the Sumsub `createdAtMs`-is-a-string bug). Providers
    // should already coerce, but never trust it here.
    const occurred =
      typeof event.occurredAt === 'number' && Number.isFinite(event.occurredAt)
        ? event.occurredAt
        : Date.now();
    const iso = (ms: number) => new Date(ms).toISOString();
    switch (event.kind) {
      case 'verified':
        {
          // Non-PII record of which checks the vendor completed (strict booleans; a
          // malformed report is dropped, never counted).
          const checks = parseKycChecks(event.checks);
          await getKycStore().set(key, {
            status: 'verified',
            vendor_ref: event.applicantId,
            verified_at: iso(occurred),
            expires_at: iso(occurred + verifiedTtlMs),
            ...(checks ? { checks } : {}),
          });
        }
        // AUTHSPINE S1-WP2: verified KYC OPENS ecosystem access — auto-grant the
        // baseline tier (no-op if the user already has an entitlement). Best-effort:
        // never fail the webhook on a grant hiccup — the claim is already persisted.
        try {
          // Resolve email/wallet for the no-shadow guard, but NEVER let the user
          // lookup block the grant: findById throws on a non-UUID sub (e.g. a SIWE
          // EIP-55 address), and those principals must still get the baseline.
          let rec;
          try {
            rec = await getUserStore().findById(key);
          } catch {
            rec = undefined;
          }
          const wallet = rec?.primaryWallet ?? predictedWalletForAccount(key) ?? null;
          const granted = await grantKycBaseline(key, wallet, rec?.email ?? null);
          if (granted) {
            // eslint-disable-next-line no-console
            console.log(`[kyc] baseline entitlement auto-granted on verify: ${key}`);
          }
          // Confirmation email — the "we'll email you once confirmed" promise from the
          // capture flow. Best-effort + async; a no-op if SMTP isn't configured.
          if (rec?.email) void sendKycApprovedEmail(rec.email);
        } catch (e) {
          // eslint-disable-next-line no-console
          console.warn(`[kyc] baseline auto-grant skipped (${(e as Error).message}) for ${key}`);
        }
        break;
      case 'pending':
        await getKycStore().set(key, {
          status: 'pending',
          vendor_ref: event.applicantId,
        });
        break;
      case 'rejected':
      case 'reset':
        // Both leave the subject NOT verified; record as revoked (fail-closed),
        // preserving the vendor ref for audit.
        await getKycStore().set(key, {
          status: 'revoked',
          vendor_ref: event.applicantId,
        });
        break;
    }
    sendJson(ctx.res, 200, { ok: true, kind: event.kind });
  });
}

/** Options for {@link mountKycStatusRoute}. */
export interface KycStatusRouteOptions {
  /**
   * One status secret (a caller named `default`). Defaults to `KYC_STATUS_SECRET`.
   * There is NO fallback to `KYC_WEBHOOK_SECRET`: that secret authorizes
   * `POST /kyc/_set`, which writes records, and a status reader must not hold it.
   */
  statusSecret?: string;
  /**
   * Per-caller secrets, `name:secret,name:secret`. Defaults to `KYC_STATUS_SECRETS`.
   * Each caller (core-membership, the treasury signer, …) holds its own secret, so one
   * can be revoked by dropping its entry without rotating the others.
   */
  statusSecrets?: string;
  /** The webhook secret to keep apart from. Defaults to `KYC_WEBHOOK_SECRET`. */
  webhookSecret?: string;
}

const STATUS_CALLER_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const MIN_LISTED_SECRET = 16;

/**
 * Resolve the accepted status secrets. `unconfigured` when there are none; on any
 * malformed entry, a duplicate name or secret, or a secret equal to the webhook
 * secret, `misconfigured` (the whole endpoint is off, never half-applied).
 */
export function resolveKycStatusSecrets(options: KycStatusRouteOptions = {}):
  | { ok: true; secrets: { name: string; secret: string }[] }
  | { ok: false; error: 'kyc_status_unconfigured' | 'kyc_status_misconfigured'; reason: string } {
  const single = (options.statusSecret ?? process.env.KYC_STATUS_SECRET ?? '').trim();
  const list = (options.statusSecrets ?? process.env.KYC_STATUS_SECRETS ?? '').trim();
  const webhook = (options.webhookSecret ?? process.env.KYC_WEBHOOK_SECRET ?? '').trim();
  const out: { name: string; secret: string }[] = [];
  const bad = (reason: string) => ({ ok: false as const, error: 'kyc_status_misconfigured' as const, reason });
  if (list) {
    for (const raw of list.split(',')) {
      const entry = raw.trim();
      const i = entry.indexOf(':');
      if (i <= 0) return bad('KYC_STATUS_SECRETS entries must be name:secret');
      const name = entry.slice(0, i).trim();
      const secret = entry.slice(i + 1).trim();
      if (!STATUS_CALLER_RE.test(name)) return bad('KYC_STATUS_SECRETS has an invalid caller name');
      if (secret.length < MIN_LISTED_SECRET) return bad(`KYC_STATUS_SECRETS secrets must be at least ${MIN_LISTED_SECRET} characters`);
      out.push({ name, secret });
    }
  }
  if (single) out.push({ name: 'default', secret: single });
  if (out.length === 0) {
    return { ok: false, error: 'kyc_status_unconfigured', reason: 'KYC_STATUS_SECRET / KYC_STATUS_SECRETS unset; endpoint disabled' };
  }
  if (new Set(out.map((e) => e.name)).size !== out.length) return bad('KYC_STATUS_SECRETS has a duplicate caller name');
  if (new Set(out.map((e) => e.secret)).size !== out.length) return bad('two status callers share a secret');
  if (webhook && out.some((e) => e.secret === webhook)) return bad('a status secret equals KYC_WEBHOOK_SECRET');
  return { ok: true, secrets: out };
}

/** Compute the live, vendor-neutral status string for a stored claim. */
function liveStatus(claim: KycClaim | undefined): KycStatus | 'none' | 'expired' {
  if (!claim) return 'none';
  if (effectiveVerified(claim)) return 'verified';
  return claim.status === 'verified' ? 'expired' : claim.status;
}

/**
 * Mount `GET /kyc/status?sub=<sub>` — a service-guarded, read-only re-check so a
 * room/RP owner (who holds NO applicant token) can confirm a subject's KYC at
 * grant time (C.3 of the dataroom hand-off). Gated by dedicated status secrets
 * (`KYC_STATUS_SECRET` and/or per-caller `KYC_STATUS_SECRETS`, never the webhook
 * secret; see {@link resolveKycStatusSecrets}), constant-time,
 * fail-closed when unconfigured. Returns ONLY the closed claim shape — no PII.
 */
export function mountKycStatusRoute(
  provider: Provider,
  options: KycStatusRouteOptions = {},
): void {
  const resolved = resolveKycStatusSecrets(options);
  if (!resolved.ok) {
    // eslint-disable-next-line no-console
    console.warn(`[kyc] /kyc/status disabled: ${resolved.error}`);
  }

  provider.use(async (ctx, next) => {
    if (ctx.method !== 'GET' || ctx.path !== '/kyc/status') return next();

    if (!resolved.ok) {
      sendJson(ctx.res, 503, { error: resolved.error, reason: resolved.reason });
      return;
    }
    const presented = presentedSecret(ctx.req);
    // Check every caller's secret (no early exit), so timing does not tell which matched.
    let ok = false;
    if (presented) for (const e of resolved.secrets) if (secretMatches(presented, e.secret)) ok = true;
    if (!ok) {
      sendJson(ctx.res, 401, { error: 'unauthorized', reason: 'missing or invalid secret' });
      return;
    }
    const sub = ctx.query['sub'];
    if (typeof sub !== 'string' || sub.length === 0) {
      sendJson(ctx.res, 400, { error: 'invalid_request', reason: 'sub is required' });
      return;
    }
    const claim = await getKycStore().get(sub);
    sendJson(ctx.res, 200, {
      sub,
      kyc_status: liveStatus(claim),
      kyc_verified_at: claim?.verified_at,
      kyc_expires_at: claim?.expires_at,
    });
  });
}

/**
 * Map the user-facing tier query (`?level=T3` / `?level=T4`) to the
 * vendor-neutral `levelHint` the {@link KycProvider} interface speaks.
 * Returns undefined for an unrecognised string so the caller can 400.
 */
function tierToKycLevel(tier: string | undefined): KycLevel | undefined {
  switch ((tier ?? 'T3').toUpperCase()) {
    case 'T3':
      return KYC_LEVELS.BASIC_INDIVIDUAL;
    case 'T4':
      return KYC_LEVELS.KYB_ENTITY;
    default:
      return undefined;
  }
}

/**
 * Build the URL the user-agent gets 303'd to after `mintClientSession`.
 * The provider returns its own hosted URL (the in-house `/verify` capture flow and
 * CLEAR both do); this fallback only constructs one from the token for providers
 * that don't (e.g. the test mock). URL construction is the route's responsibility
 * so the provider interface stays focused on credentials.
 */
function buildKycRedirectUrl(args: {
  vendor: string;
  token: string;
  applicantId: string;
  hostedRedirectUrl?: string;
}): string {
  if (args.hostedRedirectUrl) return args.hostedRedirectUrl;
  switch (args.vendor) {
    case 'mock':
      return (
        `https://kyc-mock.invalid/sdk?token=${encodeURIComponent(args.token)}` +
        `&applicantId=${encodeURIComponent(args.applicantId)}`
      );
    default:
      throw new Error(`buildKycRedirectUrl: no URL pattern for vendor "${args.vendor}"`);
  }
}

/**
 * Process-local cache of `accountId → applicantId`. The vendor side is
 * already idempotent on `externalUserId` (Sumsub returns the existing
 * applicantId; Mock does too), but caching here avoids the round-trip
 * when a user clicks "Verify identity" repeatedly. Mirrors the
 * webauthn challenge store's posture: process-local Map is sufficient
 * for the single-instance authority; multi-instance moves to Redis when
 * we move sessions there.
 */
class ApplicantCache {
  private readonly byAccountId = new Map<string, string>();
  get(accountId: string): string | undefined {
    return this.byAccountId.get(accountId);
  }
  set(accountId: string, applicantId: string): void {
    this.byAccountId.set(accountId, applicantId);
  }
}

/**
 * Mount `GET /kyc/start` — the user-facing identity-verification kickoff
 * endpoint (WP-C of the portal registration ladder).
 *
 * Contract:
 *   - Requires an active OIDC interaction (`provider.interactionDetails`)
 *     whose session carries an `accountId`. Without an interaction → 400.
 *     With an interaction but no accountId → 401 "sign in first".
 *   - Reads `?level=T3` (default) or `?level=T4`. T3 → BASIC_INDIVIDUAL;
 *     T4 → KYB_ENTITY. Other values → 400.
 *   - Calls `getKycProvider().createApplicant({externalUserId, levelHint})`
 *     (cached per session — see {@link ApplicantCache}), then
 *     `mintClientSession`, then 303s the browser to a vendor-shaped URL
 *     built from the token.
 *   - 503 if `KYC_PROVIDER` is unset (no provider installed); 501 if the
 *     adapter rejects the level (e.g. Sumsub's KYB-not-yet-configured).
 *
 * Per ADR-2026-06-03 data-controller boundary: this route only
 * brokers — it never sees PII. The user uploads documents directly to
 * the vendor; the verdict comes back over the webhook to `/kyc/_set`.
 */
export function mountKycStartRoute(
  provider: Provider,
  options: KycStartRouteOptions = {},
): void {
  const vendor = options.vendor ?? process.env.KYC_PROVIDER;
  const ttlSec = options.ttlSec ?? 600;
  const handoffStore = options.handoffStore;
  const cache = new ApplicantCache();

  provider.use(async (ctx, next) => {
    if (ctx.method !== 'GET') return next();
    // Match the literal path AND any querystring on `?level=...`.
    const path = ctx.path;
    if (path !== '/kyc/start') return next();

    // --- authenticated hand-off (item 2) ---------------------------------
    // A `?handoff=<nonce>` means the desktop app proved who it is at
    // `POST /kyc/handoff` and we minted a subject-bound, single-use nonce. It is
    // AUTHORITATIVE: resolving the subject from the nonce (and ignoring the
    // browser cookie) is exactly what stops the page from opening for whichever
    // account the browser holds. An unknown / replayed / expired nonce fails
    // closed here — we never fall back to the cookie for a hand-off attempt, or
    // the misbinding this fixes would reappear on a stale link.
    let accountId: string | undefined;
    const handoffNonce = ctx.query['handoff'];
    if (handoffStore && typeof handoffNonce === 'string' && handoffNonce) {
      accountId = (await handoffStore.consume(handoffNonce)) ?? undefined;
      if (!accountId) {
        sendJson(ctx.res, 401, {
          error: 'invalid_handoff',
          reason:
            'this verification link has expired or was already used — reopen it from the app',
        });
        return;
      }
    }

    // Active interaction is required: this surface lives behind a
    // sign-in flow, exactly like /auth/webauthn/register-options.
    // Resolve the signed-in user from EITHER an active authorize interaction
    // (called mid-flow) OR the post-login auth.citrate.ai session cookie (a
    // standalone top-level GET — how the data room invokes it after its own
    // PKCE login). C.2 of the dataroom hand-off.
    if (!accountId) {
      try {
        const interaction = await provider.interactionDetails(ctx.req, ctx.res);
        accountId = interaction?.session?.accountId;
      } catch {
        // no active interaction — fall through to the session
      }
    }
    if (!accountId) {
      try {
        const session = await provider.Session.get(ctx);
        accountId = session?.accountId;
      } catch {
        accountId = undefined;
      }
    }
    if (!accountId) {
      sendJson(ctx.res, 401, {
        error: 'unauthorized',
        reason: 'sign in first, then start identity verification',
      });
      return;
    }

    const levelHint = tierToKycLevel(ctx.query['level'] as string | undefined);
    if (!levelHint) {
      sendJson(ctx.res, 400, {
        error: 'invalid_request',
        reason: 'level must be T3 (individual KYC) or T4 (entity KYB)',
      });
      return;
    }

    // Where to send the user after KYC. Prefer the explicit `return_to`; if the caller
    // didn't pass one, fall back to the referring site's origin so a user still lands
    // back on the subdomain they came from (docs/dataroom/comms/citrate.ai, …). Both are
    // validated to an allowed origin, stashed in a short-lived cookie that /kyc/return
    // consumes — so a tampered cookie can only ever redirect to an allowed origin.
    const returnTo = validatedReturnTo(ctx.query['return_to']) ?? refererReturn(ctx.req);
    if (returnTo) {
      ctx.cookies.set(KYC_RETURN_COOKIE, returnTo, {
        httpOnly: true,
        sameSite: 'lax',
        maxAge: 30 * 60 * 1000,
        overwrite: true,
      });
    }

    const kycProvider = getKycProvider();
    if (!kycProvider) {
      sendJson(ctx.res, 503, {
        error: 'kyc_unconfigured',
        reason:
          'KYC_PROVIDER is not set; user-facing identity verification disabled',
      });
      return;
    }
    if (!vendor) {
      // The singleton is installed but no vendor name to build the
      // SDK URL with. Fail closed — a runtime config mismatch.
      sendJson(ctx.res, 503, {
        error: 'kyc_unconfigured',
        reason: 'KYC vendor name unavailable for SDK URL construction',
      });
      return;
    }

    // A member whose latest decided case is verified and current is not sent through a new
    // capture (lane TIER-064). Opening one left an undecided case NEWER than the verification, and
    // the membership gate reads the latest case (sbt/eligibility.ts), so the member looked
    // unverified again and /account showed "In progress". They go back where they came from.
    if (kycProvider instanceof InhouseKycProvider) {
      const current = await kycProvider.caseStore.getLatestDecidedCaseForUser(accountId);
      if (current && current.status === 'verified' && (current.expiresAt === undefined || current.expiresAt > Date.now())) {
        ctx.res.writeHead(303, { location: returnTo ?? accountPage(), 'cache-control': 'no-store' });
        ctx.res.end();
        return;
      }
    }

    try {
      // The in-house provider reads its case store on every call and opens a new case once the
      // last one is decided, so it is never cached here: a process-local cache kept handing a
      // member their REJECTED case after the decision (until a restart), and every capture on
      // it was refused as closed. Only a vendor round-trip is worth caching.
      const cacheable = !(kycProvider instanceof InhouseKycProvider);
      let applicantId = cacheable ? cache.get(accountId) : undefined;
      if (!applicantId) {
        const created = await kycProvider.createApplicant({
          externalUserId: accountId,
          levelHint,
        });
        applicantId = created.applicantId;
        if (cacheable) cache.set(accountId, applicantId);
      }
      // PBA-L3a-009: bind the capture session to THIS browser. The cookie is
      // scoped to the capture API and lives as long as the capture token.
      const browserBinding = randomBytes(32).toString('base64url');
      ctx.res.setHeader('set-cookie', [
        ...toArray(ctx.res.getHeader('set-cookie')),
        `${CAPTURE_BINDING_COOKIE}=${browserBinding}; Path=/verify; HttpOnly; Secure; SameSite=Lax; Max-Age=${ttlSec}`,
      ]);
      const session = await kycProvider.mintClientSession({
        applicantId,
        externalUserId: accountId,
        ttlSec,
        browserBinding,
        // Native post-verification redirect back to the data room (Sumsub
        // external-link `redirect`). Also stashed in the /kyc/return cookie above.
        ...(returnTo ? { returnTo } : {}),
      });
      const url = buildKycRedirectUrl({
        vendor,
        token: session.token,
        applicantId,
        ...(session.redirectUrl ? { hostedRedirectUrl: session.redirectUrl } : {}),
      });
      ctx.res.writeHead(303, {
        location: url,
        'cache-control': 'no-store',
      });
      ctx.res.end();
      return;
    } catch (err) {
      const message = (err as Error).message ?? 'unknown error';
      // The Sumsub adapter throws a clear "not configured at COMP-S1"
      // for KYB today; surface that as 501 so the dashboard can render
      // a "coming soon" copy without guessing.
      if (
        message.includes('KYB_ENTITY not configured') ||
        message.includes('ENHANCED_INDIVIDUAL not configured')
      ) {
        sendJson(ctx.res, 501, {
          error: 'not_implemented',
          reason: message,
        });
        return;
      }
      sendJson(ctx.res, 502, {
        error: 'kyc_vendor_error',
        reason: message,
      });
      return;
    }
  });
}

/**
 * Mount `GET /kyc/return` — the post-KYC landing (C.2). Reads the short-lived
 * `kyc_return` cookie set by /kyc/start, re-validates it against the origin
 * allowlist, clears it, and 303s the user back to the data room (falling back to
 * the primary allowlisted origin if the cookie is absent/invalid). Point Sumsub's
 * completion redirect here so a verified user lands back where they started.
 */
export function mountKycReturnRoute(provider: Provider): void {
  provider.use(async (ctx, next) => {
    if (ctx.method !== 'GET' || ctx.path !== '/kyc/return') return next();
    const raw = ctx.cookies.get(KYC_RETURN_COOKIE);
    // Clear the cookie regardless of validity.
    ctx.cookies.set(KYC_RETURN_COOKIE, null);
    const dest = validatedReturnTo(raw) ?? defaultReturn();
    ctx.res.writeHead(303, { location: dest, 'cache-control': 'no-store' });
    ctx.res.end();
  });
}
