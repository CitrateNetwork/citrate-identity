/**
 * Cross-origin + operational HTTP extras for the Citrate OIDC authority.
 *
 * Three concerns, mounted as a SINGLE panva middleware so they run BEFORE every
 * other route (the SIWE / KYC / logout routes and panva's own router):
 *
 *   1. CORS — RPs (citrate-explorer / -dashboard / optionally -studio) call a
 *      handful of authority endpoints cross-origin from the browser:
 *        - `/siwe/*` (Path B direct-token + the challenge fetch),
 *        - `/sessions/events` (the logout SSE stream),
 *        - the standard OIDC `/token`, `/me` (userinfo), `/jwks`,
 *          `/token/introspection`, `/token/revocation`.
 *      We echo ONLY an allow-listed origin (never `*`), allow credentials so the
 *      session/interaction cookie + Authorization header ride along, and answer
 *      the preflight `OPTIONS` ourselves. A non-allow-listed origin gets NO CORS
 *      headers — the browser then blocks the cross-origin read (fail closed).
 *
 *   2. `/health` (+ `/healthz` alias) — a lightweight liveness/readiness probe
 *      for Caddy / the load balancer / devops `curl`. Returns 200 JSON
 *      `{status:"ok", sha, redis?, db?}` (`sha` = the deployed git commit, so a
 *      deploy can be probed not attested). It pings Redis/PG when those were wired, but
 *      NEVER throws: a probe failure degrades a sub-field to `false`, it does not
 *      500 the endpoint (so the LB sees the process is up even if a dependency is
 *      briefly flapping; deeper checks belong in dependency-specific alerting).
 *
 *   3. `GET /` — when AUTH_ROOT_REDIRECT_URL is set (an https URL, e.g.
 *      https://www.citrate.ai/join), a 302 there instead of a 404. Unset keeps
 *      the 404.
 *
 * All are mounted OUTSIDE panva's OIDC routing and short-circuit before
 * `next()`, so they never interfere with the protocol endpoints.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import type Provider from 'oidc-provider';
import { isAllowedCorsOrigin } from './config.js';

/**
 * Where GET / on the authority sends a visitor, from AUTH_ROOT_REDIRECT_URL.
 * Unset or empty: no redirect (404, the behaviour before 2026-11-12). Anything
 * but an absolute https URL refuses to boot rather than redirecting somewhere
 * unintended.
 */
export function rootRedirectFromEnv(env: { AUTH_ROOT_REDIRECT_URL?: string } = process.env): string | undefined {
  const raw = env.AUTH_ROOT_REDIRECT_URL?.trim();
  if (!raw) return undefined;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('AUTH_ROOT_REDIRECT_URL must be an absolute https URL');
  }
  if (url.protocol !== 'https:') {
    throw new Error('AUTH_ROOT_REDIRECT_URL must be an absolute https URL');
  }
  return url.href;
}

/**
 * Deployed git commit, surfaced on `/health` so a deploy can be *probed* rather
 * than attested (audit rescore #10, dim 8). Resolved once at module load from the
 * environment, in priority order:
 *   `GIT_SHA` (what our Dockerfile bakes in) → `VERCEL_GIT_COMMIT_SHA` (if ever
 *   built on Vercel) → `SOURCE_COMMIT` (Heroku/Buildpack convention).
 * Falls back to `"unknown"` when none is set (e.g. a local `node dist/server.js`
 * with no build arg) — the probe still answers 200, it just can't name the commit.
 */
const GIT_SHA =
  process.env.GIT_SHA ||
  process.env.VERCEL_GIT_COMMIT_SHA ||
  process.env.SOURCE_COMMIT ||
  'unknown';

/** Methods RPs use on the cross-origin authority routes. */
const ALLOWED_METHODS = 'GET, POST, OPTIONS';

/**
 * Request headers RPs send cross-origin: JSON content-type on /siwe/verify +
 * /token, and the Bearer Authorization header on /logout + /me + introspection.
 */
const ALLOWED_HEADERS = 'Content-Type, Authorization';

export interface HttpExtrasOptions {
  /**
   * Ping the Redis client backing the authority state. Resolves `true` when
   * reachable, `false` otherwise. Omitted when REDIS_URL is unset (dev), in which
   * case `/health` omits the `redis` field. MUST NOT throw — the caller wraps a
   * real `PING` and swallows errors into `false`.
   */
  pingRedis?: () => Promise<boolean>;
  /**
   * Ping the Postgres pool backing the KYC store. Same contract as
   * {@link pingRedis}; omitted when DATABASE_URL is unset (dev), in which case
   * `/health` omits the `db` field.
   */
  pingDb?: () => Promise<boolean>;
  /**
   * Component states shown on `/health` (e.g. `starkAttestor`). Read-only snapshots; MUST NOT
   * throw (a throwing getter is reported as `{ error: true }`). The probe still answers 200: a
   * halted or blocked component is reported, not a reason to restart the process.
   */
  components?: () => Record<string, unknown>;
}

/**
 * Apply the CORS response headers for an allow-listed origin. Echoes the exact
 * origin (never `*`), permits credentials, and advertises the allowed methods +
 * headers. `Vary: Origin` keeps a shared cache from serving one RP's CORS headers
 * to another origin. No-ops for a non-allow-listed / same-origin request.
 */
function applyCorsHeaders(req: IncomingMessage, res: ServerResponse): boolean {
  const origin = req.headers['origin'];
  // `origin` can be string | string[] | undefined per Node's typings; CORS only
  // ever sends a single Origin header, so normalise to the first value.
  const value = Array.isArray(origin) ? origin[0] : origin;
  // Always Vary on Origin so caches don't cross-contaminate per-origin headers.
  res.setHeader('Vary', 'Origin');
  if (!isAllowedCorsOrigin(value)) return false;
  res.setHeader('Access-Control-Allow-Origin', value as string);
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  res.setHeader('Access-Control-Allow-Methods', ALLOWED_METHODS);
  res.setHeader('Access-Control-Allow-Headers', ALLOWED_HEADERS);
  res.setHeader('Access-Control-Max-Age', '600');
  return true;
}

/** PBA-L3a-007: paths that never receive credentialed CORS headers. */
export function isCorsExcludedPath(path: string): boolean {
  return path === '/admin' || path.startsWith('/admin/');
}

/**
 * Mount the CORS + `/health` middleware on the provider's Koa app. Install this
 * FIRST (before the SIWE/KYC/logout routes) so CORS headers are present on those
 * cross-origin responses and the health probe answers without touching panva.
 */
export function mountHttpExtras(
  provider: Provider,
  options: HttpExtrasOptions = {},
): void {
  const rootRedirect = rootRedirectFromEnv();
  provider.use(async (ctx, next) => {
    const { method, path } = ctx;

    // CORS first, so every response we (or panva) emit for an allow-listed RP
    // origin — including /health and the preflight below — carries the headers.
    // PBA-L3a-007: never on the operator surfaces. /admin/* is same-origin only;
    // echoing an RP origin there with credentials would let that RP read (and,
    // via preflight, write) the admin API with an admin's cookie.
    if (!isCorsExcludedPath(path)) {
      applyCorsHeaders(ctx.req, ctx.res);
    } else {
      ctx.res.setHeader('Vary', 'Origin');
    }
    if (method === 'OPTIONS') {
      // Preflight: respond 204 with the CORS headers already set above. A
      // disallowed origin still gets a clean 204, just without the allow-origin
      // echo, which the browser treats as "not permitted" — fail closed.
      ctx.status = 204;
      ctx.set('content-length', '0');
      ctx.body = null;
      return;
    }

    // --- /health (+ /healthz alias) — never throws. ---
    if (method === 'GET' && (path === '/health' || path === '/healthz')) {
      const body: { status: 'ok'; sha: string; redis?: boolean; db?: boolean; [component: string]: unknown } = {
        status: 'ok',
        sha: GIT_SHA,
      };
      if (options.pingRedis) {
        try {
          body.redis = await options.pingRedis();
        } catch {
          body.redis = false;
        }
      }
      if (options.pingDb) {
        try {
          body.db = await options.pingDb();
        } catch {
          body.db = false;
        }
      }
      if (options.components) {
        try {
          for (const [k, v] of Object.entries(options.components())) if (v !== undefined && !(k in body)) body[k] = v;
        } catch {
          body.components = { error: true };
        }
      }
      ctx.status = 200;
      ctx.set('cache-control', 'no-store');
      ctx.body = body;
      return; // handled — do not fall through to panva
    }

    // --- GET / — the authority has no home page (AUTH_ROOT_REDIRECT_URL). ---
    if (rootRedirect && (method === 'GET' || method === 'HEAD') && path === '/') {
      ctx.set('cache-control', 'no-store');
      ctx.redirect(rootRedirect);
      return;
    }

    await next();
  });
}
