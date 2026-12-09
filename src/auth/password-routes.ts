/**
 * Email + password HTTP routes (WP-6 slice B of EW-S1; verified-email gate FWA #87.1).
 *
 * THREE POST endpoints mounted on the provider's Koa app:
 *
 *   POST /auth/password/register  { email, password }
 *     → validate, hash the password, and STASH it against a single-use
 *       verification code emailed via Resend. Does NOT create a user or a
 *       session. Returns { status: "verification_required" }. Enumeration-safe:
 *       the same response whether or not the email already exists.
 *
 *   POST /auth/password/login     { email, password }
 *     → a VERIFIED account with the right password signs in directly. Any other
 *       case (unverified account, or unknown email) issues a verification code
 *       and returns { status: "verification_required" } — an unverified email
 *       can never mint a session, bind, provision a wallet, or match a grant.
 *
 *   POST /auth/password/verify    { email, code }
 *     → the SOLE path that turns a typed email into a bound, verified account +
 *       session. Consumes the code (single-use, TTL, attempt-capped), then
 *       creates-or-updates the user with `email_verified=true` and the stashed
 *       password, and completes the OIDC interaction.
 *
 * All three REQUIRE an active OIDC interaction cookie (the login form for
 * /interaction/:uid). This mirrors the Google guard (FWA-C6-01): an email binds
 * ONLY when ownership is proven — for Google via `email_verified` on the
 * id_token, here via a Resend one-time code.
 */

import { createHash } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type Provider from 'oidc-provider';

import {
  assertPasswordBounds,
  hashPassword,
  needsRehash,
  verifyPassword,
  PasswordError,
} from './password.js';
import { createBackoff, InMemoryBackoffStore, type Backoff, type BackoffKey } from './backoff.js';
import { getUserStore } from './stores.js';
import { predictedWalletForAccount } from '../aa/wallet-claims.js';
import { getEmailVerificationStore, CODE_TTL_MS } from './email-verification-pg.js';
import { getAccountEpochStore } from './account-epoch.js';
import { sendVerificationCode } from '../email-send.js';
import {
  clientIp,
  InMemoryRateLimiter,
  LOGIN_LIMITS,
  LOGIN_WINDOW_MS,
  type RateLimiter,
} from './rate-limit.js';

type Ctx = Parameters<Parameters<Provider['use']>[0]>[0];
type Next = Parameters<Parameters<Provider['use']>[0]>[1];

/** Minimum email shape: a string containing one `@` with text on each side. */
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const CODE_RE = /^[0-9]{6}$/;
const TTL_MINUTES = Math.round(CODE_TTL_MS / 60_000);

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

function respondJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(payload);
}

/**
 * Drive panva to complete the OIDC interaction with this accountId. Returns
 * the `redirectTo` URL the page should navigate to. Caller must already have
 * asserted there IS a live interaction cookie.
 */
async function finishLogin(
  provider: Provider,
  req: IncomingMessage,
  res: ServerResponse,
  accountId: string,
): Promise<string> {
  return provider.interactionResult(
    req,
    res,
    { login: { accountId, amr: ['pwd'], acr: 'urn:citrate:password' } },
    { mergeWithLastSubmission: false },
  );
}

/**
 * Issue a verification code for `email` (stashing the signup passwordHash) and
 * email it via Resend. Returns a discriminated result the caller maps to an
 * HTTP status. Never reveals whether the email already exists.
 */
async function issueAndSend(
  email: string,
  passwordHash: string,
  binding: string,
): Promise<'sent' | 'rate_limited' | 'send_failed'> {
  const { code, rateLimited } = await getEmailVerificationStore().issue(
    email,
    passwordHash,
    binding,
  );
  if (rateLimited || !code) return 'rate_limited';
  const ok = await sendVerificationCode(email, code, TTL_MINUTES);
  return ok ? 'sent' : 'send_failed';
}

/** Map an issueAndSend result to the HTTP response (identical across paths). */
function respondForIssue(
  res: ServerResponse,
  result: 'sent' | 'rate_limited' | 'send_failed',
): void {
  if (result === 'rate_limited') {
    respondJson(res, 429, {
      error: 'too_many_requests',
      reason: 'too many verification emails — wait a few minutes and try again',
    });
    return;
  }
  if (result === 'send_failed') {
    // Fail closed: we could not deliver the code, so do NOT pretend success.
    respondJson(res, 503, {
      error: 'email_unavailable',
      reason: 'could not send the verification email — please try again shortly',
    });
    return;
  }
  respondJson(res, 200, {
    status: 'verification_required',
    // enumeration-safe generic copy — same for new + existing addresses.
    message: 'Enter the 6-digit code we emailed you to continue.',
  });
}

export interface PasswordRouteOptions {
  /**
   * PBA-L3a-002 / -011: per-IP + per-account budgets on code verification,
   * password login and code issuance. Redis-backed in production (shared across
   * instances); defaults to a per-process limiter.
   */
  rateLimiter?: RateLimiter;
  /**
   * AUTH-HARDEN: exponential backoff on failed guesses, with lockout alerts (backoff.ts).
   * Redis-backed in production; defaults to a per-process store.
   */
  backoff?: Backoff;
}

function tooManyRequests(res: ServerResponse, retryAfterMs: number = LOGIN_WINDOW_MS): void {
  res.setHeader('retry-after', String(Math.max(1, Math.ceil(retryAfterMs / 1000))));
  respondJson(res, 429, {
    error: 'too_many_requests',
    reason: 'too many attempts — wait a few minutes and try again',
  });
}

/**
 * Mount POST /auth/password/{register,login,verify} on the provider's Koa app.
 * Idempotent shape; mount once at boot.
 */
export function mountPasswordRoutes(provider: Provider, options: PasswordRouteOptions = {}): void {
  const limiter = options.rateLimiter ?? new InMemoryRateLimiter();
  const backoff = options.backoff ?? createBackoff(new InMemoryBackoffStore());
  const keysFor = (surface: string, account: string, ip: string): BackoffKey[] => [
    { kind: 'ip', key: `${surface}:ip:${ip}` },
    { kind: 'acctIp', key: `${surface}:acct-ip:${account}|${ip}` },
    { kind: 'acct', key: `${surface}:acct:${account}` },
  ];
  /**
   * Charge the budgets in order and STOP at the first refusal, so a request
   * refused by a narrower key (per IP, per account+IP) never consumes the
   * account-wide budget. That is what keeps one source from locking the
   * victim's account out (R2 verifier nit).
   */
  const allow = async (checks: Array<[string, number]>): Promise<boolean> => {
    for (const [key, limit] of checks) {
      if (!(await limiter.hit(key, limit, LOGIN_WINDOW_MS))) return false;
    }
    return true;
  };
  provider.use(async (ctx: Ctx, next: Next) => {
    if (ctx.method !== 'POST') return next();
    if (
      ctx.path !== '/auth/password/register' &&
      ctx.path !== '/auth/password/login' &&
      ctx.path !== '/auth/password/verify'
    ) {
      return next();
    }

    // All three REQUIRE a live OIDC interaction cookie — they are the login
    // form for the interaction view, not headless endpoints.
    let interaction: Awaited<
      ReturnType<typeof provider.interactionDetails>
    > | null = null;
    try {
      interaction = await provider.interactionDetails(ctx.req, ctx.res);
    } catch {
      interaction = null;
    }
    if (!interaction) {
      respondJson(ctx.res, 400, {
        error: 'invalid_request',
        reason: 'no active interaction',
      });
      return;
    }

    let body: { email?: unknown; password?: unknown; code?: unknown };
    try {
      body = (await readJson(ctx.req)) as typeof body;
    } catch {
      respondJson(ctx.res, 400, { error: 'invalid_request', reason: 'bad_body' });
      return;
    }

    const email = typeof body.email === 'string' ? body.email.trim() : '';
    if (!EMAIL_RE.test(email)) {
      respondJson(ctx.res, 400, {
        error: 'invalid_request',
        reason: 'invalid email',
      });
      return;
    }

    const store = getUserStore();
    // PBA-L3a-003: the code + pending password belong to THIS interaction.
    const binding = createHash('sha256').update(`email-code:${interaction.uid}`).digest('hex');
    const ip = clientIp(ctx.req, provider.proxy === true);
    const account = email.toLowerCase();

    // ── /auth/password/verify — consume code → create/verify → session ──────
    if (ctx.path === '/auth/password/verify') {
      const code = typeof body.code === 'string' ? body.code.trim() : '';
      if (!CODE_RE.test(code)) {
        respondJson(ctx.res, 400, {
          error: 'invalid_request',
          reason: 'code must be 6 digits',
        });
        return;
      }
      if (
        !(await allow([
          [`pw-verify:ip:${ip}`, LOGIN_LIMITS.verifyPerIp],
          [`pw-verify:acct-ip:${account}|${ip}`, LOGIN_LIMITS.verifyPerAccountIp],
          [`pw-verify:acct:${account}`, LOGIN_LIMITS.verifyPerAccount],
        ]))
      ) {
        tooManyRequests(ctx.res);
        return;
      }
      const verifyKeys = keysFor('pw-verify', account, ip);
      const verifyWait = await backoff.lockedFor(verifyKeys);
      if (verifyWait > 0) {
        tooManyRequests(ctx.res, verifyWait);
        return;
      }
      const { ok, passwordHash } = await getEmailVerificationStore().consume(
        email,
        code,
        binding,
      );
      if (!ok) {
        const owner = await store.findByEmail(email);
        await backoff.fail(verifyKeys, {
          surface: 'email-code',
          ip,
          ...(owner?.emailVerified ? { accountEmail: email } : {}),
        });
        respondJson(ctx.res, 401, {
          error: 'invalid_grant',
          reason: 'invalid or expired code',
        });
        return;
      }
      // Ownership proven. Create-or-update, always ending verified.
      let user = await store.findByEmail(email);
      if (!user) {
        if (!passwordHash) {
          // A code with no stashed password can't create an account (shouldn't
          // happen via register/login, which always stash one).
          respondJson(ctx.res, 422, {
            error: 'invalid_request',
            reason: 'no pending signup for this email',
          });
          return;
        }
        user = await store.createWithEmailPassword({ email, passwordHash });
      } else if (passwordHash) {
        // Existing account: attach/replace the password (email-proven reset).
        await store.rotatePasswordHash(user.id, passwordHash);
        // PBA-L3a-008: a reset ends every earlier session and refresh token of
        // the account (the new session below is minted in this same second).
        await getAccountEpochStore().bump(user.id);
      }
      await store.markEmailVerified(user.id);
      await backoff.succeed(verifyKeys);
      await store.setLastSigningMethod(user.id, 'email-pw');
      const redirectTo = await finishLogin(provider, ctx.req, ctx.res, user.id);
      const walletAddress = predictedWalletForAccount(user.id);
      respondJson(ctx.res, 200, {
        userId: user.id,
        redirectTo,
        emailVerified: true,
        ...(walletAddress ? { walletAddress } : {}),
      });
      return;
    }

    // register + login both need a password.
    const password = typeof body.password === 'string' ? body.password : '';
    if (password.length === 0) {
      respondJson(ctx.res, 400, {
        error: 'invalid_request',
        reason: 'password is required',
      });
      return;
    }

    // AUTH-HARDEN: validate cheaply here and hash only AFTER the budgets pass, at most once
    // per request (Argon2id at 64 MiB / t=3 is a deliberate cost; a refused request must not
    // pay it, or the limits would amplify a flood instead of bounding it).
    try {
      assertPasswordBounds(password);
    } catch (err) {
      if (err instanceof PasswordError) {
        respondJson(ctx.res, 400, { error: 'invalid_request', reason: err.message });
        return;
      }
      throw err;
    }
    let hashed: Promise<string> | undefined;
    const passwordHashOnce = (): Promise<string> => (hashed ??= hashPassword(password));

    // ── /auth/password/register — never creates/sessions; always verify-first ─
    if (ctx.path === '/auth/password/register') {
      if (!(await allow([[`pw-issue:ip:${ip}`, LOGIN_LIMITS.issuePerIp]]))) {
        tooManyRequests(ctx.res);
        return;
      }
      // No duplicate 409 (that was an account-enumeration oracle). Whether the
      // email is new or already exists, we issue a code and return the same
      // generic shape; only entering the code creates/updates anything.
      respondForIssue(ctx.res, await issueAndSend(email, await passwordHashOnce(), binding));
      return;
    }

    // ── /auth/password/login ────────────────────────────────────────────────
    // Charged before the account lookup so the budget is the same whether or
    // not the email exists (no enumeration via 429 timing).
    if (
      !(await allow([
        [`pw-login:ip:${ip}`, LOGIN_LIMITS.loginPerIp],
        [`pw-login:acct-ip:${account}|${ip}`, LOGIN_LIMITS.loginPerAccountIp],
        [`pw-login:acct:${account}`, LOGIN_LIMITS.loginPerAccount],
      ]))
    ) {
      tooManyRequests(ctx.res);
      return;
    }
    // AUTH-HARDEN: exponential backoff, checked before the account lookup so the answer does
    // not depend on whether the email exists.
    const loginKeys = keysFor('pw-login', account, ip);
    const loginWait = await backoff.lockedFor(loginKeys);
    if (loginWait > 0) {
      tooManyRequests(ctx.res, loginWait);
      return;
    }
    const user = await store.findByEmail(email);
    if (user && user.emailVerified && user.passwordHash) {
      // The only path that signs in without a fresh code: a VERIFIED account
      // proving its password. Email ownership was proven at signup.
      const okPw = await verifyPassword(password, user.passwordHash);
      if (!okPw) {
        await backoff.fail(loginKeys, { surface: 'password-login', ip, accountEmail: email });
        respondJson(ctx.res, 401, {
          error: 'invalid_grant',
          reason: 'invalid email or password',
        });
        return;
      }
      await backoff.succeed(loginKeys);
      // AUTH-HARDEN: a digest made under the old Argon2id parameters (19 MiB, t=2) is
      // replaced by a 64 MiB / t=3 digest of the same password.
      if (needsRehash(user.passwordHash)) {
        await store.rotatePasswordHash(user.id, await passwordHashOnce());
      }
      await store.setLastSigningMethod(user.id, 'email-pw');
      const redirectTo = await finishLogin(provider, ctx.req, ctx.res, user.id);
      const walletAddress = predictedWalletForAccount(user.id);
      respondJson(ctx.res, 200, {
        userId: user.id,
        redirectTo,
        ...(walletAddress ? { walletAddress } : {}),
      });
      return;
    }

    // Unverified account, an account with no password, OR an unknown email:
    // all converge on the verify-first flow with an identical response, so the
    // login endpoint is not an existence oracle.
    respondForIssue(ctx.res, await issueAndSend(email, await passwordHashOnce(), binding));
  });
}
