/**
 * GET /membership/kyc-status?account=0x<PQAccount>
 *
 * Owner decision 2026-12-09 (soak): the paymaster sponsor (citrate-bundler sponsor/) refuses to
 * sponsor a membership mint for a member whose KYC is expired. It asks this endpoint, which applies
 * THE SAME KYC person gate as both membership paths (`eligibility.ts` checkKycPerson: latest case
 * verified, not expired, adult, live deduplicated person; one source, Rule 9).
 *
 * Auth: a service secret, never a user token. `MEMBERSHIP_KYC_STATUS_SECRETS` = `name:secret,...`
 * (one per caller, e.g. `paymaster-sponsor:<secret>`, at least 16 characters each, never equal to
 * KYC_WEBHOOK_SECRET), presented as `Authorization: Bearer <secret>`, compared in constant time
 * against every entry. It is a separate list from KYC_STATUS_SECRET(S): the boot refuses any value
 * shared between the two (assertMembershipSecretsDistinct), so a /kyc/status caller cannot read
 * membership status and this caller cannot read /kyc/status.
 *
 * Which identity (REVIEWER-C3 on #95, lead decision 2026-12-10): ONLY from proof of control of the
 * ACCOUNT itself, never from addresses listed in its config:
 *   - the PQAccount binding (POST /aa/pq-account: the account signs the binding, ERC-1271), and
 *   - the wallet-registry owner of the account (a link the account proved).
 * A co-signer address proves nothing (a HYBRID config may list a non-signing co-signer, so an
 * account could name a verified member's wallet and borrow their KYC, and a co-signer lookup would
 * be a KYC oracle on arbitrary wallets); any `cosigners` (or other) query parameter is refused.
 * No identity -> 404 no_identity; more than one -> 409 ambiguous_identity. The caller treats every
 * answer but 200 `status: "verified"` as "do not sponsor" (fail closed).
 *
 * 200 { account, status: "verified" | kyc_not_verified | kyc_expired | not_adult | no_person |
 *       person_revoked, expiresAt?, payment: "paid" | "not_paid" | "unknown" }   (no sub, no PII)
 *
 * `payment` (MEMBER-TOKEN-064, owner 2026-12-20 option 1(a)): the member's core-membership paid
 * check (`paid-membership.ts`, the same answer as /membership/standing). The sponsor refuses a
 * member's own MemberSBTv2 re-proof unless it is `paid`, as identity's relay does, so a cancelled
 * or expired member's token lapses. `unknown` = not configured or core-membership did not answer.
 * 400 invalid_request | 401 unauthorized | 404 no_identity | 409 ambiguous_identity |
 * 502 store_unavailable | 503 membership_kyc_status_unconfigured | _misconfigured
 */
import type { ServerResponse } from 'node:http';
import type Provider from 'oidc-provider';
import { getAddress, isAddress } from 'viem';

import { getWalletRegistry } from '../identity-registry.js';
import { presentedSecret, resolveKycStatusSecrets, secretMatches } from '../kyc-routes.js';
import { createRateLimiter } from '../auth/rate-limit.js';
import type { RedisLike } from '../redis.js';
import { checkKycPerson, type KycPersonDeps } from './eligibility.js';
import { accountSubjects, memberPaymentStanding, mountMembershipStandingRoute, type RegistrationStore } from './standing-routes.js';
import type { PaidMembershipClient } from './paid-membership.js';
import { mountCommonsMembershipRoute } from './commons-routes.js';
import { pgPoolOptions } from '../pg-schema.js';
import { PgStarkCommitmentStore } from '../attestor/stark-commitment-store.js';
import { mountMemberWalletRoute, type MemberAccountBindings } from '../member-wallet-route.js';

type Ctx = Parameters<Parameters<Provider['use']>[0]>[0];
type Next = Parameters<Parameters<Provider['use']>[0]>[1];

export const MEMBERSHIP_KYC_STATUS_PATH = '/membership/kyc-status';

/**
 * Boot check (REVIEWER-C3 on #95): no MEMBERSHIP_KYC_STATUS_SECRETS value may also be a
 * KYC_STATUS_SECRET / KYC_STATUS_SECRETS value, or one caller set could read the other endpoint.
 * Throws (the server refuses to start) naming the variable, never the value.
 */
export function assertMembershipSecretsDistinct(env: NodeJS.ProcessEnv): void {
  const values = (list: string | undefined): string[] =>
    (list ?? '')
      .split(',')
      .map((e) => e.trim())
      .filter(Boolean)
      .map((e) => (e.includes(':') ? e.slice(e.indexOf(':') + 1).trim() : e));
  const membership = new Set(values(env.MEMBERSHIP_KYC_STATUS_SECRETS));
  if (membership.size === 0) return;
  const status = [...values(env.KYC_STATUS_SECRETS)];
  const single = (env.KYC_STATUS_SECRET ?? '').trim();
  if (single) status.push(single);
  if (status.some((v) => membership.has(v))) {
    throw new Error(
      'Refusing to start: a MEMBERSHIP_KYC_STATUS_SECRETS secret is also a KYC_STATUS_SECRET(S) secret; give each caller set its own',
    );
  }
}

export interface MembershipKycStatusDeps extends KycPersonDeps {
  bindings: {
    getByAccount(account: `0x${string}`): Promise<{ sub: string } | null>;
    /** The PQAccount bound to `sub` (GET /membership/member-wallet); the Postgres store has it. */
    get?(sub: string): Promise<{ account: string; chainId: number } | null>;
  };
  registry: { ownerOf(address: string): Promise<string | null> };
  /** The member token registrations (MEMBER-TOKEN-064), read by the standing only. */
  registrations?: RegistrationStore;

}

export interface MembershipKycStatusOptions {
  /** Defaults to `MEMBERSHIP_KYC_STATUS_SECRETS`. */
  secrets?: string;
  /** The webhook secret to keep apart from. Defaults to `KYC_WEBHOOK_SECRET`. */
  webhookSecret?: string;
  /** The stores, or a getter read on every request (the boot sets them once they are up). */
  deps?: MembershipKycStatusDeps | (() => MembershipKycStatusDeps | undefined);
  now?: () => number;
  /** core-membership's paid check (MEMBER-TOKEN-064); absent answers `payment: "unknown"`. */
  paid?: PaidMembershipClient | null;
}

function respond(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status;
  res.setHeader('content-type', 'application/json');
  res.setHeader('cache-control', 'no-store');
  res.end(JSON.stringify(body));
}

export function mountMembershipKycStatusRoute(provider: Provider, opts: MembershipKycStatusOptions = {}): void {
  // Only the dedicated list: statusSecret '' turns off the KYC_STATUS_SECRET single-secret entry.
  const resolved = resolveKycStatusSecrets({
    statusSecret: '',
    statusSecrets: opts.secrets ?? process.env.MEMBERSHIP_KYC_STATUS_SECRETS ?? '',
    ...(opts.webhookSecret !== undefined ? { webhookSecret: opts.webhookSecret } : {}),
  });
  const now = opts.now ?? Date.now;
  if (!resolved.ok) {
    // eslint-disable-next-line no-console
    console.warn(`[membership] ${MEMBERSHIP_KYC_STATUS_PATH} disabled: MEMBERSHIP_KYC_STATUS_SECRETS ${resolved.error === 'kyc_status_unconfigured' ? 'is unset' : 'is malformed (name:secret, >= 16 chars, distinct, never KYC_WEBHOOK_SECRET)'}`);
  }

  provider.use(async (ctx: Ctx, next: Next) => {
    if (ctx.path !== MEMBERSHIP_KYC_STATUS_PATH) return next();
    if (ctx.method !== 'GET') return respond(ctx.res, 405, { error: 'method_not_allowed' });
    if (!resolved.ok) {
      const error = resolved.error === 'kyc_status_unconfigured' ? 'membership_kyc_status_unconfigured' : 'membership_kyc_status_misconfigured';
      return respond(ctx.res, 503, { error });
    }
    const presented = presentedSecret(ctx.req);
    let ok = false;
    if (presented) for (const e of resolved.secrets) if (secretMatches(presented, e.secret)) ok = true;
    if (!ok) return respond(ctx.res, 401, { error: 'unauthorized' });
    const deps = typeof opts.deps === 'function' ? opts.deps() : opts.deps;
    if (!deps) return respond(ctx.res, 503, { error: 'membership_kyc_status_unconfigured' });

    const q = ctx.query as Record<string, unknown>;
    const account = q.account;
    // Exactly one parameter: `account`. Anything else (notably `cosigners`) is refused.
    if (Object.keys(q).some((k) => k !== 'account') || typeof account !== 'string' || !isAddress(account, { strict: false })) {
      return respond(ctx.res, 400, { error: 'invalid_request', reason: 'exactly one parameter: account=0x<PQAccount>' });
    }
    const acct = getAddress(account);
    try {
      const subs = await accountSubjects(deps, acct);
      if (subs.size === 0) return respond(ctx.res, 404, { error: 'no_identity' });
      if (subs.size > 1) return respond(ctx.res, 409, { error: 'ambiguous_identity' });
      const [sub] = [...subs] as [string];
      const [r, payment] = await Promise.all([checkKycPerson(deps, sub, now()), memberPaymentStanding(opts.paid, sub)]);
      if (!r.ok) return respond(ctx.res, 200, { account: acct, status: r.code, payment });
      return respond(ctx.res, 200, {
        account: acct,
        status: 'verified',
        ...(r.expiresAt !== undefined ? { expiresAt: r.expiresAt } : {}),
        payment,
      });
    } catch {
      // eslint-disable-next-line no-console
      console.error('[membership] kyc-status lookup failed');
      return respond(ctx.res, 502, { error: 'store_unavailable' });
    }
  });
}

/**
 * The membership stores' state, shown on /health as `membershipStores` (R-2, 0.6.2 devnet).
 *   off       no DATABASE_URL: both routes answer 503 by configuration;
 *   starting  the first schema step is running;
 *   retrying  a schema step failed: both routes answer 503 and the step is retried in the
 *             background with backoff until it passes (no restart needed);
 *   up        the routes answer from the stores.
 */
export interface MembershipStoresHealth {
  ready: boolean;
  state: 'off' | 'starting' | 'retrying' | 'up';
  /** Failed attempts so far (retrying, or up after a retry). */
  failures?: number;
}

let storesHealth: MembershipStoresHealth = { ready: false, state: 'off' };

/** A snapshot for /health; never throws. */
export function membershipStoresHealth(): MembershipStoresHealth {
  return { ...storesHealth };
}

/** Wait before retry `n` (1-based): base doubled each time, at most `maxMs`. */
export function storesRetryDelayMs(n: number, baseMs: number, maxMs: number): number {
  return Math.min(maxMs, baseMs * 2 ** Math.min(30, Math.max(0, n - 1)));
}

/**
 * Open the stores the two routes read (data source, Rule 7: Postgres at DATABASE_URL, tables
 * kyc_cases + kyc_adult_checks (KycCaseStore), kyc_dedup_* (DedupIndex) and pq_account_binding
 * (PgPqAccountBindingStore); the wallet registry is read at request time). Every schema step
 * goes through `serializeSchema` (`pg-schema.ts`), so it never races the other boot tasks that
 * create the same tables. On a failure the pool is closed and the error thrown.
 */
async function openMembershipStores(db: string): Promise<MembershipKycStatusDeps> {
  const { Pool } = await import('pg');
  const pool = new Pool(pgPoolOptions(db));
  try {
    const { KycCaseStore } = await import('../kyc-cases-pg.js');
    const { DedupIndex } = await import('../kyc-dedup.js');
    const { PgPqAccountBindingStore } = await import('../pq-account/service.js');
    const cases = new KycCaseStore(pool);
    await cases.ensureSchema();
    const index = new DedupIndex(pool);
    await index.ensureSchema();
    const bindings = new PgPqAccountBindingStore(pool);
    await bindings.ensureSchema();
    return {
      cases,
      dedup: {
        async caseBinding(caseId) {
          const personId = await index.personForCase(caseId);
          if (!personId) return null;
          const p = await index.getPerson(personId);
          return p ? { personId, status: p.status } : null;
        },
      },
      bindings,
      // Read the registry at request time: the server installs the Postgres registry later in boot.
      registry: { ownerOf: (a) => getWalletRegistry().ownerOf(a) },
      // The STARK attestor creates this table at its boot; until then a read fails and the
      // standing answers `registration: "unknown"` (no schema is created here).
      registrations: new PgStarkCommitmentStore(pool),
    };
  } catch (e) {
    await pool.end().catch(() => undefined);
    throw e;
  }
}

/**
 * Production wiring: Postgres stores behind DATABASE_URL; without it both endpoints answer 503.
 * The first store setup is awaited; if it fails, both endpoints answer 503 while it is retried in
 * the background (1 s doubling to 60 s by default) until it passes, and /health shows the state
 * (`membershipStoresHealth`). The returned `ready` settles true once the stores are up (false
 * when there is no DATABASE_URL).
 *
 * It also mounts the member's own read, GET /membership/standing (`standing-routes.ts`), on the
 * same stores: that route is authenticated by the member's access token and needs no service
 * secret, so it is live whenever the stores are. Its limiter is shared through `redis` when one
 * is passed, and per process otherwise.
 */
export async function mountMembershipKycStatusFromEnv(
  provider: Provider,
  env: NodeJS.ProcessEnv,
  opts: { redis?: RedisLike; retry?: { baseMs: number; maxMs: number } } = {},
): Promise<{ ready: Promise<boolean> }> {
  assertMembershipSecretsDistinct(env);
  const db = (env.DATABASE_URL ?? '').trim();
  let deps: MembershipKycStatusDeps | undefined;
  const current = (): MembershipKycStatusDeps | undefined => deps;
  // MEMBER-TOKEN-064: both routes also say whether the member has paid (core-membership), and the
  // standing says whether their member token registration is live or revoked.
  const { paidMembershipFromEnv } = await import('./paid-membership.js');
  const paid = paidMembershipFromEnv(env);
  mountMembershipKycStatusRoute(provider, { deps: current, paid });
  mountMembershipStandingRoute(provider, { deps: current, limiter: createRateLimiter(opts.redis), paid });
  mountCommonsMembershipRoute(provider, { deps: current, limiter: createRateLimiter(opts.redis), paid });
  // GET /membership/member-wallet (ONBOARD-FLOW-064 R1): same stores, its own secret list.
  mountMemberWalletRoute(provider, {
    env,
    bindings: (): MemberAccountBindings | undefined => {
      const b = current()?.bindings;
      return b && typeof b.get === 'function' ? { get: (sub) => b.get!(sub) } : undefined;
    },
  });

  if (!db) {
    storesHealth = { ready: false, state: 'off' };
    return { ready: Promise.resolve(false) };
  }
  const baseMs = opts.retry?.baseMs ?? 1_000;
  const maxMs = opts.retry?.maxMs ?? 60_000;
  let failures = 0;
  const attempt = async (): Promise<boolean> => {
    try {
      deps = await openMembershipStores(db);
      storesHealth = { ready: true, state: 'up', ...(failures > 0 ? { failures } : {}) };
      if (failures > 0) {
        // eslint-disable-next-line no-console
        console.log(`[membership] ${MEMBERSHIP_KYC_STATUS_PATH} and /membership/standing up after ${failures} failed attempt(s)`);
      }
      return true;
    } catch (e) {
      failures += 1;
      storesHealth = { ready: false, state: 'retrying', failures };
      // eslint-disable-next-line no-console
      console.error(
        `[membership] ${MEMBERSHIP_KYC_STATUS_PATH} and /membership/standing unavailable (attempt ${failures}): ${(e as Error).message}; retrying in ${Math.round(storesRetryDelayMs(failures, baseMs, maxMs) / 1000)} s`,
      );
      return false;
    }
  };

  storesHealth = { ready: false, state: 'starting' };
  // The first attempt is awaited, so a healthy boot serves both routes from the first request.
  if (await attempt()) return { ready: Promise.resolve(true) };
  // Then retry in the background until it passes: the server keeps serving everything else.
  const ready = new Promise<boolean>((resolve) => {
    const again = (): void => {
      const t = setTimeout(() => {
        void attempt().then((ok) => (ok ? resolve(true) : again()));
      }, storesRetryDelayMs(failures, baseMs, maxMs));
      t.unref?.();
    };
    again();
  });
  return { ready };
}
