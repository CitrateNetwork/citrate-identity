/**
 * GET /membership/standing            -> { kyc, kycExpiresAt?, payment, registration }
 * GET /membership/standing/0x<account> -> { kyc, kycExpiresAt?, payment, registration, account }
 *
 * Owner decision D4 (2026-12-14): when a sponsored operation is refused for a KYC or membership
 * reason, the app tells the member the exact reason by asking identity with the member's OWN
 * session. The sponsor keeps its single refusal code, so a third party learns nothing about a
 * member; this route answers only about the caller.
 *
 * Auth: the bearer access token of a first-party wallet client (AA_PERMIT_CLIENT_IDS), as
 * /aa/pq-account and /membership/stark/commitment. The subject is the token's; no parameter
 * selects another one (any query parameter is refused).
 *
 * `kyc` is the caller's standing at the membership KYC gate, from their latest case:
 *   not_started    no case
 *   started        a case was opened and the capture is not finished
 *   pending        the capture is in and no decision is recorded yet
 *   needs_review   waiting for a person to review it
 *   rejected | revoked
 *   kyc_expired | not_adult | no_person | person_revoked | verified
 *                  a verified case, through `checkKycPerson` (eligibility.ts): the same gate as
 *                  both membership paths and the sponsor's service check (one source, Rule 9)
 * `kycExpiresAt` (ms since epoch) is present only with `verified`, when known.
 *
 * `account` (only with the path form) says whether THAT account resolves to the caller, by the
 * rule the sponsor's service check uses (`accountSubjects`: the account's own signed binding, or
 * the account itself linked to an identity):
 *   bound      it resolves to the caller and to nobody else
 *   conflict   it resolves to the caller and to a second identity (the sponsor refuses it)
 *   not_bound  everything else. An account nobody registered and an account someone else
 *              registered give the same answer, so the route says nothing about other members.
 *
 * `payment` (paid | not_paid | unknown) and `registration` (none | active | revoked | unknown):
 * see {@link memberPaymentStanding} and {@link memberRegistrationStanding}.
 *
 * No subject, person id, case id, decision detail or reviewer text is ever returned.
 *
 * 400 invalid_request | 401 unauthorized | 403 client_not_permitted | 405 method_not_allowed |
 * 429 too_many_requests | 502 store_unavailable | 503 membership_standing_unconfigured
 *
 * Data source (Rule 7): the KYC case store (latest case, adult result), the dedup index (the
 * case's person), the PQAccount binding store and the wallet registry. No chain read.
 */
import type { ServerResponse } from 'node:http';
import type Provider from 'oidc-provider';
import { getAddress, isAddress } from 'viem';

import { AA_PERMIT_CLIENT_IDS, resolveCaller } from '../aa/aa-routes.js';
import { createRateLimiter, type RateLimiter } from '../auth/rate-limit.js';
import { checkKycPerson, type KycPersonDeps, type KycPersonRefusal } from './eligibility.js';
import type { PaidMembershipClient } from './paid-membership.js';

type Ctx = Parameters<Parameters<Provider['use']>[0]>[0];
type Next = Parameters<Parameters<Provider['use']>[0]>[1];

export const MEMBERSHIP_STANDING_PATH = '/membership/standing';
/**
 * Core polls standing from the member-token loop (up to every 30 s while held) and onboarding
 * views; 600/h (10/min) leaves comfortable headroom for active onboarding while bounding abuse
 * (#139).
 */
export const STANDING_REQUESTS_PER_USER_PER_HOUR = 600;
export const STANDING_WINDOW_MS = 60 * 60 * 1000;

export type MemberKycStanding =
  | 'not_started'
  | 'started'
  | 'pending'
  | 'needs_review'
  | 'rejected'
  | 'revoked'
  | Exclude<KycPersonRefusal, 'kyc_not_verified'>
  | 'verified';

export type MemberAccountStanding = 'bound' | 'not_bound' | 'conflict';

export interface AccountSubjectDeps {
  bindings: { getByAccount(account: `0x${string}`): Promise<{ sub: string } | null> };
  registry: { ownerOf(address: string): Promise<string | null> };
}

/**
 * The member token registration store (MEMBER-TOKEN-064): `stark_member_commitments`, read by sub.
 * Optional; absent answers `registration: "unknown"`.
 */
export interface RegistrationStore {
  getBySub(sub: string): Promise<{ status: 'active' | 'revoked' } | null>;
}

export interface MembershipStandingDeps extends KycPersonDeps, AccountSubjectDeps {
  registrations?: RegistrationStore;
}

/**
 * The member's token registration as the standing says it (MEMBER-TOKEN-064, owner 2026-12-20):
 *   none      no commitment registered
 *   active    registered (queued or on chain)
 *   revoked   removed: the money was returned (refund, chargeback, SLA refund) or the verified
 *             person was revoked. A revoked leaf can never come back for that member account
 *             (AttestorRegistry never re-adds a commitment), so the app stops re-proving.
 *   unknown   no store here, or it could not be read (the rest of the standing still answers)
 */
export type MemberRegistrationStanding = 'none' | 'active' | 'revoked' | 'unknown';

export async function memberRegistrationStanding(store: RegistrationStore | undefined, sub: string): Promise<MemberRegistrationStanding> {
  if (!store) return 'unknown';
  try {
    const r = await store.getBySub(sub);
    return r === null ? 'none' : r.status === 'revoked' ? 'revoked' : 'active';
  } catch {
    // The table exists only where the STARK attestor has booted once; never fail the standing.
    return 'unknown';
  }
}

/**
 * The identities an account resolves to, ONLY from proof of control of the account itself: its
 * signed PQAccount binding and the account linked to an identity. Shared with the sponsor's
 * service check (`kyc-status-routes.ts`), so both answer from one rule.
 */
export async function accountSubjects(deps: AccountSubjectDeps, account: `0x${string}`): Promise<Set<string>> {
  const subs = new Set<string>();
  const bound = await deps.bindings.getByAccount(account);
  if (bound) subs.add(bound.sub);
  const owner = await deps.registry.ownerOf(account);
  if (owner) subs.add(owner);
  return subs;
}

/** The caller's KYC standing at the membership gate (see the header for each state). */
export async function memberKycStanding(
  deps: KycPersonDeps,
  sub: string,
  now: number,
): Promise<{ kyc: MemberKycStanding; kycExpiresAt?: number }> {
  const c = await deps.cases.getLatestCaseForUser(sub);
  if (!c) return { kyc: 'not_started' };
  // MEMBER-TOKEN-064: the gate reads the latest DECIDED case (TIER-064), so an open case opened
  // after a verification must not make the standing say "in progress" while every membership
  // step passes. A current verification answers `verified`, as the gate does.
  if (c.status === 'created' || c.status === 'pending') {
    const g = await checkKycPerson(deps, sub, now);
    if (g.ok) return { kyc: 'verified', ...(g.expiresAt !== undefined ? { kycExpiresAt: g.expiresAt } : {}) };
  }
  if (c.status === 'created') return { kyc: 'started' };
  if (c.status === 'pending') return { kyc: c.decision === 'needs-review' ? 'needs_review' : 'pending' };
  if (c.status === 'rejected') return { kyc: 'rejected' };
  if (c.status === 'revoked') return { kyc: 'revoked' };
  const r = await checkKycPerson(deps, sub, now);
  if (r.ok) return { kyc: 'verified', ...(r.expiresAt !== undefined ? { kycExpiresAt: r.expiresAt } : {}) };
  // The latest case changed between the two reads: it is no longer verified, so it is in review.
  if (r.code === 'kyc_not_verified') return { kyc: 'pending' };
  return { kyc: r.code };
}

export type StandingCallerResolver = (provider: Provider, ctx: Ctx) => Promise<{ accountId: string; clientId: string } | null>;

export interface MembershipStandingOptions {
  /** The stores, or a getter read on every request (the boot sets them once they are up). */
  deps?: MembershipStandingDeps | (() => MembershipStandingDeps | undefined);
  resolve?: StandingCallerResolver;
  limiter?: RateLimiter;
  now?: () => number;
  /**
   * MEMBER-TOKEN-064: core-membership's paid check. The answer then carries `payment`:
   * `paid`, `not_paid`, or `unknown` (not configured, or core-membership did not answer).
   */
  paid?: PaidMembershipClient | null;
}

/** The member's payment as the standing says it. */
export type MemberPaymentStanding = 'paid' | 'not_paid' | 'unknown';

export async function memberPaymentStanding(paid: PaidMembershipClient | null | undefined, sub: string): Promise<MemberPaymentStanding> {
  if (!paid) return 'unknown';
  const v = await paid.check(sub);
  return v === 'paid' ? 'paid' : v === 'not_paid' ? 'not_paid' : 'unknown';
}

function respond(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status;
  res.setHeader('content-type', 'application/json');
  res.setHeader('cache-control', 'no-store');
  res.end(JSON.stringify(body));
}

export function mountMembershipStandingRoute(provider: Provider, opts: MembershipStandingOptions = {}): void {
  const resolve = opts.resolve ?? resolveCaller;
  const limiter = opts.limiter ?? createRateLimiter();
  const now = opts.now ?? Date.now;
  const prefix = `${MEMBERSHIP_STANDING_PATH}/`;

  provider.use(async (ctx: Ctx, next: Next) => {
    const bare = ctx.path === MEMBERSHIP_STANDING_PATH;
    if (!bare && !ctx.path.startsWith(prefix)) return next();
    if (ctx.method !== 'GET') return respond(ctx.res, 405, { error: 'method_not_allowed' });
    const deps = typeof opts.deps === 'function' ? opts.deps() : opts.deps;
    if (!deps) return respond(ctx.res, 503, { error: 'membership_standing_unconfigured' });
    const caller = await resolve(provider, ctx);
    if (!caller) return respond(ctx.res, 401, { error: 'unauthorized', reason: 'access token required' });
    if (!AA_PERMIT_CLIENT_IDS.has(caller.clientId)) return respond(ctx.res, 403, { error: 'client_not_permitted' });

    const tail = bare ? undefined : ctx.path.slice(prefix.length);
    if (Object.keys(ctx.query as Record<string, unknown>).length > 0 || (tail !== undefined && !isAddress(tail, { strict: false }))) {
      return respond(ctx.res, 400, { error: 'invalid_request', reason: 'GET /membership/standing or /membership/standing/0x<account>, no parameters' });
    }
    const key = `membership-standing:${caller.accountId}`;
    const decision = limiter.hitWithRetry
      ? await limiter.hitWithRetry(key, STANDING_REQUESTS_PER_USER_PER_HOUR, STANDING_WINDOW_MS)
      : {
          allowed: await limiter.hit(key, STANDING_REQUESTS_PER_USER_PER_HOUR, STANDING_WINDOW_MS),
          retryAfterSec: Math.ceil(STANDING_WINDOW_MS / 1000),
        };
    if (!decision.allowed) {
      ctx.res.setHeader('retry-after', String(decision.retryAfterSec));
      return respond(ctx.res, 429, { error: 'too_many_requests' });
    }
    try {
      const [kycOnly, payment, registration] = await Promise.all([
        memberKycStanding(deps, caller.accountId, now()),
        memberPaymentStanding(opts.paid, caller.accountId),
        memberRegistrationStanding(deps.registrations, caller.accountId),
      ]);
      const kyc = { ...kycOnly, payment, registration };
      if (tail === undefined) return respond(ctx.res, 200, kyc);
      const subs = await accountSubjects(deps, getAddress(tail));
      const account: MemberAccountStanding = !subs.has(caller.accountId) ? 'not_bound' : subs.size === 1 ? 'bound' : 'conflict';
      return respond(ctx.res, 200, { ...kyc, account });
    } catch {
      // eslint-disable-next-line no-console
      console.error('[membership] standing lookup failed');
      return respond(ctx.res, 502, { error: 'store_unavailable' });
    }
  });
}
