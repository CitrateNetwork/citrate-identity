/**
 * Data sources: the caller's current issuer access token, core-membership paid
 * standing, signed PQAccount binding in both directions, wallet registry and
 * member token registration. No KYC, profile or administrative claims.
 * Commons separately checks live MemberSBTv2 ownership before each vote.
 */
import type Provider from 'oidc-provider';
import { getAddress, isAddress, zeroAddress } from 'viem';
import { resolveCaller } from '../aa/aa-routes.js';
import type { RateLimiter } from '../auth/rate-limit.js';
import type { MembershipKycStatusDeps } from './kyc-status-routes.js';
import type { PaidMembershipClient } from './paid-membership.js';
import { memberPaymentStanding } from './standing-routes.js';

type Ctx = Parameters<Parameters<Provider['use']>[0]>[0];
type Next = Parameters<Parameters<Provider['use']>[0]>[1];
type Stores = Pick<MembershipKycStatusDeps, 'bindings' | 'registry' | 'registrations'>;

interface Options {
  deps: () => Stores | undefined;
  limiter: RateLimiter;
  paid: PaidMembershipClient | null;
}

async function eligibleAddress(deps: Stores | undefined, sub: string): Promise<string | null> {
  if (!deps?.bindings.get || !deps.registrations) return null;
  const binding = await deps.bindings.get(sub);
  if (!binding || binding.chainId !== 40204 || !isAddress(binding.account, { strict: false })) return null;
  const address = getAddress(binding.account);
  if (address === zeroAddress) return null;
  const [reverse, walletOwner, registration] = await Promise.all([
    deps.bindings.getByAccount(address),
    deps.registry.ownerOf(address),
    deps.registrations.getBySub(sub),
  ]);
  if (reverse?.sub !== sub || (walletOwner !== null && walletOwner !== sub)) return null;
  return registration?.status === 'active' ? address.toLowerCase() : null;
}

export function mountCommonsMembershipRoute(provider: Provider, opts: Options): void {
  provider.use(async (ctx: Ctx, next: Next) => {
    if (ctx.path !== '/membership/commons') return next();
    const respond = (status: number, body: object): void => {
      ctx.res.statusCode = status;
      ctx.res.setHeader('content-type', 'application/json');
      ctx.res.setHeader('cache-control', 'no-store');
      ctx.res.end(JSON.stringify(body));
    };
    if (ctx.method !== 'GET') return respond(405, { error: 'method_not_allowed' });
    if (ctx.req.url?.includes('?')) return respond(400, { error: 'invalid_request' });
    const caller = await resolveCaller(provider, ctx);
    if (!caller) return respond(401, { error: 'unauthorized' });
    if (caller.clientId !== 'citrate-commons') return respond(403, { error: 'client_not_permitted' });
    const sub = caller.accountId;
    try {
      if (!(await opts.limiter.hit('commons-membership:' + sub, 120, 60 * 60 * 1000))) {
        return respond(429, { error: 'too_many_requests' });
      }
      const payment = await memberPaymentStanding(opts.paid, sub);
      if (payment === 'unknown') return respond(503, { error: 'membership_unavailable' });
      const member = payment === 'paid';
      const address = member ? await eligibleAddress(opts.deps(), sub) : null;
      return respond(200, { sub, member, address });
    } catch {
      return respond(503, { error: 'membership_unavailable' });
    }
  });
}
