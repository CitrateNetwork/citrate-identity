/**
 * GET /membership/member-wallet?sub=<sub>
 *
 * A member's PROVEN wallet and bound PQAccount, for the membership issuer (core-membership).
 * Why (ONBOARD-FLOW-064, R1): on TOK1B the member token is minted to the member's PQAccount
 * (the UserOp sender), and the node grant bonds to that token's holder. core-membership had no
 * server-side way to learn either address: a wallet reached it only when the member opened a
 * membership page that read `/userinfo` with the member's own token, so a member who paid and
 * then only used the app waited `grant_denied_no_member_wallet` forever, and the issuer looked
 * for the token on the wrong address. This endpoint answers both, read only.
 *
 * What is answered (data sources, Rule 7):
 *   - `pq_account`: the member's PQAccount from `pq_account_binding` (Postgres, DATABASE_URL;
 *     written only by POST /aa/pq-account, which the ACCOUNT signs: ERC-1271 over the binding).
 *     One account per identity, one identity per account. Never derived from co-signer lists,
 *     never the factory's predicted address for an unbound config.
 *   - `wallet_address`: `users.primary_wallet` (user store), written only by the wallet
 *     registry's link proof, dashboard enrollment, or the PQAccount binding (which makes the
 *     bound account the primary). The same value `/userinfo` serves with `wallet_bound: true`.
 * Either may be null; both null is 404 (also for an unknown sub, so this is no account oracle).
 *
 * Auth: a service secret, never a user token. `MEMBER_WALLET_LOOKUP_SECRETS` = `name:secret,...`
 * (per caller, at least 16 characters each), presented as `Authorization: Bearer <secret>`,
 * compared in constant time against every entry. The list must share no value with
 * KYC_WEBHOOK_SECRET, KYC_STATUS_SECRET(S) or MEMBERSHIP_KYC_STATUS_SECRETS: a caller of one
 * endpoint cannot read the others. Any overlap or malformed entry turns the endpoint off (503).
 *
 * 200 { sub, wallet_address: EIP-55 | null, wallet_bound: boolean, pq_account: EIP-55 | null,
 *       pq_account_chain_id: number | null }
 * 400 invalid_request | 401 unauthorized | 404 no_member_wallet | 502 store_unavailable |
 * 503 member_wallet_lookup_unconfigured | _misconfigured | membership_stores_unavailable
 */
import type { ServerResponse } from 'node:http';
import type Provider from 'oidc-provider';
import { getAddress, isAddress } from 'viem';

import { getUserStore } from './auth/stores.js';
import { presentedSecret, secretMatches } from './kyc-routes.js';

export const MEMBER_WALLET_PATH = '/membership/member-wallet';

const CALLER_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
const MIN_SECRET = 16;
const SUB_MAX = 200;

/** The one read this route needs from the PQAccount binding store (service.ts). */
export interface MemberAccountBindings {
  get(sub: string): Promise<{ account: string; chainId: number } | null>;
}

export interface MemberWalletRouteOptions {
  /**
   * The binding store, or a getter read on every request (the boot sets it once the membership
   * stores are up). Absent or not yet up: 503 membership_stores_unavailable (the caller retries;
   * an answer without the PQAccount would look like "not bound" and is never given).
   */
  bindings?: MemberAccountBindings | (() => MemberAccountBindings | undefined);
  env?: NodeJS.ProcessEnv;
}

type Resolved =
  | { ok: true; secrets: string[] }
  | { ok: false; error: 'member_wallet_lookup_unconfigured' | 'member_wallet_lookup_misconfigured'; reason: string };

/** Every secret value of a `name:secret,...` list or a single secret (for the overlap check). */
function otherSecretValues(env: NodeJS.ProcessEnv): Set<string> {
  const out = new Set<string>();
  for (const single of [env.KYC_WEBHOOK_SECRET, env.KYC_STATUS_SECRET]) {
    const v = (single ?? '').trim();
    if (v) out.add(v);
  }
  for (const list of [env.KYC_STATUS_SECRETS, env.MEMBERSHIP_KYC_STATUS_SECRETS]) {
    for (const raw of (list ?? '').split(',')) {
      const entry = raw.trim();
      const i = entry.indexOf(':');
      const v = (i > 0 ? entry.slice(i + 1) : entry).trim();
      if (v) out.add(v);
    }
  }
  return out;
}

/** Resolve the accepted lookup secrets. Never half-applied: any problem turns the endpoint off. */
export function resolveMemberWalletSecrets(env: NodeJS.ProcessEnv = process.env): Resolved {
  const list = (env.MEMBER_WALLET_LOOKUP_SECRETS ?? '').trim();
  if (!list) {
    return { ok: false, error: 'member_wallet_lookup_unconfigured', reason: 'MEMBER_WALLET_LOOKUP_SECRETS unset; endpoint disabled' };
  }
  const bad = (reason: string): Resolved => ({ ok: false, error: 'member_wallet_lookup_misconfigured', reason });
  const names = new Set<string>();
  const secrets: string[] = [];
  for (const raw of list.split(',')) {
    const entry = raw.trim();
    const i = entry.indexOf(':');
    if (i <= 0) return bad('MEMBER_WALLET_LOOKUP_SECRETS entries must be name:secret');
    const name = entry.slice(0, i).trim();
    const secret = entry.slice(i + 1).trim();
    if (!CALLER_RE.test(name)) return bad('MEMBER_WALLET_LOOKUP_SECRETS has an invalid caller name');
    if (secret.length < MIN_SECRET) return bad(`MEMBER_WALLET_LOOKUP_SECRETS secrets must be at least ${MIN_SECRET} characters`);
    if (names.has(name)) return bad('MEMBER_WALLET_LOOKUP_SECRETS has a duplicate caller name');
    if (secrets.includes(secret)) return bad('two lookup callers share a secret');
    names.add(name);
    secrets.push(secret);
  }
  const others = otherSecretValues(env);
  if (secrets.some((s) => others.has(s))) {
    return bad('a MEMBER_WALLET_LOOKUP_SECRETS secret is also a KYC webhook, KYC status or membership KYC status secret');
  }
  return { ok: true, secrets };
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}

function checksum(a: string | null | undefined): string | null {
  return typeof a === 'string' && isAddress(a, { strict: false }) ? getAddress(a) : null;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The member's proven wallet, keyed the way `findAccount` (config.ts) keys the sub:
 *   - a UUID sub (passkey / email / Google) is a `users` row: its bound `primary_wallet`;
 *   - a SIWE sub IS its address (control proven by the login signature), so it is the wallet and
 *     there is no `users` row to read. Asking the Postgres user store for it would fail on the
 *     uuid column and answer 502 for every wallet-first member (E2E-PROOF-064, E-6);
 *   - anything else has no wallet here.
 */
async function primaryWalletOf(sub: string): Promise<string | null> {
  if (UUID_RE.test(sub)) return checksum((await getUserStore().findById(sub))?.primaryWallet);
  return checksum(sub);
}

type Ctx = Parameters<Parameters<Provider['use']>[0]>[0];
type Next = Parameters<Parameters<Provider['use']>[0]>[1];

export function mountMemberWalletRoute(provider: Provider, opts: MemberWalletRouteOptions = {}): void {
  const resolved = resolveMemberWalletSecrets(opts.env ?? process.env);
  if (!resolved.ok && resolved.error === 'member_wallet_lookup_misconfigured') {
    // eslint-disable-next-line no-console
    console.warn(`[membership] ${MEMBER_WALLET_PATH} disabled: ${resolved.reason}`);
  }
  const bindingsNow = (): MemberAccountBindings | undefined =>
    typeof opts.bindings === 'function' ? opts.bindings() : opts.bindings;
  provider.use(async (ctx: Ctx, next: Next) => {
    if (ctx.method !== 'GET' || ctx.path !== MEMBER_WALLET_PATH) return next();
    if (!resolved.ok) return sendJson(ctx.res, 503, { error: resolved.error });
    const presented = presentedSecret(ctx.req);
    // Compare against every entry (no early exit), so timing does not tell which matched.
    let ok = false;
    if (presented) for (const s of resolved.secrets) if (secretMatches(presented, s)) ok = true;
    if (!ok) return sendJson(ctx.res, 401, { error: 'unauthorized' });
    const sub = ctx.query['sub'];
    if (typeof sub !== 'string' || sub.length === 0 || sub.length > SUB_MAX) {
      return sendJson(ctx.res, 400, { error: 'invalid_request', reason: 'sub is required' });
    }
    const bindings = bindingsNow();
    if (!bindings) return sendJson(ctx.res, 503, { error: 'membership_stores_unavailable' });
    let primary: string | null;
    let binding: { account: string; chainId: number } | null;
    try {
      [primary, binding] = await Promise.all([
        primaryWalletOf(sub),
        bindings.get(sub),
      ]);
    } catch {
      return sendJson(ctx.res, 502, { error: 'store_unavailable' });
    }
    const pq = checksum(binding?.account);
    if (!primary && !pq) return sendJson(ctx.res, 404, { error: 'no_member_wallet' });
    return sendJson(ctx.res, 200, {
      sub,
      wallet_address: primary,
      wallet_bound: primary !== null,
      pq_account: pq,
      pq_account_chain_id: pq && binding ? binding.chainId : null,
    });
  });
}
