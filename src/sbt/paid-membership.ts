/**
 * MEMBER-TOKEN-064, owner decision 2026-12-20: the member token is made only for PAID and verified
 * members, with the gate on the server. MemberSBTv2.mint is permissionless, so the real gates are
 * identity's own steps: the commitment registration (the attestor adds the leaf to
 * AttestorRegistry) and the mint relay. Both ask this client; so does /membership/standing, so the
 * member's app can say "waiting for payment".
 *
 * Data source (Rule 7): core-membership's `orders` table, read through its server-to-server route
 * `POST /api/internal/member-paid` (body {sub}, `Authorization: Bearer
 * <MEMBER_PAID_STATUS_SECRET>`), which answers {paid, state}. `paid` is true while the subject's
 * current order is paid, granting, granted, active or renewed. The member's own token is never
 * forwarded. KYC stays optional for buying: this check is about money only.
 *
 * Env: CORE_MEMBERSHIP_PAID_STATUS_URL (https, or http on loopback for tests) and
 * CORE_MEMBERSHIP_PAID_STATUS_SECRET. Both or neither; neither means not configured, and every
 * gate that needs it refuses (fail closed): a member token is never made on an unknown payment.
 *
 * Transport: pqFetch (hybrid X25519MLKEM768 required, no classical fallback), like every other
 * outbound call identity makes for the member token. membership.citrate.ai negotiates the group
 * (checked 2026-12-19 with OpenSSL 3.6). The URL is in PQ_ENDPOINT_SETTINGS, so the boot check and
 * pq-tls-probe cover it.
 */

import { pqFetch } from '../pq-tls.js';

export type PaidVerdict = 'paid' | 'not_paid' | 'unavailable';

export interface PaidMembershipClient {
  check(sub: string): Promise<PaidVerdict>;
}

/** The refusal codes the gates answer. */
export const NOT_PAID = 'membership_not_paid';
export const PAYMENT_UNAVAILABLE = 'payment_status_unavailable';

const TIMEOUT_MS = 8_000;

export function httpPaidMembership(opts: {
  url: string;
  secret: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): PaidMembershipClient {
  const f = opts.fetchImpl ?? pqFetch;
  return {
    async check(sub) {
      try {
        const res = await f(opts.url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${opts.secret}` },
          body: JSON.stringify({ sub }),
          signal: AbortSignal.timeout(opts.timeoutMs ?? TIMEOUT_MS),
          redirect: 'error',
        });
        if (res.status !== 200) return 'unavailable';
        const body = (await res.json()) as { paid?: unknown };
        if (body.paid === true) return 'paid';
        if (body.paid === false) return 'not_paid';
        return 'unavailable';
      } catch {
        return 'unavailable';
      }
    },
  };
}

function checkUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error('CORE_MEMBERSHIP_PAID_STATUS_URL is not a URL');
  }
  const loopback = u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) {
    throw new Error('CORE_MEMBERSHIP_PAID_STATUS_URL must be https (http only on loopback)');
  }
  if (u.username || u.password) throw new Error('CORE_MEMBERSHIP_PAID_STATUS_URL must not carry credentials');
  return u.toString();
}

/** The client from env, or null when not configured. Throws when half configured or malformed. */
export function paidMembershipFromEnv(env: NodeJS.ProcessEnv, fetchImpl?: typeof fetch): PaidMembershipClient | null {
  const url = (env.CORE_MEMBERSHIP_PAID_STATUS_URL ?? '').trim();
  const secret = (env.CORE_MEMBERSHIP_PAID_STATUS_SECRET ?? '').trim();
  if (!url && !secret) return null;
  if (!url || !secret) throw new Error('set both CORE_MEMBERSHIP_PAID_STATUS_URL and CORE_MEMBERSHIP_PAID_STATUS_SECRET, or neither');
  return httpPaidMembership({ url: checkUrl(url), secret, ...(fetchImpl ? { fetchImpl } : {}) });
}

/** The gate: null when paid, else the refusal code (an unconfigured client is "unavailable"). */
export async function paidRefusal(client: PaidMembershipClient | null | undefined, sub: string): Promise<string | null> {
  if (!client) return PAYMENT_UNAVAILABLE;
  const v = await client.check(sub);
  return v === 'paid' ? null : v === 'not_paid' ? NOT_PAID : PAYMENT_UNAVAILABLE;
}
