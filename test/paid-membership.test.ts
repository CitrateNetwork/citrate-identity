/**
 * MEMBER-TOKEN-064: identity's server-side paid check against core-membership
 * (`POST /api/internal/member-paid`). Red first.
 */
import { describe, expect, it } from 'vitest';

import { NOT_PAID, PAYMENT_UNAVAILABLE, httpPaidMembership, paidMembershipFromEnv, paidRefusal } from '../src/sbt/paid-membership.js';

function fakeFetch(status: number, body: unknown, seen: { url?: string; init?: RequestInit }[] = []): typeof fetch {
  return (async (url: string, init?: RequestInit) => {
    seen.push({ url, init });
    return new Response(typeof body === 'string' ? body : JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  }) as unknown as typeof fetch;
}

describe('httpPaidMembership', () => {
  it('posts the subject with the service secret and reads paid / not paid', async () => {
    const seen: { url?: string; init?: RequestInit }[] = [];
    const c = httpPaidMembership({ url: 'https://membership.example/api/internal/member-paid', secret: 'sek', fetchImpl: fakeFetch(200, { paid: true, state: 'paid' }, seen) });
    expect(await c.check('u1')).toBe('paid');
    expect(seen[0]!.url).toBe('https://membership.example/api/internal/member-paid');
    expect((seen[0]!.init!.headers as Record<string, string>).authorization).toBe('Bearer sek');
    expect(JSON.parse(seen[0]!.init!.body as string)).toEqual({ sub: 'u1' });
    const n = httpPaidMembership({ url: 'https://m.example/x', secret: 's', fetchImpl: fakeFetch(200, { paid: false, state: 'draft' }) });
    expect(await n.check('u1')).toBe('not_paid');
  });

  it('anything else is unavailable, never paid', async () => {
    for (const [status, body] of [[503, { error: 'x' }], [401, {}], [200, { paid: 'yes' }], [200, 'not json']] as const) {
      expect(await httpPaidMembership({ url: 'https://m.example/x', secret: 's', fetchImpl: fakeFetch(status, body) }).check('u1')).toBe('unavailable');
    }
    const throws = (async () => {
      throw new Error('down');
    }) as unknown as typeof fetch;
    expect(await httpPaidMembership({ url: 'https://m.example/x', secret: 's', fetchImpl: throws }).check('u1')).toBe('unavailable');
  });
});

describe('paidMembershipFromEnv', () => {
  it('null when neither is set; throws when half set, not https, or carrying credentials', () => {
    expect(paidMembershipFromEnv({})).toBeNull();
    expect(() => paidMembershipFromEnv({ CORE_MEMBERSHIP_PAID_STATUS_URL: 'https://m.example/x' })).toThrow();
    expect(() => paidMembershipFromEnv({ CORE_MEMBERSHIP_PAID_STATUS_SECRET: 's' })).toThrow();
    expect(() => paidMembershipFromEnv({ CORE_MEMBERSHIP_PAID_STATUS_URL: 'http://m.example/x', CORE_MEMBERSHIP_PAID_STATUS_SECRET: 's' })).toThrow();
    expect(() => paidMembershipFromEnv({ CORE_MEMBERSHIP_PAID_STATUS_URL: 'https://u:p@m.example/x', CORE_MEMBERSHIP_PAID_STATUS_SECRET: 's' })).toThrow();
    expect(paidMembershipFromEnv({ CORE_MEMBERSHIP_PAID_STATUS_URL: 'http://127.0.0.1:9/x', CORE_MEMBERSHIP_PAID_STATUS_SECRET: 's' })).not.toBeNull();
  });
});

describe('paidRefusal: the gate', () => {
  it('passes only on paid; not configured is unavailable (fail closed)', async () => {
    expect(await paidRefusal({ check: async () => 'paid' }, 'u1')).toBeNull();
    expect(await paidRefusal({ check: async () => 'not_paid' }, 'u1')).toBe(NOT_PAID);
    expect(await paidRefusal({ check: async () => 'unavailable' }, 'u1')).toBe(PAYMENT_UNAVAILABLE);
    expect(await paidRefusal(null, 'u1')).toBe(PAYMENT_UNAVAILABLE);
  });
});
