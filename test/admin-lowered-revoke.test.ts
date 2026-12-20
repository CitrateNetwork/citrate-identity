/**
 * MEMBER-TOKEN-064 (owner decision 2026-12-20): the member token leaf is revoked ONLY when the
 * money was returned. core-membership lowers the member with POST /admin/entitlements
 * {sub, tier: 'public', reason}; the route calls `onLowered(sub, reason)`, which server.ts points
 * at revokeMemberTokenOnLowered (refund, chargeback, sla_refund revoke; cancellation, expiry and
 * no reason keep the leaf).
 * Real route code; the entitlement store records SQL in memory (TEST ONLY, Rule 1).
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type Provider from 'oidc-provider';

import { mountAdminEntitlementsRoute } from '../src/admin-routes.js';
import { revokeMemberTokenOnLowered, type StarkBootState } from '../src/attestor/stark-routes.js';
import { EntitlementStore, _setEntitlementStoreForTests, type PgLike } from '../src/entitlements.js';

const SECRET = 'eadm_lowered_secret';
type Mw = (ctx: { method: string; path: string; req: unknown; res: unknown }, next: () => Promise<void>) => Promise<void>;

let server: Server;
let baseUrl: string;
let lowered: [string, string | null][];
let fail: boolean;

const pool: PgLike = { query: async () => ({ rows: [] }) };

beforeAll(async () => {
  _setEntitlementStoreForTests(new EntitlementStore(pool));
  let mw: Mw | undefined;
  const fake = { use: (fn: Mw) => void (mw = fn) } as unknown as Provider;
  mountAdminEntitlementsRoute(fake, {
    adminSecret: SECRET,
    onLowered: async (sub, reason) => {
      if (fail) throw new Error('stark attestor starting');
      lowered.push([sub, reason]);
    },
  });
  server = createServer((req, res) => {
    const path = new URL(req.url ?? '/', 'http://x').pathname;
    void mw!({ method: req.method ?? 'GET', path, req, res }, async () => {
      res.statusCode = 404;
      res.end();
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
});
beforeEach(() => {
  lowered = [];
  fail = false;
});

const post = (body: unknown) =>
  fetch(`${baseUrl}/admin/entitlements`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${SECRET}` },
    body: JSON.stringify(body),
  });

describe('POST /admin/entitlements lowers a member: the member token is revoked', () => {
  it('a public grant for a sub calls onLowered once with its reason (null when absent)', async () => {
    expect((await post({ sub: 'member-1', tier: 'public', reason: 'refund' })).status).toBe(200);
    expect((await post({ sub: 'member-1b', tier: 'public' })).status).toBe(200);
    expect(lowered).toEqual([
      ['member-1', 'refund'],
      ['member-1b', null],
    ]);
  });

  it('an unknown reason, or a reason on a raise, is refused 400 before anything is written', async () => {
    expect((await post({ sub: 'member-x', tier: 'public', reason: 'because' })).status).toBe(400);
    expect((await post({ sub: 'member-x', tier: 'commercial.kyc', reason: 'refund' })).status).toBe(400);
    expect(lowered).toEqual([]);
  });

  it('a raise, or a public grant keyed only by wallet or email, does not', async () => {
    expect((await post({ sub: 'member-2', tier: 'commercial.kyc' })).status).toBe(200);
    expect((await post({ wallet: '0x00000000000000000000000000000000000000aa', tier: 'public' })).status).toBe(200);
    expect((await post({ email: 'x@example.com', tier: 'public' })).status).toBe(200);
    expect(lowered).toEqual([]);
  });

  it('a revoke that cannot be recorded answers 503 so core-membership retries', async () => {
    fail = true;
    const r = await post({ sub: 'member-3', tier: 'public', reason: 'chargeback' });
    expect(r.status).toBe(503);
    expect(await r.json()).toMatchObject({ error: 'member_token_revoke_pending' });
  });
});

describe('revokeMemberTokenOnLowered', () => {
  const svc = (calls: string[]) =>
    ({ revokeForSub: async (sub: string) => (calls.push(sub), 'revoked' as const) }) as unknown as NonNullable<StarkBootState['service']>;

  it('money returned (refund, chargeback, sla_refund) revokes the leaf', async () => {
    const calls: string[] = [];
    for (const reason of ['refund', 'chargeback', 'sla_refund']) {
      await revokeMemberTokenOnLowered({ starting: false, enabled: true, service: svc(calls) }, `m-${reason}`, reason);
    }
    expect(calls).toEqual(['m-refund', 'm-chargeback', 'm-sla_refund']);
  });

  it('cancellation, expiry or no reason keeps the leaf (the token lapses and re-proves on it after a new payment)', async () => {
    const calls: string[] = [];
    for (const reason of ['cancellation', 'expiry', null]) {
      await revokeMemberTokenOnLowered({ starting: false, enabled: true, service: svc(calls) }, 'm', reason);
    }
    // Not even a starting attestor makes these fail: there is nothing to revoke.
    await expect(revokeMemberTokenOnLowered({ starting: true, enabled: true }, 'm', 'expiry')).resolves.toBeUndefined();
    expect(calls).toEqual([]);
  });

  it('attestor off: nothing to revoke, no error', async () => {
    await expect(revokeMemberTokenOnLowered({ starting: false }, 'a', 'refund')).resolves.toBeUndefined();
  });

  it('attestor on but starting, or its boot refused: throws for a money-returned reason (never drops the revoke)', async () => {
    await expect(revokeMemberTokenOnLowered({ starting: true, enabled: true }, 'a', 'refund')).rejects.toThrow(/starting/);
    await expect(revokeMemberTokenOnLowered({ starting: false, enabled: true }, 'a', 'chargeback')).rejects.toThrow(/not running/);
  });
});
