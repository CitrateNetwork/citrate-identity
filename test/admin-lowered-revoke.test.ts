/**
 * MEMBER-TOKEN-064 (lead decision 2026-12-20): a refund or chargeback revokes the member token.
 * core-membership lowers the member with POST /admin/entitlements {sub, tier: 'public'}; the
 * route then calls `onLowered`, which server.ts points at the STARK attestor's leaf revoke.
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
let lowered: string[];
let fail: boolean;

const pool: PgLike = { query: async () => ({ rows: [] }) };

beforeAll(async () => {
  _setEntitlementStoreForTests(new EntitlementStore(pool));
  let mw: Mw | undefined;
  const fake = { use: (fn: Mw) => void (mw = fn) } as unknown as Provider;
  mountAdminEntitlementsRoute(fake, {
    adminSecret: SECRET,
    onLowered: async (sub) => {
      if (fail) throw new Error('stark attestor starting');
      lowered.push(sub);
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
  it('a public grant for a sub calls onLowered once, after the grant', async () => {
    const r = await post({ sub: 'member-1', tier: 'public' });
    expect(r.status).toBe(200);
    expect(lowered).toEqual(['member-1']);
  });

  it('a raise, or a public grant keyed only by wallet or email, does not', async () => {
    expect((await post({ sub: 'member-2', tier: 'commercial.kyc' })).status).toBe(200);
    expect((await post({ wallet: '0x00000000000000000000000000000000000000aa', tier: 'public' })).status).toBe(200);
    expect((await post({ email: 'x@example.com', tier: 'public' })).status).toBe(200);
    expect(lowered).toEqual([]);
  });

  it('a revoke that cannot be recorded answers 503 so core-membership retries', async () => {
    fail = true;
    const r = await post({ sub: 'member-3', tier: 'public' });
    expect(r.status).toBe(503);
    expect(await r.json()).toMatchObject({ error: 'member_token_revoke_pending' });
  });
});

describe('revokeMemberTokenOnLowered', () => {
  const svc = (calls: string[]) =>
    ({ revokeForSub: async (sub: string) => (calls.push(sub), 'revoked' as const) }) as unknown as NonNullable<StarkBootState['service']>;

  it('attestor off: nothing to revoke, no error', async () => {
    await expect(revokeMemberTokenOnLowered({ starting: false }, 'a')).resolves.toBeUndefined();
  });

  it('attestor on but starting, or its boot refused: throws (never drops the revoke)', async () => {
    await expect(revokeMemberTokenOnLowered({ starting: true, enabled: true }, 'a')).rejects.toThrow(/starting/);
    await expect(revokeMemberTokenOnLowered({ starting: false, enabled: true }, 'a')).rejects.toThrow(/not running/);
  });

  it('attestor up: revokes the sub', async () => {
    const calls: string[] = [];
    await revokeMemberTokenOnLowered({ starting: false, enabled: true, service: svc(calls) }, 'member-9');
    expect(calls).toEqual(['member-9']);
  });
});
