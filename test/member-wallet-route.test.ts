/**
 * GET /membership/member-wallet?sub=<sub>: a member's proven wallet AND bound PQAccount, for the
 * membership issuer (core-membership), so a paid order is granted to the member token's holder
 * without the member revisiting a membership page (ONBOARD-FLOW-064 R1).
 *
 *   - its own secret list MEMBER_WALLET_LOOKUP_SECRETS (name:secret, >= 16 chars); unset -> 503;
 *   - a secret shared with KYC_WEBHOOK_SECRET, KYC_STATUS_SECRET(S) or
 *     MEMBERSHIP_KYC_STATUS_SECRETS -> 503 misconfigured (each caller set stays separate);
 *   - pq_account only from the account-signed binding store; wallet_address only the proven
 *     primary wallet; neither -> 404 (also for an unknown sub);
 *   - stores not up -> 503 (never a "not bound" answer that is only a missing store).
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type Provider from 'oidc-provider';
import { MEMBER_WALLET_PATH, mountMemberWalletRoute, type MemberAccountBindings } from '../src/member-wallet-route.js';
import { InMemoryUserStore, setUserStore, getUserStore } from '../src/auth/stores.js';
import { InMemoryPqAccountBindingStore } from '../src/pq-account/service.js';

type Mw = (ctx: unknown, next: () => Promise<void>) => Promise<void>;
let server: Server | null = null;
let base = '';
const SECRET = 'core-membership-lookup-0123456789';
const WALLET = '0xabcdef0123456789abcdef0123456789abcdef01';
const WALLET_55 = '0xabCDeF0123456789AbcdEf0123456789aBCDEF01';
const PQ = '0x49dfe6449a58d3ebe12abc88c4c203f8c3cb8331';
const PQ_55 = '0x49Dfe6449A58d3EbE12ABc88c4C203F8C3CB8331';
let walletOnly = '';
let pqBound = '';
let bare = '';
let bindings: InMemoryPqAccountBindingStore;

async function mount(env: NodeJS.ProcessEnv, b: MemberAccountBindings | (() => MemberAccountBindings | undefined) | undefined = bindings): Promise<void> {
  const mws: Mw[] = [];
  mountMemberWalletRoute({ use: (fn: Mw) => { mws.push(fn); } } as unknown as Provider, { env, bindings: b });
  server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const u = new URL(req.url ?? '/', 'http://x');
    const ctx = { method: req.method, path: u.pathname, query: Object.fromEntries(u.searchParams), req, res };
    void mws[0]!(ctx, async () => { res.writeHead(404); res.end('{"error":"passthrough"}'); });
  });
  await new Promise<void>((r) => server!.listen(0, '127.0.0.1', () => r()));
  base = `http://127.0.0.1:${(server!.address() as AddressInfo).port}`;
}
async function remount(env: NodeJS.ProcessEnv, b?: MemberAccountBindings | (() => MemberAccountBindings | undefined)): Promise<void> {
  if (server) await new Promise<void>((r) => server!.close(() => r()));
  server = null;
  await mount(env, b);
}

const get = async (secret: string | null, sub: string | null, method = 'GET') => {
  const q = sub === null ? '' : `?sub=${encodeURIComponent(sub)}`;
  const res = await fetch(`${base}${MEMBER_WALLET_PATH}${q}`, {
    method,
    headers: secret === null ? {} : { authorization: `Bearer ${secret}` },
  });
  return { status: res.status, cache: res.headers.get('cache-control'), json: (await res.json()) as Record<string, unknown> };
};

beforeEach(async () => {
  setUserStore(new InMemoryUserStore());
  bindings = new InMemoryPqAccountBindingStore();
  const a = await getUserStore().createWithPasskey({ email: 'wallet@example.test' });
  await getUserStore().setPrimaryWallet(a.id, WALLET);
  walletOnly = a.id;
  const b = await getUserStore().createWithPasskey({ email: 'pq@example.test' });
  // The PQAccount binding makes the bound account the primary wallet too (service.ts).
  await getUserStore().setPrimaryWallet(b.id, PQ);
  await bindings.putIfAbsent({
    sub: b.id, account: PQ_55 as `0x${string}`, configHash: `0x${'11'.repeat(32)}`, chainId: 40204,
    factory: '0x24f277ecf319748da2bf58b217b3de9009b0fa5b' as `0x${string}`, userSalt: `0x${'22'.repeat(32)}`, config: '0x', createdAt: 1,
  });
  pqBound = b.id;
  bare = (await getUserStore().createWithPasskey({ email: 'bare@example.test' })).id;
});

afterEach(async () => {
  if (server) await new Promise<void>((r) => server!.close(() => r()));
  server = null;
});

describe('GET /membership/member-wallet: configuration', () => {
  it('is off (503 unconfigured) without MEMBER_WALLET_LOOKUP_SECRETS', async () => {
    await mount({ KYC_STATUS_SECRET: 'status-secret-0123456789' });
    const r = await get('status-secret-0123456789', walletOnly);
    expect(r.status).toBe(503);
    expect(r.json.error).toBe('member_wallet_lookup_unconfigured');
  });

  it('refuses (503 misconfigured) a malformed entry or a short secret', async () => {
    await mount({ MEMBER_WALLET_LOOKUP_SECRETS: 'no-colon-here-0123456789' });
    expect((await get('no-colon-here-0123456789', walletOnly)).json.error).toBe('member_wallet_lookup_misconfigured');
    await remount({ MEMBER_WALLET_LOOKUP_SECRETS: 'core-membership:short' }, bindings);
    expect((await get('short', walletOnly)).status).toBe(503);
  });

  it.each([
    ['KYC_WEBHOOK_SECRET', { KYC_WEBHOOK_SECRET: SECRET }],
    ['KYC_STATUS_SECRET', { KYC_STATUS_SECRET: SECRET }],
    ['KYC_STATUS_SECRETS', { KYC_STATUS_SECRETS: `membership:${SECRET}` }],
    ['MEMBERSHIP_KYC_STATUS_SECRETS', { MEMBERSHIP_KYC_STATUS_SECRETS: `paymaster-sponsor:${SECRET}` }],
  ])('refuses (503 misconfigured) a lookup secret shared with %s', async (_name, other) => {
    await mount({ MEMBER_WALLET_LOOKUP_SECRETS: `core-membership:${SECRET}`, ...other });
    const r = await get(SECRET, walletOnly);
    expect(r.status).toBe(503);
    expect(r.json.error).toBe('member_wallet_lookup_misconfigured');
  });

  it('503 membership_stores_unavailable while the binding store is not up (never a false "not bound")', async () => {
    await mount({ MEMBER_WALLET_LOOKUP_SECRETS: `core-membership:${SECRET}` }, () => undefined);
    const r = await get(SECRET, pqBound);
    expect(r.status).toBe(503);
    expect(r.json.error).toBe('membership_stores_unavailable');
  });
});

describe('GET /membership/member-wallet: answers', () => {
  beforeEach(async () => {
    await mount({ MEMBER_WALLET_LOOKUP_SECRETS: `core-membership:${SECRET}`, KYC_STATUS_SECRET: 'status-secret-0123456789' });
  });

  it('401 without a secret, with a wrong one, or with a KYC status secret', async () => {
    expect((await get(null, walletOnly)).status).toBe(401);
    expect((await get('wrong-secret-0123456789abc', walletOnly)).status).toBe(401);
    expect((await get('status-secret-0123456789', walletOnly)).status).toBe(401);
  });

  it('400 without a sub', async () => {
    const r = await get(SECRET, null);
    expect(r.status).toBe(400);
    expect(r.json.error).toBe('invalid_request');
  });

  it('200 with the bound PQAccount (checksummed) and the proven primary wallet; no-store', async () => {
    const r = await get(SECRET, pqBound);
    expect(r.status).toBe(200);
    expect(r.cache).toBe('no-store');
    expect(r.json).toEqual({ sub: pqBound, wallet_address: PQ_55, wallet_bound: true, pq_account: PQ_55, pq_account_chain_id: 40204 });
  });

  it('200 with the proven wallet and pq_account null when no PQAccount is bound', async () => {
    const r = await get(SECRET, walletOnly);
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ sub: walletOnly, wallet_address: WALLET_55, wallet_bound: true, pq_account: null, pq_account_chain_id: null });
  });

  it('200 with pq_account and wallet_address null when only the binding exists', async () => {
    const sub = (await getUserStore().createWithPasskey({ email: 'binding-only@example.test' })).id;
    await bindings.putIfAbsent({
      sub, account: '0x9f121113071B8D0f8CCe490B13D028F961F7679B', configHash: `0x${'33'.repeat(32)}`, chainId: 40204,
      factory: '0x24f277ecf319748da2bf58b217b3de9009b0fa5b' as `0x${string}`, userSalt: `0x${'44'.repeat(32)}`, config: '0x', createdAt: 2,
    });
    const r = await get(SECRET, sub);
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ wallet_address: null, wallet_bound: false, pq_account: '0x9f121113071B8D0f8CCe490B13D028F961F7679B' });
  });

  it('404 no_member_wallet for an account with neither (never a predicted address)', async () => {
    const r = await get(SECRET, bare);
    expect(r.status).toBe(404);
    expect(r.json).toEqual({ error: 'no_member_wallet' });
  });

  it('404 no_member_wallet for an unknown account (same answer, no account oracle)', async () => {
    const r = await get(SECRET, '00000000-0000-4000-8000-000000000000');
    expect(r.status).toBe(404);
    expect(r.json).toEqual({ error: 'no_member_wallet' });
  });

  it('502 store_unavailable when the binding store throws', async () => {
    await remount({ MEMBER_WALLET_LOOKUP_SECRETS: `core-membership:${SECRET}` }, { get: async () => { throw new Error('db down'); } });
    const r = await get(SECRET, pqBound);
    expect(r.status).toBe(502);
    expect(r.json).toEqual({ error: 'store_unavailable' });
  });

  it('passes other paths and non-GET methods through', async () => {
    const r = await get(SECRET, walletOnly, 'POST');
    expect(r.json.error).toBe('passthrough');
  });
});

describe('a SIWE sub (the sub is the address)', () => {
  // The Postgres user store keys `users.id` as uuid: findById('0x...') throws there. The in-memory
  // store does not, so this store refuses a non-uuid id the way Postgres does.
  class UuidOnlyUserStore extends InMemoryUserStore {
    override async findById(id: string) {
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
        throw new Error(`invalid input syntax for type uuid: "${id}"`);
      }
      return super.findById(id);
    }
  }
  const SIWE_SUB = '0x95e7e8d23d9854DaCBc55C55c27398E36BED222a';
  const SIWE_PQ = '0x07ae7B9d3411FB7e30b8E2556EfBf4c896DDAF27';

  it('answers the address as the proven wallet and the bound PQAccount, without reading users', async () => {
    setUserStore(new UuidOnlyUserStore());
    await bindings.putIfAbsent({
      sub: SIWE_SUB, account: SIWE_PQ as `0x${string}`, configHash: `0x${'33'.repeat(32)}`, chainId: 40204,
      factory: '0x24f277ecf319748da2bf58b217b3de9009b0fa5b' as `0x${string}`, userSalt: `0x${'44'.repeat(32)}`, config: '0x', createdAt: 2,
    });
    await remount({ MEMBER_WALLET_LOOKUP_SECRETS: `core-membership:${SECRET}` });
    const r = await get(SECRET, SIWE_SUB);
    expect(r.status).toBe(200);
    expect(r.json).toEqual({
      sub: SIWE_SUB, wallet_address: SIWE_SUB, wallet_bound: true, pq_account: SIWE_PQ, pq_account_chain_id: 40204,
    });
  });

  it('answers the address alone before the PQAccount is bound (never a 502)', async () => {
    setUserStore(new UuidOnlyUserStore());
    await remount({ MEMBER_WALLET_LOOKUP_SECRETS: `core-membership:${SECRET}` });
    const r = await get(SECRET, SIWE_SUB.toLowerCase());
    expect(r.status).toBe(200);
    expect(r.json['wallet_address']).toBe(SIWE_SUB);
    expect(r.json['pq_account']).toBeNull();
  });

  it('a sub that is neither a uuid nor an address has no wallet: 404, not 502', async () => {
    setUserStore(new UuidOnlyUserStore());
    await remount({ MEMBER_WALLET_LOOKUP_SECRETS: `core-membership:${SECRET}` });
    const r = await get(SECRET, 'google|1234567890');
    expect(r.status).toBe(404);
    expect(r.json).toEqual({ error: 'no_member_wallet' });
  });
});
