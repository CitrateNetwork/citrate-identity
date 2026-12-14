import { describe, expect, it } from 'vitest';
import { getAddress, toHex, type Address, type Hex } from 'viem';
import { newDb } from 'pg-mem';

import { AA_PERMIT_CLIENT_IDS, CLASSICAL_WALLET_REFUSAL, parseAaStack } from '../../src/aa/aa-routes.js';
import { predictPqAccount, createAccountData } from '../../src/pq-account/account.js';
import { mountPqAccountRoutes, parsePqAccountEnv } from '../../src/pq-account/routes.js';
import {
  InMemoryPqAccountBindingStore,
  PgPqAccountBindingStore,
  PqAccountRefusal,
  PqAccountService,
  type PqAccountBindingStore,
} from '../../src/pq-account/service.js';
import { encodeConfigV2 } from '../../src/pq-recovery/config-v2.js';
import { fakeProvider, serve } from '../pq-recovery/http-harness.js';
import { CHAIN_ID, device, FACTORY, IMPL, signBinding, userConfig } from './fixtures.js';

const NOW = 1_900_000_000;
const SUB = '6d1b1a4e-6a5f-4f24-9f0b-0e1d2c3b4a59';
const SUB2 = '0b6c6d1e-1111-4222-8333-944455556666';

function setup(store: PqAccountBindingStore = new InMemoryPqAccountBindingStore()) {
  const code = new Map<string, Hex>();
  const bound: [string, Address][] = [];
  const erc1271 = { ok: true };
  const svc = new PqAccountService({
    factory: FACTORY,
    implementation: IMPL,
    chainId: CHAIN_ID,
    store,
    chain: {
      getCode: async (a) => code.get(a.toLowerCase()) ?? '0x',
      isValidSignature: async () => erc1271.ok,
    },
    bindWallet: async (sub, a) => {
      bound.push([sub, a]);
    },
    now: () => NOW * 1000,
  });
  return { svc, code, bound, erc1271 };
}

async function request(sub = SUB, salt = 1, d = device(), guardians = 2) {
  const cfg = userConfig(d, guardians);
  const userSalt = toHex(salt, { size: 32 });
  const account = predictPqAccount(FACTORY, IMPL, cfg, userSalt);
  const expiresAt = NOW + 300;
  const signature = await signBinding(d, sub, account, cfg, expiresAt);
  return { body: { config: encodeConfigV2(cfg), userSalt, expiresAt, signature }, account, cfg, d, userSalt };
}

async function refusal(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof PqAccountRefusal) return e.code;
    throw e;
  }
  return 'no refusal';
}

describe('PqAccountService.bind', () => {
  it('binds a counterfactual hybrid PQAccount and returns the factory initCode data', async () => {
    const { svc, bound } = setup();
    const r = await request();
    const out = await svc.bind(SUB, r.body);
    expect(out.account).toBe(r.account);
    expect(out.deployed).toBe(false);
    expect(out.factory).toBe(FACTORY);
    expect(out.factoryData).toBe(createAccountData(r.cfg, r.userSalt));
    expect(out.warnings).toEqual([]);
    expect(bound).toEqual([[SUB, r.account]]);
    // Idempotent, and GET returns the same view.
    expect((await svc.bind(SUB, r.body)).account).toBe(r.account);
    expect((await svc.get(SUB))?.factoryData).toBe(out.factoryData);
  });

  it('warns when the account has no guardians', async () => {
    const { svc } = setup();
    expect((await svc.bind(SUB, (await request(SUB, 1, device(), 0)).body)).warnings).toEqual(['no_guardians']);
  });

  it('refuses a signature by another device, for another identity, or out of its window', async () => {
    const { svc } = setup();
    const r = await request();
    const forged = await signBinding(device(), SUB, r.account, r.cfg, NOW + 300);
    expect(await refusal(svc.bind(SUB, { ...r.body, signature: forged }))).toBe('signature_invalid');
    expect(await refusal(svc.bind(SUB2, r.body))).toBe('signature_invalid');
    expect(await refusal(svc.bind(SUB, { ...r.body, expiresAt: NOW }))).toBe('binding_expired');
    expect(await refusal(svc.bind(SUB, { ...r.body, expiresAt: NOW + 601 }))).toBe('binding_expired');
    expect(await refusal(svc.bind(SUB, { ...r.body, userSalt: toHex(2, { size: 32 }) }))).toBe('signature_invalid');
  });

  it('one account per identity and one identity per account', async () => {
    const { svc } = setup();
    const d = device();
    await svc.bind(SUB, (await request(SUB, 1, d)).body);
    expect(await refusal(svc.bind(SUB, (await request(SUB, 2, d)).body))).toBe('already_bound_to_another_account');
    const shared = await request(SUB2, 1, d);
    expect(await refusal(svc.bind(SUB2, shared.body))).toBe('account_bound_to_another_identity');
  });

  it('refuses classical-only and non-default configs before any chain call', async () => {
    const { svc } = setup();
    const d = device();
    const bad = { ...userConfig(d), mode: 0 };
    expect(await refusal(svc.bind(SUB, { config: encodeConfigV2(bad), userSalt: toHex(1, { size: 32 }), expiresAt: NOW + 60, signature: '0x' }))).toBe(
      'config_not_hybrid',
    );
    expect(await refusal(svc.bind(SUB, { config: '0x1234', userSalt: toHex(1, { size: 32 }), expiresAt: NOW + 60, signature: '0x' }))).toBe('bad_request');
    expect(await refusal(svc.bind(SUB, { config: 1, userSalt: 1, expiresAt: 1, signature: 1 }))).toBe('bad_request');
  });

  it('a deployed account is asked by eth_call (ERC-1271), not checked locally', async () => {
    const { svc, code, erc1271 } = setup();
    const r = await request();
    code.set(r.account.toLowerCase(), '0x3d3d');
    erc1271.ok = false;
    expect(await refusal(svc.bind(SUB, r.body))).toBe('signature_invalid');
    erc1271.ok = true;
    const out = await svc.bind(SUB, { ...r.body, signature: '0x00' });
    expect(out.deployed).toBe(true);
  });

  it('the Postgres store enforces the same uniqueness', async () => {
    const db = newDb();
    const { Pool } = db.adapters.createPg();
    const store = new PgPqAccountBindingStore(new Pool());
    await store.ensureSchema();
    await store.ensureSchema();
    const { svc } = setup(store);
    const d = device();
    const r = await request(SUB, 1, d);
    await svc.bind(SUB, r.body);
    expect((await store.get(SUB))?.account).toBe(r.account);
    expect(await refusal(svc.bind(SUB2, (await request(SUB2, 1, d)).body))).toBe('account_bound_to_another_identity');
  });
});

describe('HTTP /aa/pq-account', () => {
  const token = (clientId: string, accountId = SUB) => async () => ({ accountId, clientId });

  async function start(resolve: ReturnType<typeof token> | (() => Promise<null>), withService = true) {
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    const { svc } = setup();
    mountPqAccountRoutes(provider as never, { ...(withService ? { service: svc } : {}), resolve: resolve as never });
    return serve(provider);
  }

  it('binds for a first-party wallet client and reads it back', async () => {
    const s = await start(token([...AA_PERMIT_CLIENT_IDS][0] as string));
    try {
      const r = await request();
      const post = await fetch(`${s.url}/aa/pq-account`, { method: 'POST', body: JSON.stringify(r.body) });
      expect(post.status).toBe(200);
      expect(((await post.json()) as { account: string }).account).toBe(r.account);
      const get = await fetch(`${s.url}/aa/pq-account`);
      expect(get.status).toBe(200);
    } finally {
      await s.close();
    }
  });

  it('401 without a token, 403 for another client, 503 unconfigured, 422 on a bad config', async () => {
    const none = await start(async () => null);
    expect((await fetch(`${none.url}/aa/pq-account`)).status).toBe(401);
    await none.close();
    const other = await start(token('some-rp'));
    expect((await fetch(`${other.url}/aa/pq-account`, { method: 'POST', body: '{}' })).status).toBe(403);
    await other.close();
    const off = await start(token('citrate-core'), false);
    expect((await fetch(`${off.url}/aa/pq-account`)).status).toBe(503);
    await off.close();
    const s = await start(token('citrate-core'));
    const d = device();
    const bad = await fetch(`${s.url}/aa/pq-account`, {
      method: 'POST',
      body: JSON.stringify({ config: encodeConfigV2(userConfig(d, 1)), userSalt: toHex(1, { size: 32 }), expiresAt: NOW + 60, signature: '0x00' }),
    });
    expect(bad.status).toBe(422);
    expect(((await bad.json()) as { error: string }).error).toBe('config_guardians');
    await s.close();
  });
});

describe('the wallet stack switch', () => {
  it('CITRATE_AA_STACK is pq by default; kernel must be named and is refused in production; anything else refuses the boot', () => {
    const prod = { NODE_ENV: 'production' };
    const test = { NODE_ENV: 'test' };
    expect(parseAaStack(undefined, prod)).toBe('pq');
    expect(parseAaStack(undefined, test)).toBe('pq');
    expect(parseAaStack(undefined, {})).toBe('pq');
    expect(parseAaStack('pq', prod)).toBe('pq');
    expect(parseAaStack('kernel', test)).toBe('kernel');
    expect(parseAaStack('kernel', { NODE_ENV: 'development', CITRATE_ENV: 'test' })).toBe('kernel');
    // Production by either name, and anything that does not name a non-production environment.
    for (const env of [
      prod,
      { NODE_ENV: 'test', CITRATE_ENV: 'production' },
      { CITRATE_ENV: 'production' },
      {},
      { NODE_ENV: '' },
      { NODE_ENV: 'prod' },
      { NODE_ENV: 'staging' },
      { NODE_ENV: 'test', CITRATE_ENV: 'staging' },
    ]) {
      expect(() => parseAaStack('kernel', env), JSON.stringify(env)).toThrow(/not available on this network/);
    }
    expect(() => parseAaStack('PQ', test)).toThrow(/CITRATE_AA_STACK/);
    expect(CLASSICAL_WALLET_REFUSAL.error).toBe('classical_wallet_creation_refused');
  });

  it('the PQAccount env is all-or-nothing and pins the chain id', () => {
    expect(parsePqAccountEnv({})).toBeNull();
    expect(() => parsePqAccountEnv({ CITRATE_PQ_ACCOUNT_FACTORY: FACTORY })).toThrow();
    expect(() => parsePqAccountEnv({ CITRATE_PQ_ACCOUNT_FACTORY: FACTORY, CITRATE_PQ_ACCOUNT_IMPL: IMPL, CITRATE_RPC_URL: 'https://rpc' })).toThrow(/CHAIN_ID/);
    expect(
      parsePqAccountEnv({ CITRATE_PQ_ACCOUNT_FACTORY: FACTORY, CITRATE_PQ_ACCOUNT_IMPL: IMPL, CITRATE_PQ_ACCOUNT_CHAIN_ID: '40204', CITRATE_RPC_URL: 'https://rpc' }),
    ).toMatchObject({ factory: getAddress(FACTORY), chainId: 40204 });
  });
});

/** TEST ONLY: a Koa-style ctx (status/body/headers) for the aa-routes middleware. */
async function koaServe(mws: ((ctx: Record<string, unknown>, next: () => Promise<void>) => Promise<unknown>)[]) {
  const { createServer } = await import('node:http');
  const server = createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://x');
    const ctx: Record<string, unknown> = {
      method: req.method,
      path: u.pathname,
      query: Object.fromEntries(u.searchParams),
      headers: req.headers,
      req,
      res,
      status: 404,
      body: undefined,
    };
    let i = 0;
    const next = async (): Promise<void> => {
      const mw = mws[i++];
      if (mw) await mw(ctx, next);
    };
    next()
      .then(() => {
        res.writeHead(ctx.status as number, { 'content-type': 'application/json' });
        res.end(ctx.body === undefined ? '' : JSON.stringify(ctx.body));
      })
      .catch(() => res.writeHead(500).end());
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as { port: number }).port;
  return { url: `http://127.0.0.1:${port}`, close: () => new Promise<void>((r) => server.close(() => r())) };
}

describe('Kernel routes on the pq stack', () => {
  it('refuse new classical wallets (410) and keep the read routes', async () => {
    const { mountAaRoutes } = await import('../../src/aa/aa-routes.js');
    for (const stack of ['pq', undefined, 'kernel'] as const) {
      const mws: Parameters<typeof koaServe>[0] = [];
      const provider = { issuer: 'http://127.0.0.1', use: (fn: (typeof mws)[number]) => mws.push(fn) };
      mountAaRoutes(provider as never, {
        config: { factory: FACTORY, kernelImpl: IMPL, chainId: 40204n, identitySignerKey: `0x${'11'.repeat(32)}` },
        rpcUrl: 'http://127.0.0.1:9',
        ...(stack ? { stack } : {}),
      });
      const s = await koaServe(mws);
      try {
        const enroll = await fetch(`${s.url}/aa/enroll-validator`, { method: 'POST', body: '{}' });
        const reg = await fetch(`${s.url}/aa/register-wallet`, { method: 'POST', body: '{}' });
        if (stack !== 'kernel') {
          // pq, and the default when no stack is named: refused before any key is used.
          expect(enroll.status).toBe(410);
          const body = (await enroll.json()) as { error: string; reason: string };
          expect(body.error).toBe('classical_wallet_creation_refused');
          expect(body.reason).toMatch(/not available on this network/);
          expect(reg.status).toBe(410);
        } else {
          // kernel (r1007): unchanged; the unauthenticated caller gets 401
          expect(enroll.status).toBe(401);
          expect(reg.status).toBe(401);
        }
        const read = await fetch(`${s.url}/aa/address?userId=0x${'ab'.repeat(32)}`);
        expect(read.status).toBe(200);
      } finally {
        await s.close();
      }
    }
  });
});
