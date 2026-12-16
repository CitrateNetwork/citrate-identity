/**
 * N-1 (#115, 0.6.2 devnet): one failed chain read during the starter faucet's boot checks
 * (`[faucet-starter] disabled: RPC Request failed.`) turned the faucet off until the next restart,
 * while /health said ok. Red first.
 *
 * Now: a failure that is not a refusal (an RPC or database error) is retried in the background
 * with backoff until the checks pass; a refusal (a config error or a boot check the chain does
 * not pass) still turns the faucet off, with its reason logged. /health shows the state.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { getAddress, toHex } from 'viem';

import { setKycAuditLog } from '../../src/kyc-audit-pg.js';
import { createAccountData, predictPqAccount } from '../../src/pq-account/account.js';
import { FACTORY, IMPL, device, userConfig } from '../pq-account/fixtures.js';

import { STARTER_PATH, StarterBootRefused, mountStarterClaimFromEnv, starterFaucetHealth } from '../../src/faucet/starter-routes.js';
import { fakeProvider, serve } from '../pq-recovery/http-harness.js';
import { AMOUNT, ENTRY_POINT, FACTORY_DATA, FAUCET, PAYMASTER, SALT } from './doubles.js';

const ADDR = (n: number): string => getAddress(`0x${n.toString(16).padStart(40, '0')}`);
const RETRY = { baseMs: 5, maxMs: 20 };

function goodEnv(over: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  return {
    FAUCET_STARTER: 'on',
    FAUCET_STARTER_ACCOUNT: FAUCET,
    FAUCET_STARTER_FACTORY_DATA: FACTORY_DATA,
    FAUCET_STARTER_MLDSA_SEED_FILE: '/run/keys/faucet.seed',
    FAUCET_STARTER_SECP_KEY_FILE: '/run/keys/faucet.key',
    FAUCET_STARTER_AMOUNT_WEI: AMOUNT.toString(),
    FAUCET_STARTER_MAX_PER_DAY: '50',
    FAUCET_STARTER_TOTAL_BUDGET_WEI: (25_000n * SALT).toString(),
    CITRATE_SBT_ADDRESS: ADDR(1),
    CITRATE_ENTRY_POINT: ENTRY_POINT,
    SBT_MINT_PAYMASTER: PAYMASTER,
    SBT_MINT_BUNDLER_URL: 'https://bundler.example/rpc',
    SBT_MINT_SPONSOR_URL: 'https://bundler.example/paymaster',
    ...over,
  };
}

const svc = { status: async () => ({ state: 'eligible', amountWei: '1' }), request: async () => ({ state: 'pending', amountWei: '1' }), processDue: async () => 0 };
const rpcFailed = (): Error => Object.assign(new Error('RPC Request failed.'), { name: 'HttpRequestError' });

afterEach(() => {
  vi.restoreAllMocks();
});

describe('N-1: the starter faucet boot', () => {
  it('a failed chain read is retried in the background; the faucet comes on without a restart', async () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    let calls = 0;
    let firstFailed: (() => void) | undefined;
    const failedOnce = new Promise<void>((r) => (firstFailed = r));
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    const { holder, ready } = mountStarterClaimFromEnv(provider as never, goodEnv(), {
      retry: RETRY,
      boot: (async () => {
        calls += 1;
        if (calls <= 2) {
          if (calls === 1) setTimeout(() => firstFailed?.(), 0);
          throw rpcFailed();
        }
        return { service: svc, workerIntervalSec: 3600 };
      }) as never,
    });
    await failedOnce;
    // While it retries the routes say so (503 faucet_starting), and /health shows it.
    expect(starterFaucetHealth()).toMatchObject({ ready: false, state: 'retrying' });
    const s = await serve(provider);
    expect(await (await fetch(`${s.url}${STARTER_PATH}`)).json()).toEqual({ error: 'faucet_starting' });
    await s.close();

    await ready;
    expect(calls).toBe(3);
    expect(holder.service).toBe(svc);
    expect(holder.starting).toBe(false);
    expect(starterFaucetHealth()).toEqual({ ready: true, state: 'on', failures: 2 });
    expect(errors.mock.calls.some(([m]) => String(m).includes('RPC Request failed.') && String(m).includes('retrying'))).toBe(true);
  });

  it('a refusal (a boot check or config error) turns the faucet off with its reason, and is not retried', async () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    let calls = 0;
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    const { holder, ready } = mountStarterClaimFromEnv(provider as never, goodEnv(), {
      retry: RETRY,
      boot: (async () => {
        calls += 1;
        throw new StarterBootRefused('FAUCET_STARTER_ACCOUNT has no code (deploy the account first)');
      }) as never,
    });
    await ready;
    expect(calls).toBe(1);
    expect(holder).toEqual({ starting: false });
    expect(starterFaucetHealth()).toEqual({ ready: false, state: 'off', reason: 'refused' });
    expect(errors.mock.calls.some(([m]) => String(m) === '[faucet-starter] disabled: FAUCET_STARTER_ACCOUNT has no code (deploy the account first)')).toBe(true);
  });

  it('the real boot refuses a missing PQAccount env or DATABASE_URL as a config error (off, not retried)', async () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    const { holder, ready } = mountStarterClaimFromEnv(provider as never, goodEnv(), { retry: RETRY });
    await ready;
    expect(holder.service).toBeUndefined();
    expect(starterFaucetHealth()).toEqual({ ready: false, state: 'off', reason: 'refused' });
    expect(errors.mock.calls.some(([m]) => String(m).includes('needs the PQAccount env'))).toBe(true);
  });

  it('a malformed env is off by configuration (refused); no env at all is not shown', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
    let booted = false;
    const p1 = fakeProvider('http://127.0.0.1', () => undefined);
    const malformed = mountStarterClaimFromEnv(p1 as never, goodEnv({ FAUCET_STARTER_ACCOUNT: '0x1234' }), {
      boot: (async () => {
        booted = true;
        return { service: svc, workerIntervalSec: 3600 };
      }) as never,
    });
    await malformed.ready;
    expect(booted).toBe(false);
    expect(starterFaucetHealth()).toEqual({ ready: false, state: 'off', reason: 'refused' });

    const p2 = fakeProvider('http://127.0.0.1', () => undefined);
    const off = mountStarterClaimFromEnv(p2 as never, {});
    await off.ready;
    expect(starterFaucetHealth()).toEqual({ ready: false, state: 'unconfigured' });
  });
});

/**
 * The real boot (not a stand-in) against a local JSON-RPC stand-in for the chain: chain id 31337
 * and no code anywhere. Review of #119: a chain-side refusal must stay a refusal (off, not
 * retried), and a chain that cannot be read must be retried until it answers.
 */
describe('N-1: the real boot against a JSON-RPC stand-in with no contracts', () => {
  const servers: Server[] = [];
  afterEach(async () => {
    setKycAuditLog(undefined);
    await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => s.close(() => r()))));
  });

  /** A chain with id 31337 and no code at any address; counts the eth_chainId reads. */
  function noContractsChain(port = 0): Promise<{ url: string; port: number; chainIdReads: () => number }> {
    let reads = 0;
    const one = (q: { id: unknown; method: string }) => {
      if (q.method === 'eth_chainId') reads += 1;
      return { jsonrpc: '2.0', id: q.id, result: q.method === 'eth_chainId' ? '0x7a69' : q.method === 'eth_getCode' ? '0x' : null };
    };
    const rpc = createServer((req, res) => {
      let b = '';
      req.on('data', (c) => (b += c));
      req.on('end', () => {
        const q = JSON.parse(b) as { id: unknown; method: string } | { id: unknown; method: string }[];
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify(Array.isArray(q) ? q.map(one) : one(q)));
      });
    });
    servers.push(rpc);
    return new Promise((r) =>
      rpc.listen(port, '127.0.0.1', () => {
        const p = (rpc.address() as AddressInfo).port;
        r({ url: `http://127.0.0.1:${p}`, port: p, chainIdReads: () => reads });
      }),
    );
  }

  /** A port with nothing listening on it (the chain is down). */
  async function closedPort(): Promise<number> {
    const s = createServer();
    await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
    const port = (s.address() as AddressInfo).port;
    await new Promise<void>((r) => s.close(() => r()));
    return port;
  }

  function realEnv(rpcUrl: string): NodeJS.ProcessEnv {
    const cfg = userConfig(device(), 2);
    const salt = toHex(7n, { size: 32 });
    return goodEnv({
      FAUCET_STARTER_ACCOUNT: predictPqAccount(FACTORY, IMPL, cfg, salt),
      FAUCET_STARTER_FACTORY_DATA: createAccountData(cfg, salt),
      CITRATE_PQ_ACCOUNT_FACTORY: FACTORY,
      CITRATE_PQ_ACCOUNT_IMPL: IMPL,
      CITRATE_PQ_ACCOUNT_CHAIN_ID: '31337',
      CITRATE_PQ_ACCOUNT_RPC_URL: rpcUrl,
      // Never reached: the chain checks refuse before any store is opened.
      DATABASE_URL: 'postgres://unused@127.0.0.1:1/unused',
    });
  }

  const settles = (p: Promise<void>, ms: number): Promise<boolean> =>
    Promise.race([p.then(() => true), new Promise<boolean>((r) => setTimeout(() => r(false), ms))]);

  it('no contracts at the factory: the faucet ends off (refused) after one attempt, never retried', async () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    setKycAuditLog({} as never);
    const chain = await noContractsChain();
    const { holder, ready } = mountStarterClaimFromEnv(fakeProvider('http://127.0.0.1', () => undefined) as never, realEnv(chain.url), { retry: RETRY });
    expect(await settles(ready, 10_000)).toBe(true);
    const reads = chain.chainIdReads();
    // Several retry periods later, nothing has asked the chain again.
    await new Promise((r) => setTimeout(r, 200));
    expect(chain.chainIdReads()).toBe(reads);
    expect(holder.service).toBeUndefined();
    expect(starterFaucetHealth()).toEqual({ ready: false, state: 'off', reason: 'refused' });
    expect(errors.mock.calls.some(([m]) => String(m).includes('retrying'))).toBe(false);
    expect(errors.mock.calls.some(([m]) => String(m).startsWith('[faucet-starter] disabled:') && String(m).includes('no code'))).toBe(true);
  });

  it('the chain down at boot: retried, and once it answers the same refusal ends it off without a restart', async () => {
    const errors = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    setKycAuditLog({} as never);
    const port = await closedPort();
    const { ready } = mountStarterClaimFromEnv(fakeProvider('http://127.0.0.1', () => undefined) as never, realEnv(`http://127.0.0.1:${port}`), {
      retry: RETRY,
    });
    for (let i = 0; i < 400 && starterFaucetHealth().state !== 'retrying'; i += 1) await new Promise((r) => setTimeout(r, 25));
    expect(starterFaucetHealth()).toMatchObject({ ready: false, state: 'retrying' });

    await noContractsChain(port);
    expect(await settles(ready, 30_000)).toBe(true);
    expect(starterFaucetHealth()).toEqual({ ready: false, state: 'off', reason: 'refused' });
    expect(errors.mock.calls.some(([m]) => String(m).includes('retrying'))).toBe(true);
  });
});
