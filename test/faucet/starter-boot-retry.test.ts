/**
 * N-1 (#115, 0.6.2 devnet): one failed chain read during the starter faucet's boot checks
 * (`[faucet-starter] disabled: RPC Request failed.`) turned the faucet off until the next restart,
 * while /health said ok. Red first.
 *
 * Now: a failure that is not a refusal (an RPC or database error) is retried in the background
 * with backoff until the checks pass; a refusal (a config error or a boot check the chain does
 * not pass) still turns the faucet off, with its reason logged. /health shows the state.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { getAddress } from 'viem';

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
