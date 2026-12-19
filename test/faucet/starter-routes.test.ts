/**
 * The starter claim's HTTP surface, its env contract (off unless every limit is set), the pause
 * switch, the claim table and the operation builder. TEST keys and synthetic values only.
 */
import { describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { getAddress, type Hex } from 'viem';

import { AA_PERMIT_CLIENT_IDS } from '../../src/aa/aa-routes.js';
import { LaneUsed, fillerHybridSignature, laneSequence, sendStarterOp, starterCallData, starterLaneKey } from '../../src/faucet/starter-op.js';
import {
  CLAIM_REQUESTS_PER_USER_PER_HOUR,
  CREATION_HEADER,
  STARTER_PATH,
  mountStarterClaimFromEnv,
  StarterBootRefused,
  mountStarterClaimRoutes,
  parseStarterEnv,
  pauseSwitch,
  withCreationProof,
  type StarterHolder,
} from '../../src/faucet/starter-routes.js';
import { PgStarterClaimStore } from '../../src/faucet/starter-store-pg.js';
import { fakeProvider, serve } from '../pq-recovery/http-harness.js';
import { attestorKey } from '../sbt/doubles.js';
import { AMOUNT, CHAIN_ID, ENTRY_POINT, FACTORY_DATA, FAUCET, FakeStarterChain, MEMBER_A, MEMBER_B, PAYMASTER, RecordingTransport, SALT, memPool } from './doubles.js';

const CLIENT = [...AA_PERMIT_CLIENT_IDS][0] as string;
type Caller = { accountId: string; clientId: string } | null;

async function mounted(holder: StarterHolder, caller: Caller) {
  const provider = fakeProvider('http://127.0.0.1', () => undefined);
  mountStarterClaimRoutes(provider as never, { holder, resolve: (async () => caller) as never });
  return serve(provider);
}

describe('GET and POST /faucet/starter', () => {
  const view = { state: 'eligible', amountWei: AMOUNT.toString() };
  const service = { status: async () => view, request: async () => ({ ...view, state: 'pending' }) };

  it('503 when not configured or still starting, before any caller is looked at', async () => {
    const off = await mounted({}, { accountId: 'a', clientId: CLIENT });
    const r = await fetch(`${off.url}${STARTER_PATH}`, { method: 'POST' });
    expect(r.status).toBe(503);
    expect(await r.json()).toEqual({ error: 'faucet_unconfigured' });
    await off.close();
    const starting = await mounted({ starting: true }, { accountId: 'a', clientId: CLIENT });
    expect(await (await fetch(`${starting.url}${STARTER_PATH}`)).json()).toEqual({ error: 'faucet_starting' });
    await starting.close();
  });

  it('401 without a session, 403 for a client that is not a first-party wallet', async () => {
    const anon = await mounted({ service: service as never }, null);
    expect((await fetch(`${anon.url}${STARTER_PATH}`)).status).toBe(401);
    expect((await fetch(`${anon.url}${STARTER_PATH}`, { method: 'POST' })).status).toBe(401);
    await anon.close();
    const other = await mounted({ service: service as never }, { accountId: 'a', clientId: 'some-rp' });
    const r = await fetch(`${other.url}${STARTER_PATH}`, { method: 'POST' });
    expect(r.status).toBe(403);
    expect(await r.json()).toEqual({ error: 'client_not_permitted' });
    await other.close();
  });

  it('200 with the state for the signed-in member; the member is the session, never a parameter', async () => {
    const seen: string[] = [];
    const svc = {
      status: async (sub: string) => (seen.push(`status:${sub}`), view),
      request: async (sub: string) => (seen.push(`request:${sub}`), { ...view, state: 'pending' }),
    };
    const s = await mounted({ service: svc as never }, { accountId: 'sub-1', clientId: CLIENT });
    const g = await fetch(`${s.url}${STARTER_PATH}?sub=someone-else&account=${MEMBER_B}`);
    expect(g.status).toBe(200);
    expect(g.headers.get('cache-control')).toBe('no-store');
    expect(await g.json()).toEqual(view);
    const p = await fetch(`${s.url}${STARTER_PATH}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ account: MEMBER_B, amountWei: '1000000000000000000000', sub: 'someone-else' }),
    });
    expect(await p.json()).toEqual({ ...view, state: 'pending' });
    expect(seen).toEqual(['status:sub-1', 'request:sub-1']);
    expect((await fetch(`${s.url}${STARTER_PATH}`, { method: 'DELETE' })).status).toBe(404);
    await s.close();
  });

  it('429 after the hourly claim requests of one member; another member is not affected', async () => {
    let caller: Caller = { accountId: 'sub-1', clientId: CLIENT };
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    mountStarterClaimRoutes(provider as never, { holder: { service: service as never }, resolve: (async () => caller) as never });
    const s = await serve(provider);
    for (let i = 0; i < CLAIM_REQUESTS_PER_USER_PER_HOUR; i++) expect((await fetch(`${s.url}${STARTER_PATH}`, { method: 'POST' })).status).toBe(200);
    const over = await fetch(`${s.url}${STARTER_PATH}`, { method: 'POST' });
    expect(over.status).toBe(429);
    expect((await fetch(`${s.url}${STARTER_PATH}`)).status).toBe(200); // status reads have their own, larger allowance
    caller = { accountId: 'sub-2', clientId: CLIENT };
    expect((await fetch(`${s.url}${STARTER_PATH}`, { method: 'POST' })).status).toBe(200);
    await s.close();
  });

  it('502 when the chain or the store fails; no detail leaks', async () => {
    const broken = {
      status: async () => {
        throw new Error('connect ECONNREFUSED 10.0.0.5:5432 password=hunter2');
      },
      request: async () => {
        throw new Error('rpc down');
      },
    };
    const s = await mounted({ service: broken as never }, { accountId: 'a', clientId: CLIENT });
    const r = await fetch(`${s.url}${STARTER_PATH}`);
    expect(r.status).toBe(502);
    expect(await r.text()).toBe('{"error":"chain_or_store_unavailable"}');
    expect((await fetch(`${s.url}${STARTER_PATH}`, { method: 'POST' })).status).toBe(502);
    await s.close();
  });
});

const ADDR = (n: number) => getAddress(`0x${n.toString(16).padStart(40, '0')}`);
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

describe('env contract: off by default, no default amount or cap, keys from files only', () => {
  it('unset means off; anything but "on" is an error', () => {
    expect(parseStarterEnv({})).toBeNull();
    expect(parseStarterEnv(goodEnv({ FAUCET_STARTER: '' }))).toBeNull();
    expect(() => parseStarterEnv(goodEnv({ FAUCET_STARTER: 'true' }))).toThrow('"on"');
  });

  it('reads a complete configuration', () => {
    const e = parseStarterEnv(goodEnv({ FAUCET_STARTER_PAUSE_FILE: '/run/faucet/PAUSE', FAUCET_STARTER_SIGNER_INDEX: '2' }));
    expect(e).toMatchObject({
      faucet: FAUCET,
      faucetFactoryData: FACTORY_DATA,
      amountWei: AMOUNT,
      maxPerDay: 50,
      totalBudgetWei: 25_000n * SALT,
      paused: false,
      pauseFile: '/run/faucet/PAUSE',
      signerIndex: 2,
      workerIntervalSec: 60,
    });
  });

  it('every limit and every address is required; none has a default', () => {
    for (const k of [
      'FAUCET_STARTER_ACCOUNT',
      'FAUCET_STARTER_FACTORY_DATA',
      'FAUCET_STARTER_MLDSA_SEED_FILE',
      'FAUCET_STARTER_SECP_KEY_FILE',
      'FAUCET_STARTER_AMOUNT_WEI',
      'FAUCET_STARTER_MAX_PER_DAY',
      'FAUCET_STARTER_TOTAL_BUDGET_WEI',
      'CITRATE_SBT_ADDRESS',
      'CITRATE_ENTRY_POINT',
      'SBT_MINT_PAYMASTER',
      'SBT_MINT_BUNDLER_URL',
      'SBT_MINT_SPONSOR_URL',
    ]) {
      expect(() => parseStarterEnv(goodEnv({ [k]: undefined })), k).toThrow(k);
    }
  });

  it('refuses malformed or out-of-range values', () => {
    const bad = (over: Record<string, string>) => () => parseStarterEnv(goodEnv(over));
    expect(bad({ FAUCET_STARTER_AMOUNT_WEI: '0' })).toThrow();
    expect(bad({ FAUCET_STARTER_AMOUNT_WEI: '25e18' })).toThrow();
    expect(bad({ FAUCET_STARTER_AMOUNT_WEI: '-1' })).toThrow();
    expect(bad({ FAUCET_STARTER_AMOUNT_WEI: (1_001n * SALT).toString() })).toThrow('ceiling');
    expect(bad({ FAUCET_STARTER_TOTAL_BUDGET_WEI: (AMOUNT - 1n).toString() })).toThrow('at least one claim');
    expect(bad({ FAUCET_STARTER_MAX_PER_DAY: '0' })).toThrow();
    expect(bad({ FAUCET_STARTER_MAX_PER_DAY: '10001' })).toThrow();
    expect(bad({ FAUCET_STARTER_FACTORY_DATA: 'f00d' })).toThrow('hex');
    expect(bad({ FAUCET_STARTER_ACCOUNT: '0x1234' })).toThrow();
    expect(bad({ FAUCET_STARTER_PAUSED: 'yes' })).toThrow();
    expect(bad({ FAUCET_STARTER_PAUSE_FILE: 'PAUSE' })).toThrow('absolute');
    expect(bad({ SBT_MINT_BUNDLER_URL: 'http://bundler.example/rpc' })).toThrow('https');
    expect(bad({ FAUCET_STARTER_SIGNER_INDEX: '16' })).toThrow();
  });

  it('a key in the environment is refused: keys come from files', () => {
    for (const k of ['FAUCET_STARTER_MLDSA_SEED', 'FAUCET_STARTER_SECP_KEY', 'FAUCET_STARTER_PRIVATE_KEY']) {
      expect(() => parseStarterEnv(goodEnv({ [k]: '00'.repeat(32) })), k).toThrow('files only');
    }
  });

  it('the faucet account is never the attestor account', () => {
    expect(() => parseStarterEnv(goodEnv({ SBT_ATTESTOR_ACCOUNT: FAUCET.toLowerCase() }))).toThrow('attestor');
    expect(parseStarterEnv(goodEnv({ SBT_ATTESTOR_ACCOUNT: ADDR(7) }))).not.toBeNull();
  });

  it('the period is once per person unless FAUCET_STARTER_PERIOD says daily', () => {
    expect(parseStarterEnv(goodEnv())?.period).toBe('once');
    expect(parseStarterEnv(goodEnv({ FAUCET_STARTER_PERIOD: '' }))?.period).toBe('once');
    expect(parseStarterEnv(goodEnv({ FAUCET_STARTER_PERIOD: 'once' }))?.period).toBe('once');
    expect(parseStarterEnv(goodEnv({ FAUCET_STARTER_PERIOD: 'daily' }))?.period).toBe('daily');
    for (const v of ['Daily', 'weekly', '24h', 'true']) {
      expect(() => parseStarterEnv(goodEnv({ FAUCET_STARTER_PERIOD: v })), v).toThrow('FAUCET_STARTER_PERIOD');
    }
  });
});

describe('the pause switch', () => {
  it('is the boot flag or the presence of the pause file, read each time', () => {
    const dir = mkdtempSync(join(tmpdir(), 'faucet-pause-'));
    const file = join(dir, 'PAUSE');
    try {
      const sw = pauseSwitch({ paused: false, pauseFile: file });
      expect(sw()).toBe(false);
      writeFileSync(file, '');
      expect(sw()).toBe(true);
      rmSync(file);
      expect(sw()).toBe(false);
      expect(pauseSwitch({ paused: true })()).toBe(true);
      expect(pauseSwitch({ paused: false })()).toBe(false);
      expect(parseStarterEnv(goodEnv({ FAUCET_STARTER_PAUSED: 'true' }))?.paused).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('boot: in the background, fail closed', () => {
  const svc = { status: async () => ({ state: 'eligible', amountWei: '1' }), request: async () => ({ state: 'pending', amountWei: '1' }), processDue: async () => 0 };

  it('the server is never held up: the routes answer faucet_starting until the boot checks finish', async () => {
    let release: (() => void) | undefined;
    const gate = new Promise<void>((r) => (release = r));
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    const { holder, ready } = mountStarterClaimFromEnv(provider as never, goodEnv(), {
      boot: (async () => {
        await gate;
        return { service: svc, workerIntervalSec: 3600 };
      }) as never,
    });
    expect(holder).toMatchObject({ starting: true });
    expect(holder.service).toBeUndefined();
    const s = await serve(provider);
    expect(await (await fetch(`${s.url}${STARTER_PATH}`)).json()).toEqual({ error: 'faucet_starting' });
    release?.();
    await ready;
    expect(holder.starting).toBe(false);
    expect(holder.service).toBe(svc);
    await s.close();
  });

  it('a failed boot check or a malformed env leaves the faucet off (503), never half on', async () => {
    const p1 = fakeProvider('http://127.0.0.1', () => undefined);
    const failed = mountStarterClaimFromEnv(p1 as never, goodEnv(), {
      boot: (async () => {
        // A refusal (N-1, #115: any other failure is retried in the background).
        throw new StarterBootRefused('FAUCET_STARTER_ACCOUNT has no code (deploy the account first)');
      }) as never,
    });
    await failed.ready;
    expect(failed.holder).toEqual({ starting: false });

    let booted = false;
    const p2 = fakeProvider('http://127.0.0.1', () => undefined);
    const malformed = mountStarterClaimFromEnv(p2 as never, goodEnv({ FAUCET_STARTER_AMOUNT_WEI: undefined }), {
      boot: (async () => {
        booted = true;
        return { service: svc, workerIntervalSec: 3600 };
      }) as never,
    });
    await malformed.ready;
    expect(booted).toBe(false);
    expect(malformed.holder.service).toBeUndefined();

    const p3 = fakeProvider('http://127.0.0.1', () => undefined);
    const off = mountStarterClaimFromEnv(p3 as never, {}, { boot: (async () => ({ service: svc, workerIntervalSec: 3600 })) as never });
    await off.ready;
    expect(off.holder).toEqual({});
    const s = await serve(p3);
    expect(await (await fetch(`${s.url}${STARTER_PATH}`)).json()).toEqual({ error: 'faucet_unconfigured' });
    await s.close();
  });

  it('bundler calls carry the faucet account creation proof for the gate', async () => {
    const seen: { url: string; headers: Record<string, string> }[] = [];
    const base = (async (url: string, init?: { headers?: Record<string, string> }) => {
      seen.push({ url, headers: init?.headers ?? {} });
      return new Response('{}');
    }) as unknown as typeof fetch;
    await withCreationProof(FACTORY_DATA, base)('https://bundler.example/rpc', { method: 'POST', headers: { 'content-type': 'application/json' } });
    expect(seen[0]?.headers).toEqual({ 'content-type': 'application/json', [CREATION_HEADER]: FACTORY_DATA });
    expect(CREATION_HEADER).toBe('x-citrate-pq-account-creation');
  });
});

describe('the claim table', () => {
  async function store() {
    const s = new PgStarterClaimStore(memPool());
    await s.ensureSchema();
    return s;
  }

  it('holds one row per person, per sign-in and per account', async () => {
    const s = await store();
    const a = await s.insertIfAbsent({ personId: 'p1', sub: 's1', account: MEMBER_A, amountWei: AMOUNT }, 10);
    expect(a).toMatchObject({ personId: 'p1', sub: 's1', status: 'pending', amountWei: AMOUNT, attempts: 0, createdAt: 10 });
    expect(a?.reservedAt).toBeUndefined();
    // The same person again (another sign-in, another account): the first row holds.
    expect(await s.insertIfAbsent({ personId: 'p1', sub: 's2', account: MEMBER_B, amountWei: 1n }, 20)).toMatchObject({ sub: 's1', amountWei: AMOUNT });
    // Another person with a taken sign-in or a taken account gets no row.
    expect(await s.insertIfAbsent({ personId: 'p2', sub: 's1', account: MEMBER_B, amountWei: AMOUNT }, 20)).toBeNull();
    expect(await s.insertIfAbsent({ personId: 'p3', sub: 's3', account: MEMBER_A.toLowerCase() as Hex, amountWei: AMOUNT }, 20)).toBeNull();
    expect(await s.getBySub('s2')).toBeNull();
  });

  it('leases a due row to one worker at a time', async () => {
    const s = await store();
    await s.insertIfAbsent({ personId: 'p1', sub: 's1', account: MEMBER_A, amountWei: AMOUNT }, 10);
    expect(await s.lease('p1', 5, 100)).toBeNull(); // not due yet
    expect(await s.lease('p1', 10, 100)).not.toBeNull();
    expect(await s.lease('p1', 50, 100)).toBeNull(); // held
    expect(await s.due(50, 10)).toEqual([]);
    expect(await s.lease('p1', 110, 100)).not.toBeNull(); // the lease ran out
    await s.update('p1', { status: 'sent', leaseUntil: 0 }, 120);
    expect(await s.lease('p1', 1000, 100)).toBeNull(); // settled rows are never stepped
    expect(await s.due(1000, 10)).toEqual([]);
  });

  it('counts the day and the budget from reserved claims; a reverted claim frees its amount', async () => {
    const s = await store();
    for (const [p, acct] of [['p1', MEMBER_A], ['p2', MEMBER_B], ['p3', ADDR(3)]] as const) {
      await s.insertIfAbsent({ personId: p, sub: `s-${p}`, account: acct, amountWei: AMOUNT }, 10);
    }
    expect(await s.reservedTotalWei()).toBe(0n);
    expect(await s.countSendsSince(0)).toBe(0);
    await s.update('p1', { reservedAt: 100, daySlotAt: 100, status: 'submitted' }, 100);
    await s.update('p2', { reservedAt: 200, daySlotAt: 200, status: 'submitted' }, 200);
    expect(await s.reservedTotalWei()).toBe(2n * AMOUNT);
    expect(await s.countSendsSince(150)).toBe(1);
    expect(await s.countSendsSince(100)).toBe(2);
    await s.update('p2', { status: 'refused', reason: 'reverted' }, 300);
    expect(await s.reservedTotalWei()).toBe(AMOUNT);
    await s.update('p1', { status: 'refused', reason: 'executed_unconfirmed' }, 300);
    expect(await s.reservedTotalWei()).toBe(AMOUNT); // may have been paid: still counted
    expect(await s.countSendsSince(100)).toBe(2); // the daily count is of sends
  });

  it('records every send; resends of one hash count each time and list once', async () => {
    const s = await store();
    const h1 = `0x${'11'.repeat(32)}` as Hex;
    const h2 = `0x${'22'.repeat(32)}` as Hex;
    await s.recordSubmission(h1, 'p1', 100);
    await s.recordSubmission(h1, 'p1', 200);
    await s.recordSubmission(h2.toUpperCase().replace('0X', '0x') as Hex, 'p1', 300);
    await s.recordSubmission(h1, 'p2', 400);
    expect(await s.submissionsFor('p1')).toEqual([h2, h1]);
    expect(await s.countSubmissionsFor('p1')).toBe(0); // recorded before the send; none accepted yet
    await s.markAccepted(h1, 'p1', 100);
    await s.markAccepted(h1, 'p1', 200);
    await s.markAccepted(h2, 'p1', 300);
    expect(await s.countSubmissionsFor('p1')).toBe(3);
    expect(await s.countSubmissionsFor('p3')).toBe(0);
  });
});

describe('the operation builder', () => {
  const config = { chainId: CHAIN_ID, entryPoint: ENTRY_POINT, faucet: FAUCET, faucetFactoryData: FACTORY_DATA, paymaster: PAYMASTER, signerIndex: 0, maxAmountWei: AMOUNT };

  it('signs nothing and sends nothing once the lane sequence has moved', async () => {
    const chain = new FakeStarterChain();
    const transport = new RecordingTransport();
    const key = attestorKey();
    let signed = 0;
    const counting = { ...key, signMldsa: async (d: Uint8Array, c: string) => (signed++, key.signMldsa(d, c)) };
    chain.use(FAUCET, starterLaneKey('p1'));
    await expect(sendStarterOp({ config, chain, transport, key: counting }, 'p1', MEMBER_A, AMOUNT)).rejects.toBeInstanceOf(LaneUsed);
    expect(signed).toBe(0);
    expect(transport.stubs).toHaveLength(0);
    expect(transport.sent).toHaveLength(0);
    // Another person's lane is untouched.
    await sendStarterOp({ config, chain, transport, key: counting }, 'p2', MEMBER_B, AMOUNT);
    expect(signed).toBe(1);
    expect(transport.sent).toHaveLength(1);
  });

  it('a transfer must move value; the lane sequence is the low 64 bits', () => {
    expect(() => starterCallData(MEMBER_A, 0n)).toThrow();
    expect(laneSequence((5n << 64n) | 3n)).toBe(3n);
    expect(laneSequence(starterLaneKey('p1') << 64n)).toBe(0n);
  });

  it('the filler signature has the real shape and no zero signature bytes', () => {
    const key = attestorKey();
    const pk = `0x${Buffer.from(key.mldsaPublicKey).toString('hex')}` as Hex;
    const filler = fillerHybridSignature(0, pk);
    expect(filler).toContain('01'.repeat(3309));
    expect(filler).toContain('01'.repeat(65));
  });
});
