/**
 * MEMBER-TOKEN-064: identity's attestor account relays the member's device-made MemberSBTv2 mint
 * or re-proof, so the member's device signs nothing after ID verification. Red first.
 *
 * The service is driven with in-memory stores and a recording chain/sender; the route over a
 * minimal Koa-shaped provider (the membership-standing.test.ts harness).
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type Provider from 'oidc-provider';
import {
  CallExecutionError,
  ExecutionRevertedError,
  HttpRequestError,
  RpcRequestError,
  TimeoutError,
  decodeFunctionData,
  encodeFunctionData,
  getAddress,
  type Address,
  type Hex,
} from 'viem';

import { InMemoryRateLimiter } from '../src/auth/rate-limit.js';
import type { KycCase } from '../src/kyc-cases-pg.js';
import { mountStarkRelayRoute } from '../src/attestor/stark-routes.js';
import { clampToOpCap } from '../src/sbt/sponsored-op.js';
import {
  MEMBER_SBT_RELAY_ABI,
  RELAY_REQUESTS_PER_USER_PER_HOUR,
  STARK_RELAY_PATH,
  StarkRelayService,
  decodeRelayCall,
  relayNonceKey,
  type StarkRelayDeps,
} from '../src/attestor/stark-relay.js';

type Mw = (ctx: unknown, next: () => Promise<void>) => Promise<void>;
const NOW = 1_800_000_000_000;
const SBT = getAddress('0xb35848ea81b1070849641d382b6052b486c7ad3c');
const ATTESTOR = getAddress('0xc0969503a43d6369eab40c955ced6c5dd737834f');
const MEMBER = getAddress('0x5aD411c52aF440461aDC66C13078aFb6801Ba843');
const OTHER = getAddress('0x000000000000000000000000000000000000c052');
const PROOF = { root: `0x${'11'.repeat(48)}` as Hex, nullifier: `0x${'22'.repeat(48)}` as Hex, proof: `0x${'33'.repeat(4096)}` as Hex };

const mint = (to: Address, attestor: Address = ATTESTOR): Hex =>
  encodeFunctionData({ abi: MEMBER_SBT_RELAY_ABI, functionName: 'mint', args: [to, PROOF, attestor] });
const reprove = (tokenId: bigint): Hex => encodeFunctionData({ abi: MEMBER_SBT_RELAY_ABI, functionName: 'reprove', args: [tokenId, PROOF] });

interface World {
  verified: boolean;
  paid: 'paid' | 'not_paid' | 'unavailable' | null;
  bound: Address | null;
  owners: Map<bigint, Address>;
  reverts: boolean;
  simulateError?: unknown;
  sendError?: unknown;
  sent: { exec: Hex; nonceKey: bigint }[];
  simulated: Hex[];
  audit: { action: string; detail?: Record<string, unknown> }[];
}

function world(): World {
  return { verified: true, paid: 'paid', bound: MEMBER, owners: new Map(), reverts: false, sent: [], simulated: [], audit: [] };
}

function deps(w: World): StarkRelayDeps {
  return {
    sbt: SBT,
    attestor: ATTESTOR,
    cases: {
      async getLatestCaseForUser(sub) {
        return w.verified ? ({ caseId: `case-${sub}`, externalUserId: sub, status: 'verified', expiresAt: NOW + 86_400_000 } as KycCase) : undefined;
      },
      async getAdultCheck() {
        return 'adult';
      },
    },
    dedup: { async caseBinding() { return { personId: 'p1', status: 'live' as const }; } },
    bindings: { async get() { return w.bound ? { account: w.bound } : null; } },
    chain: {
      async ownerOf(id) { return w.owners.get(id) ?? null; },
      async simulate(data) {
        w.simulated.push(data);
        if (w.simulateError !== undefined) throw w.simulateError;
        if (w.reverts) throw new Error('execution reverted');
      },
    },
    async send(exec, nonceKey) {
      if (w.sendError !== undefined) throw w.sendError;
      w.sent.push({ exec, nonceKey });
      return `0x${'ab'.repeat(32)}`;
    },
    audit: { async record(e) { w.audit.push(e); } },
    paid: w.paid === null ? null : { check: async () => w.paid as 'paid' | 'not_paid' | 'unavailable' },
    now: () => NOW,
  };
}

async function refusal(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    return (e as { code?: string }).code ?? String(e);
  }
  return 'ok';
}

describe('decodeRelayCall: exactly the named MemberSBTv2 call', () => {
  it('decodes a mint and a reprove', () => {
    expect(decodeRelayCall('mint', mint(MEMBER))).toEqual({ kind: 'mint', to: MEMBER, attestor: ATTESTOR });
    expect(decodeRelayCall('reprove', reprove(7n))).toEqual({ kind: 'reprove', tokenId: 7n });
  });

  it('refuses a kind that does not match, another selector, trailing bytes and non-hex', () => {
    expect(decodeRelayCall('reprove', mint(MEMBER))).toBeNull();
    expect(decodeRelayCall('mint', reprove(1n))).toBeNull();
    expect(decodeRelayCall('burn', mint(MEMBER))).toBeNull();
    expect(decodeRelayCall('mint', `${mint(MEMBER)}00`)).toBeNull();
    expect(decodeRelayCall('mint', '0xdeadbeef')).toBeNull();
    expect(decodeRelayCall('mint', 'not hex')).toBeNull();
    expect(decodeRelayCall('mint', 42)).toBeNull();
  });
});

describe('StarkRelayService', () => {
  it('relays a verified, bound member\'s mint to their own account as execute(sbt, 0, mint) on the member\'s nonce lane', async () => {
    const w = world();
    const r = await new StarkRelayService(deps(w)).relay('u1', 'mint', mint(MEMBER));
    expect(r).toEqual({ kind: 'mint', account: MEMBER, userOpHash: `0x${'ab'.repeat(32)}` });
    expect(w.simulated).toEqual([mint(MEMBER)]);
    expect(w.sent).toHaveLength(1);
    const d = decodeFunctionData({
      abi: [{ type: 'function', name: 'execute', stateMutability: 'nonpayable', inputs: [{ name: 'd', type: 'address' }, { name: 'v', type: 'uint256' }, { name: 'x', type: 'bytes' }], outputs: [] }] as const,
      data: w.sent[0]!.exec,
    });
    expect(d.args).toEqual([SBT, 0n, mint(MEMBER)]);
    expect(w.sent[0]!.nonceKey).toBe(relayNonceKey(MEMBER));
    expect(w.audit[0]!.action).toBe('membership.stark.relay.mint');
    expect(JSON.stringify(w.audit)).not.toContain(MEMBER.slice(2).toLowerCase());
  });

  it('relays a re-proof of a token the member\'s bound account holds', async () => {
    const w = world();
    w.owners.set(9n, MEMBER);
    expect((await new StarkRelayService(deps(w)).relay('u1', 'reprove', reprove(9n))).kind).toBe('reprove');
    expect(w.sent).toHaveLength(1);
  });

  it('refuses before anything is simulated or sent: KYC gate, no binding, another recipient, another attestor, not the holder', async () => {
    const cases: [string, (w: World) => void, Hex, string][] = [
      ['kyc', (w) => (w.verified = false), mint(MEMBER), 'kyc_not_verified'],
      ['unbound', (w) => (w.bound = null), mint(MEMBER), 'account_not_bound'],
      ['recipient', () => undefined, mint(OTHER), 'wrong_recipient'],
      ['attestor', () => undefined, mint(MEMBER, OTHER), 'wrong_attestor'],
      ['holder', (w) => w.owners.set(9n, OTHER), reprove(9n), 'not_holder'],
      ['no token', () => undefined, reprove(10n), 'not_holder'],
    ];
    for (const [name, set, data, code] of cases) {
      const w = world();
      set(w);
      const kind = data.startsWith(mint(MEMBER).slice(0, 10)) ? 'mint' : 'reprove';
      expect(await refusal(new StarkRelayService(deps(w)).relay('u1', kind, data)), name).toBe(code);
      expect(w.simulated, name).toHaveLength(0);
      expect(w.sent, name).toHaveLength(0);
    }
  });

  it('MEMBER-TOKEN-064: a mint and a re-proof both need a paid order (403 not paid, 503 unknown or unconfigured)', async () => {
    for (const [paid, code] of [['not_paid', 'membership_not_paid'], ['unavailable', 'payment_status_unavailable'], [null, 'payment_status_unavailable']] as const) {
      const w = world();
      w.paid = paid;
      w.owners.set(9n, MEMBER);
      expect(await refusal(new StarkRelayService(deps(w)).relay('u1', 'mint', mint(MEMBER)))).toBe(code);
      // Owner 2026-12-20 option 1(a): an unpaid (cancelled or expired) member's token lapses.
      expect(await refusal(new StarkRelayService(deps(w)).relay('u1', 'reprove', reprove(9n)))).toBe(code);
      expect(w.simulated).toHaveLength(0);
      expect(w.sent).toHaveLength(0);
    }
    // Paid again: the re-proof is relayed (on the same leaf; nothing else changes).
    const w = world();
    w.owners.set(9n, MEMBER);
    expect((await new StarkRelayService(deps(w)).relay('u1', 'reprove', reprove(9n))).kind).toBe('reprove');
  });

  it('never sends a call that reverts in simulation and logs the class without calldata', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      const w = world();
      const data = mint(MEMBER);
      const rpc = new RpcRequestError({ body: { data }, error: { code: 3, message: 'execution reverted' }, url: 'https://rpc.example' });
      w.simulateError = new CallExecutionError(new ExecutionRevertedError({ cause: rpc }), { data, to: SBT });
      const err = await new StarkRelayService(deps(w)).relay('u1', 'mint', data).catch((e: unknown) => e);
      expect(err).toMatchObject({ code: 'would_revert', status: 422 });
      expect(w.sent).toHaveLength(0);
      const logged = spy.mock.calls.map((c) => c.map(String).join(' ')).join('\n');
      expect(logged).toContain('ExecutionRevertedError');
      expect(logged).not.toContain('33'.repeat(64));
      expect(logged).not.toContain(data.slice(0, 40));
    } finally {
      spy.mockRestore();
    }
  });

  it('reports RPC HTTP, timeout and connection errors during simulation as 502 chain_or_bundler_unavailable and logs class + HTTP status without calldata', async () => {
    const data = mint(MEMBER);
    const cases: { name: string; err: unknown; expectClass: string; expectStatus: string }[] = [
      {
        name: 'http 413',
        err: new CallExecutionError(
          new HttpRequestError({ body: { data }, status: 413, details: 'Payload Too Large', url: 'https://rpc.example' }),
          { data, to: SBT },
        ),
        expectClass: 'HttpRequestError',
        expectStatus: '413',
      },
      {
        name: 'timeout',
        err: new CallExecutionError(new TimeoutError({ body: { data }, url: 'https://rpc.example' }), { data, to: SBT }),
        expectClass: 'TimeoutError',
        expectStatus: 'none',
      },
      {
        name: 'connection',
        err: new CallExecutionError(
          new HttpRequestError({ body: { data }, cause: new TypeError('fetch failed'), url: 'https://rpc.example' }),
          { data, to: SBT },
        ),
        expectClass: 'HttpRequestError',
        expectStatus: 'none',
      },
    ];
    for (const c of cases) {
      const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      try {
        const w = world();
        w.simulateError = c.err;
        const err = await new StarkRelayService(deps(w)).relay('u1', 'mint', data).catch((e: unknown) => e);
        expect(err, c.name).toMatchObject({ code: 'chain_or_bundler_unavailable', status: 502 });
        expect(w.sent, c.name).toHaveLength(0);
        const logged = spy.mock.calls.map((args) => args.map(String).join(' ')).join('\n');
        expect(logged, c.name).toContain(c.expectClass);
        expect(logged, c.name).toContain(c.expectStatus);
        expect(logged, c.name).not.toContain('33'.repeat(64));
        expect(logged, c.name).not.toContain(data.slice(0, 40));
      } finally {
        spy.mockRestore();
      }
    }
  });

  it('refuses malformed calldata as invalid_calldata', async () => {
    expect(await refusal(new StarkRelayService(deps(world())).relay('u1', 'mint', '0x0c8e0e23'))).toBe('invalid_calldata');
  });
});

describe('POST /membership/stark/relay', () => {
  let server: Server | null = null;
  let base = '';
  afterEach(async () => {
    if (server) await new Promise<void>((r) => server!.close(() => r()));
    server = null;
  });

  async function mount(opts: { relay?: StarkRelayService; limiter?: InMemoryRateLimiter; starting?: boolean }): Promise<void> {
    const mws: Mw[] = [];
    mountStarkRelayRoute({ use: (fn: Mw) => { mws.push(fn); } } as unknown as Provider, {
      boot: { starting: !!opts.starting, ...(opts.relay ? { relay: opts.relay } : {}) },
      ...(opts.limiter ? { limiter: opts.limiter } : {}),
      resolve: async (_p, ctx) => {
        const h = (ctx as unknown as { req: IncomingMessage }).req.headers.authorization;
        if (typeof h !== 'string' || !h.startsWith('Bearer ')) return null;
        const [clientId, accountId] = h.slice(7).split('|');
        return clientId && accountId ? { accountId, clientId } : null;
      },
    });
    server = createServer((req: IncomingMessage, res: ServerResponse) => {
      const u = new URL(req.url ?? '/', 'http://x');
      const ctx = { method: req.method, path: u.pathname, query: {}, req, res, request: {} };
      void mws[0]!(ctx, async () => { res.writeHead(404); res.end('{"error":"fell_through"}'); });
    });
    await new Promise<void>((r) => server!.listen(0, '127.0.0.1', () => r()));
    base = `http://127.0.0.1:${(server!.address() as AddressInfo).port}`;
  }

  const post = async (body: unknown, auth: string | null = 'citrate-core|u1', method = 'POST') => {
    const res = await fetch(`${base}${STARK_RELAY_PATH}`, {
      method,
      headers: { 'content-type': 'application/json', ...(auth ? { authorization: `Bearer ${auth}` } : {}) },
      ...(method === 'POST' ? { body: JSON.stringify(body) } : {}),
    });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  };

  it('503 while the attestor is starting or off; 401 without a token; 403 for another client; 405 for GET', async () => {
    await mount({ starting: true });
    expect((await post({ kind: 'mint', calldata: mint(MEMBER) })).json.error).toBe('stark_attestor_starting');
    await new Promise<void>((r) => server!.close(() => r()));
    await mount({ relay: new StarkRelayService(deps(world())) });
    expect((await post({ kind: 'mint', calldata: mint(MEMBER) }, null)).status).toBe(401);
    expect((await post({ kind: 'mint', calldata: mint(MEMBER) }, 'some-dapp|u1')).status).toBe(403);
    expect((await post(null, 'citrate-core|u1', 'GET')).status).toBe(405);
  });

  it('200 with the op hash; 400 for a malformed body; refusals with their code and status', async () => {
    const w = world();
    await mount({ relay: new StarkRelayService(deps(w)) });
    const ok = await post({ kind: 'mint', calldata: mint(MEMBER) });
    expect(ok.status).toBe(200);
    expect(ok.json).toMatchObject({ kind: 'mint', account: MEMBER });
    expect((await post({ kind: 'mint' })).status).toBe(400);
    const wrong = await post({ kind: 'mint', calldata: mint(OTHER) });
    expect(wrong).toEqual({ status: 409, json: { error: 'wrong_recipient' } });
  });

  it('answers 502 chain_or_bundler_unavailable when simulation hits an RPC HTTP 413 and 422 would_revert on a real revert', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      const w = world();
      await mount({ relay: new StarkRelayService(deps(w)) });
      const data = mint(MEMBER);
      w.simulateError = new CallExecutionError(
        new HttpRequestError({ body: { data }, status: 413, details: 'Payload Too Large', url: 'https://rpc.example' }),
        { data, to: SBT },
      );
      expect(await post({ kind: 'mint', calldata: data })).toEqual({
        status: 502,
        json: { error: 'chain_or_bundler_unavailable' },
      });

      const rpc = new RpcRequestError({ body: { data }, error: { code: 3, message: 'execution reverted' }, url: 'https://rpc.example' });
      w.simulateError = new CallExecutionError(new ExecutionRevertedError({ cause: rpc }), { data, to: SBT });
      expect(await post({ kind: 'mint', calldata: data })).toEqual({
        status: 422,
        json: { error: 'would_revert' },
      });
    } finally {
      spy.mockRestore();
    }
  });

  it('answers 422 over_gas_cap with least and the estimate fields, and logs them without calldata', async () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      const w = world();
      let overCap: unknown;
      try {
        clampToOpCap({
          verification: 3_000_000n,
          call: 22_000_000n,
          preVerification: 11_500_000n,
          paymasterGas: 1_250_000n,
          callDataGas: 9_000_000n,
        });
      } catch (e) {
        overCap = e;
      }
      w.sendError = overCap;
      await mount({ relay: new StarkRelayService(deps(w)) });
      const data = mint(MEMBER);
      const res = await post({ kind: 'mint', calldata: data });
      expect(res).toEqual({
        status: 422,
        json: {
          error: 'over_gas_cap',
          least: '28850000',
          verification: '3000000',
          call: '22000000',
          preVerification: '11500000',
          paymasterGas: '1250000',
          callDataGas: '9000000',
        },
      });
      const logged = spy.mock.calls.map((args) => args.map((x) => (typeof x === 'string' ? x : JSON.stringify(x))).join(' ')).join('\n');
      expect(logged).toContain('28850000');
      expect(logged).toContain('3000000');
      expect(logged).toContain('22000000');
      expect(logged).toContain('11500000');
      expect(logged).toContain('1250000');
      expect(logged).not.toContain('33'.repeat(64));
      expect(logged).not.toContain(data.slice(0, 40));
    } finally {
      spy.mockRestore();
    }
  });

  it('limits relays per member per hour (429)', async () => {
    await mount({ relay: new StarkRelayService(deps(world())), limiter: new InMemoryRateLimiter() });
    for (let i = 0; i < RELAY_REQUESTS_PER_USER_PER_HOUR; i++) expect((await post({ kind: 'mint', calldata: mint(MEMBER) })).status).toBe(200);
    expect((await post({ kind: 'mint', calldata: mint(MEMBER) })).status).toBe(429);
  });
});
