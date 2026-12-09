/**
 * The HTTP + env surface of STARK-mode membership, and the registry adapter's outcome mapping
 * (chain id check, transport failures, receipt timeout, reverted receipts). Test keys only; the
 * chain-backed paths run in stark-attestor-anvil.test.ts.
 */
import { describe, expect, it } from 'vitest';
import { createPublicClient, custom, encodeErrorResult, getAddress, parseAbi, type Hex, type PublicClient } from 'viem';

import { AA_PERMIT_CLIENT_IDS } from '../../src/aa/aa-routes.js';
import { AttestorHalted } from '../../src/attestor/attestor-client.js';
import { SCOPE_KYC_INDIVIDUAL as KYC } from '../../src/attestor/registry-port.js';
import { AttestorConfigError, REGISTRY_NONCE_KEY, probeCallFromAttestor, unknownCode, userOpAttestorRegistry } from '../../src/attestor/registry-userop.js';
import { StarkAttestorMonitor, type AttestorAlert } from '../../src/attestor/stark-health.js';
import { STARK_BODY_MAX_BYTES, STARK_COMMITMENT_PATH, mountStarkMembershipRoutes, parseStarkAttestorEnv } from '../../src/attestor/stark-routes.js';
import { StarkRefused } from '../../src/attestor/stark-membership.js';
import type { UserOpTransport } from '../../src/sbt/chain.js';
import { mintNonceKey, userOpHash } from '../../src/sbt/userop.js';
import { fromRpc } from '../helpers/aa-anvil.js';
import { fakeProvider, serve } from '../pq-recovery/http-harness.js';
import { attestorKey } from '../sbt/doubles.js';
import { A, ROOT_A } from '../helpers/stark-vectors.js';

const PERMITTED = [...AA_PERMIT_CLIENT_IDS][0] as string;

describe('env', () => {
  const base = (over: Record<string, string> = {}): NodeJS.ProcessEnv => ({
    CITRATE_MEMBERSHIP_ATTESTOR: 'stark',
    ATTESTOR_REGISTRY_FROM_BLOCK: '0',
    CITRATE_SBT_ADDRESS: '0x5b70000000000000000000000000000000000001',
    CITRATE_ENTRY_POINT: '0x0000000071727De22E5E9d8BAf0edAc6f37da032',
    SBT_ATTESTOR_ACCOUNT: '0xa77e570000000000000000000000000000000001',
    SBT_ATTESTOR_FACTORY_DATA: '0x1234',
    SBT_ATTESTOR_MLDSA_SEED_FILE: '/etc/citrate-sbt-attestor/mldsa.seed',
    SBT_ATTESTOR_SECP_KEY_FILE: '/etc/citrate-sbt-attestor/secp.key',
    SBT_MINT_BUNDLER_URL: 'https://bundler.citrate.ai/rpc',
    SBT_MINT_SPONSOR_URL: 'https://bundler.citrate.ai/paymaster',
    SBT_MINT_PAYMASTER: '0x9a70000000000000000000000000000000000001',
    ...over,
  });

  it('is off unless CITRATE_MEMBERSHIP_ATTESTOR=stark; defaults the cadence; refuses raw keys, plaintext URLs and bad bounds', () => {
    expect(parseStarkAttestorEnv({})).toBeNull();
    expect(parseStarkAttestorEnv(base())).toMatchObject({ batch: 32, flushSec: 600, tickSec: 60, rotateMinDays: 30, fromBlock: 0n, signerIndex: 0 });
    expect(parseStarkAttestorEnv(base({ STARK_ATTESTOR_BATCH: '64', STARK_ATTESTOR_FLUSH_SEC: '30' }))).toMatchObject({ batch: 64, flushSec: 30 });
    expect(() => parseStarkAttestorEnv(base({ CITRATE_MEMBERSHIP_ATTESTOR: 'semaphore' }))).toThrow(/must be "stark"/);
    expect(() => parseStarkAttestorEnv(base({ SBT_ATTESTOR_MLDSA_SEED: 'aa' }))).toThrow(/files only/);
    expect(() => parseStarkAttestorEnv(base({ SBT_MINT_BUNDLER_URL: 'http://bundler.citrate.ai' }))).toThrow(/https/);
    expect(() => parseStarkAttestorEnv(base({ STARK_ATTESTOR_BATCH: '65' }))).toThrow();
    expect(() => parseStarkAttestorEnv(base({ STARK_ATTESTOR_FLUSH_SEC: '5' }))).toThrow();
    expect(() => parseStarkAttestorEnv(base({ ATTESTOR_REGISTRY_FROM_BLOCK: '' }))).toThrow(/required/);
    expect(() => parseStarkAttestorEnv(base({ ATTESTOR_REGISTRY_FROM_BLOCK: '-1' }))).toThrow(/block number/);
    expect(() => parseStarkAttestorEnv(base({ SBT_ATTESTOR_ACCOUNT: '0x12' }))).toThrow();
  });

  it('the root-post nonce lane never collides with a person-tag mint lane by construction of its label', () => {
    expect(REGISTRY_NONCE_KEY >> 192n).toBe(0n);
    expect(REGISTRY_NONCE_KEY).not.toBe(mintNonceKey(`0x${'00'.repeat(32)}`));
  });
});

describe('HTTP surface', () => {
  const start = async (service: unknown, resolve: () => Promise<{ accountId: string; clientId: string } | null>) => {
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    mountStarkMembershipRoutes(provider as never, { ...(service ? { service: service as never } : {}), resolve: resolve as never });
    return serve(provider);
  };
  const post = (url: string, body: unknown) =>
    fetch(`${url}${STARK_COMMITMENT_PATH}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });

  it('caps the request body at 4 KiB: a declared or streamed oversize body is 413 and never reaches the service', async () => {
    const calls: unknown[] = [];
    const svc = { status: async () => null, register: async (...a: unknown[]) => (calls.push(a), { status: 'queued' }) };
    const s = await start(svc, async () => ({ accountId: 'ann', clientId: PERMITTED }));
    const big = JSON.stringify({ commitment: A, pad: 'x'.repeat(STARK_BODY_MAX_BYTES) });
    const r1 = await post(s.url, JSON.parse(big));
    expect([r1.status, await r1.json()]).toEqual([413, { error: 'body_too_large', maxBytes: 4096 }]);
    // Chunked (no content-length): counted while streaming.
    const chunked = new ReadableStream<Uint8Array>({
      start(c) {
        for (let i = 0; i < 8; i++) c.enqueue(new TextEncoder().encode('x'.repeat(1024)));
        c.close();
      },
    });
    const r2 = await fetch(`${s.url}${STARK_COMMITMENT_PATH}`, { method: 'POST', body: chunked, duplex: 'half' } as RequestInit);
    expect(r2.status).toBe(413);
    // Just under the cap still parses (the payload itself is ~120 bytes).
    const under = await post(s.url, { commitment: A, pad: 'x'.repeat(STARK_BODY_MAX_BYTES - 200) });
    expect(under.status).toBe(200);
    expect(calls).toHaveLength(1);
    await s.close();
  });

  it('a halted attestor answers 503 attestor_halted and alerts once through the monitor', async () => {
    const alerts: AttestorAlert[] = [];
    const monitor = new StarkAttestorMonitor(async (a) => void alerts.push(a));
    const svc = { status: async () => null, register: async () => { throw new AttestorHalted('diverged', 'x'); } };
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    mountStarkMembershipRoutes(provider as never, { service: svc as never, resolve: (async () => ({ accountId: 'ann', clientId: PERMITTED })) as never, monitor });
    const s = await serve(provider);
    expect((await post(s.url, { commitment: A })).status).toBe(503);
    expect((await post(s.url, { commitment: A })).status).toBe(503);
    expect(alerts).toEqual([expect.objectContaining({ state: 'halted', reason: 'diverged' })]);
    expect(monitor.health()).toMatchObject({ state: 'halted', reason: 'diverged' });
    await s.close();
  });

  it('503 unconfigured, 401 without a token, 403 for another client', async () => {
    const none = await start(undefined, async () => null);
    expect((await post(none.url, { commitment: A })).status).toBe(503);
    await none.close();
    const stub = { status: async () => null, register: async () => ({ status: 'queued' }) };
    const anon = await start(stub, async () => null);
    expect((await post(anon.url, { commitment: A })).status).toBe(401);
    await anon.close();
    const other = await start(stub, async () => ({ accountId: 'a', clientId: 'some-rp' }));
    expect((await post(other.url, { commitment: A })).status).toBe(403);
    await other.close();
  });

  it('passes the caller, commitment and replace flag; maps refusals, halts and failures; 404 before any registration', async () => {
    const calls: unknown[][] = [];
    let mode: 'ok' | 'refuse' | 'halt' | 'boom' = 'ok';
    const svc = {
      status: async (sub: string) => (sub === 'ann' && calls.length > 0 ? { status: 'committed', root: ROOT_A } : null),
      register: async (...args: unknown[]) => {
        if (mode === 'refuse') throw new StarkRefused('commitment_in_use', 409);
        if (mode === 'halt') throw new AttestorHalted('frozen', 'x');
        if (mode === 'boom') throw new Error('db down');
        calls.push(args);
        return { status: 'queued', commitment: args[1] };
      },
    };
    const s = await start(svc, async () => ({ accountId: 'ann', clientId: PERMITTED }));
    expect((await fetch(`${s.url}${STARK_COMMITMENT_PATH}`)).status).toBe(404);
    const ok = await post(s.url, { commitment: A, replace: true });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ status: 'queued', commitment: A });
    expect(calls).toEqual([['ann', A, true]]);
    expect(await (await fetch(`${s.url}${STARK_COMMITMENT_PATH}`)).json()).toEqual({ status: 'committed', root: ROOT_A });
    expect((await post(s.url, { commitment: 7 })).status).toBe(400);
    expect((await post(s.url, { commitment: A, replace: 'yes' })).status).toBe(400);
    mode = 'refuse';
    const r = await post(s.url, { commitment: A });
    expect([r.status, await r.json()]).toEqual([409, { error: 'commitment_in_use' }]);
    mode = 'halt';
    expect((await post(s.url, { commitment: A })).status).toBe(503);
    mode = 'boom';
    expect((await post(s.url, { commitment: A })).status).toBe(502);
    expect((await post(s.url, { commitment: A })).status).toBe(429); // 6 POSTs per hour per subject
    await s.close();
  });
});

describe('registry adapter outcomes', () => {
  const REGISTRY = getAddress('0x000000000000000000000000000000000000a11e');
  const EP = getAddress('0x0000000071727De22E5E9d8BAf0edAc6f37da032');
  const PM = getAddress('0x9a70000000000000000000000000000000000001');
  const ERRORS = parseAbi(['error AlreadyCommitted(bytes commitment)', 'error RootAlreadyUsed(bytes root)']);
  const TX = `0x${'ab'.repeat(32)}` as Hex;

  /** A JSON-RPC double for viem: chain id, fees, EntryPoint nonce, registry eth_call, receipts. */
  function rpc(o: { chainId?: number; callError?: Hex; revertAfterSend?: Hex; refuseContractCaller?: boolean; callResult?: Hex }) {
    const state = { sent: false, simulatedAt: [] as (string | undefined)[] };
    const client = createPublicClient({
      transport: custom({
        async request({ method, params }: { method: string; params?: unknown[] }) {
          if (method === 'eth_chainId') return `0x${(o.chainId ?? 40204).toString(16)}`;
          if (method === 'eth_blockNumber') return '0x10';
          if (method === 'eth_maxPriorityFeePerGas') return '0x1';
          if (method === 'eth_getBlockByNumber') return { baseFeePerGas: '0x1', number: '0x10', hash: `0x${'11'.repeat(32)}`, timestamp: '0x1', transactions: [] };
          if (method === 'eth_call') {
            const [tx, block] = (params ?? []) as [{ to: string }, string | undefined];
            if (getAddress(tx.to) === EP) return `0x${'00'.repeat(32)}`; // getNonce = 0
            state.simulatedAt.push(block);
            if (o.refuseContractCaller) {
              // What a Citrate node answers today (G-19): EIP-3607 applied to eth_call.
              throw Object.assign(new Error('execution reverted: revm execution failed: Transaction(RejectCallerWithCode)'), { code: -32000 });
            }
            const data = state.sent ? o.revertAfterSend : o.callError;
            if (data) throw Object.assign(new Error('execution reverted'), { code: 3, data });
            return o.callResult ?? '0x';
          }
          if (method === 'eth_getTransactionReceipt') {
            return { blockNumber: '0x11', status: '0x1', logs: [], transactionHash: TX, blockHash: `0x${'cd'.repeat(32)}`, transactionIndex: '0x0', from: REGISTRY, to: EP, cumulativeGasUsed: '0x0', gasUsed: '0x0', logsBloom: `0x${'00'.repeat(256)}`, type: '0x2', effectiveGasPrice: '0x0', contractAddress: null };
          }
          throw new Error(`unexpected ${method}`);
        },
      }),
    }) as PublicClient;
    return { client, state };
  }

  /** A bundler + sponsor double that accepts the op; `receipt` decides what the bundler reports. */
  function bundler(state: { sent: boolean }, receipt: () => { success: boolean; txHash: Hex } | null): UserOpTransport & { ops: number } {
    const sponsor = { paymaster: PM, paymasterData: '0x' as Hex, paymasterVerificationGasLimit: 100_000n, paymasterPostOpGasLimit: 0n };
    const t = {
      ops: 0,
      sponsorStub: async () => sponsor,
      sponsorSign: async () => sponsor,
      estimate: async () => ({ callGasLimit: 1_000_000n, verificationGasLimit: 600_000n, preVerificationGas: 80_000n }),
      async send(o: Record<string, unknown>) {
        t.ops++;
        state.sent = true;
        return userOpHash(fromRpc(o), EP, 40204);
      },
      receipt: async () => receipt(),
    };
    return t;
  }

  const cfg = { chainId: 40204, entryPoint: EP, attestor: getAddress('0xa77e570000000000000000000000000000000001'), attestorFactoryData: '0x' as Hex, paymaster: PM, signerIndex: 0, registry: REGISTRY, fromBlock: 0n, receiptPollMs: 1 };
  const call = { fn: 'commit' as const, scope: KYC as 1, commitments: [A], newRoot: ROOT_A };
  const key = attestorKey();

  it('refuses a wrong chain before anything else', async () => {
    const { client, state } = rpc({ chainId: 1 });
    const b = bundler(state, () => null);
    await expect(userOpAttestorRegistry(cfg, { client, transport: b, key }).submit(call)).rejects.toThrow(AttestorConfigError);
    expect(b.ops).toBe(0);
  });

  it('names a deterministic revert from the eth_call simulation and sends nothing', async () => {
    const { client, state } = rpc({ callError: encodeErrorResult({ abi: ERRORS, errorName: 'RootAlreadyUsed', args: [ROOT_A] }) });
    const b = bundler(state, () => null);
    expect(await userOpAttestorRegistry(cfg, { client, transport: b, key }).submit(call)).toEqual({ kind: 'reverted', error: 'RootAlreadyUsed' });
    expect(b.ops).toBe(0);
  });

  it('G-19: a node refusing eth_call from the attestor account is a coded unknown; nothing is sent', async () => {
    const { client, state } = rpc({ refuseContractCaller: true });
    const b = bundler(state, () => null);
    const out = await userOpAttestorRegistry(cfg, { client, transport: b, key }).submit(call);
    expect(out).toMatchObject({ kind: 'unknown', code: 'eth_call_from_contract_refused', cause: expect.stringMatching(/RejectCallerWithCode/) });
    expect(b.ops).toBe(0);
  });

  it('the boot probe names G-19, and passes on a node that accepts the call', async () => {
    expect(await probeCallFromAttestor(rpc({ refuseContractCaller: true }).client, REGISTRY, cfg.attestor)).toMatchObject({ ok: false, code: 'eth_call_from_contract_refused' });
    const ok = rpc({ callResult: `0x${'00'.repeat(31)}01` });
    expect(await probeCallFromAttestor(ok.client, REGISTRY, cfg.attestor)).toEqual({ ok: true });
    expect(unknownCode('revm execution failed: Transaction(RejectCallerWithCode)')).toBe('eth_call_from_contract_refused');
    expect(unknownCode('reject transactions from senders with deployed code')).toBe('eth_call_from_contract_refused');
    expect(unknownCode('timeout')).toBeUndefined();
  });

  it('a mined op is reported with its transaction hash', async () => {
    const { client, state } = rpc({});
    const b = bundler(state, () => ({ success: true, txHash: TX }));
    expect(await userOpAttestorRegistry(cfg, { client, transport: b, key }).submit(call)).toEqual({ kind: 'mined', txHash: TX });
    expect(b.ops).toBe(1);
  });

  it('a reverted op is named by re-simulating against the block before it', async () => {
    const { client, state } = rpc({ revertAfterSend: encodeErrorResult({ abi: ERRORS, errorName: 'AlreadyCommitted', args: [A] }) });
    const b = bundler(state, () => ({ success: false, txHash: TX }));
    expect(await userOpAttestorRegistry(cfg, { client, transport: b, key }).submit(call)).toEqual({ kind: 'reverted', error: 'AlreadyCommitted', txHash: TX });
    expect(state.simulatedAt.at(-1)).toBe('0x10');
  });

  it('no receipt before the deadline is unknown (the client then reads the chain)', async () => {
    const { client, state } = rpc({});
    let t = 0;
    const b = bundler(state, () => null);
    const port = userOpAttestorRegistry({ ...cfg, receiptTimeoutMs: 10 }, { client, transport: b, key, now: () => (t += 4), sleep: async () => undefined });
    expect(await port.submit(call)).toEqual({ kind: 'unknown', cause: 'receipt timeout' });
  });

  it('a sponsor or bundler failure is unknown, never a halt', async () => {
    const { client, state } = rpc({});
    const b = bundler(state, () => null);
    b.sponsorSign = async () => {
      throw new Error('sponsor refused');
    };
    expect(await userOpAttestorRegistry(cfg, { client, transport: b, key }).submit(call)).toMatchObject({ kind: 'unknown', cause: expect.stringMatching(/sponsor refused/) });
  });

  it('a sponsor naming another paymaster is refused before signing', async () => {
    const { client, state } = rpc({});
    const b = bundler(state, () => null);
    b.sponsorStub = async () => ({ paymaster: getAddress('0x000000000000000000000000000000000000dead'), paymasterData: '0x', paymasterVerificationGasLimit: 1n, paymasterPostOpGasLimit: 0n });
    expect(await userOpAttestorRegistry(cfg, { client, transport: b, key }).submit(call)).toMatchObject({ kind: 'unknown', cause: expect.stringMatching(/another paymaster/) });
    expect(b.ops).toBe(0);
  });
});
