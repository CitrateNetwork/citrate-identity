/**
 * Every sponsored operation an identity service account sends has one shape, whoever sends it:
 * the attestor (root posts, fallback mint) and the starter faucet go through one builder and one
 * transport constructor. These tests pin that shape on the attestor's public entry points, pin
 * the paymaster gas bounds, compare the attestor's operation with the faucet's field by field,
 * follow one root post onto the wire, and keep a second builder from appearing.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { createPublicClient, custom, decodeAbiParameters, getAddress, hexToBytes, toHex, type Address, type Hex, type PublicClient } from 'viem';

import { REGISTRY_NONCE_KEY, userOpAttestorRegistry } from '../../src/attestor/registry-userop.js';
import { sendStarterOp, starterLaneKey } from '../../src/faucet/starter-op.js';
import { SIGNATURE_PARAMS } from '../../src/pq-account/account.js';
import { sendAttestorOp, type AttestorOpDeps } from '../../src/sbt/attestor-op.js';
import { viemSbtChain, type UserOpTransport } from '../../src/sbt/chain.js';
import { userOpHash, type UserOp } from '../../src/sbt/userop.js';
import { ATTESTOR, CHAIN_ID, ENTRY_POINT, PAYMASTER, RecordingTransport, attestorKey } from './doubles.js';

const FACTORY_DATA = '0x4e81f650f00d' as Hex;
const CALL = '0xb61d27f6' as Hex;
const GAS_PRICE = 1_000_000_000n;
const MEMBER = getAddress('0xA000000000000000000000000000000000000001');
const SRC = fileURLToPath(new URL('../../src', import.meta.url));

function fromRpc(o: Record<string, unknown>): UserOp {
  const b = (k: string) => BigInt(o[k] as string);
  return {
    sender: o.sender as Address,
    nonce: b('nonce'),
    callData: o.callData as Hex,
    callGasLimit: b('callGasLimit'),
    verificationGasLimit: b('verificationGasLimit'),
    preVerificationGas: b('preVerificationGas'),
    maxFeePerGas: b('maxFeePerGas'),
    maxPriorityFeePerGas: b('maxPriorityFeePerGas'),
    ...(o.paymaster
      ? {
          paymaster: o.paymaster as Address,
          paymasterVerificationGasLimit: b('paymasterVerificationGasLimit'),
          paymasterPostOpGasLimit: b('paymasterPostOpGasLimit'),
          paymasterData: o.paymasterData as Hex,
        }
      : {}),
    signature: o.signature as Hex,
  };
}
const hashOf = (o: Record<string, unknown>) => userOpHash(fromRpc(o), ENTRY_POINT, CHAIN_ID);

/** The two signature fields of a PQAccount signature, as bytes. */
function signatureBytes(signature: Hex): { mldsa: Uint8Array; ecdsa: Uint8Array } {
  const [pq, ec] = decodeAbiParameters(SIGNATURE_PARAMS, signature);
  return { mldsa: hexToBytes(pq[0]?.sig as Hex), ecdsa: hexToBytes(ec[0] as Hex) };
}

function attestorWorld() {
  const key = attestorKey();
  const transport = new RecordingTransport(hashOf);
  const deps: AttestorOpDeps = {
    config: { chainId: CHAIN_ID, entryPoint: ENTRY_POINT, attestor: ATTESTOR, attestorFactoryData: FACTORY_DATA, paymaster: PAYMASTER, signerIndex: 0 },
    chain: {
      getNonce: async (_s, k) => k << 64n,
      fees: async () => ({ maxFeePerGas: GAS_PRICE, maxPriorityFeePerGas: GAS_PRICE }),
    },
    transport,
    key,
  };
  return { key, transport, deps };
}

describe('an attestor operation: what the bundler is asked to estimate', () => {
  it('declares a verification gas limit on the estimate', async () => {
    const w = attestorWorld();
    await sendAttestorOp(w.deps, CALL, REGISTRY_NONCE_KEY);
    expect(w.transport.estimates).toHaveLength(1);
    expect(fromRpc(w.transport.estimates[0] as Record<string, unknown>).verificationGasLimit).toBe(10_000_000n);
    // The sponsor's stub is asked over the same declared limit.
    expect(fromRpc(w.transport.stubs[0]?.op as Record<string, unknown>).verificationGasLimit).toBe(10_000_000n);
  });

  it('carries a filler signature of the real length with no zero signature byte', async () => {
    const w = attestorWorld();
    await sendAttestorOp(w.deps, CALL, REGISTRY_NONCE_KEY);
    for (const asked of [w.transport.stubs[0]?.op, w.transport.estimates[0]]) {
      const s = signatureBytes((asked as Record<string, unknown>).signature as Hex);
      expect(s.mldsa).toHaveLength(3309);
      expect(s.ecdsa).toHaveLength(65);
      expect(s.mldsa.every((b) => b !== 0)).toBe(true);
      expect(s.ecdsa.every((b) => b !== 0)).toBe(true);
    }
  });

  it('adds the shared margins: call +20 %, verification +30 %, pre-verification +10 % after the stub zero bytes', async () => {
    const w = attestorWorld();
    await sendAttestorOp(w.deps, CALL, REGISTRY_NONCE_KEY);
    // The double estimates 200,000 / 400,000 / 60,000 and its stub has 4 zero bytes of 8.
    const op = fromRpc(w.transport.sent[0] as Record<string, unknown>);
    expect(op.callGasLimit).toBe(240_000n);
    expect(op.verificationGasLimit).toBe(520_000n);
    expect(op.preVerificationGas).toBe(((60_000n + 4n * 12n) * 110n) / 100n);
    // The sponsor signed exactly the limits that were sent.
    const signedOver = fromRpc(w.transport.signs[0]?.op as Record<string, unknown>);
    expect([signedOver.callGasLimit, signedOver.verificationGasLimit, signedOver.preVerificationGas]).toEqual([op.callGasLimit, op.verificationGasLimit, op.preVerificationGas]);
  });

  it('names the account creation proof to the sponsor, stays on its lane, and needs the bundler to echo its hash', async () => {
    const w = attestorWorld();
    const h = await sendAttestorOp(w.deps, CALL, REGISTRY_NONCE_KEY);
    expect(w.transport.stubs[0]?.ctx).toEqual({ pqAccount: { factoryData: FACTORY_DATA } });
    expect(w.transport.signs[0]?.ctx).toEqual({ pqAccount: { factoryData: FACTORY_DATA } });
    const op = fromRpc(w.transport.sent[0] as Record<string, unknown>);
    expect(op.nonce >> 64n).toBe(REGISTRY_NONCE_KEY);
    expect(h).toBe(hashOf(w.transport.sent[0] as Record<string, unknown>));
    const other = attestorWorld();
    other.transport.wrongHash = true;
    await expect(sendAttestorOp(other.deps, CALL, REGISTRY_NONCE_KEY)).rejects.toThrow('another UserOp hash');
  });
});

describe('paymaster gas the service will sign over', () => {
  async function withSponsorGas(verification: bigint, postOp = 0n) {
    const w = attestorWorld();
    w.transport.pmVerificationGas = verification;
    w.transport.pmPostOpGas = postOp;
    await sendAttestorOp(w.deps, CALL, REGISTRY_NONCE_KEY);
    return fromRpc(w.transport.sent[0] as Record<string, unknown>);
  }

  it('accepts what a sponsor sized for a member mint answers (1,250,000) and the sponsor ceiling (2,000,000)', async () => {
    expect((await withSponsorGas(1_250_000n)).paymasterVerificationGasLimit).toBe(1_250_000n);
    expect((await withSponsorGas(2_000_000n)).paymasterVerificationGasLimit).toBe(2_000_000n);
    expect((await withSponsorGas(150_000n, 100_000n)).paymasterPostOpGasLimit).toBe(100_000n);
  });

  it('refuses paymaster gas above the bounds, and any other paymaster, before signing', async () => {
    await expect(withSponsorGas(2_000_001n)).rejects.toThrow('paymaster gas above the bound');
    await expect(withSponsorGas(150_000n, 100_001n)).rejects.toThrow('paymaster gas above the bound');
    const w = attestorWorld();
    w.transport.paymaster = getAddress('0x9a70000000000000000000000000000000000002');
    await expect(sendAttestorOp(w.deps, CALL, REGISTRY_NONCE_KEY)).rejects.toThrow('another paymaster');
    expect(w.transport.sent).toHaveLength(0);
  });

  it('the bounds are the published constants', async () => {
    const m = await import('../../src/sbt/attestor-op.js');
    expect(m.MAX_PM_VERIFICATION_GAS).toBe(2_000_000n);
    expect(m.MAX_PM_POSTOP_GAS).toBe(100_000n);
  });
});

describe('the attestor and the faucet build one shape', () => {
  it('same key, same answers: the two operations differ only in sender, lane and call', async () => {
    const a = attestorWorld();
    await sendAttestorOp(a.deps, CALL, REGISTRY_NONCE_KEY);
    const faucet = new RecordingTransport(hashOf);
    await sendStarterOp(
      {
        config: { chainId: CHAIN_ID, entryPoint: ENTRY_POINT, faucet: ATTESTOR, faucetFactoryData: FACTORY_DATA, paymaster: PAYMASTER, signerIndex: 0, maxAmountWei: 1n },
        chain: a.deps.chain,
        transport: faucet,
        key: a.key,
      },
      'person-1',
      MEMBER,
      1n,
    );
    const shape = (t: RecordingTransport) => {
      const est = fromRpc(t.estimates[0] as Record<string, unknown>);
      const sent = fromRpc(t.sent[0] as Record<string, unknown>);
      return {
        stubCtx: t.stubs[0]?.ctx,
        signCtx: t.signs[0]?.ctx,
        estimate: { verificationGasLimit: est.verificationGasLimit, callGasLimit: est.callGasLimit, preVerificationGas: est.preVerificationGas, signature: est.signature, maxFeePerGas: est.maxFeePerGas, maxPriorityFeePerGas: est.maxPriorityFeePerGas },
        sent: { verificationGasLimit: sent.verificationGasLimit, callGasLimit: sent.callGasLimit, preVerificationGas: sent.preVerificationGas, maxFeePerGas: sent.maxFeePerGas, maxPriorityFeePerGas: sent.maxPriorityFeePerGas, paymaster: sent.paymaster, paymasterVerificationGasLimit: sent.paymasterVerificationGasLimit },
      };
    };
    expect(shape(a.transport)).toEqual(shape(faucet));
    expect(fromRpc(faucet.sent[0] as Record<string, unknown>).nonce >> 64n).toBe(starterLaneKey('person-1'));
  });
});

describe('fees: the node gas price for both fields', () => {
  it('the chain reader the attestor paths use asks eth_gasPrice only', async () => {
    const asked: string[] = [];
    const client = createPublicClient({
      transport: custom({
        async request({ method }: { method: string }) {
          asked.push(method);
          if (method === 'eth_gasPrice') return toHex(GAS_PRICE);
          throw new Error(`unexpected ${method}`);
        },
      }),
    }) as PublicClient;
    expect(await viemSbtChain(client, { sbt: ATTESTOR, entryPoint: ENTRY_POINT }).fees()).toEqual({ maxFeePerGas: GAS_PRICE, maxPriorityFeePerGas: GAS_PRICE });
    expect(asked).toEqual(['eth_gasPrice']);
  });
});

/** A bundler + sponsor answering JSON-RPC over `fetch`, recording every request. */
function wire() {
  const seen: { url: string; method: string; headers: Record<string, string>; params: unknown[] }[] = [];
  let sent: Record<string, unknown> | undefined;
  const fetchImpl = (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
    const body = JSON.parse(String(init?.body)) as { id: number; method: string; params: unknown[] };
    seen.push({ url: String(input), method: body.method, headers: { ...(init?.headers as Record<string, string>) }, params: body.params });
    const sponsor = { paymaster: PAYMASTER, paymasterVerificationGasLimit: '0x1312d0', paymasterPostOpGasLimit: '0x0' };
    let result: unknown;
    if (body.method === 'pm_getPaymasterStubData') result = { ...sponsor, paymasterData: `0x${'00'.repeat(77)}` };
    else if (body.method === 'pm_getPaymasterData') result = { ...sponsor, paymasterData: `0x${'ab'.repeat(77)}` };
    else if (body.method === 'eth_estimateUserOperationGas') result = { callGasLimit: '0x30d40', verificationGasLimit: '0x927c0', preVerificationGas: '0x13880' };
    else if (body.method === 'eth_sendUserOperation') {
      sent = body.params[0] as Record<string, unknown>;
      result = hashOf(sent);
    } else if (body.method === 'eth_getUserOperationReceipt') result = { success: true, receipt: { transactionHash: `0x${'ab'.repeat(32)}` } };
    else return new Response('{}', { status: 404 });
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: body.id, result }), { status: 200, headers: { 'content-type': 'application/json' } });
  }) as typeof fetch;
  return { seen, fetchImpl, sent: () => sent };
}

describe('the transport of a service account', () => {
  const BUNDLER = 'https://bundler.example/rpc';
  const SPONSOR = 'https://sponsor.example/rpc';

  it('one root post on the wire: every bundler call carries the creation proof, the estimate has the shared shape', async () => {
    const { serviceOpTransport, CREATION_HEADER } = await import('../../src/sbt/sponsored-op.js');
    const w = wire();
    const REGISTRY = getAddress('0x000000000000000000000000000000000000a11e');
    const client = createPublicClient({
      transport: custom({
        async request({ method, params }: { method: string; params?: unknown[] }) {
          if (method === 'eth_chainId') return toHex(CHAIN_ID);
          if (method === 'eth_blockNumber') return '0x10';
          if (method === 'eth_gasPrice') return toHex(GAS_PRICE);
          if (method === 'eth_call') {
            // EntryPoint.getNonce answers 0; the registry simulation passes (commit returns nothing).
            const [tx] = (params ?? []) as [{ to: string }];
            return getAddress(tx.to) === ENTRY_POINT ? `0x${'00'.repeat(32)}` : '0x';
          }
          throw new Error(`unexpected ${method}`);
        },
      }),
    }) as PublicClient;
    const transport: UserOpTransport = serviceOpTransport({ bundlerUrl: BUNDLER, sponsorUrl: SPONSOR, entryPoint: ENTRY_POINT, chainId: CHAIN_ID, senderFactoryData: FACTORY_DATA, fetchImpl: w.fetchImpl });
    const port = userOpAttestorRegistry(
      { chainId: CHAIN_ID, entryPoint: ENTRY_POINT, attestor: ATTESTOR, attestorFactoryData: FACTORY_DATA, paymaster: PAYMASTER, signerIndex: 0, registry: REGISTRY, fromBlock: 0n, receiptPollMs: 1 },
      { client, transport, key: attestorKey() },
    );
    const out = await port.submit({ fn: 'commit', scope: 1, commitments: [`0x${'11'.repeat(48)}`], newRoot: `0x${'22'.repeat(48)}` });
    expect(out).toEqual({ kind: 'mined', txHash: `0x${'ab'.repeat(32)}` });

    const bundlerCalls = w.seen.filter((r) => r.url === BUNDLER);
    expect(bundlerCalls.map((r) => r.method)).toEqual(['eth_estimateUserOperationGas', 'eth_sendUserOperation', 'eth_getUserOperationReceipt']);
    for (const r of bundlerCalls) expect(r.headers[CREATION_HEADER], r.method).toBe(FACTORY_DATA);
    const sponsorCalls = w.seen.filter((r) => r.url === SPONSOR);
    expect(sponsorCalls.map((r) => r.method)).toEqual(['pm_getPaymasterStubData', 'pm_getPaymasterData']);
    for (const r of sponsorCalls) expect(r.params[3], r.method).toEqual({ pqAccount: { factoryData: FACTORY_DATA } });

    const est = fromRpc(bundlerCalls[0]?.params[0] as Record<string, unknown>);
    expect(est.verificationGasLimit).toBe(10_000_000n);
    expect(signatureBytes(est.signature).mldsa.every((b) => b !== 0)).toBe(true);
    const op = fromRpc(w.sent() as Record<string, unknown>);
    expect([op.maxFeePerGas, op.maxPriorityFeePerGas]).toEqual([GAS_PRICE, GAS_PRICE]);
    expect(op.paymasterVerificationGasLimit).toBe(1_250_000n);
    // 200,000 / 600,000 / 80,000 estimated; the stub was 77 zero bytes.
    expect([op.callGasLimit, op.verificationGasLimit, op.preVerificationGas]).toEqual([240_000n, 780_000n, ((80_000n + 77n * 12n) * 110n) / 100n]);
  });

  it('cannot be built without a creation proof', async () => {
    const { serviceOpTransport } = await import('../../src/sbt/sponsored-op.js');
    for (const bad of ['0x', '', '0xzz'] as Hex[]) {
      expect(() => serviceOpTransport({ bundlerUrl: BUNDLER, sponsorUrl: SPONSOR, entryPoint: ENTRY_POINT, chainId: CHAIN_ID, senderFactoryData: bad })).toThrow('creation proof');
    }
  });
});

describe('one builder, one transport constructor', () => {
  function sources(dir: string): { file: string; text: string }[] {
    return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
      const p = join(dir, e.name);
      if (e.isDirectory()) return sources(p);
      return e.name.endsWith('.ts') ? [{ file: p.slice(SRC.length + 1), text: readFileSync(p, 'utf8') }] : [];
    });
  }
  const all = sources(SRC);
  const filesWith = (needle: string) => all.filter((s) => s.text.includes(needle)).map((s) => s.file).sort();

  it('only the shared module asks the bundler for an estimate or sends a service operation', () => {
    expect(filesWith('transport.estimate(')).toEqual(['sbt/sponsored-op.ts']);
    expect(filesWith('transport.send(')).toEqual(['sbt/sponsored-op.ts']);
    expect(filesWith('transport.sponsorStub(')).toEqual(['sbt/sponsored-op.ts']);
  });

  it('only the shared module builds a bundler and sponsor transport; all three services use it', () => {
    expect(filesWith('rpcUserOpTransport(')).toEqual(['sbt/chain.ts', 'sbt/sponsored-op.ts']);
    expect(filesWith('serviceOpTransport(')).toEqual(['attestor/stark-routes.ts', 'faucet/starter-routes.ts', 'sbt/routes.ts', 'sbt/sponsored-op.ts']);
  });

  it('no zero filler signature and no second fee source remain', () => {
    expect(filesWith('dummyHybridSignature')).toEqual([]);
    for (const dir of ['sbt/', 'attestor/', 'faucet/']) {
      expect(all.filter((s) => s.file.startsWith(dir) && s.text.includes('estimateFeesPerGas')).map((s) => s.file)).toEqual([]);
    }
  });
});
