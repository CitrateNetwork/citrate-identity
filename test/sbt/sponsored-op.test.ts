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
import { RpcError, viemSbtChain, type UserOpTransport } from '../../src/sbt/chain.js';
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

describe('building and sending are two steps', () => {
  const config = { chainId: CHAIN_ID, entryPoint: ENTRY_POINT, sender: ATTESTOR, senderFactoryData: FACTORY_DATA, paymaster: PAYMASTER, signerIndex: 0 };

  it('the build step sponsors and signs but sends nothing; the send step hands over exactly what was built', async () => {
    const { buildServiceOp, submitServiceOp } = await import('../../src/sbt/sponsored-op.js');
    const w = attestorWorld();
    const built = await buildServiceOp({ config, chain: w.deps.chain, transport: w.transport, key: w.key }, REGISTRY_NONCE_KEY << 64n, CALL);
    expect(w.transport.stubs).toHaveLength(1);
    expect(w.transport.signs).toHaveLength(1);
    expect(w.transport.sent).toHaveLength(0);
    expect(built.hash).toBe(hashOf(built.op));
    // A caller can record built.hash here, before the bundler sees the operation.
    await submitServiceOp(w.transport, built);
    expect(w.transport.sent).toEqual([built.op]);
  });

  it('the send step refuses a bundler that reports another hash', async () => {
    const { buildServiceOp, submitServiceOp } = await import('../../src/sbt/sponsored-op.js');
    const w = attestorWorld();
    const built = await buildServiceOp({ config, chain: w.deps.chain, transport: w.transport, key: w.key }, 0n, CALL);
    w.transport.wrongHash = true;
    await expect(submitServiceOp(w.transport, built)).rejects.toThrow('another UserOp hash');
  });

  it('the sponsor saying "not yet" on either sponsor call is SponsorBusy for every sender, and nothing is signed or sent', async () => {
    const { SponsorBusy } = await import('../../src/sbt/sponsored-op.js');
    const faucetSide = await import('../../src/faucet/starter-op.js');
    expect(faucetSide.SponsorBusy).toBe(SponsorBusy);
    for (const failing of ['sponsorStub', 'sponsorSign'] as const) {
      const w = attestorWorld();
      let signed = 0;
      const counting = new Proxy(w.key, {
        get(t, p, r) {
          if (p === 'signMldsa' || p === 'signEip191') signed++;
          return Reflect.get(t, p, r);
        },
      });
      w.transport[failing] = async () => {
        throw new RpcError(-32005, 'limited', { retryAfterSec: 90 });
      };
      const err = await sendAttestorOp({ ...w.deps, key: counting }, CALL, REGISTRY_NONCE_KEY).catch((e: unknown) => e);
      expect(err, failing).toBeInstanceOf(SponsorBusy);
      expect((err as InstanceType<typeof SponsorBusy>).retryAfterMs).toBe(90_000);
      expect(signed, failing).toBe(0);
      expect(w.transport.sent).toHaveLength(0);
    }
    // Any other sponsor error passes through as it is.
    const w = attestorWorld();
    w.transport.sponsorStub = async () => {
      throw new RpcError(-32000, 'refused');
    };
    await expect(sendAttestorOp(w.deps, CALL, REGISTRY_NONCE_KEY)).rejects.toBeInstanceOf(RpcError);
  });
});

describe('what the sponsor is asked to price first', () => {
  it('the stub request declares the estimate verification limit and no other account gas, at the node gas price', async () => {
    const { ESTIMATE_VERIFICATION_GAS } = await import('../../src/sbt/sponsored-op.js');
    const w = attestorWorld();
    await sendAttestorOp(w.deps, CALL, REGISTRY_NONCE_KEY);
    const stub = fromRpc(w.transport.stubs[0]?.op as Record<string, unknown>);
    expect(stub.verificationGasLimit).toBe(ESTIMATE_VERIFICATION_GAS);
    expect([stub.callGasLimit, stub.preVerificationGas]).toEqual([0n, 0n]);
    expect(stub.maxFeePerGas).toBe(GAS_PRICE);
  });

  it('DEPLOY.md states the cost floor with the same figure the code declares', async () => {
    const { ESTIMATE_VERIFICATION_GAS } = await import('../../src/sbt/sponsored-op.js');
    const doc = readFileSync(fileURLToPath(new URL('../../DEPLOY.md', import.meta.url)), 'utf8');
    const row = doc.split('\n').find((l) => l.startsWith('| `SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI`')) ?? '';
    expect(row).toContain(`(${ESTIMATE_VERIFICATION_GAS.toLocaleString('en-US')} + \`SPONSOR_PM_VERIFICATION_GAS\` + \`SPONSOR_PM_POSTOP_GAS\`)`);
    expect(row).toContain('`eth_gasPrice`');
    const general = doc.split('\n').find((l) => l.startsWith('| `SPONSOR_MAX_COST_PER_OP_WEI`')) ?? '';
    expect(general).toContain('same floor');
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

  /** Whole-word occurrences, so a renamed receiver or a destructured member is still seen. */
  const filesNaming = (identifier: string) =>
    all
      .filter((s) => s.text.split(/[^A-Za-z0-9_$]+/).includes(identifier))
      .map((s) => s.file)
      .sort();

  it('only the shared module talks to the sponsor, hashes and signs a service operation', () => {
    // No operation can be built without these; each is named in its defining module and
    // in the shared builder, nowhere else (whatever the receiver is called).
    expect(filesNaming('sponsorStub')).toEqual(['sbt/chain.ts', 'sbt/sponsored-op.ts']);
    expect(filesNaming('sponsorSign')).toEqual(['sbt/chain.ts', 'sbt/sponsored-op.ts']);
    expect(filesNaming('signAttestorUserOp')).toEqual(['sbt/attestor-key.ts', 'sbt/sponsored-op.ts']);
    expect(filesWith('userOpHash(')).toEqual(['sbt/sponsored-op.ts', 'sbt/userop.ts']);
    expect(filesNaming('encodeHybridSignature')).toEqual(['sbt/sponsored-op.ts', 'sbt/userop.ts']);
  });

  it('no other module that holds a transport estimates or sends on it, by call or by destructuring', () => {
    const holders = all.filter((s) => s.text.includes('UserOpTransport') && s.file !== 'sbt/chain.ts' && s.file !== 'sbt/sponsored-op.ts');
    expect(holders.map((s) => s.file).sort()).toEqual(['attestor/registry-userop.ts', 'faucet/starter-claim.ts', 'faucet/starter-op.ts', 'sbt/attestor-mint.ts', 'sbt/attestor-op.ts']);
    for (const s of holders) {
      for (const needle of ['.estimate(', '.send(', "['send']", "['estimate']"]) {
        expect(s.text.includes(needle), `${s.file}: ${needle}`).toBe(false);
      }
      // A destructured member: the bare word `send` or `estimate` between braces or commas.
      const dense = s.text.split(/\s+/).join('');
      for (const member of ['send', 'estimate']) {
        for (const form of [`{${member}}`, `{${member},`, `,${member}}`, `,${member},`, `{${member}:`, `,${member}:`]) {
          expect(dense.includes(form), `${s.file}: ${form}`).toBe(false);
        }
      }
    }
  });

  it('the faucet builds and sends through the shared steps', () => {
    const starter = all.find((s) => s.file === 'faucet/starter-op.ts')?.text ?? '';
    expect(starter).toContain('buildServiceOp(');
    expect(starter).toContain('submitServiceOp(');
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

/**
 * MEMBER-TOKEN-064 E-7: the margins fit the sponsor's per-op cap. The vectors are citrate-core's
 * `clamp_to_op_cap` tests (pq_member_account_tests.rs), so the two builders cannot drift.
 */
describe('margins within the sponsor per-op cap (citrate-core clamp_to_op_cap)', () => {
  const PM = 200_000n;
  const clamp = async (verification: bigint, call: bigint, preVerification: bigint, paymasterGas: bigint, callDataGas: bigint) => {
    const { clampToOpCap } = await import('../../src/sbt/sponsored-op.js');
    const r = clampToOpCap({ verification, call, preVerification, paymasterGas, callDataGas });
    return [r.verificationGasLimit, r.callGasLimit, r.preVerificationGas];
  };

  it('the cap is 28,000,000 and the intrinsic calldata gas is 21,000 + 4 per zero + 16 per other byte', async () => {
    const { MAX_OP_GAS, intrinsicGas } = await import('../../src/sbt/sponsored-op.js');
    expect(MAX_OP_GAS).toBe(28_000_000n);
    expect(intrinsicGas('0x000100ff')).toBe(21_000n + 4n + 16n + 4n + 16n);
  });

  it('estimates under the cap keep their full margins (the limits a small op always had)', async () => {
    expect(await clamp(2_000_000n, 7_000_000n, 10_200_000n, PM, 0n)).toEqual([2_600_000n, 8_400_000n, 11_220_000n]);
    expect(await clamp(1_000n, 10_000n, 100n, 0n, 0n)).toEqual([1_300n, 12_000n, 110n]);
    expect(await clamp(1_000_000n, 100_000n, 60_000n, PM, 22_000n)).toEqual([1_300_000n, 120_000n, 66_000n]);
  });

  it('a mint-sized estimate is clamped to the whole cap, never below the estimate', async () => {
    const [v, c, p] = await clamp(2_500_000n, 10_500_000n, 11_000_000n, PM, 0n);
    expect([v, c, p]).toEqual([3_100_000n, 12_600_000n, 12_100_000n]);
    expect(v! + c! + p! + PM).toBe(28_000_000n);
  });

  it('verification keeps its 100,000 headroom first; exactly at the cap is sendable, one gas more is refused', async () => {
    const { OpOverGasCap } = await import('../../src/sbt/sponsored-op.js');
    expect(await clamp(2_000_000n, 12_850_000n, 12_800_000n, PM, 0n)).toEqual([2_100_000n, 12_850_000n, 12_850_000n]);
    expect(await clamp(2_000_000n, 12_900_000n, 12_800_000n, PM, 0n)).toEqual([2_100_000n, 12_900_000n, 12_800_000n]);
    await expect(clamp(2_000_000n, 12_900_001n, 12_800_000n, PM, 0n)).rejects.toBeInstanceOf(OpOverGasCap);
    await expect(clamp(3_000_000n, 13_000_000n, 11_500_000n, 600_000n, 0n)).rejects.toThrow(/28200000/);
  });

  it('the call declares its figure less the calldata cost that pre-verification already pays', async () => {
    const [v, c, p] = await clamp(3_000_000n, 13_000_000n, 11_500_000n, 600_000n, 9_000_000n);
    expect([v, c, p]).toEqual([3_100_000n, 11_650_000n, 12_650_000n]);
  });

  it("E-7 (E2E-PROOF-064): the relayed mint's estimate, 52.4M with bare margins, now fits the cap", async () => {
    // The run's bundler figures: call 29,795,730; pre-verification 10,275,112; verification
    // 3,158,695; paymaster 1,250,000. The call figure holds the proof's calldata cost
    // (about 17.6M here, as Core's own mint of the same proof showed: call 12,056,410).
    const est = { v: 3_158_695n, c: 29_795_730n, p: 10_275_112n, pm: 1_250_000n, cd: 17_700_000n };
    const [v, c, p] = await clamp(est.v, est.c, est.p, est.pm, est.cd);
    expect(v! + c! + p! + est.pm).toBeLessThanOrEqual(28_000_000n);
    expect(c).toBeGreaterThanOrEqual(est.c - est.cd);
    expect(p).toBeGreaterThanOrEqual(est.p);
    expect(v).toBeGreaterThanOrEqual(est.v + 100_000n);
  });

  it('citrate-identity#135: paymaster gas takes max(stub, bundler estimate) and still refuses above MAX_OP_GAS', async () => {
    const { mergePaymasterGas, clampToOpCap, OpOverGasCap } = await import('../../src/sbt/sponsored-op.js');
    const { rpcUserOpTransport } = await import('../../src/sbt/chain.js');

    const stub = { paymasterVerificationGasLimit: 200_000n, paymasterPostOpGasLimit: 50_000n };
    // Higher bundler estimate wins for each field.
    expect(mergePaymasterGas(stub, { paymasterVerificationGasLimit: 1_250_000n, paymasterPostOpGasLimit: 80_000n })).toEqual({
      paymasterVerificationGasLimit: 1_250_000n,
      paymasterPostOpGasLimit: 80_000n,
    });
    // Lower or absent bundler estimate keeps the stub.
    expect(mergePaymasterGas(stub, { paymasterVerificationGasLimit: 100_000n, paymasterPostOpGasLimit: 10_000n })).toEqual(stub);
    expect(mergePaymasterGas(stub, {})).toEqual(stub);

    // Merged higher paymaster gas is enforced against MAX_OP_GAS before signing.
    const merged = mergePaymasterGas(stub, { paymasterVerificationGasLimit: 1_500_000n });
    expect(() =>
      clampToOpCap({
        verification: 2_000_000n,
        call: 12_000_000n,
        preVerification: 12_500_000n,
        paymasterGas: merged.paymasterVerificationGasLimit + merged.paymasterPostOpGasLimit,
        callDataGas: 0n,
      }),
    ).toThrow(OpOverGasCap);

    // rpcUserOpTransport parses optional paymaster gas fields from eth_estimateUserOperationGas.
    const transport = rpcUserOpTransport({
      bundler: async () => ({
        callGasLimit: '0x1000',
        verificationGasLimit: '0x2000',
        preVerificationGas: '0x3000',
        paymasterVerificationGasLimit: '0x1312d0',
        paymasterPostOpGasLimit: '0xc350',
      }),
      sponsor: async () => ({}),
      entryPoint: ENTRY_POINT,
      chainId: CHAIN_ID,
    });
    expect(await transport.estimate({})).toEqual({
      callGasLimit: 0x1000n,
      verificationGasLimit: 0x2000n,
      preVerificationGas: 0x3000n,
      paymasterVerificationGasLimit: 1_250_000n,
      paymasterPostOpGasLimit: 50_000n,
    });
  });
});
