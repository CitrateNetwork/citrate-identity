/**
 * TEST ONLY: a throwaway local anvil (127.0.0.1) with the REAL TOK1B contracts
 * (test/fixtures/sbt/contracts.json, citrate-chain#566 @00aaad9b, provenance inside), a test
 * "bundler" that calls EntryPoint.handleOps from a per-run anvil key, and a test sponsor that
 * signs like citrate-bundler#16 (Rule 1: fixtures, never evidence of a deployed chain).
 *
 * anvil has no ML-DSA precompile, so 0x0123 is a BINDING ORACLE: it returns 1 only for an input
 * (pk || sig || ctx_len || ctx || msg) registered AFTER Node's FIPS 204 ML-DSA-65 verified that
 * exact signature. The precompile-present run is the devnet rehearsal.
 */
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { generateKeyPairSync, sign as nodeSign, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  concat,
  createPublicClient,
  createWalletClient,
  decodeAbiParameters,
  encodeDeployData,
  getAddress,
  hexToBytes,
  http,
  keccak256,
  pad,
  parseAbi,
  toHex,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

import { SIGNATURE_PARAMS } from '../../src/pq-account/account.js';
import { verifyMldsa65 } from '../../src/pq-recovery/crypto.js';
import type { SponsorFields, UserOpTransport } from '../../src/sbt/chain.js';
import { CTX_USEROP, initCode, paymasterAndData, type UserOp } from '../../src/sbt/userop.js';

const HERE = dirname(fileURLToPath(import.meta.url));
export const FIX = JSON.parse(readFileSync(join(HERE, '..', 'fixtures', 'sbt', 'contracts.json'), 'utf8')) as {
  contracts: Record<string, { bytecode: Hex }>;
};
export const HAVE_ANVIL = spawnSync('anvil', ['--version']).status === 0;

const ORACLE = getAddress('0x0000000000000000000000000000000000000123');
// keccak256(calldata) -> SLOAD -> return 32 bytes: returns 1 only for registered inputs.
const ORACLE_CODE = '0x365f5f37365f20545f5260205ff3' as Hex;
const SPONSOR_CTX = 'citrate-paymaster/v1';
const PACKED = '(address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature)';
export const EP_ABI = parseAbi([
  `function handleOps(${PACKED}[] ops, address beneficiary)`,
  `function getUserOpHash(${PACKED} op) view returns (bytes32)`,
  'event UserOperationEvent(bytes32 indexed userOpHash, address indexed sender, address indexed paymaster, uint256 nonce, bool success, uint256 actualGasCost, uint256 actualGasUsed)',
  'event UserOperationRevertReason(bytes32 indexed userOpHash, address indexed sender, uint256 nonce, bytes revertReason)',
]);
const PM_ABI = parseAbi([`function sponsorDigest(${PACKED} op) view returns (bytes32)`, 'function deposit() payable']);

export function packed(op: UserOp) {
  const g = (hi: bigint, lo: bigint) => pad(toHex((hi << 128n) | lo), { size: 32 });
  return {
    sender: op.sender,
    nonce: op.nonce,
    initCode: initCode(op),
    callData: op.callData,
    accountGasLimits: g(op.verificationGasLimit, op.callGasLimit),
    preVerificationGas: op.preVerificationGas,
    gasFees: g(op.maxPriorityFeePerGas, op.maxFeePerGas),
    paymasterAndData: paymasterAndData(op),
    signature: op.signature,
  };
}

export function fromRpc(o: Record<string, unknown>): UserOp {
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
    paymaster: o.paymaster as Address,
    paymasterVerificationGasLimit: b('paymasterVerificationGasLimit'),
    paymasterPostOpGasLimit: b('paymasterPostOpGasLimit'),
    paymasterData: o.paymasterData as Hex,
    signature: o.signature as Hex,
  };
}

async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
  const port = (s.address() as { port: number }).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

export interface AnvilAA {
  rpc: string;
  pub: PublicClient;
  deployer: Address;
  kill(): void;
  deploy(name: string, abi?: string[], args?: unknown[]): Promise<Address>;
  write(to: Address, abi: readonly unknown[], functionName: string, args?: unknown[], value?: bigint): Promise<unknown>;
  /** Deploys the block-0 paymaster with a fresh test sponsor key and returns a bundler + sponsor. */
  bundler(entryPoint: Address, gas: { callGasLimit: bigint }): Promise<{ transport: UserOpTransport; paymaster: Address; sent: Hex[]; gasUsed: Map<Hex, bigint> }>;
}

export async function startAnvil(chainId: number): Promise<AnvilAA> {
  const port = await freePort();
  const rpc = `http://127.0.0.1:${port}`;
  const proc: ChildProcess = spawn('anvil', ['--host', '127.0.0.1', '--port', String(port), '--chain-id', String(chainId), '--silent', '--code-size-limit', '50000'], { stdio: 'ignore' });
  const pub = createPublicClient({ transport: http(rpc), pollingInterval: 100 }) as PublicClient;
  const wallet = createWalletClient({ transport: http(rpc) });
  const DEPLOYER = privateKeyToAccount(generatePrivateKey());
  for (let i = 0; i < 100; i++) {
    try {
      await pub.getChainId();
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  await pub.request({ method: 'anvil_setCode' as never, params: [ORACLE, ORACLE_CODE] as never });
  await pub.request({ method: 'anvil_setBalance' as never, params: [DEPLOYER.address, toHex(10n ** 24n)] as never });

  const deploy = async (name: string, abi: string[] = [], args: unknown[] = []): Promise<Address> => {
    const data = abi.length
      ? encodeDeployData({ abi: parseAbi(abi as [string]), bytecode: FIX.contracts[name]!.bytecode, args } as never)
      : FIX.contracts[name]!.bytecode;
    const hash = await wallet.sendTransaction({ account: DEPLOYER, chain: null, data, gas: 16_000_000n } as never);
    const r = await pub.waitForTransactionReceipt({ hash });
    if (!r.contractAddress || r.status !== 'success') throw new Error(`deploy ${name} failed`);
    return getAddress(r.contractAddress);
  };
  const write = async (to: Address, abi: readonly unknown[], functionName: string, args: unknown[] = [], value = 0n) => {
    const hash = await wallet.writeContract({ account: DEPLOYER, chain: null, address: to, abi, functionName, args, value, gas: 15_000_000n } as never);
    const r = await pub.waitForTransactionReceipt({ hash });
    if (r.status !== 'success') throw new Error(`${functionName} reverted`);
    return r;
  };
  const registerOracle = async (pk: Hex, sig: Hex, ctx: string, msg: Hex) => {
    // Bind: register only what Node's FIPS 204 ML-DSA-65 verifies.
    if (!verifyMldsa65(hexToBytes(pk), hexToBytes(msg), hexToBytes(sig), ctx)) throw new Error('oracle: ML-DSA-65 signature does not verify');
    const c = toHex(new TextEncoder().encode(ctx));
    const input = concat([pk, sig, toHex((c.length - 2) / 2, { size: 1 }), c, msg]);
    await pub.request({ method: 'anvil_setStorageAt' as never, params: [ORACLE, keccak256(input), pad('0x01', { size: 32 })] as never });
  };

  return {
    rpc,
    pub,
    deployer: DEPLOYER.address,
    kill: () => proc.kill('SIGKILL'),
    deploy,
    write,
    async bundler(ep, gas) {
      const gen = generateKeyPairSync as unknown as (t: string) => { publicKey: KeyObject; privateKey: KeyObject };
      const sp = gen('ml-dsa-65');
      const spPk = toHex(Buffer.from((sp.publicKey.export({ format: 'jwk' }) as { pub: string }).pub, 'base64url'));
      const pm = await deploy('Tok1bVerifyingPaymaster', ['constructor(address, address, address, bytes32, uint256)'], [
        ep,
        getAddress('0x0000000000000000000000000000000000000a11'),
        getAddress('0x000000000000000000000000000000000000060f'),
        keccak256(spPk),
        10n ** 19n,
      ]);
      await write(pm, PM_ABI, 'deposit', [], 10n ** 20n);
      const window = () => {
        const t = BigInt(Math.floor(Date.now() / 1000));
        return concat([pad(toHex(t + 600n), { size: 6 }), pad(toHex(t - 60n), { size: 6 })]);
      };
      const sponsorSign = async (o: Record<string, unknown>): Promise<SponsorFields> => {
        const op = fromRpc({ ...o, paymaster: pm, paymasterVerificationGasLimit: '0x30d40', paymasterPostOpGasLimit: '0x0', paymasterData: window() });
        const head = paymasterAndData(op).slice(0, 2 + 64 * 2);
        const digest = (await pub.readContract({ address: pm, abi: PM_ABI, functionName: 'sponsorDigest', args: [{ ...packed(op), paymasterAndData: head as Hex }] })) as Hex;
        const sig = toHex(nodeSign(null, hexToBytes(digest), { key: sp.privateKey, context: Buffer.from(SPONSOR_CTX) } as never));
        await registerOracle(spPk, sig, SPONSOR_CTX, digest);
        return { paymaster: pm, paymasterData: concat([window(), spPk, sig]), paymasterVerificationGasLimit: 200_000n, paymasterPostOpGasLimit: 0n };
      };
      const sent: Hex[] = [];
      const gasUsed = new Map<Hex, bigint>();
      const transport: UserOpTransport = {
        sponsorStub: async () => ({ paymaster: pm, paymasterData: concat([window(), spPk, toHex(new Uint8Array(3309))]), paymasterVerificationGasLimit: 200_000n, paymasterPostOpGasLimit: 0n }),
        sponsorSign: async (o) => sponsorSign(o),
        estimate: async () => ({ callGasLimit: gas.callGasLimit, verificationGasLimit: 600_000n, preVerificationGas: 80_000n }),
        async send(o) {
          const op = fromRpc(o);
          const h = (await pub.readContract({ address: ep, abi: EP_ABI, functionName: 'getUserOpHash', args: [packed(op)] })) as Hex;
          const [pq] = decodeAbiParameters(SIGNATURE_PARAMS, op.signature);
          await registerOracle(pq[0]!.pk, pq[0]!.sig, CTX_USEROP, h);
          await write(ep, EP_ABI, 'handleOps', [[packed(op)], DEPLOYER.address]);
          sent.push(h);
          return h;
        },
        async receipt(h) {
          const logs = await pub.getContractEvents({ address: ep, abi: EP_ABI, eventName: 'UserOperationEvent', args: { userOpHash: h }, fromBlock: 0n });
          const l = logs[0] as unknown as { args: { success: boolean; actualGasUsed: bigint }; transactionHash: Hex } | undefined;
          if (l) gasUsed.set(h, l.args.actualGasUsed);
          return l ? { success: l.args.success, txHash: l.transactionHash } : null;
        },
      };
      return { transport, paymaster: pm, sent, gasUsed };
    },
  };
}
