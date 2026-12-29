/**
 * Chain and bundler access for the attestor-path SBT mint.
 *
 * Data sources (Rule 7): MemberSBTv2 + AttestorRegistry + the EntryPoint on the TOK1B chain
 * (eth_call through CITRATE_PQ_ACCOUNT_RPC_URL); the bundler's ERC-4337 JSON-RPC
 * (eth_estimateUserOperationGas, eth_sendUserOperation, eth_getUserOperationReceipt); and the
 * paymaster sponsorship service's ERC-7677 JSON-RPC (citrate-bundler#16 sponsor/:
 * pm_getPaymasterStubData, pm_getPaymasterData).
 */
import {
  decodeEventLog,
  getAddress,
  isAddress,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';

import { pqFetch } from '../pq-tls.js';
import type { AttestorAccountView } from './attestor-key.js';

export const SBT_READ_ABI = [
  { type: 'function', name: 'membershipMode', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint8' }] },
  { type: 'function', name: 'isSealed', stateMutability: 'view', inputs: [], outputs: [{ type: 'bool' }] },
  { type: 'function', name: 'registry', stateMutability: 'view', inputs: [], outputs: [{ type: 'address' }] },
  { type: 'function', name: 'tokenOfNullifier', stateMutability: 'view', inputs: [{ type: 'bytes' }], outputs: [{ type: 'uint256' }] },
  { type: 'function', name: 'ownerOf', stateMutability: 'view', inputs: [{ type: 'uint256' }], outputs: [{ type: 'address' }] },
  { type: 'function', name: 'balanceOf', stateMutability: 'view', inputs: [{ type: 'address' }], outputs: [{ type: 'uint256' }] },
  {
    type: 'event',
    name: 'Minted',
    inputs: [
      { name: 'tokenId', type: 'uint256', indexed: true },
      { name: 'to', type: 'address', indexed: true },
      { name: 'attestor', type: 'address', indexed: true },
      { name: 'nullifier', type: 'bytes', indexed: false },
    ],
  },
] as const;

const REGISTRY_ABI = [
  { type: 'function', name: 'hasScope', stateMutability: 'view', inputs: [{ type: 'address' }, { type: 'uint8' }], outputs: [{ type: 'bool' }] },
] as const;

const ENTRY_POINT_ABI = [
  {
    type: 'function',
    name: 'getNonce',
    stateMutability: 'view',
    inputs: [{ type: 'address' }, { type: 'uint192' }],
    outputs: [{ type: 'uint256' }],
  },
] as const;

const ACCOUNT_ABI = [
  { type: 'function', name: 'signers', stateMutability: 'view', inputs: [], outputs: [{ type: 'bytes32[]' }] },
  { type: 'function', name: 'signerCosigners', stateMutability: 'view', inputs: [], outputs: [{ type: 'address[]' }] },
  { type: 'function', name: 'threshold', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint8' }] },
  { type: 'function', name: 'mode', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint8' }] },
] as const;

/** MemberSBTv2.MODE_STARK: anonymous STARK proofs through 0x0131 (`../attestor/stark-routes.ts`). */
export const MODE_STARK = 1;
/** MemberSBTv2.MODE_ATTESTOR. */
export const MODE_ATTESTOR = 2;
/** AttestorRegistry.SCOPE_KYC_INDIVIDUAL. */
export const SCOPE_KYC_INDIVIDUAL = 1;

/**
 * The fee fields of every sponsored operation identity sends: the node's gas price for both, as
 * the member app does (citrate-core `pq_member_account`). One source, so the sponsor's fee
 * ceiling for a service account is compared with one predictable number.
 */
export async function networkFees(client: { getGasPrice(): Promise<bigint> }): Promise<{ maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }> {
  const p = await client.getGasPrice();
  return { maxFeePerGas: p, maxPriorityFeePerGas: p };
}

export interface SbtChain {
  membershipMode(): Promise<number>;
  isSealed(): Promise<boolean>;
  attestorHasScope(attestor: Address): Promise<boolean>;
  tokenOfNullifier(nullifier: Hex): Promise<bigint>;
  ownerOf(tokenId: bigint): Promise<Address>;
  balanceOf(account: Address): Promise<bigint>;
  getNonce(sender: Address, key: bigint): Promise<bigint>;
  fees(): Promise<{ maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }>;
  attestorAccount(account: Address): Promise<AttestorAccountView>;
  /** The token id minted to `to` in a transaction's logs, or null. */
  mintedTokenIn(txHash: Hex, to: Address): Promise<bigint | null>;
}

export function viemSbtChain(client: PublicClient, addrs: { sbt: Address; entryPoint: Address }): SbtChain {
  const sbt = getAddress(addrs.sbt);
  const ep = getAddress(addrs.entryPoint);
  const read = <T>(functionName: string, args: readonly unknown[] = []): Promise<T> =>
    client.readContract({ address: sbt, abi: SBT_READ_ABI, functionName, args } as never) as Promise<T>;
  let registry: Address | undefined;
  return {
    membershipMode: async () => Number(await read<number>('membershipMode')),
    isSealed: () => read<boolean>('isSealed'),
    async attestorHasScope(attestor) {
      registry ??= getAddress(await read<Address>('registry'));
      return client.readContract({ address: registry, abi: REGISTRY_ABI, functionName: 'hasScope', args: [attestor, SCOPE_KYC_INDIVIDUAL] });
    },
    tokenOfNullifier: (n) => read<bigint>('tokenOfNullifier', [n]),
    ownerOf: async (id) => getAddress(await read<Address>('ownerOf', [id])),
    balanceOf: (a) => read<bigint>('balanceOf', [a]),
    getNonce: (sender, key) => client.readContract({ address: ep, abi: ENTRY_POINT_ABI, functionName: 'getNonce', args: [sender, key] }),
    fees: () => networkFees(client),
    async attestorAccount(account) {
      const r = (fn: 'signers' | 'signerCosigners' | 'threshold' | 'mode') =>
        client.readContract({ address: account, abi: ACCOUNT_ABI, functionName: fn } as never);
      const [signers, signerCosigners, threshold, mode] = await Promise.all([r('signers'), r('signerCosigners'), r('threshold'), r('mode')]);
      return {
        signers: signers as Hex[],
        signerCosigners: (signerCosigners as Address[]).map((a) => getAddress(a)),
        threshold: Number(threshold),
        mode: Number(mode),
      };
    },
    async mintedTokenIn(txHash, to) {
      const rcpt = await client.getTransactionReceipt({ hash: txHash });
      for (const log of rcpt.logs) {
        if (getAddress(log.address) !== sbt) continue;
        try {
          const ev = decodeEventLog({ abi: SBT_READ_ABI, data: log.data, topics: log.topics });
          if (ev.eventName === 'Minted' && getAddress(ev.args.to) === getAddress(to)) return ev.args.tokenId;
        } catch {
          /* another event */
        }
      }
      return null;
    },
  };
}

// ── JSON-RPC (bundler + sponsor) ────────────────────────────────────────────

export class RpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
    /** The `data` member of a JSON-RPC error answer, when the peer sent one. */
    readonly data?: unknown,
  ) {
    super(message);
    this.name = 'RpcError';
  }
}

/** HTTPS required, except loopback (tests and a co-located bundler). */
export function checkRpcUrl(url: string, what: string): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new Error(`${what} is not a URL`);
  }
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) throw new Error(`${what} must be https (http only on loopback)`);
  if (u.username || u.password) throw new Error(`${what} must not carry credentials`);
  return u.toString();
}

export type JsonRpc = (method: string, params: unknown[]) => Promise<unknown>;

export function jsonRpc(url: string, opts: { timeoutMs?: number; fetchImpl?: typeof fetch } = {}): JsonRpc {
  // Bundler and sponsor JSON-RPC: https must negotiate the hybrid TLS group (pq-tls.ts).
  const f = opts.fetchImpl ?? pqFetch;
  let id = 0;
  return async (method, params) => {
    const res = await f(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
      signal: AbortSignal.timeout(opts.timeoutMs ?? 15_000),
    });
    if (!res.ok) throw new RpcError(-32000, `${method}: HTTP ${res.status}`);
    const body = (await res.json()) as { result?: unknown; error?: { code?: number; message?: string; data?: unknown } };
    if (body.error) {
      throw new RpcError(Number(body.error.code ?? -32000), `${method}: ${String(body.error.message ?? 'error').slice(0, 200)}`, body.error.data);
    }
    return body.result;
  };
}

export interface SponsorFields {
  paymaster: Address;
  paymasterData: Hex;
  paymasterVerificationGasLimit: bigint;
  paymasterPostOpGasLimit: bigint;
}

export interface GasEstimate {
  callGasLimit: bigint;
  verificationGasLimit: bigint;
  preVerificationGas: bigint;
  paymasterVerificationGasLimit?: bigint;
  paymasterPostOpGasLimit?: bigint;
}

export interface UserOpReceipt {
  success: boolean;
  txHash: Hex;
}

/** The bundler and the ERC-7677 sponsor, as the mint service sees them. */
export interface UserOpTransport {
  sponsorStub(op: Record<string, unknown>, context: unknown): Promise<SponsorFields>;
  sponsorSign(op: Record<string, unknown>, context: unknown): Promise<SponsorFields>;
  estimate(op: Record<string, unknown>): Promise<GasEstimate>;
  send(op: Record<string, unknown>): Promise<Hex>;
  receipt(opHash: Hex): Promise<UserOpReceipt | null>;
}

/**
 * The JSON-RPC error code of a receipt read the bundler answers without a receipt. Its message
 * starts with one word: `bundle_refused`, `op_dropped` or `op_unknown`.
 */
export const RECEIPT_NO_RECEIPT_CODE = -32004;

/**
 * What one receipt read says about an operation. Only `included` is an outcome; none of the
 * others is a failure or a success of the operation.
 *   included   the operation executed: its outcome and transaction
 *   waiting    no answer yet (null): with the bundler, or mined and not visible yet
 *   held       `bundle_refused`: a send was refused and the bundler still holds the operation
 *   dropped    `op_dropped`: the operation left the bundler, which will not send it again
 *   no_record  `op_unknown`, or a word this service does not know: the bundler has no record of
 *              the hash (its record does not outlive a restart). The operation may still have
 *              executed, or may never execute; the chain decides.
 */
export type ReceiptReading =
  | { kind: 'included'; success: boolean; txHash: Hex }
  | { kind: 'waiting' }
  | { kind: 'held' }
  | { kind: 'dropped' }
  | { kind: 'no_record' };

const NO_RECEIPT_WORD = /^(?:eth_getUserOperationReceipt: )?(bundle_refused|op_dropped|op_unknown)(?![0-9A-Za-z_])/;

/**
 * Reads the receipt of one operation, with one meaning for each answer (every caller that acts
 * on a receipt reads it here). The first word of a no-receipt answer decides; without a known
 * word the answer's `data` does; with neither it is `no_record`. Any other error is thrown as it
 * came: a failed read is never an answer.
 */
export async function readReceipt(transport: Pick<UserOpTransport, 'receipt'>, opHash: Hex): Promise<ReceiptReading> {
  let rc: UserOpReceipt | null;
  try {
    rc = await transport.receipt(opHash);
  } catch (e) {
    if (!(e instanceof RpcError) || e.code !== RECEIPT_NO_RECEIPT_CODE) throw e;
    const word = NO_RECEIPT_WORD.exec(e.message)?.[1];
    if (word === 'bundle_refused') return { kind: 'held' };
    if (word === 'op_dropped') return { kind: 'dropped' };
    if (word === undefined && typeof e.data === 'object' && e.data !== null) {
      const d = e.data as { dropped?: unknown; known?: unknown };
      if (d.dropped === true && d.known === true) return { kind: 'dropped' };
    }
    return { kind: 'no_record' };
  }
  return rc ? { kind: 'included', success: rc.success, txHash: rc.txHash } : { kind: 'waiting' };
}

const big = (x: unknown, what: string): bigint => {
  if (typeof x !== 'string' || !/^0x[0-9a-fA-F]{1,64}$/.test(x)) throw new RpcError(-32000, `${what} is not a quantity`);
  return BigInt(x);
};

function sponsorFields(r: unknown): SponsorFields {
  const o = (r ?? {}) as Record<string, unknown>;
  if (typeof o.paymaster !== 'string' || !isAddress(o.paymaster)) throw new RpcError(-32000, 'sponsor returned no paymaster');
  if (typeof o.paymasterData !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(o.paymasterData)) {
    throw new RpcError(-32000, 'sponsor returned no paymasterData');
  }
  return {
    paymaster: getAddress(o.paymaster),
    paymasterData: o.paymasterData as Hex,
    paymasterVerificationGasLimit: big(o.paymasterVerificationGasLimit, 'paymasterVerificationGasLimit'),
    paymasterPostOpGasLimit: big(o.paymasterPostOpGasLimit, 'paymasterPostOpGasLimit'),
  };
}

export function rpcUserOpTransport(args: {
  bundler: JsonRpc;
  sponsor: JsonRpc;
  entryPoint: Address;
  chainId: number;
}): UserOpTransport {
  const ep = getAddress(args.entryPoint);
  const cid = `0x${args.chainId.toString(16)}`;
  return {
    sponsorStub: async (op, ctx) => sponsorFields(await args.sponsor('pm_getPaymasterStubData', [op, ep, cid, ctx])),
    sponsorSign: async (op, ctx) => sponsorFields(await args.sponsor('pm_getPaymasterData', [op, ep, cid, ctx])),
    async estimate(op) {
      const r = (await args.bundler('eth_estimateUserOperationGas', [op, ep])) as Record<string, unknown>;
      return {
        callGasLimit: big(r?.callGasLimit, 'callGasLimit'),
        verificationGasLimit: big(r?.verificationGasLimit, 'verificationGasLimit'),
        preVerificationGas: big(r?.preVerificationGas, 'preVerificationGas'),
        ...(r?.paymasterVerificationGasLimit !== undefined
          ? { paymasterVerificationGasLimit: big(r.paymasterVerificationGasLimit, 'paymasterVerificationGasLimit') }
          : {}),
        ...(r?.paymasterPostOpGasLimit !== undefined
          ? { paymasterPostOpGasLimit: big(r.paymasterPostOpGasLimit, 'paymasterPostOpGasLimit') }
          : {}),
      };
    },
    async send(op) {
      const h = await args.bundler('eth_sendUserOperation', [op, ep]);
      if (typeof h !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(h)) throw new RpcError(-32000, 'bundler returned no UserOp hash');
      return h as Hex;
    },
    async receipt(opHash) {
      const r = (await args.bundler('eth_getUserOperationReceipt', [opHash])) as Record<string, unknown> | null;
      if (!r) return null;
      const tx = (r.receipt as Record<string, unknown> | undefined)?.transactionHash;
      if (typeof tx !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(tx)) throw new RpcError(-32000, 'receipt without a transaction hash');
      return { success: r.success === true, txHash: tx as Hex };
    },
  };
}
