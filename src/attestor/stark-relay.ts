/**
 * MEMBER-TOKEN-064 (Core 0.6.4; owner 2026-12-20: the member token is made with no member action
 * once ID verification completes). The member's app proves membership on the device (the secret
 * never leaves it) and hands identity the finished MemberSBTv2 call; identity's attestor account
 * sends it as a sponsored UserOp. Both calls are permissionless on chain and bind their own
 * subject, so relaying them moves no authority:
 *
 *   mint(to, (root, nullifier, proof), attestor)   the proof's message is mintMessage(sbt, to)
 *   reprove(tokenId, (root, nullifier, proof))     the message binds (sbt, tokenId, nonce)
 *
 * The relay still refuses everything it should not pay for:
 *  - the caller passes the KYC person gate (`../sbt/eligibility.ts`, the same gate as the
 *    commitment registration; one source, Rule 9), and holds a paid core-membership order
 *    (`../sbt/paid-membership.ts`): for a mint (owner 2026-12-20) and for a re-proof (owner
 *    2026-12-20, option 1(a): a cancelled or expired member's token lapses and re-proves on the
 *    same leaf once they pay again);
 *  - the caller has a PQAccount binding (`/aa/pq-account`, signed by that account) and the call
 *    names THAT account: a mint's `to`, or the current holder of a re-proved token. So the token
 *    is always on the account the issuer and the bond look up;
 *  - a mint names this service's attestor (the bound attestor of the tree it proved against);
 *  - the calldata re-encodes to itself (no lenient decode), and an eth_call from the attestor
 *    account succeeds before anything is signed (a revert is never sponsored).
 *
 *   POST /membership/stark/relay  body {"kind": "mint" | "reprove", "calldata": "0x..."}
 *     200 { kind, account, userOpHash }
 *     400 invalid_request | invalid_calldata; 401; 403 client_not_permitted | <KYC gate code> |
 *     membership_not_paid; 503 payment_status_unavailable;
 *     409 account_not_bound | wrong_recipient | wrong_attestor | not_holder;
 *     413 body_too_large; 422 would_revert; 429 too_many_requests;
 *     503 stark_attestor_starting | stark_attestor_unconfigured; 502 chain_or_bundler_unavailable
 *
 * Data sources (Rule 7): the KYC case store and dedup index (gate), the PQAccount binding store
 * (`pq_account_bindings`), MemberSBTv2 `ownerOf` and an `eth_call` of the exact call from the
 * attestor account (the chain RPC), the sponsor and bundler (`sponsored-op.ts`).
 *
 * Audit: one row per relayed op with hashes only (keccak of the account, the op hash, the kind).
 */
import {
  ContractFunctionRevertedError,
  ExecutionRevertedError,
  HttpRequestError,
  RawContractError,
  TimeoutError,
  decodeFunctionData,
  encodeFunctionData,
  getAddress,
  isAddressEqual,
  isHex,
  keccak256,
  toHex,
  type Address,
  type Hex,
} from 'viem';

import { checkKycPerson, type KycPersonDeps, type KycPersonRefusal } from '../sbt/eligibility.js';
import { NOT_PAID, paidRefusal, type PaidMembershipClient } from '../sbt/paid-membership.js';

export const STARK_RELAY_PATH = '/membership/stark/relay';
/** A proof is about 568 KB; as hex in JSON about 1.2 MB. 2 MiB leaves room and no more. */
export const STARK_RELAY_BODY_MAX_BYTES = 2 * 1024 * 1024;
/** One mint, then a re-proof a month: a handful an hour is ample, and caps a misbehaving client. */
export const RELAY_REQUESTS_PER_USER_PER_HOUR = 4;

const PROOF_TUPLE = {
  name: 'p',
  type: 'tuple',
  components: [
    { name: 'root', type: 'bytes' },
    { name: 'nullifier', type: 'bytes' },
    { name: 'proof', type: 'bytes' },
  ],
} as const;

/** The two MemberSBTv2 calls the relay sends (citrate-chain contracts/src/identity/MemberSBTv2.sol). */
export const MEMBER_SBT_RELAY_ABI = [
  {
    type: 'function',
    name: 'mint',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'to', type: 'address' }, PROOF_TUPLE, { name: 'attestor', type: 'address' }],
    outputs: [{ name: 'tokenId', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'reprove',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'tokenId', type: 'uint256' }, PROOF_TUPLE],
    outputs: [],
  },
] as const;

const EXECUTE_ABI = [
  {
    type: 'function',
    name: 'execute',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'dest', type: 'address' },
      { name: 'value', type: 'uint256' },
      { name: 'data', type: 'bytes' },
    ],
    outputs: [],
  },
] as const;

export type RelayKind = 'mint' | 'reprove';

export type RelayRefusal =
  | KycPersonRefusal
  | 'invalid_calldata'
  | 'account_not_bound'
  | 'wrong_recipient'
  | 'wrong_attestor'
  | 'not_holder'
  | 'would_revert'
  | 'chain_or_bundler_unavailable'
  | 'membership_not_paid'
  | 'payment_status_unavailable';

export class RelayRefused extends Error {
  constructor(
    readonly code: RelayRefusal,
    readonly status: number,
  ) {
    super(code);
    this.name = 'RelayRefused';
  }
}

export interface SimulationFailure {
  kind: 'revert' | 'transport';
  errorClass: string;
  httpStatus?: number;
}

/**
 * Separates a real EVM execution revert (JSON-RPC execution-reverted error) from an RPC
 * transport or node failure (HTTP status, timeout, connection). Returns only safe metadata
 * (error class name and optional HTTP status) so callers can log without ever touching calldata.
 */
export function classifySimulationError(e: unknown): SimulationFailure {
  const seen = new Set<unknown>();
  const chain: unknown[] = [];
  let cur: unknown = e;
  while (cur !== undefined && cur !== null && !seen.has(cur) && chain.length < 16) {
    seen.add(cur);
    chain.push(cur);
    cur = typeof cur === 'object' ? (cur as { cause?: unknown }).cause : undefined;
  }

  let httpStatus: number | undefined;
  let transportClass: string | undefined;
  let revertClass: string | undefined;

  for (const x of chain) {
    if (x instanceof HttpRequestError) {
      if (typeof x.status === 'number') httpStatus = x.status;
      transportClass ??= x.name || x.constructor.name;
    } else if (x instanceof TimeoutError) {
      transportClass = x.name || x.constructor.name;
    } else if (x instanceof DOMException && (x.name === 'TimeoutError' || x.name === 'AbortError')) {
      transportClass = x.name;
    }
    if (
      x instanceof ExecutionRevertedError ||
      x instanceof ContractFunctionRevertedError ||
      x instanceof RawContractError
    ) {
      revertClass ??= x.name || x.constructor.name;
    } else if (
      typeof x === 'object' &&
      x !== null &&
      (x as { code?: unknown }).code === ExecutionRevertedError.code
    ) {
      revertClass ??= (x instanceof Error && x.name) || 'ExecutionRevertedError';
    }
  }

  if (revertClass && !transportClass) {
    return { kind: 'revert', errorClass: revertClass };
  }

  if (!transportClass && e instanceof Error && /\bexecution reverted\b/i.test(e.message)) {
    return { kind: 'revert', errorClass: e.name || e.constructor.name || 'Error' };
  }

  const fallbackClass =
    transportClass ??
    (e instanceof Error ? e.name || e.constructor.name || 'Error' : typeof e);
  return {
    kind: 'transport',
    errorClass: fallbackClass,
    ...(httpStatus !== undefined ? { httpStatus } : {}),
  };
}

const GATE_STATUS = 403;

export interface StarkRelayDeps extends KycPersonDeps {
  sbt: Address;
  attestor: Address;
  bindings: { get(sub: string): Promise<{ account: Address } | null> };
  chain: {
    /** MemberSBTv2.ownerOf; null when the token does not exist. */
    ownerOf(tokenId: bigint): Promise<Address | null>;
    /** eth_call of `data` to the SBT FROM the attestor account; throws on a revert. */
    simulate(data: Hex): Promise<void>;
  };
  /** Builds, sponsors, signs and sends `execute(sbt, 0, data)` from the attestor on `nonceKey`. */
  send(executeCallData: Hex, nonceKey: bigint): Promise<Hex>;
  audit: { record(entry: { actor: string; action: string; detail?: Record<string, unknown> }): Promise<unknown> };
  /** core-membership's paid check; required, null refuses every mint and re-proof (fail closed). */
  paid: PaidMembershipClient | null;
  now?: () => number;
}

export interface RelayResult {
  kind: RelayKind;
  account: Address;
  userOpHash: Hex;
}

/** One EntryPoint nonce lane per member account, apart from the root posts' lane. */
export function relayNonceKey(account: Address): bigint {
  return BigInt(keccak256(toHex(`citrate-identity/stark-relay/v1/${getAddress(account)}`))) >> 64n;
}

type Decoded =
  | { kind: 'mint'; to: Address; attestor: Address }
  | { kind: 'reprove'; tokenId: bigint };

/** The call, only when it is exactly the named kind and re-encodes to itself. */
export function decodeRelayCall(kind: unknown, calldata: unknown): Decoded | null {
  if ((kind !== 'mint' && kind !== 'reprove') || typeof calldata !== 'string' || !isHex(calldata, { strict: true })) return null;
  try {
    const d = decodeFunctionData({ abi: MEMBER_SBT_RELAY_ABI, data: calldata });
    if (d.functionName !== kind) return null;
    const again = encodeFunctionData({ abi: MEMBER_SBT_RELAY_ABI, functionName: d.functionName, args: d.args } as never);
    if (again.toLowerCase() !== calldata.toLowerCase()) return null;
    if (d.functionName === 'mint') {
      const [to, , attestor] = d.args;
      return { kind: 'mint', to: getAddress(to), attestor: getAddress(attestor) };
    }
    const [tokenId] = d.args;
    return { kind: 'reprove', tokenId };
  } catch {
    return null;
  }
}

export class StarkRelayService {
  constructor(private readonly deps: StarkRelayDeps) {}

  async relay(sub: string, kind: unknown, calldata: unknown): Promise<RelayResult> {
    const d = this.deps;
    const call = decodeRelayCall(kind, calldata);
    if (!call) throw new RelayRefused('invalid_calldata', 400);
    const gate = await checkKycPerson(d, sub, (d.now ?? Date.now)());
    if (!gate.ok) throw new RelayRefused(gate.code, GATE_STATUS);
    // Paid and verified only, for a mint and a re-proof alike (owner 2026-12-20, option 1(a)): a
    // cancellation or an expiry keeps the leaf, so the token lapses while the member is unpaid
    // and comes back on the same leaf after a new payment.
    const unpaid = await paidRefusal(d.paid, sub);
    if (unpaid) throw new RelayRefused(unpaid === NOT_PAID ? 'membership_not_paid' : 'payment_status_unavailable', unpaid === NOT_PAID ? 403 : 503);
    const bound = await d.bindings.get(sub);
    if (!bound) throw new RelayRefused('account_not_bound', 409);
    const account = getAddress(bound.account);
    if (call.kind === 'mint') {
      if (!isAddressEqual(call.to, account)) throw new RelayRefused('wrong_recipient', 409);
      if (!isAddressEqual(call.attestor, d.attestor)) throw new RelayRefused('wrong_attestor', 409);
    } else {
      const holder = await d.chain.ownerOf(call.tokenId);
      if (!holder || !isAddressEqual(holder, account)) throw new RelayRefused('not_holder', 409);
    }
    const data = calldata as Hex;
    try {
      await d.chain.simulate(data);
    } catch (e) {
      const info = classifySimulationError(e);
      // eslint-disable-next-line no-console
      console.error(
        `[stark-relay] simulate failed kind=${info.kind} class=${info.errorClass} httpStatus=${info.httpStatus ?? 'none'}`,
      );
      if (info.kind === 'revert') throw new RelayRefused('would_revert', 422);
      throw new RelayRefused('chain_or_bundler_unavailable', 502);
    }
    const exec = encodeFunctionData({ abi: EXECUTE_ABI, functionName: 'execute', args: [getAddress(d.sbt), 0n, data] });
    const userOpHash = await d.send(exec, relayNonceKey(account));
    await d.audit.record({
      actor: 'system',
      action: `membership.stark.relay.${call.kind}`,
      detail: { accountRef: keccak256(account), userOpHash },
    });
    return { kind: call.kind, account, userOpHash };
  }
}
