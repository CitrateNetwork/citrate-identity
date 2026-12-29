/**
 * The ONE builder of a sponsored UserOp sent by an identity service account, and the ONE
 * constructor of the bundler and sponsor transport those operations travel on.
 *
 * Identity sends operations from two of its own hybrid PQAccounts (1-of-1 ML-DSA-65 + secp256k1
 * co-signer): the attestor (`attestor-op.ts`: STARK member-tree root posts and the fallback
 * mint) and the starter faucet (`../faucet/starter-op.ts`). Both go through {@link buildServiceOp},
 * {@link submitServiceOp} and {@link serviceOpTransport}, so the wire shape of the two cannot differ. The member app
 * builds the same shape for a member's account (citrate-core `pq_member_account`).
 *
 * What every such operation carries:
 *  - the account's creation proof (`createAccount(cfg, userSalt)` calldata): to the bundler gate
 *    as the {@link CREATION_HEADER} header on every bundler call, and to the sponsor in the
 *    ERC-7677 request context;
 *  - on the estimate: a declared verification gas limit ({@link ESTIMATE_VERIFICATION_GAS}) and
 *    a filler signature of the real length with no zero byte ({@link fillerHybridSignature}), so
 *    the bundler's simulation runs and prices the bytes the real signature will have;
 *  - margins over the estimate: call +20 %, verification +30 %, pre-verification +10 % after
 *    12 gas for each zero byte of the sponsor's stub (the signed paymaster data has none), all
 *    within the sponsor's per-operation cap ({@link clampToOpCap}, the same rule as citrate-core
 *    `clamp_to_op_cap`); an operation that cannot fit is refused before the sponsor signs;
 *  - one fee: the node's gas price for both fee fields (`chain.ts` networkFees);
 *  - sponsor fields pinned to the block-0 paymaster within bounded paymaster gas
 *    ({@link pinnedSponsor}), checked on the stub and again on the signed answer;
 *  - the sponsor's "not yet" answer on either sponsor call surfaces as {@link SponsorBusy},
 *    with nothing signed;
 *  - a hybrid signature over the EntryPoint v0.7 hash, both halves verified locally before
 *    sending (`attestor-key.ts`); the bundler must echo the same hash.
 *
 * Building and sending are two steps ({@link buildServiceOp}, {@link submitServiceOp}), so a
 * caller can record the operation's hash before the bundler sees the operation (the faucet's
 * claim service does). {@link sendServiceOp} is the two in a row.
 *
 * Data sources (Rule 7): eth_gasPrice on the TOK1B chain; the sponsor's
 * pm_getPaymasterStubData / pm_getPaymasterData; the bundler's eth_estimateUserOperationGas,
 * eth_sendUserOperation and eth_getUserOperationReceipt (`chain.ts`). The nonce is read by the
 * caller, which owns its EntryPoint lane.
 */
import { getAddress, hexToBytes, isAddressEqual, toHex, type Address, type Hex } from 'viem';

import { pqFetch } from '../pq-tls.js';
import { signAttestorUserOp, type AttestorKeyBackend } from './attestor-key.js';
import { RpcError, jsonRpc, rpcUserOpTransport, type SponsorFields, type UserOpTransport } from './chain.js';
import { encodeHybridSignature, toRpc, userOpHash, type UserOp } from './userop.js';

export { networkFees } from './chain.js';

/** The gate's header carrying a deployed account's creation proof (citrate-bundler gate). */
export const CREATION_HEADER = 'x-citrate-pq-account-creation';

/** Verification gas declared on the estimate only (the bundler's default for a missing field). */
export const ESTIMATE_VERIFICATION_GAS = 10_000_000n;

/**
 * Upper bounds on the sponsor's paymaster gas fields (the service signs over them). The
 * verification bound equals the largest value the sponsor can be configured to answer
 * (citrate-bundler `SPONSOR_PM_VERIFICATION_GAS`, 50,000..2,000,000), so one sponsor setting
 * serves a member's large operation and identity's small ones alike.
 */
export const MAX_PM_VERIFICATION_GAS = 2_000_000n;
export const MAX_PM_POSTOP_GAS = 100_000n;

/** The sponsor's JSON-RPC code for a request it will not take yet (citrate-bundler sponsor). */
export const SPONSOR_LIMITED_CODE = -32005;

/** The sponsor is limiting the sending account for now. Nothing was signed. */
export class SponsorBusy extends Error {
  constructor(readonly retryAfterMs?: number) {
    super('the sponsor is limiting requests for now');
    this.name = 'SponsorBusy';
  }
}

function sponsorBusy(e: unknown): unknown {
  if (!(e instanceof RpcError) || e.code !== SPONSOR_LIMITED_CODE) return e;
  const sec = (e.data as { retryAfterSec?: unknown } | undefined)?.retryAfterSec;
  return new SponsorBusy(typeof sec === 'number' && Number.isFinite(sec) && sec > 0 ? Math.ceil(sec * 1000) : undefined);
}

/** ML-DSA-65 signature and secp256k1 signature lengths (FIPS 204; r || s || v). */
const MLDSA65_SIGNATURE_BYTES = 3309;
const ECDSA_SIGNATURE_BYTES = 65;
/** Calldata gas a zero byte is under-counted by (16 for a non-zero byte, 4 for zero). */
const ZERO_BYTE_GAS_GAP = 12n;
const VERIFICATION_MARGIN_PCT = 30n;
const CALL_MARGIN_PCT = 20n;
const PRE_VERIFICATION_MARGIN_PCT = 10n;

const withMargin = (v: bigint, pct: bigint): bigint => v + (v * pct) / 100n;

/**
 * The most gas one sponsored operation may declare: verification + call + pre-verification +
 * paymaster verification + postOp. citrate-bundler's sponsor (`SPONSOR_MAX_OP_GAS`) and gate
 * (`GATE_MAX_SPONSORED_OP_GAS`) refuse anything above it, and it leaves the bundle limit
 * (`maxBundleGas`, 29,000,000) room for the EntryPoint's own overhead. Same figure as
 * citrate-core `MAX_OP_GAS`.
 */
export const MAX_OP_GAS = 28_000_000n;
/**
 * The least headroom verification keeps over the bundler's estimate (the estimate runs with a
 * filler signature, and the bundler refuses a signed op whose limit is not above its own
 * simulation). citrate-core `VERIFICATION_HEADROOM`.
 */
const VERIFICATION_HEADROOM = 100_000n;

/** The calldata intrinsic gas of `data`: 21,000 plus 4 per zero byte and 16 per other byte. */
export function intrinsicGas(data: Hex): bigint {
  let g = 21_000n;
  for (const b of hexToBytes(data)) g += b === 0 ? 4n : 16n;
  return g;
}

/** An operation that needs more gas than the sponsor pays for one operation. Nothing was signed. */
export class OpOverGasCap extends Error {
  constructor(readonly least: bigint) {
    super(`the operation needs ${least} gas, more than the ${MAX_OP_GAS} the sponsor pays for one operation`);
    this.name = 'OpOverGasCap';
  }
}

/**
 * Margins over the bundler's estimate, within {@link MAX_OP_GAS} (citrate-core
 * `clamp_to_op_cap`, MEMBER-TOKEN-064 E-7). The bundler's call estimate also counts the
 * calldata intrinsic gas, which pre-verification already pays, so the least call limit is the
 * estimate minus that. The least verification is the estimate plus its headroom. When the
 * least of everything is over the cap the op is refused; otherwise the room left is handed out
 * as margin in the order pre-verification, call, verification. A small op gets every margin in
 * full (the same limits as before); a member token mint, whose proof is large calldata, gets
 * what fits.
 */
export function clampToOpCap(est: {
  verification: bigint;
  call: bigint;
  preVerification: bigint;
  paymasterGas: bigint;
  callDataGas: bigint;
}): { verificationGasLimit: bigint; callGasLimit: bigint; preVerificationGas: bigint } {
  const vFull = withMargin(est.verification, VERIFICATION_MARGIN_PCT);
  const vLeast = est.verification + (vFull - est.verification < VERIFICATION_HEADROOM ? vFull - est.verification : VERIFICATION_HEADROOM);
  const cLeast = est.call > est.callDataGas ? est.call - est.callDataGas : 0n;
  const least = vLeast + cLeast + est.preVerification + est.paymasterGas;
  if (least > MAX_OP_GAS) throw new OpOverGasCap(least);
  let room = MAX_OP_GAS - least;
  const take = (floor: bigint, full: bigint): bigint => {
    const want = full > floor ? full - floor : 0n;
    const extra = want < room ? want : room;
    room -= extra;
    return floor + extra;
  };
  const preVerificationGas = take(est.preVerification, withMargin(est.preVerification, PRE_VERIFICATION_MARGIN_PCT));
  const callGasLimit = take(cLeast, withMargin(est.call, CALL_MARGIN_PCT));
  const verificationGasLimit = take(vLeast, vFull);
  return { verificationGasLimit, callGasLimit, preVerificationGas };
}

function zeroBytes(data: Hex): bigint {
  let n = 0n;
  for (const b of hexToBytes(data)) if (b === 0) n += 1n;
  return n;
}

/**
 * A signature of the right shape (one hybrid signer, the real public key) whose signature bytes
 * are all non-zero, for the estimate and the sponsor's stub only. It never validates.
 */
export function fillerHybridSignature(index: number, mldsaPk: Hex): Hex {
  return encodeHybridSignature(
    index,
    mldsaPk,
    toHex(new Uint8Array(MLDSA65_SIGNATURE_BYTES).fill(1)),
    toHex(new Uint8Array(ECDSA_SIGNATURE_BYTES).fill(1)),
  );
}

/** The sponsor may only name the block-0 paymaster, within bounded gas (the service signs it). */
export function pinnedSponsor(paymaster: Address, f: SponsorFields): SponsorFields {
  if (!isAddressEqual(f.paymaster, paymaster)) throw new Error('the sponsor named another paymaster');
  if (f.paymasterVerificationGasLimit > MAX_PM_VERIFICATION_GAS || f.paymasterPostOpGasLimit > MAX_PM_POSTOP_GAS) {
    throw new Error('the sponsor asked for paymaster gas above the bound');
  }
  return f;
}

/** A fetch that adds an account's creation proof for the bundler gate. */
export function withCreationProof(factoryData: Hex, base: typeof fetch = pqFetch): typeof fetch {
  return ((input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) =>
    base(input, { ...init, headers: { ...(init?.headers as Record<string, string> | undefined), [CREATION_HEADER]: factoryData } })) as typeof fetch;
}

/**
 * The bundler and sponsor of one service account. Every bundler call carries the account's
 * creation proof; there is no way to build this transport without one.
 */
export function serviceOpTransport(args: {
  bundlerUrl: string;
  sponsorUrl: string;
  entryPoint: Address;
  chainId: number;
  /** `createAccount(cfg, userSalt)` calldata of the sending account. */
  senderFactoryData: Hex;
  fetchImpl?: typeof fetch;
}): UserOpTransport {
  if (!/^0x([0-9a-fA-F]{2})+$/.test(args.senderFactoryData)) throw new Error('the sending account has no creation proof');
  return rpcUserOpTransport({
    bundler: jsonRpc(args.bundlerUrl, { fetchImpl: withCreationProof(args.senderFactoryData, args.fetchImpl ?? pqFetch) }),
    sponsor: jsonRpc(args.sponsorUrl, args.fetchImpl ? { fetchImpl: args.fetchImpl } : {}),
    entryPoint: args.entryPoint,
    chainId: args.chainId,
  });
}

export interface ServiceOpConfig {
  chainId: number;
  entryPoint: Address;
  /** The service's PQAccount, the UserOp sender. */
  sender: Address;
  /** `createAccount(cfg, userSalt)` calldata of the sender (sponsor and gate origin proof). */
  senderFactoryData: Hex;
  /** The block-0 Tok1bVerifyingPaymaster; the sponsor may name no other. */
  paymaster: Address;
  signerIndex: number;
}

export interface ServiceOpDeps {
  config: ServiceOpConfig;
  chain: { fees(): Promise<{ maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }> };
  transport: UserOpTransport;
  key: AttestorKeyBackend;
}

/** A signed operation, ready for the bundler, with the hash the bundler will report for it. */
export interface BuiltServiceOp {
  op: Record<string, unknown>;
  hash: Hex;
}

/**
 * Each paymaster gas limit takes `max(stub, bundler estimate)` (citrate-identity#135, matching
 * citrate-core `pq_member_account.rs`).
 */
export function mergePaymasterGas(
  stub: Pick<SponsorFields, 'paymasterVerificationGasLimit' | 'paymasterPostOpGasLimit'>,
  est: { paymasterVerificationGasLimit?: bigint; paymasterPostOpGasLimit?: bigint },
): { paymasterVerificationGasLimit: bigint; paymasterPostOpGasLimit: bigint } {
  const paymasterVerificationGasLimit =
    est.paymasterVerificationGasLimit !== undefined && est.paymasterVerificationGasLimit > stub.paymasterVerificationGasLimit
      ? est.paymasterVerificationGasLimit
      : stub.paymasterVerificationGasLimit;
  const paymasterPostOpGasLimit =
    est.paymasterPostOpGasLimit !== undefined && est.paymasterPostOpGasLimit > stub.paymasterPostOpGasLimit
      ? est.paymasterPostOpGasLimit
      : stub.paymasterPostOpGasLimit;
  return { paymasterVerificationGasLimit, paymasterPostOpGasLimit };
}

/**
 * Builds, sponsors and signs `callData` (an `execute(...)` of the service account) with the full
 * 2D `nonce` the caller read from its EntryPoint lane. Sends nothing. Throws {@link SponsorBusy}
 * when the sponsor is limiting the account.
 */
export async function buildServiceOp(deps: ServiceOpDeps, nonce: bigint, callData: Hex): Promise<BuiltServiceOp> {
  const { chain, transport, key, config } = deps;
  const pk = toHex(key.mldsaPublicKey);
  const ctx = { pqAccount: { factoryData: config.senderFactoryData } };
  const fees = await chain.fees();
  const op: UserOp = {
    sender: getAddress(config.sender),
    nonce,
    callData,
    callGasLimit: 0n,
    verificationGasLimit: ESTIMATE_VERIFICATION_GAS,
    preVerificationGas: 0n,
    maxFeePerGas: fees.maxFeePerGas,
    maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
    signature: fillerHybridSignature(config.signerIndex, pk),
  };
  const sponsored = async (call: () => Promise<SponsorFields>): Promise<SponsorFields> => {
    try {
      return pinnedSponsor(config.paymaster, await call());
    } catch (e) {
      throw sponsorBusy(e);
    }
  };
  const stub = await sponsored(() => transport.sponsorStub(toRpc(op), ctx));
  Object.assign(op, stub);
  const est = await transport.estimate(toRpc(op));
  const pm = mergePaymasterGas(stub, est);
  Object.assign(op, pm);
  Object.assign(
    op,
    clampToOpCap({
      verification: est.verificationGasLimit,
      call: est.callGasLimit,
      preVerification: est.preVerificationGas + ZERO_BYTE_GAS_GAP * zeroBytes(stub.paymasterData),
      paymasterGas: pm.paymasterVerificationGasLimit + pm.paymasterPostOpGasLimit,
      callDataGas: intrinsicGas(callData),
    }),
  );
  const signed = await sponsored(() => transport.sponsorSign(toRpc(op), ctx));
  Object.assign(op, signed);
  const totalGas =
    op.verificationGasLimit +
    op.callGasLimit +
    op.preVerificationGas +
    signed.paymasterVerificationGasLimit +
    signed.paymasterPostOpGasLimit;
  if (totalGas > MAX_OP_GAS) throw new OpOverGasCap(totalGas);

  const hash = userOpHash(op, config.entryPoint, config.chainId);
  const sig = await signAttestorUserOp(key, hash);
  op.signature = encodeHybridSignature(config.signerIndex, sig.mldsaPublicKey, sig.mldsaSignature, sig.ecdsaSignature);
  return { op: toRpc(op), hash };
}

/** Hands a built operation to the bundler; the bundler must report the hash it was built with. */
export async function submitServiceOp(transport: Pick<UserOpTransport, 'send'>, built: BuiltServiceOp): Promise<void> {
  const sent = await transport.send(built.op);
  if (sent.toLowerCase() !== built.hash.toLowerCase()) throw new Error('the bundler reported another UserOp hash');
}

/**
 * {@link buildServiceOp}, then {@link submitServiceOp}. Returns the local UserOp hash (equal to
 * the bundler's).
 */
export async function sendServiceOp(deps: ServiceOpDeps, nonce: bigint, callData: Hex): Promise<Hex> {
  const built = await buildServiceOp(deps, nonce, callData);
  await submitServiceOp(deps.transport, built);
  return built.hash;
}
