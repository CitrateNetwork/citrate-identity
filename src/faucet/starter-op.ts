/**
 * One starter transfer: a UserOp from the faucet's PQAccount (1-of-1 hybrid ML-DSA-65 +
 * secp256k1 co-signer), `execute(member, amount, "")`, sponsored by the block-0 paymaster
 * through citrate-bundler's ERC-7677 sponsor (a `senders`-scoped native-transfer rule) and sent
 * through the bundler. No classical-only key signs, pays or holds SALT on this path.
 *
 * At most one executed transfer per person, enforced by the chain: every person has an own
 * EntryPoint nonce lane on the faucet account ({@link starterLaneKey}) and this module only ever
 * signs sequence 0 of that lane. Two operations for one person share one nonce, so at most one
 * can execute; once the lane's sequence has moved, nothing is signed for that person again.
 *
 * The estimate carries a non-zero verification gas limit and a non-zero filler signature: with
 * zeros the bundler's simulation fails and the pre-verification gas is under-priced (the two
 * faults found on the 2026-12-13 devnet run and fixed in citrate-core#1737).
 *
 * Data sources (Rule 7): EntryPoint.getNonce and eth_gasPrice on the TOK1B chain; the sponsor's
 * pm_getPaymasterStubData / pm_getPaymasterData; the bundler's eth_estimateUserOperationGas and
 * eth_sendUserOperation (`../sbt/chain.ts`).
 */
import { encodeFunctionData, getAddress, hexToBytes, keccak256, toHex, type Address, type Hex } from 'viem';

import { signAttestorUserOp, type AttestorKeyBackend } from '../sbt/attestor-key.js';
import { pinnedSponsor } from '../sbt/attestor-op.js';
import type { UserOpTransport } from '../sbt/chain.js';
import { ACCOUNT_EXECUTE_ABI, encodeHybridSignature, toRpc, userOpHash, type UserOp } from '../sbt/userop.js';

/** Verification gas declared on the estimate only (the bundler's default for a missing field). */
export const ESTIMATE_VERIFICATION_GAS = 10_000_000n;
/** Calldata gas a zero byte of the sponsor's stub is under-counted by (16 for a real byte, 4 for zero). */
const ZERO_BYTE_GAS_GAP = 12n;
const VERIFICATION_MARGIN_PCT = 30n;
const CALL_MARGIN_PCT = 20n;
const PRE_VERIFICATION_MARGIN_PCT = 10n;
const SEQUENCE_MASK = (1n << 64n) - 1n;

/** Thrown instead of signing when the person's lane has already carried an operation. */
export class LaneUsed extends Error {
  constructor() {
    super('the nonce lane of this claim has already been used');
    this.name = 'LaneUsed';
  }
}

/**
 * The EntryPoint v0.7 nonce key (192 bits) of a person's claim on the faucet account: the top
 * 192 bits of keccak256("citrate-identity/faucet-starter/v1:" + personId).
 */
export function starterLaneKey(personId: string): bigint {
  return BigInt(keccak256(toHex(`citrate-identity/faucet-starter/v1:${personId}`))) >> 64n;
}

/** The sequence number inside a 2D nonce. */
export function laneSequence(nonce: bigint): bigint {
  return nonce & SEQUENCE_MASK;
}

/** The faucet account's `execute(member, amount, "")`: a plain value transfer. */
export function starterCallData(member: Address, amountWei: bigint): Hex {
  if (amountWei <= 0n) throw new RangeError('a starter transfer must move value');
  return encodeFunctionData({ abi: ACCOUNT_EXECUTE_ABI, functionName: 'execute', args: [getAddress(member), amountWei, '0x'] });
}

/** A signature of the right shape with non-zero filler bytes, for the estimate and the stub only. It never validates. */
export function fillerHybridSignature(index: number, mldsaPk: Hex): Hex {
  return encodeHybridSignature(index, mldsaPk, toHex(new Uint8Array(3309).fill(1)), toHex(new Uint8Array(65).fill(1)));
}

function zeroBytes(data: Hex): bigint {
  let n = 0n;
  for (const b of hexToBytes(data)) if (b === 0) n += 1n;
  return n;
}

const withMargin = (v: bigint, pct: bigint): bigint => v + (v * pct) / 100n;

export interface StarterOpConfig {
  chainId: number;
  entryPoint: Address;
  /** The faucet's PQAccount, the UserOp sender. */
  faucet: Address;
  /** `createAccount(cfg, userSalt)` calldata of the faucet account (sponsor and gate origin proof). */
  faucetFactoryData: Hex;
  /** The block-0 Tok1bVerifyingPaymaster; the sponsor may name no other. */
  paymaster: Address;
  signerIndex: number;
}

export interface StarterOpDeps {
  config: StarterOpConfig;
  chain: {
    getNonce(sender: Address, key: bigint): Promise<bigint>;
    fees(): Promise<{ maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }>;
  };
  transport: UserOpTransport;
  key: AttestorKeyBackend;
}

/**
 * Builds, sponsors, signs and sends the starter transfer for `personId` on sequence 0 of the
 * person's lane. Returns the local UserOp hash (equal to the bundler's). Throws {@link LaneUsed}
 * without signing when the lane has moved.
 */
export async function sendStarterOp(deps: StarterOpDeps, personId: string, member: Address, amountWei: bigint): Promise<Hex> {
  const { chain, transport, key, config } = deps;
  const nonce = await chain.getNonce(config.faucet, starterLaneKey(personId));
  if (laneSequence(nonce) !== 0n) throw new LaneUsed();
  const pk = toHex(key.mldsaPublicKey);
  const ctx = { pqAccount: { factoryData: config.faucetFactoryData } };
  const fees = await chain.fees();
  const op: UserOp = {
    sender: getAddress(config.faucet),
    nonce,
    callData: starterCallData(member, amountWei),
    callGasLimit: 0n,
    verificationGasLimit: ESTIMATE_VERIFICATION_GAS,
    preVerificationGas: 0n,
    maxFeePerGas: fees.maxFeePerGas,
    maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
    signature: fillerHybridSignature(config.signerIndex, pk),
  };
  const stub = pinnedSponsor(config.paymaster, await transport.sponsorStub(toRpc(op), ctx));
  Object.assign(op, stub);
  const est = await transport.estimate(toRpc(op));
  op.callGasLimit = withMargin(est.callGasLimit, CALL_MARGIN_PCT);
  op.verificationGasLimit = withMargin(est.verificationGasLimit, VERIFICATION_MARGIN_PCT);
  op.preVerificationGas = withMargin(est.preVerificationGas + ZERO_BYTE_GAS_GAP * zeroBytes(stub.paymasterData), PRE_VERIFICATION_MARGIN_PCT);
  Object.assign(op, pinnedSponsor(config.paymaster, await transport.sponsorSign(toRpc(op), ctx)));

  const h = userOpHash(op, config.entryPoint, config.chainId);
  const sig = await signAttestorUserOp(key, h);
  op.signature = encodeHybridSignature(config.signerIndex, sig.mldsaPublicKey, sig.mldsaSignature, sig.ecdsaSignature);
  const sent = await transport.send(toRpc(op));
  if (sent.toLowerCase() !== h.toLowerCase()) throw new Error('the bundler reported another UserOp hash');
  return h;
}
