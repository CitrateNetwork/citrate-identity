/**
 * One starter transfer: a UserOp from the faucet's PQAccount (1-of-1 hybrid ML-DSA-65 +
 * secp256k1 co-signer), `execute(member, amount, "")`, sponsored by the block-0 paymaster
 * through citrate-bundler's ERC-7677 sponsor (a `senders`-scoped native-transfer rule) and sent
 * through the bundler. No classical-only key signs, pays or holds SALT on this path.
 *
 * At most one executed transfer per claim, enforced by the chain: every claim has an own
 * EntryPoint nonce lane on the faucet account ({@link claimLaneKey}: the person's first claim,
 * round 0, is {@link starterLaneKey}; each later daily round has a lane of its own) and this
 * module only ever signs sequence 0 of that lane. Two operations for one claim share one nonce,
 * so at most one can execute; once the lane's sequence has moved, nothing is signed on it again.
 *
 * Building and sending are separate steps ({@link buildStarterOp}, then the caller's send), so
 * the caller can record the operation's hash before the bundler sees the operation. The amount
 * is checked against the compiled ceiling and the caller's bound before anything is sponsored or
 * signed.
 *
 * The operation itself is built by `../sbt/sponsored-op.ts`, the one builder every identity
 * service account shares (the attestor uses the same one): creation proof, estimate shape, gas
 * margins, sponsor pinning, the sponsor's "not yet" answer, hybrid signature.
 *
 * Data sources (Rule 7): EntryPoint.getNonce and eth_gasPrice on the TOK1B chain; the sponsor's
 * pm_getPaymasterStubData / pm_getPaymasterData; the bundler's eth_estimateUserOperationGas and
 * eth_sendUserOperation (`../sbt/chain.ts`).
 */
import { encodeFunctionData, getAddress, keccak256, toHex, type Address, type Hex } from 'viem';

import type { AttestorKeyBackend } from '../sbt/attestor-key.js';
import type { UserOpTransport } from '../sbt/chain.js';
import { buildServiceOp, submitServiceOp, type BuiltServiceOp } from '../sbt/sponsored-op.js';
import { ACCOUNT_EXECUTE_ABI } from '../sbt/userop.js';

export { ESTIMATE_VERIFICATION_GAS, SPONSOR_LIMITED_CODE, SponsorBusy, fillerHybridSignature } from '../sbt/sponsored-op.js';

const SEQUENCE_MASK = (1n << 64n) - 1n;
/** Compiled ceiling on one claim: 1,000 SALT. No operation is ever built above it. */
export const MAX_AMOUNT_WEI = 1_000n * 10n ** 18n;

/** Thrown instead of signing when the person's lane has already carried an operation. */
export class LaneUsed extends Error {
  constructor() {
    super('the nonce lane of this claim has already been used');
    this.name = 'LaneUsed';
  }
}

/** Thrown instead of sponsoring or signing when the amount is outside the allowed range. */
export class AmountOutOfBounds extends Error {
  constructor() {
    super('the amount of this claim is outside the allowed bound');
    this.name = 'AmountOutOfBounds';
  }
}

/**
 * The EntryPoint v0.7 nonce key (192 bits) of a person's claim on the faucet account: the top
 * 192 bits of keccak256("citrate-identity/faucet-starter/v1:" + personId).
 */
export function starterLaneKey(personId: string): bigint {
  return BigInt(keccak256(toHex(`citrate-identity/faucet-starter/v1:${personId}`))) >> 64n;
}

/**
 * The nonce key of one claim: round 0 (the person's first claim, the only one in the
 * once-per-person mode) is {@link starterLaneKey}, so a claim recorded before daily mode existed
 * keeps its lane; round n > 0 (a later daily claim) is the top 192 bits of
 * keccak256("citrate-identity/faucet-starter/v1:" + personId + ":round:" + n).
 */
export function claimLaneKey(personId: string, round: number): bigint {
  if (!Number.isSafeInteger(round) || round < 0) throw new RangeError('a claim round is a whole number from 0');
  if (round === 0) return starterLaneKey(personId);
  return BigInt(keccak256(toHex(`citrate-identity/faucet-starter/v1:${personId}:round:${round}`))) >> 64n;
}

/** The sequence number inside a 2D nonce. */
export function laneSequence(nonce: bigint): bigint {
  return nonce & SEQUENCE_MASK;
}

/** The faucet account's `execute(member, amount, "")`: a plain value transfer. */
export function starterCallData(member: Address, amountWei: bigint): Hex {
  if (amountWei <= 0n) throw new RangeError('a starter transfer must move value');
  if (amountWei > MAX_AMOUNT_WEI) throw new AmountOutOfBounds();
  return encodeFunctionData({ abi: ACCOUNT_EXECUTE_ABI, functionName: 'execute', args: [getAddress(member), amountWei, '0x'] });
}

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
  /** The most one operation may move (the configured claim amount). Required: there is no default. */
  maxAmountWei: bigint;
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

/** A signed starter operation, ready for the bundler, with the hash the bundler will report for it. */
export type BuiltStarterOp = BuiltServiceOp;

/**
 * Builds, sponsors and signs the starter transfer for `personId` on sequence 0 of the lane of
 * the person's claim `round` (0 unless a daily round). Sends nothing. Throws {@link AmountOutOfBounds} before anything is sponsored or signed
 * when the amount is above the bound, {@link LaneUsed} without signing when the lane has moved,
 * and {@link SponsorBusy} when the sponsor is limiting the faucet account.
 */
export async function buildStarterOp(
  deps: StarterOpDeps,
  personId: string,
  member: Address,
  amountWei: bigint,
  round = 0,
): Promise<BuiltStarterOp> {
  const { chain, transport, key, config } = deps;
  if (amountWei <= 0n || amountWei > config.maxAmountWei || amountWei > MAX_AMOUNT_WEI) throw new AmountOutOfBounds();
  const callData = starterCallData(member, amountWei);
  const nonce = await chain.getNonce(config.faucet, claimLaneKey(personId, round));
  if (laneSequence(nonce) !== 0n) throw new LaneUsed();
  return buildServiceOp(
    {
      config: {
        chainId: config.chainId,
        entryPoint: config.entryPoint,
        sender: config.faucet,
        senderFactoryData: config.faucetFactoryData,
        paymaster: config.paymaster,
        signerIndex: config.signerIndex,
      },
      chain,
      transport,
      key,
    },
    nonce,
    callData,
  );
}

/** Hands a built operation to the bundler; the bundler must report the hash it was built with. */
export async function submitStarterOp(transport: Pick<UserOpTransport, 'send'>, built: BuiltStarterOp): Promise<void> {
  await submitServiceOp(transport, built);
}

/**
 * {@link buildStarterOp}, then {@link submitStarterOp}. Returns the local UserOp hash (equal to
 * the bundler's). The claim service does not use this: it records the hash between the two steps.
 */
export async function sendStarterOp(deps: StarterOpDeps, personId: string, member: Address, amountWei: bigint): Promise<Hex> {
  const built = await buildStarterOp(deps, personId, member, amountWei);
  await submitStarterOp(deps.transport, built);
  return built.hash;
}
