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
 * The operation itself is built by `../sbt/sponsored-op.ts`, the one builder every identity
 * service account shares (the attestor uses the same one): creation proof, estimate shape, gas
 * margins, sponsor pinning, hybrid signature.
 *
 * Data sources (Rule 7): EntryPoint.getNonce and eth_gasPrice on the TOK1B chain; the sponsor's
 * pm_getPaymasterStubData / pm_getPaymasterData; the bundler's eth_estimateUserOperationGas and
 * eth_sendUserOperation (`../sbt/chain.ts`).
 */
import { encodeFunctionData, getAddress, keccak256, toHex, type Address, type Hex } from 'viem';

import type { AttestorKeyBackend } from '../sbt/attestor-key.js';
import type { UserOpTransport } from '../sbt/chain.js';
import { sendServiceOp } from '../sbt/sponsored-op.js';
import { ACCOUNT_EXECUTE_ABI } from '../sbt/userop.js';

export { ESTIMATE_VERIFICATION_GAS, fillerHybridSignature } from '../sbt/sponsored-op.js';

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
  return sendServiceOp(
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
    starterCallData(member, amountWei),
  );
}
