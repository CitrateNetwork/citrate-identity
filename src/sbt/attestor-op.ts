/**
 * One UserOp from the attestor's PQAccount (role:InitialAttestor, 1-of-1 hybrid ML-DSA-65 +
 * secp256k1 co-signer), sponsored by the block-0 paymaster through citrate-bundler's ERC-7677
 * sponsor, sent through the bundler. Both attestor duties use it: the AttestorRegistry fallback
 * mint (`attestor-mint.ts`, MemberSBTv2.mintByAttestor) and the STARK member-tree root posts
 * (`../attestor/registry-userop.ts`, AttestorRegistry.commit / revoke). No classical EOA signs
 * or pays anywhere on these paths.
 *
 * Sequence: nonce on the caller's EntryPoint lane -> stub sponsor fields (pinned paymaster,
 * bounded paymaster gas) -> bundler gas estimate plus a margin -> signed sponsor fields (pinned
 * again) -> EntryPoint v0.7 UserOp hash -> hybrid signature (both halves verified locally,
 * `attestor-key.ts`) -> eth_sendUserOperation, which must echo the same hash.
 */
import { getAddress, isAddressEqual, type Address, type Hex } from 'viem';

import { signAttestorUserOp, type AttestorKeyBackend } from './attestor-key.js';
import type { SponsorFields, UserOpTransport } from './chain.js';
import { dummyHybridSignature, encodeHybridSignature, toRpc, userOpHash, type UserOp } from './userop.js';

/** Upper bounds on the sponsor's paymaster gas fields (the attestor signs over them). */
export const MAX_PM_VERIFICATION_GAS = 500_000n;
export const MAX_PM_POSTOP_GAS = 100_000n;

export interface AttestorOpConfig {
  chainId: number;
  entryPoint: Address;
  /** The attestor's PQAccount (role:InitialAttestor), the UserOp sender. */
  attestor: Address;
  /** `createAccount(cfg, userSalt)` calldata of the attestor account (sponsor origin proof). */
  attestorFactoryData: Hex;
  /** The block-0 Tok1bVerifyingPaymaster; the sponsor may name no other. */
  paymaster: Address;
  signerIndex: number;
  /** Gas margin in percent over the bundler estimate. */
  gasMarginPct?: number;
}

export interface AttestorOpDeps {
  config: AttestorOpConfig;
  chain: {
    getNonce(sender: Address, key: bigint): Promise<bigint>;
    fees(): Promise<{ maxFeePerGas: bigint; maxPriorityFeePerGas: bigint }>;
  };
  transport: UserOpTransport;
  key: AttestorKeyBackend;
}

/** The sponsor may only name the block-0 paymaster, within bounded gas (the attestor signs it). */
export function pinnedSponsor(paymaster: Address, f: SponsorFields): SponsorFields {
  if (!isAddressEqual(f.paymaster, paymaster)) throw new Error('the sponsor named another paymaster');
  if (f.paymasterVerificationGasLimit > MAX_PM_VERIFICATION_GAS || f.paymasterPostOpGasLimit > MAX_PM_POSTOP_GAS) {
    throw new Error('the sponsor asked for paymaster gas above the bound');
  }
  return f;
}

/**
 * Builds, sponsors, signs and sends `callData` (an `execute(...)` of the attestor account) on
 * EntryPoint nonce lane `nonceKey`. Returns the local UserOp hash (equal to the bundler's).
 */
export async function sendAttestorOp(deps: AttestorOpDeps, callData: Hex, nonceKey: bigint): Promise<Hex> {
  const { chain, transport, key, config } = deps;
  const pk = `0x${Buffer.from(key.mldsaPublicKey).toString('hex')}` as Hex;
  const ctx = { pqAccount: { factoryData: config.attestorFactoryData } };
  const fees = await chain.fees();
  const op: UserOp = {
    sender: getAddress(config.attestor),
    nonce: await chain.getNonce(config.attestor, nonceKey),
    callData,
    callGasLimit: 0n,
    verificationGasLimit: 0n,
    preVerificationGas: 0n,
    maxFeePerGas: fees.maxFeePerGas,
    maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
    signature: dummyHybridSignature(config.signerIndex, pk),
  };
  Object.assign(op, pinnedSponsor(config.paymaster, await transport.sponsorStub(toRpc(op), ctx)));
  const est = await transport.estimate(toRpc(op));
  const m = BigInt(100 + (config.gasMarginPct ?? 20));
  op.callGasLimit = (est.callGasLimit * m) / 100n;
  op.verificationGasLimit = (est.verificationGasLimit * m) / 100n;
  op.preVerificationGas = (est.preVerificationGas * m) / 100n;
  Object.assign(op, pinnedSponsor(config.paymaster, await transport.sponsorSign(toRpc(op), ctx)));

  const h = userOpHash(op, config.entryPoint, config.chainId);
  const sig = await signAttestorUserOp(key, h);
  op.signature = encodeHybridSignature(config.signerIndex, sig.mldsaPublicKey, sig.mldsaSignature, sig.ecdsaSignature);
  const sent = await transport.send(toRpc(op));
  if (sent.toLowerCase() !== h.toLowerCase()) throw new Error('the bundler reported another UserOp hash');
  return h;
}
