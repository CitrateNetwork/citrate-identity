/**
 * One UserOp from the attestor's PQAccount (role:InitialAttestor, 1-of-1 hybrid ML-DSA-65 +
 * secp256k1 co-signer), sponsored by the block-0 paymaster through citrate-bundler's ERC-7677
 * sponsor, sent through the bundler. Both attestor duties use it: the AttestorRegistry fallback
 * mint (`attestor-mint.ts`, MemberSBTv2.mintByAttestor) and the STARK member-tree root posts
 * (`../attestor/registry-userop.ts`, AttestorRegistry.commit / revoke). No classical EOA signs
 * or pays anywhere on these paths.
 *
 * The operation itself is built by `sponsored-op.ts`, the one builder every identity service
 * account shares (the starter faucet uses the same one): creation proof, estimate shape, gas
 * margins, sponsor pinning, hybrid signature. This module only reads the nonce of the caller's
 * EntryPoint lane and names the attestor account as the sender.
 */
import type { Address, Hex } from 'viem';

import type { AttestorKeyBackend } from './attestor-key.js';
import type { UserOpTransport } from './chain.js';
import { sendServiceOp } from './sponsored-op.js';

export { MAX_PM_POSTOP_GAS, MAX_PM_VERIFICATION_GAS, pinnedSponsor } from './sponsored-op.js';

export interface AttestorOpConfig {
  chainId: number;
  entryPoint: Address;
  /** The attestor's PQAccount (role:InitialAttestor), the UserOp sender. */
  attestor: Address;
  /** `createAccount(cfg, userSalt)` calldata of the attestor account (sponsor and gate origin proof). */
  attestorFactoryData: Hex;
  /** The block-0 Tok1bVerifyingPaymaster; the sponsor may name no other. */
  paymaster: Address;
  signerIndex: number;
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

/**
 * Builds, sponsors, signs and sends `callData` (an `execute(...)` of the attestor account) on
 * EntryPoint nonce lane `nonceKey`. Returns the local UserOp hash (equal to the bundler's).
 */
export async function sendAttestorOp(deps: AttestorOpDeps, callData: Hex, nonceKey: bigint): Promise<Hex> {
  const { chain, transport, key, config } = deps;
  const nonce = await chain.getNonce(config.attestor, nonceKey);
  return sendServiceOp(
    {
      config: {
        chainId: config.chainId,
        entryPoint: config.entryPoint,
        sender: config.attestor,
        senderFactoryData: config.attestorFactoryData,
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
