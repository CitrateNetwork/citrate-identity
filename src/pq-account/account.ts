/**
 * New-user hybrid PQAccounts (CUTOVER G-3; ADR_PQ_ACCOUNTS 3.3, 3.6, 11.1, 13.1).
 *
 * On the TOK1B chain a new user's wallet is a hybrid PQAccount from the block-0
 * PQAccountFactory, never a Kernel/CitrateWallet. The user's device holds the keys; identity
 * never sees a secret. Identity:
 *  1. checks the proposed Config V2 against the user defaults below;
 *  2. derives the counterfactual address offline (Solady LibClone CREATE2, the factory's own
 *     `getAddress`; goldens shared with PQAccountGolden.t.sol);
 *  3. requires proof that the device controls the account: the account's own ERC-1271 check
 *     over an identity binding hash. For an account with no code yet, identity runs exactly the
 *     check `PQAccount.isValidSignature` would (ML-DSA-65 under ctx citrate-pq-account/v1/1271
 *     AND the signer's EIP-191 co-signature, low-s); once deployed it asks the account by
 *     eth_call. The binding is PQ end to end (ADR 3.6);
 *  4. returns the `createAccount` factoryData the wallet puts in its first (paymaster-sponsored)
 *     UserOp's initCode.
 *
 * User defaults (ADR 13.1 + PQB-12): HYBRID mode; exactly one signer pair (the device's
 * ML-DSA-65 key + its classical co-signer), threshold 1; guardians either none (allowed, the
 * response warns) or 2..16 hybrid guardians with guardianThreshold >= 2; recovery delay between
 * the contract's 14-day minimum and 90-day maximum. Opt-in Citrate recovery (pq-recovery/) adds
 * its guardian later through a `rotate` the account signs.
 */
import {
  decodeAbiParameters,
  encodeAbiParameters,
  encodeFunctionData,
  encodePacked,
  getAddress,
  getContractAddress,
  isHex,
  keccak256,
  recoverAddress,
  stringToBytes,
  toBytes,
  toHex,
  type Address,
  type Hex,
} from 'viem';

import { CONFIG_V2_PARAM, MODE_HYBRID, checkRecoveryConfig, localConfigHash, type PqConfigV2 } from '../pq-recovery/config-v2.js';
import { MIN_RECOVERY_DELAY_SEC, MLDSA65_PUBLIC_KEY_BYTES, eip191Digest, verifyMldsa65 } from '../pq-recovery/crypto.js';

/** PQAccount.MAX_RECOVERY_DELAY = 90 days. */
export const MAX_RECOVERY_DELAY_SEC = 90 * 24 * 3600;
export const MAX_GUARDIANS = 16;
/** PQAccount CTX_1271. */
export const CTX_1271 = 'citrate-pq-account/v1/1271';
/** PQAccount.ERC1271_TYPEHASH */
export const ERC1271_TYPEHASH: Hex = keccak256(toBytes('citrate.pq-account.erc1271.v1'));
/** Domain tag of the identity binding hash the account signs (ERC-1271). */
export const BIND_TAG: Hex = keccak256(toBytes('citrate-identity.pq-account-bind.v1'));
/** Longest a binding signature stays acceptable. */
export const MAX_BIND_TTL_SEC = 600;

const SECP256K1_HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;

export const FACTORY_ABI = [
  {
    type: 'function',
    name: 'createAccount',
    stateMutability: 'nonpayable',
    inputs: [
      { ...CONFIG_V2_PARAM, name: 'cfg' },
      { name: 'userSalt', type: 'bytes32' },
    ],
    outputs: [{ name: 'account', type: 'address' }],
  },
] as const;

export const SIGNATURE_PARAMS = [
  {
    type: 'tuple[]',
    components: [
      { name: 'index', type: 'uint8' },
      { name: 'pk', type: 'bytes' },
      { name: 'sig', type: 'bytes' },
    ],
  },
  { type: 'bytes[]' },
] as const;

export type NewAccountRefusal =
  | 'config_not_hybrid'
  | 'config_one_signer_pair'
  | 'config_guardians'
  | 'config_recovery_delay'
  | 'config_invalid';

/** Null when `cfg` is an acceptable first config for a new user; else the refusal. */
export function checkNewUserConfig(cfg: PqConfigV2): NewAccountRefusal | null {
  if (cfg.mode !== MODE_HYBRID) return 'config_not_hybrid';
  if (cfg.signers.length !== 1 || cfg.signerCosigners.length !== 1 || cfg.threshold !== 1) return 'config_one_signer_pair';
  if (cfg.guardians.length === 0) {
    if (cfg.guardianCosigners.length !== 0 || cfg.guardianThreshold !== 0) return 'config_guardians';
    // PQAccount._validateConfig rule 9 with no guardians: the recovery delay must be 0 (there is
    // no recovery to delay); any other value reverts InvalidConfig(9) and the account could never
    // be deployed (CORE-MINT 2026-12-10; wallet-core agrees).
    if (cfg.recoveryDelay !== 0) return 'config_recovery_delay';
    if (BigInt(cfg.signers[0] as Hex) === 0n || /^0x0{40}$/i.test(cfg.signerCosigners[0] as string)) return 'config_invalid';
    return null;
  }
  if (cfg.guardians.length > MAX_GUARDIANS || cfg.guardians.length < 2) return 'config_guardians';
  // Rule 9 with guardians: MIN_RECOVERY_DELAY (14 days) .. MAX_RECOVERY_DELAY (90 days).
  if (cfg.recoveryDelay < MIN_RECOVERY_DELAY_SEC || cfg.recoveryDelay > MAX_RECOVERY_DELAY_SEC) return 'config_recovery_delay';
  // With guardians, the config must be one the recovery service could ever co-sign into:
  // HYBRID, guardianThreshold >= 2, distinct classical keys (contract rules 12-17).
  const r = checkRecoveryConfig(cfg);
  if (r === 'new_config_guardian_threshold') return 'config_guardians';
  if (r === 'new_config_recovery_delay') return 'config_recovery_delay';
  if (r) return 'config_invalid';
  return null;
}

/** Solady LibClone minimal proxy init code hash (PQAccountFactory clones). */
export function cloneInitCodeHash(implementation: Address): Hex {
  return keccak256(
    `0x602c3d8160093d39f33d3d3d3d363d3d37363d73${getAddress(implementation).slice(2)}5af43d3d93803e602a57fd5bf3` as Hex,
  );
}

/** PQAccountFactory.getAddress(cfg, userSalt), offline. */
export function predictPqAccount(factory: Address, implementation: Address, cfg: PqConfigV2, userSalt: Hex): Address {
  const salt = keccak256(encodePacked(['bytes32', 'bytes32'], [localConfigHash(cfg), userSalt]));
  return getContractAddress({ opcode: 'CREATE2', from: getAddress(factory), salt: toBytes(salt), bytecodeHash: cloneInitCodeHash(implementation) });
}

export function createAccountData(cfg: PqConfigV2, userSalt: Hex): Hex {
  return encodeFunctionData({ abi: FACTORY_ABI, functionName: 'createAccount', args: [cfg as never, userSalt] });
}

/**
 * The hash the account signs (ERC-1271) to bind itself to identity subject `sub`:
 * keccak(abi.encode(BIND_TAG, keccak(sub), account, chainId, configHash, uint64 expiresAt)).
 *
 * `sub` is hashed as its exact UTF-8 text, whatever it looks like: an opaque id, an email-backed
 * id, or the 42-character address of a member who signs in with a wallet. The member app
 * (citrate-core `lanes/l0/pq_account_binding.rs`) hashes the same text; the vectors both sides
 * pin are in `test/pq-account/binding-subject.test.ts`. The hash is checked once, at bind time,
 * and is not stored: a binding row carries the subject itself.
 */
export function bindingHash(sub: string, account: Address, chainId: number, configHash: Hex, expiresAt: bigint): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'address' }, { type: 'uint256' }, { type: 'bytes32' }, { type: 'uint64' }],
      [BIND_TAG, keccak256(stringToBytes(sub)), getAddress(account), BigInt(chainId), configHash, expiresAt],
    ),
  );
}

/** PQAccount.erc1271Digest(hash) for `account` on `chainId`. */
export function erc1271Digest(account: Address, chainId: number, hash: Hex): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: 'bytes32' }, { type: 'address' }, { type: 'uint256' }, { type: 'bytes32' }],
      [ERC1271_TYPEHASH, getAddress(account), BigInt(chainId), hash],
    ),
  );
}

interface PqSig {
  index: number;
  pk: Hex;
  sig: Hex;
}

export function decodeAccountSignature(signature: Hex): { pq: PqSig[]; ecdsa: Hex[] } | null {
  if (!isHex(signature, { strict: true })) return null;
  try {
    const [pq, ecdsa] = decodeAbiParameters(SIGNATURE_PARAMS, signature);
    return { pq: pq.map((p) => ({ index: Number(p.index), pk: p.pk, sig: p.sig })), ecdsa: [...ecdsa] };
  } catch {
    return null;
  }
}

/**
 * What `PQAccount.isValidSignature(hash, signature)` decides for an account with config `cfg`
 * at `account` on `chainId`, computed locally (the account has no code yet). New-user configs
 * have exactly one signer pair, so exactly one (ML-DSA, EIP-191) pair must verify.
 */
export async function verifyCounterfactual1271(
  account: Address,
  chainId: number,
  cfg: PqConfigV2,
  hash: Hex,
  signature: Hex,
): Promise<boolean> {
  const d = decodeAccountSignature(signature);
  if (!d || d.pq.length !== 1 || d.ecdsa.length !== 1) return false;
  const p = d.pq[0] as PqSig;
  if (p.index !== 0) return false;
  const pk = toBytes(p.pk);
  if (pk.length !== MLDSA65_PUBLIC_KEY_BYTES) return false;
  if (keccak256(p.pk).toLowerCase() !== (cfg.signers[0] as Hex).toLowerCase()) return false;
  const digest = erc1271Digest(account, chainId, hash);
  if (!verifyMldsa65(pk, toBytes(digest), toBytes(p.sig), CTX_1271)) return false;
  const ecdsa = d.ecdsa[0] as Hex;
  if (!isHex(ecdsa) || ecdsa.length !== 2 + 65 * 2) return false;
  // Low-s only (PQAccount._ecdsaOk): a malleable twin must not count.
  if (BigInt(`0x${ecdsa.slice(66, 130)}`) > SECP256K1_HALF_N) return false;
  try {
    const who = await recoverAddress({ hash: toHex(eip191Digest(toBytes(digest))), signature: ecdsa });
    return who.toLowerCase() === (cfg.signerCosigners[0] as string).toLowerCase();
  } catch {
    return false;
  }
}
