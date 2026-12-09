/**
 * The hybrid recovery guardian signer (ADR_PQ_ACCOUNTS 13.2), by key REFERENCE only.
 *
 * Same custody pattern as src/attestor/attestor-signer.ts: the keys are
 * non-exportable in a KMS/HSM, this service holds `kms://...` references, and an
 * injected {@link HybridGuardianBackend} signs inside the custody boundary. One
 * guardian = an ML-DSA-65 key AND a secp256k1 key; an approval counts on-chain only
 * with both (owner D1), so this signer always produces both or nothing.
 *
 * Before releasing anything it verifies both halves locally: the ML-DSA-65
 * signature against the stored public key under the recovery context, and the
 * EIP-191 signature recovering (low-s) to the guardian's classical address.
 * No backend ships for tests or dev in src/: without a configured backend the
 * service refuses (service.ts), it never falls back to an in-process key.
 */
import { bytesToHex, getAddress, hexToBytes, isHex, recoverAddress, type Address, type Hex } from 'viem';

import {
  computeMu,
  eip191Digest,
  verifyMldsa65,
  MLDSA65_PUBLIC_KEY_BYTES,
  MLDSA65_SIGNATURE_BYTES,
  RECOVERY_CTX,
} from './crypto.js';

export class GuardianSignerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GuardianSignerError';
  }
}

const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

/** What a backend returns when it creates the pair for one account. References and public data only. */
export interface HybridGuardianKeyPair {
  mldsaKeyRef: string;
  secpKeyRef: string;
  /** Raw FIPS 204 ML-DSA-65 public key, 1952 bytes. */
  mldsaPublicKey: Uint8Array;
  secpAddress: Address;
}

/** A KMS/HSM backend. Signs inside the custody boundary; never returns private key bytes. */
export interface HybridGuardianBackend {
  /** For audit only (e.g. 'aws-kms'). */
  readonly kind: string;
  /** Creates one ML-DSA-65 and one secp256k1 signing key for `account`. */
  createKeyPair(account: Address): Promise<HybridGuardianKeyPair>;
  /** ML-DSA-65 signature (3309 bytes) over an externally computed 64-byte mu. */
  signMldsaExternalMu(keyRef: string, mu: Uint8Array): Promise<Uint8Array>;
  /** secp256k1 signature over a 32-byte digest as r || s || v (65 bytes, v in {27, 28}). */
  signSecpDigest(keyRef: string, digest32: Uint8Array): Promise<Uint8Array>;
  /** Schedules the key for deletion (KMS waiting period applies). */
  scheduleKeyDeletion(keyRef: string): Promise<void>;
}

export interface GuardianSignature {
  mldsaSignature: Hex;
  ecdsaSignature: Hex;
}

export class HybridGuardianSigner {
  constructor(private readonly backend: HybridGuardianBackend) {}

  get kind(): string {
    return this.backend.kind;
  }

  /** Signs a recovery digest with both halves; throws unless both verify locally. */
  async signRecovery(
    keys: Pick<HybridGuardianKeyPair, 'mldsaKeyRef' | 'secpKeyRef' | 'mldsaPublicKey' | 'secpAddress'>,
    digest: Hex,
  ): Promise<GuardianSignature> {
    if (!isHex(digest) || hexToBytes(digest).length !== 32) throw new GuardianSignerError('digest must be 32 bytes');
    if (keys.mldsaPublicKey.length !== MLDSA65_PUBLIC_KEY_BYTES) {
      throw new GuardianSignerError('stored ML-DSA-65 public key is not 1952 bytes');
    }
    const d = hexToBytes(digest);

    const mu = computeMu(keys.mldsaPublicKey, d, RECOVERY_CTX);
    const ml = await this.backend.signMldsaExternalMu(keys.mldsaKeyRef, mu);
    if (ml.length !== MLDSA65_SIGNATURE_BYTES || !verifyMldsa65(keys.mldsaPublicKey, d, ml, RECOVERY_CTX)) {
      throw new GuardianSignerError('backend ML-DSA-65 signature does not verify under the recovery context');
    }

    const ec = await this.backend.signSecpDigest(keys.secpKeyRef, eip191Digest(d));
    await checkEip191(ec, d, getAddress(keys.secpAddress));

    return { mldsaSignature: bytesToHex(ml), ecdsaSignature: bytesToHex(ec) };
  }
}

/** A 65-byte r||s||v signature must be low-s and recover (EIP-191 over `digest`) to `expected`. */
async function checkEip191(sig: Uint8Array, digest: Uint8Array, expected: Address): Promise<void> {
  if (sig.length !== 65) throw new GuardianSignerError('backend classical signature is not 65 bytes');
  const r = BigInt(bytesToHex(sig.subarray(0, 32)));
  const s = BigInt(bytesToHex(sig.subarray(32, 64)));
  const v = sig[64]!;
  if (r <= 0n || r >= SECP256K1_N || s <= 0n || s > SECP256K1_N / 2n || (v !== 27 && v !== 28)) {
    throw new GuardianSignerError('backend classical signature is out of range or not low-s');
  }
  let who: Address;
  try {
    who = await recoverAddress({ hash: bytesToHex(eip191Digest(digest)), signature: bytesToHex(sig) });
  } catch {
    throw new GuardianSignerError('backend classical signature does not recover');
  }
  if (getAddress(who) !== expected) {
    throw new GuardianSignerError('backend classical signature does not recover to the guardian co-signer');
  }
}
