/**
 * TOK1B I2-3: the attestor's transaction signer, by key REFERENCE only.
 *
 * Custody is the owner's (I1-3 write-up, codex/LOG.md 2026-11-30T01:52Z): a non-exportable
 * secp256k1 key in a KMS or HSM whose address governance registers in AttestorRegistry.
 * This service never holds the key. It names the key by reference
 * (`ATTESTOR_SIGNING_KEY_REF`, kms://... or op://<vault>/<item>/<field>) and asks an
 * injected {@link AttestorSigningBackend} to sign 32-byte digests inside the custody
 * boundary.
 *
 * Fail closed: no reference, a malformed reference, a raw key in the environment, no
 * backend, no expected attestor address, or a backend whose key or signatures do not match
 * the expected address all throw before anything is signed or sent. No backend ships in
 * this module (the owner has not provisioned one), so in every deployed environment today
 * the attestor client cannot be constructed.
 */

import { getAddress, isAddress, recoverAddress, type Address, type Hex } from 'viem';

export class AttestorKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AttestorKeyError';
  }
}

/** secp256k1 group order; signatures must be low-s (EIP-2). */
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

export interface RecoverableSignature {
  r: Hex;
  s: Hex;
  /** Recovery id, 0 or 1. */
  yParity: 0 | 1;
}

/** A KMS/HSM backend (owner infra, I1-3). Signs inside the custody boundary. */
export interface AttestorSigningBackend {
  /** The address of the key `ref` names (from its public key). */
  getAddress(ref: string): Promise<Address>;
  /** Signs a 32-byte digest with the key `ref` names; low-s, with recovery id. */
  signDigest(ref: string, digest: Hex): Promise<RecoverableSignature>;
}

export interface AttestorSigner {
  /** The reference, for audit. Never key material. */
  readonly keyRef: string;
  readonly address: Address;
  signDigest(digest: Hex): Promise<RecoverableSignature>;
}

const REF_RE = /^(op:\/\/[^/\s]+\/[^/\s]+\/[^/\s]+|kms:\/\/\S+)$/;
const RAW_KEY_VARS = ['ATTESTOR_SIGNING_KEY', 'ATTESTOR_PRIVATE_KEY'];
const DIGEST_RE = /^0x[0-9a-fA-F]{64}$/;

/**
 * Builds the signer from `ATTESTOR_SIGNING_KEY_REF` and `ATTESTOR_ADDRESS` (the address
 * governance registered). Checks the backend's key address against it before returning.
 */
export async function resolveAttestorSigner(
  env: NodeJS.ProcessEnv,
  opts: { backend?: AttestorSigningBackend },
): Promise<AttestorSigner> {
  for (const v of RAW_KEY_VARS) {
    if (env[v] !== undefined) {
      throw new AttestorKeyError(`${v} is set; the attestor key is taken by reference only (ATTESTOR_SIGNING_KEY_REF)`);
    }
  }
  const ref = env.ATTESTOR_SIGNING_KEY_REF?.trim();
  if (!ref) throw new AttestorKeyError('ATTESTOR_SIGNING_KEY_REF is unset (kms://... or op://<vault>/<item>/<field>); attestor disabled');
  if (!REF_RE.test(ref)) throw new AttestorKeyError('ATTESTOR_SIGNING_KEY_REF is not a kms:// or op:// reference');
  const expectedRaw = env.ATTESTOR_ADDRESS?.trim();
  if (!expectedRaw || !isAddress(expectedRaw)) {
    throw new AttestorKeyError('ATTESTOR_ADDRESS (the governed-in attestor address) is unset or malformed');
  }
  const expected = getAddress(expectedRaw);
  const backend = opts.backend;
  if (!backend) throw new AttestorKeyError('no signing backend is wired for ATTESTOR_SIGNING_KEY_REF; refusing (fail closed)');

  const actual = getAddress(await backend.getAddress(ref));
  if (actual !== expected) {
    throw new AttestorKeyError(`the referenced key's address ${actual} is not ATTESTOR_ADDRESS ${expected}`);
  }

  return {
    keyRef: ref,
    address: expected,
    async signDigest(digest: Hex): Promise<RecoverableSignature> {
      if (!DIGEST_RE.test(digest)) throw new AttestorKeyError('digest must be 32 bytes');
      const sig = await backend.signDigest(ref, digest);
      await checkSignature(sig, digest, expected);
      return sig;
    },
  };
}

/** A backend's signature must be well formed, low-s and recover to the attestor. */
export async function checkSignature(sig: RecoverableSignature, digest: Hex, expected: Address): Promise<void> {
  const s = BigInt(sig.s);
  const r = BigInt(sig.r);
  if (r <= 0n || r >= SECP256K1_N || s <= 0n || s > SECP256K1_N / 2n) {
    throw new AttestorKeyError('backend signature is out of range or not low-s');
  }
  if (sig.yParity !== 0 && sig.yParity !== 1) throw new AttestorKeyError('backend signature has no recovery id');
  const who = await recoverAddress({ hash: digest, signature: { r: sig.r, s: sig.s, yParity: sig.yParity } });
  if (getAddress(who) !== expected) throw new AttestorKeyError('backend signature does not recover to the attestor address');
}
