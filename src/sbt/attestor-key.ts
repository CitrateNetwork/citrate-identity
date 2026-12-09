/**
 * The signer of the attestor's PQAccount (role:InitialAttestor, a block-0 hybrid PQAccount).
 *
 * The account is HYBRID with one counted signer pair: an ML-DSA-65 key whose keccak256 sits in
 * `signers()[index]`, AND that signer's own secp256k1 co-signer `signerCosigners()[index]`.
 * PQAccount.validateUserOp accepts the op only with both (owner policy: classical only when
 * backed by ML-DSA). This module never holds key bytes in memory longer than one signature and
 * never logs; it signs through a backend:
 *
 *  - `file` (soak): two key FILES placed at the soak key sitting, the same custody pattern the
 *    lead chose for the paymaster sponsor seed (CUT-247): mode 0400 or 0600, owned by the
 *    service user, never an env value. SBT_ATTESTOR_MLDSA_SEED_FILE holds the 32-byte FIPS 204
 *    seed (raw or 64 hex chars), SBT_ATTESTOR_SECP_KEY_FILE the 32-byte secp256k1 key.
 *  A KMS/HSM backend can implement {@link AttestorKeyBackend} later; none is wired (the
 *  recovery KMS account is dedicated to the recovery service, owner round 7 item 11).
 *
 * Every signature is verified locally before it leaves (ML-DSA under CTX_USEROP against the
 * account's public key; EIP-191 low-s recovering to the co-signer). At startup
 * {@link checkAttestorAccount} compares the keys with the account's on-chain config.
 */
import { createPrivateKey, sign as nodeSign, type KeyObject } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { bytesToHex, getAddress, hexToBytes, keccak256, recoverAddress, toHex, type Address, type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

import { MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, eip191Digest, verifyMldsa65 } from '../pq-recovery/crypto.js';
import { CTX_USEROP } from './userop.js';

export class AttestorKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AttestorKeyError';
  }
}

const SECP256K1_HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;

/** Signs inside the custody boundary. Public halves are known up front. */
export interface AttestorKeyBackend {
  readonly kind: 'file' | 'test';
  readonly mldsaPublicKey: Uint8Array;
  readonly cosigner: Address;
  /** ML-DSA-65 (pure, FIPS 204 context) over a 32-byte digest. */
  signMldsa(digest: Uint8Array, ctx: string): Promise<Uint8Array>;
  /** secp256k1 over the EIP-191 digest of `digest`, r || s || v (v 27/28). */
  signEip191(digest: Uint8Array): Promise<Uint8Array>;
}

export interface AttestorUserOpSignature {
  mldsaPublicKey: Hex;
  mldsaSignature: Hex;
  ecdsaSignature: Hex;
}

/** The hybrid signature for a UserOp hash; throws unless both halves verify locally. */
export async function signAttestorUserOp(backend: AttestorKeyBackend, opHash: Hex): Promise<AttestorUserOpSignature> {
  const d = hexToBytes(opHash);
  if (d.length !== 32) throw new AttestorKeyError('UserOp hash must be 32 bytes');
  const pk = backend.mldsaPublicKey;
  if (pk.length !== MLDSA65_PUBLIC_KEY_BYTES) throw new AttestorKeyError('ML-DSA-65 public key must be 1952 bytes');
  const ml = await backend.signMldsa(d, CTX_USEROP);
  if (ml.length !== MLDSA65_SIGNATURE_BYTES || !verifyMldsa65(pk, d, ml, CTX_USEROP)) {
    throw new AttestorKeyError('the ML-DSA-65 signature does not verify under the UserOp context');
  }
  const ec = await backend.signEip191(d);
  await checkEip191(ec, d, backend.cosigner);
  return { mldsaPublicKey: bytesToHex(pk), mldsaSignature: bytesToHex(ml), ecdsaSignature: bytesToHex(ec) };
}

async function checkEip191(sig: Uint8Array, digest: Uint8Array, expected: Address): Promise<void> {
  if (sig.length !== 65) throw new AttestorKeyError('classical signature is not 65 bytes');
  const s = BigInt(bytesToHex(sig.subarray(32, 64)));
  const v = sig[64];
  if (s === 0n || s > SECP256K1_HALF_N || (v !== 27 && v !== 28)) throw new AttestorKeyError('classical signature is not low-s');
  let who: Address;
  try {
    who = await recoverAddress({ hash: bytesToHex(eip191Digest(digest)), signature: bytesToHex(sig) });
  } catch {
    throw new AttestorKeyError('classical signature does not recover');
  }
  if (getAddress(who) !== getAddress(expected)) throw new AttestorKeyError('classical signature does not recover to the co-signer');
}

// ── file backend (soak) ─────────────────────────────────────────────────────

function readKeyFile(path: string, what: string): Buffer {
  let st;
  try {
    st = statSync(path);
  } catch {
    throw new AttestorKeyError(`${what} file is missing`);
  }
  if (!st.isFile()) throw new AttestorKeyError(`${what} is not a regular file`);
  if ((st.mode & 0o077) !== 0) throw new AttestorKeyError(`${what} file is readable by group or others (needs 0400 or 0600)`);
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    throw new AttestorKeyError(`${what} file is not owned by the service user`);
  }
  const raw = readFileSync(path);
  const text = raw.toString('utf8').trim();
  // Always a fresh buffer: `raw` is wiped below and must never alias the returned key.
  const bytes = /^(0x)?[0-9a-fA-F]{64}$/.test(text) ? Buffer.from(text.replace(/^0x/, ''), 'hex') : Buffer.from(raw);
  raw.fill(0);
  if (bytes.length !== 32) {
    bytes.fill(0);
    throw new AttestorKeyError(`${what} must hold exactly 32 bytes (raw or 64 hex characters)`);
  }
  return bytes;
}

/** PKCS#8 prefix of an ML-DSA-65 seed-only private key (OID 2.16.840.1.101.3.4.3.18, seed [0]). */
const MLDSA65_SEED_PKCS8_PREFIX = Buffer.from('3034020100300b0609608648016503040312042280' + '20', 'hex');

/** ML-DSA-65 key object from a FIPS 204 seed (OpenSSL 3.5+ / Node >= 24.7). */
function mldsaFromSeed(seed: Buffer): { key: KeyObject; pk: Uint8Array } {
  const der = Buffer.concat([MLDSA65_SEED_PKCS8_PREFIX, seed]);
  let key: KeyObject;
  try {
    key = createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  } finally {
    der.fill(0);
  }
  if (key.asymmetricKeyType !== ('ml-dsa-65' as string)) throw new AttestorKeyError('the seed did not load as an ML-DSA-65 key');
  const pub = (key.export({ format: 'jwk' }) as { pub?: string }).pub;
  if (!pub) throw new AttestorKeyError('this Node build cannot derive an ML-DSA-65 public key from a seed');
  return { key, pk: new Uint8Array(Buffer.from(pub, 'base64url')) };
}

export function loadFileAttestorBackend(mldsaSeedFile: string, secpKeyFile: string): AttestorKeyBackend {
  const seed = readKeyFile(mldsaSeedFile, 'SBT_ATTESTOR_MLDSA_SEED_FILE');
  let ml: { key: KeyObject; pk: Uint8Array };
  try {
    ml = mldsaFromSeed(seed);
  } finally {
    seed.fill(0);
  }
  const secp = readKeyFile(secpKeyFile, 'SBT_ATTESTOR_SECP_KEY_FILE');
  const ec = privateKeyToAccount(toHex(secp));
  secp.fill(0);
  return {
    kind: 'file',
    mldsaPublicKey: ml.pk,
    cosigner: ec.address,
    async signMldsa(digest, ctx) {
      const opts = { key: ml.key, context: Buffer.from(ctx, 'utf8') } as unknown as Parameters<typeof nodeSign>[2];
      return new Uint8Array(nodeSign(null, digest, opts));
    },
    async signEip191(digest) {
      // viem's `sign` over the EIP-191 digest returns low-s r || s || v.
      const sig = await ec.sign({ hash: bytesToHex(eip191Digest(digest)) });
      const b = hexToBytes(sig);
      if (b[64] === 0 || b[64] === 1) b[64] += 27;
      return b;
    },
  };
}

// ── on-chain config check ───────────────────────────────────────────────────

export interface AttestorAccountView {
  signers: readonly Hex[];
  signerCosigners: readonly Address[];
  threshold: number;
  mode: number;
}

/** Problems with using `backend` as signer `index` of an account whose config is `view`. */
export function checkAttestorAccount(view: AttestorAccountView, backend: AttestorKeyBackend, index: number): string[] {
  const p: string[] = [];
  if (view.mode !== 1) p.push('the attestor account is not HYBRID');
  if (view.threshold !== 1) p.push('the attestor account threshold is not 1 (one service signer cannot sign alone)');
  const slot = view.signers[index];
  if (!slot) p.push('SBT_ATTESTOR_SIGNER_INDEX is outside the signer set');
  else if (slot.toLowerCase() !== keccak256(bytesToHex(backend.mldsaPublicKey)).toLowerCase()) {
    p.push('the ML-DSA-65 key is not the account signer at SBT_ATTESTOR_SIGNER_INDEX');
  }
  const co = view.signerCosigners[index];
  if (!co || getAddress(co) !== getAddress(backend.cosigner)) p.push('the secp256k1 key is not that signer\'s co-signer');
  return p;
}
