/**
 * PQ recovery guardian crypto (ADR_PQ_ACCOUNTS 13.2).
 *
 * - FIPS 204 external mu: AWS KMS signs ML-DSA with MessageType=EXTERNAL_MU and
 *   takes no context parameter, so the service computes
 *     mu = SHAKE256(SHAKE256(pk, 64) || 0x00 || len(ctx) || ctx || M, 64)
 *   itself with the PQAccount recovery context. That binds the same context the
 *   contract's MLDSA65.verify(pk, sig, CTX_RECOVERY, digest) checks.
 * - ML-DSA-65 verification uses Node's built-in ML-DSA (OpenSSL 3.5+, Node >= 24),
 *   with the FIPS 204 context option. It is the local check before any signature
 *   leaves the service.
 * - The classical half is EIP-191 (`personal_sign` over the 32-byte digest), which
 *   is what PQAccount._ecdsaOk recovers.
 *
 * Nothing here logs. Inputs and outputs are key material or signatures.
 */
import { createHash, createPublicKey, generateKeyPairSync, sign as nodeSign, verify as nodeVerify, type KeyObject } from 'node:crypto';
import { concat, keccak256, toBytes, type Hex } from 'viem';

/** PQAccount CTX_RECOVERY (contracts/src/aa/pq/PQAccount.sol). */
export const RECOVERY_CTX = 'citrate-pq-account/v1/recovery';
export const MLDSA65_PUBLIC_KEY_BYTES = 1952;
export const MLDSA65_SIGNATURE_BYTES = 3309;
export const MU_BYTES = 64;
/** PQAccount.MIN_RECOVERY_DELAY = 14 days. */
export const MIN_RECOVERY_DELAY_SEC = 1_209_600;

const EIP191_PREFIX_32 = toBytes('\x19Ethereum Signed Message:\n32');

function shake256(parts: Uint8Array[], outputLength: number): Uint8Array {
  const h = createHash('shake256', { outputLength });
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

function ctxBytes(ctx: string | Uint8Array): Uint8Array {
  const b = typeof ctx === 'string' ? new TextEncoder().encode(ctx) : ctx;
  if (b.length > 255) throw new Error('FIPS 204 context is at most 255 bytes');
  return b;
}

/** FIPS 204 mu for a pure (non-prehash) ML-DSA signature of `message` under `ctx`. */
export function computeMu(publicKey: Uint8Array, message: Uint8Array, ctx: string | Uint8Array): Uint8Array {
  if (publicKey.length !== MLDSA65_PUBLIC_KEY_BYTES) throw new Error('ML-DSA-65 public key must be 1952 bytes');
  if (message.length !== 32) throw new Error('recovery digest must be 32 bytes');
  const c = ctxBytes(ctx);
  const tr = shake256([publicKey], 64);
  return shake256([tr, Uint8Array.of(0, c.length), c, message], MU_BYTES);
}

/** ML-DSA-65 verify of `signature` over `message` with FIPS 204 context `ctx`. Never throws. */
export function verifyMldsa65(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  ctx: string | Uint8Array,
): boolean {
  if (publicKey.length !== MLDSA65_PUBLIC_KEY_BYTES || signature.length !== MLDSA65_SIGNATURE_BYTES) return false;
  try {
    const key = createPublicKey({
      key: { kty: 'AKP', alg: 'ML-DSA-65', pub: Buffer.from(publicKey).toString('base64url') },
      format: 'jwk',
    } as unknown as Parameters<typeof createPublicKey>[0]);
    // `context` is the FIPS 204 ctx (Node >= 24.7); @types/node 22 does not type it yet.
    const opts = { key, context: Buffer.from(ctxBytes(ctx)) } as unknown as Parameters<typeof nodeVerify>[2];
    return nodeVerify(null, message, opts, signature);
  } catch {
    return false;
  }
}

/**
 * True when this Node build verifies ML-DSA-65 with a FIPS 204 context (Node >= 24.7).
 * The service refuses to start signing without it (routes.ts): a signature that
 * cannot be checked locally is never released.
 */
export function mldsaSupported(): boolean {
  try {
    const gen = generateKeyPairSync as unknown as (t: string) => { publicKey: KeyObject; privateKey: KeyObject };
    const { publicKey, privateKey } = gen('ml-dsa-65');
    const msg = new Uint8Array(32);
    const opts = { key: privateKey, context: Buffer.from(RECOVERY_CTX) } as unknown as Parameters<typeof nodeSign>[2];
    const sig = new Uint8Array(nodeSign(null, msg, opts));
    const pub = (publicKey.export({ format: 'jwk' }) as { pub?: string }).pub ?? '';
    const raw = new Uint8Array(Buffer.from(pub, 'base64url'));
    return verifyMldsa65(raw, msg, sig, RECOVERY_CTX) && !verifyMldsa65(raw, msg, sig, 'citrate-pq-account/v1/1271');
  } catch {
    return false;
  }
}

/** keccak256("\x19Ethereum Signed Message:\n32" || digest): what the classical co-signer signs. */
export function eip191Digest(digest: Uint8Array): Uint8Array {
  if (digest.length !== 32) throw new Error('digest must be 32 bytes');
  return toBytes(keccak256(concat([EIP191_PREFIX_32, digest])));
}

/** The guardian slot PQAccount stores: keccak256 of the ML-DSA-65 public key. */
export function guardianKeyHash(publicKey: Uint8Array): Hex {
  return keccak256(publicKey);
}
