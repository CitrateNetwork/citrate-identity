/**
 * ADR_PQ_ACCOUNTS 13.2: the service computes the FIPS 204 mu itself (KMS signs
 * EXTERNAL_MU and takes no context), so the context the contract checks is bound
 * only if this formula is exactly right. The vector in
 * test/fixtures/pq-recovery-mu-kat.json was produced by OpenSSL 3.6.2 (see its
 * `_source`): OpenSSL signed our mu as an external mu, and OpenSSL's own
 * context-bound verify (which derives mu itself) accepted it.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { verify as nodeVerify, createPublicKey } from 'node:crypto';
import { bytesToHex, hexToBytes, keccak256, concat, toBytes } from 'viem';

import {
  computeMu,
  mldsaSupported,
  verifyMldsa65,
  eip191Digest,
  guardianKeyHash,
  RECOVERY_CTX,
  MLDSA65_PUBLIC_KEY_BYTES,
  MLDSA65_SIGNATURE_BYTES,
} from '../../src/pq-recovery/crypto.js';

const kat = JSON.parse(readFileSync(join(__dirname, '..', 'fixtures', 'pq-recovery-mu-kat.json'), 'utf8')) as {
  ctx: string;
  publicKey: string;
  digest: string;
  mu: string;
  signature: string;
};
const pk = hexToBytes(`0x${kat.publicKey}`);
const digest = hexToBytes(`0x${kat.digest}`);
const sig = hexToBytes(`0x${kat.signature}`);

describe('pq-recovery mu (FIPS 204 external mu)', () => {
  it('uses the contract recovery context and FIPS 204 sizes', () => {
    expect(RECOVERY_CTX).toBe('citrate-pq-account/v1/recovery');
    expect(kat.ctx).toBe(RECOVERY_CTX);
    expect(pk.length).toBe(MLDSA65_PUBLIC_KEY_BYTES);
    expect(sig.length).toBe(MLDSA65_SIGNATURE_BYTES);
  });

  it('matches the OpenSSL 3.6 known-answer vector', () => {
    expect(bytesToHex(computeMu(pk, digest, RECOVERY_CTX))).toBe(`0x${kat.mu}`);
  });

  it('the vector signature (signed over mu) verifies as a context-bound signature over the digest', () => {
    const key = createPublicKey({ key: { kty: 'AKP', alg: 'ML-DSA-65', pub: Buffer.from(pk).toString('base64url') }, format: 'jwk' } as never);
    expect(nodeVerify(null, digest, { key, context: Buffer.from(RECOVERY_CTX) } as never, sig)).toBe(true);
    expect(verifyMldsa65(pk, digest, sig, RECOVERY_CTX)).toBe(true);
  });

  it('a different context, digest or key changes mu and fails verification', () => {
    expect(bytesToHex(computeMu(pk, digest, 'citrate-pq-account/v1/1271'))).not.toBe(`0x${kat.mu}`);
    expect(verifyMldsa65(pk, digest, sig, 'citrate-pq-account/v1/userop')).toBe(false);
    const other = new Uint8Array(digest);
    other[0] = other[0]! ^ 1;
    expect(verifyMldsa65(pk, other, sig, RECOVERY_CTX)).toBe(false);
  });

  it('this runtime verifies ML-DSA-65 with a context (the service refuses to start without it)', () => {
    expect(mldsaSupported()).toBe(true);
  });

  it('rejects malformed inputs instead of computing over them', () => {
    expect(() => computeMu(pk.subarray(1), digest, RECOVERY_CTX)).toThrow();
    expect(() => computeMu(pk, digest.subarray(1), RECOVERY_CTX)).toThrow();
    expect(verifyMldsa65(pk.subarray(1), digest, sig, RECOVERY_CTX)).toBe(false);
    expect(verifyMldsa65(pk, digest, sig.subarray(1), RECOVERY_CTX)).toBe(false);
  });
});

describe('pq-recovery classical half and key hash', () => {
  it('EIP-191 digest = keccak256("\\x19Ethereum Signed Message:\\n32" || digest)', () => {
    const want = keccak256(concat([toBytes('\x19Ethereum Signed Message:\n32'), digest]));
    expect(bytesToHex(eip191Digest(digest))).toBe(want);
  });

  it('guardian key hash = keccak256(ML-DSA public key), as PQAccount stores it', () => {
    expect(guardianKeyHash(pk)).toBe(keccak256(pk));
  });
});
