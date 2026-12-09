/**
 * The hybrid guardian signer releases a signature pair only after checking both
 * halves locally: ML-DSA-65 under the recovery context, and the secp256k1
 * EIP-191 signature recovering to the guardian's classical co-signer.
 */
import { describe, it, expect } from 'vitest';
import { bytesToHex, hexToBytes, keccak256, recoverMessageAddress, type Hex } from 'viem';

import { HybridGuardianSigner, GuardianSignerError } from '../../src/pq-recovery/signer.js';
import { verifyMldsa65, RECOVERY_CTX } from '../../src/pq-recovery/crypto.js';
import { TestHybridBackend } from './doubles.js';

const ACCOUNT = '0x1111111111111111111111111111111111111111' as const;
const DIGEST = keccak256(new TextEncoder().encode('recovery digest')) as Hex;

async function setup() {
  const backend = new TestHybridBackend();
  const keys = await backend.createKeyPair(ACCOUNT);
  backend.digests.push(hexToBytes(DIGEST));
  return { backend, keys, signer: new HybridGuardianSigner(backend) };
}

describe('HybridGuardianSigner', () => {
  it('returns both halves: a 3309-byte context-bound ML-DSA-65 signature and a 65-byte EIP-191 signature', async () => {
    const { keys, signer } = await setup();
    const out = await signer.signRecovery(keys, DIGEST);
    const ml = hexToBytes(out.mldsaSignature);
    expect(ml.length).toBe(3309);
    expect(verifyMldsa65(keys.mldsaPublicKey, hexToBytes(DIGEST), ml, RECOVERY_CTX)).toBe(true);
    expect(hexToBytes(out.ecdsaSignature).length).toBe(65);
    const who = await recoverMessageAddress({ message: { raw: DIGEST }, signature: out.ecdsaSignature });
    expect(who).toBe(keys.secpAddress);
  });

  it('refuses to release an ML-DSA signature that does not verify', async () => {
    const { backend, keys, signer } = await setup();
    backend.badMldsa = true;
    await expect(signer.signRecovery(keys, DIGEST)).rejects.toBeInstanceOf(GuardianSignerError);
  });

  it('refuses to release a classical signature from the wrong key', async () => {
    const { backend, keys, signer } = await setup();
    backend.badSecp = true;
    await expect(signer.signRecovery(keys, DIGEST)).rejects.toBeInstanceOf(GuardianSignerError);
  });

  it('refuses a digest that is not 32 bytes', async () => {
    const { keys, signer } = await setup();
    await expect(signer.signRecovery(keys, bytesToHex(new Uint8Array(31)))).rejects.toBeInstanceOf(GuardianSignerError);
  });

  it('refuses a public key that is not 1952 bytes', async () => {
    const { keys, signer } = await setup();
    await expect(
      signer.signRecovery({ ...keys, mldsaPublicKey: keys.mldsaPublicKey.subarray(1) }, DIGEST),
    ).rejects.toBeInstanceOf(GuardianSignerError);
  });
});
