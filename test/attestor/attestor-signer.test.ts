/**
 * TOK1B I2-3: the attestor key is used by reference only and everything fails closed with
 * no key provisioned (I1-3 custody is the owner's). The backend here is a test double over a
 * key generated per run; no real key, reference or vault item is used.
 */
import { describe, expect, it } from 'vitest';
import { keccak256, toHex, type Address, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount, sign } from 'viem/accounts';
import {
  AttestorKeyError,
  resolveAttestorSigner,
  type AttestorSigningBackend,
} from '../../src/attestor/attestor-signer.js';

const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const REF = 'kms://test-only/attestor-key';

function backend(pk: Hex = generatePrivateKey()): AttestorSigningBackend & { address: Address; calls: number } {
  const acct = privateKeyToAccount(pk);
  const b = {
    address: acct.address,
    calls: 0,
    async getAddress() {
      return acct.address;
    },
    async signDigest(_ref: string, digest: Hex) {
      b.calls++;
      const s = await sign({ hash: digest, privateKey: pk });
      return { r: s.r, s: s.s, yParity: (s.yParity ?? 0) as 0 | 1 };
    },
  };
  return b;
}

const digest = keccak256(toHex('tok1b-i2-3 synthetic digest'));

describe('attestor signer: by reference, fail closed', () => {
  it('refuses with no reference, a malformed reference, or a raw key in the env', async () => {
    const b = backend();
    await expect(resolveAttestorSigner({ ATTESTOR_ADDRESS: b.address }, { backend: b })).rejects.toThrow(AttestorKeyError);
    await expect(
      resolveAttestorSigner({ ATTESTOR_SIGNING_KEY_REF: '0x' + '11'.repeat(32), ATTESTOR_ADDRESS: b.address }, { backend: b }),
    ).rejects.toThrow(/not a kms:\/\/ or op:\/\/ reference/);
    await expect(
      resolveAttestorSigner(
        { ATTESTOR_SIGNING_KEY: '0x' + '11'.repeat(32), ATTESTOR_SIGNING_KEY_REF: REF, ATTESTOR_ADDRESS: b.address },
        { backend: b },
      ),
    ).rejects.toThrow(/by reference only/);
    await expect(
      resolveAttestorSigner({ ATTESTOR_PRIVATE_KEY: 'x', ATTESTOR_SIGNING_KEY_REF: REF, ATTESTOR_ADDRESS: b.address }, { backend: b }),
    ).rejects.toThrow(/by reference only/);
  });

  it('refuses with no backend wired or no governed-in address', async () => {
    const b = backend();
    await expect(resolveAttestorSigner({ ATTESTOR_SIGNING_KEY_REF: REF, ATTESTOR_ADDRESS: b.address }, {})).rejects.toThrow(
      /no signing backend/,
    );
    await expect(resolveAttestorSigner({ ATTESTOR_SIGNING_KEY_REF: REF }, { backend: b })).rejects.toThrow(/ATTESTOR_ADDRESS/);
  });

  it('refuses a referenced key whose address is not the governed-in attestor', async () => {
    const b = backend();
    const other = backend();
    await expect(
      resolveAttestorSigner({ ATTESTOR_SIGNING_KEY_REF: REF, ATTESTOR_ADDRESS: other.address }, { backend: b }),
    ).rejects.toThrow(/is not ATTESTOR_ADDRESS/);
  });

  it('signs through the backend and checks each signature recovers to the attestor', async () => {
    const b = backend();
    const s = await resolveAttestorSigner({ ATTESTOR_SIGNING_KEY_REF: REF, ATTESTOR_ADDRESS: b.address }, { backend: b });
    expect(s.keyRef).toBe(REF);
    expect(s.address).toBe(b.address);
    const sig = await s.signDigest(digest);
    expect(BigInt(sig.s) <= N / 2n).toBe(true);
    expect(b.calls).toBe(1);
    await expect(s.signDigest('0x1234' as Hex)).rejects.toThrow(/32 bytes/);
  });

  it('rejects a backend that signs with another key or returns a high-s signature', async () => {
    const good = backend();
    const rogue = backend();
    const swapped: AttestorSigningBackend = { getAddress: good.getAddress, signDigest: rogue.signDigest };
    const s1 = await resolveAttestorSigner({ ATTESTOR_SIGNING_KEY_REF: REF, ATTESTOR_ADDRESS: good.address }, { backend: swapped });
    await expect(s1.signDigest(digest)).rejects.toThrow(/does not recover/);

    const highS: AttestorSigningBackend = {
      getAddress: good.getAddress,
      async signDigest(ref, d) {
        const sig = await good.signDigest(ref, d);
        return { r: sig.r, s: toHex(N - BigInt(sig.s), { size: 32 }), yParity: (1 - sig.yParity) as 0 | 1 };
      },
    };
    const s2 = await resolveAttestorSigner({ ATTESTOR_SIGNING_KEY_REF: REF, ATTESTOR_ADDRESS: good.address }, { backend: highS });
    await expect(s2.signDigest(digest)).rejects.toThrow(/low-s/);
  });
});
