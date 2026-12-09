/**
 * The MemberSBTv2 attestor-path person tag (docs/SBT_PERSON_TAG.md). Vectors are shared with
 * citrate-chain#566 and were computed outside this code base (Python hmac; Foundry cast keccak).
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { hexToBytes, keccak256, toBytes, type Hex } from 'viem';

import { dedupTags } from '../../src/kyc-dedup.js';
import {
  ATTESTOR_NULLIFIER_TAG,
  KOALABEAR_P,
  PersonTagError,
  SBT_PERSON_TAG_DOMAIN,
  attestorNullifier,
  personTagOfValue,
  personTagValue,
  sbtPersonTag,
} from '../../src/sbt/person-tag.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(HERE, '..', 'fixtures', 'sbt', 'person-tag-vectors.json'), 'utf8')) as {
  key: Hex;
  domain: string;
  vectors: { name: string; dob: string; value: string; personTag: Hex; dedupNameDobTag: Hex; attestorNullifier: Hex }[];
};
const KEY = Buffer.from(hexToBytes(V.key));

describe('person tag: HMAC-SHA256 under the dedup key, its own domain', () => {
  it('pins the domain strings', () => {
    expect(SBT_PERSON_TAG_DOMAIN).toBe('citrate-identity/sbt-person-tag/v1');
    expect(V.domain).toBe(SBT_PERSON_TAG_DOMAIN);
    expect(ATTESTOR_NULLIFIER_TAG).toBe(keccak256(toBytes('citrate-sbt/v1/attestor-nullifier')));
  });

  it('reproduces every shared vector (value, tag, nullifier)', () => {
    for (const v of V.vectors) {
      expect(personTagValue(v.name, v.dob)).toBe(v.value);
      expect(personTagOfValue(KEY, v.value)).toBe(v.personTag);
      expect(sbtPersonTag(KEY, v.name, v.dob)).toBe(v.personTag);
      expect(attestorNullifier(v.personTag)).toBe(v.attestorNullifier);
    }
  });

  it('two spellings of one document name give one tag; another date gives another', () => {
    expect(sbtPersonTag(KEY, 'Zofia Testowa-Kowal', '1991-04-17')).toBe(sbtPersonTag(KEY, 'KOWAL  ZOFIA testowa', '910417'));
    expect(sbtPersonTag(KEY, 'Zofia Testowa-Kowal', '1991-04-17')).not.toBe(sbtPersonTag(KEY, 'Zofia Testowa-Kowal', '1991-04-18'));
  });

  it('is never a dedup index tag (domain separation under the same key)', () => {
    for (const v of V.vectors) {
      const [t] = dedupTags([{ name: v.name, dob: v.dob }], KEY);
      const dedupHex = `0x${Buffer.from(t?.tag as string, 'base64url').toString('hex')}`;
      expect(dedupHex).toBe(v.dedupNameDobTag);
      expect(dedupHex).not.toBe(v.personTag);
    }
  });

  it('depends on the key: another key, another tag', () => {
    const other = Buffer.alloc(32, 7);
    expect(sbtPersonTag(other, 'Zofia Testowa-Kowal', '1991-04-17')).not.toBe(V.vectors[0]?.personTag);
  });

  it('refuses unusable inputs and wrong keys', () => {
    expect(sbtPersonTag(KEY, '', '1991-04-17')).toBeNull();
    expect(sbtPersonTag(KEY, 'Zofia', '17/04/1991')).toBeNull();
    expect(sbtPersonTag(KEY, 'Zofia', undefined)).toBeNull();
    expect(() => sbtPersonTag(Buffer.alloc(16), 'Zofia', '1991-04-17')).toThrow();
    expect(() => attestorNullifier('0x1234')).toThrow(PersonTagError);
  });

  it('the nullifier is 12 canonical KoalaBear limbs (48 bytes)', () => {
    for (const v of V.vectors) {
      const b = hexToBytes(attestorNullifier(v.personTag));
      expect(b.length).toBe(48);
      for (let i = 0; i < 12; i++) {
        const limb = (b[4 * i]! << 24) | (b[4 * i + 1]! << 16) | (b[4 * i + 2]! << 8) | b[4 * i + 3]!;
        expect(BigInt(limb >>> 0) < KOALABEAR_P).toBe(true);
      }
    }
  });
});
