/**
 * The MemberSBTv2 attestor-path person tag (owner round 7 item 5: the AttestorRegistry
 * fallback mint for the soak).
 *
 * `MemberSBTv2.mintByAttestor(to, personTag)` puts `personTag` in PUBLIC calldata, so it must
 * be a keyed PRF output, never a plain hash of identity data (a dictionary over names and
 * dates of birth would invert a hash). For the soak the PRF is HMAC-SHA256 under the identity
 * service's single dedup key (KYC_DEDUP_KEY_REF, resolved by reference only; src/kyc-dedup.ts),
 * domain-separated from the dedup index:
 *
 *   personTag = HMAC-SHA256(dedupKey, "citrate-identity/sbt-person-tag/v1" 0x1f "name_dob"
 *                                     0x1f normaliseName(name) 0x1f normaliseDob(dob))
 *
 * as 32 big-endian bytes (a Solidity bytes32). The dedup index uses the domain
 * "citrate-identity/dedup/v1" under the same key, so a dedup tag never equals a person tag.
 * Inputs are the document-read name and date of birth only (never self-declared values; see
 * kyc-engine.ts dedupAttributesOf), normalised exactly like the dedup index.
 *
 * The contract derives the attestor-path nullifier from the tag
 * (`MemberSBTv2.attestorNullifier`): 12 KoalaBear limbs, limb i =
 * uint32(uint256(keccak256(abi.encode(ATTESTOR_NULLIFIER_TAG, personTag, i))) mod p), big
 * endian, 48 bytes. {@link attestorNullifier} reproduces it so the service can check
 * `tokenOfNullifier` before it submits. Test vectors: test/fixtures/sbt/person-tag-vectors.json
 * (shared with citrate-chain#566; spec docs/SBT_PERSON_TAG.md).
 *
 * Whoever runs the identity service can compute any person's tag (single-key custody). The
 * threshold follow-up (TOPRF, ADR-2026-11-30-tok1b-cross-attestor-dedup-tag) is not built.
 * Rotating the key re-tags every person, so a rotation is a governed migration, never silent.
 */
import { bytesToHex, encodeAbiParameters, hexToBytes, isHex, keccak256, toBytes, type Hex } from 'viem';

import { SBT_PERSON_TAG_DOMAIN, personTagOfValue, personTagValue, PersonTagError } from '../kyc-dedup.js';

export { SBT_PERSON_TAG_DOMAIN, personTagOfValue, personTagValue, PersonTagError };

/** MemberSBTv2.ATTESTOR_NULLIFIER_TAG = keccak256("citrate-sbt/v1/attestor-nullifier"). */
export const ATTESTOR_NULLIFIER_TAG: Hex = keccak256(toBytes('citrate-sbt/v1/attestor-nullifier'));
/** KoalaBear p = 2^31 - 2^24 + 1. */
export const KOALABEAR_P = 0x7f000001n;

/** The person tag of a document-read name and date of birth, or null when unusable. */
export function sbtPersonTag(key: Buffer, name: string | undefined, dob: string | undefined): Hex | null {
  const v = personTagValue(name, dob);
  return v === null ? null : personTagOfValue(key, v);
}

/** MemberSBTv2.attestorNullifier(personTag): 48 bytes, 12 canonical KoalaBear limbs. */
export function attestorNullifier(personTag: Hex): Hex {
  if (!isHex(personTag) || hexToBytes(personTag).length !== 32) throw new PersonTagError('person tag must be 32 bytes');
  const out = new Uint8Array(48);
  for (let i = 0; i < 12; i++) {
    const h = BigInt(
      keccak256(encodeAbiParameters([{ type: 'bytes32' }, { type: 'bytes32' }, { type: 'uint256' }], [ATTESTOR_NULLIFIER_TAG, personTag, BigInt(i)])),
    );
    const limb = Number(h % KOALABEAR_P);
    out[4 * i] = (limb >>> 24) & 0xff;
    out[4 * i + 1] = (limb >>> 16) & 0xff;
    out[4 * i + 2] = (limb >>> 8) & 0xff;
    out[4 * i + 3] = limb & 0xff;
  }
  return bytesToHex(out);
}

/** keccak256 of a tag: what logs and the audit trail carry instead of the tag itself. */
export function personTagRef(personTag: Hex): Hex {
  return keccak256(personTag);
}
