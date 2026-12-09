---
created: 2026-12-09
branch: feat/sbt-attestor-mint
author: Larry Klosowski
status: active
---

# MemberSBTv2 attestor-path person tag and the fallback mint

Owner round 7 item 5: if STARK membership is not merged and green by the 2026-12-15 freeze,
the soak genesis cuts MemberSBTv2 in `MODE_ATTESTOR` (the AttestorRegistry fallback). This
document defines the person tag the identity service computes for that path and how the mint
is sent. Code: `src/sbt/`, `src/kyc-dedup.ts`. Contract: citrate-chain
`contracts/src/identity/MemberSBTv2.sol` (`mintByAttestor`, `attestorNullifier`).

## 1. The tag

`mintByAttestor(to, personTag)` carries `personTag` in public calldata, so it is a keyed PRF
output, never a plain hash of identity data.

```
personTag = HMAC-SHA256(K, "citrate-identity/sbt-person-tag/v1" 0x1f "name_dob" 0x1f
                           normaliseName(name) 0x1f normaliseDob(dob))
```

- `K` is the identity service's dedup key (`KYC_DEDUP_KEY_REF`, by reference only; a raw key
  is refused). The dedup index uses the same key under the domain `citrate-identity/dedup/v1`,
  so a dedup tag never equals a person tag.
- `name` and `dob` are what the document analyzer read off the document, never self-declared
  values (an applicant could otherwise pre-claim someone else's tag).
- Normalisation is the dedup index's: NFKD, combining marks removed, lowercase, letters and
  digits of every script, tokens sorted; date of birth as `YYMMDD`.
- The output is 32 bytes, used as a Solidity `bytes32`. A zero tag is refused (the contract
  refuses it too).
- When a case presents several documents, the smallest tag over the usable ones is taken.

The tag is fixed once per deduplicated person, at the person's first admission
(`kyc_dedup_sbt_tags`, unique on both the person and the tag). Later documents never re-tag a
person; erasure removes the row with the person. The tag of a minted person is public on chain.

Custody limit (soak): whoever runs the identity service can compute any person's tag. The
threshold follow-up (a TOPRF over the same input,
`ADR-2026-11-30-tok1b-cross-attestor-dedup-tag`) is not built. Rotating `K` re-tags every
person, so a rotation is a governed migration, never silent.

## 2. The nullifier

The contract derives the attestor-path nullifier from the tag:

```
limb_i = uint32( uint256(keccak256(abi.encode(keccak256("citrate-sbt/v1/attestor-nullifier"),
                                              personTag, i))) mod 0x7f000001 ),  i = 0..11
nullifier = limb_0 || ... || limb_11   (big endian, 48 bytes)
```

`src/sbt/person-tag.ts` reproduces it so the service checks `tokenOfNullifier` before it
submits. One tag gives one nullifier, and the registry's nullifier set refuses a second token
for the same person across attestors.

## 3. Test vectors

`test/fixtures/sbt/person-tag-vectors.json` (synthetic names; key `0x00..1f`, never a real
key). Computed outside this code base: tags with Python `hmac`, nullifiers with Foundry
`cast keccak`; the anvil test also checks every nullifier against the deployed
`MemberSBTv2.attestorNullifier`. citrate-chain#566 can pin the same vectors in a forge test.

| name | dob | personTag | attestorNullifier |
|---|---|---|---|
| Zofia Testowa-Kowal | 1991-04-17 | `0x6ae4c42e...a6928f4c` | `0x4c51a9d3...3e2b260f` |
| KOWAL  ZOFIA testowa | 910417 | same as above | same as above |
| Élodie Exemple | 2000-02-29 | `0x88892192...8b1a1690` | `0x41c46990...4776122c` |
| Тест Пример | 1985-12-02 | `0xdd4fac43...80294dae` | `0x0a39ac2e...6b606278` |

## 4. The mint

`MemberSBTv2.mintByAttestor` authorises `msg.sender`: the caller must be the KYC-individual
attestor in AttestorRegistry, the block-0 `role:InitialAttestor` PQAccount. So the UserOp's
sender is the attestor's PQAccount and the member's PQAccount is `to` (it may still be
counterfactual). No classical EOA signs or pays:

- calldata: `PQAccount.execute(MemberSBTv2, 0, mintByAttestor(member, personTag))`;
- nonce: EntryPoint 2D nonce with key = the tag's top 192 bits, so each person has a lane and
  two submissions for one person can never both execute;
- gas: paid by the Tok1bVerifyingPaymaster through the sponsorship service
  (citrate-bundler#16, ERC-7677), with the attestor account's `createAccount` calldata as the
  origin proof;
- signature: hybrid, `abi.encode(PQSig[], bytes[])`: ML-DSA-65 under
  `citrate-pq-account/v1/userop` plus the signer's own EIP-191 secp256k1 co-signature; both
  are verified locally before the op leaves.

Eligibility is the existing KYC logic: latest case `verified`, unexpired, adult; bound to a live
deduplicated person with a tag; a hybrid PQAccount bound on this chain. Idempotency: one row
per person, sub and account; the chain is read before every submission; the nonce lane.
Rate limits: per member at the route, `SBT_MINT_MAX_PER_HOUR` sends per attestor (at most the
registry's cap), the sponsor's own limits; a reverted mint backs off and a person gets at most
`MAX_SUBMISSIONS_PER_PERSON` sends before the row is refused for review. The worker re-runs the
KYC checks before every send. The sponsor may name only `SBT_MINT_PAYMASTER` (the block-0
Tok1bVerifyingPaymaster), with bounded paymaster gas. The audit log (hash-chained KYC audit) carries only
`keccak256(personTag)`, `keccak256(account)`, the UserOp and transaction hashes and the token id.

## 5. Attestor keys (soak)

The attestor account is HYBRID, threshold 1, with the service's signer pair at
`SBT_ATTESTOR_SIGNER_INDEX`. Its secret halves are two files placed at the soak key sitting
(`SBT_ATTESTOR_MLDSA_SEED_FILE`, a 32-byte FIPS 204 seed; `SBT_ATTESTOR_SECP_KEY_FILE`), mode
0400 or 0600 and owned by the service user, the same pattern as the sponsor seed (CUT-247).
At boot the service compares both public halves with the account's on-chain config and
refuses to mint on any mismatch.
