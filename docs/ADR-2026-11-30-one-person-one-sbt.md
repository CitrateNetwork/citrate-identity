---
created: 2026-11-30
branch: docs/tok1b-i1-1-one-person-one-sbt
author: Larry Klosowski
status: proposed
planset: tok1b-mainnet (citrate-federation branch planset/tok1b-mainnet)
work-package: TOK1B-I1-1
invariants: INV-I1, INV-I2, INV-I3, INV-I6, INV-I7, INV-W1, INV-W3, INV-W4, INV-W5, INV-W6, assumption A-1
---

# ADR: one natural person, one live membership token

## Status

Proposed (TOK1B ID-S1, WP I1-1). It records the identity model that the TOK1B planset
(02_ARCHITECTURE section 2) and white paper v0.4 (H.3, H.4, G.7, G.8) already describe, so
that the attestor code in this repository (deduplication I1-2, signing I1-3, the SD-JWT VC
export I1-4, the KYB tier I1-5, the adult check X-1 and sanctions re-screening X-2) has one
rule to implement. It also freezes the "identity ADR" that GROW F9 in citrate-core
`docs/CLUSTER_REWARDS_SPEC.md` waits on, and resolves that spec's "no privileged org path"
rule against the TOK1B institution pool (section 6).

## Context

- Consensus weight and governance votes in TOK1B belong to a verified person, not to a machine
  or a balance (paper H.3, G.7). That only resists Sybil attacks if one person cannot hold two
  live tokens. The ledger cannot check this; it is assumption A-1, and the attestor carries it.
- Today the in-house KYC engine (`src/kyc-engine.ts`) decides per case. Nothing links two cases
  of the same person: `blindIndex` in `src/kyc-crypto.ts` exists but no caller uses it, so the
  same person can pass verification twice.
- The chain side (AttestorRegistry, MemberSBT v2, nullifiers) is specified in the planset and
  built in ID-S2 and ID-S3 in citrate-chain. This repository is the attestor.

## Decision

### 1. The unit is the natural person

1. A natural person may hold at most one live membership credential from an attestor, and so at
   most one live membership token (MemberSBT). "Live" means not expired and not revoked.
2. A credential is issued only to the verified person, for their own use. It cannot be
   transferred, sold, lent or held by a sponsor (INV-I6). A sponsor may pay a member's
   onboarding costs (the "gift membership" flow), but the credential, the holder secret and the
   token are the member's own.
3. Only adults may hold a credential (X-1; paper D.9 "Minors"). The attestor refuses issuance
   when the document date of birth shows the applicant is under 18 on the decision date, and
   when no date of birth can be read.
4. An institution is not a person. It never receives a membership credential or a MemberSBT.
   It may receive an organisation credential through the KYB tier (section 6).

### 2. The attestor deduplicates before it signs (I1-2)

1. Before signing a credential, the attestor computes a keyed index over the person's
   normalised attributes: normalised name plus date of birth, and, where a document carries one,
   the national identity number with its issuing country. It computes this for every document
   the person presents, and checks all of them against the index.
2. The index is a keyed hash (HMAC-SHA-256 with a key used only for this index, domain
   separated per attribute class). The key is held in a KMS or secret store and the service
   resolves it by reference; it never sits in the repository, in a plain environment value, in
   logs or in tests. Without the key the index reveals nothing, and nobody can test a guessed
   name and date of birth against it offline.
3. A hit links the case to the existing person record. A case linked to a person who already
   holds a live credential is refused for new issuance. A human reviewer cannot override this
   into a second credential; the only ways forward are a renewal with continuity (item 4) or the
   recovery path (item 5). One exception is evidence-backed: when a name and date of birth hit
   meets national identity numbers from the same issuing country on both records and they
   differ, the case is a possible namesake, not a duplicate. It is refused for automatic
   issuance and held for dual-control review, which may record the two as distinct persons.
   Without national identity numbers on both records there is no such evidence, so a name and
   date of birth hit is treated as the same person (fail closed): the applicant is refused as
   a duplicate and can come back with a national identity document.
4. **Renewal continuity.** A renewal, or a second document for an existing person, is accepted
   only with a zero-knowledge proof (`renewal_continuity`) that the new credential commitment
   uses the same holder secret as the person's existing commitment. The nullifier
   `N = H(secret, "citrate-sbt")` is then the same, and MemberSBT v2 refuses a second mint for
   it (INV-I2, INV-I3). A renewal with a new secret is refused. Until the circuit and its
   verifier exist (ID-S3), the verifier is absent and every renewal fails closed (refused for
   automatic issuance, held for review).
5. **Lost secret (recovery).** A member who has lost the holder secret cannot prove continuity.
   The attestor then revokes the old credential first, and a new credential with a new secret is
   issued against the same person record only after the revocation is recorded on the ledger and
   the revocation time limit d (30 days) has passed, so the old token has lost its weight
   (INV-W1, INV-I7) before the new token can gain any. Payout claims by the old token already
   stop when the revocation is recorded, because every claim needs a fresh non-revocation proof
   (INV-I5). The old nullifier stays used for ever.
6. **No one-to-many face search.** Verification stays one-to-one (live face against the
   document portrait), and the face image is destroyed after the decision (published biometric
   retention schedule, `docs/BIOMETRIC_RETENTION_SCHEDULE.md`). A biometric search across all
   members would contradict that posture, would be biometric identification under the EU AI Act,
   and is rejected (alternatives, below).
7. The index is personal data (pseudonymous). It is kept while the person has a live or
   recoverable credential plus the retention window of the identity record, and it is erased
   with the person record. It is never exported, never written on chain and never put in a
   credential.
   Erasing a person record while its credential is live or recoverable first revokes the
   credential (the revocation recorded on the ledger), and no new credential issues against
   an erased record's attributes before d has passed. Otherwise an erasure request followed
   by re-enrolment with a new secret would yield two live tokens.

### 3. What leaves the attestor

1. On chain: only the hiding commitment to the credential, with at least 128 bits of
   randomness, in the AttestorRegistry commitment tree, and later revocations. No identity
   attribute, document, biometric, index value or hash of any of them (INV-I1).
2. To the member: the credential (EIP-712 attestation, I1-3, and an SD-JWT VC, I1-4) asserting
   only that the holder is verified, is an adult, has no other credential the attestor has
   detected, and is unexpired. Selectively disclosable claims carry no name, date of birth,
   document number or nationality.

### 4. Revocation and re-screening

Live credentials are re-screened against sanctions lists (X-2). On a designation or proven
fraud the attestor revokes. A revocation must reach the ledger within a bounded time, so that
weight ends within d (INV-I7). The attestor records the revocation decision time and alerts when
a decided revocation has not been published inside its limit.

### 5. What this ADR does not decide

- The proof system (I2-1 ADR) and the circuits (ID-S3).
- Cross-attestor deduplication (threshold OPRF tag, I2-5). Until it lands, admission is
  single-attestor per document class (planset 02 section 2.2).
- SALT amounts of any kind (bonds, grants, stakes). They belong to the chain lane and
  `salt-economics.toml`.

### 6. Institutions, and the "no org path" conflict

citrate-core `docs/CLUSTER_REWARDS_SPEC.md` ("Organizations = groups", owner 2026-09-01) says an
organisation is just a cluster with no privileged org path, and its staff are ordinary members.
TOK1B adds a separate institution pool for consensus weight (paper H.3, INV-W3, INV-W4). The
two are reconciled as follows:

1. **Compute rewards and cluster tiers: unchanged.** The cluster rewards spec still governs
   cluster tiers and compute earnings. The TOK1B caps limit consensus weight only, not compute
   earnings (paper H.3).
2. **Consensus weight: separate, capped pool.** An institution verified through the KYB tier
   (I1-5), with its beneficial owners identified, receives an organisation credential and an
   OrgSBT. Its fleet weight comes from the institution pool and is capped per beneficial owner;
   it is never attributed to its staff or owners (INV-W4). The KYB tier resolves every
   beneficial owner through the section 2 keyed index to a person record, and the
   organisation credential carries an opaque owner reference derived from that record (never
   PII). Two companies of one owner, verified separately, therefore aggregate under one owner:
   the fleet size N_O and the staff count S_O are summed over every institution the owner
   holds (INV-W3), so splitting a fleet across companies adds no weight.
3. **Staff stay persons.** Each member of staff who operates nodes holds their own MemberSBT,
   and an SBT is bound as staff operator to at most one institution; a second binding is
   refused (INV-W6). Nodes on employer hardware count for the employer (A-3). A person's
   individual weight, from their own nodes and any employer nodes not counted in an institution
   fleet, is at most 2 (INV-W5). A one-person company is bounded by its staff bound (at most
   2 x 1 = 2 institution weight), and that institution weight is not attributed to its owner
   as a person; the owner's individual weight stays at most 2, from their own nodes only.
4. **Governance: persons only.** One live MemberSBT, one vote (paper G.7). An OrgSBT carries no
   vote and cannot receive delegations.

GROW F9 ("identity ADR frozen") is answered by this ADR: the canonical identity model is the
attestor credential plus the MemberSBT. In the cluster rewards assurance ladder, "a distinct,
real participant" means the holder of a live MemberSBT; the ladder's reward semantics and its
bond amounts are outside this ADR.

## Alternatives considered

| Option | Why not |
|---|---|
| One-to-many face search across members | Contradicts destroy-after-match and no templates; biometric identification under the EU AI Act; a central biometric database is the highest-value target the attestor could hold |
| Plain (unkeyed) hash of name and date of birth | Small input space: anyone holding the table can confirm a guessed person offline |
| Reuse the KYC master key for the index | One key for two purposes; rotating the sealing key would silently break deduplication, and a leak of either use exposes both |
| Wallet or stake as the unit | Influence can be bought; paper H.3 rejects stake alone |
| Allow a second credential after human review | Turns the reviewer into the Sybil gate with no cryptographic link; continuity or recovery-after-revocation covers every honest case |

## Consequences

- I1-2 implements section 2 with red tests first: the same person passing twice is refused; a
  renewal with a new secret is refused.
- The live engine keeps its current decisions until a deduplication key is provisioned (owner
  infra, written up with I1-3 and X-3). Credential export for the SBT path requires a
  deduplicated person record, so no SBT-bound credential is issued without deduplication.
- Assumption A-1 stays an assumption: a person with several unconnected documents may not be
  detected. Known evasion and miss routes: unconnected documents; a name that differs between
  documents (middle names, marriage); transliteration, because the normaliser folds accents but
  not MRZ transliterations (German u-umlaut as UE, sharp s as SS), so a person who presents
  only the visual zone one time and only the MRZ another gets two name and date of birth tags.
  G3 measures the false-negative rate.
- citrate-core's cluster rewards spec should point at this ADR from GROW F9 (follow-up for the
  core lane; this repository does not edit it).
