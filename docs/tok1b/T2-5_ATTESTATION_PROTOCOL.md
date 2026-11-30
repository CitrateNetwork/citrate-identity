---
created: 2026-11-30T02:20:00Z
branch: spec/tok1b-t2-5-proverif
author: Larry Klosowski
status: active (TOK1B SPEC-S2 T2-5; target design, not the shipped service)
planset: tok1b-mainnet (citrate-federation .agentile/planset/2026-11-22-tok1b-mainnet/)
method: Trail of Bits crypto-protocol-diagram, then mermaid-to-proverif
---

# T2-5: attestation and membership-token mint protocol (ProVerif)

This models the TARGET attestation protocol of the TOK1B planset (02_ARCHITECTURE section
2.2, white paper v0.4 Part H.4). Today's service exports KYC status only as OIDC claims
(`src/config.ts` `findAccount().claims()`) and has no attestation key, credential or
on-chain writer, so nothing here describes shipped behaviour. The model fixes the message
flow and the security goals that ID-S1 I1-3 (attestation key, EIP-712 format), ID-S2 I2-3
(attestor client) and ID-S3 I3-1/I3-3 (circuit, MemberSBT v2) must keep.

## Protocol diagram

```mermaid
sequenceDiagram
    autonumber
    participant P as Person (secret s, attrs)
    participant A as Attestor (key skA)
    participant R as AttestorRegistry (chain)
    participant M as MemberSBT v2 (chain)
    Note over P,A: private channel: TLS + OIDC session (auth.citrate.ai)
    P->>A: attrs (documents, liveness), idc = H(s)
    Note over A: KYC decision, 1:1 face match, sanctions screen,<br/>dedup index (assumption A-1); biometric destroyed
    A->>A: e = expiry, C = H(idc, attrs, pk(skA), e)
    A->>R: sign_skA(C) (commitment batch)
    R->>R: verify the attestor signature (scope and governance: AttestorRegistry TLA+); insert C into the tree
    A->>P: C, e
    P->>M: pi = ZK{ s, attrs, e : C = H(H(s), attrs, pk(skA), e) is in tree(R), C not revoked }, public N = H(s, "citrate-sbt"), bound to wallet w
    M->>M: verify pi against the root; N unused; mint token to w
```

## Security goals and ProVerif queries

| Goal | Query in `formal/proverif/attestation.pv` | Relation to the register |
|---|---|---|
| The holder secret never leaks (so nobody else can derive the nullifier or prove for the credential) | `query attacker(secretAlice)` | supports INV-I2/I3, which are state and checked in TLA+ |
| The attestor signing key never leaks | `query attacker(skA)` | precondition of INV-I4 (scope is not modelled here) |
| The chain does not let anyone confirm a guess of a person's attributes offline | `weaksecret attrsAlice` | INV-I1 |
| Only attestor-signed commitments mint (non-injective: signature authenticity) | `event(Minted(n, w, cc)) ==> event(Issued(cc))` | precondition of INV-I4 |
| Mint authenticity: Alice's token goes only to the wallet she proved for (no front-running of the proof) | `event(Minted(nul(secretAlice), w, cc)) ==> event(HolderProved(nul(secretAlice), w))` | no register row; a requirement on the I3-1 circuit and I3-3 contract |

Not covered here, and where each is checked: INV-I2 (one token per nullifier) and INV-I3
(nullifier never reused): AttestorRegistry TLA+ (citrate-chain#511); INV-I4 (attestor scope,
removal stops attestations): AttestorRegistry TLA+; INV-I5 (per-attestor mint cap per epoch,
payout non-revocation proof): AttestorRegistry TLA+; INV-I6 (the token is non-transferable):
AttestorRegistry TLA+ and the MemberSBT v2 forge tests (I3-3).

The model runs replicated sessions of two honest persons (Alice and Bob) and the honest
attestor, each person-attestor session on its own private channel, plus an attestor that
issues for any attacker-chosen attributes. The expiry is a public constant (a guessable
timestamp), so hiding rests on the holder secret alone.

Negative models (each must FAIL its named query, proving the query constrains something):

| File | Change | Expected |
|---|---|---|
| `attestation_wallet_unbound.negative.pv` | the proof does not bind the wallet; the contract reads the wallet beside it | wallet-binding query false (front-running) |
| `attestation_attr_hash.negative.pv` | the attestor also publishes a value derived from the attributes alone (as `CitrateMemberSBT` v1 publishes `subHash`) | `weaksecret attrsAlice` false |

## Assumptions (not proven here)

- The ZK proof is sound and zero knowledge (audited circuit, ID-S3 I3-1). It is modelled as a
  constructor with a verification destructor; which commitment it opens is not revealed to
  the contract (unlinkability across tokens is an equivalence property, not checked here).
- One token per nullifier is state, checked in TLA+ (citrate-chain
  `specs/tla/tok1b/AttestorRegistry.tla`, INV-I2 and INV-I3).
- One person, one credential is assumption A-1 (the attestor's dedup index, ID-S1 I1-2).
- The person-attestor channel is confidential and authenticated (TLS and the OIDC session).
- One attestor key; the registry accepts any signature under it. Attestor scope, governed
  add and removal, and mint caps are not modelled here (AttestorRegistry TLA+, chain#511).
- The mint correspondence is non-injective: it shows signature authenticity only; one mint
  per credential is state (AttestorRegistry INV-I2/I3).
- The attacker controls the network and the chain inputs and may act as any number of
  dishonest verified members (it can obtain real credentials for its own attributes).
- Attestor key compromise, revocation and the 30-day non-revocation re-proof are out of
  this model; revocation timing is in TLA+ (IdentityWeight INV-I7).

## Results (ProVerif 2.05, built from source on build host 1, 2026-11-30)

| Model | Query | Result |
|---|---|---|
| `attestation.pv` | `not attacker(secretAlice)` | true |
| | `not attacker(skA)` | true |
| | `weaksecret attrsAlice` | true |
| | `Minted ==> Issued` | true |
| | `Minted(nul(secretAlice), w) ==> HolderProved(nul(secretAlice), w)` | true |
| `attestation_wallet_unbound.negative.pv` | wallet binding | **false** (expected: front-running) |
| | the other four | true |
| `attestation_attr_hash.negative.pv` | `weaksecret attrsAlice` | **false** (expected: offline guess) |
| | the other four | true |

Run: `proverif formal/proverif/attestation.pv` and each `*.negative.pv`. Every model
terminates in about 3 seconds (replicated sessions, two persons).
