---
created: 2026-11-30T02:20:00Z
updated: 2026-11-30T08:45:00Z
branch: spec/tok1b-t2-5-proverif
author: Larry Klosowski
status: active (TOK1B SPEC-S2 T2-5; models the as-built Semaphore design, not the shipped OIDC service)
planset: tok1b-mainnet (citrate-federation .agentile/planset/2026-11-22-tok1b-mainnet/)
method: Trail of Bits crypto-protocol-diagram, then mermaid-to-proverif
---

# T2-5: attestation and membership-token mint protocol (ProVerif)

Design of record: Semaphore v4.14.5 used unchanged (owner 2026-11-30 05:20Z, Q15), as built
in citrate-chain#525 and #530 and recorded in ADR fed#718:

- the leaf is the member's Semaphore identity commitment; no attributes are in it;
- the attestor adds the leaf to its group (a Merkle tree) after KYC and dedup;
- revocation removes the leaf;
- renewal keeps the leaf; the attestor checks continuity off chain against a signature under
  the member's existing identity key (no renewal circuit);
- a token's re-proof (non-revocation) is checked against the group of the token's attestor.

The circuit is assumed sound and zero knowledge here. The Semaphore 4.13 Merkle change is in
the audit scope, so that change is exactly the assumption the external circuit audit must
cover. Today's identity service exports KYC status only as OIDC claims; nothing here
describes shipped service behaviour.

## Protocol diagram

```mermaid
sequenceDiagram
    autonumber
    participant P as Member (identity secret s)
    participant A as Attestor A (key skA)
    participant G as Group of A (chain)
    participant M as MemberSBT v2 (chain)
    Note over P,A: private channel: TLS + OIDC session (auth.citrate.ai)
    P->>A: documents, liveness, leaf = commit(ipk(s))
    Note over A: KYC decision, 1:1 face match, sanctions screen,<br/>dedup index (assumption A-1); attributes stay with A
    A->>G: add leaf
    P->>M: Semaphore proof: leaf in G, nullifier nul(mint scope, s), message = wallet w
    M->>M: verify against G's root; nullifier unused; mint to w
    Note over A,G: revocation: A removes the leaf (new root)
    P->>M: re-proof: leaf in the group of the token's attestor, current root
    P->>A: renewal (new document) + signature under ipk(s), off chain
    A->>A: accept only if the signature verifies under the existing leaf's key
```

## Security goals and ProVerif queries (`formal/proverif/attestation.pv`)

| Goal | Query | Relation to the register |
|---|---|---|
| The identity secret never leaks | `query attacker(secretAlice)` | supports INV-I2/I3 (state, checked in TLA+) |
| The attestor key never leaks | `query attacker(skA)` | precondition of INV-I4 |
| Nothing about a member's attributes reaches the chain | `weaksecret attrsAlice` | INV-I1 (a regression guard: in the as-built design the attributes never leave the attestor) |
| Alice's token goes only to the wallet she proved for (no front-running) | `Minted(nul(mint, sA), w) ==> HolderProved(nul(mint, sA), w)` | mint authenticity (I3-3) |
| A renewal of Alice's record is accepted only if Alice signed it | `Renewed(leaf(sA)) ==> RenewalRequested(leaf(sA))` (Alice never asks in the model, so any renewal of her record is unauthorised) | renewal continuity (ID-S1 I1-2) |
| After A removes Mallory's leaf, Mallory's token cannot re-prove, even through an attacker-run attestor B | `not event(Reproved(nul(reproof, sMal)))` | INV-W1 / INV-I7 (revocation), re-proof pinning |
| Sanity: a signed renewal does go through | `event(Renewed(leaf(sBob)))` | expected "cannot be proved" (not shown unreachable) |

The attacker controls the network, attestor B (its key is public) and a member Mallory (its
secret is public, so it can prove for its own leaf).

Negative models, each failing exactly one query of the main model:

| File | Change | Expected and observed |
|---|---|---|
| `attestation_wallet_unbound.negative.pv` | the proof has no bound message; the contract reads the wallet beside it | wallet binding false |
| `attestation_renewal_nosig.negative.pv` | the attestor renews without the identity-key signature | renewal query false |
| `attestation_reproof_anyattestor.negative.pv` | re-proofs accept any attestor's group | `Reproved(nul(reproof, sMal))` reachable (false) |
| `attestation_attr_hash.negative.pv` | the attestor publishes an attribute-derived value next to the leaf (as CitrateMemberSBT v1 publishes subHash) | `weaksecret attrsAlice` false |

All five files are generated from one template by `formal/proverif/gen_models.py`, so the
negatives differ from the main model only by the stated change.

## Not covered here, and where each is checked

- INV-I2 (one token per nullifier), INV-I3 (nullifier never reused), INV-I4 (scope, governed
  add and removal), INV-I5 (mint cap per epoch, payout re-check), INV-I6 (non-transferable):
  AttestorRegistry TLA+ (citrate-chain#511) and the MemberSBT v2 forge tests (I3-3).
- Unlinkability (a mint does not reveal which leaf of the group proved): an equivalence
  property of the Semaphore circuit's zero knowledge, assumed here, not checked.
- The mint correspondence is non-injective; one mint per nullifier is state (TLA+).
- Attestor key compromise; revocation timing (IdentityWeight INV-I7, TLA+).

## Assumptions (not proven here)

- Semaphore v4.14.5 circuit soundness and zero knowledge (external audit; 4.13 Merkle change).
- One person, one identity at the attestor (assumption A-1, ID-S1 I1-2).
- The member-attestor channel is confidential and authenticated (TLS and the OIDC session).
- Group membership is abstracted as a table per (attestor, root state); revocation is the
  state-1 group without the removed leaf.

## Results

ProVerif 2.05 built from source on build host 1. Output lines, with each model's sha256
prefix, are in `formal/proverif/RESULTS.txt`. Every model terminates in about a second.
