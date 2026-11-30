---
created: 2026-11-30T07:50:00Z
branch: feat/tok1b-i2-3-attestor-client
author: Larry Klosowski
sprint: TOK1B ID-S2 (I2-3, I2-5) and ID-S1 I1-6
status: session-journal
---

# Journal: the attestor's half of the on-chain registry

## What this session did
I2-3: the attestor client for AttestorRegistry (citrate-chain#521), red tests first, in
`src/attestor/`. I2-5: the threshold OPRF dedup-tag ADR (citrate-federation#751) with a
test-only prototype (identity#77). I1-6: operator agreement drafts for counsel
(citrate-compliance#19).

## What was not obvious
- **The chain is the idempotency key.** The registry cannot recompute Poseidon, but it keeps
  keccak chains over every added and every revoked commitment. Reading those after every send,
  whatever the transport said, turns "did my batch land?" into an equality check. Lost receipts,
  resends and a crash between send and record all reduce to the same comparison. No local
  sequence number or nonce bookkeeping was needed.
- **Root 0 is unpostable.** Revoking the only leaf of a one-leaf LeanIMT gives root 0, and the
  registry refuses 0 as a field element. The client keeps that revocation pending; the
  registry-side choice is for chain#521.
- **viem caches the block number for 4 s.** The post-send read was pinned to a stale block, so
  a mined batch looked unchanged and the client halted as diverged. Only the anvil suite against
  the real bytecode showed it; the in-memory model could not. Keep at least one test against the
  real contract.
- **A silent default store is a lost revocation.** The reviewer caught `create()` falling back to
  memory. Revocations are time-limited (INV-I7), so the durable outbox is part of the safety
  argument, not plumbing.
- **The dedup tag never needs to reach the chain.** Making the second attestor admit the
  person's existing commitment keeps one nullifier, so `identityOf` is unchanged and the
  registry's per-scope nullifier set refuses the second token. Putting the tag on chain would
  have made a future key collusion a permanent de-anonymisation.

## Next
KMS signing backend (owner, I1-3); wiring the client into the KYC decision path behind a flag
with a flush schedule; the OPRF server component and the NIST profile row for it; counsel review
of the operator agreements.
