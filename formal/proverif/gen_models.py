#!/usr/bin/env python3
"""Emit the T2-5 ProVerif models (main + negatives) from one template.

Design of record: Semaphore v4.14.5 used unchanged (owner 2026-11-30 05:20Z, Q15).
Run: python3 formal/proverif/gen_models.py  (writes the .pv files next to it)
"""
from pathlib import Path

HERE = Path(__file__).resolve().parent

TEMPLATE = r"""(* EXPECT: {expect} *)
{banner}(* TOK1B SPEC-S2 T2-5: attestation and membership-token mint, AS BUILT on    *)
(* Semaphore v4.14.5 used unchanged (owner 2026-11-30 05:20Z, Q15; chain#525, *)
(* chain#530, ADR fed#718). Doc: docs/tok1b/T2-5_ATTESTATION_PROTOCOL.md.     *)
(*                                                                            *)
(* A member holds a Semaphore identity: secret s, identity key ipk(s), leaf  *)
(* lf(ipk(s)) (the identity commitment; no attributes in it). After KYC and  *)
(* dedup the attestor adds the leaf to its group. A proof shows "some leaf   *)
(* of group G" with nullifier nul(scope, s) and the wallet as the bound      *)
(* message. Revocation removes the leaf (phase 1: the group without the      *)
(* revoked leaf). Renewal keeps the leaf; the attestor accepts it off chain  *)
(* only with a signature under the member's existing identity key. A token's *)
(* re-proof (non-revocation) is pinned to the token's attestor group.        *)
(* The circuit is assumed sound and zero knowledge (the 4.13 Merkle change   *)
(* is in the audit scope). The attacker controls the network, a second       *)
(* attestor B (its key is public) and a member Mallory (its secret is public). *)

free c: channel.
free pa: channel [private].

type skey.
type pkey.
type wallet.
type group.

fun pk(skey): pkey.
fun sign(bitstring, skey): bitstring.
reduc forall m: bitstring, k: skey; checksign(sign(m, k), pk(k)) = m.

(* Semaphore identity: key pair from the secret; leaf = commitment of the key *)
fun ipk(bitstring): bitstring.
fun isign(bitstring, bitstring): bitstring.
reduc forall m: bitstring, s: bitstring; icheck(isign(m, s), ipk(s)) = m.
fun lf(bitstring): bitstring.

(* Nullifier nul(scope, s) *)
fun nul(bitstring, bitstring): bitstring.

(* Group of an attestor at a given root state (phase): g(pk, st) *)
fun g(pkey, bitstring): group.
const st0: bitstring.
const st1: bitstring.

(* Semaphore proof: knowledge of s with lf(ipk(s)) in group gr, for scope sc and *)
(* message (wallet) w. Public outputs: the nullifier and the message.            *)
{zkdecl}

table member(group, bitstring).

const mintScope: bitstring.
const reproofScope: bitstring.
const renewReq: bitstring.

free secretAlice: bitstring [private].
free attrsAlice: bitstring [private].
free secretBob: bitstring [private].
free attrsBob: bitstring [private].
free sMal: bitstring.
free attrsMal: bitstring.
free skA: skey [private].
free skB: skey.

event HolderProved(bitstring, wallet).
event Minted(bitstring, wallet).
event RenewalRequested(bitstring).
event Renewed(bitstring).
event Reproved(bitstring).

query attacker(secretAlice).
query attacker(skA).
(* INV-I1 guard: nothing about a member's attributes reaches the chain. *)
weaksecret attrsAlice.
(* Wallet binding: Alice's token goes only to the wallet she proved for. *)
query w: wallet; event(Minted(nul(mintScope, secretAlice), w)) ==> event(HolderProved(nul(mintScope, secretAlice), w)).
(* Renewal: a renewal of Alice's record is accepted only if Alice signed it. *)
query event(Renewed(lf(ipk(secretAlice)))) ==> event(RenewalRequested(lf(ipk(secretAlice)))).
(* Sanity: a signed renewal does go through (expected: reachable, i.e. "false"). *)
query event(Renewed(lf(ipk(secretBob)))).
(* Revocation + pinning: after A removes Mallory's leaf, Mallory's token cannot *)
(* re-prove, even with Mallory's leaf in attacker-run attestor B's group.     *)
query event(Reproved(nul(reproofScope, sMal))).

let Person(sec: bitstring, at: bitstring, renews: bool) =
  new sess: channel;
  out(pa, sess);
  out(sess, (at, lf(ipk(sec))));
  new w: wallet;
  out(c, w);
  event HolderProved(nul(mintScope, sec), w);
  out(c, {proof_person});
  (* renewal request (a new document), signed with the existing identity key; *)
  (* Alice never asks, so any renewal of her record is unauthorised.        *)
  if renews then
  event RenewalRequested(lf(ipk(sec)));
  out(c, (lf(ipk(sec)), ipk(sec), isign((renewReq, lf(ipk(sec))), sec))).

(* Attestor A after KYC and dedup (assumption A-1): adds the leaf to its group. *)
(* The attributes stay with the attestor (never output).                     *)
let AttestorAdd =
  in(pa, sess: channel);
  in(sess, (a: bitstring, leaf: bitstring));
  out(c, leaf);  (* the group is public on chain *)
  insert member(g(pk(skA), st0), leaf);
  insert member(g(pk(skA), st1), leaf){leak}.

(* A admits Mallory in state 0 only: its leaf is removed (revoked) for state 1. *)
let AttestorAddMallory =
  insert member(g(pk(skA), st0), lf(ipk(sMal))).

(* Off-chain renewal at A: keeps the leaf; needs the existing identity key's signature. *)
let AttestorRenew =
  in(c, (leaf: bitstring, ik: bitstring, sg: bitstring));
  {renew_check}
  event Renewed(leaf).

(* Attestor B is attacker-run: anyone can add any leaf to B's groups. *)
let AttestorB =
  in(c, (leaf: bitstring, st: bitstring));
  insert member(g(pk(skB), st), leaf).

let ContractMint =
  in(c, (pi: bitstring, ak: pkey));
  get member(=g(ak, st0), leaf) in
  {mint_verify}

(* Re-proof of a token minted under attestor A, against the current root (state 1). *)
let ContractReproof =
  in(c, (pi: bitstring, ak: pkey, w: wallet));
  {reproof_group}
  get member(=gr, leaf) in
  {reproof_verify}

process
  out(c, pk(skA));
  ( !Person(secretAlice, attrsAlice, false) | !Person(secretBob, attrsBob, true)
  | !AttestorAdd | AttestorAddMallory | !AttestorRenew | !AttestorB
  | !ContractMint | !ContractReproof )
"""

# The verifier checks the proof against a leaf the contract read from the group
# (abstracting "the root of a group containing the prover's leaf").
ZK_BOUND = """fun zk(bitstring, group, bitstring, wallet): bitstring.
reduc forall s: bitstring, gr: group, sc: bitstring, w: wallet;
  zkverify(zk(s, gr, sc, w), gr, sc, lf(ipk(s))) = (nul(sc, s), w)."""
ZK_UNBOUND = """fun zk(bitstring, group, bitstring): bitstring.
reduc forall s: bitstring, gr: group, sc: bitstring;
  zkverify1(zk(s, gr, sc), gr, sc, lf(ipk(s))) = nul(sc, s)."""

# The proof is generated for A's state-0 group (a member that was added).
PROOF_BOUND = "(zk(sec, g(pk(skA), st0), mintScope, w), pk(skA))"
PROOF_UNBOUND = "((zk(sec, g(pk(skA), st0), mintScope), w), pk(skA))"

MINT_BOUND = """let (n: bitstring, w: wallet) = zkverify(pi, g(ak, st0), mintScope, leaf) in
  event Minted(n, w)."""
# Unbound: the contract reads the wallet beside the proof.
MINT_UNBOUND = """let (pi1: bitstring, w: wallet) = pi in
  let n = zkverify1(pi1, g(ak, st0), mintScope, leaf) in
  event Minted(n, w)."""

RENEW_CHECK = "let (=renewReq, =leaf) = icheck(sg, ik) in\n  if lf(ik) = leaf then"
RENEW_NOCHECK = "(* mutation: no identity-key signature check *)"

REPROOF_BOUND = """let (n: bitstring, =w) = zkverify(pi, gr, reproofScope, leaf) in
  event Reproved(n)."""
REPROOF_UNBOUND = """let (pi1: bitstring, =w) = pi in
  let n = zkverify1(pi1, gr, reproofScope, leaf) in
  event Reproved(n)."""

PINNED = "let gr = g(pk(skA), st1) in  (* the token's attestor, current root *)"
ANYGROUP = "let gr = g(ak, st1) in  (* mutation: any attestor's group *)"

VARIANTS = {
    "attestation.pv": dict(
        expect="all true except the two reachability queries (Renewed Bob: false = reachable, intended; Reproved Mallory: true = unreachable)",
        banner="", zkdecl=ZK_BOUND, proof_person=PROOF_BOUND, mint_verify=MINT_BOUND,
        renew_check=RENEW_CHECK, reproof_group=PINNED, reproof_verify=REPROOF_BOUND, leak=""),
    "attestation_wallet_unbound.negative.pv": dict(
        expect="wallet-binding query false (front-running); others as the main model",
        banner="(* NEGATIVE: the proof carries no bound message; the contract takes the  *)\n(* wallet from beside it, so anyone can front-run Alice's proof.            *)\n",
        zkdecl=ZK_UNBOUND, proof_person=PROOF_UNBOUND, mint_verify=MINT_UNBOUND,
        renew_check=RENEW_CHECK, reproof_group=PINNED, reproof_verify=REPROOF_UNBOUND, leak=""),
    "attestation_renewal_nosig.negative.pv": dict(
        expect="renewal query false; others as the main model",
        banner="(* NEGATIVE: the attestor renews a record without the identity-key       *)\n(* signature, so anyone can refresh or rebind Alice's record.              *)\n",
        zkdecl=ZK_BOUND, proof_person=PROOF_BOUND, mint_verify=MINT_BOUND,
        renew_check=RENEW_NOCHECK, reproof_group=PINNED, reproof_verify=REPROOF_BOUND, leak=""),
    "attestation_reproof_anyattestor.negative.pv": dict(
        expect="Reproved(nul(reproofScope, sMal)) reachable; others as the main model",
        banner="(* NEGATIVE: re-proofs accept any attestor's group, so a member revoked  *)\n(* by A keeps re-proving through attacker-run attestor B.                  *)\n",
        zkdecl=ZK_BOUND, proof_person=PROOF_BOUND, mint_verify=MINT_BOUND,
        renew_check=RENEW_CHECK, reproof_group=ANYGROUP, reproof_verify=REPROOF_BOUND, leak=""),
    "attestation_attr_hash.negative.pv": dict(
        expect="weaksecret attrsAlice false; others as the main model",
        banner="(* NEGATIVE (regression guard): the attestor publishes an attribute-      *)\n(* derived value next to the leaf, as CitrateMemberSBT v1 publishes subHash. *)\n",
        zkdecl=ZK_BOUND, proof_person=PROOF_BOUND, mint_verify=MINT_BOUND,
        renew_check=RENEW_CHECK, reproof_group=PINNED, reproof_verify=REPROOF_BOUND, leak=";\n  out(c, attrhash(a))"),
}

for name, v in VARIANTS.items():
    text = TEMPLATE.format(**v)
    if v["leak"]:
        text = text.replace("fun lf(bitstring): bitstring.", "fun lf(bitstring): bitstring.\nfun attrhash(bitstring): bitstring.")
    (HERE / name).write_text(text)
    print("wrote", name)
