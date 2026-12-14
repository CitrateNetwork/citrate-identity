---
created: 2026-12-14T16:00:00Z
branch: fix/kyc-adjudication-person-link
author: Larry Klosowski (@SaulBuilds); written by Claude (lane KYC-FIX2)
status: active
---

# Deploy note: KYC person link and capture retake

This note covers the identity deploy that carries the person-link change (#105) and the capture
retake change (#106). It says what to run, in which order, and what happens to cases that
already exist. Host names, paths and credentials are in the private operator runbook, not here.

Status of this note: written from the code and its tests. The backfill has not been run against
the live database, and the steps below have not been rehearsed on the live host.

## 1. Order

1. Merge #105 first, then #106 (it is stacked on #105 and uses its case lock).
2. Deploy both in ONE identity deploy. Do not deploy #105 alone: a member whose pending case
   holds a document that cannot be read needs the retake from #106 to fix it on the same case.
3. Leave `KYC_REVIEWER_READING` unset. It is accepted only where `NODE_ENV` is `test` or
   `development`; everywhere else it is refused, also when `NODE_ENV` is unset or misspelt.

## 2. What the deploy changes in the database

- Two small tables are created at start if they are missing: `kyc_decision_evidence` (which
  capture evidence a decision was made on; ids and enums only) and `kyc_audit_lock` (one row; its
  row lock orders appends to the audit chain). No existing table changes shape and no row is
  rewritten.
- New audit rows carry a time that is later than the row before them. Old rows keep theirs.

## 3. Verify the audit chain before and after

Run the read-only check before the backfill and again after it, and keep both outputs:

```
node dist/kyc-audit-verify.js
```

It prints one line, `{ "ok": ..., "count": ..., "breaks": ... }`, and exits 0 when the chain
holds and 3 when it does not. It runs in a read-only transaction. If the first run already
reports breaks, record the number: the second run must report the same number. The backfill
also prints the chain state before its first bind and after its last one.

## 4. The backfill

The backfill binds members who were verified before every verified path recorded its person.

1. With the admin console idle, run the dry run (read-only, counts only):
   `node dist/kyc-person-backfill.js`
2. Read the counts. `candidates_self_approved` are cases approved by their own member; they are
   reported and never bound by the tool. `no_document` and cases that are not eligible need the
   member to verify again.
3. With owner approval and the console still idle:
   `node dist/kyc-person-backfill.js --apply --expect=<candidates> --operator=<admin subject>`
   The operator must be one of the admin subjects and is never the member of a case it binds.
4. Run the chain check again (section 3).

Appends to the audit chain are ordered by the database, so a console page opened during the run
no longer harms the chain. Keeping the console idle is still the rule for the run, so that the
counts of the dry run and the apply run describe the same population.

## 5. Per member: backfill OR verify again, never both

For one member choose one of the two:

- the backfill binds their existing verified case; or
- the member verifies again after the deploy (the engine binds the person), and the backfill
  then skips their older cases.

Do not do both for the same member. A new verification after a backfill bind presents a document
that already belongs to a bound person, is refused as a duplicate, and becomes the member's
latest case.

## 6. Cases that already exist

- Verified cases stay as they are until the backfill or a new verification.
- A case that was waiting for review before this deploy carries no record of what the engine
  decided on. It cannot be approved by hand; the member finishes the capture again and the
  engine decides again. The console says so.
- A hand approval now needs: an engine decision on the evidence stored at that moment, a passing
  face match against the stored document, a screening result that is not a hit, and a document
  the analyzer can read. A rejected case is not approved afterwards; the member starts a new
  verification.
- Approving a case that is already verified never changes its dates.

## 7. Who may decide a case

An admin never decides their own case. The check follows the links the service records between
subjects (linked wallets, the bound wallet of an account). Two accounts of one person that share
no recorded link cannot be told apart by any code, so the rule is complete only when the admins
are different people. With a single human admin the rule cannot protect that person's own case:
that member verifies again through the engine, or a second human admin is named first.

## 8. Capture after this deploy

- A capture link changes nothing on a closed case: verified, rejected, revoked, on legal hold or
  deleted. The page says the verification is closed. A rejected member starts a new verification.
- A member whose case waits for review can retake a photo. The retake removes the decision that
  was made on the earlier photos (audit action `case.decision.clear`), the case leaves the review
  queue, and the engine decides again when the member finishes. A reviewer never sees a decision
  about photos that are no longer stored.
- A replaced photo is destroyed, audited (`evidence.supersede`) and replaced in one transaction.
  If the audit log is unavailable the page answers "try again" and nothing is destroyed.
- The capture page is served with a script policy bound to a per-response nonce, may not be
  framed, and sends no referrer. This was checked in tests against the page source. It was not
  checked with a real camera in a real browser: do one capture on a phone and one on a desktop
  after the deploy, before members are told, and watch the browser console for policy reports.
