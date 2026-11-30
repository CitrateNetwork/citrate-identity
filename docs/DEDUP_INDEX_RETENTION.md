---
created: 2026-11-30
branch: feat/tok1b-i1-2c-dedup-retention-dsar
author: Larry Klosowski
status: draft for compliance review (TOK-COMP retention schedule)
---

# Retention line: the one-person deduplication index (TOK1B I1-2)

| Data | Where | Kept until | Enforced by |
|---|---|---|---|
| Person record, keyed tags (HMAC of normalised name and date of birth, national id, document number), case links | `kyc_dedup_persons`, `kyc_dedup_tags`, `kyc_dedup_issuers`, `kyc_dedup_case_links` | Every linked identity record is past its retention (`kyc_cases.retention_until`, 12 months from the decision). Never longer than the identity records it was derived from. | `purgeExpiredDedup` in `src/kyc-dedup.ts` |
| The same, after an identity record was erased on request | same | The erasure plus 30 days (the revocation time limit d), so the person cannot re-enrol while the old token still carries weight; then erased | `purgeExpiredDedup` (`kyc_dedup_erasure`) |
| A person record with no linked case (an interrupted bind) | same | 30 days from creation | `purgeExpiredDedup` |

The tags are keyed hashes: without the key, held in a KMS or secret store and referenced only
(`KYC_DEDUP_KEY_REF`), they reveal nothing. They are never exported to a relying party, never
written on chain and never put in a credential. A data-subject access export includes them
(`dedupDsarSection`). Decision: `docs/ADR-2026-11-30-one-person-one-sbt.md` section 2 item 7.
The purge is not scheduled yet; it runs with the daily retention job once the gate is wired.
