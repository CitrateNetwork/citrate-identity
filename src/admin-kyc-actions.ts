/**
 * VERI admin/compliance actions (VERI-S4-WP1/2/3/4).
 *
 * Pure-ish action functions the admin routes wrap. Each takes the store + audit log
 * + the acting admin's sub, does its work against the encrypted case store, and
 * writes a PII-FREE audit row. Kept separate from the HTTP/session layer so the
 * compliance logic is unit-testable (the codebase's authorize*-is-pure pattern).
 *
 * Guarantees enforced here:
 *   - **Dual control** for subpoena decrypt: the approver MUST differ from the
 *     requester, the request must be unconsumed (single-use). Decrypted PII is
 *     returned once to the caller and never persisted; only the fact of access is
 *     logged (ADR-2026-07-01-kyc-data-controller-reversal).
 *   - **Delete** follows the three-tier rule (D3): tombstone under a legal hold,
 *     else hard-delete.
 *   - Nothing here writes plaintext PII into the audit log.
 */

import { createHmac } from 'node:crypto';
import type { KycCaseStore, CaseStatus } from './kyc-cases-pg.js';
import type { KycAuditLog } from './kyc-audit-pg.js';
import { openField } from './kyc-crypto.js';
import { adultCheck } from './kyc-adult.js';
import type { DedupGate } from './kyc-dedup.js';
import { linkCaseToPerson, type DocumentReading, type OnePersonOutcome } from './kyc-person-link.js';

/**
 * R2 verifier nit (PBA-L3a-006): a dual-control request (subpoena unlock or DSAR
 * export) must be approved within a day, or it is dead and has to be raised
 * again. A forgotten request can no longer be approved weeks later.
 */
export const DUAL_CONTROL_REQUEST_TTL_MS = 24 * 60 * 60 * 1000;

/** Per-case DEK provider (least privilege — the actions never hold the master key). */
export type GetDek = (caseId: string) => Promise<Buffer | null>;

export interface CaseSummary {
  caseId: string;
  externalUserId: string;
  status: CaseStatus;
  decision?: string;
  screeningResult?: string;
  createdAt: number;
  updatedAt: number;
}

/** List cases (metadata only — never ciphertext or biometrics). */
export async function listCases(store: KycCaseStore, status: CaseStatus | undefined, limit = 100): Promise<CaseSummary[]> {
  // The store has no bulk list yet; add a narrow query here to keep the surface small.
  const anyStore = store as unknown as { ['pool']: { query(t: string, p?: unknown[]): Promise<{ rows: Record<string, unknown>[] }> } };
  const res = status
    ? await anyStore.pool.query(
        `SELECT case_id, external_user_id, status, decision, screening_result, created_at, updated_at
         FROM kyc_cases WHERE status = $1 AND tombstoned_at IS NULL ORDER BY created_at DESC LIMIT ${Math.min(Math.max(1, limit), 1000)}`,
        [status],
      )
    : await anyStore.pool.query(
        `SELECT case_id, external_user_id, status, decision, screening_result, created_at, updated_at
         FROM kyc_cases WHERE tombstoned_at IS NULL ORDER BY created_at DESC LIMIT ${Math.min(Math.max(1, limit), 1000)}`,
      );
  return res.rows.map((r) => ({
    caseId: String(r.case_id),
    externalUserId: String(r.external_user_id),
    status: String(r.status) as CaseStatus,
    decision: r.decision ? String(r.decision) : undefined,
    screeningResult: r.screening_result ? String(r.screening_result) : undefined,
    createdAt: Number(r.created_at),
    updatedAt: Number(r.updated_at),
  }));
}

/**
 * TOK1B I1-2 inputs for a `verified` adjudication. The membership gate refuses a verified case
 * with no deduplicated person (`no_person`) or no adult document reading (`not_adult`), so a
 * hand-verified case has to pass the same one-person path as an engine-verified one.
 */
export interface AdjudicationOnePerson {
  /**
   * The one-person gate. Undefined only when the gate is explicitly off outside production
   * (KYC_DEDUP_GATE=off); with `required` set, undefined means unavailable and a `verified`
   * adjudication is refused (fail closed).
   */
  gate?: DedupGate;
  required: boolean;
  /**
   * What the reviewer read off the captured document (name and date of birth at least). Takes
   * precedence over `readDocument`. Never the applicant's self-declared identity.
   */
  reading?: DocumentReading;
  /** The document analyzer over the case's stored document (the engine's analyzer). */
  readDocument?: (caseId: string) => Promise<DocumentReading | undefined>;
}

export type AdjudicationRefusal =
  | 'case_not_found'
  | 'case_tombstoned'
  | 'adult_check_minor: re-run the engine after correcting the document reading'
  | 'one_person_gate_unavailable'
  | 'no_document_captured'
  | 'document_reading_required'
  | 'adult_check_not_passed'
  | `one_person_check_refused:${string}`;

/**
 * The one-person step of a `verified` case: record the document's adult reading and bind the
 * case to its deduplicated person through `linkCaseToPerson` (the engine's path). Run by an
 * adjudication BEFORE the decision is recorded, so a refusal leaves the case as it was, and by
 * the backfill (`kyc-person-backfill.ts`) for cases verified before this step existed.
 * Idempotent: a case already bound to a live person with an adult reading is left alone.
 * Returns the outcome (for the audit row) or a refusal code. Never logs.
 */
export async function bindVerifiedCaseToPerson(
  store: KycCaseStore,
  caseId: string,
  op: AdjudicationOnePerson,
  now: number,
): Promise<{ ok: true; outcome: OnePersonOutcome['outcome'] } | { ok: false; error: AdjudicationRefusal }> {
  if (!op.gate) return { ok: false, error: 'one_person_gate_unavailable' };
  const bound = await op.gate.caseBinding(caseId);
  const storedAdult = await store.getAdultCheck(caseId);
  // Idempotent: a case already bound to a live person with an adult reading needs nothing new.
  if (bound && bound.status === 'live' && storedAdult === 'adult' && !op.reading) {
    return { ok: true, outcome: 'already-bound' };
  }
  const evidence = await store.listEvidence(caseId);
  if (!evidence.some((e) => (e.kind === 'document' || e.kind === 'document-back') && e.ciphertext)) {
    return { ok: false, error: 'no_document_captured' };
  }
  let reading = op.reading;
  if (!reading && op.readDocument) {
    try {
      reading = await op.readDocument(caseId);
    } catch {
      reading = undefined; // an analyzer failure is "not read", never a pass
    }
  }
  if (!reading?.name || !reading.dob) return { ok: false, error: 'document_reading_required' };
  const adult = adultCheck({ documentDob: reading.dob }, now).result;
  if (adult === 'minor') {
    await store.setAdultCheck(caseId, adult, now);
    return { ok: false, error: 'adult_check_minor: re-run the engine after correcting the document reading' };
  }
  if (adult !== 'adult') return { ok: false, error: 'adult_check_not_passed' };
  const linked = await linkCaseToPerson(op.gate, caseId, reading, {}, now);
  if (linked.outcome === 'refused') return { ok: false, error: `one_person_check_refused:${linked.reason ?? 'refused'}` };
  await store.setAdultCheck(caseId, 'adult', now);
  return { ok: true, outcome: linked.outcome };
}

/**
 * Admin adjudicates a case (approve/reject). Returns the signed webhook for the entitlement path.
 *
 * A `verified` adjudication with `onePerson` given (always, from the admin route) goes through the
 * one-person path first (`kyc-person-link.ts`, the engine's path): it records the document's adult
 * reading and binds the case to its deduplicated person, idempotently, and is refused when the gate
 * refuses (a second person record is never created by hand; ADR one-person-one-SBT section 2.3).
 */
export async function adjudicateCase(
  store: KycCaseStore,
  audit: KycAuditLog,
  opts: {
    actor: string;
    caseId: string;
    decision: 'verified' | 'rejected';
    reason: string;
    webhookSecret: string;
    onePerson?: AdjudicationOnePerson;
  },
): Promise<{ ok: true; signedWebhook: { body: Buffer; headers: Record<string, string> } } | { ok: false; error: AdjudicationRefusal }> {
  const c = await store.getCase(opts.caseId);
  if (!c) return { ok: false, error: 'case_not_found' };
  if (c.tombstonedAt) return { ok: false, error: 'case_tombstoned' };
  // TOK1B X-1: a stored minor cannot be approved by hand; an OCR misread is corrected and the
  // engine re-run, so the stored result always reflects the document.
  if (opts.decision === 'verified' && (await store.getAdultCheck(opts.caseId)) === 'minor') {
    return { ok: false, error: 'adult_check_minor: re-run the engine after correcting the document reading' };
  }
  const now = Date.now();
  let person: OnePersonOutcome['outcome'] | undefined;
  if (opts.decision === 'verified' && opts.onePerson && (opts.onePerson.required || opts.onePerson.gate)) {
    const r = await bindVerifiedCaseToPerson(store, opts.caseId, opts.onePerson, now);
    if (!r.ok) {
      // PII-free: the refusal code only.
      await audit.record({ actor: opts.actor, action: 'case.adjudicate.refused', caseId: opts.caseId, detail: { decision: opts.decision, error: r.error } });
      return r;
    }
    person = r.outcome;
  }
  await store.setDecision(opts.caseId, {
    decision: opts.decision,
    screeningResult: c.screeningResult,
    ...(opts.decision === 'verified'
      ? { verifiedAt: now, expiresAt: now + 365 * 864e5, retentionUntil: now + 365 * 864e5 }
      : { retentionUntil: now + 365 * 864e5 }),
  });
  // BIPA: destroy the biometric once a decision is recorded (D3.2).
  const biometricsDestroyed = await store.destroyBiometricsForCase(opts.caseId, now);
  await audit.record({
    actor: opts.actor,
    action: 'case.adjudicate',
    caseId: opts.caseId,
    detail: { decision: opts.decision, reason: opts.reason, biometricsDestroyed, ...(person ? { person } : {}) },
  });
  const body = Buffer.from(
    JSON.stringify({ caseId: opts.caseId, externalUserId: c.externalUserId, kind: opts.decision, occurredAt: now, screeningResult: c.screeningResult }),
    'utf8',
  );
  const sig = createHmac('sha256', opts.webhookSecret).update(body).digest('hex');
  return { ok: true, signedWebhook: { body, headers: { 'x-citrate-kyc-sig': sig } } };
}

/** Step 1 of dual control: an admin requests a subpoena/dispute unlock. */
export async function requestUnlock(
  store: KycCaseStore,
  audit: KycAuditLog,
  opts: { actor: string; caseId: string; reason: string },
): Promise<{ ok: true; unlockId: string } | { ok: false; error: string }> {
  const c = await store.getCase(opts.caseId);
  if (!c) return { ok: false, error: 'case_not_found' };
  const req = await store.createUnlockRequest(opts.caseId, opts.actor, opts.reason);
  await audit.record({ actor: opts.actor, action: 'unlock.request', caseId: opts.caseId, detail: { unlockId: req.unlockId, reason: opts.reason } });
  return { ok: true, unlockId: req.unlockId };
}

/** Step 2: a DIFFERENT admin approves → decrypt identity ONCE (returned, never persisted). */
export async function approveUnlock(
  store: KycCaseStore,
  audit: KycAuditLog,
  opts: { approver: string; unlockId: string; getDek: GetDek },
): Promise<{ ok: true; caseId: string; identity: unknown; evidenceAvailable: string[] } | { ok: false; error: string }> {
  const req = await store.getUnlockRequest(opts.unlockId);
  if (!req) return { ok: false, error: 'unlock_not_found' };
  if (req.consumedAt) return { ok: false, error: 'unlock_already_used' };
  if (Date.now() - req.createdAt > DUAL_CONTROL_REQUEST_TTL_MS) return { ok: false, error: 'unlock_expired' };
  if (req.requestedBy === opts.approver) return { ok: false, error: 'dual_control_violation: approver must differ from requester' };
  const c = await store.getCase(req.caseId);
  if (!c) return { ok: false, error: 'case_not_found' };
  // Claim BEFORE decrypting: exactly one concurrent approval wins (the checks
  // above only pick the error message; this is the enforcing step).
  if (!(await store.claimUnlockRequest(opts.unlockId, opts.approver, Date.now(), DUAL_CONTROL_REQUEST_TTL_MS))) {
    return { ok: false, error: 'unlock_already_used' };
  }

  const dek = await opts.getDek(req.caseId);
  if (!dek) return { ok: false, error: 'case_not_found' };
  const identity = c.identityCt ? JSON.parse(openField(c.identityCt, dek)) : null;
  const evidence = await store.listEvidence(req.caseId);
  const evidenceAvailable = evidence.filter((e) => e.ciphertext).map((e) => e.kind); // biometrics are usually already destroyed

  // Audit the ACCESS — never the plaintext.
  await audit.record({
    actor: opts.approver,
    action: 'unlock.decrypt',
    caseId: req.caseId,
    detail: { unlockId: req.unlockId, requestedBy: req.requestedBy, approvedBy: opts.approver, evidenceAvailable },
  });
  return { ok: true, caseId: req.caseId, identity, evidenceAvailable };
}

/** Delete a user (D3): tombstone under a legal hold, else hard-delete every case. */
export async function deleteUser(
  store: KycCaseStore,
  audit: KycAuditLog,
  opts: { actor: string; sub: string },
): Promise<{ ok: true; cases: { caseId: string; mode: string }[] }> {
  const results: { caseId: string; mode: string }[] = [];
  // Delete all cases for the user (there may be several across re-verifications).
  let latest = await store.getLatestCaseForUser(opts.sub);
  const seen = new Set<string>();
  while (latest && !seen.has(latest.caseId)) {
    seen.add(latest.caseId);
    const mode = await store.deleteCase(latest.caseId);
    results.push({ caseId: latest.caseId, mode });
    latest = await store.getLatestCaseForUser(opts.sub);
  }
  await audit.record({ actor: opts.actor, action: 'user.delete', detail: { sub: opts.sub, cases: results } });
  return { ok: true, cases: results };
}

/**
 * PBA-L3a-006 step 1: an admin REQUESTS a DSAR export. Nothing is decrypted.
 */
export async function requestDsar(
  store: KycCaseStore,
  audit: KycAuditLog,
  opts: { actor: string; sub: string; reason: string },
): Promise<{ ok: true; requestId: string }> {
  const req = await store.createDsarRequest(opts.sub, opts.actor, opts.reason);
  await audit.record({ actor: opts.actor, action: 'dsar.request', detail: { requestId: req.requestId, sub: opts.sub, reason: opts.reason } });
  return { ok: true, requestId: req.requestId };
}

/**
 * PBA-L3a-006 step 2: a DIFFERENT admin approves → the export is produced ONCE.
 * Same two-person rule as the subpoena unlock; the approval is claimed
 * atomically before anything is decrypted.
 */
export async function approveDsar(
  store: KycCaseStore,
  audit: KycAuditLog,
  opts: { approver: string; requestId: string; getDek: GetDek },
): Promise<{ ok: true; sub: string; cases: unknown[] } | { ok: false; error: string }> {
  const req = await store.getDsarRequest(opts.requestId);
  if (!req) return { ok: false, error: 'dsar_not_found' };
  if (req.consumedAt) return { ok: false, error: 'dsar_already_used' };
  if (Date.now() - req.createdAt > DUAL_CONTROL_REQUEST_TTL_MS) return { ok: false, error: 'dsar_expired' };
  if (req.requestedBy === opts.approver) {
    return { ok: false, error: 'dual_control_violation: approver must differ from requester' };
  }
  const claimed = await store.claimDsarRequest(opts.requestId, opts.approver, Date.now(), DUAL_CONTROL_REQUEST_TTL_MS);
  if (!claimed) return { ok: false, error: 'dsar_already_used' };
  return dsarExport(store, audit, {
    actor: opts.approver,
    sub: claimed.sub,
    getDek: opts.getDek,
    detail: { requestId: claimed.requestId, requestedBy: claimed.requestedBy, approvedBy: opts.approver },
  });
}

/**
 * DSAR "export my data": everything held about a subject, decrypted for the
 * export. NOT routed directly (PBA-L3a-006): the HTTP surface reaches it only
 * through {@link approveDsar}.
 */
export async function dsarExport(
  store: KycCaseStore,
  audit: KycAuditLog,
  opts: { actor: string; sub: string; getDek: GetDek; detail?: Record<string, unknown> },
): Promise<{ ok: true; sub: string; cases: unknown[] }> {
  // Gather (non-tombstoned) cases for the sub via the admin list, then decrypt each.
  const summaries = (await listCases(store, undefined)).filter((s) => s.externalUserId === opts.sub);
  const cases: unknown[] = [];
  for (const s of summaries) {
    const c = await store.getCase(s.caseId);
    if (!c) continue;
    const dek = await opts.getDek(c.caseId);
    const identity = dek && c.identityCt ? JSON.parse(openField(c.identityCt, dek)) : null;
    const evidence = (await store.listEvidence(c.caseId)).map((e) => ({ kind: e.kind, tier: e.tier, present: !!e.ciphertext, destroyedAt: e.destroyedAt }));
    cases.push({
      caseId: c.caseId,
      status: c.status,
      decision: c.decision,
      screeningResult: c.screeningResult,
      verifiedAt: c.verifiedAt,
      expiresAt: c.expiresAt,
      retentionUntil: c.retentionUntil,
      identity, // biometrics are destroyed after the match — not present to export
      evidence,
    });
  }
  await audit.record({ actor: opts.actor, action: 'dsar.export', detail: { sub: opts.sub, caseCount: cases.length, ...(opts.detail ?? {}) } });
  return { ok: true, sub: opts.sub, cases };
}
