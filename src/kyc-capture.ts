/**
 * What a capture token may change on a case, each as ONE unit under the case lock
 * ({@link KycCaseStore.withCaseLock}): the case is re-read on the locked session, and every
 * write of the unit (evidence, decision, audit rows) commits together or not at all.
 *
 * Rules:
 *   - A closed case is never written: status verified, rejected or revoked, a legal hold, or a
 *     tombstone. That holds for every capture route and every kind of capture token. What a
 *     case was decided on stays as it is.
 *   - A case still in capture, or waiting for review, can be retaken. If a decision is on
 *     record (the engine sent the case to review), the retake clears that decision, the record
 *     of what it was decided on and the adult result in the same unit, with an audit row. The
 *     case is then an undecided capture again and the engine decides it afresh on completion.
 *   - Per capture step there is one readable capture: the earlier one is destroyed in the unit
 *     that stores the new one. The hourly cap is counted inside the unit.
 *   - A destruction is audited in the unit. With no audit log, or when the audit row cannot be
 *     written, nothing is destroyed and nothing is stored (the caller answers "try again").
 *     The audit rows are written BEFORE anything is destroyed, so this also holds on a
 *     connection that cannot roll back.
 *
 * Data source: the client-sealed envelope the capture page posts. Storage: Postgres
 * `kyc_cases`, `kyc_evidence`, `kyc_decision_evidence`, `kyc_adult_checks`, `kyc_audit`.
 */
import type { KycAuditLog } from './kyc-audit-pg.js';
import type { EvidenceKind, KycCase, KycCaseStore } from './kyc-cases-pg.js';

export type CaptureKind = 'document' | 'document-back' | 'liveness' | 'selfie';

/** Uploads accepted per capture step, per case, per window. */
export const MAX_UPLOADS_PER_STEP = 10;
export const UPLOAD_WINDOW_MS = 60 * 60 * 1000;
/** Backstop destruction window for a face capture the engine never reached. */
const BIOMETRIC_BACKSTOP_MS = 24 * 60 * 60 * 1000;
/** The marker row that says the person finished the capture. */
export const CAPTURE_COMPLETE = 'capture-complete';

/** The kinds one capture step fills: a new face photo replaces `liveness` and `selfie` alike. */
export function captureStepKinds(kind: CaptureKind): EvidenceKind[] {
  return kind === 'liveness' || kind === 'selfie' ? ['liveness', 'selfie'] : [kind];
}

/** True when a capture token may no longer change anything about the case. */
export function isClosedToCapture(c: Pick<KycCase, 'status' | 'legalHold' | 'tombstonedAt'>): boolean {
  return c.status === 'verified' || c.status === 'rejected' || c.status === 'revoked' || c.legalHold || c.tombstonedAt !== undefined;
}

/** The audit log is required for this unit and is not available. */
export class AuditRequiredError extends Error {
  constructor() {
    super('the audit log is required for this change and is not available');
    this.name = 'AuditRequiredError';
  }
}

export type CaptureRefusal = 'case_not_found' | 'case_closed' | 'too_many_captures';
export type CaptureOutcome<T> = ({ ok: true } & T) | { ok: false; error: CaptureRefusal };

interface Unit {
  store: KycCaseStore;
  audit: KycAuditLog | undefined;
  caseId: string;
  /** The subject of the capture token: the actor of the audit rows. */
  actor: string;
}

/**
 * Inside the unit, before any other write: the audit row for a decision that is about to be
 * cleared. Returns whether there is one to clear. Throws {@link AuditRequiredError} with no
 * audit log.
 */
async function auditDecisionClear(a: KycAuditLog | undefined, c: KycCase, actor: string, changed: CaptureKind | 'identity'): Promise<boolean> {
  if (c.decision === undefined) return false;
  if (!a) throw new AuditRequiredError();
  // PII-free: who changed which step. The cleared decision is always `needs-review` here.
  await a.record({ actor, action: 'case.decision.clear', caseId: c.caseId, detail: { reason: 'capture changed', kind: changed } });
  return true;
}
/** Inside the unit: clear the decision together with what it was made on. */
async function clearDecision(s: KycCaseStore, caseId: string): Promise<void> {
  await s.clearDecision(caseId);
  await s.clearDecisionEvidence(caseId);
  await s.clearAdultCheck(caseId);
}

/** Store one capture for a step, replacing the earlier one. */
export async function storeCapture(
  u: Unit,
  input: { kind: CaptureKind; ciphertext: string },
): Promise<CaptureOutcome<{ replaced: number; decisionCleared: boolean }>> {
  const { store, audit, caseId, actor } = u;
  const isBiometric = input.kind === 'liveness' || input.kind === 'selfie';
  const tier = isBiometric ? 2 : 3;
  const stepKinds = captureStepKinds(input.kind);
  return store.withCaseLock<CaptureOutcome<{ replaced: number; decisionCleared: boolean }>>(caseId, async (q) => {
    const s = store.on(q);
    const a = audit?.on(q);
    const refuse = (error: CaptureRefusal) => ({ commit: false, value: { ok: false as const, error } });
    const c = await s.getCase(caseId);
    if (!c) return refuse('case_not_found');
    if (isClosedToCapture(c)) return refuse('case_closed');
    const now = Date.now();
    if ((await s.countEvidenceSince(caseId, stepKinds, now - UPLOAD_WINDOW_MS)) >= MAX_UPLOADS_PER_STEP) {
      return refuse('too_many_captures');
    }
    // What this unit will destroy: the readable captures of the step (stable under the lock).
    const replaced = (await s.listEvidence(caseId)).filter((e) => stepKinds.includes(e.kind) && e.ciphertext !== undefined).length;
    // Audit first, then change.
    const decisionCleared = await auditDecisionClear(a, c, actor, input.kind);
    if (replaced > 0) {
      if (!a) throw new AuditRequiredError();
      // PII-free: who replaced what, and how many blobs were destroyed.
      await a.record({ actor, action: 'evidence.supersede', caseId, detail: { kind: input.kind, tier, destroyed: replaced } });
    }
    if (decisionCleared) await clearDecision(s, caseId);
    const destroyed = await s.supersedeEvidence(caseId, stepKinds, now);
    if (destroyed !== replaced) throw new Error('the captures of this step changed inside the unit');
    await s.addEvidence({
      caseId,
      kind: input.kind,
      tier,
      ciphertext: input.ciphertext,
      ...(isBiometric ? { destroyAfter: now + BIOMETRIC_BACKSTOP_MS } : {}),
    });
    return { commit: true, value: { ok: true as const, replaced, decisionCleared } };
  });
}

/** Store the consent record and the sealed declared details. */
export async function storeConsent(
  u: Unit,
  input: { identityCt: string; consentRecord: string },
): Promise<CaptureOutcome<{ decisionCleared: boolean }>> {
  const { store, audit, caseId, actor } = u;
  return store.withCaseLock<CaptureOutcome<{ decisionCleared: boolean }>>(caseId, async (q) => {
    const s = store.on(q);
    const refuse = (error: CaptureRefusal) => ({ commit: false, value: { ok: false as const, error } });
    const c = await s.getCase(caseId);
    if (!c) return refuse('case_not_found');
    if (isClosedToCapture(c)) return refuse('case_closed');
    const decisionCleared = await auditDecisionClear(audit?.on(q), c, actor, 'identity');
    if (decisionCleared) await clearDecision(s, caseId);
    await s.setIdentityCiphertext(caseId, input.identityCt);
    await s.addEvidence({ caseId, kind: 'other', tier: 3, ciphertext: input.consentRecord });
    return { commit: true, value: { ok: true as const, decisionCleared } };
  });
}

/**
 * Mark the capture finished. `decide` says whether the engine should now run: true for an
 * undecided capture, false when a decision is already on record (nothing new to decide).
 */
export async function completeCapture(u: Pick<Unit, 'store' | 'caseId'>): Promise<CaptureOutcome<{ decide: boolean }>> {
  const { store, caseId } = u;
  return store.withCaseLock<CaptureOutcome<{ decide: boolean }>>(caseId, async (q) => {
    const s = store.on(q);
    const refuse = (error: CaptureRefusal) => ({ commit: false, value: { ok: false as const, error } });
    const c = await s.getCase(caseId);
    if (!c) return refuse('case_not_found');
    if (isClosedToCapture(c)) return refuse('case_closed');
    if (c.decision !== undefined) return { commit: false, value: { ok: true as const, decide: false } };
    if (c.status !== 'pending') await s.setStatus(caseId, 'pending');
    const marked = (await s.listEvidence(caseId)).some((e) => e.kind === 'other' && e.ciphertext === CAPTURE_COMPLETE);
    if (!marked) await s.addEvidence({ caseId, kind: 'other', tier: 3, ciphertext: CAPTURE_COMPLETE });
    return { commit: true, value: { ok: true as const, decide: true } };
  });
}
