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
import { CaseBusyError, captureEvidenceIds, isCaptureKind, type KycCase, type KycCaseStore, type CaseStatus } from './kyc-cases-pg.js';
import type { KycAuditLog } from './kyc-audit-pg.js';
import { openField } from './kyc-crypto.js';
import { adultCheck } from './kyc-adult.js';
import type { DedupGate } from './kyc-dedup.js';
import { linkCaseToPerson, type DocumentReading, type OnePersonOutcome } from './kyc-person-link.js';
import { sameMember, type SubjectLinkage } from './kyc-subject-link.js';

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

/** Where the document reading behind a person binding came from. Recorded in the audit row. */
export type ReadingSource =
  /** The document analyzer's authentic reading of the stored document. */
  | 'analyzer'
  /** A reviewer-entered reading (never in production), the analyzer having read nothing usable. */
  | 'reviewer'
  /** Both, checked together: the analyzer's reading decides and the reviewer's cannot replace it. */
  | 'analyzer+reviewer'
  /** No new reading: the case was already bound to its person with an adult result on record. */
  | 'stored'
  /**
   * Lenient policy only (kyc-policy.ts): the analyzer read no name and date of birth, so the
   * legal name and date of birth the member entered at capture are used (assurance
   * `self_attested_document`).
   */
  | 'self_attested';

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
  /** The document analyzer over the case's stored document (the engine's analyzer). Authentic readings only. */
  readDocument?: (caseId: string) => Promise<DocumentReading | undefined>;
  /** The date of birth the applicant declared, for the adult check only (a declared minor holds the case). */
  declaredDob?: (caseId: string) => Promise<string | undefined>;
  /**
   * A reading typed by the reviewer. Used only when `reviewerReadingEnabled` (never in
   * production: kyc-person-link.ts reviewerReadingMode); otherwise its presence refuses the
   * request. It never replaces an authentic analyzer reading.
   */
  reviewerReading?: DocumentReading;
  reviewerReadingEnabled?: boolean;
  /**
   * The decision policy (kyc-policy.ts). Under `lenient`, a document the analyzer cannot read no
   * longer refuses the approval: the member's own entered name and date of birth are bound
   * instead (reading source `self_attested`), and the adult check runs on that date.
   */
  policy?: 'strict' | 'lenient';
  /** The legal name and date of birth the member entered at capture. Read only under `lenient`. */
  declaredIdentity?: (caseId: string) => Promise<{ name?: string; dob?: string } | undefined>;
}

export type AdjudicationRefusal =
  | 'case_not_found'
  | 'case_tombstoned'
  | 'case_revoked'
  /** A rejected case is not approved afterwards; an admin can reopen it (reopenRejectedCase). */
  | 'case_rejected'
  /** The case is already rejected; a second rejection writes nothing. */
  | 'case_already_rejected'
  | 'case_expired_reverify_required'
  | 'self_adjudication_refused'
  /** The records that say which subjects belong to one member could not be read. */
  | 'self_adjudication_check_unavailable'
  /** The engine has not decided this case (or not on record): there is nothing to review yet. */
  | 'engine_decision_required'
  | 'engine_never_ran'
  /** What is stored for the case is not what the engine decided on. */
  | 'evidence_changed_since_decision'
  /** The engine's face match against the stored document did not pass (or did not run). */
  | 'face_match_required'
  /** The face match could not run: the face-match service was unavailable when the engine ran. */
  | 'face_match_unavailable'
  /** A screening hit is not cleared by one reviewer. */
  | 'screening_hit_not_approvable'
  | 'screening_not_clear'
  /** Another unit holds the case; nothing was written. */
  | 'case_busy_try_again'
  | 'adult_check_minor: re-run the engine after correcting the document reading'
  | 'one_person_inputs_required'
  | 'one_person_gate_unavailable'
  | 'reviewer_reading_disabled'
  | 'no_document_captured'
  | 'document_analyzer_unavailable'
  /** The analyzer could not read name and date of birth: the member verifies again with a readable document. */
  | 'document_unreadable_reverify_required'
  | 'adult_check_not_passed'
  | 'one_person_refusal_on_record'
  | `one_person_check_refused:${string}`;

const MINOR_REFUSAL = 'adult_check_minor: re-run the engine after correcting the document reading' as const;

type BindRefusal = { ok: false; error: AdjudicationRefusal; readingSource?: ReadingSource };
type BindResult = { ok: true; outcome: OnePersonOutcome['outcome']; readingSource: ReadingSource } | BindRefusal;

/** What is read for a bind BEFORE the case lock is taken (a model call never runs under the lock). */
interface PreparedReading {
  analyzer?: DocumentReading;
  declaredDob?: string;
  /** Lenient only: the member's entered name and date of birth. */
  declared?: { name?: string; dob?: string };
}

const usable = (r: DocumentReading | undefined): r is DocumentReading => !!r?.name && !!r.dob;

async function prepareReading(caseId: string, op: AdjudicationOnePerson): Promise<PreparedReading> {
  const out: PreparedReading = {};
  if (op.readDocument) {
    try {
      out.analyzer = await op.readDocument(caseId);
    } catch {
      out.analyzer = undefined; // an analyzer failure is "not read", never a pass
    }
  }
  if (op.declaredDob) {
    try {
      out.declaredDob = await op.declaredDob(caseId);
    } catch {
      out.declaredDob = undefined;
    }
  }
  if (op.policy === 'lenient' && op.declaredIdentity) {
    try {
      out.declared = await op.declaredIdentity(caseId);
    } catch {
      out.declared = undefined;
    }
  }
  return out;
}

/**
 * Whether the engine's decision on record is a decision about what is stored for the case NOW.
 * Read under the case lock. Returns a refusal code, or null when it is.
 *
 * A case waiting for review (`pending`, decision `needs-review`) can be approved by hand only
 * when all of this holds:
 *   - the engine decided it, and recorded what it decided on (`kyc_decision_evidence`);
 *   - the capture evidence stored now (document, document back, face) is exactly that set, and
 *     the readable document is the row the engine read;
 *   - the engine's face match against that document passed;
 *   - a screening result is on record and it is not a hit.
 * So a case the engine never ran on, a case whose evidence changed after the decision, a case
 * with no passing face match, and a screening hit are never approved by one reviewer.
 *
 * A case that is ALREADY verified (the approval only binds its person; the backfill does the
 * same) needs what the engine path needs on record: the engine ran (an adult-check row), the
 * screening result is `clear`, and no capture evidence is newer than the decision. For a case
 * verified before decisions recorded their evidence set, the face match is not on record and is
 * not re-checked: the approval that verified it stands for it.
 */
async function decidedOnStoredEvidence(s: KycCaseStore, c: KycCase): Promise<AdjudicationRefusal | null> {
  const wasVerified = c.status === 'verified';
  const record = await s.getDecisionEvidence(c.caseId);
  const evidence = await s.listEvidence(c.caseId);
  if (wasVerified) {
    if ((await s.getAdultCheck(c.caseId)) === null) return 'engine_never_ran';
    if (c.screeningResult !== 'clear') return 'screening_not_clear';
  } else {
    if (c.status !== 'pending' || c.decision !== 'needs-review' || !record) return 'engine_decision_required';
    if (!c.screeningResult) return 'engine_decision_required';
    if (c.screeningResult === 'hit') return 'screening_hit_not_approvable';
  }
  if (record) {
    const now = captureEvidenceIds(evidence);
    if (now.length !== record.evidenceIds.length || now.some((id, i) => id !== record.evidenceIds[i])) {
      return 'evidence_changed_since_decision';
    }
    const document = evidence.find((e) => e.kind === 'document' && e.ciphertext);
    if (document?.evidenceId !== record.documentId) return 'evidence_changed_since_decision';
    if (record.faceMatch === 'unavailable') return 'face_match_unavailable';
    if (record.faceMatch !== 'pass') return 'face_match_required';
    return null;
  }
  const decidedAt = c.decisionAt;
  if (decidedAt === undefined) return 'engine_never_ran';
  if (evidence.some((e) => isCaptureKind(e.kind) && e.createdAt > decidedAt)) return 'evidence_changed_since_decision';
  return null;
}

/** Whether a one-person refusal was recorded for this case by an earlier adjudication. */
async function onePersonRefusalOnRecord(audit: KycAuditLog, caseId: string): Promise<boolean> {
  const rows = await audit.list({ caseId, limit: 1000 });
  return rows.some(
    (r) => r.action === 'case.adjudicate.refused' && String(r.detail?.['error'] ?? '').startsWith('one_person_check_refused:'),
  );
}

/**
 * The one-person step of a `verified` case, INSIDE the case lock: decide the document reading,
 * check the adult result, and bind the case to its deduplicated person through
 * `linkCaseToPerson` (the engine's path). `s`, `audit` and `gate` are bound to the lock's
 * transaction, so a refusal that the caller rolls back leaves nothing behind.
 *
 * What this guarantees:
 *   - a person is bound from the analyzer's authentic reading of the stored document. A
 *     reviewer-entered reading is used only where it is enabled (never in production), is
 *     checked TOGETHER with the analyzer's reading when both exist, and on its own is refused
 *     for a case that has a one-person refusal on record (a contest needs two reviewers:
 *     kyc-contest.ts, which no route serves yet);
 *   - when the analyzer cannot read name and date of birth and no reviewer reading is in play,
 *     the refusal is `document_unreadable_reverify_required`;
 *   - idempotent: a case already bound to a live person with an adult result is left alone.
 * Returns the outcome and the reading source (for the audit row) or a refusal code. Never logs.
 */
async function bindLocked(
  s: KycCaseStore,
  audit: KycAuditLog,
  gate: DedupGate,
  caseId: string,
  op: AdjudicationOnePerson,
  prepared: PreparedReading,
  now: number,
  /** Checked before anything is bound, after the idempotent return; a string refuses. */
  precheck?: () => Promise<AdjudicationRefusal | null>,
): Promise<BindResult> {
  const reviewer = op.reviewerReadingEnabled ? op.reviewerReading : undefined;
  const bound = await gate.caseBinding(caseId);
  const storedAdult = await s.getAdultCheck(caseId);
  // Idempotent: a completed binding to a live person with an adult reading needs nothing new.
  if (bound && bound.status === 'live' && storedAdult === 'adult' && !reviewer && (await gate.holdsNameDob(bound.personId))) {
    return { ok: true, outcome: 'already-bound', readingSource: 'stored' };
  }
  const why = precheck ? await precheck() : null;
  if (why) return { ok: false, error: why };
  const evidence = await s.listEvidence(caseId);
  if (!evidence.some((e) => (e.kind === 'document' || e.kind === 'document-back') && e.ciphertext)) {
    return { ok: false, error: 'no_document_captured' };
  }

  const analyzer = usable(prepared.analyzer) ? prepared.analyzer : undefined;
  let readings: DocumentReading[];
  let readingSource: ReadingSource;
  if (analyzer) {
    readings = reviewer ? [analyzer, reviewer] : [analyzer];
    readingSource = reviewer ? 'analyzer+reviewer' : 'analyzer';
  } else if (reviewer) {
    readingSource = 'reviewer';
    if (await onePersonRefusalOnRecord(audit, caseId)) return { ok: false, error: 'one_person_refusal_on_record', readingSource };
    readings = [reviewer];
  } else if (op.policy === 'lenient' && usable(prepared.declared)) {
    // Lenient: the document could not be read; the member's own entry is bound instead.
    readingSource = 'self_attested';
    readings = [{ name: prepared.declared.name!.trim(), dob: prepared.declared.dob!.trim() }];
  } else {
    if (op.policy === 'lenient') return { ok: false, error: 'adult_check_not_passed' };
    return { ok: false, error: op.readDocument ? 'document_unreadable_reverify_required' : 'document_analyzer_unavailable' };
  }

  // Every reading in play must say adult; the applicant's declared date can only hold the case.
  let adult: 'adult' | 'minor' | 'unknown' = 'adult';
  for (const r of readings) {
    const declaredDob = readingSource === 'self_attested' ? r.dob : prepared.declaredDob;
    const one = adultCheck({ documentDob: r.dob, declaredDob }, now).result;
    if (one === 'minor') adult = 'minor';
    else if (one === 'unknown' && adult !== 'minor') adult = 'unknown';
  }
  if (adult === 'minor') return { ok: false, error: MINOR_REFUSAL, readingSource };
  if (adult !== 'adult') {
    return { ok: false, error: readingSource === 'analyzer' ? 'document_unreadable_reverify_required' : 'adult_check_not_passed', readingSource };
  }

  const linked = await linkCaseToPerson(gate, caseId, readings, {}, now);
  if (linked.outcome === 'refused') {
    return { ok: false, error: `one_person_check_refused:${linked.reason ?? 'refused'}`, readingSource };
  }
  await s.setAdultCheck(caseId, 'adult', now);
  return { ok: true, outcome: linked.outcome, readingSource };
}

/**
 * Bind a case that is ALREADY verified to its deduplicated person, changing nothing else: the
 * backfill's unit (`kyc-person-backfill.ts`) for cases verified before every verified path ran
 * the one-person step. One transaction under the case lock: the person, the link, the adult row
 * and the audit row (`case.person.backfill`, actor = the operator) are written together or not
 * at all. The case's decision, `verifiedAt` and `expiresAt` are never written. A refusal writes
 * nothing at all (no adult row, no decision row).
 *
 * Re-checked under the lock, per case: still `verified`, not tombstoned, not expired, still its
 * user's latest case, `eligible` (the caller's preconditions) still holds, and the decision on
 * record is about what is stored now ({@link decidedOnStoredEvidence}).
 *
 * The operator is never the member the case belongs to (`operator_is_case_owner`), by subject
 * or by a recorded link (kyc-subject-link.ts). With `reportSelfApproved`, a case whose latest
 * recorded approval was written by its own member is reported (`self_approved_not_bound`) and
 * left exactly as it is.
 */
export async function bindVerifiedCaseToPerson(
  store: KycCaseStore,
  audit: KycAuditLog,
  opts: {
    actor: string;
    caseId: string;
    onePerson: AdjudicationOnePerson;
    now?: number;
    /** Further preconditions, read under the lock; a string is the refusal code. */
    eligible?: (c: KycCase, s: KycCaseStore) => Promise<string | null>;
    /** The recorded links between subjects (wallet registry, user store). */
    linkage?: SubjectLinkage;
    /** Leave a case alone when its latest recorded approval was written by its own member. */
    reportSelfApproved?: boolean;
  },
): Promise<{ ok: true; outcome: OnePersonOutcome['outcome']; readingSource: ReadingSource } | { ok: false; error: string }> {
  const now = opts.now ?? Date.now();
  const op = opts.onePerson;
  if (!op.gate) return { ok: false, error: 'one_person_gate_unavailable' };
  const gate = op.gate;
  // The backfill binds from the analyzer's reading only.
  const analyzerOnly: AdjudicationOnePerson = { gate, required: true, readDocument: op.readDocument, declaredDob: op.declaredDob };
  const prepared = await prepareReading(opts.caseId, analyzerOnly);
  type Bound = { ok: true; outcome: OnePersonOutcome['outcome']; readingSource: ReadingSource } | { ok: false; error: string };
  // Who the case belongs to does not change: read before the lock, so the link lookups (other
  // tables, other pools) never run inside the unit.
  const c0 = await store.getCase(opts.caseId);
  if (!c0) return { ok: false, error: 'case_not_found' };
  const owner = c0.externalUserId;
  const operatorIs = await sameMember(opts.actor, owner, opts.linkage);
  if (operatorIs === 'same') return { ok: false, error: 'operator_is_case_owner' };
  if (operatorIs === 'unknown') return { ok: false, error: 'operator_check_unavailable' };
  if (opts.reportSelfApproved) {
    const approvals = (await audit.list({ caseId: opts.caseId, limit: 1000 })).filter(
      (r) => r.action === 'case.adjudicate' && r.detail?.['decision'] === 'verified',
    );
    const latest = approvals[0]; // newest first
    if (latest) {
      const by = await sameMember(latest.actor, owner, opts.linkage);
      if (by === 'same') return { ok: false, error: 'self_approved_not_bound' };
      if (by === 'unknown') return { ok: false, error: 'operator_check_unavailable' };
    }
  }
  const unit = store.withCaseLock<Bound>(opts.caseId, async (q) => {
    const s = store.on(q);
    const refuse = (error: string): { commit: boolean; value: Bound } => ({ commit: false, value: { ok: false, error } });
    const c = await s.getCase(opts.caseId);
    if (!c) return refuse('case_not_found');
    if (c.tombstonedAt) return refuse('case_tombstoned');
    if (c.status !== 'verified') return refuse('case_not_verified');
    if (c.expiresAt !== undefined && c.expiresAt <= now) return refuse('case_expired_reverify_required');
    if ((await s.getLatestCaseForUser(c.externalUserId))?.caseId !== c.caseId) return refuse('case_superseded');
    const why = opts.eligible ? await opts.eligible(c, s) : null;
    if (why) return refuse(why);
    const r = await bindLocked(s, audit.on(q), gate.on(q), opts.caseId, analyzerOnly, prepared, now, () => decidedOnStoredEvidence(s, c));
    if (!r.ok) return refuse(r.error);
    // Last write of the transaction: the audit row commits with the person or not at all.
    await audit.on(q).record({
      actor: opts.actor,
      action: 'case.person.backfill',
      caseId: opts.caseId,
      detail: { person: r.outcome, readingSource: r.readingSource },
    });
    return { commit: true, value: r };
  });
  try {
    return await unit;
  } catch (e) {
    if (e instanceof CaseBusyError) return { ok: false, error: 'case_busy_try_again' };
    throw e;
  }
}

/**
 * Admin adjudicates a case (approve/reject). Returns the signed webhook for the entitlement path.
 *
 * What this guarantees:
 *   - an admin never decides their own case: not under the same subject, and not under another
 *     subject that the service's records link to the case's member (kyc-subject-link.ts, which
 *     also says what no record can show). When those records cannot be read, it is refused;
 *   - a hand approval is an approval of the engine's decision on what is stored NOW
 *     ({@link decidedOnStoredEvidence}): a rejected case, a case the engine never decided, a
 *     case whose evidence changed since the decision, a case with no passing face match against
 *     the stored document, and a screening hit are refused;
 *   - a `verified` adjudication goes through the one-person path first (`kyc-person-link.ts`,
 *     the engine's path): it records the document's adult reading and binds the case to its
 *     deduplicated person, idempotently, and is refused when the gate refuses (a second person
 *     record is never created by hand; ADR one-person-one-SBT section 2.3). `onePerson` is
 *     required: there is no way to ask for `verified` without it. Only the explicit
 *     non-production opt-out of the gate (`required: false` and no gate) skips the step;
 *   - the person, the link, the adult row, the decision and the audit row are ONE transaction
 *     under the case lock, so two decisions on one case (or a decision and the backfill) never
 *     interleave, and a failure leaves none of them;
 *   - approving a case that is already verified binds its person if it has none and changes
 *     nothing else: `verifiedAt` and `expiresAt` stay as they were (the webhook carries the
 *     original time). An expired or revoked case is not approved again; the member re-verifies;
 *   - the audit row names the reading source.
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
    onePerson: AdjudicationOnePerson;
    /** The recorded links between subjects (wallet registry, user store) for the own-case rule. */
    linkage?: SubjectLinkage;
  },
): Promise<{ ok: true; alreadyVerified: boolean; signedWebhook: { body: Buffer; headers: Record<string, string> } } | { ok: false; error: AdjudicationRefusal }> {
  const verify = opts.decision === 'verified';
  const op = opts.onePerson as AdjudicationOnePerson | undefined;
  const refused = async (error: AdjudicationRefusal, readingSource?: ReadingSource) => {
    // PII-free: the refusal code and the reading source only.
    await audit.record({
      actor: opts.actor,
      action: 'case.adjudicate.refused',
      caseId: opts.caseId,
      detail: { decision: opts.decision, error, ...(readingSource ? { readingSource } : {}) },
    });
    return { ok: false as const, error };
  };

  const c0 = await store.getCase(opts.caseId);
  if (!c0) return { ok: false, error: 'case_not_found' };
  if (c0.tombstonedAt) return { ok: false, error: 'case_tombstoned' };
  const actorIs = await sameMember(opts.actor, c0.externalUserId, opts.linkage);
  if (actorIs === 'same') return refused('self_adjudication_refused');
  if (actorIs === 'unknown') return refused('self_adjudication_check_unavailable');
  // Runtime as well as type level: a caller that leaves the one-person inputs out is refused.
  if (verify && !op) return refused('one_person_inputs_required');
  // TOK1B X-1: a stored minor cannot be approved by hand; an OCR misread is corrected and the
  // engine re-run, so the stored result always reflects the document.
  if (verify && (await store.getAdultCheck(opts.caseId)) === 'minor') return { ok: false, error: MINOR_REFUSAL };

  const gated = verify && !!op && (op.required || !!op.gate);
  let prepared: PreparedReading = {};
  if (gated && op) {
    if (op.reviewerReading && !op.reviewerReadingEnabled) return refused('reviewer_reading_disabled');
    if (!op.gate) return refused('one_person_gate_unavailable');
    prepared = await prepareReading(opts.caseId, op);
  }

  const now = Date.now();
  type Done = { ok: true; alreadyVerified: boolean; occurredAt: number } | (BindRefusal & { wasVerified?: boolean });
  const unit = store.withCaseLock<Done>(opts.caseId, async (q) => {
    const s = store.on(q);
    const a = audit.on(q);
    const stop = (v: BindRefusal & { wasVerified?: boolean }): { commit: boolean; value: Done } => ({ commit: false, value: v });
    // Read again under the lock: an earlier unit may have decided, deleted or bound the case.
    const c = await s.getCase(opts.caseId);
    if (!c) return stop({ ok: false, error: 'case_not_found' });
    if (c.tombstonedAt) return stop({ ok: false, error: 'case_tombstoned' });
    const wasVerified = c.status === 'verified';
    let person: OnePersonOutcome['outcome'] | undefined;
    let readingSource: ReadingSource | undefined;
    // A second rejection (a double click) would re-date the decision and add a second row.
    if (!verify && c.status === 'rejected') return stop({ ok: false, error: 'case_already_rejected' });
    if (verify) {
      if (c.status === 'revoked') return stop({ ok: false, error: 'case_revoked' });
      if (c.status === 'rejected') return stop({ ok: false, error: 'case_rejected' });
      if (wasVerified && c.expiresAt !== undefined && c.expiresAt <= now) {
        return stop({ ok: false, error: 'case_expired_reverify_required' });
      }
      if ((await s.getAdultCheck(opts.caseId)) === 'minor') return stop({ ok: false, error: MINOR_REFUSAL });
      // A case waiting for review: the engine's decision must be about what is stored now. A
      // case that is already verified is checked inside the bind, only when there is a person
      // still to bind.
      if (!wasVerified) {
        const why = await decidedOnStoredEvidence(s, c);
        if (why) return stop({ ok: false, error: why });
      }
      if (gated && op?.gate) {
        const r = await bindLocked(s, a, op.gate.on(q), opts.caseId, op, prepared, now, wasVerified ? () => decidedOnStoredEvidence(s, c) : undefined);
        if (!r.ok) return stop({ ...r, wasVerified });
        person = r.outcome;
        readingSource = r.readingSource;
      }
    }
    // A case that is already verified keeps its dates: approving it again only binds its person.
    const alreadyVerified = verify && wasVerified;
    if (!alreadyVerified) {
      await s.setDecision(opts.caseId, {
        decision: opts.decision,
        screeningResult: c.screeningResult,
        ...(verify
          ? { verifiedAt: now, expiresAt: now + 365 * 864e5, retentionUntil: now + 365 * 864e5 }
          : { retentionUntil: now + 365 * 864e5 }),
      });
    }
    // The policy and assurance of a hand approval (kyc-policy.ts); a rejection records none.
    const policyName = op?.policy ?? 'strict';
    const assurance = !verify ? 'none' : readingSource === 'self_attested' ? 'self_attested_document' : 'standard';
    if (!alreadyVerified) await s.setAssurance(opts.caseId, { policy: policyName, assurance }, now);
    // BIPA: destroy the biometric once a decision is recorded (D3.2).
    const biometricsDestroyed = await s.destroyBiometricsForCase(opts.caseId, now);
    // Last write of the transaction: the audit row commits with the decision and the person.
    await a.record({
      actor: opts.actor,
      action: 'case.adjudicate',
      caseId: opts.caseId,
      detail: {
        decision: opts.decision,
        reason: opts.reason,
        biometricsDestroyed,
        ...(person ? { person } : {}),
        ...(readingSource ? { readingSource } : {}),
        ...(alreadyVerified ? { alreadyVerified: true } : {}),
        policy: policyName,
        ...(alreadyVerified ? {} : { assurance }),
      },
    });
    return { commit: true, value: { ok: true, alreadyVerified, occurredAt: alreadyVerified ? (c.verifiedAt ?? now) : now } };
  });
  let done: Done;
  try {
    done = await unit;
  } catch (e) {
    // Nothing was written; the reviewer can try again.
    if (e instanceof CaseBusyError) return { ok: false, error: 'case_busy_try_again' };
    throw e;
  }

  if (!done.ok) {
    // The transaction was rolled back; what follows is recorded on its own.
    if (done.error === 'case_not_found' || done.error === 'case_tombstoned') return { ok: false, error: done.error };
    // A minor reading of a case that is not verified is recorded, as the engine records it. A
    // verified case never gets a new adult row from a refused approval.
    if (done.error === MINOR_REFUSAL && done.readingSource && !done.wasVerified) {
      await store.setAdultCheck(opts.caseId, 'minor', now);
    }
    return refused(done.error, done.readingSource);
  }
  const body = Buffer.from(
    JSON.stringify({
      caseId: opts.caseId,
      externalUserId: c0.externalUserId,
      kind: opts.decision,
      occurredAt: done.occurredAt,
      screeningResult: c0.screeningResult,
    }),
    'utf8',
  );
  const sig = createHmac('sha256', opts.webhookSecret).update(body).digest('hex');
  return { ok: true, alreadyVerified: done.alreadyVerified, signedWebhook: { body, headers: { 'x-citrate-kyc-sig': sig } } };
}

/** Shortest and longest written reason a reopen accepts (trimmed). */
export const REOPEN_REASON_MIN = 10;
export const REOPEN_REASON_MAX = 1000;

export type ReopenRefusal =
  | 'case_not_found'
  | 'case_tombstoned'
  | 'case_legal_hold'
  | 'reason_required'
  /** Only a rejected case is reopened. */
  | 'case_not_rejected'
  /** The member has a newer case; that one is the member's verification now. */
  | 'case_superseded'
  /** A screening hit is a compliance decision, not reopened here. */
  | 'screening_hit_not_reopenable'
  /** The rejection on record was not written by an admin (the engine's automatic rejection). */
  | 'not_a_manual_rejection'
  | 'self_reopen_refused'
  | 'self_reopen_check_unavailable'
  | 'case_busy_try_again';

/**
 * Whether the rejection now on a case was written by an admin, read from the audit log: the newest
 * row among the case's admin rejections (`case.adjudicate`, decision `rejected`) and its reopens
 * (`case.reopen`) must be an admin rejection, written at or after the case's decision time.
 *
 * The engine writes no audit row when it rejects (its only automatic rejection is a corroborated
 * sanctions hit, kyc-engine.ts decide), so a rejection with no admin row after the last reopen is
 * the engine's. Returns the admin rejection row, or null.
 */
function manualRejectionOf(rows: Awaited<ReturnType<KycAuditLog['list']>>, decisionAt: number | undefined) {
  // `list` is newest first.
  const newest = rows.find(
    (r) => r.action === 'case.reopen' || (r.action === 'case.adjudicate' && r.detail?.['decision'] === 'rejected'),
  );
  if (!newest || newest.action !== 'case.adjudicate') return null;
  if (decisionAt === undefined || newest.at < decisionAt) return null;
  return newest;
}

/**
 * Admin "Reopen case": take a case an admin REJECTED by hand back to capture, so the member can
 * do the ID capture again. For a rejection made by mistake.
 *
 * What this guarantees:
 *   - it never approves anything: the case goes back to `created` with no decision, no record of
 *     what a decision was made on and no adult result, so the engine decides it afresh once the
 *     member finishes a new capture, and a hand approval afterwards needs everything it needs
 *     today (adjudicateCase: the engine's decision, a passing face match, the one-person step);
 *   - only a rejection written by an admin is reopened ({@link manualRejectionOf}). The engine's
 *     automatic rejection and any case with a screening hit are refused;
 *   - only the member's latest case, not deleted, not under a legal hold;
 *   - an admin never reopens their own case (the same own-case rule as adjudicateCase);
 *   - a written reason is required;
 *   - the state change and the audit row (`case.reopen`: who, when, the reason, the prior status,
 *     decision, screening result and decision time, and which admin rejection it undoes) are ONE
 *     transaction under the case lock. The audit log is append-only and hash-chained; the
 *     rejection row stays in it. A refusal for an existing case is audited
 *     (`case.reopen.refused`, code only).
 *
 * The capture evidence already stored is kept; a new capture replaces it step by step
 * (kyc-capture.ts). The rejection's entitlement record (`revoked`) is not changed here: it moves
 * when the case is decided again.
 */
export async function reopenRejectedCase(
  store: KycCaseStore,
  audit: KycAuditLog,
  opts: { actor: string; caseId: string; reason: string; linkage?: SubjectLinkage; now?: number },
): Promise<{ ok: true; caseId: string; status: 'created' } | { ok: false; error: ReopenRefusal }> {
  const reason = (opts.reason ?? '').trim();
  const c0 = await store.getCase(opts.caseId);
  if (!c0) return { ok: false, error: 'case_not_found' };
  const refused = async (error: ReopenRefusal) => {
    // PII-free: the refusal code only.
    await audit.record({ actor: opts.actor, action: 'case.reopen.refused', caseId: opts.caseId, detail: { error } });
    return { ok: false as const, error };
  };
  if (c0.tombstonedAt) return { ok: false, error: 'case_tombstoned' };
  if (reason.length < REOPEN_REASON_MIN || reason.length > REOPEN_REASON_MAX) return refused('reason_required');
  // Who the case belongs to does not change: checked before the lock (other tables, other pools).
  const actorIs = await sameMember(opts.actor, c0.externalUserId, opts.linkage);
  if (actorIs === 'same') return refused('self_reopen_refused');
  if (actorIs === 'unknown') return refused('self_reopen_check_unavailable');

  type Done = { ok: true } | { ok: false; error: ReopenRefusal };
  const unit = store.withCaseLock<Done>(opts.caseId, async (q) => {
    const s = store.on(q);
    const a = audit.on(q);
    const stop = (error: ReopenRefusal) => ({ commit: false, value: { ok: false as const, error } });
    const c = await s.getCase(opts.caseId);
    if (!c) return stop('case_not_found');
    if (c.tombstonedAt) return stop('case_tombstoned');
    if (c.legalHold) return stop('case_legal_hold');
    if (c.status !== 'rejected') return stop('case_not_rejected');
    if (c.screeningResult === 'hit') return stop('screening_hit_not_reopenable');
    if ((await s.getLatestCaseForUser(c.externalUserId))?.caseId !== c.caseId) return stop('case_superseded');
    const rejection = manualRejectionOf(await a.list({ caseId: c.caseId, limit: 1000 }), c.decisionAt);
    if (!rejection) return stop('not_a_manual_rejection');

    if (!(await s.reopenRejected(c.caseId))) return stop('case_not_rejected');
    await s.clearDecisionEvidence(c.caseId);
    await s.clearAdultCheck(c.caseId);
    // Last write of the transaction: the audit row commits with the change or not at all.
    await a.record(
      {
        actor: opts.actor,
        action: 'case.reopen',
        caseId: c.caseId,
        detail: {
          reason,
          priorStatus: c.status,
          priorDecision: c.decision ?? null,
          priorScreeningResult: c.screeningResult ?? null,
          priorDecisionAt: c.decisionAt ?? null,
          rejectedBy: rejection.actor,
          rejectionAuditId: rejection.auditId,
          newStatus: 'created',
        },
      },
      opts.now,
    );
    return { commit: true, value: { ok: true } };
  });
  let done: Done;
  try {
    done = await unit;
  } catch (e) {
    if (e instanceof CaseBusyError) return { ok: false, error: 'case_busy_try_again' };
    throw e;
  }
  if (!done.ok) {
    if (done.error === 'case_not_found' || done.error === 'case_tombstoned') return { ok: false, error: done.error };
    return refused(done.error);
  }
  return { ok: true, caseId: opts.caseId, status: 'created' };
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
