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
import { keccak256, toHex } from 'viem';
import { CaseBusyError, captureEvidenceIds, isCaptureKind, type KycCase, type KycCaseStore, type CaseStatus, type PgLike } from './kyc-cases-pg.js';
import { PgStarkCommitmentStore } from './attestor/stark-commitment-store.js';
import { PgMintStore } from './sbt/mint-store-pg.js';
import type { KycAuditLog } from './kyc-audit-pg.js';
import { openField } from './kyc-crypto.js';
import { adultCheck } from './kyc-adult.js';
import type { DedupGate } from './kyc-dedup.js';
import { linkCaseToPerson, type DocumentReading, type OnePersonOutcome } from './kyc-person-link.js';
import { sameMember, sameSubject, type SubjectLinkage } from './kyc-subject-link.js';
import type { PaidMembershipClient } from './sbt/paid-membership.js';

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
  const db = store.database;
  const res = status
    ? await db.query(
        `SELECT case_id, external_user_id, status, decision, screening_result, created_at, updated_at
         FROM kyc_cases WHERE status = $1 AND tombstoned_at IS NULL ORDER BY created_at DESC LIMIT ${Math.min(Math.max(1, limit), 1000)}`,
        [status],
      )
    : await db.query(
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
  /**
   * Never take the idempotent return: read the document and run `linkCaseToPerson` even for a
   * case already bound, so the case's own readings must lead to the bound person. The
   * verification move sets that binding itself just before (moveVerificationToAccount).
   */
  recheckReadings = false,
): Promise<BindResult> {
  const reviewer = op.reviewerReadingEnabled ? op.reviewerReading : undefined;
  const bound = await gate.caseBinding(caseId);
  const storedAdult = await s.getAdultCheck(caseId);
  // Idempotent: a completed binding to a live person with an adult reading needs nothing new.
  if (!recheckReadings && bound && bound.status === 'live' && storedAdult === 'adult' && !reviewer && (await gate.holdsNameDob(bound.personId))) {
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
    const { policy: policyName, assurance, biometricsDestroyed } = await recordHandDecision(
      s,
      opts.caseId,
      { decision: opts.decision, screeningResult: c.screeningResult, op, readingSource, alreadyVerified },
      now,
    );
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
  const signedWebhook = signedDecision(opts.webhookSecret, {
    caseId: opts.caseId,
    externalUserId: c0.externalUserId,
    kind: opts.decision,
    occurredAt: done.occurredAt,
    screeningResult: c0.screeningResult,
  });
  return { ok: true, alreadyVerified: done.alreadyVerified, signedWebhook };
}

/** A decision event for this service's /kyc/webhook, signed with the in-house webhook secret. */
export interface SignedDecision {
  body: Buffer;
  headers: Record<string, string>;
}

function signedDecision(
  secret: string,
  e: { caseId: string; externalUserId: string; kind: 'verified' | 'rejected'; occurredAt: number; screeningResult?: string },
): SignedDecision {
  const body = Buffer.from(
    JSON.stringify({ caseId: e.caseId, externalUserId: e.externalUserId, kind: e.kind, occurredAt: e.occurredAt, screeningResult: e.screeningResult }),
    'utf8',
  );
  return { body, headers: { 'x-citrate-kyc-sig': createHmac('sha256', secret).update(body).digest('hex') } };
}

/**
 * The writes that record a decision made by hand, shared by the approval and the verification
 * move (Rule 9: one place for the dates and the assurance):
 *   - unless the case is already verified (an approval that only binds its person keeps its
 *     dates), the decision with its dates (verified: valid for a year; both: kept a year) and the
 *     policy and assurance (kyc-policy.ts; a rejection records `none`);
 *   - BIPA: the biometric is destroyed once a decision is recorded (D3.2).
 * Run on the case lock's session.
 */
async function recordHandDecision(
  s: KycCaseStore,
  caseId: string,
  d: {
    decision: 'verified' | 'rejected';
    screeningResult: KycCase['screeningResult'];
    op: AdjudicationOnePerson | undefined;
    readingSource: ReadingSource | undefined;
    alreadyVerified: boolean;
  },
  now: number,
): Promise<{ policy: string; assurance: string; biometricsDestroyed: number }> {
  const verify = d.decision === 'verified';
  const year = 365 * 864e5;
  if (!d.alreadyVerified) {
    await s.setDecision(caseId, {
      decision: d.decision,
      screeningResult: d.screeningResult,
      ...(verify ? { verifiedAt: now, expiresAt: now + year, retentionUntil: now + year } : { retentionUntil: now + year }),
    });
  }
  const a = approvalAssurance(d.op, d.readingSource);
  const assurance = verify ? a.assurance : 'none';
  if (!d.alreadyVerified) await s.setAssurance(caseId, { policy: a.policy, assurance }, now);
  const biometricsDestroyed = await s.destroyBiometricsForCase(caseId, now);
  return { policy: a.policy, assurance, biometricsDestroyed };
}

/** The policy and assurance recorded with a hand approval (kyc-policy.ts). */
function approvalAssurance(op: AdjudicationOnePerson | undefined, readingSource: ReadingSource | undefined): { policy: string; assurance: string } {
  return { policy: op?.policy ?? 'strict', assurance: readingSource === 'self_attested' ? 'self_attested_document' : 'standard' };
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

// ── KYC-MOVE-065: move a verification to a member's new account ────────────────

/** Shortest and longest written reason a move accepts (trimmed): the same bounds as a reopen. */
export const MOVE_REASON_MIN = REOPEN_REASON_MIN;
export const MOVE_REASON_MAX = REOPEN_REASON_MAX;
/** Moves per super admin per window (the route's limiter; repeats count too). */
export const MOVE_RATE_LIMIT = 10;
export const MOVE_RATE_WINDOW_MS = 60 * 60 * 1000;

export type MoveRefusal =
  | 'case_not_found'
  | 'case_tombstoned'
  | 'rate_limited'
  /** The actor is not in KYC_SUPER_ADMIN_SUBS (an unset list refuses everyone). */
  | 'super_admin_required'
  | 'reason_required'
  /** The target case belongs to another account than the one the request names. */
  | 'target_case_not_owned_by_to_sub'
  /** The old and the new account are the same account. */
  | 'same_account'
  /** The super admin is one of the two accounts, and KYC_SUPER_ADMIN_SELF_MOVE is not on. */
  | 'self_move_refused'
  | 'self_move_check_unavailable'
  /** The target case is not waiting for review (and is not the result of this same move). */
  | 'target_case_not_pending'
  /** The new account has a newer case; that one is its verification now. */
  | 'target_case_superseded'
  /** The old account's latest decided case is not a live verification. */
  | 'from_not_verified'
  /** The old account's verified case is bound to no person, or to a revoked one. */
  | 'from_not_bound'
  /** The target case is not held by the one-person rule as a duplicate of a verified person. */
  | 'target_not_duplicate_person'
  /** The target case's own document readings do not lead to the old account's person. */
  | 'target_not_same_person'
  /**
   * The target's document could not be read by the analyzer. A move takes a verification away
   * from another account, so it rests only on an authentic reading of the target's document,
   * never on a typed name and date of birth (the lenient fallback) alone.
   */
  | 'move_requires_document_reading'
  | 'case_busy_try_again'
  | AdjudicationRefusal;

/** What the old account holds of a member registration (read only; nothing here writes it). */
export interface OldAccountMember {
  /** The STARK member-commitment row of the old account (stark_member_commitments). */
  registration: 'active' | 'revoked' | 'none' | 'unknown';
  /** The attestor-path member token mint row of the old account (sbt_attestor_mints). */
  tokenMint: 'pending' | 'submitted' | 'minted' | 'refused' | 'none' | 'unknown';
}

/**
 * Paid membership (core-membership, keyed per account) of both accounts, read at the move and
 * reported, never moved. `not_configured` when this service has no paid-status check.
 */
export interface MovePaidMembership {
  oldAccount: 'paid' | 'not_paid' | 'unavailable' | 'not_configured';
  newAccount: 'paid' | 'not_paid' | 'unavailable' | 'not_configured';
}

/**
 * Follow-up notes a move reports for the old account's member records. Codes only.
 *   - `paid_membership_not_moved`: the old account has paid membership and the new one does not;
 *     paid membership is per account and a move does not carry it over.
 *   - `paid_membership_unreadable`: the paid status of an account could not be read.
 *   - `registration_handed_over`: the old account's STARK member registration row was handed
 *     over (stark-commitment-store.ts handOverForMove): the new account registers a fresh
 *     commitment.
 *   - `old_account_leaf_revoke_pending_confirm`: the old leaf stays live on chain (its standing
 *     lapses because the KYC gate refuses the old account) and its revoke is HELD until a super
 *     admin confirms it (POST /admin/kyc/move-person/confirm-revoke, {@link confirmMoveRevoke}).
 *   - `old_account_registration_kept_on_chain` / `new_account_registration_held_by_old_account`:
 *     the registration could not be handed over (not readable before the move, or another
 *     person's row); one registration per person, so the new account is refused
 *     (`person_has_other_account`) until that row is handled by hand.
 *   - `old_account_token_mint_on_record` / `new_account_token_mint_held_by_old_account`: the same
 *     for the attestor-path member token.
 *   - `old_account_member_records_unreadable`: a record could not be read; check by hand.
 */
export type MoveFollowUp =
  | 'registration_handed_over'
  | 'old_account_leaf_revoke_pending_confirm'
  | 'old_account_registration_kept_on_chain'
  | 'new_account_registration_held_by_old_account'
  | 'old_account_token_mint_on_record'
  | 'new_account_token_mint_held_by_old_account'
  | 'old_account_member_records_unreadable'
  | 'paid_membership_not_moved'
  | 'paid_membership_unreadable';

export type MoveResult =
  | {
      ok: true;
      /** A repeat of a move already made: nothing was written, the result is the original's. */
      alreadyMoved?: true;
      fromSub: string;
      toSub: string;
      fromCaseId: string;
      toCaseId: string;
      readingSource: ReadingSource;
      oldAccountMember: OldAccountMember;
      /** The old account's STARK registration hand-over (KYC-MOVE-065 option a). */
      registrationHandover: RegistrationHandover;
      paidMembership: MovePaidMembership;
      followUp: MoveFollowUp[];
      /** For the entitlement path (/kyc/webhook): the new account verified, the old one not. */
      signedWebhooks: SignedDecision[];
    }
  | MovePreview
  | { ok: false; error: MoveRefusal };

/**
 * What a move WOULD rest on, shown to the super admin before the confirm (`preview: true`): every
 * check before the move's unit has passed. Nothing is written, nothing is audited, the rate limit
 * is not used. The unit re-checks all of it under the lock.
 */
export interface MovePreview {
  ok: true;
  preview: true;
  fromSub: string;
  toSub: string;
  fromCaseId: string;
  toCaseId: string;
  readingSource: ReadingSource;
  policy: string;
  assurance: string;
  oldAccountMember: OldAccountMember;
  paidMembership: MovePaidMembership;
}

/**
 * The old account's member records, read with the stores that own them (no schema is created;
 * a store that cannot be read reports `unknown`). Read before the move's unit and outside it, so
 * a missing table never aborts the transaction. Never returns a commitment, a person id or a tag.
 */
async function readOldAccountMember(pool: PgLike, sub: string): Promise<OldAccountMember> {
  let registration: OldAccountMember['registration'];
  try {
    const row = await new PgStarkCommitmentStore(pool).getBySub(sub);
    registration = !row ? 'none' : row.status === 'active' ? 'active' : 'revoked';
  } catch {
    registration = 'unknown';
  }
  let tokenMint: OldAccountMember['tokenMint'];
  try {
    const row = await new PgMintStore(pool).getBySub(sub);
    tokenMint = row ? row.status : 'none';
  } catch {
    tokenMint = 'unknown';
  }
  return { registration, tokenMint };
}

/** What the move did with the old account's STARK registration row. */
export interface RegistrationHandover {
  handedOver: boolean;
  /** Old leaf revokes held for a super-admin confirm (0 when nothing can still be a live leaf). */
  pendingRevokes: number;
}

/** Both accounts' paid status; a check that throws or answers otherwise is `unavailable`. */
async function readPaidMembership(client: PaidMembershipClient | null | undefined, fromSub: string, toSub: string): Promise<MovePaidMembership> {
  if (!client) return { oldAccount: 'not_configured', newAccount: 'not_configured' };
  const one = async (sub: string): Promise<MovePaidMembership['oldAccount']> => {
    try {
      const v = await client.check(sub);
      return v === 'paid' || v === 'not_paid' ? v : 'unavailable';
    } catch {
      return 'unavailable';
    }
  };
  return { oldAccount: await one(fromSub), newAccount: await one(toSub) };
}

function followUpOf(m: OldAccountMember, h: RegistrationHandover, paid: MovePaidMembership): MoveFollowUp[] {
  const out: MoveFollowUp[] = [];
  if (paid.oldAccount === 'paid' && paid.newAccount !== 'paid') out.push('paid_membership_not_moved');
  if (paid.oldAccount === 'unavailable' || paid.newAccount === 'unavailable') out.push('paid_membership_unreadable');
  if (h.handedOver) {
    out.push('registration_handed_over');
    if (h.pendingRevokes > 0) out.push('old_account_leaf_revoke_pending_confirm');
  } else {
    if (m.registration === 'active') out.push('old_account_registration_kept_on_chain');
    if (m.registration === 'active' || m.registration === 'revoked') out.push('new_account_registration_held_by_old_account');
  }
  if (m.tokenMint !== 'none' && m.tokenMint !== 'unknown') out.push('old_account_token_mint_on_record', 'new_account_token_mint_held_by_old_account');
  if (m.registration === 'unknown' || m.tokenMint === 'unknown') out.push('old_account_member_records_unreadable');
  return out;
}

/**
 * Whether a case waits for review because the one-person rule found its document to belong to a
 * person already verified (`duplicate-person`), read from its audit rows (newest first): the
 * newest one-person outcome on record decides, whether the engine wrote it (`case.auto_decision`)
 * or an admin approval was refused for it (`case.adjudicate.refused`).
 */
function heldAsDuplicatePerson(rows: Awaited<ReturnType<KycAuditLog['list']>>): boolean {
  for (const r of rows) {
    if (r.action === 'case.auto_decision') {
      return r.detail?.['person'] === 'refused' && r.detail?.['personReason'] === 'duplicate-person';
    }
    const err = String(r.detail?.['error'] ?? '');
    if (r.action === 'case.adjudicate.refused' && err.startsWith('one_person_check_refused:')) {
      return err === 'one_person_check_refused:duplicate-person';
    }
  }
  return false;
}

/**
 * Super-admin "move verification to a new account" (owner decision 2026-12-21: one super admin,
 * no second approver). For a verified member who lost access to (or left) their old account and
 * verified again on a new one: the new account's case waits for review because the one-person
 * rule (TOK1B I1-2) has the same person bound to the old account's case.
 *
 * What this guarantees:
 *   - only a super admin (KYC_SUPER_ADMIN_SUBS, passed as `superAdmins`; empty refuses everyone),
 *     with a written reason, at most {@link MOVE_RATE_LIMIT} per window when a limiter is given;
 *   - a super admin never moves to or from their own account (by subject or by a recorded link,
 *     kyc-subject-link.ts) unless `allowSelfMove` (KYC_SUPER_ADMIN_SELF_MOVE=on);
 *   - the target must be the new account's latest case, waiting for review, held as a
 *     `duplicate-person` of a verified person, and pass what a hand approval needs about the
 *     engine's decision on what is stored now ({@link decidedOnStoredEvidence});
 *   - ONE transaction under the target case's lock, with the old case's row locked too: the old
 *     case's link to the person is moved to the target, then the target goes through the SAME
 *     one-person path as an approval (`bindLocked` -> `linkCaseToPerson`), which must find that
 *     the target's own document readings lead to that person and no one else; the old case turns
 *     `revoked` (kept, not deleted; retention and legal hold untouched); the target is recorded
 *     `verified`; one audit row per case (`kyc.person.move`). Any refusal writes none of it;
 *   - the membership gate (sbt/eligibility.ts checkKycPerson, read by the STARK registration,
 *     the attestor mint, the standing and the paid paths) then refuses the old account and
 *     passes the new one;
 *   - the target must be bound from the analyzer's authentic reading of its document
 *     (`move_requires_document_reading` otherwise, before anything is written): a typed name and
 *     date of birth alone (the lenient fallback) never moves a verification between accounts;
 *   - nothing is sent on chain. In the same unit the old account's STARK registration row is
 *     handed over (option a, owner 2026-12-21): the row leaves, so the new account registers a
 *     fresh commitment, and the old leaf's revoke is HELD (`registrationHandover`,
 *     `old_account_leaf_revoke_pending_confirm`) until a super admin confirms it
 *     ({@link confirmMoveRevoke}). The token mint row is read and reported, not changed;
 *   - both accounts' paid membership is read and reported (`paidMembership`), not moved;
 *   - `preview: true` runs every check before the unit and answers what the move would rest on
 *     ({@link MovePreview}): nothing written or audited, the rate limit not used;
 *   - idempotent: a repeat of a move already made writes nothing and returns the same result
 *     (`alreadyMoved`). A refusal for an existing target case is audited (code only).
 * Never logs. The audit rows carry subjects, case ids, the reason and codes; never a person id,
 * a document reading or a commitment.
 */
export async function moveVerificationToAccount(
  store: KycCaseStore,
  audit: KycAuditLog,
  opts: {
    actor: string;
    superAdmins: readonly string[];
    allowSelfMove: boolean;
    fromSub: string;
    toCaseId: string;
    /** When given, must be the target case's account. */
    toSub?: string;
    reason: string;
    webhookSecret: string;
    onePerson: AdjudicationOnePerson;
    linkage?: SubjectLinkage;
    limiter?: { hit(key: string, limit: number, windowMs: number): Promise<boolean> };
    /** Paid-status check (core-membership); null or absent reports `not_configured`. */
    paid?: PaidMembershipClient | null;
    /** Answer what the move would rest on; write nothing (see {@link MovePreview}). */
    preview?: boolean;
    now?: number;
  },
): Promise<MoveResult> {
  const preview = opts.preview === true;
  if (!preview && opts.limiter && !(await opts.limiter.hit(`kyc-move:${opts.actor}`, MOVE_RATE_LIMIT, MOVE_RATE_WINDOW_MS))) {
    return { ok: false, error: 'rate_limited' };
  }
  const c0 = await store.getCase(opts.toCaseId);
  if (!c0) return { ok: false, error: 'case_not_found' };
  if (c0.tombstonedAt) return { ok: false, error: 'case_tombstoned' };
  const refused = async (error: MoveRefusal): Promise<{ ok: false; error: MoveRefusal }> => {
    // PII-free: the refusal code only. A preview writes nothing.
    if (!preview) await audit.record({ actor: opts.actor, action: 'kyc.person.move.refused', caseId: opts.toCaseId, detail: { error } });
    return { ok: false, error };
  };
  if (!opts.superAdmins.some((s) => sameSubject(s, opts.actor))) return refused('super_admin_required');
  const reason = (opts.reason ?? '').trim();
  if (!preview && (reason.length < MOVE_REASON_MIN || reason.length > MOVE_REASON_MAX)) return refused('reason_required');
  const fromSub = opts.fromSub.trim();
  const toSub = c0.externalUserId;
  if (opts.toSub !== undefined && !sameSubject(opts.toSub, toSub)) return refused('target_case_not_owned_by_to_sub');
  if (sameSubject(fromSub, toSub)) return refused('same_account');

  // Own-account rule, both accounts (checked before the lock: other tables, other pools).
  let selfMove = false;
  for (const sub of [fromSub, toSub]) {
    const is = await sameMember(opts.actor, sub, opts.linkage);
    if (is === 'same') {
      if (!opts.allowSelfMove) return refused('self_move_refused');
      selfMove = true;
    } else if (is === 'unknown' && !opts.allowSelfMove) {
      return refused('self_move_check_unavailable');
    }
  }

  const webhooks = (fromCaseId: string, at: number): SignedDecision[] => [
    signedDecision(opts.webhookSecret, { caseId: opts.toCaseId, externalUserId: toSub, kind: 'verified', occurredAt: at, screeningResult: c0.screeningResult }),
    signedDecision(opts.webhookSecret, { caseId: fromCaseId, externalUserId: fromSub, kind: 'rejected', occurredAt: at }),
  ];

  // Idempotent repeat: the target is verified BY this move. Same result, nothing written.
  const repeat = async (): Promise<MoveResult> => {
    const prior = (await audit.list({ caseId: opts.toCaseId, limit: 1000 })).find(
      (r) => r.action === 'kyc.person.move' && r.detail?.['side'] === 'to' && sameSubject(String(r.detail?.['fromSub'] ?? ''), fromSub),
    );
    if (!prior) return refused('target_case_not_pending');
    const d = prior.detail ?? {};
    const fromCaseId = String(d['fromCaseId']);
    const verifiedAt = (await store.getCase(opts.toCaseId))?.verifiedAt ?? prior.at;
    return {
      ok: true,
      alreadyMoved: true,
      fromSub,
      toSub,
      fromCaseId,
      toCaseId: opts.toCaseId,
      readingSource: d['readingSource'] as ReadingSource,
      oldAccountMember: d['oldAccountMember'] as OldAccountMember,
      registrationHandover: (d['registrationHandover'] as RegistrationHandover | undefined) ?? { handedOver: false, pendingRevokes: 0 },
      paidMembership: (d['paidMembership'] as MovePaidMembership | undefined) ?? { oldAccount: 'not_configured', newAccount: 'not_configured' },
      followUp: (d['followUp'] as MoveFollowUp[] | undefined) ?? [],
      signedWebhooks: webhooks(fromCaseId, verifiedAt),
    };
  };
  if (c0.status === 'verified') return repeat();

  const from0 = await store.getLatestDecidedCaseForUser(fromSub);
  if (!from0 || from0.status !== 'verified') return refused('from_not_verified');
  const fromCaseId = from0.caseId;

  // The one-person inputs of an approval, without a reviewer reading: a move binds from the
  // analyzer's reading of the target's stored document (or the lenient policy's own entry).
  const op: AdjudicationOnePerson = { ...opts.onePerson, reviewerReading: undefined, reviewerReadingEnabled: false };
  if (!op.gate) return refused('one_person_gate_unavailable');
  const gate = op.gate;
  const prepared = await prepareReading(opts.toCaseId, op);
  // Only an authentic reading of the target's document moves a verification (re-checked below).
  if (!usable(prepared.analyzer)) return refused('move_requires_document_reading');
  const oldAccountMember = await readOldAccountMember(store.database, fromSub);
  const paidMembership = await readPaidMembership(opts.paid, fromSub, toSub);
  if (preview) {
    const { policy, assurance } = approvalAssurance(op, 'analyzer');
    return { ok: true, preview: true, fromSub, toSub, fromCaseId, toCaseId: opts.toCaseId, readingSource: 'analyzer', policy, assurance, oldAccountMember, paidMembership };
  }
  // The hand-over runs inside the unit whenever the registration table exists (it re-reads the
  // row there, so a registration made after this read is handed over too). Its own table must
  // exist before the unit: a failed statement would abort the transaction.
  const starkReadable = oldAccountMember.registration !== 'unknown';
  if (starkReadable) await new PgStarkCommitmentStore(store.database).ensureHandoverSchema();
  const now = opts.now ?? Date.now();

  type Done =
    | { ok: true; readingSource: ReadingSource; oldAccountMember: OldAccountMember; registrationHandover: RegistrationHandover; followUp: MoveFollowUp[] }
    | { ok: false; error: MoveRefusal }
    | { ok: 'verified_meanwhile' };
  const unit = store.withCaseLock<Done>(opts.toCaseId, async (q) => {
    const s = store.on(q);
    const a = audit.on(q);
    const g = gate.on(q);
    const stop = (error: MoveRefusal) => ({ commit: false, value: { ok: false as const, error } });
    // Read again under the lock.
    const c = await s.getCase(opts.toCaseId);
    if (!c) return stop('case_not_found');
    if (c.tombstonedAt) return stop('case_tombstoned');
    if (!sameSubject(c.externalUserId, toSub)) return stop('target_case_not_owned_by_to_sub');
    // Verified since the read above (a concurrent move, most likely): answered as a repeat.
    if (c.status === 'verified') return { commit: false, value: { ok: 'verified_meanwhile' as const } };
    if (c.status !== 'pending') return stop('target_case_not_pending');
    if ((await s.getLatestCaseForUser(toSub))?.caseId !== c.caseId) return stop('target_case_superseded');

    await s.lockCaseRow(fromCaseId);
    const f = await s.getCase(fromCaseId);
    if (!f || f.tombstonedAt || f.status !== 'verified' || !sameSubject(f.externalUserId, fromSub)) return stop('from_not_verified');
    if ((await s.getLatestDecidedCaseForUser(fromSub))?.caseId !== f.caseId) return stop('from_not_verified');
    const binding = await g.caseBinding(f.caseId);
    if (!binding || binding.status !== 'live') return stop('from_not_bound');

    if (!heldAsDuplicatePerson(await a.list({ caseId: c.caseId, limit: 1000 }))) return stop('target_not_duplicate_person');
    const why = await decidedOnStoredEvidence(s, c);
    if (why) return stop(why);
    if ((await s.getAdultCheck(c.caseId)) === 'minor') return stop(MINOR_REFUSAL);

    // Move the person's case link, then the approval's one-person path on the target: its own
    // readings must lead to that person (linkCaseToPerson answers `already-bound`) or nothing stays.
    const moved = await g.moveCaseLink(f.caseId, c.caseId, binding.personId, now);
    if (moved === 'from_not_linked') return stop('from_not_bound');
    if (moved !== 'moved') return stop('target_not_same_person');
    const r = await bindLocked(s, a, g, c.caseId, op, prepared, now, undefined, true);
    if (!r.ok) return stop(r.error.startsWith('one_person_check_refused:') ? 'target_not_same_person' : r.error);
    if (r.outcome !== 'already-bound') return stop('target_not_same_person');
    if (r.readingSource !== 'analyzer') return stop('move_requires_document_reading');

    // The old verification stops counting; the record, its retention and any legal hold stay.
    await s.setStatus(f.caseId, 'revoked');
    // Option (a): hand the old account's STARK registration over (one row per person), holding
    // the old leaf revoke for a super-admin confirm. Nothing reaches the outbox here.
    // The row as it is now, under the move's transaction: reported even when it appeared after
    // the first read (another person's row under the old account is reported, never handed over).
    const starkQ = new PgStarkCommitmentStore(q);
    const seen = starkReadable ? await starkQ.getBySub(fromSub) : null;
    const memberNow: OldAccountMember = starkReadable
      ? { ...oldAccountMember, registration: !seen ? 'none' : seen.status === 'active' ? 'active' : 'revoked' }
      : oldAccountMember;
    const registrationHandover: RegistrationHandover = seen
      ? await starkQ.handOverForMove(binding.personId, fromSub, { fromCaseId: f.caseId, toCaseId: c.caseId, toSub }, now)
      : { handedOver: false, pendingRevokes: 0 };
    const followUp = followUpOf(memberNow, registrationHandover, paidMembership);
    // The target is recorded as an approval records it (the same write block).
    const { policy, assurance, biometricsDestroyed } = await recordHandDecision(
      s,
      c.caseId,
      { decision: 'verified', screeningResult: c.screeningResult, op, readingSource: r.readingSource, alreadyVerified: false },
      now,
    );
    const detail = {
      fromSub,
      toSub,
      fromCaseId: f.caseId,
      toCaseId: c.caseId,
      reason,
      person: r.outcome,
      readingSource: r.readingSource,
      policy,
      assurance,
      selfMove,
      oldAccountMember: memberNow,
      registrationHandover,
      paidMembership,
      followUp,
      biometricsDestroyed,
    };
    // Last writes of the transaction: the audit rows commit with the move or not at all.
    await a.record({ actor: opts.actor, action: 'kyc.person.move', caseId: f.caseId, detail: { side: 'from', ...detail } }, now);
    await a.record({ actor: opts.actor, action: 'kyc.person.move', caseId: c.caseId, detail: { side: 'to', ...detail } }, now);
    return { commit: true, value: { ok: true, readingSource: r.readingSource, oldAccountMember: memberNow, registrationHandover, followUp } };
  });
  let done: Done;
  try {
    done = await unit;
  } catch (e) {
    if (e instanceof CaseBusyError) return { ok: false, error: 'case_busy_try_again' };
    throw e;
  }
  if (done.ok === 'verified_meanwhile') return repeat();
  if (!done.ok) {
    if (done.error === 'case_not_found' || done.error === 'case_tombstoned') return { ok: false, error: done.error };
    return refused(done.error);
  }
  return {
    ok: true,
    fromSub,
    toSub,
    fromCaseId,
    toCaseId: opts.toCaseId,
    readingSource: done.readingSource,
    oldAccountMember: done.oldAccountMember,
    registrationHandover: done.registrationHandover,
    paidMembership,
    followUp: done.followUp,
    signedWebhooks: webhooks(fromCaseId, now),
  };
}

/**
 * Of the given case ids, those with a held old-leaf revoke still waiting for a super-admin
 * confirm (the console shows "Revoke old leaf" only on those). A database without the hand-over
 * table flags none.
 */
export async function casesWithHeldRevoke(store: KycCaseStore, caseIds: readonly string[]): Promise<Set<string>> {
  try {
    return await new PgStarkCommitmentStore(store.database).casesWithPendingHandover(caseIds);
  } catch {
    return new Set();
  }
}

export type ConfirmRevokeRefusal =
  | 'case_not_found'
  | 'super_admin_required'
  /** No `kyc.person.move` is recorded for this case. */
  | 'no_move_on_record'
  /** The STARK attestor is off, starting or refused at boot: nothing can be queued now. */
  | 'attestor_unavailable'
  /** The move held no revoke (the old account had no registration that could be a live leaf). */
  | 'no_pending_revoke'
  /** The old leaf is still waiting as an addition; confirm again once it is posted. */
  | 'old_leaf_add_pending';

/** The attestor side of the confirm (stark-membership.ts StarkMembershipService). */
export interface HandoverRevokeConfirmer {
  confirmHandoverRevokes(
    toCaseId: string,
    actor: string,
  ): Promise<
    | { ok: true; fromSub: string; toSub: string; confirmedNow: { commitmentRef: string; outcome: string }[]; already: { commitmentRef: string; outcome: string }[] }
    | { ok: false; error: 'no_pending_revoke' | 'old_leaf_add_pending' }
  >;
}

/**
 * KYC-MOVE-065 option (a): a super admin confirms the old leaf revoke that a verification move
 * held. Only then is it queued on the attestor outbox (the worker posts it at its next tick).
 *   - super admins only (KYC_SUPER_ADMIN_SUBS), and only for a case a move is recorded for;
 *   - exactly once: the attestor claims each held revoke by compare-and-swap, so a repeat (also a
 *     concurrent one) reports `alreadyConfirmed` and queues nothing more;
 *   - audited: `kyc.person.move.revoke_confirmed` (actor, both subs, case ids, keccak refs of the
 *     commitments and what was done) when this call confirmed something; a refusal for an
 *     existing case writes `kyc.person.move.revoke_confirm.refused` (code only).
 * Meanwhile the old member token lapses through the KYC gate (the old account is not verified).
 */
export async function confirmMoveRevoke(
  store: KycCaseStore,
  audit: KycAuditLog,
  opts: { actor: string; superAdmins: readonly string[]; toCaseId: string; attestor: HandoverRevokeConfirmer | undefined },
): Promise<
  | { ok: true; alreadyConfirmed: boolean; fromSub: string; toSub: string; revokes: { commitmentRef: string; outcome: string }[] }
  | { ok: false; error: ConfirmRevokeRefusal }
> {
  const c = await store.getCase(opts.toCaseId);
  if (!c) return { ok: false, error: 'case_not_found' };
  const refused = async (error: ConfirmRevokeRefusal) => {
    await audit.record({ actor: opts.actor, action: 'kyc.person.move.revoke_confirm.refused', caseId: opts.toCaseId, detail: { error } });
    return { ok: false as const, error };
  };
  if (!opts.superAdmins.some((s) => sameSubject(s, opts.actor))) return refused('super_admin_required');
  // A move held the revoke on its target case; a reset holds it on the reset account's latest case.
  const moved = (await audit.list({ caseId: opts.toCaseId, limit: 1000 })).find(
    (r) => (r.action === 'kyc.person.move' && r.detail?.['side'] === 'to') || r.action === 'kyc.person.reset',
  );
  if (!moved) return refused('no_move_on_record');
  if (!opts.attestor) return refused('attestor_unavailable');
  const r = await opts.attestor.confirmHandoverRevokes(opts.toCaseId, opts.actor);
  if (!r.ok) return refused(r.error);
  if (r.confirmedNow.length > 0) {
    await audit.record({
      actor: opts.actor,
      action: 'kyc.person.move.revoke_confirmed',
      caseId: opts.toCaseId,
      detail: {
        fromSub: r.fromSub,
        toSub: r.toSub,
        source: moved.action === 'kyc.person.reset' ? 'reset' : 'move',
        fromCaseId: String(moved.detail?.['fromCaseId'] ?? opts.toCaseId),
        toCaseId: opts.toCaseId,
        revokes: r.confirmedNow,
      },
    });
    return { ok: true, alreadyConfirmed: false, fromSub: r.fromSub, toSub: r.toSub, revokes: r.confirmedNow };
  }
  return { ok: true, alreadyConfirmed: true, fromSub: r.fromSub, toSub: r.toSub, revokes: r.already };
}

// ── KYC-RESET-065: reset a member's verification so they can verify again ───────

export const RESET_REASON_MIN = REOPEN_REASON_MIN;
export const RESET_REASON_MAX = REOPEN_REASON_MAX;
/** Resets per super admin per window (the route's limiter; repeats count too, previews do not). */
export const RESET_RATE_LIMIT = 10;
export const RESET_RATE_WINDOW_MS = 60 * 60 * 1000;

export type ResetRefusal =
  | 'rate_limited'
  | 'super_admin_required'
  | 'reason_required'
  /** No account with a KYC record matches the identifier. */
  | 'identifier_not_found'
  /** The identifier matches more than one account with a KYC record. */
  | 'identifier_ambiguous'
  /** The user store or wallet registry could not be read; nothing was changed. */
  | 'identity_lookup_unavailable'
  /** A case of the account is on legal hold. */
  | 'legal_hold'
  /** The account's person is verified on another account too; releasing it would leave that one unbound. */
  | 'person_verified_on_other_account'
  | 'one_person_gate_unavailable'
  | 'case_busy_try_again'
  /** The account's cases changed between the first read and the lock; try again. */
  | 'changed_meanwhile_try_again'
  /** The super admin is the account (by subject or a recorded link) and KYC_SUPER_ADMIN_SELF_MOVE is not on. */
  | 'self_reset_refused'
  /** A link source could not be read, so the own-account rule could not be checked. */
  | 'self_reset_check_unavailable';

/** How an identifier is resolved to an account (user store and wallet registry; read only). */
export interface ResetLookup {
  /** The account an email belongs to (user store), or null. */
  subByEmail(email: string): Promise<string | null>;
  /** The account a wallet is linked to, or null. */
  ownerOfWallet(address: string): Promise<string | null>;
}

export type ResetMatch = 'email' | 'sub' | 'wallet' | 'case_id';

/**
 * Follow-up notes of a reset. Codes only.
 *   - `registration_handed_over` / `old_leaf_revoke_pending_confirm`: the account's STARK
 *     registration row was removed and its leaf revoke is held for the super-admin confirm
 *     (POST /admin/kyc/move-person/confirm-revoke with the reset's case id);
 *   - `token_mint_on_record`: an attestor-path member token mint is on record for the account
 *     (not changed, not revoked on chain);
 *   - `member_records_unreadable`: a member record could not be read; check by hand;
 *   - `paid_membership_kept`: paid membership is per account and stays;
 *   - `paid_membership_unreadable`: the paid status could not be read.
 */
export type ResetFollowUp =
  | 'registration_handed_over'
  | 'old_leaf_revoke_pending_confirm'
  | 'token_mint_on_record'
  | 'member_records_unreadable'
  | 'paid_membership_kept'
  | 'paid_membership_unreadable';

type ResetPaid = 'paid' | 'not_paid' | 'unavailable' | 'not_configured';

export type ResetResult =
  | {
      ok: true;
      sub: string;
      matchedBy: ResetMatch;
      /** The account's latest case: the audit row and any held revoke are keyed by it. */
      caseId: string;
      /** The cases whose status was changed to `revoked` (verified, pending or created). */
      casesReset: string[];
      accountMember: OldAccountMember;
      registrationHandover: RegistrationHandover;
      paidMembership: ResetPaid;
      followUp: ResetFollowUp[];
      /** For the entitlement path (/kyc/webhook): the account is no longer verified. */
      signedWebhooks: SignedDecision[];
    }
  /** A repeat: nothing written; the decision notice is signed again so a failed delivery can be re-sent. */
  | { ok: true; alreadyReset: true; sub: string; matchedBy: ResetMatch; caseId: string; signedWebhooks: SignedDecision[] }
  | {
      ok: true;
      preview: true;
      sub: string;
      matchedBy: ResetMatch;
      cases: { caseId: string; status: CaseStatus; legalHold: boolean }[];
      verified: boolean;
      personBound: boolean;
      accountMember: OldAccountMember;
      paidMembership: ResetPaid;
    }
  | { ok: false; error: ResetRefusal };

const looksLikeWallet = (s: string): boolean => /^0x[0-9a-fA-F]{40}$/.test(s);

/**
 * The one account an identifier names, among accounts with a KYC record: a case id (`case_...`),
 * an email (contains `@`, read from the user store), or an identity subject and, for a wallet
 * address, the account it is linked to (wallet registry). More than one account is ambiguous.
 */
async function resolveResetSubject(
  store: KycCaseStore,
  lookup: ResetLookup,
  identifier: string,
): Promise<{ sub: string; matchedBy: ResetMatch } | { error: 'identifier_not_found' | 'identifier_ambiguous' | 'identity_lookup_unavailable' }> {
  const id = identifier.trim();
  if (!id) return { error: 'identifier_not_found' };
  const hasKyc = async (sub: string) => (await store.getLatestCaseForUser(sub)) !== undefined;
  if (id.startsWith('case_')) {
    const c = await store.getCase(id);
    return c && !c.tombstonedAt ? { sub: c.externalUserId, matchedBy: 'case_id' } : { error: 'identifier_not_found' };
  }
  if (id.includes('@')) {
    let sub: string | null;
    try {
      sub = await lookup.subByEmail(id.toLowerCase());
    } catch {
      return { error: 'identity_lookup_unavailable' };
    }
    return sub && (await hasKyc(sub)) ? { sub, matchedBy: 'email' } : { error: 'identifier_not_found' };
  }
  const found = new Map<string, ResetMatch>();
  for (const s of new Set(looksLikeWallet(id) ? [id, id.toLowerCase()] : [id])) if (await hasKyc(s)) found.set(s, 'sub');
  if (looksLikeWallet(id)) {
    let owner: string | null;
    try {
      owner = await lookup.ownerOfWallet(id.toLowerCase());
    } catch {
      return { error: 'identity_lookup_unavailable' };
    }
    if (owner && !found.has(owner) && (await hasKyc(owner))) found.set(owner, 'wallet');
  }
  if (found.size === 0) return { error: 'identifier_not_found' };
  if (found.size > 1) return { error: 'identifier_ambiguous' };
  const [[sub, matchedBy]] = [...found];
  return { sub: sub!, matchedBy: matchedBy! };
}

async function readAccountPaid(client: PaidMembershipClient | null | undefined, sub: string): Promise<ResetPaid> {
  if (!client) return 'not_configured';
  try {
    const v = await client.check(sub);
    return v === 'paid' || v === 'not_paid' ? v : 'unavailable';
  } catch {
    return 'unavailable';
  }
}

function resetFollowUpOf(m: OldAccountMember, h: RegistrationHandover, paid: ResetPaid): ResetFollowUp[] {
  const out: ResetFollowUp[] = [];
  if (h.handedOver) out.push('registration_handed_over');
  if (h.pendingRevokes > 0) out.push('old_leaf_revoke_pending_confirm');
  if (m.tokenMint !== 'none' && m.tokenMint !== 'unknown') out.push('token_mint_on_record');
  if (m.registration === 'unknown' || m.tokenMint === 'unknown') out.push('member_records_unreadable');
  if (paid === 'paid') out.push('paid_membership_kept');
  if (paid === 'unavailable') out.push('paid_membership_unreadable');
  return out;
}

/**
 * Super-admin "Reset verification" (owner request 2026-12-21: flush a member out of the KYC
 * system by an identifier and let them verify again from scratch).
 *
 * What this guarantees:
 *   - only a super admin (KYC_SUPER_ADMIN_SUBS), with a written reason, at most
 *     {@link RESET_RATE_LIMIT} per window; the identifier must name exactly one account with a
 *     KYC record (email, identity subject, linked wallet, or case id) and the email itself is
 *     never returned or recorded;
 *   - a super admin never resets their own account (by subject or a recorded link,
 *     kyc-subject-link.ts sameMember) unless `allowSelfReset` (the move's flag,
 *     KYC_SUPER_ADMIN_SELF_MOVE=on: one switch for both, Rule 9); a link source that cannot be
 *     read refuses (`self_reset_check_unavailable`);
 *   - refused while any case of the account is on legal hold, and while the account's person is
 *     verified on ANOTHER account (releasing the person would leave that account unbound);
 *   - ONE transaction under the account's latest case lock, every other case row of the account
 *     locked too, everything re-read there: the account's verified, pending and created cases
 *     turn `revoked` (kept, not deleted; retention untouched), so the membership gate refuses the
 *     account and /kyc/start opens a fresh case; the one-person record of each of its persons is
 *     released (person, tags, issuer tags, person tag, links: DedupGate.releasePerson), so the
 *     same document passes the one-person check again; the STARK registration rows of the account
 *     are removed with the old leaf revokes HELD for the same super-admin confirm as a move
 *     (stark-commitment-store.ts handOverForReset, confirmMoveRevoke); one audit row
 *     `kyc.person.reset` on the latest case. Any refusal writes none of it;
 *   - nothing is written on chain. Paid membership and the token mint are reported, not changed;
 *   - idempotent: once reset (no live case, no person bound, a reset on record), a repeat writes
 *     nothing and answers `alreadyReset`;
 *   - `preview: true` answers what was found (cases, statuses, holds, member records, paid
 *     standing) and writes nothing; the rate limit is not used.
 * Never logs. The audit row carries the subject, case ids, the reason, codes and a keccak hash of
 * each released person id; never a person id, a document reading, an email or a commitment.
 */
export async function resetVerification(
  store: KycCaseStore,
  audit: KycAuditLog,
  opts: {
    actor: string;
    superAdmins: readonly string[];
    identifier: string;
    reason: string;
    webhookSecret: string;
    gate: DedupGate | undefined;
    lookup: ResetLookup;
    /** The recorded links between subjects, for the own-account rule. */
    linkage?: SubjectLinkage;
    /** KYC_SUPER_ADMIN_SELF_MOVE=on: a super admin may reset their own account. */
    allowSelfReset?: boolean;
    paid?: PaidMembershipClient | null;
    limiter?: { hit(key: string, limit: number, windowMs: number): Promise<boolean> };
    preview?: boolean;
    now?: number;
  },
): Promise<ResetResult> {
  const preview = opts.preview === true;
  if (!preview && opts.limiter && !(await opts.limiter.hit(`kyc-reset:${opts.actor}`, RESET_RATE_LIMIT, RESET_RATE_WINDOW_MS))) {
    return { ok: false, error: 'rate_limited' };
  }
  if (!opts.superAdmins.some((s) => sameSubject(s, opts.actor))) return { ok: false, error: 'super_admin_required' };
  const reason = (opts.reason ?? '').trim();
  if (!preview && (reason.length < RESET_REASON_MIN || reason.length > RESET_REASON_MAX)) return { ok: false, error: 'reason_required' };
  const resolved = await resolveResetSubject(store, opts.lookup, opts.identifier);
  if ('error' in resolved) return { ok: false, error: resolved.error };
  const { sub, matchedBy } = resolved;
  if (!opts.gate) return { ok: false, error: 'one_person_gate_unavailable' };
  const gate = opts.gate;
  const now = opts.now ?? Date.now();

  const cases0 = await store.listCasesForUser(sub);
  const anchor = cases0[cases0.length - 1];
  if (!anchor) return { ok: false, error: 'identifier_not_found' };
  // Refusals for an existing account are audited on its latest case (codes only).
  const refused = async (error: ResetRefusal): Promise<{ ok: false; error: ResetRefusal }> => {
    if (!preview) await audit.record({ actor: opts.actor, action: 'kyc.person.reset.refused', caseId: anchor.caseId, detail: { error } });
    return { ok: false, error };
  };
  const personsOf = async (g: DedupGate, cs: KycCase[]) => {
    const out = new Set<string>();
    for (const c of cs) {
      const b = await g.caseBinding(c.caseId);
      if (b) out.add(b.personId);
    }
    return out;
  };
  /** Whether a person is verified (current) on a case of another account. */
  const verifiedElsewhere = async (s: KycCaseStore, g: DedupGate, persons: Set<string>, own: Set<string>) => {
    for (const p of persons) {
      for (const caseId of await g.casesOfPerson(p)) {
        if (own.has(caseId)) continue;
        const c = await s.getCase(caseId);
        if (c && !c.tombstonedAt && c.status === 'verified' && !sameSubject(c.externalUserId, sub) && (c.expiresAt === undefined || c.expiresAt > now)) return true;
      }
    }
    return false;
  };
  const live = (c: KycCase) => c.status === 'verified' || c.status === 'pending' || c.status === 'created';

  // Own-account rule (the move's, kyc-subject-link.ts): checked before anything else is read.
  const self = await sameMember(opts.actor, sub, opts.linkage);
  if (self === 'same' && !opts.allowSelfReset) return refused('self_reset_refused');
  if (self === 'unknown' && !opts.allowSelfReset) return refused('self_reset_check_unavailable');
  const selfReset = self === 'same';
  if (cases0.some((c) => c.legalHold)) return refused('legal_hold');
  const persons0 = await personsOf(gate, cases0);
  const own0 = new Set(cases0.map((c) => c.caseId));
  if (await verifiedElsewhere(store, gate, persons0, own0)) return refused('person_verified_on_other_account');
  const accountMember = await readOldAccountMember(store.database, sub);
  const paidMembership = await readAccountPaid(opts.paid, sub);
  if (preview) {
    return {
      ok: true,
      preview: true,
      sub,
      matchedBy,
      cases: cases0.map((c) => ({ caseId: c.caseId, status: c.status, legalHold: c.legalHold })),
      verified: cases0.some((c) => c.status === 'verified' && (c.expiresAt === undefined || c.expiresAt > now)),
      personBound: persons0.size > 0,
      accountMember,
      paidMembership,
    };
  }
  // Idempotent: nothing left to reset and a reset on record.
  const resetOnRecord = async () =>
    (await audit.list({ caseId: anchor.caseId, limit: 1000 })).some((r) => r.action === 'kyc.person.reset' && sameSubject(String(r.detail?.['sub'] ?? ''), sub));
  if (!cases0.some(live) && persons0.size === 0 && accountMember.registration !== 'active' && (await resetOnRecord())) {
    return {
      ok: true,
      alreadyReset: true,
      sub,
      matchedBy,
      caseId: anchor.caseId,
      signedWebhooks: [signedDecision(opts.webhookSecret, { caseId: anchor.caseId, externalUserId: sub, kind: 'rejected', occurredAt: anchor.updatedAt })],
    };
  }
  // The hand-over table must exist before the unit (a failed statement would abort it).
  const starkReadable = accountMember.registration !== 'unknown';
  if (starkReadable) await new PgStarkCommitmentStore(store.database).ensureHandoverSchema();

  type Done =
    | { ok: true; casesReset: string[]; accountMember: OldAccountMember; registrationHandover: RegistrationHandover; followUp: ResetFollowUp[] }
    | { ok: false; error: ResetRefusal };
  const unit = store.withCaseLock<Done>(anchor.caseId, async (q) => {
    const s = store.on(q);
    const a = audit.on(q);
    const g = gate.on(q);
    const stop = (error: ResetRefusal) => ({ commit: false, value: { ok: false as const, error } });
    for (const c of [...cases0].filter((c) => c.caseId !== anchor.caseId).sort((x, y) => (x.caseId < y.caseId ? -1 : 1))) {
      await s.lockCaseRow(c.caseId);
    }
    // Everything again under the locks.
    const cases = await s.listCasesForUser(sub);
    if (cases.length !== cases0.length || cases.some((c) => !own0.has(c.caseId))) return stop('changed_meanwhile_try_again');
    if (cases.some((c) => c.legalHold)) return stop('legal_hold');
    const persons = await personsOf(g, cases);
    if (await verifiedElsewhere(s, g, persons, own0)) return stop('person_verified_on_other_account');

    const casesReset: string[] = [];
    for (const c of cases) {
      if (!live(c)) continue;
      await s.setStatus(c.caseId, 'revoked');
      casesReset.push(c.caseId);
    }
    const starkQ = new PgStarkCommitmentStore(q);
    const seen = starkReadable ? await starkQ.getBySub(sub) : null;
    const memberNow: OldAccountMember = starkReadable
      ? { ...accountMember, registration: !seen ? 'none' : seen.status === 'active' ? 'active' : 'revoked' }
      : accountMember;
    const registrationHandover: RegistrationHandover = starkReadable
      ? await starkQ.handOverForReset(sub, [...persons], { caseId: anchor.caseId }, now)
      : { handedOver: false, pendingRevokes: 0 };
    // Release the one-person record last among the writes that need it (the hand-over reads by person).
    for (const p of persons) await g.releasePerson(p);
    const followUp = resetFollowUpOf(memberNow, registrationHandover, paidMembership);
    await a.record(
      {
        actor: opts.actor,
        action: 'kyc.person.reset',
        caseId: anchor.caseId,
        detail: {
          sub,
          matchedBy,
          caseIds: cases.map((c) => c.caseId),
          casesReset,
          reason,
          selfReset,
          personRefs: [...persons].map((p) => keccak256(toHex(p))),
          accountMember: memberNow,
          registrationHandover,
          paidMembership,
          followUp,
        },
      },
      now,
    );
    return { commit: true, value: { ok: true, casesReset, accountMember: memberNow, registrationHandover, followUp } };
  });
  let done: Done;
  try {
    done = await unit;
  } catch (e) {
    if (e instanceof CaseBusyError) return { ok: false, error: 'case_busy_try_again' };
    throw e;
  }
  if (!done.ok) return refused(done.error);
  return {
    ok: true,
    sub,
    matchedBy,
    caseId: anchor.caseId,
    casesReset: done.casesReset,
    accountMember: done.accountMember,
    registrationHandover: done.registrationHandover,
    paidMembership,
    followUp: done.followUp,
    signedWebhooks: [signedDecision(opts.webhookSecret, { caseId: anchor.caseId, externalUserId: sub, kind: 'rejected', occurredAt: now })],
  };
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
