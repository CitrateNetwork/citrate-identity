/**
 * VERI verification engine (VERI-S3-WP1/2/4).
 *
 * Orchestrates a decision for a captured case with **no vendor call**:
 *   1. Load the case + evidence; unwrap the DEK; decrypt identity + document + face.
 *   2. Run the pluggable analyzers — liveness PAD + 1:1 face match (WP1), document
 *      OCR/MRZ + authenticity (WP2) — and the in-house sanctions screener (WP3).
 *   3. Combine → `verified | rejected | needs-review`.
 *   4. **Destroy the biometric immediately** (BIPA, `ADR-2026-07-01-biometric-bipa`).
 *   5. Record the decision + emit a signed decision webhook for the UNCHANGED
 *      `/kyc/webhook` entitlement path (WP4, planset D1).
 *
 * FAIL-CLOSED (Rule 1 — no fabricated `verified`): the liveness + document analyzers
 * are model backends injected at construction. If a backend is absent, the engine
 * routes the case to **needs-review** (human adjudication) — it NEVER auto-verifies.
 * The real self-hosted ISO-30107-3 PAD + face-match + OCR/MRZ models (planset D5,
 * US-hosted) implement `LivenessAnalyzer` / `DocumentAnalyzer`; wiring them in is the
 * model-integration step, tracked separately. This module is provider-agnostic and
 * fully offline-testable with analyzer results injected.
 *
 * POLICY (kyc-policy.ts): the above is the default `strict` policy. With `KYC_POLICY=lenient`
 * the engine verifies unless a major red flag is present, takes the member's own name and date
 * of birth when the document cannot be read (assurance `self_attested_document`), and records
 * the policy, the flags it evaluated and the assurance with every decision (`kyc_case_assurance`
 * and a `case.auto_decision` audit row). A face match that could not run still holds the case
 * unless `KYC_LENIENT_ALLOW_NO_FACEMATCH=on` as well.
 */

import { createHmac } from 'node:crypto';

import { captureEvidenceIds, type FaceMatch, type KycCaseStore } from './kyc-cases-pg.js';
import { openBytes, openField } from './kyc-crypto.js';
import type { SanctionsScreener, ScreeningResult } from './kyc-screening.js';
import type { DedupGate } from './kyc-dedup.js';
import { linkCaseToPerson, type DocumentReading, type HolderInputs, type OnePersonOutcome } from './kyc-person-link.js';
import { sendKycReviewNeededEmail } from './kyc-mailer.js';
import { adultCheck, type AdultResult } from './kyc-adult.js';
import type { KycAuditLog } from './kyc-audit-pg.js';
import {
  STRICT_POLICY,
  assuranceLabel,
  evaluateLenient,
  type DocumentSignals,
  type FaceOutcome,
  type KycPolicy,
  type PolicyOutcome,
} from './kyc-policy.js';

export interface LivenessResult {
  /** True only if the frame is a live human AND matches the ID portrait (1:1). */
  pass: boolean;
  confidence: number;
  reason?: string;
  requiresReview?: boolean;
  /**
   * True when the backend could not be asked (unreachable, timed out, not ready): no match ran.
   * `pass` is then false and the case goes to review, as before; the record says `unavailable`.
   */
  unavailable?: boolean;
  /**
   * False when the service answered but found no face to compare (in the selfie or on the ID).
   * Undefined when the analyzer does not say; a non-pass then counts as a failed comparison.
   */
  compared?: boolean;
  /** The service reported a presentation attack (only when it enforces PAD). */
  spoof?: boolean;
  /** Face-match cosine similarity and PAD live probability, for the audit row. */
  matchScore?: number;
  padScore?: number;
}
export interface DocumentResult {
  authentic: boolean;
  extracted?: DocumentReading;
  reason?: string;
  requiresReview?: boolean;
  /**
   * What the analyzer found, as separate signals (the lenient policy weighs them one by one).
   * Absent for an analyzer that does not report them.
   */
  signals?: {
    /** The analyzer could not be asked (unreachable, timed out, error). */
    unavailable?: boolean;
    /** An MRZ was read and its check digits are valid. */
    mrzValid: boolean;
    /**
     * No MRZ, and the AAMVA PDF417 barcode on the back of a US / Canadian licence or ID card
     * gave a name and a date of birth (the reading in `extracted`).
     */
    barcodeRead?: boolean;
    /** A valid MRZ, or the barcode's expiry date, says the document has expired. */
    expired: boolean;
    /** The tamper score is at or above the threshold. */
    tamper: boolean;
    portraitPresent: boolean;
  };
}

/** Model backend: presentation-attack detection + 1:1 face match. US-hosted (D5). */
export interface LivenessAnalyzer {
  analyze(input: { faceImage: Buffer; idPortrait?: Buffer }): Promise<LivenessResult>;
}
/**
 * Model backend: document OCR/MRZ + authenticity/tamper checks. `backImage` is the back of the
 * card when one was captured (licences and ID cards); the AAMVA barcode is read from it.
 */
export interface DocumentAnalyzer {
  analyze(input: { docImage: Buffer; backImage?: Buffer }): Promise<DocumentResult>;
}

export type EngineDecision = 'verified' | 'rejected' | 'needs-review';

export interface EngineResult {
  caseId: string;
  decision: EngineDecision;
  reasons: string[];
  screening: ScreeningResult;
  liveness?: LivenessResult;
  document?: DocumentResult;
  biometricsDestroyed: number;
  /**
   * False when this run wrote NOTHING: while the analyzers ran, the case was decided elsewhere
   * (or deleted), or its capture evidence changed. The stored state stands; `decision` is what
   * this run would have recorded and is not on the case. The caller does not deliver it.
   */
  recorded: boolean;
  /** TOK1B X-1 adult check on the document date of birth. Only `adult` can verify. */
  adult: AdultResult;
  /** The policy the decision was made under. */
  policy: KycPolicy['name'];
  /** Assurance recorded with the decision: `standard`, `self_attested_document`, ...; `none` when not verified. */
  assurance: string;
  /** Lenient only: why the case was held for review (enum codes; empty when verified). */
  holds?: string[];
  /**
   * One-person check (TOK1B I1-2), present when a dedup gate is configured. Never carries
   * attributes; `personId` is internal and is not returned here.
   */
  dedup?: OnePersonOutcome;
  /** Signed decision event for POST /kyc/webhook (the unchanged entitlement path). */
  signedWebhook: { body: Buffer; headers: Record<string, string> };
}

export interface VerificationEngineDeps {
  store: KycCaseStore;
  /** Per-case DEK provider (the in-house provider's `getCaseDek`) — least privilege. */
  getDek: (caseId: string) => Promise<Buffer | null>;
  screener: SanctionsScreener;
  /** HMAC secret matching the in-house provider's decision webhook. */
  webhookSecret: string;
  liveness?: LivenessAnalyzer;
  document?: DocumentAnalyzer;
  /**
   * ADR-AV-2 tier-3 auto-reject gate. Default OFF: the engine keeps its lenient posture
   * (never auto-rejects; a would-be reject falls to needs-review) until AV-S8 shadow mode
   * validates the auto-reject decisions. Wired from `KYC_AUTO_REJECT_ENABLE`.
   */
  autoRejectEnabled?: boolean;
  /**
   * TOK1B I1-2 one-person check (`docs/ADR-2026-11-30-one-person-one-sbt.md`). When set, a
   * case is verified only if the gate admits it, and the admitted person is bound to the
   * case. Unset keeps today's behaviour (no dedup key is provisioned yet).
   */
  dedup?: DedupGate;
  /**
   * Decision policy (kyc-policy.ts). Default strict. `lenient` verifies unless a major red flag
   * is present and accepts the member's own name and date of birth when the document cannot be
   * read (assurance `self_attested_document`). Wired from `KYC_POLICY`.
   */
  policy?: KycPolicy;
  /**
   * The audit log. When set, every recorded decision writes a `case.auto_decision` row (policy,
   * flags evaluated, assurance) in the same transaction as the decision.
   */
  audit?: KycAuditLog;
}

/** Holder inputs for the SBT path. Absent today (the in-app prover is ID-S3). */
export type RunCaseOptions = HolderInputs;

const DECISION_TO_KIND: Record<EngineDecision, 'verified' | 'rejected' | 'pending'> = {
  verified: 'verified',
  rejected: 'rejected',
  'needs-review': 'pending',
};

export class VerificationEngine {
  constructor(private readonly deps: VerificationEngineDeps) {}

  /** Run the decision pipeline for a captured case. Returns null for an unknown case. */
  async runCase(caseId: string, now: number = Date.now(), opts: RunCaseOptions = {}): Promise<EngineResult | null> {
    try {
      return await this.runCaseInner(caseId, now, opts);
    } catch (err) {
      // BIPA: a failure anywhere in the run must not leave the biometric behind. The error
      // still propagates (the case stays pending for review, as before).
      await this.deps.store.destroyBiometricsForCase(caseId, now).catch(() => 0);
      throw err;
    }
  }

  private async runCaseInner(caseId: string, now: number, opts: RunCaseOptions): Promise<EngineResult | null> {
    const { store, screener } = this.deps;
    const c = await store.getCase(caseId);
    if (!c) return null;

    const dek = await this.deps.getDek(caseId);
    if (!dek) return null;
    const identity = c.identityCt
      ? (JSON.parse(openField(c.identityCt, dek)) as { name?: string; dob?: string; nationality?: string })
      : {};
    const evidence = await store.listEvidence(caseId);
    const docEv = evidence.find((e) => e.kind === 'document' && e.ciphertext);
    const backEv = evidence.find((e) => e.kind === 'document-back' && e.ciphertext);
    const faceEv = evidence.find((e) => (e.kind === 'liveness' || e.kind === 'selfie') && e.ciphertext);

    const reasons: string[] = [];

    // --- Document (WP2) ---
    let document: DocumentResult | undefined;
    if (!docEv?.ciphertext) {
      reasons.push('no document captured');
    } else if (!this.deps.document) {
      reasons.push('no document-analysis backend configured');
    } else {
      // The back of the card (licences, ID cards) carries the AAMVA barcode the analyzer reads
      // when there is no MRZ. Its decrypted bytes are zeroed once the analyzer has answered.
      const backImage = backEv?.ciphertext ? openBytes(backEv.ciphertext, dek) : undefined;
      try {
        document = await this.deps.document.analyze({
          docImage: openBytes(docEv.ciphertext, dek),
          ...(backImage ? { backImage } : {}),
        });
      } finally {
        backImage?.fill(0);
      }
      if (!document.authentic) reasons.push(`document not authentic: ${document.reason ?? 'unspecified'}`);
      if (document.requiresReview) reasons.push('document flagged for review');
    }

    // --- Liveness + 1:1 match (WP1) ---
    let liveness: LivenessResult | undefined;
    if (!faceEv?.ciphertext) {
      reasons.push('no liveness capture');
    } else if (!this.deps.liveness) {
      reasons.push('no liveness (PAD/face-match) backend configured');
    } else {
      liveness = await this.deps.liveness.analyze({
        faceImage: openBytes(faceEv.ciphertext, dek),
        idPortrait: docEv?.ciphertext ? openBytes(docEv.ciphertext, dek) : undefined,
      });
      if (!liveness.pass) reasons.push(`liveness/match failed: ${liveness.reason ?? 'unspecified'}`);
      if (liveness.requiresReview) reasons.push('liveness flagged for review');
    }

    // --- Sanctions / export screening (WP3) ---
    const screening = screener.screen(
      {
        name: identity.name ?? '',
        nationality: identity.nationality,
        documentNationality: document?.extracted?.nationality,
        dob: identity.dob,
      },
      now,
    );
    if (screening.result === 'hit') reasons.push(`sanctions hit (${screening.hits[0]?.entry.source ?? 'list'})`);
    if (screening.result === 'review') reasons.push(`screening review: ${screening.reviewReason ?? 'weak match'}`);

    // --- Adult check (TOK1B X-1): the document date of birth decides; never auto-rejects ---
    let adult = adultCheck({ documentDob: document?.extracted?.dob, declaredDob: identity.dob }, now).result;

    // --- Combine → decision ---
    let decision = this.decide({ liveness, document, screening, adult, hasFace: !!faceEv, hasDoc: !!docEv });

    // --- Lenient policy (kyc-policy.ts): verify unless a major red flag is present ---
    const policy = this.deps.policy ?? STRICT_POLICY;
    let lenient: PolicyOutcome | undefined;
    if (policy.name === 'lenient') {
      const face: FaceOutcome =
        !faceEv?.ciphertext || !liveness
          ? 'not_run'
          : liveness.unavailable
            ? 'unavailable'
            : liveness.pass || liveness.spoof
              ? 'pass'
              : liveness.compared === false
                ? 'not_compared'
                : 'fail';
      const sig = document?.signals;
      const docSignals: DocumentSignals = {
        captured: !!docEv?.ciphertext,
        analyzed: !!document && !sig?.unavailable,
        mrzValid: sig?.mrzValid ?? false,
        barcodeRead: sig?.barcodeRead ?? false,
        expired: sig?.expired ?? false,
        tamper: sig?.tamper ?? false,
        // A reading is taken from a valid MRZ, else from the licence barcode (or an authentic
        // reading from an analyzer that reports no signals).
        reading: document && (sig ? sig.mrzValid || sig.barcodeRead === true : document.authentic) ? document.extracted : undefined,
      };
      lenient = evaluateLenient(
        policy,
        {
          screening: screening.result,
          face,
          spoof: !!liveness?.spoof,
          padScore: liveness?.padScore,
          matchScore: liveness?.matchScore,
          document: docSignals,
          declared: { name: identity.name, dob: identity.dob },
        },
        now,
      );
      adult = lenient.adult;
      // The bounded tier-3 auto-reject (a corroborated sanctions hit, when enabled) stands.
      if (decision !== 'rejected') decision = lenient.decision;
      if (lenient.holds.length) reasons.push(`policy holds: ${lenient.holds.join(', ')}`);
    }
    // Generic on purpose: reasons reach server logs; the result is in `adult` and stored.
    if (adult !== 'adult') reasons.push('adult check not passed');

    // --- One person, one credential (TOK1B I1-2): consulted only for a case that would verify ---
    // Everything this run writes is ONE transaction under the case lock (the same lock an
    // adjudication, the backfill and the decision webhook take): the adult result, the person
    // binding, the destruction of the face capture, the decision and the record of what was
    // decided on. A `verified` is never recorded without its person, and two units for one case
    // never interleave.
    //
    // The analyzers ran before the lock. Under it the case and its evidence are read AGAIN, and
    // the run writes only if the case is still waiting for a decision and its capture evidence is
    // exactly what the analyzers saw. Otherwise it writes nothing: a decision made meanwhile
    // stands, and a capture that changed meanwhile is decided by the run that follows it.
    let dedup: EngineResult['dedup'];
    const gate = this.deps.dedup;
    const analysed = captureEvidenceIds(evidence);
    const faceMatch: FaceMatch =
      liveness && docEv ? (liveness.unavailable ? 'unavailable' : liveness.pass ? 'pass' : 'fail') : 'none';
    const unit = await store.withCaseLock<{ recorded: boolean; destroyed: number }>(caseId, async (q) => {
      const s = store.on(q);
      const cur = await s.getCase(caseId);
      const stored = captureEvidenceIds(await s.listEvidence(caseId));
      // Still waiting for THIS run: not final, not deleted, and no decision recorded since the
      // run read the case (a second run started for the same capture writes nothing).
      const waiting =
        !!cur && !cur.tombstonedAt && (cur.status === 'created' || cur.status === 'pending') && cur.decisionAt === c.decisionAt;
      const sameEvidence = stored.length === analysed.length && stored.every((id, i) => id === analysed[i]);
      if (!waiting || !sameEvidence) return { commit: false, value: { recorded: false, destroyed: 0 } };

      await s.setAdultCheck(caseId, adult, now);
      if (decision === 'verified' && gate) {
        // Lenient binds the reading it decided on: the document's, or the member's own entry.
        const reading = lenient ? lenient.reading : document?.extracted;
        dedup = await linkCaseToPerson(gate.on(q), caseId, reading, opts, now);
        if (dedup.outcome === 'refused') {
          decision = 'needs-review';
          // Generic on purpose: reasons reach server logs; the specific outcome stays in `dedup`.
          reasons.push('one-person check refused');
          lenient?.holds.push(dedup.reason === 'dedup-unavailable' ? 'one_person_check_unavailable' : 'duplicate_identity');
        }
      }

      // --- Destroy the biometric immediately (BIPA) ---
      const destroyed = await s.destroyBiometricsForCase(caseId, now);

      // --- Record decision on the case + build the entitlement-path webhook ---
      await s.setDecision(caseId, {
        decision,
        screeningResult: screening.result,
        ...(decision === 'verified'
          ? { verifiedAt: now, expiresAt: now + 365 * 24 * 60 * 60 * 1000, retentionUntil: now + 365 * 24 * 60 * 60 * 1000 }
          : { retentionUntil: now + 365 * 24 * 60 * 60 * 1000 }),
      });
      // What this decision was made on: a later hand approval is accepted only while it still
      // describes what is stored.
      await s.setDecisionEvidence(caseId, { evidenceIds: analysed, documentId: docEv?.evidenceId, faceMatch }, now);
      const assurance = decision === 'verified' ? (lenient ? assuranceLabel(lenient.assurance) : 'standard') : 'none';
      await s.setAssurance(caseId, { policy: policy.name, assurance }, now);
      // Last write: the audit row commits with the decision or not at all. PII-free: enums,
      // scores and the one-person outcome only.
      if (this.deps.audit) {
        await this.deps.audit.on(q).record(
          {
            actor: 'system',
            action: 'case.auto_decision',
            caseId,
            detail: {
              policy: policy.name,
              decision,
              assurance,
              faceMatch,
              screening: screening.result,
              adult,
              ...(lenient ? { holds: lenient.holds, flags: lenient.flags } : {}),
              ...(dedup ? { person: dedup.outcome, ...(dedup.reason ? { personReason: dedup.reason } : {}) } : {}),
            },
          },
          now,
        );
      }
      return { commit: true, value: { recorded: true, destroyed } };
    });
    const biometricsDestroyed = unit.destroyed;
    const recorded = unit.recorded;
    if (!recorded) reasons.push('not recorded: the case changed during the run');

    // A `needs-review` case is TERMINAL until a human acts, and nothing used to
    // surface that: it could sit indefinitely with the applicant blocked and no
    // operator aware the queue had grown. Alert on the transition.
    //
    // Fire-and-forget, and deliberately NOT awaited into the return path: this
    // is a notification, and a mail outage must never fail or delay an
    // adjudication. `sendKycReviewNeededEmail` already swallows its own errors;
    // the extra catch covers a synchronous throw before the promise exists.
    if (recorded && DECISION_TO_KIND[decision] === 'pending') {
      void sendKycReviewNeededEmail({ caseId, reasons }).catch(() => {});
    }

    const signedWebhook = this.signDecision({
      caseId,
      externalUserId: c.externalUserId,
      kind: DECISION_TO_KIND[decision],
      occurredAt: now,
      screeningResult: screening.result,
    });

    const assurance = decision === 'verified' ? (lenient ? assuranceLabel(lenient.assurance) : 'standard') : 'none';
    return {
      caseId,
      decision,
      reasons,
      screening,
      liveness,
      document,
      biometricsDestroyed,
      recorded,
      adult,
      policy: policy.name,
      assurance,
      ...(lenient ? { holds: lenient.holds } : {}),
      dedup,
      signedWebhook,
    };
  }

  private decide(x: {
    liveness?: LivenessResult;
    document?: DocumentResult;
    screening: ScreeningResult;
    adult: AdultResult;
    hasFace: boolean;
    hasDoc: boolean;
  }): EngineDecision {
    // ADR-AV-2 three-tier matrix. Fail-closed default: anything not provably tier-1
    // (auto-verify) or tier-3 (auto-reject) falls to tier-2 (needs-review).

    // --- Tier 3: auto-reject (bounded, high-confidence, corroborated) ---
    // Only a sanctions HIT corroborated by a matching secondary identifier (DOB) is
    // eligible (ADR-AV-2 / AV-S5) — a name-only or DOB-conflicting match is NOT, so a
    // common name is never auto-rejected. Gated behind autoRejectEnabled (default off)
    // until AV-S8 shadow mode validates it; when off, this falls through to the tier-1
    // gates below, where a non-clear screening routes to needs-review (the lenient
    // default). The enforced-PAD-spoof auto-reject path lands with AV-S3, once a distinct
    // spoof signal exists and KYC_PAD_ENFORCE is on.
    if (
      this.deps.autoRejectEnabled &&
      x.screening.result === 'hit' &&
      x.screening.corroboration === 'dob-match'
    ) {
      return 'rejected';
    }

    // --- Tier 1: auto-verify (strict; fail-closed on any gap) ---
    if (!x.hasFace || !x.hasDoc) return 'needs-review';
    if (!x.liveness || !x.document) return 'needs-review'; // no model backend → review
    if (!x.liveness.pass) return 'needs-review'; // weak/failed match or PAD → review, NOT reject
    if (!x.document.authentic) return 'needs-review'; // unreadable / expired / tampered → review
    if (x.screening.result !== 'clear') return 'needs-review'; // hit OR review → human confirms
    if (x.adult !== 'adult') return 'needs-review'; // minor or unreadable DOB → human (OCR can err)

    // Confident pass: a live human matching a clean ID, clear of sanctions.
    return 'verified';

    // --- Tier 2: needs-review is every non-tier-1/3 return above (fail-closed default) ---
  }

  private signDecision(evt: {
    caseId: string;
    externalUserId?: string;
    kind: 'verified' | 'rejected' | 'pending';
    occurredAt: number;
    screeningResult: string;
  }): { body: Buffer; headers: Record<string, string> } {
    const body = Buffer.from(JSON.stringify(evt), 'utf8');
    const sig = createHmac('sha256', this.deps.webhookSecret).update(body).digest('hex');
    return { body, headers: { 'x-citrate-kyc-sig': sig } };
  }
}
