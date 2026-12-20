/**
 * KYC decision policy: `strict` (the default) or `lenient` (opt-in, `KYC_POLICY=lenient`).
 *
 * `strict` is the engine's ADR-AV-2 tier-1 gate (kyc-engine.ts decide): a case verifies only when
 * every check passed, including a name and date of birth read off the document.
 *
 * `lenient` verifies a case with no admin step unless a MAJOR red flag is present:
 *   - a sanctions or export screening result that is not clear (a hit, or a weak match / embargo);
 *   - a face match that ran and did not pass (a real comparison below threshold);
 *   - a presentation attack reported by the face-match service (only when it enforces PAD);
 *   - a document whose valid machine-readable zone or licence barcode says it is expired, or a tamper score
 *     at or above the analyzer's threshold;
 *   - a date of birth (read, or entered by the member) that shows the member is under 18;
 *   - a duplicate identity: the one-person gate refuses the case (checked by the caller, under
 *     the case lock, after this evaluation).
 *
 * When the document cannot be read (no MRZ, OCR failure, analyzer unavailable), lenient does not
 * hold the case: it takes the legal name and date of birth the member entered at capture and
 * records the assurance `self_attested_document`.
 *
 * A face match that could not run (service unavailable, or no face found to compare) holds the
 * case for review unless `KYC_LENIENT_ALLOW_NO_FACEMATCH=on`; with that switch the case verifies
 * when everything else passes, recorded as `no_face_match`.
 *
 * Every evaluation returns the flags it looked at (enums and scores only, never a name or a date)
 * so the caller can write them to the audit log and a case can be reviewed again later.
 */

import { adultCheck, type AdultResult } from './kyc-adult.js';
import type { DocumentReading } from './kyc-person-link.js';
import type { ScreeningResult } from './kyc-screening.js';

export type KycPolicyName = 'strict' | 'lenient';

export interface KycPolicy {
  name: KycPolicyName;
  /** Lenient only: a face match that could not run does not hold the case. Default off. */
  allowNoFaceMatch: boolean;
}

export const STRICT_POLICY: KycPolicy = { name: 'strict', allowNoFaceMatch: false };

export class KycPolicyConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KycPolicyConfigError';
  }
}

function onOff(name: string, raw: string | undefined): boolean {
  const v = (raw ?? '').trim().toLowerCase();
  if (v === '' || v === 'off' || v === 'false' || v === '0') return false;
  if (v === 'on' || v === 'true' || v === '1') return true;
  throw new KycPolicyConfigError(`${name} accepts only "on" or "off"`);
}

/**
 * Read the policy from the environment. `KYC_POLICY` is `strict` (also when unset) or `lenient`.
 * Throws {@link KycPolicyConfigError} on any other value; a caller that cannot stop at the throw
 * uses {@link kycPolicyOrStrict}.
 */
export function kycPolicyFromEnv(env: NodeJS.ProcessEnv = process.env): KycPolicy {
  const v = (env.KYC_POLICY ?? '').trim().toLowerCase();
  if (v !== '' && v !== 'strict' && v !== 'lenient') {
    throw new KycPolicyConfigError('KYC_POLICY accepts only "strict" or "lenient"');
  }
  const allowNoFaceMatch = onOff('KYC_LENIENT_ALLOW_NO_FACEMATCH', env.KYC_LENIENT_ALLOW_NO_FACEMATCH);
  if (v !== 'lenient') return STRICT_POLICY;
  return { name: 'lenient', allowNoFaceMatch };
}

/** {@link kycPolicyFromEnv}, falling back to strict on a bad setting (reported once at boot). */
export function kycPolicyOrStrict(env: NodeJS.ProcessEnv = process.env): KycPolicy {
  try {
    return kycPolicyFromEnv(env);
  } catch {
    return STRICT_POLICY;
  }
}

/**
 * How the face check ended.
 *   pass          a comparison ran and passed;
 *   fail          a comparison ran and did not pass (below threshold);
 *   not_compared  the service answered but found no face to compare (selfie or ID portrait);
 *   unavailable   the service could not be asked (unreachable, timed out, not ready);
 *   not_run       no face capture, or no face-match backend configured.
 */
export type FaceOutcome = 'pass' | 'fail' | 'not_compared' | 'unavailable' | 'not_run';

/** How the document check ended. */
export interface DocumentSignals {
  /** A document image was captured. */
  captured: boolean;
  /** The analyzer answered (false when it is not configured or could not be asked). */
  analyzed: boolean;
  /** A machine-readable zone was read and its check digits are valid. */
  mrzValid: boolean;
  /** No MRZ; the licence's AAMVA PDF417 barcode gave a name and a date of birth. */
  barcodeRead?: boolean;
  /** A valid machine-readable zone, or the licence barcode, says the document has expired. */
  expired: boolean;
  /** The tamper score is at or above the analyzer's threshold. */
  tamper: boolean;
  /** A reading of name and date of birth the analyzer trusts (a valid MRZ, the licence barcode, or an authentic reading). */
  reading?: DocumentReading;
}

export type AssuranceMarker = 'self_attested_document' | 'no_face_match';

export interface PolicyInputs {
  screening: ScreeningResult['result'];
  face: FaceOutcome;
  /** The face-match service reported a presentation attack. */
  spoof: boolean;
  padScore?: number;
  matchScore?: number;
  document: DocumentSignals;
  /** What the member entered at capture (sealed identity fields). */
  declared: { name?: string; dob?: string };
}

export interface PolicyOutcome {
  decision: 'verified' | 'needs-review';
  /** Why the case was not verified. Empty when it was. Enum codes only. */
  holds: string[];
  /** Every flag evaluated, for the audit row. Enums and scores only. */
  flags: Record<string, string | number | boolean>;
  /** Empty means the standard assurance (document read and face matched). */
  assurance: AssuranceMarker[];
  /** The adult result the case is recorded with. */
  adult: AdultResult;
  /** The reading the one-person gate binds: the document's, or the member's own entry. */
  reading?: DocumentReading;
  readingSource?: 'document' | 'self_attested';
}

/** The assurance level as one string, for the record and the audit row. */
export function assuranceLabel(markers: readonly AssuranceMarker[]): string {
  return markers.length === 0 ? 'standard' : [...markers].sort().join('+');
}

const nonEmpty = (s: string | undefined): s is string => typeof s === 'string' && s.trim().length > 0;

/** Lenient evaluation. Pure; never logs; the result carries no name and no date. */
export function evaluateLenient(policy: KycPolicy, x: PolicyInputs, now: number): PolicyOutcome {
  const holds: string[] = [];
  const assurance: AssuranceMarker[] = [];

  // Screening: anything but clear is a major flag (a hit, a weak name match, an embargo).
  if (x.screening === 'hit') holds.push('screening_hit');
  else if (x.screening !== 'clear') holds.push('screening_review');

  // Face.
  if (x.face === 'fail') holds.push('face_mismatch');
  if (x.spoof) holds.push('spoof_detected');
  if (x.face === 'not_run') holds.push('no_face_capture');
  if (x.face === 'unavailable' || x.face === 'not_compared') {
    if (policy.allowNoFaceMatch) assurance.push('no_face_match');
    else holds.push('face_match_not_run');
  }

  // Document: only clear signals hold the case.
  if (!x.document.captured) holds.push('no_document_capture');
  if (x.document.expired) holds.push('document_expired');
  if (x.document.tamper) holds.push('document_tamper');

  // Identity reading: the document's when it is usable, else the member's own entry.
  let reading: DocumentReading | undefined;
  let readingSource: PolicyOutcome['readingSource'];
  let adult: AdultResult = 'unknown';
  const docReading = x.document.reading;
  const docAdult =
    docReading && nonEmpty(docReading.name) && nonEmpty(docReading.dob)
      ? adultCheck({ documentDob: docReading.dob, declaredDob: x.declared.dob }, now).result
      : undefined;
  if (docReading && docAdult && docAdult !== 'unknown') {
    reading = docReading;
    readingSource = 'document';
    adult = docAdult;
  } else if (x.document.captured) {
    readingSource = 'self_attested';
    assurance.push('self_attested_document');
    if (!nonEmpty(x.declared.name)) holds.push('declared_name_missing');
    // The entered date is both the "document" and the declared date here.
    adult = adultCheck({ documentDob: x.declared.dob, declaredDob: x.declared.dob }, now).result;
    if (nonEmpty(x.declared.name) && nonEmpty(x.declared.dob)) {
      reading = { name: x.declared.name.trim(), dob: x.declared.dob.trim() };
    }
  }
  if (adult === 'minor') holds.push('under_18');
  else if (adult === 'unknown' && x.document.captured) holds.push('date_of_birth_unreadable');

  const flags: PolicyOutcome['flags'] = {
    screening: x.screening,
    face: x.face,
    spoof: x.spoof,
    documentCaptured: x.document.captured,
    documentAnalyzed: x.document.analyzed,
    mrzValid: x.document.mrzValid,
    barcodeRead: x.document.barcodeRead ?? false,
    documentExpired: x.document.expired,
    documentTamper: x.document.tamper,
    readingSource: readingSource ?? 'none',
    adult,
    allowNoFaceMatch: policy.allowNoFaceMatch,
  };
  if (typeof x.padScore === 'number') flags.padScore = Math.round(x.padScore * 1000) / 1000;
  if (typeof x.matchScore === 'number') flags.matchScore = Math.round(x.matchScore * 1000) / 1000;

  return {
    decision: holds.length === 0 ? 'verified' : 'needs-review',
    holds,
    flags,
    assurance,
    adult,
    ...(reading ? { reading } : {}),
    ...(readingSource ? { readingSource } : {}),
  };
}
