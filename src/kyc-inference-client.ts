/**
 * VERI inference-service client — the model backends the S3 engine calls (D5).
 *
 * The ISO-30107-3 PAD + 1:1 face-match and OCR models are **self-hosted on US
 * infrastructure** (heavy ONNX inference does not belong inline in the koa
 * authority). This module is the HTTP client that implements the engine's
 * `LivenessAnalyzer` / `DocumentAnalyzer` interfaces by POSTing the (already
 * DEK-decrypted) images to that service and interpreting the result. The service
 * contract lives in `.agentile/compliance/VERI-inference-service.md`.
 *
 * FAIL-CLOSED (Rule 1): if the inference service is unreachable, times out, errors,
 * or returns an unparseable body, the analyzer returns `requiresReview: true` — the
 * engine then routes the case to needs-review (human adjudication). It NEVER
 * fabricates a pass. A clear model verdict (`pass:false` / not-authentic) is a real
 * reject; a service failure is a review — the two are distinguished.
 *
 * The deterministic MRZ check-digit validation runs HERE (see `kyc-mrz.ts`), on the
 * OCR text the service returns, so a misread/tampered document is caught locally.
 *
 * US and Canadian licences have no MRZ. For those the service decodes the AAMVA PDF417
 * barcode on the back of the card and returns the parsed fields (`barcode`); this client
 * checks their form and maps them to the same reading an MRZ gives. Order: a valid MRZ,
 * else the barcode, else no reading (lenient then takes the member's own entry).
 */

import { parseMrz } from './kyc-mrz.js';
import { VerificationEngine } from './kyc-engine.js';
import type { DocumentAnalyzer, DocumentResult, LivenessAnalyzer, LivenessResult } from './kyc-engine.js';
import type { DocumentReading } from './kyc-person-link.js';
import type { InhouseKycProvider } from './kyc-providers/inhouse.js';
import type { SanctionsScreener } from './kyc-screening.js';
import type { DedupGate } from './kyc-dedup.js';
import type { KycAuditLog } from './kyc-audit-pg.js';
import { kycPolicyOrStrict } from './kyc-policy.js';

export interface InferenceConfig {
  baseUrl: string;
  /** Bearer token shared with the inference service. */
  authToken?: string;
  timeoutMs?: number;
  /** Tamper-score threshold above which a document is not authentic (0..1). */
  tamperThreshold?: number;
}

/** Shape the inference service returns for /v1/liveness. */
interface LivenessResponse {
  pass: boolean;
  confidence: number;
  /** ISO-30107-3 PAD score + face-match cosine similarity, for audit/tuning. */
  padScore?: number;
  matchScore?: number | null;
  reason?: string;
}
/** The AAMVA licence barcode fields the service returns (aamva_barcode.py). Dates YYYY-MM-DD. */
interface AamvaResponse {
  format?: string;
  version?: number;
  country?: string | null;
  jurisdiction?: string | null;
  familyName?: string | null;
  givenNames?: string | null;
  dob?: string | null;
  expiry?: string | null;
  documentNumber?: string | null;
}
/** Shape the inference service returns for /v1/document. */
interface DocumentResponse {
  mrz?: string[]; // OCR'd MRZ lines
  /** Parsed AAMVA PDF417 barcode (US / Canadian licence or ID card); null when none was read. */
  barcode?: AamvaResponse | null;
  portraitPresent?: boolean;
  tamperScore?: number; // 0..1
  ocrConfidence?: number; // 0..1
  reason?: string;
}

async function postJson<T>(cfg: InferenceConfig, path: string, body: unknown): Promise<T> {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), cfg.timeoutMs ?? 20000);
  try {
    const r = await fetch(`${cfg.baseUrl.replace(/\/+$/, '')}${path}`, {
      method: 'POST',
      signal: ctrl.signal,
      headers: {
        'content-type': 'application/json',
        ...(cfg.authToken ? { authorization: `Bearer ${cfg.authToken}` } : {}),
      },
      body: JSON.stringify(body),
    });
    if (!r.ok) throw new Error(`inference ${path} HTTP ${r.status}`);
    return (await r.json()) as T;
  } finally {
    clearTimeout(t);
  }
}

export class HttpLivenessAnalyzer implements LivenessAnalyzer {
  constructor(private readonly cfg: InferenceConfig) {}
  async analyze(input: { faceImage: Buffer; idPortrait?: Buffer }): Promise<LivenessResult> {
    try {
      const res = await postJson<LivenessResponse>(this.cfg, '/v1/liveness', {
        face: input.faceImage.toString('base64'),
        idPortrait: input.idPortrait ? input.idPortrait.toString('base64') : undefined,
      });
      const pass = res.pass === true;
      const matchScore = typeof res.matchScore === 'number' ? res.matchScore : undefined;
      return {
        pass,
        confidence: typeof res.confidence === 'number' ? res.confidence : 0,
        // The service returns matchScore null when it found no face to compare.
        compared: matchScore !== undefined,
        spoof: !pass && res.reason === 'presentation-attack suspected',
        ...(matchScore !== undefined ? { matchScore } : {}),
        ...(typeof res.padScore === 'number' ? { padScore: res.padScore } : {}),
        // A non-pass (low-res ID photo, lighting, borderline PAD/match) is AMBIGUOUS →
        // route to human review (email fallback), NEVER an auto-reject. Honest users are
        // not hard-blocked; a genuine spoof simply fails to auto-verify and a human checks.
        requiresReview: !pass,
        reason: res.reason,
      };
    } catch (err) {
      // Service failure → review, never a fabricated pass.
      return {
        pass: false,
        confidence: 0,
        requiresReview: true,
        unavailable: true,
        reason: `liveness backend unavailable: ${(err as Error).message}`,
      };
    }
  }
}

const ISO_DATE = /^(\d{4})-(\d{2})-(\d{2})$/;

/** A calendar date YYYY-MM-DD as [y, m, d], or null when the form or the date is not valid. */
function isoDate(s: unknown): [number, number, number] | null {
  if (typeof s !== 'string') return null;
  const m = ISO_DATE.exec(s);
  if (!m) return null;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d ? [y, mo, d] : null;
}

const text = (s: unknown): string | undefined => (typeof s === 'string' && s.trim() ? s.trim().replace(/\s+/g, ' ') : undefined);

/**
 * The reading of an AAMVA licence barcode, or null when it lacks a name or a valid date of
 * birth. The licence number binds to its issuing state or province (two letters, e.g. `CA`),
 * which is the document's issuing authority for the one-person check; MRZ documents use
 * three-letter country codes, so the two never collide. A document expires at the end of its
 * expiry date in the westernmost time zone (UTC-12), as the adult check counts dates.
 */
export function aamvaReading(b: AamvaResponse | null | undefined, now: number): { reading: DocumentReading; expired: boolean } | null {
  if (!b || typeof b !== 'object') return null;
  const name = [text(b.givenNames), text(b.familyName)].filter(Boolean).join(' ');
  const dob = isoDate(b.dob) ? (b.dob as string) : undefined;
  if (!name || !dob) return null;
  const jurisdiction = typeof b.jurisdiction === 'string' && /^[A-Z]{2}$/.test(b.jurisdiction) ? b.jurisdiction : undefined;
  const number = text(b.documentNumber);
  const exp = isoDate(b.expiry);
  const expired = exp ? now >= Date.UTC(exp[0], exp[1] - 1, exp[2] + 1) + 12 * 3600_000 : false;
  return {
    reading: {
      name,
      dob,
      ...(number && jurisdiction ? { docNumber: number, issuingCountry: jurisdiction } : {}),
    },
    expired,
  };
}

export class HttpDocumentAnalyzer implements DocumentAnalyzer {
  constructor(private readonly cfg: InferenceConfig) {}
  async analyze(input: { docImage: Buffer; backImage?: Buffer }): Promise<DocumentResult> {
    let res: DocumentResponse;
    try {
      res = await postJson<DocumentResponse>(this.cfg, '/v1/document', {
        image: input.docImage.toString('base64'),
        ...(input.backImage ? { back: input.backImage.toString('base64') } : {}),
      });
    } catch (err) {
      return {
        authentic: false,
        requiresReview: true,
        reason: `document backend unavailable: ${(err as Error).message}`,
        signals: { unavailable: true, mrzValid: false, expired: false, tamper: false, portraitPresent: false },
      };
    }
    const tamperThreshold = this.cfg.tamperThreshold ?? 0.5;
    const tamperOk = (res.tamperScore ?? 0) < tamperThreshold;
    const portraitOk = res.portraitPresent !== false;

    // MRZ is a BONUS, not a requirement. Passports / MRZ national-ID cards carry it;
    // most driver's licenses (e.g. a California DL) do NOT. When present we validate
    // check digits + expiry locally (deterministic); when absent we accept the document
    // on a detected portrait + no-tamper, and the 1:1 face-match step binds it to the
    // holder. This keeps honest DL holders from being blocked. Anything not-authentic
    // here is a SOFT review (email fallback), never an auto-reject — decide() only
    // auto-rejects on a sanctions hit.
    const mrz = res.mrz && res.mrz.length ? parseMrz(res.mrz) : null;
    const mrzOk = !mrz || (mrz.valid && mrz.notExpired);
    // No MRZ: the licence barcode, when the service read one with a name and date of birth.
    const barcode = mrz ? null : aamvaReading(res.barcode, Date.now());
    const barcodeOk = !barcode || !barcode.expired;
    const authentic = mrzOk && barcodeOk && tamperOk && portraitOk;

    // Reasons reach server logs: codes and scores only, never a value read from the document.
    const reasons: string[] = [];
    if (mrz && !mrz.valid) reasons.push('MRZ check digits failed');
    if (mrz && !mrz.notExpired) reasons.push('document expired');
    if (barcode?.expired) reasons.push('document expired (licence barcode)');
    if (!tamperOk) reasons.push(`tamper score ${res.tamperScore}`);
    if (!portraitOk) reasons.push('no portrait detected on the ID');
    if (!mrz && barcode) reasons.push('no MRZ; name and date of birth read from the licence barcode');
    if (!mrz && !barcode && res.barcode) reasons.push('licence barcode read without a usable name and date of birth');
    if (!mrz && !barcode) reasons.push('no MRZ and no licence barcode read; identity bound by face match');

    return {
      authentic,
      requiresReview: !authentic,
      reason: reasons.join('; ') || undefined,
      signals: {
        mrzValid: !!mrz && mrz.valid,
        barcodeRead: !!barcode,
        // A valid MRZ, or the barcode's expiry date, says when the document expires.
        expired: (!!mrz && mrz.valid && !mrz.notExpired) || !!barcode?.expired,
        tamper: !tamperOk,
        portraitPresent: portraitOk,
      },
      extracted: mrz
        ? {
            name: [mrz.givenNames, mrz.surname].filter(Boolean).join(' ').trim() || undefined,
            dob: mrz.birthDate,
            docNumber: mrz.documentNumber,
            nationality: mrz.nationality,
            issuingCountry: mrz.issuingState || undefined,
          }
        : barcode
          ? barcode.reading
          : undefined,
    };
  }
}

/**
 * Build the engine's model analyzers from env. When `KYC_INFERENCE_URL` is set the
 * engine gets the real HTTP-backed analyzers; when it is unset the engine gets none
 * and fails closed to needs-review (no fake pass — Rule 1).
 */
export function inferenceAnalyzersFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): { liveness?: LivenessAnalyzer; document?: DocumentAnalyzer } {
  const baseUrl = env.KYC_INFERENCE_URL?.trim();
  if (!baseUrl) return {};
  const cfg: InferenceConfig = {
    baseUrl,
    authToken: env.KYC_INFERENCE_TOKEN?.trim(),
    timeoutMs: env.KYC_INFERENCE_TIMEOUT_MS ? Number(env.KYC_INFERENCE_TIMEOUT_MS) : undefined,
  };
  return { liveness: new HttpLivenessAnalyzer(cfg), document: new HttpDocumentAnalyzer(cfg) };
}

/**
 * Assemble the verification engine with the real model backends (THE WIRING).
 * `KYC_INFERENCE_URL` set → the engine runs against the self-hosted ONNX inference
 * service; unset → the engine gets no analyzers and fails closed to needs-review
 * (Rule 1). The store + DEK access come from the in-house provider (least privilege).
 */
export function buildVerificationEngine(args: {
  provider: InhouseKycProvider;
  screener: SanctionsScreener;
  webhookSecret: string;
  env?: NodeJS.ProcessEnv;
  /** TOK1B I1-2 one-person gate; wired once the dedup key reference has a resolver backend. */
  dedup?: DedupGate;
  /** The audit log: every recorded decision writes a `case.auto_decision` row. */
  audit?: KycAuditLog;
}): VerificationEngine {
  const { liveness, document } = inferenceAnalyzersFromEnv(args.env);
  const env = args.env ?? process.env;
  // ADR-AV-2 tier-3 auto-reject — default OFF (fail-closed) until AV-S8 shadow mode.
  const autoRejectEnabled = ['1', 'true', 'yes'].includes((env.KYC_AUTO_REJECT_ENABLE ?? '').trim().toLowerCase());
  // KYC_POLICY=lenient opts in to the lenient policy (kyc-policy.ts); a bad value means strict.
  const policy = kycPolicyOrStrict(env);
  return new VerificationEngine({
    store: args.provider.caseStore,
    getDek: (id) => args.provider.getCaseDek(id),
    screener: args.screener,
    webhookSecret: args.webhookSecret,
    liveness,
    document,
    autoRejectEnabled,
    dedup: args.dedup,
    policy,
    ...(args.audit ? { audit: args.audit } : {}),
  });
}
