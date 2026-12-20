/**
 * TOK1B I1-2: bind a verified KYC case to its deduplicated person. ONE code path (Rule 9) for
 * every way a case becomes `verified`:
 *   - the verification engine's automatic decision (`kyc-engine.ts`),
 *   - an admin adjudication (`admin-kyc-actions.ts` adjudicateCase), and
 *   - the backfill of cases verified before this path existed (`kyc-person-backfill.ts`).
 *
 * Decision: `docs/ADR-2026-11-30-one-person-one-sbt.md` section 2. The membership gate
 * (`sbt/eligibility.ts` checkKycPerson) refuses `no_person` for a verified case that no
 * person is bound to, so a `verified` reached without this path can never mint.
 *
 * Attributes come from the DOCUMENT only: what the document analyzer read off the stored
 * document (an authentic reading). Never the applicant's self-declared identity: binding
 * self-declared values would let an applicant pre-claim someone else's name and date of birth
 * and block that person.
 *
 * A reading typed by a reviewer is a second, weaker source. It is OFF unless
 * `KYC_REVIEWER_READING=on` in an environment that names itself as test or development; every
 * other environment, named or not, is production and refuses it ({@link reviewerReadingMode}); where it is
 * on it never replaces an authentic analyzer reading (both are checked together) and needs the
 * document number and issuing state. With it off, a document the analyzer cannot read means the
 * member verifies again with a readable document.
 *
 * Every caller runs this inside `KycCaseStore.withCaseLock` with the gate bound to that
 * transaction (`gate.on(q)`), so the person, the link, the adult row, the decision and the audit
 * row are written together or not at all, one case at a time.
 *
 * PII: nothing here logs. The outcome carries no attribute and no person id.
 */

import { MAX_PLAUSIBLE_AGE, ageOn, resolveBirthDate } from './kyc-adult.js';
import { normaliseIdNumber, type DedupAttributes, type DedupGate, type DedupRefusal } from './kyc-dedup.js';
import { openField } from './kyc-crypto.js';
import { isRecognisedNonProduction } from './production-env.js';

/** What was read off the document (analyzer output, or a reviewer's reading). */
export interface DocumentReading {
  name?: string;
  dob?: string;
  docNumber?: string;
  nationality?: string;
  /** Issuing state of the document (MRZ issuing state). Binds the document number. */
  issuingCountry?: string;
  /** A national identity number read from the document, with its issuing country. */
  nationalId?: { country: string; number: string };
}

export type OnePersonOutcome = {
  outcome: 'new-person' | 'renewal' | 'refused' | 'already-bound';
  reason?: DedupRefusal | 'dedup-unavailable';
};

/** Holder inputs for the SBT path. Absent today (the in-app prover is ID-S3). */
export interface HolderInputs {
  holderCommitment?: string;
  continuityProof?: string;
}

/** The dedup attributes of the document readings of one case (empty when nothing was read). */
export function dedupAttributesOf(readings: DocumentReading | DocumentReading[] | undefined): DedupAttributes[] {
  const list = readings === undefined ? [] : Array.isArray(readings) ? readings : [readings];
  return list.map((reading) => ({
    name: reading.name,
    dob: reading.dob,
    nationalId: reading.nationalId,
    document:
      reading.docNumber && reading.issuingCountry ? { country: reading.issuingCountry, number: reading.docNumber } : undefined,
  }));
}

/** The opt-in for a reviewer-entered document reading; refused in production. */
export const REVIEWER_READING_OPT_IN = 'KYC_REVIEWER_READING';

export class ReviewerReadingConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReviewerReadingConfigError';
  }
}

// The non-production rule (an allow-list: unset or unknown means production) is shared.
export { isRecognisedNonProduction } from './production-env.js';

/**
 * Whether a reviewer-entered document reading is accepted. Off by default. On only with the
 * explicit `KYC_REVIEWER_READING=on` in a recognised non-production environment
 * ({@link isRecognisedNonProduction}: an allow-list, so unset or unknown means production).
 * Throws when the setting holds any other value, and when it is on anywhere else: there a
 * person is bound only from an authentic analyzer reading over the stored document. A caller
 * that cannot stop at the throw treats it as off.
 */
export function reviewerReadingMode(env: NodeJS.ProcessEnv): 'off' | 'on' {
  // Read as env.KYC_REVIEWER_READING (not env[REVIEWER_READING_OPT_IN]) so the compose scan sees the name.
  const v = (env.KYC_REVIEWER_READING ?? '').trim().toLowerCase();
  if (v !== '' && v !== 'on' && v !== 'off') {
    throw new ReviewerReadingConfigError(`${REVIEWER_READING_OPT_IN} accepts only "on" or "off" (got another value); refusing`);
  }
  if (v !== 'on') return 'off';
  if (!isRecognisedNonProduction(env)) {
    throw new ReviewerReadingConfigError(
      `${REVIEWER_READING_OPT_IN}=on is refused in production (any environment not named test or development): a person is bound only from the analyzer's reading of the stored document`,
    );
  }
  return 'on';
}

/**
 * Check and bind a case that is about to be (or already is) `verified`.
 *
 * `readings` are the document readings of this run: one, or several of the SAME document from
 * different sources (all are checked together, and a hit on any of them counts).
 *
 * Never throws: a gate failure (secret store, index) is a refusal (`dedup-unavailable`).
 * Idempotent per case: a case already bound to a person is admitted again for that person
 * (or refused if the person was revoked), never re-checked against its own binding. A binding
 * counts only when its person holds a name and date-of-birth tag. When a reading is given for
 * a bound case it must lead to the bound person and to no one else.
 * A new person is bound only through the gate's race-safe commit.
 */
export async function linkCaseToPerson(
  gate: DedupGate,
  caseId: string,
  readings: DocumentReading | DocumentReading[] | undefined,
  holder: HolderInputs,
  now: number,
): Promise<OnePersonOutcome> {
  try {
    const documents = dedupAttributesOf(readings);
    const bound = await gate.caseBinding(caseId);
    if (bound) {
      if (bound.status !== 'live') return { outcome: 'refused', reason: 'person-revoked' };
      // A person with no name and date-of-birth tag is not a completed binding.
      if (!(await gate.holdsNameDob(bound.personId))) return { outcome: 'refused', reason: 'conflicting-records' };
      if (documents.length === 0) return { outcome: 'already-bound' };
    }
    let v = await gate.check({
      documents,
      newCommitment: holder.holderCommitment,
      continuityProof: holder.continuityProof,
    });
    if (bound) {
      // The documents of this run must lead to the bound person and to no one else.
      return v.personId === bound.personId && (v.reason === 'duplicate-person' || v.outcome !== 'refused')
        ? { outcome: 'already-bound' }
        : { outcome: 'refused', reason: 'conflicting-records' };
    }
    // The primary key decides a race with a concurrent case.
    if (v.outcome !== 'refused') v = await gate.commit(v, now, caseId);
    return { outcome: v.outcome, reason: v.reason };
  } catch {
    return { outcome: 'refused', reason: 'dedup-unavailable' };
  }
}

const MAX_FIELD = 200;

function field(v: unknown): string | undefined {
  if (typeof v !== 'string') return undefined;
  const t = v.trim();
  return t.length > 0 && t.length <= MAX_FIELD ? t : undefined;
}

/** A date of birth typed by a reviewer: exactly YYYY-MM-DD, a real calendar day, a plausible age. */
function reviewerDob(v: unknown, now: number): string | undefined {
  const t = field(v);
  if (!t || !/^\d{4}-\d{2}-\d{2}$/.test(t)) return undefined;
  const b = resolveBirthDate(t, now); // a real calendar day, not in the future
  if (!b || ageOn(b, now) > MAX_PLAUSIBLE_AGE) return undefined;
  return t;
}

/**
 * Parse a reviewer's document reading from an admin request body.
 *   - `absent`: the body carries none.
 *   - `invalid`: it carries one that is not complete and well formed; never partially used.
 * A reading needs the name, the date of birth (exactly YYYY-MM-DD, a real day, not in the
 * future, at most {@link MAX_PLAUSIBLE_AGE} years ago), the document number and the issuing
 * state: a name and a date alone do not identify a document. Nothing here logs.
 */
export function parseReviewerReading(
  v: unknown,
  now: number = Date.now(),
): { kind: 'absent' } | { kind: 'invalid' } | { kind: 'reading'; reading: DocumentReading } {
  if (v === undefined || v === null) return { kind: 'absent' };
  if (typeof v !== 'object' || Array.isArray(v)) return { kind: 'invalid' };
  const o = v as Record<string, unknown>;
  const name = field(o['name']);
  const dob = reviewerDob(o['dob'], now);
  const docNumber = field(o['docNumber']);
  const issuingCountry = field(o['issuingCountry']);
  if (!name || !dob || !docNumber || !issuingCountry) return { kind: 'invalid' };
  if (normaliseIdNumber(issuingCountry, docNumber) === null) return { kind: 'invalid' };
  const reading: DocumentReading = { name, dob, docNumber, issuingCountry };
  const nid = o['nationalId'];
  if (nid !== undefined && nid !== null) {
    if (typeof nid !== 'object' || Array.isArray(nid)) return { kind: 'invalid' };
    const country = field((nid as Record<string, unknown>)['country']);
    const number = field((nid as Record<string, unknown>)['number']);
    if (!country || !number || normaliseIdNumber(country, number) === null) return { kind: 'invalid' };
    reading.nationalId = { country, number };
  }
  return { kind: 'reading', reading };
}

/** The engine's document analyzer over a case's stored document (`kyc-engine.ts` DocumentAnalyzer). */
export interface DocumentReaderDeps {
  store: {
    listEvidence(caseId: string): Promise<{ kind: string; ciphertext?: string }[]>;
  };
  getDek: (caseId: string) => Promise<Buffer | null>;
  analyzer: { analyze(input: { docImage: Buffer; backImage?: Buffer }): Promise<{ authentic: boolean; extracted?: DocumentReading }> };
  openBytes: (ciphertext: string, dek: Buffer) => Buffer;
}

/**
 * Read a case's stored document with the engine's analyzer. Only an AUTHENTIC reading is
 * returned (a document the analyzer doubts needs a reviewer's reading instead). The back of the
 * card goes with it when one is stored (the licence barcode is read from it). The decrypted
 * images live only for the analyzer call and are zeroed after it.
 */
export function documentReaderOf(deps: DocumentReaderDeps): (caseId: string) => Promise<DocumentReading | undefined> {
  return async (caseId) => {
    const evidence = await deps.store.listEvidence(caseId);
    const ev = evidence.find((e) => e.kind === 'document' && e.ciphertext);
    if (!ev?.ciphertext) return undefined;
    const back = evidence.find((e) => e.kind === 'document-back' && e.ciphertext);
    const dek = await deps.getDek(caseId);
    if (!dek) return undefined;
    const image = deps.openBytes(ev.ciphertext, dek);
    const backImage = back?.ciphertext ? deps.openBytes(back.ciphertext, dek) : undefined;
    try {
      const r = await deps.analyzer.analyze({ docImage: image, ...(backImage ? { backImage } : {}) });
      return r.authentic ? r.extracted : undefined;
    } finally {
      image.fill(0);
      backImage?.fill(0);
    }
  };
}

/**
 * The date of birth the applicant DECLARED on a case (sealed identity fields), for the adult
 * check only: a declared date that says "minor" holds the case, and it never makes a case adult
 * (kyc-adult.ts). Undefined when there is none or it cannot be opened. Never logged.
 */
export function declaredDobReaderOf(deps: {
  store: { getCase(caseId: string): Promise<{ identityCt?: string } | undefined> };
  getDek: (caseId: string) => Promise<Buffer | null>;
}): (caseId: string) => Promise<string | undefined> {
  return async (caseId) => {
    const c = await deps.store.getCase(caseId);
    if (!c?.identityCt) return undefined;
    const dek = await deps.getDek(caseId);
    if (!dek) return undefined;
    const dob = (JSON.parse(openField(c.identityCt, dek)) as { dob?: unknown }).dob;
    return typeof dob === 'string' && dob.length > 0 ? dob : undefined;
  };
}

/**
 * The legal name and date of birth the applicant ENTERED on a case (sealed identity fields). Used
 * only by the lenient policy (kyc-policy.ts), when the document cannot be read: the case is then
 * recorded with the assurance `self_attested_document`. Undefined when there is nothing to open.
 * Never logged.
 */
export function declaredIdentityReaderOf(deps: {
  store: { getCase(caseId: string): Promise<{ identityCt?: string } | undefined> };
  getDek: (caseId: string) => Promise<Buffer | null>;
}): (caseId: string) => Promise<{ name?: string; dob?: string } | undefined> {
  return async (caseId) => {
    const c = await deps.store.getCase(caseId);
    if (!c?.identityCt) return undefined;
    const dek = await deps.getDek(caseId);
    if (!dek) return undefined;
    const v = JSON.parse(openField(c.identityCt, dek)) as { name?: unknown; dob?: unknown };
    const name = typeof v.name === 'string' && v.name.trim().length > 0 ? v.name.trim() : undefined;
    const dob = typeof v.dob === 'string' && v.dob.trim().length > 0 ? v.dob.trim() : undefined;
    return name || dob ? { ...(name ? { name } : {}), ...(dob ? { dob } : {}) } : undefined;
  };
}
