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
 * Attributes come from the DOCUMENT only: what the document analyzer read off it, or what a
 * reviewer read off it during adjudication (kyc-contest.ts: an adult-check or
 * insufficient-attributes hold is overturned by one reviewer who reads the document). Never
 * the applicant's self-declared identity: binding self-declared values would let an
 * applicant pre-claim someone else's name and date of birth and block that person.
 *
 * PII: nothing here logs. The outcome carries no attribute and no person id.
 */

import type { DedupAttributes, DedupGate, DedupRefusal } from './kyc-dedup.js';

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

/** The dedup attributes of a document reading (empty when nothing was read). */
export function dedupAttributesOf(reading: DocumentReading | undefined): DedupAttributes[] {
  if (!reading) return [];
  return [
    {
      name: reading.name,
      dob: reading.dob,
      nationalId: reading.nationalId,
      document:
        reading.docNumber && reading.issuingCountry ? { country: reading.issuingCountry, number: reading.docNumber } : undefined,
    },
  ];
}

/**
 * Check and bind a case that is about to be (or already is) `verified`.
 *
 * Never throws: a gate failure (secret store, index) is a refusal (`dedup-unavailable`).
 * Idempotent per case: a case already bound to a person is admitted again for that person
 * (or refused if the person was revoked), never re-checked against its own binding. When a
 * reading is given for a bound case it must lead to the bound person and to no one else.
 * A new person is bound only through the gate's race-safe commit.
 */
export async function linkCaseToPerson(
  gate: DedupGate,
  caseId: string,
  reading: DocumentReading | undefined,
  holder: HolderInputs,
  now: number,
): Promise<OnePersonOutcome> {
  try {
    const bound = await gate.caseBinding(caseId);
    if (bound && !reading) {
      return bound.status === 'live' ? { outcome: 'already-bound' } : { outcome: 'refused', reason: 'person-revoked' };
    }
    let v = await gate.check({
      documents: dedupAttributesOf(reading),
      newCommitment: holder.holderCommitment,
      continuityProof: holder.continuityProof,
    });
    if (bound) {
      if (bound.status !== 'live') return { outcome: 'refused', reason: 'person-revoked' };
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

/**
 * Parse a reviewer's document reading from an admin request body. Returns undefined for an
 * absent or malformed reading (a malformed one is never partially used). Name and date of
 * birth are required; the rest is optional. Nothing here logs.
 */
export function parseDocumentReading(v: unknown): DocumentReading | undefined {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return undefined;
  const o = v as Record<string, unknown>;
  const name = field(o['name']);
  const dob = field(o['dob']);
  if (!name || !dob) return undefined;
  const out: DocumentReading = { name, dob };
  const docNumber = field(o['docNumber']);
  const issuingCountry = field(o['issuingCountry']);
  if (docNumber && issuingCountry) Object.assign(out, { docNumber, issuingCountry });
  const nid = o['nationalId'];
  if (nid && typeof nid === 'object' && !Array.isArray(nid)) {
    const country = field((nid as Record<string, unknown>)['country']);
    const number = field((nid as Record<string, unknown>)['number']);
    if (country && number) out.nationalId = { country, number };
  }
  return out;
}

/** The engine's document analyzer over a case's stored document (`kyc-engine.ts` DocumentAnalyzer). */
export interface DocumentReaderDeps {
  store: {
    listEvidence(caseId: string): Promise<{ kind: string; ciphertext?: string }[]>;
  };
  getDek: (caseId: string) => Promise<Buffer | null>;
  analyzer: { analyze(input: { docImage: Buffer }): Promise<{ authentic: boolean; extracted?: DocumentReading }> };
  openBytes: (ciphertext: string, dek: Buffer) => Buffer;
}

/**
 * Read a case's stored document with the engine's analyzer. Only an AUTHENTIC reading is
 * returned (a document the analyzer doubts needs a reviewer's reading instead). The decrypted
 * image lives only for the analyzer call and is zeroed after it.
 */
export function documentReaderOf(deps: DocumentReaderDeps): (caseId: string) => Promise<DocumentReading | undefined> {
  return async (caseId) => {
    const ev = (await deps.store.listEvidence(caseId)).find((e) => e.kind === 'document' && e.ciphertext);
    if (!ev?.ciphertext) return undefined;
    const dek = await deps.getDek(caseId);
    if (!dek) return undefined;
    const image = deps.openBytes(ev.ciphertext, dek);
    try {
      const r = await deps.analyzer.analyze({ docImage: image });
      return r.authentic ? r.extracted : undefined;
    } finally {
      image.fill(0);
    }
  };
}
