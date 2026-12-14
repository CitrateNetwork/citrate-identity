/**
 * TOK1B X-1: the adult (18+) check.
 *
 * Only adults may be members or validators (white paper v0.4 D.9 "Minors"; decision
 * `docs/ADR-2026-11-30-one-person-one-sbt.md` section 1 item 3). The attestor refuses
 * issuance when the DOCUMENT date of birth shows the applicant is under 18 on the decision
 * date, and when no date of birth can be read from the document. A self-declared date of
 * birth never makes a case adult (an applicant can type anything), but a declared date that
 * says "minor" holds the case for review.
 *
 * Pure functions; nothing here logs or returns the date itself.
 */

export const ADULT_AGE = 18;
/**
 * Ages are computed on the UTC calendar 12 hours before the decision, the date in the
 * westernmost time zone (UTC-12), so nobody counts as 18 before their local birthday.
 */
export const ADULT_CHECK_MARGIN_MS = 12 * 3600_000;
/**
 * The oldest age a document date of birth is taken at face value for. A date that makes the
 * applicant older than this is a misread (or a typo), so the result is `unknown`, never `adult`.
 */
export const MAX_PLAUSIBLE_AGE = 120;

export interface BirthDate {
  y: number;
  m: number;
  d: number;
}

function valid(y: number, m: number, d: number): boolean {
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

function notAfter(b: BirthDate, now: number): boolean {
  return Date.UTC(b.y, b.m - 1, b.d) <= now;
}

/**
 * Resolve a document date of birth. Accepts a full ISO date (YYYY-MM-DD, optional time
 * suffix) or the MRZ form YYMMDD (`src/kyc-mrz.ts`). For YYMMDD the century is the latest
 * one that puts the date on or before `now`. Ambiguous or future dates resolve to null.
 */
export function resolveBirthDate(s: string | undefined, now: number): BirthDate | null {
  if (!s) return null;
  const t = s.trim();
  const iso = /^(\d{4})-(\d{2})-(\d{2})(?:[T ].*)?$/.exec(t);
  if (iso) {
    const b = { y: Number(iso[1]), m: Number(iso[2]), d: Number(iso[3]) };
    return valid(b.y, b.m, b.d) && notAfter(b, now) ? b : null;
  }
  const mrz = /^(\d{2})(\d{2})(\d{2})$/.exec(t);
  if (mrz) {
    const [yy, m, d] = [Number(mrz[1]), Number(mrz[2]), Number(mrz[3])];
    const thisCentury = Math.floor(new Date(now).getUTCFullYear() / 100) * 100;
    for (const c of [thisCentury, thisCentury - 100]) {
      const b = { y: c + yy, m, d };
      if (valid(b.y, b.m, b.d) && notAfter(b, now)) return b;
    }
  }
  return null;
}

/** Whole years of age on `now` (UTC). A 29 February birthday counts from 1 March in common years. */
export function ageOn(b: BirthDate, now: number): number {
  const n = new Date(now);
  const [ny, nm, nd] = [n.getUTCFullYear(), n.getUTCMonth() + 1, n.getUTCDate()];
  const beforeBirthday = nm < b.m || (nm === b.m && nd < b.d);
  return ny - b.y - (beforeBirthday ? 1 : 0);
}

export type AdultResult = 'adult' | 'minor' | 'unknown';

/** The engine's adult check. `basis` names where an `adult` result came from. */
export function adultCheck(
  input: { documentDob?: string; declaredDob?: string },
  now: number,
): { result: AdultResult; basis?: 'document' } {
  const at = now - ADULT_CHECK_MARGIN_MS;
  const declared = resolveBirthDate(input.declaredDob, now);
  if (declared && ageOn(declared, at) < ADULT_AGE) return { result: 'minor' };
  const doc = resolveBirthDate(input.documentDob, now);
  if (!doc) return { result: 'unknown' };
  if (ageOn(doc, at) > MAX_PLAUSIBLE_AGE) return { result: 'unknown' };
  return ageOn(doc, at) >= ADULT_AGE ? { result: 'adult', basis: 'document' } : { result: 'minor' };
}
