/**
 * The KYC person gate shared by both membership paths (one source, Rule 9): the AttestorRegistry
 * fallback mint (`attestor-mint.ts`) and the STARK member-commitment registration
 * (`../attestor/stark-membership.ts`). Read fresh on every call, so a revocation or an expiry
 * stops the next step.
 *
 * Passes only when the caller's latest decided KYC case is `verified`, not expired, adult, and bound to
 * a live deduplicated person (kyc-dedup.ts, the one-person check). Institutions never pass (KYB
 * is another flow and never yields a person).
 */
import type { KycCase } from '../kyc-cases-pg.js';

export type KycPersonRefusal = 'kyc_not_verified' | 'kyc_expired' | 'not_adult' | 'no_person' | 'person_revoked';

export interface KycPersonDeps {
  cases: {
    getLatestCaseForUser(sub: string): Promise<KycCase | undefined>;
    /**
     * The latest DECIDED case (kyc-cases-pg.ts). KycCaseStore always has it; when a caller's store
     * lacks it the latest case is read instead (the behaviour before lane TIER-064).
     */
    getLatestDecidedCaseForUser?(sub: string): Promise<KycCase | undefined>;
    getAdultCheck(caseId: string): Promise<'adult' | 'minor' | 'unknown' | null>;
  };
  dedup: {
    caseBinding(caseId: string): Promise<{ personId: string; status: 'live' | 'revoked' } | null>;
  };
}

export type KycPersonResult = { ok: true; personId: string; expiresAt?: number } | { ok: false; code: KycPersonRefusal };

export async function checkKycPerson(deps: KycPersonDeps, sub: string, now: number): Promise<KycPersonResult> {
  // An open case (a capture under way, or one opened by mistake after a verification) is not a
  // decision: it must not hide the member's current verification (lane TIER-064).
  const c = deps.cases.getLatestDecidedCaseForUser
    ? await deps.cases.getLatestDecidedCaseForUser(sub)
    : await deps.cases.getLatestCaseForUser(sub);
  if (!c || c.status !== 'verified') return { ok: false, code: 'kyc_not_verified' };
  if (c.expiresAt !== undefined && c.expiresAt <= now) return { ok: false, code: 'kyc_expired' };
  if ((await deps.cases.getAdultCheck(c.caseId)) !== 'adult') return { ok: false, code: 'not_adult' };
  const person = await deps.dedup.caseBinding(c.caseId);
  if (!person) return { ok: false, code: 'no_person' };
  if (person.status !== 'live') return { ok: false, code: 'person_revoked' };
  return { ok: true, personId: person.personId, ...(c.expiresAt !== undefined ? { expiresAt: c.expiresAt } : {}) };
}
