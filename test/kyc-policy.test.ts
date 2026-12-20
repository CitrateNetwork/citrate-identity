import { describe, expect, it } from 'vitest';
import { assuranceLabel, evaluateLenient, kycPolicyFromEnv, kycPolicyOrStrict, KycPolicyConfigError, type PolicyInputs } from '../src/kyc-policy.js';

/** KYC_POLICY / KYC_LENIENT_ALLOW_NO_FACEMATCH parsing and the lenient evaluation (pure). */
const NOW = Date.UTC(2026, 11, 20);
const base: PolicyInputs = {
  screening: 'clear',
  face: 'pass',
  spoof: false,
  document: { captured: true, analyzed: true, mrzValid: false, expired: false, tamper: false },
  declared: { name: 'Testa Person', dob: '1990-02-03' },
};
const LENIENT = { name: 'lenient' as const, allowNoFaceMatch: false };

describe('kycPolicyFromEnv', () => {
  it('defaults to strict, off in code', () => {
    expect(kycPolicyFromEnv({})).toEqual({ name: 'strict', allowNoFaceMatch: false });
    expect(kycPolicyFromEnv({ KYC_POLICY: 'strict' }).name).toBe('strict');
  });
  it('reads lenient and the no-face-match switch (default off)', () => {
    expect(kycPolicyFromEnv({ KYC_POLICY: 'lenient' })).toEqual({ name: 'lenient', allowNoFaceMatch: false });
    expect(kycPolicyFromEnv({ KYC_POLICY: ' Lenient ', KYC_LENIENT_ALLOW_NO_FACEMATCH: 'on' })).toEqual({ name: 'lenient', allowNoFaceMatch: true });
  });
  it('the switch does nothing under strict', () => {
    expect(kycPolicyFromEnv({ KYC_LENIENT_ALLOW_NO_FACEMATCH: 'on' })).toEqual({ name: 'strict', allowNoFaceMatch: false });
  });
  it('refuses unknown values; the fallback is strict', () => {
    expect(() => kycPolicyFromEnv({ KYC_POLICY: 'loose' })).toThrow(KycPolicyConfigError);
    expect(() => kycPolicyFromEnv({ KYC_POLICY: 'lenient', KYC_LENIENT_ALLOW_NO_FACEMATCH: 'yes please' })).toThrow(KycPolicyConfigError);
    expect(kycPolicyOrStrict({ KYC_POLICY: 'loose' }).name).toBe('strict');
  });
});

describe('evaluateLenient', () => {
  it('no red flag and an unreadable document: verified, self-attested', () => {
    const r = evaluateLenient(LENIENT, base, NOW);
    expect(r).toMatchObject({ decision: 'verified', holds: [], assurance: ['self_attested_document'], adult: 'adult', readingSource: 'self_attested' });
    expect(r.reading).toEqual({ name: 'Testa Person', dob: '1990-02-03' });
    expect(JSON.stringify(r.flags)).not.toContain('Testa');
  });
  it('a usable document reading is preferred (standard assurance)', () => {
    const r = evaluateLenient(LENIENT, { ...base, document: { ...base.document, mrzValid: true, reading: { name: 'TESTA PERSON', dob: '900203' } } }, NOW);
    expect(r).toMatchObject({ decision: 'verified', assurance: [], readingSource: 'document' });
    expect(assuranceLabel(r.assurance)).toBe('standard');
  });
  it('an unparseable entered date holds the case', () => {
    expect(evaluateLenient(LENIENT, { ...base, declared: { name: 'A B', dob: 'soon' } }, NOW).holds).toContain('date_of_birth_unreadable');
  });
  it('no document captured holds the case', () => {
    expect(evaluateLenient(LENIENT, { ...base, document: { ...base.document, captured: false } }, NOW).holds).toContain('no_document_capture');
  });
  it('records the scores, rounded, for later review', () => {
    const r = evaluateLenient(LENIENT, { ...base, matchScore: 0.812345, padScore: 0.00031 }, NOW);
    expect(r.flags).toMatchObject({ matchScore: 0.812, padScore: 0 });
  });
  it('assurance labels are stable', () => {
    expect(assuranceLabel(['self_attested_document', 'no_face_match'])).toBe('no_face_match+self_attested_document');
  });
});
