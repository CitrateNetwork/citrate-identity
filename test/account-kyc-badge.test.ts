import { beforeEach, describe, expect, it } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { InhouseKycProvider } from '../src/kyc-providers/inhouse.js';
import { CAPTURE_COMPLETE } from '../src/kyc-capture.js';
import { inFlightCaseState, kycDisplayState } from '../src/account-routes.js';

/**
 * Owner report 2026-12-20: "/account doesn't update the badge when I start verification". The
 * KYC claim is written only when a decision is delivered, so the card read "Not started" until
 * the engine decided. The card now also reads the member's open case.
 */
describe('/account KYC badge', () => {
  let store: KycCaseStore;
  let provider: InhouseKycProvider;

  beforeEach(async () => {
    store = new KycCaseStore(new (newDb().adapters.createPg().Pool)());
    await store.ensureSchema();
    provider = new InhouseKycProvider({ mode: 'sandbox', store, masterKey: randomBytes(32), sessionSecret: 's', webhookSecret: 'wh', captureBaseUrl: 'https://x/verify' });
  });

  it('RED: a member who pressed Start has an open case, which the claim alone cannot show', async () => {
    const { applicantId } = await provider.createApplicant({ externalUserId: 'sub-1', levelHint: 'T3' });
    await provider.mintClientSession({ applicantId, externalUserId: 'sub-1', ttlSec: 60 });
    expect(kycDisplayState('none', undefined)).toBe('none'); // what the page showed before
    expect(await inFlightCaseState('sub-1', provider)).toBe('started');
    expect(kycDisplayState('none', await inFlightCaseState('sub-1', provider))).toBe('started');
  });

  it('a submitted capture reads as in review, and so does a case waiting for review', async () => {
    const { applicantId } = await provider.createApplicant({ externalUserId: 'sub-2', levelHint: 'T3' });
    await store.addEvidence({ caseId: applicantId, kind: 'other', tier: 3, ciphertext: CAPTURE_COMPLETE });
    expect(await inFlightCaseState('sub-2', provider)).toBe('pending');
    await store.setDecision(applicantId, { decision: 'needs-review', screeningResult: 'clear' });
    expect(await inFlightCaseState('sub-2', provider)).toBe('pending');
  });

  it('a decided case is not in flight: the claim decides (verified after an auto-verify)', async () => {
    const { applicantId } = await provider.createApplicant({ externalUserId: 'sub-3', levelHint: 'T3' });
    await store.setDecision(applicantId, { decision: 'verified', screeningResult: 'clear', verifiedAt: Date.now(), expiresAt: Date.now() + 864e5 });
    expect(await inFlightCaseState('sub-3', provider)).toBeUndefined();
    expect(kycDisplayState('verified', undefined)).toBe('verified');
  });

  it('a current verified claim wins; a new case after expiry or rejection shows as under way', () => {
    expect(kycDisplayState('verified', 'started')).toBe('verified');
    expect(kycDisplayState('expired', 'started')).toBe('started');
    expect(kycDisplayState('revoked', 'pending')).toBe('pending');
  });

  it('no in-house provider, or no case: nothing in flight', async () => {
    expect(await inFlightCaseState('sub-x', undefined)).toBeUndefined();
    expect(await inFlightCaseState('sub-none', provider)).toBeUndefined();
  });
});
