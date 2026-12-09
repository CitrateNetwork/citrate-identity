/**
 * Non-PII KYC check record (owner decision 2026-12-08: the PQ recovery opt-in needs
 * name + address + government ID + liveness). The claim carries four booleans that
 * the vendor webhook (or the in-house engine's signed decision) reports; nothing
 * about their contents. Persisted by PgKycStore in an additive nullable column.
 */
import { afterEach, describe, expect, it } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';

import { PgKycStore } from '../src/kyc-pg.js';
import { getKycStore, hasAllKycChecks, InMemoryKycStore, parseKycChecks, setKycStore, type KycClaim } from '../src/kyc.js';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { InhouseKycProvider } from '../src/kyc-providers/inhouse.js';
import { setKycProvider } from '../src/kyc-providers/index.js';
import { mountKycWebhookRoute } from '../src/kyc-routes.js';
import { fakeProvider, serve } from './pq-recovery/http-harness.js';

const ALL4 = { name: true, address: true, government_id: true, liveness: true };
const pool = () => new (newDb().adapters.createPg().Pool)();

describe('parseKycChecks', () => {
  it('accepts exactly four booleans and drops anything else', () => {
    expect(parseKycChecks({ ...ALL4, ssn: '123', name_value: 'Alice' })).toEqual(ALL4);
    expect(parseKycChecks({ ...ALL4, liveness: false })).toEqual({ ...ALL4, liveness: false });
  });
  it.each([
    ['missing field', { name: true, address: true, government_id: true }],
    ['string instead of boolean', { ...ALL4, liveness: 'true' }],
    ['number', { ...ALL4, address: 1 }],
    ['array', [true, true, true, true]],
    ['null', null],
    ['string', 'all'],
  ])('refuses %s', (_n, raw) => {
    expect(parseKycChecks(raw)).toBeUndefined();
  });
  it('hasAllKycChecks needs all four', () => {
    expect(hasAllKycChecks(ALL4)).toBe(true);
    expect(hasAllKycChecks({ ...ALL4, government_id: false })).toBe(false);
    expect(hasAllKycChecks(undefined)).toBe(false);
  });
});

describe('PgKycStore checks column', () => {
  const claim: KycClaim = {
    status: 'verified',
    vendor_ref: 'inhouse:c1',
    verified_at: '2026-12-01T00:00:00.000Z',
    expires_at: '2027-12-01T00:00:00.000Z',
    checks: { ...ALL4, address: false },
  };

  it('round-trips the four booleans; a claim without checks reads back without them', async () => {
    const s = new PgKycStore(pool());
    await s.ensureSchema();
    await s.set('0xAA', claim);
    expect((await s.get('0xAA'))?.checks).toEqual({ ...ALL4, address: false });
    await s.set('0xAA', { ...claim, checks: undefined });
    expect((await s.get('0xAA'))?.checks).toBeUndefined();
  });

  it('adds the column to a table created before it existed (additive migration), idempotently', async () => {
    const p = pool();
    await p.query(`CREATE TABLE kyc_claims (
      address text PRIMARY KEY, status text NOT NULL, verified_at bigint, expires_at bigint,
      vendor_ref text NOT NULL, updated_at bigint NOT NULL)`);
    await p.query(`INSERT INTO kyc_claims VALUES ('0xbb', 'verified', 1, 9999999999999, 'old', 1)`);
    const s = new PgKycStore(p);
    await s.ensureSchema();
    await s.ensureSchema();
    expect((await s.get('0xbb'))?.checks).toBeUndefined(); // legacy rows: not shown
    await s.set('0xbb', claim);
    expect((await s.get('0xbb'))?.checks).toEqual(claim.checks);
  });

  it('revoke clears the checks', async () => {
    const s = new PgKycStore(pool());
    await s.ensureSchema();
    await s.set('0xcc', { ...claim, checks: ALL4 });
    await s.revoke('0xcc');
    const got = await s.get('0xcc');
    expect(got?.status).toBe('revoked');
    expect(got?.checks).toBeUndefined();
  });
});

async function inhouse() {
  const store = new KycCaseStore(pool());
  await store.ensureSchema();
  return new InhouseKycProvider({
    mode: 'sandbox',
    store,
    masterKey: randomBytes(32),
    sessionSecret: 'sess-secret',
    webhookSecret: 'wh-secret',
    captureBaseUrl: 'https://auth.citrate.ai/verify',
    retentionDays: 365,
  });
}

describe('in-house decision event carries checks only when well-formed', () => {
  it('passes through a valid report on verified, drops a malformed one', async () => {
    const p = await inhouse();
    const { applicantId } = await p.createApplicant({ externalUserId: 'sub-9', levelHint: 'basic-individual' });
    const good = p.buildSignedWebhook({ caseId: applicantId, externalUserId: 'sub-9', kind: 'verified', occurredAt: Date.now(), checks: ALL4 } as never);
    expect((await p.parseWebhookEvent(good.body)).checks).toEqual(ALL4);
    const bad = p.buildSignedWebhook({ caseId: applicantId, externalUserId: 'sub-9', kind: 'verified', occurredAt: Date.now(), checks: { ...ALL4, liveness: 'yes' } } as never);
    expect((await p.parseWebhookEvent(bad.body)).checks).toBeUndefined();
  });
});

describe('POST /kyc/webhook persists the reported checks with the verified claim', () => {
  const prevStore = getKycStore();
  afterEach(() => {
    setKycProvider(undefined);
    setKycStore(prevStore);
  });

  it.each([
    ['all four', ALL4, ALL4],
    ['no report', undefined, undefined],
    ['a malformed report', { ...ALL4, address: 'on' }, undefined],
  ])('%s', async (_n, sent, stored) => {
    const p = await inhouse();
    setKycProvider(p);
    const kyc = new InMemoryKycStore();
    setKycStore(kyc);
    const { applicantId } = await p.createApplicant({ externalUserId: 'sub-7', levelHint: 'basic-individual' });
    const { body, headers } = p.buildSignedWebhook({
      caseId: applicantId,
      externalUserId: 'sub-7',
      kind: 'verified',
      occurredAt: Date.now(),
      ...(sent ? { checks: sent } : {}),
    } as never);
    const fp = fakeProvider('https://auth.test', () => undefined);
    mountKycWebhookRoute(fp as never, { verifiedTtlMs: 86_400_000 });
    const srv = await serve(fp);
    try {
      const res = await fetch(`${srv.url}/kyc/webhook`, { method: 'POST', headers: headers as Record<string, string>, body });
      expect(res.status).toBe(200);
    } finally {
      await srv.close();
    }
    const claim = kyc.get('sub-7');
    expect(claim?.status).toBe('verified');
    expect(claim?.checks).toEqual(stored);
  });
});
