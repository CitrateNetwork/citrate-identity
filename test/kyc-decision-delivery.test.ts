/**
 * Lane TIER-064 (owner report 2026-12-20: KYC approved by an admin, but the app and /account still
 * show "verification in progress" and the public tier).
 *
 * Found on production (read only): the approval is on the case, and `kyc_claims` is empty. Every
 * decision (engine and admin) was POSTed to `${ISSUER_URL}/kyc/webhook`, the public name, which the
 * container cannot reach; the failure was swallowed, so no claim and no baseline entitlement was
 * ever written. The member then pressed Verify again, /kyc/start opened a NEW case over the
 * verification, and the membership gate (latest case) read that open case as "not verified".
 *
 * Guaranteed here, through the real app on a loopback port:
 *   - a decision is delivered to this process's own listener, never the public name, and the claim
 *     is written; a failed delivery is reported, not swallowed;
 *   - /kyc/start does not open a new case over a current verification (an expired one still can);
 *   - an open case newer than a verification does not hide it from the membership gate;
 *   - the boot re-delivery writes the missing claim once, through the signed webhook, and leaves
 *     members who already have a claim (including a revocation) alone.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomBytes, randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { newDb } from 'pg-mem';
import { createProvider } from '../src/server.js';
import { setKycProvider } from '../src/kyc-providers/index.js';
import { InhouseKycProvider } from '../src/kyc-providers/inhouse.js';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { KycAuditLog, setKycAuditLog } from '../src/kyc-audit-pg.js';
import { InMemoryHandoffStore } from '../src/handoff-store.js';
import { adjudicateCase } from '../src/admin-kyc-actions.js';
import { getKycStore, InMemoryKycStore, setKycStore, type KycStore } from '../src/kyc.js';
import { deliverKycDecision, kycDecisionDeliveryUrl } from '../src/kyc-decision-delivery.js';
import { redeliverMissingVerifiedClaims, signedVerifiedDecision } from '../src/kyc-claim-redeliver.js';
import { checkKycPerson } from '../src/sbt/eligibility.js';
import { recordEngineDecision } from './helpers/kyc-engine-decided.js';

const WH = 'wh-tier-064';
let server: Server;
let baseUrl: string;
let port: number;
let store: KycCaseStore;
let audit: KycAuditLog;
let ih: InhouseKycProvider;
let claims: InMemoryKycStore;
let prevClaims: KycStore;
const handoffs = new InMemoryHandoffStore();
let savedVendor: string | undefined;
let savedIssuer: string | undefined;

beforeAll(async () => {
  const pg = newDb().adapters.createPg();
  store = new KycCaseStore(new pg.Pool());
  audit = new KycAuditLog(new pg.Pool());
  await store.ensureSchema();
  await audit.ensureSchema();
  const probe = createServer();
  await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
  port = (probe.address() as AddressInfo).port;
  probe.close();
  baseUrl = `http://127.0.0.1:${port}`;
  savedVendor = process.env.KYC_PROVIDER;
  savedIssuer = process.env.ISSUER_URL;
  process.env.KYC_PROVIDER = 'inhouse';
  // The public name is unreachable here, as it is from inside the production container.
  process.env.ISSUER_URL = 'https://unreachable.invalid';
  const oidc = await createProvider(baseUrl, { googleEnabled: false, handoffStore: handoffs });
  ih = new InhouseKycProvider({ mode: 'sandbox', store, masterKey: randomBytes(32), sessionSecret: 'sess', webhookSecret: WH, captureBaseUrl: `${baseUrl}/verify` });
  setKycProvider(ih);
  setKycAuditLog(audit);
  prevClaims = getKycStore();
  claims = new InMemoryKycStore();
  setKycStore(claims);
  server = createServer(oidc.callback());
  await new Promise<void>((r) => server.listen(port, '127.0.0.1', r));
});
afterAll(async () => {
  setKycProvider(undefined);
  setKycAuditLog(undefined);
  setKycStore(prevClaims);
  if (savedVendor === undefined) delete process.env.KYC_PROVIDER;
  else process.env.KYC_PROVIDER = savedVendor;
  if (savedIssuer === undefined) delete process.env.ISSUER_URL;
  else process.env.ISSUER_URL = savedIssuer;
  await new Promise<void>((r) => server.close(() => r()));
});

const env = () => ({ PORT: String(port) });
const sub = () => `0xmember-${randomBytes(4).toString('hex')}`;
const YEAR = 365 * 864e5;
/** Cases are ordered by created_at (ms): keep a later case strictly later. */
const tick = () => new Promise((r) => setTimeout(r, 5));

/** A case the engine sent to review, as on production before the admin approved it. */
async function caseInReview(s: string): Promise<string> {
  const c = await store.createCase(s, 'wrapped');
  await store.setDecision(c.caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: Date.now() + 864e5 });
  await recordEngineDecision(store, c.caseId, { faceMatch: 'pass' });
  return c.caseId;
}

/** A case recorded as verified (verifiedAt in the past, expiresAt as given). */
async function verifiedCase(s: string, expiresAt = Date.now() + YEAR): Promise<string> {
  const c = await store.createCase(s, 'wrapped');
  await store.setDecision(c.caseId, { decision: 'verified', screeningResult: 'clear', verifiedAt: Date.now() - 1000, expiresAt, retentionUntil: Date.now() + YEAR });
  return c.caseId;
}

async function startKyc(s: string): Promise<Response> {
  const nonce = await handoffs.issue(s);
  return fetch(`${baseUrl}/kyc/start?handoff=${nonce}&level=T3`, { redirect: 'manual' });
}

describe('kycDecisionDeliveryUrl', () => {
  it('defaults to this process on loopback, on PORT', () => {
    expect(kycDecisionDeliveryUrl({})).toBe('http://127.0.0.1:3000/kyc/webhook');
    expect(kycDecisionDeliveryUrl({ PORT: '8081' })).toBe('http://127.0.0.1:8081/kyc/webhook');
  });
  it('takes a full /kyc/webhook override and refuses anything else', () => {
    expect(kycDecisionDeliveryUrl({ KYC_DECISION_DELIVERY_URL: 'http://identity:3000/kyc/webhook' })).toBe('http://identity:3000/kyc/webhook');
    expect(() => kycDecisionDeliveryUrl({ KYC_DECISION_DELIVERY_URL: 'http://identity:3000' })).toThrow(/kyc\/webhook/);
    expect(() => kycDecisionDeliveryUrl({ KYC_DECISION_DELIVERY_URL: 'file:///kyc/webhook' })).toThrow(/http/);
    expect(() => kycDecisionDeliveryUrl({ KYC_DECISION_DELIVERY_URL: 'not a url' })).toThrow(/not a URL/);
    expect(() => kycDecisionDeliveryUrl({ PORT: 'x' })).toThrow(/PORT/);
  });
});

describe('a decision reaches the claim store', () => {
  it('an admin approval is delivered over loopback and writes the verified claim (the public name is never used)', async () => {
    const s = sub();
    const caseId = await caseInReview(s);
    const r = await adjudicateCase(store, audit, { actor: 'admin-1', caseId, decision: 'verified', reason: 'ok', webhookSecret: WH, onePerson: { required: false } });
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(claims.get(s)).toBeUndefined();
    const fetchSpy = vi.fn(fetch);
    const d = await deliverKycDecision(r.signedWebhook, { env: env(), fetchImpl: fetchSpy });
    expect(d).toEqual({ ok: true });
    expect(String(fetchSpy.mock.calls[0]![0])).toBe(`http://127.0.0.1:${port}/kyc/webhook`);
    expect(claims.get(s)?.status).toBe('verified');
  });

  it('a failed delivery is reported (reason only), never success', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      const signed = { body: Buffer.from(JSON.stringify({ caseId: 'case_x' })), headers: { 'x-citrate-kyc-sig': 'bad' } };
      const refused = await deliverKycDecision(signed, { env: env() });
      expect(refused).toEqual({ ok: false, reason: 'http_401' });
      const down = await deliverKycDecision(signed, {
        env: env(),
        fetchImpl: (async () => {
          throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'UND_ERR_CONNECT_TIMEOUT' } });
        }) as typeof fetch,
      });
      expect(down).toEqual({ ok: false, reason: 'UND_ERR_CONNECT_TIMEOUT' });
      expect(warn.mock.calls.map((c) => String(c[0])).join('\n')).toContain('case_x');
    } finally {
      warn.mockRestore();
    }
  });
});

describe('/kyc/start over a verification', () => {
  it('a current verification is not reopened: back to /account, no new case', async () => {
    const s = sub();
    const caseId = await verifiedCase(s);
    const r = await startKyc(s);
    expect(r.status).toBe(303);
    expect(r.headers.get('location')).toMatch(/\/account$/);
    expect((await store.getLatestCaseForUser(s))?.caseId).toBe(caseId);
  });

  it('an expired verification can be renewed: a new case opens', async () => {
    const s = sub();
    const caseId = await verifiedCase(s, Date.now() - 1000);
    await tick();
    const r = await startKyc(s);
    expect(r.status).toBe(303);
    expect(r.headers.get('location')).toContain('session=');
    const latest = await store.getLatestCaseForUser(s);
    expect(latest?.caseId).not.toBe(caseId);
    expect(latest?.status).toBe('pending');
  });
});

describe('the membership gate reads the latest decided case', () => {
  const dedup = { caseBinding: async () => ({ personId: 'person-1', status: 'live' as const }) };

  it('an open case opened after a verification does not hide it', async () => {
    const s = sub();
    const caseId = await verifiedCase(s);
    await store.setAdultCheck(caseId, 'adult', Date.now());
    await tick();
    await store.createCase(s, 'wrapped'); // the stray open case (as on production)
    expect((await store.getLatestCaseForUser(s))?.status).toBe('created');
    const r = await checkKycPerson({ cases: store, dedup }, s, Date.now());
    expect(r).toEqual({ ok: true, personId: 'person-1', expiresAt: expect.any(Number) });
  });

  it('a newer rejection still wins over an older verification', async () => {
    const s = sub();
    const v = await verifiedCase(s);
    await store.setAdultCheck(v, 'adult', Date.now());
    await tick();
    const c = await store.createCase(s, 'wrapped');
    await store.setDecision(c.caseId, { decision: 'rejected', screeningResult: 'clear', retentionUntil: Date.now() + YEAR });
    expect(await checkKycPerson({ cases: store, dedup }, s, Date.now())).toEqual({ ok: false, code: 'kyc_not_verified' });
  });
});

describe('boot re-delivery of missing claims', () => {
  it('writes each missing claim once through the signed webhook; leaves existing claims and closed cases alone', async () => {
    const missing = sub();
    await verifiedCase(missing);
    const shadowed = sub(); // verified, then a stray open case (the owner's shape)
    await verifiedCase(shadowed);
    await tick();
    await store.createCase(shadowed, 'wrapped');
    const revoked = sub(); // has a claim row (revoked): never undone here
    await verifiedCase(revoked);
    claims.set(revoked, { status: 'revoked', vendor_ref: 'inhouse:x' });
    const expired = sub();
    await verifiedCase(expired, Date.now() - 1000);
    const goneAccount = randomUUID(); // a UUID subject whose account no longer exists
    await verifiedCase(goneAccount);

    const deliver = vi.fn((signed: Parameters<typeof deliverKycDecision>[0]) => deliverKycDecision(signed, { env: env() }));
    const deps = { cases: store, claims, userExists: async () => false, webhookSecret: WH, deliver };
    const first = await redeliverMissingVerifiedClaims(deps);
    expect(claims.get(missing)?.status).toBe('verified');
    expect(claims.get(shadowed)?.status).toBe('verified');
    expect(claims.get(revoked)?.status).toBe('revoked');
    expect(claims.get(expired)).toBeUndefined();
    expect(claims.get(goneAccount)).toBeUndefined();
    expect(first.failed).toBe(0);
    expect(first.skippedNoAccount).toBeGreaterThanOrEqual(1);
    const delivered = first.delivered;
    expect(delivered).toBeGreaterThanOrEqual(2);

    const second = await redeliverMissingVerifiedClaims(deps);
    expect(second.delivered).toBe(0);
    expect(second.skippedHasClaim).toBe(first.skippedHasClaim + delivered);
  });

  it('the re-delivered event keeps the stored verification time and the case is not changed', async () => {
    const s = sub();
    const caseId = await verifiedCase(s);
    const before = await store.getCase(caseId);
    const signed = signedVerifiedDecision(before!, WH);
    expect(ih.verifyWebhook({ 'x-citrate-kyc-sig': signed.headers['x-citrate-kyc-sig']! }, signed.body)).toBe(true);
    expect(await deliverKycDecision(signed, { env: env() })).toEqual({ ok: true });
    const after = await store.getCase(caseId);
    expect(after?.verifiedAt).toBe(before?.verifiedAt);
    expect(after?.expiresAt).toBe(before?.expiresAt);
    expect(after?.status).toBe('verified');
    expect(claims.get(s)?.verified_at).toBe(new Date(before!.verifiedAt!).toISOString());
  });

  it('refuses to run without the webhook secret', async () => {
    await expect(
      redeliverMissingVerifiedClaims({ cases: store, claims, userExists: async () => true, webhookSecret: '', deliver: vi.fn() }),
    ).rejects.toThrow(/secret/);
  });
});
