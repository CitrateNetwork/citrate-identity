/**
 * POST /admin/kyc/adjudicate through the real createProvider() app and a real SIWE admin
 * session (the action is unit-tested in kyc-adjudication-person.test.ts; this is the route).
 *
 * What the route guarantees:
 *   - a `verified` approval is refused when the one-person gate is required and unavailable;
 *   - a body that carries `documentReading` is refused unless the reviewer-reading opt-in is
 *     on, and that opt-in is never on in production;
 *   - a malformed `documentReading` is a 400 and nothing is decided;
 *   - an admin cannot decide their own case;
 *   - approving a case that is already verified changes neither `verifiedAt` nor `expiresAt`;
 *   - the console asks for a typed reading only where the server accepts one.
 */
import { getWalletRegistry } from '../src/identity-registry.js';
import { recordEngineDecision } from './helpers/kyc-engine-decided.js';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomBytes } from 'node:crypto';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { privateKeyToAccount } from 'viem/accounts';
import type { Hex } from 'viem';
import { newDb } from 'pg-mem';
import { createProvider } from '../src/server.js';
import { setKycProvider } from '../src/kyc-providers/index.js';
import { InhouseKycProvider } from '../src/kyc-providers/inhouse.js';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { KycAuditLog, setKycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, sealBytes, wrapDek } from '../src/kyc-crypto.js';
import { reviewerReadingEnabled } from '../src/admin-kyc-routes.js';
import { renderAdminKycUI } from '../src/admin-kyc-ui.js';
import { Jar, openConsole, sameOriginJson, siweLogin } from './helpers/admin-session.js';

const admin = privateKeyToAccount(`0x${'d4'.repeat(32)}` as Hex);
let server: Server;
let baseUrl: string;
let store: KycCaseStore;
let audit: KycAuditLog;
const master = randomBytes(32);
const jar = new Jar();
let csrf = '';
const ENV = ['KYC_ADMIN_SUBS', 'KYC_DEDUP_GATE', 'KYC_DEDUP_KEY_REF', 'KYC_REVIEWER_READING', 'KYC_INHOUSE_WEBHOOK_SECRET', 'ISSUER_URL'] as const;
const saved = new Map<string, string | undefined>();

beforeAll(async () => {
  for (const k of ENV) saved.set(k, process.env[k]);
  const pg = newDb().adapters.createPg();
  store = new KycCaseStore(new pg.Pool());
  audit = new KycAuditLog(new pg.Pool());
  await store.ensureSchema();
  await audit.ensureSchema();
  const probe = createServer();
  await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
  const { port } = probe.address() as AddressInfo;
  probe.close();
  baseUrl = `http://127.0.0.1:${port}`;
  const oidc = await createProvider(baseUrl, { googleEnabled: false });
  setKycProvider(new InhouseKycProvider({ mode: 'sandbox', store, masterKey: master, sessionSecret: 's', webhookSecret: 'wh', captureBaseUrl: `${baseUrl}/verify` }));
  setKycAuditLog(audit);
  process.env.KYC_ADMIN_SUBS = admin.address;
  process.env.KYC_INHOUSE_WEBHOOK_SECRET = 'wh';
  process.env.ISSUER_URL = baseUrl; // the decision webhook is delivered to this app
  delete process.env.KYC_DEDUP_GATE;
  delete process.env.KYC_DEDUP_KEY_REF;
  delete process.env.KYC_REVIEWER_READING;
  server = createServer(oidc.callback());
  await new Promise<void>((r) => server.listen(port, '127.0.0.1', r));
  await siweLogin(baseUrl, admin, jar);
  csrf = await openConsole(baseUrl, jar);
});
afterEach(() => {
  delete process.env.KYC_DEDUP_GATE;
  delete process.env.KYC_REVIEWER_READING;
});
afterAll(async () => {
  setKycProvider(undefined);
  setKycAuditLog(undefined);
  for (const k of ENV) {
    const v = saved.get(k);
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  await new Promise<void>((r) => server.close(() => r()));
});

async function pendingCase(sub = `0xMember${randomBytes(4).toString('hex')}`): Promise<string> {
  const dek = newDek();
  const c = await store.createCase(sub, wrapDek(dek, master));
  await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from('DOC'), dek) });
  await store.setDecision(c.caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: Date.now() + 864e5 });
  await recordEngineDecision(store, c.caseId);
  return c.caseId;
}

async function adjudicate(body: Record<string, unknown>): Promise<{ status: number; json: Record<string, unknown> }> {
  const r = await fetch(`${baseUrl}/admin/kyc/adjudicate`, { method: 'POST', headers: sameOriginJson(baseUrl, jar, csrf), body: JSON.stringify(body) });
  return { status: r.status, json: (await r.json()) as Record<string, unknown> };
}
const refusals = async (caseId: string) =>
  (await audit.list({ caseId })).filter((e) => e.action === 'case.adjudicate.refused').map((e) => e.detail?.['error']);

const READING = { name: 'Testa Personne', dob: '1988-08-08', docNumber: 'TT0000001', issuingCountry: 'FRA' };

describe('POST /admin/kyc/adjudicate (route)', () => {
  it('refuses a verified approval when the one-person gate is required and unavailable (fail closed)', async () => {
    const caseId = await pendingCase();
    const r = await adjudicate({ caseId, decision: 'verified', reason: 'x' });
    expect(r.status).toBe(400);
    expect(r.json).toEqual({ ok: false, error: 'one_person_gate_unavailable' });
    expect((await store.getCase(caseId))?.status).toBe('pending');
    expect(await refusals(caseId)).toEqual(['one_person_gate_unavailable']);
  });

  it('refuses a body that carries documentReading: the reviewer-reading path is off by default', async () => {
    const caseId = await pendingCase();
    const r = await adjudicate({ caseId, decision: 'verified', reason: 'x', documentReading: READING });
    expect(r.status).toBe(400);
    expect(r.json).toEqual({ ok: false, error: 'reviewer_reading_disabled' });
    expect((await store.getCase(caseId))?.status).toBe('pending');
    expect(await refusals(caseId)).toEqual(['reviewer_reading_disabled']);
    // Nothing of the reading reaches the audit log or the response.
    expect(JSON.stringify(await audit.list({ caseId }))).not.toMatch(/Testa|1988|TT0000001/);
    expect(JSON.stringify(r.json)).not.toMatch(/Testa|1988|TT0000001/);
  });

  it('the opt-in is never on in production, whatever the setting says', () => {
    expect(reviewerReadingEnabled({})).toBe(false);
    expect(reviewerReadingEnabled({ KYC_REVIEWER_READING: 'on', NODE_ENV: 'test' })).toBe(true);
    // An environment that does not name itself as test or development is production.
    expect(reviewerReadingEnabled({ KYC_REVIEWER_READING: 'on' })).toBe(false);
    expect(reviewerReadingEnabled({ KYC_REVIEWER_READING: 'on', NODE_ENV: 'production' })).toBe(false);
    expect(reviewerReadingEnabled({ KYC_REVIEWER_READING: 'on', NODE_ENV: 'test', CITRATE_ENV: 'production' })).toBe(false);
    expect(reviewerReadingEnabled({ KYC_REVIEWER_READING: 'true', NODE_ENV: 'test' })).toBe(false); // malformed: off
  });

  it('with the opt-in on (outside production) the reading passes that check and the gate still decides', async () => {
    process.env.KYC_REVIEWER_READING = 'on';
    const caseId = await pendingCase();
    const r = await adjudicate({ caseId, decision: 'verified', reason: 'x', documentReading: READING });
    expect(r.json).toEqual({ ok: false, error: 'one_person_gate_unavailable' });
    expect((await store.getCase(caseId))?.status).toBe('pending');
  });

  it('a malformed documentReading is a 400 and nothing is decided or recorded', async () => {
    const caseId = await pendingCase();
    for (const documentReading of [
      { name: 'Testa Personne', dob: '1988-08-08' }, // no document number, no issuing state
      { ...READING, dob: '1988-08-08Tanything' },
      { ...READING, dob: '1066-10-14' },
      'Testa Personne',
    ]) {
      const r = await adjudicate({ caseId, decision: 'verified', reason: 'x', documentReading });
      expect(r.status).toBe(400);
      expect(r.json).toEqual({ ok: false, error: 'invalid_document_reading' });
    }
    expect((await store.getCase(caseId))?.status).toBe('pending');
    expect(await audit.list({ caseId })).toEqual([]);
  });

  it('an admin cannot decide a case of an account their sign-in wallet is linked to', async () => {
    process.env.KYC_DEDUP_GATE = 'off';
    const account = '5b0c2f6e-1111-4222-8333-444455556666';
    await getWalletRegistry().link(account, admin.address);
    try {
      const caseId = await pendingCase(account);
      for (const decision of ['verified', 'rejected']) {
        const r = await adjudicate({ caseId, decision, reason: 'x' });
        expect(r.status).toBe(400);
        expect(r.json).toEqual({ ok: false, error: 'self_adjudication_refused' });
      }
      expect((await store.getCase(caseId))?.status).toBe('pending');
    } finally {
      await getWalletRegistry().unlink(account, admin.address);
    }
  });

  it('an admin cannot decide their own case', async () => {
    process.env.KYC_DEDUP_GATE = 'off';
    const caseId = await pendingCase(admin.address.toLowerCase());
    for (const decision of ['verified', 'rejected']) {
      const r = await adjudicate({ caseId, decision, reason: 'x' });
      expect(r.status).toBe(400);
      expect(r.json).toEqual({ ok: false, error: 'self_adjudication_refused' });
    }
    expect((await store.getCase(caseId))?.status).toBe('pending');
    expect(await refusals(caseId)).toEqual(['self_adjudication_refused', 'self_adjudication_refused']);
  });

  it('approving a verified case again moves neither verifiedAt nor expiresAt', async () => {
    process.env.KYC_DEDUP_GATE = 'off'; // the explicit non-production opt-out: this test is about the dates
    const caseId = await pendingCase();
    const first = await adjudicate({ caseId, decision: 'verified', reason: 'x' });
    expect(first.status).toBe(200);
    expect(first.json['alreadyVerified']).toBeUndefined();
    const c1 = (await store.getCase(caseId))!;
    expect(c1.status).toBe('verified');
    await new Promise((r) => setTimeout(r, 25));
    const second = await adjudicate({ caseId, decision: 'verified', reason: 'again' });
    expect(second.status).toBe(200);
    expect(second.json['alreadyVerified']).toBe(true);
    const c2 = (await store.getCase(caseId))!;
    expect(c2.verifiedAt).toBe(c1.verifiedAt);
    expect(c2.expiresAt).toBe(c1.expiresAt);
  });

  it('the console asks for a typed reading only where the server accepts one, and explains the re-verify refusal', async () => {
    const html = await (await fetch(`${baseUrl}/admin/kyc`, { headers: { cookie: jar.header(), accept: 'text/html', 'sec-fetch-site': 'none' } })).text();
    expect(html).toContain('const REVIEWER_READING = false;');
    expect(html).toContain('document_unreadable_reverify_required');
    expect(html).toContain('The member must verify again with a readable document');
    expect(renderAdminKycUI('tok', { reviewerReading: true })).toContain('const REVIEWER_READING = true;');
    expect(renderAdminKycUI('tok')).toContain('const REVIEWER_READING = false;');
  });
});
