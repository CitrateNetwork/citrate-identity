/**
 * POST /admin/kyc/move-person through the real createProvider() app and a real SIWE admin
 * session (the action is unit-tested in kyc-move-person.test.ts; this is the route).
 *
 * What the route guarantees:
 *   - it sits behind the admin session, the CSRF guard (pba-l3a-001-admin-csrf.test.ts) and the
 *     super-admin allowlist KYC_SUPER_ADMIN_SUBS; an unset list refuses every admin;
 *   - a body without fromSub, toCaseId and reason is a 400 and nothing is changed;
 *   - the console shows the move only to a super admin.
 */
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
import { Jar, openConsole, sameOriginJson, siweLogin } from './helpers/admin-session.js';

const admin = privateKeyToAccount(`0x${'e5'.repeat(32)}` as Hex);
let server: Server;
let baseUrl: string;
let store: KycCaseStore;
let audit: KycAuditLog;
const master = randomBytes(32);
const jar = new Jar();
let csrf = '';
const ENV = ['KYC_ADMIN_SUBS', 'KYC_SUPER_ADMIN_SUBS', 'KYC_SUPER_ADMIN_SELF_MOVE', 'KYC_DEDUP_GATE', 'KYC_DEDUP_KEY_REF', 'KYC_INHOUSE_WEBHOOK_SECRET', 'ISSUER_URL'] as const;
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
  process.env.ISSUER_URL = baseUrl;
  delete process.env.KYC_SUPER_ADMIN_SUBS;
  delete process.env.KYC_SUPER_ADMIN_SELF_MOVE;
  delete process.env.KYC_DEDUP_GATE;
  delete process.env.KYC_DEDUP_KEY_REF;
  server = createServer(oidc.callback());
  await new Promise<void>((r) => server.listen(port, '127.0.0.1', r));
  await siweLogin(baseUrl, admin, jar);
  csrf = await openConsole(baseUrl, jar);
});
afterEach(() => {
  delete process.env.KYC_SUPER_ADMIN_SUBS;
  delete process.env.KYC_SUPER_ADMIN_SELF_MOVE;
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

async function movePerson(body: Record<string, unknown>): Promise<{ status: number; json: Record<string, unknown> }> {
  const r = await fetch(`${baseUrl}/admin/kyc/move-person`, { method: 'POST', headers: sameOriginJson(baseUrl, jar, csrf), body: JSON.stringify(body) });
  return { status: r.status, json: (await r.json()) as Record<string, unknown> };
}

const REASON = 'member lost access to the old account';

describe('POST /admin/kyc/move-person (route)', () => {
  it('refuses every admin while KYC_SUPER_ADMIN_SUBS is unset (fail closed)', async () => {
    const caseId = await pendingCase();
    const r = await movePerson({ fromSub: '0xOld', toCaseId: caseId, reason: REASON });
    expect(r.status).toBe(403);
    expect(r.json).toMatchObject({ ok: false, error: 'super_admin_required' });
    expect((await store.getCase(caseId))?.status).toBe('pending');
  });

  it('refuses a KYC admin who is not a super admin', async () => {
    process.env.KYC_SUPER_ADMIN_SUBS = '0xSomeoneElse';
    const caseId = await pendingCase();
    const r = await movePerson({ fromSub: '0xOld', toCaseId: caseId, reason: REASON });
    expect(r.status).toBe(403);
    expect(r.json).toMatchObject({ ok: false, error: 'super_admin_required' });
    expect((await store.getCase(caseId))?.status).toBe('pending');
  });

  it('a super admin with an incomplete body gets a 400 and nothing changes', async () => {
    process.env.KYC_SUPER_ADMIN_SUBS = admin.address;
    const caseId = await pendingCase();
    for (const body of [{ toCaseId: caseId, reason: REASON }, { fromSub: '0xOld', reason: REASON }, { fromSub: '0xOld', toCaseId: caseId }]) {
      const r = await movePerson(body);
      expect(r.status).toBe(400);
      expect(r.json).toMatchObject({ ok: false, error: 'fromSub_toCaseId_reason_required' });
    }
    expect((await store.getCase(caseId))?.status).toBe('pending');
  });

  it('a super admin reaches the action: an old account with no verification is refused by code', async () => {
    process.env.KYC_SUPER_ADMIN_SUBS = admin.address;
    const caseId = await pendingCase();
    const r = await movePerson({ fromSub: '0xNeverVerified', toCaseId: caseId, reason: REASON });
    expect(r.status).toBe(400);
    expect(r.json).toEqual({ ok: false, error: 'from_not_verified' });
    expect((await audit.list({ caseId })).some((e) => e.action === 'kyc.person.move.refused')).toBe(true);
  });

  it('an unknown target case is a 404', async () => {
    process.env.KYC_SUPER_ADMIN_SUBS = admin.address;
    const r = await movePerson({ fromSub: '0xOld', toCaseId: 'case_missing', reason: REASON });
    expect(r.status).toBe(404);
    expect(r.json).toEqual({ ok: false, error: 'case_not_found' });
  });

  it('confirm-revoke: super admins only, a case is required, a case with no move on record is refused', async () => {
    const post = async (body: Record<string, unknown>) => {
      const r = await fetch(`${baseUrl}/admin/kyc/move-person/confirm-revoke`, { method: 'POST', headers: sameOriginJson(baseUrl, jar, csrf), body: JSON.stringify(body) });
      return { status: r.status, json: (await r.json()) as Record<string, unknown> };
    };
    const caseId = await pendingCase();
    expect(await post({ toCaseId: caseId })).toEqual({ status: 403, json: { ok: false, error: 'super_admin_required' } });
    process.env.KYC_SUPER_ADMIN_SUBS = admin.address;
    expect(await post({})).toEqual({ status: 400, json: { ok: false, error: 'toCaseId_required' } });
    expect(await post({ toCaseId: caseId })).toEqual({ status: 400, json: { ok: false, error: 'no_move_on_record' } });
  });

  it('reset-person: super admins only (403 while unset or not listed), an identifier is required', async () => {
    const post = async (body: Record<string, unknown>) => {
      const r = await fetch(`${baseUrl}/admin/kyc/reset-person`, { method: 'POST', headers: sameOriginJson(baseUrl, jar, csrf), body: JSON.stringify(body) });
      return { status: r.status, json: (await r.json()) as Record<string, unknown> };
    };
    const caseId = await pendingCase();
    expect(await post({ identifier: caseId, reason: REASON })).toEqual({ status: 403, json: { ok: false, error: 'super_admin_required' } });
    process.env.KYC_SUPER_ADMIN_SUBS = '0xSomeoneElse';
    expect(await post({ identifier: caseId, reason: REASON })).toEqual({ status: 403, json: { ok: false, error: 'super_admin_required' } });
    process.env.KYC_SUPER_ADMIN_SUBS = admin.address;
    expect(await post({ reason: REASON })).toEqual({ status: 400, json: { ok: false, error: 'identifier_reason_required' } });
    expect(await post({ identifier: 'case_missing', preview: true })).toEqual({ status: 404, json: { ok: false, error: 'identifier_not_found' } });
    expect((await store.getCase(caseId))?.status).toBe('pending');
  });

  it('the console shows the move to a super admin only', async () => {
    const page = async () => (await fetch(`${baseUrl}/admin/kyc`, { headers: { cookie: jar.header(), accept: 'text/html' } })).text();
    expect(await page()).toContain('const SUPER_ADMIN = false;');
    process.env.KYC_SUPER_ADMIN_SUBS = admin.address;
    expect(await page()).toContain('const SUPER_ADMIN = true;');
  });
});
