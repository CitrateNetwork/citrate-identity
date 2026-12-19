/**
 * Admin "Reopen case" (lane KYC-REOPEN-064, owner report 2026-12-19): a case an admin rejected by
 * mistake goes back to capture so the member can do the ID capture again. Never an approval.
 *
 * Unit (pg-mem, the action in admin-kyc-actions.ts) and route (POST /admin/kyc/reopen through the
 * real createProvider() app and a real SIWE admin session).
 *
 * What is guaranteed:
 *   - an admin-rejected case goes back to `created` with no decision, no decision record and no
 *     adult result; the capture accepts a new photo again;
 *   - a reopened case is NOT approvable until the engine decides a new capture (no bypass of the
 *     face-match gate);
 *   - the engine's automatic rejection, a screening hit, a legal hold, a superseded case, a case
 *     that is not rejected and the admin's own case are refused, and nothing changes;
 *   - a written reason is required;
 *   - the audit row names who, when, the reason and the prior state; the rejection row stays and
 *     the hash chain still verifies;
 *   - a second rejection of a rejected case writes nothing (double click);
 *   - the console shows Reopen next to rejected cases.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { privateKeyToAccount } from 'viem/accounts';
import type { Hex } from 'viem';
import { newDb } from 'pg-mem';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { KycAuditLog, setKycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, sealBytes, wrapDek } from '../src/kyc-crypto.js';
import { adjudicateCase, reopenRejectedCase } from '../src/admin-kyc-actions.js';
import { storeCapture } from '../src/kyc-capture.js';
import { InhouseKycProvider } from '../src/kyc-providers/inhouse.js';
import { setKycProvider } from '../src/kyc-providers/index.js';
import { createProvider } from '../src/server.js';
import { renderAdminKycUI } from '../src/admin-kyc-ui.js';
import { getWalletRegistry } from '../src/identity-registry.js';
import { recordEngineDecision } from './helpers/kyc-engine-decided.js';
import { Jar, openConsole, sameOriginJson, siweLogin } from './helpers/admin-session.js';

const NO_GATE = { required: false } as const;
const REASON = 'rejected by mistake, member to redo capture';

describe('reopenRejectedCase (action)', () => {
  const master = randomBytes(32);
  let store: KycCaseStore;
  let audit: KycAuditLog;

  beforeEach(async () => {
    const pg = newDb().adapters.createPg();
    store = new KycCaseStore(new pg.Pool());
    audit = new KycAuditLog(new pg.Pool());
    await store.ensureSchema();
    await audit.ensureSchema();
  });

  /** A case the engine sent to review with a FAILED face match (the owner's case on 12-19). */
  async function reviewCase(sub = `sub-${randomBytes(4).toString('hex')}`, screeningResult = 'clear') {
    const dek = newDek();
    const c = await store.createCase(sub, wrapDek(dek, master));
    await store.setStatus(c.caseId, 'pending');
    await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from('DOC'), dek) });
    await store.setAdultCheck(c.caseId, 'unknown', Date.now());
    await store.setDecision(c.caseId, { decision: 'needs-review', screeningResult, retentionUntil: Date.now() + 864e5 });
    await recordEngineDecision(store, c.caseId, { faceMatch: 'fail' });
    return { caseId: c.caseId, sub };
  }

  async function adminRejected(sub?: string, screeningResult?: string) {
    const r = await reviewCase(sub, screeningResult);
    const rej = await adjudicateCase(store, audit, { actor: 'admin-1', caseId: r.caseId, decision: 'rejected', reason: 'no face match', webhookSecret: 'wh', onePerson: NO_GATE });
    expect(rej.ok).toBe(true);
    return r;
  }

  const actions = async (caseId: string) => (await audit.list({ caseId, limit: 1000 })).map((r) => r.action).reverse();

  it('reopens an admin-rejected case to capture, with an audit row naming who, why and the prior state', async () => {
    const { caseId } = await adminRejected();
    const before = (await store.getCase(caseId))!;
    expect(before.status).toBe('rejected');

    const r = await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId, reason: `  ${REASON}  ` });
    expect(r).toEqual({ ok: true, caseId, status: 'created' });

    const c = (await store.getCase(caseId))!;
    expect(c.status).toBe('created');
    expect(c.decision).toBeUndefined();
    expect(c.decisionAt).toBeUndefined();
    expect(c.screeningResult).toBeUndefined();
    expect(c.verifiedAt).toBeUndefined();
    expect(c.expiresAt).toBeUndefined();
    expect(await store.getDecisionEvidence(caseId)).toBeNull();
    expect(await store.getAdultCheck(caseId)).toBeNull();

    const rows = await audit.list({ caseId, limit: 1000 });
    const reopen = rows.find((x) => x.action === 'case.reopen')!;
    const rejection = rows.find((x) => x.action === 'case.adjudicate')!;
    expect(reopen.actor).toBe('admin-2');
    expect(reopen.at).toBeGreaterThanOrEqual(rejection.at);
    expect(reopen.detail).toEqual({
      reason: REASON,
      priorStatus: 'rejected',
      priorDecision: 'rejected',
      priorScreeningResult: 'clear',
      priorDecisionAt: before.decisionAt,
      rejectedBy: 'admin-1',
      rejectionAuditId: rejection.auditId,
      newStatus: 'created',
    });
    // Append-only: the rejection stays on record and the chain still verifies.
    expect(await actions(caseId)).toEqual(['case.adjudicate', 'case.reopen']);
    expect((await audit.verifyChain()).ok).toBe(true);
  });

  it('a rejected case refuses a new capture; once reopened it accepts one', async () => {
    const { caseId, sub } = await adminRejected();
    const unit = { store, audit, caseId, actor: sub };
    expect(await storeCapture(unit, { kind: 'document', ciphertext: 'sealed-1' })).toEqual({ ok: false, error: 'case_closed' });
    await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId, reason: REASON });
    const r = await storeCapture(unit, { kind: 'document', ciphertext: 'sealed-2' });
    expect(r.ok).toBe(true);
  });

  it('is never an approval: a reopened case is refused for approval until the engine decides a new capture', async () => {
    const { caseId } = await adminRejected();
    await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId, reason: REASON });
    const a = await adjudicateCase(store, audit, { actor: 'admin-2', caseId, decision: 'verified', reason: 'x', webhookSecret: 'wh', onePerson: NO_GATE });
    expect(a).toEqual({ ok: false, error: 'engine_decision_required' });
    expect((await store.getCase(caseId))?.status).toBe('created');
    // The engine decides again with a failed face match: still refused, as before the reopen.
    await store.setDecision(caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: Date.now() + 864e5 });
    await recordEngineDecision(store, caseId, { faceMatch: 'fail' });
    const b = await adjudicateCase(store, audit, { actor: 'admin-2', caseId, decision: 'verified', reason: 'x', webhookSecret: 'wh', onePerson: NO_GATE });
    expect(b).toEqual({ ok: false, error: 'face_match_required' });
  });

  it("refuses the engine's automatic rejection (no admin row): nothing changes", async () => {
    const dek = newDek();
    const c = await store.createCase('sub-auto', wrapDek(dek, master));
    await store.setDecision(c.caseId, { decision: 'rejected', screeningResult: 'clear', retentionUntil: Date.now() + 864e5 });
    const r = await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId: c.caseId, reason: REASON });
    expect(r).toEqual({ ok: false, error: 'not_a_manual_rejection' });
    expect((await store.getCase(c.caseId))?.status).toBe('rejected');
    expect(await actions(c.caseId)).toEqual(['case.reopen.refused']);
  });

  it('refuses a case with a screening hit, even when an admin rejected it', async () => {
    const { caseId } = await adminRejected(undefined, 'hit');
    const r = await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId, reason: REASON });
    expect(r).toEqual({ ok: false, error: 'screening_hit_not_reopenable' });
    expect((await store.getCase(caseId))?.status).toBe('rejected');
  });

  it('refuses an engine rejection that came after an earlier reopen', async () => {
    const { caseId } = await adminRejected();
    await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId, reason: REASON });
    // The engine rejects the new capture (its only automatic rejection is a sanctions hit; the
    // screening result is left clear here so only the audit rule is under test).
    await store.setDecision(caseId, { decision: 'rejected', screeningResult: 'clear', retentionUntil: Date.now() + 864e5 });
    const r = await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId, reason: REASON });
    expect(r).toEqual({ ok: false, error: 'not_a_manual_rejection' });
    expect((await store.getCase(caseId))?.status).toBe('rejected');
  });

  it('reopens again after a second admin rejection', async () => {
    const { caseId } = await adminRejected();
    await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId, reason: REASON });
    await store.setDecision(caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: Date.now() + 864e5 });
    await recordEngineDecision(store, caseId, { faceMatch: 'fail' });
    expect((await adjudicateCase(store, audit, { actor: 'admin-1', caseId, decision: 'rejected', reason: 'again', webhookSecret: 'wh', onePerson: NO_GATE })).ok).toBe(true);
    expect((await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId, reason: REASON })).ok).toBe(true);
    expect(await actions(caseId)).toEqual(['case.adjudicate', 'case.reopen', 'case.adjudicate', 'case.reopen']);
  });

  it('refuses a case that is not rejected', async () => {
    const { caseId } = await reviewCase();
    const r = await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId, reason: REASON });
    expect(r).toEqual({ ok: false, error: 'case_not_rejected' });
    expect((await store.getCase(caseId))?.status).toBe('pending');
  });

  it('refuses a rejected case the member has since replaced with a newer case', async () => {
    const { caseId, sub } = await adminRejected();
    await new Promise((r) => setTimeout(r, 5));
    await store.createCase(sub, wrapDek(newDek(), master));
    const r = await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId, reason: REASON });
    expect(r).toEqual({ ok: false, error: 'case_superseded' });
    expect((await store.getCase(caseId))?.status).toBe('rejected');
  });

  it('refuses a case under a legal hold', async () => {
    const { caseId } = await adminRejected();
    await store.setLegalHold(caseId, true);
    const r = await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId, reason: REASON });
    expect(r).toEqual({ ok: false, error: 'case_legal_hold' });
    expect((await store.getCase(caseId))?.status).toBe('rejected');
  });

  it('requires a written reason: nothing changes without one', async () => {
    const { caseId } = await adminRejected();
    for (const reason of ['', '   ', 'too short', 'x'.repeat(1001)]) {
      const r = await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId, reason });
      expect(r).toEqual({ ok: false, error: 'reason_required' });
    }
    expect((await store.getCase(caseId))?.status).toBe('rejected');
  });

  it('an admin cannot reopen their own case', async () => {
    const { caseId } = await adminRejected('admin-self');
    const r = await reopenRejectedCase(store, audit, { actor: 'admin-self', caseId, reason: REASON });
    expect(r).toEqual({ ok: false, error: 'self_reopen_refused' });
    expect((await store.getCase(caseId))?.status).toBe('rejected');
  });

  it('an unknown case is not found and nothing is recorded', async () => {
    const r = await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId: 'case_nope', reason: REASON });
    expect(r).toEqual({ ok: false, error: 'case_not_found' });
    expect(await audit.list({ caseId: 'case_nope' })).toEqual([]);
  });

  it('a second rejection of a rejected case writes nothing (double click)', async () => {
    const { caseId } = await adminRejected();
    const decidedAt = (await store.getCase(caseId))!.decisionAt;
    await new Promise((r) => setTimeout(r, 5));
    const again = await adjudicateCase(store, audit, { actor: 'admin-1', caseId, decision: 'rejected', reason: 'again', webhookSecret: 'wh', onePerson: NO_GATE });
    expect(again).toEqual({ ok: false, error: 'case_already_rejected' });
    expect((await store.getCase(caseId))!.decisionAt).toBe(decidedAt);
    expect(await actions(caseId)).toEqual(['case.adjudicate', 'case.adjudicate.refused']);
  });

  it('after a reopen the in-house provider hands the member the same case, back in capture', async () => {
    const { caseId, sub } = await adminRejected();
    await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId, reason: REASON });
    const p = new InhouseKycProvider({ mode: 'sandbox', store, masterKey: master, sessionSecret: 's', webhookSecret: 'wh', captureBaseUrl: 'https://x/verify' });
    const { applicantId } = await p.createApplicant({ externalUserId: sub, levelHint: 'basic-individual' });
    expect(applicantId).toBe(caseId);
    await p.mintClientSession({ applicantId, externalUserId: sub, ttlSec: 600 });
    expect((await store.getCase(caseId))?.status).toBe('pending');
  });
});

// ── route ────────────────────────────────────────────────────────────────────

describe('POST /admin/kyc/reopen (route)', () => {
  const admin = privateKeyToAccount(`0x${'e5'.repeat(32)}` as Hex);
  const master = randomBytes(32);
  const jar = new Jar();
  let server: Server;
  let baseUrl: string;
  let store: KycCaseStore;
  let audit: KycAuditLog;
  let csrf = '';
  const ENV = ['KYC_ADMIN_SUBS', 'KYC_INHOUSE_WEBHOOK_SECRET', 'ISSUER_URL'] as const;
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
    server = createServer(oidc.callback());
    await new Promise<void>((r) => server.listen(port, '127.0.0.1', r));
    await siweLogin(baseUrl, admin, jar);
    csrf = await openConsole(baseUrl, jar);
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

  async function rejectedCase(sub = `0xMember${randomBytes(4).toString('hex')}`): Promise<string> {
    const dek = newDek();
    const c = await store.createCase(sub, wrapDek(dek, master));
    await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from('DOC'), dek) });
    await store.setDecision(c.caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: Date.now() + 864e5 });
    await recordEngineDecision(store, c.caseId, { faceMatch: 'fail' });
    const r = await fetch(`${baseUrl}/admin/kyc/adjudicate`, { method: 'POST', headers: sameOriginJson(baseUrl, jar, csrf), body: JSON.stringify({ caseId: c.caseId, decision: 'rejected', reason: 'no face match' }) });
    expect(r.status).toBe(200);
    return c.caseId;
  }
  const reopen = async (body: Record<string, unknown>, headers = sameOriginJson(baseUrl, jar, csrf)) => {
    const r = await fetch(`${baseUrl}/admin/kyc/reopen`, { method: 'POST', headers, body: JSON.stringify(body) });
    return { status: r.status, json: (await r.json()) as Record<string, unknown> };
  };

  it('reopens an admin-rejected case; the audit row is the signed-in admin', async () => {
    const caseId = await rejectedCase();
    const r = await reopen({ caseId, reason: REASON });
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ ok: true, caseId, status: 'created' });
    expect((await store.getCase(caseId))?.status).toBe('created');
    const row = (await audit.list({ caseId })).find((x) => x.action === 'case.reopen')!;
    expect(row.actor).toBe(admin.address);
    expect(row.detail?.['reason']).toBe(REASON);
    expect(row.detail?.['rejectedBy']).toBe(admin.address);
  });

  it('without the console CSRF token nothing is reopened', async () => {
    const caseId = await rejectedCase();
    const h = sameOriginJson(baseUrl, jar, csrf);
    delete (h as Record<string, string>)['x-csrf-token'];
    const r = await reopen({ caseId, reason: REASON }, h);
    expect(r.status).toBe(403);
    expect((await store.getCase(caseId))?.status).toBe('rejected');
  });

  it('a non-admin session is refused', async () => {
    const caseId = await rejectedCase();
    const other = new Jar();
    await siweLogin(baseUrl, privateKeyToAccount(`0x${'e6'.repeat(32)}` as Hex), other);
    const r = await fetch(`${baseUrl}/admin/kyc/reopen`, { method: 'POST', headers: sameOriginJson(baseUrl, other, csrf), body: JSON.stringify({ caseId, reason: REASON }) });
    expect(r.status).toBe(403);
    expect((await store.getCase(caseId))?.status).toBe('rejected');
  });

  it('a missing reason or caseId is a 400 and nothing changes; an unknown case is a 404', async () => {
    const caseId = await rejectedCase();
    expect((await reopen({ caseId })).json).toEqual({ ok: false, error: 'reason_required' });
    expect((await reopen({ reason: REASON })).status).toBe(400);
    expect((await reopen({ caseId: 'case_missing', reason: REASON })).status).toBe(404);
    expect((await store.getCase(caseId))?.status).toBe('rejected');
  });

  it('an admin cannot reopen a case of an account their sign-in wallet is linked to', async () => {
    const account = '7c1d3a9e-2222-4333-8444-555566667777';
    await getWalletRegistry().link(account, admin.address);
    try {
      // Rejected by another admin (the action directly: this admin cannot decide it either).
      const dek = newDek();
      const c = await store.createCase(account, wrapDek(dek, master));
      await store.setDecision(c.caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: Date.now() + 864e5 });
      await recordEngineDecision(store, c.caseId);
      await adjudicateCase(store, audit, { actor: 'other-admin', caseId: c.caseId, decision: 'rejected', reason: 'x', webhookSecret: 'wh', onePerson: NO_GATE });
      const r = await reopen({ caseId: c.caseId, reason: REASON });
      expect(r.json).toEqual({ ok: false, error: 'self_reopen_refused' });
      expect((await store.getCase(c.caseId))?.status).toBe('rejected');
    } finally {
      await getWalletRegistry().unlink(account, admin.address);
    }
  });

  it('the console offers Reopen next to rejected cases and explains each refusal', async () => {
    const html = await (await fetch(`${baseUrl}/admin/kyc`, { headers: { cookie: jar.header(), accept: 'text/html', 'sec-fetch-site': 'none' } })).text();
    expect(html).toContain("/admin/kyc/reopen");
    expect(html).toContain('data-reopen=');
    expect(html).toContain("c.status === 'rejected'");
    expect(html).toContain('This does NOT approve the case');
    for (const code of ['not_a_manual_rejection', 'screening_hit_not_reopenable', 'case_superseded', 'self_reopen_refused', 'reason_required', 'case_already_rejected']) {
      expect(renderAdminKycUI('tok')).toContain(code);
    }
  });
});
