/**
 * GET /kyc/start after a case is decided (lane KYC-REOPEN-064, owner report 2026-12-19: "two
 * subjects were rejected manually and they now can't retry").
 *
 * Cause under test: /kyc/start kept a process-local `account -> caseId` cache. After an admin
 * rejected the case, every later /kyc/start for that member (until the process restarted) minted a
 * capture link for the SAME rejected case, and every capture on it was refused as closed (409).
 *
 * What is guaranteed now, through the real app:
 *   - after a rejection, /kyc/start opens a NEW case that accepts a capture;
 *   - after an admin reopens the rejected case, /kyc/start hands the member that case again and it
 *     accepts a capture;
 *   - while a case is still in capture, /kyc/start keeps handing out the same case.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { newDb } from 'pg-mem';
import { createProvider } from '../src/server.js';
import { setKycProvider } from '../src/kyc-providers/index.js';
import { InhouseKycProvider } from '../src/kyc-providers/inhouse.js';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { KycAuditLog, setKycAuditLog } from '../src/kyc-audit-pg.js';
import { InMemoryHandoffStore } from '../src/handoff-store.js';
import { adjudicateCase, reopenRejectedCase } from '../src/admin-kyc-actions.js';
import { recordEngineDecision } from './helpers/kyc-engine-decided.js';
import { Jar } from './helpers/admin-session.js';

let server: Server;
let baseUrl: string;
let store: KycCaseStore;
let audit: KycAuditLog;
let ih: InhouseKycProvider;
const handoffs = new InMemoryHandoffStore();
let savedVendor: string | undefined;

beforeAll(async () => {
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
  savedVendor = process.env.KYC_PROVIDER;
  process.env.KYC_PROVIDER = 'inhouse';
  const oidc = await createProvider(baseUrl, { googleEnabled: false, handoffStore: handoffs });
  ih = new InhouseKycProvider({ mode: 'sandbox', store, masterKey: randomBytes(32), sessionSecret: 'sess', webhookSecret: 'wh', captureBaseUrl: `${baseUrl}/verify` });
  setKycProvider(ih);
  setKycAuditLog(audit);
  server = createServer(oidc.callback());
  await new Promise<void>((r) => server.listen(port, '127.0.0.1', r));
});
afterAll(async () => {
  setKycProvider(undefined);
  setKycAuditLog(undefined);
  if (savedVendor === undefined) delete process.env.KYC_PROVIDER;
  else process.env.KYC_PROVIDER = savedVendor;
  await new Promise<void>((r) => server.close(() => r()));
});

/** The member presses "Verify identity" (the app's hand-off). Returns the case and a capture call. */
async function startKyc(sub: string): Promise<{ caseId: string; capture: () => Promise<number> }> {
  const jar = new Jar();
  const nonce = await handoffs.issue(sub);
  const r = await fetch(`${baseUrl}/kyc/start?handoff=${nonce}&level=T3`, { redirect: 'manual' });
  expect(r.status).toBe(303);
  jar.absorb(r);
  const token = new URL(r.headers.get('location')!).searchParams.get('session')!;
  const caseId = ih.verifyCaptureToken(token)!.caseId;
  const capture = async () =>
    (
      await fetch(`${baseUrl}/verify/evidence`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', cookie: jar.header() },
        body: JSON.stringify({ session: token, kind: 'document', ciphertext: `sealed-${randomBytes(4).toString('hex')}` }),
      })
    ).status;
  return { caseId, capture };
}

/** The engine sends the case to review and an admin rejects it. */
async function adminReject(caseId: string): Promise<void> {
  await store.setDecision(caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: Date.now() + 864e5 });
  await recordEngineDecision(store, caseId, { faceMatch: 'fail' });
  const r = await adjudicateCase(store, audit, { actor: 'admin-1', caseId, decision: 'rejected', reason: 'no face match', webhookSecret: 'wh', onePerson: { required: false } });
  expect(r.ok).toBe(true);
}

describe('/kyc/start after a decision', () => {
  it('while a case is in capture, /kyc/start keeps handing out that case', async () => {
    const sub = `0xmember-${randomBytes(4).toString('hex')}`;
    const a = await startKyc(sub);
    const b = await startKyc(sub);
    expect(b.caseId).toBe(a.caseId);
    expect(await b.capture()).toBe(200);
  });

  it('after an admin rejection the member can retry: a new case that accepts a capture', async () => {
    const sub = `0xmember-${randomBytes(4).toString('hex')}`;
    const first = await startKyc(sub);
    expect(await first.capture()).toBe(200);
    await adminReject(first.caseId);
    expect(await first.capture()).toBe(409); // the rejected case is closed to capture

    const retry = await startKyc(sub);
    expect(retry.caseId).not.toBe(first.caseId);
    expect((await store.getCase(retry.caseId))?.status).toBe('pending');
    expect(await retry.capture()).toBe(200);
  });

  it('after an admin reopens the rejected case, /kyc/start hands it out again and it accepts a capture', async () => {
    const sub = `0xmember-${randomBytes(4).toString('hex')}`;
    const first = await startKyc(sub);
    expect(await first.capture()).toBe(200);
    await adminReject(first.caseId);
    expect((await reopenRejectedCase(store, audit, { actor: 'admin-2', caseId: first.caseId, reason: 'rejected by mistake, redo capture' })).ok).toBe(true);

    const again = await startKyc(sub);
    expect(again.caseId).toBe(first.caseId);
    expect((await store.getCase(first.caseId))?.status).toBe('pending');
    expect(await again.capture()).toBe(200);
  });
});
