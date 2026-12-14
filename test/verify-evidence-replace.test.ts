/**
 * KYC capture retake, server side: a second upload for the same capture step replaces the
 * first. The earlier ciphertext is destroyed at once (no orphaned ID photo or face image),
 * the row stays as the record that it existed, and the audit chain says what happened.
 *
 * Data source: the client-sealed envelope in the POST /verify/evidence body.
 * Storage: Postgres `kyc_evidence` (one row per upload; `ciphertext` NULL + `destroyed_at`
 * once replaced) and `kyc_audit` (action `evidence.supersede`). Here both run on pg-mem.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import { createProvider } from '../src/server.js';
import { setKycProvider } from '../src/kyc-providers/index.js';
import { InhouseKycProvider } from '../src/kyc-providers/inhouse.js';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { getKycAuditLog, KycAuditLog, setKycAuditLog } from '../src/kyc-audit-pg.js';
import { openField, sealField } from '../src/kyc-crypto.js';

let server: Server;
let baseUrl: string;
let provider: InhouseKycProvider;
let store: KycCaseStore;
let audit: KycAuditLog;
let priorAudit: KycAuditLog | undefined;

beforeAll(async () => {
  const db = newDb();
  const pg = db.adapters.createPg();
  const pool = new pg.Pool();
  store = new KycCaseStore(pool);
  await store.ensureSchema();
  audit = new KycAuditLog(pool);
  await audit.ensureSchema();
  provider = new InhouseKycProvider({
    mode: 'sandbox',
    store,
    masterKey: randomBytes(32),
    sessionSecret: 'sess',
    webhookSecret: 'wh',
    captureBaseUrl: 'https://auth.citrate.ai/verify',
  });

  const probe = createServer();
  await new Promise<void>((res) => probe.listen(0, '127.0.0.1', res));
  const { port } = probe.address() as AddressInfo;
  probe.close();
  baseUrl = `http://127.0.0.1:${port}`;
  const oidc = await createProvider(baseUrl, { googleEnabled: false });
  setKycProvider(provider);
  priorAudit = getKycAuditLog();
  setKycAuditLog(audit);
  server = createServer(oidc.callback());
  await new Promise<void>((res) => server.listen(port, '127.0.0.1', res));
});
afterAll(async () => {
  setKycProvider(undefined);
  setKycAuditLog(priorAudit);
  await new Promise<void>((res, rej) => server.close((e) => (e ? rej(e) : res())));
});

const BIND = 'retake-browser-binding-secret';
const BROWSER = { cookie: `_kyc_capture=${BIND}` };

async function newSession(sub: string): Promise<{ caseId: string; token: string; dek: Buffer }> {
  const { applicantId } = await provider.createApplicant({ externalUserId: sub, levelHint: 'basic-individual' });
  const s = await provider.mintClientSession({ applicantId, externalUserId: sub, ttlSec: 600, browserBinding: BIND });
  const dek = (await provider.getCaseDek(applicantId))!;
  return { caseId: applicantId, token: s.token, dek };
}
const post = (path: string, body: unknown) =>
  fetch(`${baseUrl}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', ...BROWSER }, body: JSON.stringify(body), redirect: 'manual' });
const upload = (token: string, kind: string, plain: string, dek: Buffer) =>
  post('/verify/evidence', { session: token, kind, ciphertext: sealField(plain, dek) });

describe('/verify/evidence replaces an earlier capture of the same step', () => {
  it('a second document destroys the first; the only readable document is the new one', async () => {
    const { caseId, token, dek } = await newSession('sub-replace-doc');
    expect((await upload(token, 'document', 'DOC-BLURRY', dek)).status).toBe(200);
    expect((await upload(token, 'document', 'DOC-SHARP', dek)).status).toBe(200);

    const docs = (await store.listEvidence(caseId)).filter((e) => e.kind === 'document');
    expect(docs).toHaveLength(2); // the first row stays as the record that it existed
    const live = docs.filter((e) => e.ciphertext !== undefined);
    expect(live).toHaveLength(1);
    expect(openField(live[0]!.ciphertext!, dek)).toBe('DOC-SHARP');
    const gone = docs.find((e) => e.ciphertext === undefined)!;
    expect(gone.destroyedAt).toBeDefined();

    // The engine reads the first document that still has ciphertext (kyc-engine.ts): it
    // must be the retake, never the replaced photo.
    const engineSees = (await store.listEvidence(caseId)).find((e) => e.kind === 'document' && e.ciphertext);
    expect(openField(engineSees!.ciphertext!, dek)).toBe('DOC-SHARP');
  });

  it('a second face capture destroys the first biometric at once, across liveness and selfie', async () => {
    const { caseId, token, dek } = await newSession('sub-replace-face');
    expect((await upload(token, 'liveness', 'FACE-1', dek)).status).toBe(200);
    expect((await upload(token, 'selfie', 'FACE-2', dek)).status).toBe(200);
    expect((await upload(token, 'liveness', 'FACE-3', dek)).status).toBe(200);

    const faces = (await store.listEvidence(caseId)).filter((e) => e.kind === 'liveness' || e.kind === 'selfie');
    expect(faces).toHaveLength(3);
    const live = faces.filter((e) => e.ciphertext !== undefined);
    expect(live).toHaveLength(1);
    expect(openField(live[0]!.ciphertext!, dek)).toBe('FACE-3');
    expect(live[0]!.tier).toBe(2);
    expect(live[0]!.destroyAfter).toBeDefined(); // the 24 h backstop still applies to the kept one
    for (const f of faces.filter((e) => e.ciphertext === undefined)) expect(f.destroyedAt).toBeDefined();
  });

  it('replacing one step leaves the other steps and the consent record alone', async () => {
    const { caseId, token, dek } = await newSession('sub-replace-scope');
    await post('/verify/consent', { session: token, consent: { bipa: true, terms: true }, identityCt: sealField('{}', dek) });
    await upload(token, 'document', 'FRONT-1', dek);
    await upload(token, 'document-back', 'BACK-1', dek);
    await upload(token, 'liveness', 'FACE-1', dek);
    expect((await upload(token, 'document', 'FRONT-2', dek)).status).toBe(200);

    const ev = await store.listEvidence(caseId);
    const liveOf = (kind: string) => ev.filter((e) => e.kind === kind && e.ciphertext !== undefined);
    expect(liveOf('document').map((e) => openField(e.ciphertext!, dek))).toEqual(['FRONT-2']);
    expect(liveOf('document-back').map((e) => openField(e.ciphertext!, dek))).toEqual(['BACK-1']);
    expect(liveOf('liveness').map((e) => openField(e.ciphertext!, dek))).toEqual(['FACE-1']);
    expect(liveOf('other')).toHaveLength(1); // the consent record

    expect((await upload(token, 'document-back', 'BACK-2', dek)).status).toBe(200);
    const after = (await store.listEvidence(caseId)).filter((e) => e.kind === 'document-back' && e.ciphertext !== undefined);
    expect(after.map((e) => openField(e.ciphertext!, dek))).toEqual(['BACK-2']);
  });

  it('writes a PII-free audit entry for a replacement, and none for a first upload', async () => {
    const { caseId, token, dek } = await newSession('sub-replace-audit');
    await upload(token, 'liveness', 'FACE-1', dek);
    expect((await audit.list({ caseId })).filter((a) => a.action === 'evidence.supersede')).toHaveLength(0);

    await upload(token, 'liveness', 'FACE-2', dek);
    const rows = (await audit.list({ caseId })).filter((a) => a.action === 'evidence.supersede');
    expect(rows).toHaveLength(1);
    expect(rows[0]!.actor).toBe('sub-replace-audit');
    expect(rows[0]!.detail).toEqual({ kind: 'liveness', tier: 2, destroyed: 1 });
    expect(JSON.stringify(rows[0])).not.toContain('FACE');
    expect((await audit.verifyChain()).ok).toBe(true);
  });

  it('refuses to change the photos of a verified case and destroys nothing', async () => {
    const { caseId, token, dek } = await newSession('sub-replace-verified');
    await upload(token, 'document', 'DOC-OF-RECORD', dek);
    await store.setDecision(caseId, { decision: 'verified', verifiedAt: Date.now() });

    const r = await upload(token, 'document', 'DOC-LATE', dek);
    expect(r.status).toBe(409);
    expect(((await r.json()) as { error: string }).error).toBe('case_closed');
    const docs = (await store.listEvidence(caseId)).filter((e) => e.kind === 'document');
    expect(docs).toHaveLength(1);
    expect(openField(docs[0]!.ciphertext!, dek)).toBe('DOC-OF-RECORD');
  });

  it('refuses to change the photos of a case on legal hold and destroys nothing', async () => {
    const { caseId, token, dek } = await newSession('sub-replace-hold');
    await upload(token, 'document', 'DOC-HELD', dek);
    await store.setLegalHold(caseId, true);

    const r = await upload(token, 'document', 'DOC-LATE', dek);
    expect(r.status).toBe(409);
    expect(((await r.json()) as { error: string }).error).toBe('case_closed');
    const docs = (await store.listEvidence(caseId)).filter((e) => e.kind === 'document');
    expect(docs).toHaveLength(1);
    expect(openField(docs[0]!.ciphertext!, dek)).toBe('DOC-HELD');
  });

  it('caps uploads per step per hour; the refused upload destroys nothing', async () => {
    const { caseId, token, dek } = await newSession('sub-replace-cap');
    for (let i = 1; i <= 10; i++) expect((await upload(token, 'liveness', `FACE-${i}`, dek)).status).toBe(200);

    const r = await upload(token, 'liveness', 'FACE-11', dek);
    expect(r.status).toBe(429);
    const j = (await r.json()) as { error: string; reason: string };
    expect(j.error).toBe('too_many_captures');
    expect(j.reason).not.toContain('—');

    const live = (await store.listEvidence(caseId)).filter((e) => e.kind === 'liveness' && e.ciphertext !== undefined);
    expect(live).toHaveLength(1);
    expect(openField(live[0]!.ciphertext!, dek)).toBe('FACE-10');
    // The cap is per step: the document step is still open.
    expect((await upload(token, 'document', 'DOC-1', dek)).status).toBe(200);
  });
});
