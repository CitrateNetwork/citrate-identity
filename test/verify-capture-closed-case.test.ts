/**
 * KYC capture, server side: what a capture token can and cannot change.
 *
 *   - A case that holds a final state (verified, rejected, revoked), is on legal hold or was
 *     deleted is closed to every capture route and every kind of capture token: nothing about
 *     it is written, and nothing it was decided on is destroyed.
 *   - A case waiting for review can still be retaken. The retake and the removal of the
 *     decision that was made on the earlier capture are one unit: the review queue never shows
 *     a decision about evidence that is no longer stored.
 *   - A replacement is one audited unit: the destruction, the new row and the audit rows commit
 *     together or not at all.
 *   - Per step there is one readable capture, and the hourly cap holds, also when uploads
 *     arrive at the same time.
 *
 * Data source: the client-sealed envelope in the POST body. Storage: Postgres `kyc_cases`,
 * `kyc_evidence`, `kyc_decision_evidence`, `kyc_audit` (pg-mem here).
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
import { adjudicateCase } from '../src/admin-kyc-actions.js';
import { recordEngineDecision } from './helpers/kyc-engine-decided.js';

let server: Server;
let baseUrl: string;
let provider: InhouseKycProvider;
let store: KycCaseStore;
let audit: KycAuditLog;
let priorAudit: KycAuditLog | undefined;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let pool: any;

beforeAll(async () => {
  const pg = newDb().adapters.createPg();
  pool = new pg.Pool();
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

const BIND = 'closed-case-browser-binding-secret';
type Sess = { caseId: string; token: string; dek: Buffer; sub: string };

async function newSession(sub: string): Promise<Sess> {
  const { applicantId } = await provider.createApplicant({ externalUserId: sub, levelHint: 'basic-individual' });
  const s = await provider.mintClientSession({ applicantId, externalUserId: sub, ttlSec: 600, browserBinding: BIND });
  return { caseId: applicantId, token: s.token, dek: (await provider.getCaseDek(applicantId))!, sub };
}
const post = (path: string, body: unknown, cookie = true) =>
  fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(cookie ? { cookie: `_kyc_capture=${BIND}` } : {}) },
    body: JSON.stringify(body),
    redirect: 'manual',
  });
const upload = (s: { token: string; dek: Buffer }, kind: string, plain: string, cookie = true) =>
  post('/verify/evidence', { session: s.token, kind, ciphertext: sealField(plain, s.dek) }, cookie);
const consent = (s: { token: string; dek: Buffer }, name: string, cookie = true) =>
  post('/verify/consent', { session: s.token, consent: { bipa: true, terms: true }, identityCt: sealField(JSON.stringify({ name, dob: '1988-08-08' }), s.dek) }, cookie);
const readable = async (s: Sess, kind = 'document') =>
  (await store.listEvidence(s.caseId)).filter((e) => e.kind === kind && e.ciphertext).map((e) => openField(e.ciphertext!, s.dek));
const snapshot = async (s: Sess) => ({ c: await store.getCase(s.caseId), ev: await store.listEvidence(s.caseId), rec: await store.getDecisionEvidence(s.caseId) });
const auditOf = async (s: Sess, action: string) => (await audit.list({ caseId: s.caseId, limit: 1000 })).filter((r) => r.action === action);
/** A phone hand-off token for the same case: presented without the browser cookie. */
async function handoff(s: Sess): Promise<{ token: string; dek: Buffer }> {
  return { token: provider.mintCaptureToken(s.caseId, s.sub, 600).token, dek: s.dek };
}

/** A captured case the engine sent to review (decision and what it was made on are on record). */
async function inReview(sub: string): Promise<Sess> {
  const s = await newSession(sub);
  expect((await consent(s, 'Sample Declared')).status).toBe(200);
  expect((await upload(s, 'document', 'DOC-DECIDED-ON')).status).toBe(200);
  expect((await upload(s, 'liveness', 'FACE-DECIDED-ON')).status).toBe(200);
  const now = Date.now();
  await store.setAdultCheck(s.caseId, 'adult', now);
  await store.destroyBiometricsForCase(s.caseId, now);
  await store.setDecision(s.caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: now + 864e5 });
  await recordEngineDecision(store, s.caseId);
  return s;
}

type Closed = 'verified' | 'revoked' | 'rejected' | 'held' | 'deleted';
async function closedCase(kind: Closed): Promise<Sess> {
  const s = await inReview(`sub-closed-${kind}-${randomBytes(3).toString('hex')}`);
  const t = Date.now();
  if (kind === 'verified' || kind === 'revoked') {
    await store.setDecision(s.caseId, { decision: 'verified', screeningResult: 'clear', verifiedAt: t, expiresAt: t + 365 * 864e5, retentionUntil: t + 365 * 864e5 });
    if (kind === 'revoked') await store.setStatus(s.caseId, 'revoked');
  } else if (kind === 'rejected') {
    await store.setDecision(s.caseId, { decision: 'rejected', screeningResult: 'clear', retentionUntil: t + 864e5 });
  } else if (kind === 'held') {
    await store.setLegalHold(s.caseId, true);
  } else {
    await store.setLegalHold(s.caseId, true);
    await store.deleteCase(s.caseId); // under a hold: tombstoned, row kept
  }
  return s;
}

describe('a closed case is closed to every capture route and token', () => {
  for (const kind of ['verified', 'revoked', 'rejected', 'held', 'deleted'] as const) {
    it(`${kind}: complete, evidence and consent are refused and nothing changes`, async () => {
      const s = await closedCase(kind);
      const before = await snapshot(s);
      const phone = await handoff(s);
      for (const [who, cookie] of [[s, true], [phone, false]] as const) {
        const done = await post('/verify/complete', { session: who.token }, cookie);
        expect(done.status).toBe(409);
        expect(((await done.json()) as { error: string }).error).toBe('case_closed');
        for (const k of ['document', 'document-back', 'liveness', 'selfie']) {
          expect((await upload(who, k, 'NEW', cookie)).status).toBe(409);
        }
        expect((await consent(who, 'Another Name', cookie)).status).toBe(409);
        // After the refusals the same calls are still refused (nothing was reopened).
        expect((await upload(who, 'document', 'NEW-2', cookie)).status).toBe(409);
      }
      expect(await snapshot(s)).toEqual(before);
      expect(await auditOf(s, 'evidence.supersede')).toHaveLength(0);
      expect(await auditOf(s, 'case.decision.clear')).toHaveLength(0);
    });
  }

  it('a verified case keeps its status, decision and dates through any number of complete calls', async () => {
    const s = await closedCase('verified');
    const before = await store.getCase(s.caseId);
    for (let i = 0; i < 3; i++) expect((await post('/verify/complete', { session: s.token })).status).toBe(409);
    expect(await store.getCase(s.caseId)).toEqual(before);
    expect(await readable(s)).toEqual(['DOC-DECIDED-ON']);
  });
});

describe('a retake on a case waiting for review clears the decision in the same unit', () => {
  it('the decision, its evidence record and the adult result are cleared with the replacement, and it is audited', async () => {
    const s = await inReview('sub-review-retake');
    const r = await upload(s, 'document', 'DOC-RETAKEN');
    expect(r.status).toBe(200);
    expect(await r.json()).toMatchObject({ ok: true, kind: 'document', replaced: 1, decisionCleared: true });
    const c = await store.getCase(s.caseId);
    expect(c?.status).toBe('pending');
    expect(c?.decision).toBeUndefined();
    expect(c?.decisionAt).toBeUndefined();
    expect(c?.screeningResult).toBeUndefined();
    expect(await store.getDecisionEvidence(s.caseId)).toBeNull();
    expect(await store.getAdultCheck(s.caseId)).toBeNull();
    expect(await readable(s)).toEqual(['DOC-RETAKEN']);
    const cleared = await auditOf(s, 'case.decision.clear');
    expect(cleared).toHaveLength(1);
    expect(cleared[0].actor).toBe(s.sub);
    expect(cleared[0].detail).toEqual({ reason: 'capture changed', kind: 'document' });
    expect(await auditOf(s, 'evidence.supersede')).toHaveLength(1);
    expect((await audit.verifyChain()).ok).toBe(true);
  });

  it('after the retake there is nothing to approve until the engine has decided again', async () => {
    const s = await inReview('sub-review-then-approve');
    expect((await upload(s, 'document', 'DOC-RETAKEN')).status).toBe(200);
    const r = await adjudicateCase(store, audit, { actor: 'admin-1', caseId: s.caseId, decision: 'verified', reason: 'r', webhookSecret: 'wh', onePerson: { required: false } });
    expect(r).toEqual({ ok: false, error: 'engine_decision_required' });
    expect((await store.getCase(s.caseId))?.status).toBe('pending');
  });

  it('a first capture for a step that had none also clears the decision (the set changed)', async () => {
    const s = await inReview('sub-review-add');
    const r = await upload(s, 'document-back', 'BACK');
    expect(await r.json()).toMatchObject({ ok: true, replaced: 0, decisionCleared: true });
    expect((await store.getCase(s.caseId))?.decision).toBeUndefined();
    expect(await auditOf(s, 'case.decision.clear')).toHaveLength(1);
    expect(await auditOf(s, 'evidence.supersede')).toHaveLength(0);
  });

  it('changing the declared details clears the decision too', async () => {
    const s = await inReview('sub-review-consent');
    expect((await consent(s, 'Changed Name')).status).toBe(200);
    expect((await store.getCase(s.caseId))?.decision).toBeUndefined();
    expect(await store.getDecisionEvidence(s.caseId)).toBeNull();
    expect((await auditOf(s, 'case.decision.clear'))[0].detail).toEqual({ reason: 'capture changed', kind: 'identity' });
  });

  it('complete on a case already waiting for review changes nothing and does not decide it again', async () => {
    const s = await inReview('sub-review-complete');
    const before = await snapshot(s);
    const r = await post('/verify/complete', { session: s.token });
    expect(r.status).toBe(200);
    expect(await r.json()).toMatchObject({ ok: true, status: 'pending', alreadySubmitted: true });
    expect(await snapshot(s)).toEqual(before);
  });

  it('complete on a case in capture marks it pending once', async () => {
    const s = await newSession('sub-capture-complete');
    await upload(s, 'document', 'D');
    for (let i = 0; i < 2; i++) {
      const r = await post('/verify/complete', { session: s.token });
      expect(r.status).toBe(200);
      expect(await r.json()).toEqual({ ok: true, status: 'pending' });
    }
    expect((await store.getCase(s.caseId))?.status).toBe('pending');
    expect((await store.listEvidence(s.caseId)).filter((e) => e.ciphertext === 'capture-complete')).toHaveLength(1);
  });
});

describe('a replacement is one audited unit', () => {
  it('audit rows written around replacements stay one chain, each later than the one before', async () => {
    const s = await newSession('sub-chain');
    await upload(s, 'document', 'D1');
    await audit.record({ actor: 'admin-1', action: 'case.view', caseId: s.caseId });
    expect((await upload(s, 'document', 'D2')).status).toBe(200);
    await audit.record({ actor: 'admin-1', action: 'case.view', caseId: s.caseId });
    expect((await upload(s, 'document', 'D3')).status).toBe(200);
    const rows = (await audit.list({ caseId: s.caseId, limit: 100 })).reverse(); // oldest first
    expect(rows.map((r) => r.action)).toEqual(['case.view', 'evidence.supersede', 'case.view', 'evidence.supersede']);
    for (let i = 1; i < rows.length; i++) expect(rows[i].at).toBeGreaterThan(rows[i - 1].at);
    expect((await audit.verifyChain()).ok).toBe(true);
  });

  it('when the audit row cannot be written the replacement does not happen', async () => {
    const s = await newSession('sub-audit-fails');
    await upload(s, 'document', 'D1');
    const rowsBefore = (await store.listEvidence(s.caseId)).length;
    const failing = Object.create(audit) as KycAuditLog;
    failing.on = (q) => {
      const inner = audit.on(q);
      inner.record = async () => {
        throw new Error('audit unavailable');
      };
      return inner;
    };
    setKycAuditLog(failing);
    let status: number;
    try {
      status = (await upload(s, 'document', 'D2')).status;
    } finally {
      setKycAuditLog(audit);
    }
    expect(status).toBe(503);
    expect(await readable(s)).toEqual(['D1']);
    expect((await store.listEvidence(s.caseId)).length).toBe(rowsBefore);
    expect(await auditOf(s, 'evidence.supersede')).toHaveLength(0);
    // The person can send it again once the audit log is back.
    expect((await upload(s, 'document', 'D2')).status).toBe(200);
    expect(await readable(s)).toEqual(['D2']);
  });

  it('with no audit log a first capture is stored, and a replacement is refused with nothing destroyed', async () => {
    const s = await newSession('sub-no-audit');
    setKycAuditLog(undefined);
    try {
      expect((await upload(s, 'document', 'D1')).status).toBe(200);
      expect((await upload(s, 'document', 'D2')).status).toBe(503);
    } finally {
      setKycAuditLog(audit);
    }
    expect(await readable(s)).toEqual(['D1']);
  });
});

describe('one readable capture per step and the cap, under concurrency', () => {
  it('uploads for one step sent at the same time leave exactly one readable capture', async () => {
    const s = await newSession('sub-concurrent');
    await upload(s, 'document', 'D0');
    const rs = await Promise.all(Array.from({ length: 6 }, (_, i) => upload(s, 'document', `DC${i}`)));
    expect(rs.map((r) => r.status)).toEqual([200, 200, 200, 200, 200, 200]);
    expect(await readable(s)).toHaveLength(1);
    expect(await auditOf(s, 'evidence.supersede')).toHaveLength(6);
    expect((await audit.verifyChain()).ok).toBe(true);
  });

  it('the hourly cap holds when many uploads arrive at once, and one step does not use up another', async () => {
    const s = await newSession('sub-cap');
    const rs = await Promise.all(Array.from({ length: 25 }, (_, i) => upload(s, 'document', `C${i}`)));
    const codes = rs.map((r) => r.status);
    expect(codes.filter((c) => c === 200)).toHaveLength(10);
    expect(codes.filter((c) => c === 429)).toHaveLength(15);
    expect(await readable(s)).toHaveLength(1);
    expect((await upload(s, 'document', 'ONE-MORE')).status).toBe(429);
    expect((await upload(s, 'document-back', 'BACK')).status).toBe(200);
  });
});

/** The opening tags of the page's script elements, cut out by position (this reads our own page). */
function scriptOpenTags(html: string): string[] {
  const out: string[] = [];
  for (let i = html.indexOf('<script'); i >= 0; i = html.indexOf('<script', i + 1)) out.push(html.slice(i, html.indexOf('>', i) + 1));
  return out;
}

describe('response headers of the capture page', () => {
  it('sends a policy that names the page script by nonce, forbids framing and sends no referrer', async () => {
    const r = await fetch(`${baseUrl}/verify?session=x`);
    expect(r.status).toBe(200);
    const html = await r.text();
    const csp = r.headers.get('content-security-policy') ?? '';
    const nonce = /script-src 'nonce-([A-Za-z0-9_-]{16,})'/.exec(csp)?.[1];
    expect(nonce).toBeDefined();
    const directives = Object.fromEntries(
      csp.split(';').map((d) => {
        const [name, ...rest] = d.trim().split(/\s+/);
        return [name, rest.join(' ')];
      }),
    );
    expect(directives['default-src']).toBe("'none'");
    expect(directives['script-src']).toBe(`'nonce-${nonce}'`);
    expect(directives['frame-ancestors']).toBe("'none'");
    expect(directives['base-uri']).toBe("'none'");
    expect(directives['form-action']).toBe("'none'");
    expect(directives['connect-src']).toBe("'self'");
    expect(directives['object-src']).toBeUndefined(); // falls back to default-src 'none'
    expect(r.headers.get('x-frame-options')).toBe('DENY');
    expect(r.headers.get('referrer-policy')).toBe('no-referrer');
    expect(r.headers.get('x-content-type-options')).toBe('nosniff');
    expect(r.headers.get('cache-control')).toBe('no-store');

    // Every script element of the page carries that nonce; none is unmarked.
    const scripts = scriptOpenTags(html);
    expect(scripts.length).toBeGreaterThan(0);
    for (const tag of scripts) expect(tag).toBe(`<script nonce="${nonce}">`);
    // No inline event handler attribute (the policy would block it).
    expect(html).not.toMatch(/\son[a-z]+\s*=\s*["']/i);
  });

  it('the policy leaves the camera preview, the photo previews, uploads and fonts working', async () => {
    const csp = (await fetch(`${baseUrl}/verify`)).headers.get('content-security-policy') ?? '';
    const get = (name: string) => (new RegExp(`${name} ([^;]+)`).exec(csp)?.[1] ?? '').split(/\s+/);
    expect(get('img-src')).toEqual(expect.arrayContaining(["'self'", 'blob:'])); // preview of the photo just taken
    expect(get('media-src')).toEqual(expect.arrayContaining(["'self'", 'blob:'])); // camera preview element
    expect(get('connect-src')).toContain("'self'"); // /verify/* calls
    expect(get('font-src')).toContain("'self'");
    expect(get('style-src')).toContain("'unsafe-inline'"); // the page's own style block and attributes
    // The camera permission is not narrowed by any header of this page.
    const pp = (await fetch(`${baseUrl}/verify`)).headers.get('permissions-policy');
    if (pp !== null) expect(pp).toMatch(/camera=\((self|\*)\)/);
  });

  it('uses a fresh nonce for every response', async () => {
    const a = (await fetch(`${baseUrl}/verify`)).headers.get('content-security-policy');
    const b = (await fetch(`${baseUrl}/verify`)).headers.get('content-security-policy');
    expect(a).not.toBe(b);
  });
});
