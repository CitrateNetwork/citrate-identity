/**
 * VERI capture flow — token-gated /verify/* routes (VERI-S2).
 *
 * These serve the 3-step identity-capture UI and accept the encrypted artifacts,
 * persisting them into the S1 encrypted case store via the in-house provider.
 *
 * AUTH MODEL: every /verify/* call authenticates by the **capture token** minted in
 * `InhouseKycProvider.mintClientSession` (or a hand-off token) — NOT the OIDC
 * session. That is what lets the flow run on a phone after a QR hand-off, where
 * there is no auth.citrate.ai session. The token is HMAC-signed, short-TTL, and
 * bound to a specific `caseId` — so a token only ever touches its own case.
 *
 * Routes:
 *   GET  /verify                — serve the capture UI (HTML+JS shell).
 *   GET  /verify/dek            — return the case DEK (client seals artifacts with it).
 *   POST /verify/consent        — Step 1: BIPA/terms consent + sealed identity fields.
 *   POST /verify/evidence       — Step 2/3: an encrypted document / liveness artifact.
 *                                 Data source: the client-sealed envelope in the request
 *                                 body (the person pressed "Use this photo"). Storage:
 *                                 Postgres `kyc_evidence.ciphertext`, one row per upload.
 *                                 A RETAKE REPLACES: the earlier rows of the same capture
 *                                 step have their ciphertext destroyed first (row kept,
 *                                 `destroyed_at` stamped, `evidence.supersede` appended to
 *                                 `kyc_audit`), so one readable photo per step exists at a
 *                                 time. Refused for a closed case (409) and above the
 *                                 hourly cap per step (429).
 *   POST /verify/complete       — mark capture done (decision is VERI-S3's engine).
 *   GET  /verify/status         — desktop polls: {status, captureComplete}.
 *   POST /verify/handoff        — mint a fresh phone-scoped token → QR-able mobile URL.
 *
 * Only active when `KYC_PROVIDER=inhouse`; otherwise every route is a 404 passthrough.
 */

import type Provider from 'oidc-provider';
import type { IncomingMessage, ServerResponse } from 'node:http';
import QRCode from 'qrcode';

import { getKycProvider } from './kyc-providers/index.js';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import {
  CAPTURE_BINDING_COOKIE,
  captureBindingHash,
  InhouseKycProvider,
  type CaptureTokenClaims,
} from './kyc-providers/inhouse.js';
import { renderCaptureUI } from './verify-ui.js';
import { getKycAuditLog } from './kyc-audit-pg.js';
import { CaseBusyError } from './kyc-cases-pg.js';
import { CAPTURE_COMPLETE, completeCapture, storeCapture, storeConsent, type CaptureRefusal } from './kyc-capture.js';
import { buildVerificationEngine } from './kyc-inference-client.js';
import { getDedupGate } from './kyc-dedup-key-file.js';
import { getSanctionsScreener } from './kyc-sanctions.js';

/** POST a signed engine decision to the local /kyc/webhook — the entitlement path. */
async function deliverDecision(signed: { body: Buffer; headers: Record<string, string> }): Promise<void> {
  const issuer = (process.env.ISSUER_URL ?? 'http://localhost:3000').replace(/\/+$/, '');
  try {
    await fetch(`${issuer}/kyc/webhook`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...signed.headers },
      body: signed.body,
    });
  } catch {
    /* fail-closed: case stays pending → manual review in the admin dashboard */
  }
}

/** Max encrypted-artifact upload (a base64 ID/selfie image + envelope overhead). */
const MAX_BODY_BYTES = 12 * 1024 * 1024;
/** Hand-off token TTL (seconds) — short, single verification hop. */
const HANDOFF_TTL_SEC = 600;

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const s = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(s);
}

/**
 * The response policy of the capture page. Scripts run only with this response's nonce (the
 * page has one inline script and loads none); nothing may frame the page; nothing is loaded
 * from another origin. What the page itself needs stays allowed: its own style block and
 * style attributes, previews of the photo just taken (`blob:`), its fonts, and calls to its
 * own `/verify/*` routes. The camera is asked for by this origin only.
 */
export function capturePageHeaders(nonce: string): Record<string, string> {
  const csp = [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    "style-src 'unsafe-inline'",
    "img-src 'self' blob: data:",
    "media-src 'self' blob:",
    "font-src 'self'",
    "connect-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ');
  return {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'content-security-policy': csp,
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    'permissions-policy': 'camera=(self), microphone=(), geolocation=()',
  };
}

const REFUSALS: Record<CaptureRefusal, { status: number; reason?: string }> = {
  case_not_found: { status: 404 },
  case_closed: { status: 409, reason: 'this verification is closed, so it can no longer be changed' },
  too_many_captures: { status: 429, reason: 'too many photos were sent for this step; wait a while, then try again' },
};
function sendRefusal(res: ServerResponse, error: CaptureRefusal): void {
  const r = REFUSALS[error];
  sendJson(res, r.status, { error, ...(r.reason ? { reason: r.reason } : {}) });
}
/** A unit that did not commit: nothing was stored or destroyed, and the same request can be sent again. */
function sendNotSaved(res: ServerResponse, caseId: string, what: string, e: unknown): void {
  if (!(e instanceof CaseBusyError)) {
    // eslint-disable-next-line no-console
    console.error(`[kyc] ${what} for ${caseId} was not saved:`, (e as Error).message);
  }
  sendJson(res, 503, { error: e instanceof CaseBusyError ? 'case_busy' : 'not_saved', reason: 'nothing was changed; try again in a moment' });
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown> | null> {
  const chunks: Buffer[] = [];
  let total = 0;
  return new Promise((resolve) => {
    req.on('data', (c: Buffer) => {
      total += c.length;
      if (total > MAX_BODY_BYTES) {
        // Stop reading; caller sees null → 413-style rejection.
        req.destroy();
        resolve(null);
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve(null);
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        resolve(parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null);
      } catch {
        resolve(null);
      }
    });
    req.on('error', () => resolve(null));
  });
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

function inhouseProvider(): InhouseKycProvider | null {
  const p = getKycProvider();
  return p instanceof InhouseKycProvider ? p : null;
}

/** Validate the capture token carried in the query or body; return its claims or null. */
function authToken(provider: InhouseKycProvider, token: string | undefined): CaptureTokenClaims | null {
  if (!token) return null;
  return provider.verifyCaptureToken(token);
}

/**
 * PBA-L3a-009: a DESKTOP capture token must be presented by the browser that
 * started verification (its `_kyc_capture` cookie hashes to the token's `bh`).
 * A phone hand-off token (`k: 'handoff'`) is exempt: the bound browser minted it
 * for the QR hop. A desktop token with no binding is refused.
 */
function browserBound(claims: CaptureTokenClaims, req: IncomingMessage): boolean {
  if (claims.k === 'handoff') return true;
  if (!claims.bh) return false;
  const secret = readCookieValue(req.headers.cookie, CAPTURE_BINDING_COOKIE);
  if (!secret) return false;
  const a = Buffer.from(captureBindingHash(secret));
  const b = Buffer.from(claims.bh);
  return a.length === b.length && timingSafeEqual(a, b);
}

function readCookieValue(header: string | undefined, name: string): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return undefined;
}

const NOT_THIS_BROWSER = {
  error: 'capture_not_bound_to_this_browser',
  reason: 'open the verification link in the browser that started it (or scan the QR code it shows)',
};

export function mountVerifyRoutes(provider: Provider): void {
  provider.use(async (ctx, next) => {
    if (!ctx.path.startsWith('/verify')) return next();
    const ih = inhouseProvider();
    if (!ih) return next(); // not the in-house provider → 404 via the rest of the stack

    // GET /verify — serve the UI shell (JS reads ?session= and drives the API).
    if (ctx.method === 'GET' && ctx.path === '/verify') {
      const nonce = randomBytes(18).toString('base64url');
      ctx.res.writeHead(200, capturePageHeaders(nonce));
      ctx.res.end(renderCaptureUI(nonce));
      return;
    }

    // GET /verify/dek?session= — hand the case DEK to the authenticated capture UI.
    if (ctx.method === 'GET' && ctx.path === '/verify/dek') {
      const claims = authToken(ih, str(ctx.query['session']));
      if (!claims) return sendJson(ctx.res, 401, { error: 'invalid_or_expired_session' });
      if (!browserBound(claims, ctx.req)) return sendJson(ctx.res, 403, NOT_THIS_BROWSER);
      const dek = await ih.getCaseDek(claims.caseId);
      if (!dek) return sendJson(ctx.res, 404, { error: 'case_not_found' });
      sendJson(ctx.res, 200, { dek: dek.toString('base64'), caseId: claims.caseId });
      return;
    }

    // GET /verify/status?session= — desktop poll for hand-off completion.
    if (ctx.method === 'GET' && ctx.path === '/verify/status') {
      const claims = authToken(ih, str(ctx.query['session']));
      if (!claims) return sendJson(ctx.res, 401, { error: 'invalid_or_expired_session' });
      if (!browserBound(claims, ctx.req)) return sendJson(ctx.res, 403, NOT_THIS_BROWSER);
      const c = await ih.caseStore.getCase(claims.caseId);
      if (!c) return sendJson(ctx.res, 404, { error: 'case_not_found' });
      const evidence = await ih.caseStore.listEvidence(c.caseId);
      const captureComplete = evidence.some((e) => e.kind === 'other' && e.tier === 3 && e.destroyAfter === undefined && e.ciphertext === CAPTURE_COMPLETE);
      sendJson(ctx.res, 200, { status: c.status, decision: c.decision, captureComplete, steps: stepFlags(evidence, c.identityCt !== undefined) });
      return;
    }

    // The remaining routes are POST + JSON.
    if (ctx.method !== 'POST') return next();
    const body = await readJsonBody(ctx.req);
    if (!body) return sendJson(ctx.res, 400, { error: 'invalid_or_too_large_body' });
    const claims = authToken(ih, str(body['session']));
    if (!claims) return sendJson(ctx.res, 401, { error: 'invalid_or_expired_session' });
    if (!browserBound(claims, ctx.req)) return sendJson(ctx.res, 403, NOT_THIS_BROWSER);
    const unit = { store: ih.caseStore, audit: getKycAuditLog(), caseId: claims.caseId, actor: claims.sub };

    // POST /verify/consent — { session, consent:{bipa,terms}, identityCt }
    if (ctx.path === '/verify/consent') {
      const consent = body['consent'] as { bipa?: unknown; terms?: unknown } | undefined;
      if (!consent || consent.bipa !== true || consent.terms !== true) {
        return sendJson(ctx.res, 400, { error: 'consent_required', reason: 'BIPA biometric consent + terms must be accepted' });
      }
      const identityCt = str(body['identityCt']);
      if (!identityCt) return sendJson(ctx.res, 400, { error: 'identity_required' });
      // The consent is a retained tier-3 evidence row (legal record, not PII).
      const consentRecord = JSON.stringify({ consent: 'bipa+terms', at: Date.now(), ua: str(ctx.headers['user-agent']) ?? null });
      try {
        const r = await storeConsent(unit, { identityCt, consentRecord });
        if (!r.ok) return sendRefusal(ctx.res, r.error);
      } catch (e) {
        return sendNotSaved(ctx.res, claims.caseId, 'consent', e);
      }
      return sendJson(ctx.res, 200, { ok: true, step: 'consent' });
    }

    // POST /verify/evidence — { session, kind, ciphertext }  (kind ∈ document|liveness|selfie)
    if (ctx.path === '/verify/evidence') {
      const kind = str(body['kind']);
      const ciphertext = str(body['ciphertext']);
      if (!kind || !ciphertext) return sendJson(ctx.res, 400, { error: 'kind_and_ciphertext_required' });
      if (kind !== 'document' && kind !== 'document-back' && kind !== 'liveness' && kind !== 'selfie') {
        return sendJson(ctx.res, 400, { error: 'unsupported_kind' });
      }
      // One unit under the case lock: closed cases are refused, the cap is counted, the
      // earlier capture of the step is destroyed, the audit rows are written and the new
      // capture is stored, together or not at all (see kyc-capture.ts).
      try {
        const r = await storeCapture(unit, { kind, ciphertext });
        if (!r.ok) return sendRefusal(ctx.res, r.error);
        return sendJson(ctx.res, 200, { ok: true, kind, replaced: r.replaced, ...(r.decisionCleared ? { decisionCleared: true } : {}) });
      } catch (e) {
        return sendNotSaved(ctx.res, claims.caseId, 'capture', e);
      }
    }

    // POST /verify/complete — capture finished; decision is the S3 engine's job.
    if (ctx.path === '/verify/complete') {
      // Only an undecided capture is completed; a closed case is refused and a case that
      // already holds a decision is left exactly as it is (see kyc-capture.ts).
      let done: Awaited<ReturnType<typeof completeCapture>>;
      try {
        done = await completeCapture(unit);
      } catch (e) {
        return sendNotSaved(ctx.res, claims.caseId, 'completion', e);
      }
      if (!done.ok) return sendRefusal(ctx.res, done.error);
      if (!done.decide) return sendJson(ctx.res, 200, { ok: true, status: 'pending', alreadySubmitted: true });
      // Auto-verify: when the inference service is configured, run the engine (which
      // calls it), then deliver the decision to the entitlement path. Fire-and-forget so
      // the request returns fast; the /verify finalize poll picks up the decision. On any
      // failure the case stays pending → manual review (fail-closed). When KYC_INFERENCE_URL
      // is unset (dev/test) the engine never runs here — the capture stays pending.
      if (process.env.KYC_INFERENCE_URL) {
        // TOK1B I1-2 one-person gate (lead decision 2026-12-09T12:39:58Z: the dedup key is a
        // 0400 file). Required: when KYC_DEDUP_KEY_REF is unset (in production always; elsewhere
        // unless KYC_DEDUP_GATE=off) or unusable, the case is NOT run (it stays pending -> manual
        // review), never verified without the gate.
        const caseId = claims.caseId;
        void getDedupGate()
          .then((dedup) =>
            buildVerificationEngine({
              provider: ih,
              screener: getSanctionsScreener(), // live CSL snapshot (OFAC SDN + BIS + State), daily-refreshed
              webhookSecret: process.env.KYC_INHOUSE_WEBHOOK_SECRET ?? '',
              env: process.env,
              ...(dedup ? { dedup } : {}),
              ...(unit.audit ? { audit: unit.audit } : {}),
            }).runCase(caseId),
          )
          .then((r) => {
            if (!r) {
              // eslint-disable-next-line no-console
              console.warn(`[kyc] engine returned null (no case/DEK) for ${caseId}`);
              return undefined;
            }
            if (!r.recorded) {
              // The case was decided elsewhere, or its capture changed, while the run was under
              // way: nothing was written and nothing is delivered.
              // eslint-disable-next-line no-console
              console.warn(`[kyc] engine run for ${caseId} wrote nothing (the case changed during the run)`);
              return undefined;
            }
            // eslint-disable-next-line no-console
            console.log(`[kyc] engine decision for ${caseId}: ${r.decision}` + (r.reasons.length ? ` — ${r.reasons.join('; ')}` : ''));
            return deliverDecision(r.signedWebhook);
          })
          .catch((e) => {
            // Do NOT swallow: a silent engine error looks identical to needs-review.
            // eslint-disable-next-line no-console
            console.error(`[kyc] engine run FAILED for ${caseId} (case stays pending → review):`, (e as Error).message);
          });
      }
      return sendJson(ctx.res, 200, { ok: true, status: 'pending' });
    }

    // POST /verify/handoff — mint a fresh phone-scoped token → QR-able mobile URL.
    if (ctx.path === '/verify/handoff') {
      // Only the bound desktop browser may mint a phone hand-off (no chaining).
      if (claims.k === 'handoff') return sendJson(ctx.res, 403, NOT_THIS_BROWSER);
      const { token, expiresAt } = ih.mintCaptureToken(claims.caseId, claims.sub, HANDOFF_TTL_SEC);
      const origin = originOf(ctx);
      const mobileUrl = `${origin}/verify?session=${encodeURIComponent(token)}`;
      // Render the QR ourselves (self-hosted, no third-party service → the capability
      // token never leaves our origin). Brand paper/ink palette.
      const qrSvg = await QRCode.toString(mobileUrl, {
        type: 'svg',
        margin: 1,
        color: { dark: '#1b1a17', light: '#f1eee6' },
      });
      return sendJson(ctx.res, 200, { ok: true, token, expiresAt, mobileUrl, qrSvg });
    }

    return next();
  });
}

function stepFlags(evidence: { kind: string; tier: number }[], hasIdentity: boolean): Record<string, boolean> {
  return {
    consent: hasIdentity,
    document: evidence.some((e) => e.kind === 'document'),
    liveness: evidence.some((e) => e.kind === 'liveness' || e.kind === 'selfie'),
  };
}

function originOf(ctx: { headers: Record<string, string | string[] | undefined>; secure?: boolean }): string {
  const host = (ctx.headers['x-forwarded-host'] as string) ?? (ctx.headers['host'] as string) ?? 'localhost';
  const proto = (ctx.headers['x-forwarded-proto'] as string) ?? (ctx.secure ? 'https' : 'https');
  return `${proto}://${host}`;
}
