/**
 * AUTHSPINE S1-WP3 — the Account Hub (`GET /account`).
 *
 * The one authenticated surface every Citrate app links to ("Manage account /
 * Upgrade"). It reads the user's auth.citrate.ai session and shows: who they are,
 * their Citrate wallet address, KYC status with a Start/Finish-verification CTA,
 * and their current access tier/role. Finishing KYC here auto-grants the baseline
 * tier (S1-WP2), so this page is where a user upgrades their account ecosystem-wide.
 *
 * Auth model: relies on the existing OIDC session cookie (the user is signed in to
 * some RP, so the authority has a session). No session → a friendly "sign in first"
 * page (the hub is normally reached from a logged-in RP via `return_to`).
 *
 * No PII beyond what the session already exposes; the page never stores anything.
 *
 * "Add a passkey" (2026-11-13): when the account shown is this browser's own
 * session and has a user record, the page offers to add a passkey to it
 * (auth/webauthn-routes.ts `mountAccountPasskeyRoutes`; script at
 * /account/passkey.js, allowed by the page's `script-src 'self'`).
 *
 * Signing out (2026-11-12): the page names the account this browser is signed
 * in as and offers two same-origin form POSTs:
 *   - `POST /account/sign-out` ends this browser's session (and the grants of
 *     apps that do not hold offline access, as RP-initiated logout does);
 *   - `POST /account/sign-out-all` ends every browser session, grant and
 *     refresh token of the account (auth/account-sessions.ts).
 * Both carry the session-bound account-action token and refuse a cross-site
 * request (account-csrf.ts).
 */
import type Provider from 'oidc-provider';
import type { IncomingMessage, ServerResponse } from 'node:http';

import { getKycStore, effectiveVerified, type KycStatus, type KycClaim } from './kyc.js';
import { resolveEntitlementClaim, type EntitlementClaim } from './entitlements.js';
import { getUserStore } from './auth/stores.js';
import { predictedWalletForAccount } from './aa/wallet-claims.js';
import type { HandoffStore } from './handoff-store.js';
import { accountActionToken, isCrossSite, isValidAccountActionToken } from './account-csrf.js';
import { isRecentSignIn } from './auth/webauthn-routes.js';
import { getKycProvider } from './kyc-providers/index.js';
import { InhouseKycProvider } from './kyc-providers/inhouse.js';
import { CAPTURE_COMPLETE } from './kyc-capture.js';
import { endAllAccountSessions, revokeGrant } from './auth/account-sessions.js';
import { getSessionBus } from './session-bus.js';

function escapeHtml(v: string): string {
  return v
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sendHtml(res: ServerResponse, status: number, html: string): void {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    // The Account Hub is pure HTML + inline CSS with NO script of any kind, so
    // a strict `script-src 'self'` (no nonce, no `'unsafe-inline'`) forbids any
    // injected or third-party script from executing on the auth origin
    // (ID-B-004). `frame-ancestors 'none'` blocks clickjacking.
    'content-security-policy': [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data:",
      "font-src 'self'",
      "connect-src 'self'",
      "frame-ancestors 'none'",
      "base-uri 'none'",
      "form-action 'self'",
      "object-src 'none'",
    ].join('; '),
  });
  res.end(html);
}

/** The authority's own origin (for return_to round-trips + branding). */
function selfOrigin(): string {
  return (process.env.ISSUER_URL || 'https://auth.citrate.ai').replace(/\/+$/, '');
}

/**
 * PBA-L3a-013: the Citrate apps hosted on vercel.app. The back-link used to
 * accept ANY `*.vercel.app` host, so anyone could deploy a look-alike page and
 * have the account page link to it.
 */
export const CITRATE_VERCEL_HOSTS: ReadonlySet<string> = new Set([
  'citrate-radar.vercel.app',
  'citrate-buyer-webapp.vercel.app',
  'core-membership.vercel.app',
  'citrate-comms-web.vercel.app',
  'citrate-atlas.vercel.app',
  'citrate-dataroom.vercel.app',
  'citrate-landing.vercel.app',
  'citrate-alf-web.vercel.app',
]);

/** Validate an optional ?return_to back-link to a Citrate app (https + citrate.ai / a Citrate Vercel project). */
export function validatedBackLink(v: unknown): string | undefined {
  if (typeof v !== 'string' || !v) return undefined;
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    return undefined;
  }
  if (u.protocol !== 'https:') return undefined;
  const h = u.hostname;
  return h === 'citrate.ai' || h.endsWith('.citrate.ai') || CITRATE_VERCEL_HOSTS.has(h) ? v : undefined;
}

const PAGE_CSS = `
:root{--paper:#f1eee6;--ink:#1a1a17;--muted:#6b675e;--line:#dcd7ca;--card:#fbfaf6;--green:#8ecc09;--green-ink:#1a1a17;--bad:#b4453a;--warn:#b07a17}
*{box-sizing:border-box}body{margin:0;font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--paper);color:var(--ink);line-height:1.5}
.wrap{max-width:560px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:22px;margin:0 0 2px}.sub{color:var(--muted);font-size:13px;margin:0 0 22px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:0 0 14px}
.card h2{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:0 0 12px}
.row{display:flex;justify-content:space-between;gap:12px;padding:6px 0;font-size:14px}
.row .k{color:var(--muted)}.row .v{text-align:right;word-break:break-all}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--line)}
.badge.ok{background:var(--green);color:var(--green-ink);border-color:var(--green)}
.badge.warn{background:#f6ecd0;color:var(--warn);border-color:#e6d6a8}
.badge.bad{background:#f4dad6;color:var(--bad);border-color:#e6bcb5}
.badge.muted{background:#efece4;color:var(--muted)}
.btn{display:inline-block;width:100%;text-align:center;padding:11px 14px;border-radius:8px;border:1px solid var(--green);background:var(--green);color:var(--green-ink);font-weight:600;font-size:14px;text-decoration:none;cursor:pointer}
.btn.secondary{background:transparent;border-color:var(--line);color:var(--ink);font-weight:500}
.note{color:var(--muted);font-size:12.5px;margin:10px 0 0}
.back{display:inline-block;margin-bottom:18px;color:var(--muted);font-size:13px;text-decoration:none}
.back:hover{color:var(--ink)}
form{margin:0}.actions{display:grid;gap:8px;margin-top:12px}
`;

/** Where a signed-out member is pointed back to. */
const JOIN_URL = 'https://www.citrate.ai/join';

/** Read a small urlencoded form body. Never throws; oversize or unreadable → empty. */
async function readForm(req: IncomingMessage): Promise<URLSearchParams> {
  try {
    const ct = String(req.headers['content-type'] ?? '').toLowerCase();
    if (!ct.startsWith('application/x-www-form-urlencoded')) return new URLSearchParams();
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const c of req) {
      size += (c as Buffer).length;
      if (size > 4096) return new URLSearchParams();
      chunks.push(c as Buffer);
    }
    return new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
  } catch {
    return new URLSearchParams();
  }
}

function renderSessionCard(who: string, token: string): string {
  const field = `<input type="hidden" name="csrf" value="${escapeHtml(token)}"/>`;
  return `<div class="card"><h2>Signed in</h2>
  <div class="row"><span class="k">Signed in as</span><span class="v mono">${escapeHtml(who)}</span></div>
  <div class="actions">
    <form method="post" action="/account/sign-out">${field}<button class="btn secondary" type="submit">Sign out</button></form>
    <form method="post" action="/account/sign-out-all">${field}<button class="btn secondary" type="submit">Sign out of all sessions</button></form>
  </div>
  <p class="note">"Sign out" ends your Citrate session in this browser. "Sign out of all sessions" also signs you out on every other browser and device, and apps must sign in again.</p>
</div>`;
}

function kycLive(claim: KycClaim | undefined): KycStatus | 'none' | 'expired' {
  if (!claim) return 'none';
  if (effectiveVerified(claim)) return 'verified';
  return claim.status === 'verified' ? 'expired' : claim.status;
}

/** What the KYC card shows: the claim's state, or a verification that is under way. */
export type KycDisplay = KycStatus | 'none' | 'expired' | 'started';

/**
 * The member's verification that is under way, read from the in-house case store. The KYC claim
 * is written only when a decision is delivered, so without this the card said "Not started" from
 * the moment a member pressed Start until the engine decided. Returns `started` for a case that
 * is open for capture, `pending` once the capture is submitted or the case waits for review, and
 * undefined when there is no open case (or the store cannot be read: the claim then decides).
 */
export async function inFlightCaseState(
  accountId: string,
  provider: unknown = getKycProvider(),
): Promise<'started' | 'pending' | undefined> {
  if (!(provider instanceof InhouseKycProvider)) return undefined;
  try {
    const c = await provider.caseStore.getLatestCaseForUser(accountId);
    if (!c || c.tombstonedAt) return undefined;
    if (c.status !== 'created' && c.status !== 'pending') return undefined;
    if (c.decision === 'needs-review') return 'pending';
    const evidence = await provider.caseStore.listEvidence(c.caseId);
    return evidence.some((e) => e.kind === 'other' && e.ciphertext === CAPTURE_COMPLETE) ? 'pending' : 'started';
  } catch {
    return undefined;
  }
}

/**
 * The card's state. A current verified claim always wins. Otherwise a verification under way
 * wins over the claim (a new case after an expiry, a rejection or a reopen shows as under way).
 */
export function kycDisplayState(claimState: KycStatus | 'none' | 'expired', inFlight: 'started' | 'pending' | undefined): KycDisplay {
  if (claimState === 'verified') return 'verified';
  return inFlight ?? claimState;
}

/** Seconds between reloads while a verification is under way, so the card follows the decision. */
export const KYC_CARD_REFRESH_SEC = 15;

function tierLabel(ent: EntitlementClaim | null): string {
  if (!ent || ent.tier === 'public') return 'Public';
  const t = ent.tier === 'commercial.kyc' ? 'Commercial (KYC-verified)' : ent.tier.charAt(0).toUpperCase() + ent.tier.slice(1);
  return ent.citrateRole ? `${t} · ${ent.citrateRole}` : t;
}

function renderHub(args: {
  email: string | null;
  signingMethod: string | null;
  wallet: string | undefined;
  kyc: KycDisplay;
  verifiedAt?: string;
  /** Same-origin path the page reloads to while a verification is under way. */
  refreshUrl?: string;
  expiresAt?: string;
  ent: EntitlementClaim | null;
  backLink?: string;
  /** Present when this browser's own session can add a passkey to the account. */
  addPasskeyToken?: string;
  /** The session could add a passkey but must sign in again first. */
  passkeyNeedsReauth?: boolean;
  /** Present when the account shown is this browser's own session. */
  signedIn?: { who: string; token: string };
}): string {
  const { email, signingMethod, wallet, kyc, ent, backLink, addPasskeyToken, passkeyNeedsReauth, signedIn } = args;
  const kycBadge =
    kyc === 'verified' ? '<span class="badge ok">Verified</span>'
    : kyc === 'pending' ? '<span class="badge warn">In review</span>'
    : kyc === 'started' ? '<span class="badge warn">In progress</span>'
    : kyc === 'expired' ? '<span class="badge warn">Expired</span>'
    : kyc === 'revoked' ? '<span class="badge bad">Revoked</span>'
    : '<span class="badge muted">Not started</span>';
  const startUrl = `${selfOrigin()}/kyc/start?level=T3&return_to=${encodeURIComponent(`${selfOrigin()}/account`)}`;
  const kycCta =
    kyc === 'verified'
      ? `<p class="note">Identity verified${args.expiresAt ? ` — valid until ${escapeHtml(args.expiresAt.slice(0, 10))}` : ''}. This unlocks your baseline access across Citrate apps.</p>`
      : kyc === 'pending'
        ? `<p class="note">Your verification was submitted and is being checked.${args.refreshUrl ? ' This page updates on its own.' : ' Reload this page to see the result.'}</p>`
      : kyc === 'started'
        ? `<a class="btn" href="${escapeHtml(startUrl)}">Continue identity verification</a>
         <p class="note">You started verifying your identity. Finish the steps to submit it.${args.refreshUrl ? ' This page updates on its own.' : ''}</p>`
      : `<a class="btn" href="${escapeHtml(startUrl)}">${kyc === 'expired' || kyc === 'revoked' ? 'Re-verify identity' : 'Start identity verification'}</a>
         <p class="note">Optional — verifying your identity upgrades your account and unlocks verified-member access ecosystem-wide. Your ID and face are encrypted on your device before upload; your face is deleted right after the identity match.</p>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Your Citrate account</title>${args.refreshUrl ? `<meta http-equiv="refresh" content="${KYC_CARD_REFRESH_SEC};url=${escapeHtml(args.refreshUrl)}"/>` : ''}<style>${PAGE_CSS}</style></head><body><div class="wrap">
${backLink ? `<a class="back" href="${escapeHtml(backLink)}">&larr; Back to the app</a>` : ''}
<h1>Your Citrate account</h1>
<p class="sub">One identity across every Citrate site &amp; app.</p>
${signedIn ? renderSessionCard(signedIn.who, signedIn.token) : ''}
<div class="card"><h2>Identity</h2>
  <div class="row"><span class="k">Email</span><span class="v">${email ? escapeHtml(email) : '<span class="badge muted">none</span>'}</span></div>
  <div class="row"><span class="k">Sign-in method</span><span class="v">${escapeHtml(signingMethod || 'passkey/wallet')}</span></div>
  <div class="row"><span class="k">Wallet</span><span class="v mono">${wallet ? escapeHtml(wallet) : '<span class="badge muted">not provisioned</span>'}</span></div>
</div>

${addPasskeyToken ? renderPasskeyCard(addPasskeyToken) : passkeyNeedsReauth ? renderPasskeyReauthCard() : ''}
<div class="card"><h2>Identity verification (KYC)</h2>
  <div class="row"><span class="k">Status</span><span class="v">${kycBadge}</span></div>
  ${kycCta}
</div>

<div class="card"><h2>Access tier</h2>
  <div class="row"><span class="k">Tier</span><span class="v">${escapeHtml(tierLabel(ent))}</span></div>
  ${ent?.expiresAt ? `<div class="row"><span class="k">Expires</span><span class="v">${escapeHtml(new Date(ent.expiresAt).toISOString().slice(0,10))}</span></div>` : ''}
  <p class="note">Your tier is read by every Citrate app from this account. Higher tiers (academic, confidential, org roles) are granted by Citrate.</p>
</div>
</div>${addPasskeyToken ? '<script src="/account/passkey.js" defer></script>' : ''}</body></html>`;
}

function renderPasskeyCard(token: string): string {
  return `<div class="card"><h2>Passkeys</h2>
  <button id="add-passkey" class="btn secondary" type="button" data-csrf="${escapeHtml(token)}">Add a passkey</button>
  <p id="add-passkey-status" class="note" role="status">Add a passkey to sign in to this account with your device instead of a code or password.</p>
</div>`;
}

function renderPasskeyReauthCard(): string {
  return `<div class="card"><h2>Passkeys</h2>
  <a class="btn secondary" href="/account/reauth">Confirm it's you to add a passkey</a>
  <p class="note">For your security, adding a passkey needs a sign-in from the last 5 minutes.</p>
</div>`;
}

function renderSignedOut(justSignedOut?: 'this' | 'all'): string {
  const lead =
    justSignedOut === 'all'
      ? "You're signed out of all sessions. Every browser and app must sign in again."
      : justSignedOut === 'this'
        ? "You're signed out on this browser."
        : "You're not signed in.";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>Your Citrate account</title><style>${PAGE_CSS}</style></head><body><div class="wrap">
<h1>Your Citrate account</h1>
<p class="sub">Sign in through any Citrate app, then return here to manage your account and verify your identity.</p>
<div class="card"><p class="note">${lead} Open a Citrate app (e.g. the explorer or dashboard), sign in, and use its "Manage account" link to come back here.</p>
<div class="actions"><a class="btn" href="${JOIN_URL}">Go to Citrate</a></div></div>
</div></body></html>`;
}

interface BrowserSession {
  jti: string;
  accountId?: string;
  authorizations?: Record<string, { grantId?: string; persistsLogout?: boolean } | undefined>;
  destroy(): Promise<void>;
}

/** Clear panva's session cookie (and its signature / legacy variants). */
function clearSessionCookie(
  ctx: { secure: boolean; cookies: { set(n: string, v: null, o: object): unknown } },
  name: string,
): void {
  for (const n of [name, `${name}.legacy`]) {
    ctx.cookies.set(n, null, { path: '/', sameSite: 'lax', signed: true, secure: ctx.secure, httpOnly: true });
  }
}

/** Options for {@link mountAccountRoute}. */
export interface AccountRouteOptions {
  /**
   * Authenticated hand-off store (item 2, 2026-08-06). When present, a
   * `?handoff=<nonce>` on `/account` resolves the acting subject from the nonce
   * the app minted at `POST /kyc/handoff`, IGNORING the browser cookie — so
   * "Manage account" opens the APP's account, not whichever one the browser
   * holds. Omitted → cookie-only behaviour, unchanged.
   */
  handoffStore?: HandoffStore;
  /**
   * The Sign out / Sign out of all sessions card and its POST routes
   * (ACCOUNT_SESSION_CONTROLS=1). Off: /account renders as before and the
   * routes are not mounted.
   */
  sessionControls?: boolean;
}

/**
 * Mount `GET /account` — the Account Hub. Reads the OIDC session (or a `?handoff=`
 * nonce, which wins); renders the user's identity, wallet, KYC status (+
 * Start/Finish CTA), and access tier. Optional `?return_to=<https
 * *.citrate.ai|*.vercel.app>` shows a back-link to the calling app.
 */
export function mountAccountRoute(
  provider: Provider,
  options: AccountRouteOptions = {},
): void {
  const handoffStore = options.handoffStore;
  const issuerOrigin = new URL(provider.issuer).origin;
  // panva's session cookie name (`_session` by default); not in its typings.
  const sessionCookie = (provider as unknown as { cookieName(n: string): string }).cookieName('session');

  const sessionControls = options.sessionControls === true;

  // POST /account/sign-out and /account/sign-out-all (ACCOUNT_SESSION_CONTROLS).
  if (sessionControls) provider.use(async (ctx, next) => {
    if (ctx.method !== 'POST' || (ctx.path !== '/account/sign-out' && ctx.path !== '/account/sign-out-all')) {
      return next();
    }
    const all = ctx.path === '/account/sign-out-all';
    ctx.set('cache-control', 'no-store');
    if (isCrossSite(ctx.req, issuerOrigin)) {
      ctx.status = 403;
      ctx.body = { error: 'invalid_request', reason: 'cross_site_forbidden' };
      return;
    }
    let session: BrowserSession | undefined;
    try {
      session = (await provider.Session.get(ctx)) as unknown as BrowserSession;
    } catch {
      session = undefined;
    }
    const form = await readForm(ctx.req);
    if (!session?.accountId) {
      ctx.status = 303;
      ctx.redirect('/account?signed_out=1');
      return;
    }
    if (!isValidAccountActionToken(session.jti, form.get('csrf'))) {
      ctx.status = 403;
      ctx.body = { error: 'invalid_request', reason: 'invalid_csrf_token' };
      return;
    }
    const accountId = session.accountId;
    if (all) {
      await endAllAccountSessions(provider, accountId);
    } else {
      for (const auth of Object.values(session.authorizations ?? {})) {
        if (auth?.grantId && !auth.persistsLogout) await revokeGrant(provider, auth.grantId);
      }
      getSessionBus().publish(accountId, { type: 'logout', sid: session.jti, at: Date.now() });
    }
    // Ending all sessions already destroyed this one; destroying again is a no-op.
    await session.destroy();
    clearSessionCookie(ctx, sessionCookie);
    ctx.status = 303;
    ctx.redirect(all ? '/account?signed_out=all' : '/account?signed_out=1');
  });

  provider.use(async (ctx, next) => {
    if (ctx.method !== 'GET' || ctx.path !== '/account') return next();

    // Authenticated hand-off wins over the cookie (item 2): a single-use,
    // subject-bound nonce the desktop app minted with its own access token. A
    // present-but-invalid nonce falls through to the cookie/signed-out render
    // (this is a read-only page — unlike /kyc/start there is no wrong-account
    // side effect to guard against, so a stale link simply shows the hub for
    // whoever the browser is, or the signed-out copy).
    let accountId: string | undefined;
    const handoffNonce = ctx.query['handoff'];
    if (handoffStore && typeof handoffNonce === 'string' && handoffNonce) {
      accountId = (await handoffStore.consume(handoffNonce)) ?? undefined;
    }
    let browser: { jti: string; accountId?: string; loginTs?: number } | undefined;
    try {
      browser = (await provider.Session.get(ctx)) as unknown as { jti: string; accountId?: string; loginTs?: number };
    } catch {
      browser = undefined;
    }
    if (!accountId) accountId = browser?.accountId;
    if (!accountId) {
      const flag = ctx.query['signed_out'];
      sendHtml(ctx.res, 200, renderSignedOut(flag === 'all' ? 'all' : flag === '1' ? 'this' : undefined));
      return;
    }

    // Resolve the same facts findAccount mints, directly (findById throws on a
    // non-UUID sub like a SIWE address — tolerate that).
    let rec;
    try {
      rec = await getUserStore().findById(accountId);
    } catch {
      rec = undefined;
    }
    const wallet = rec?.primaryWallet ?? predictedWalletForAccount(accountId);
    const claim = await getKycStore().get(accountId);
    const kyc = kycLive(claim);
    // The card also shows a verification under way (the claim is written only at a decision).
    const kycShown = kycDisplayState(kyc, kyc === 'verified' ? undefined : await inFlightCaseState(accountId));
    const ent = await resolveEntitlementClaim(
      accountId,
      wallet ?? null,
      rec?.email ?? null,
      kyc,
      rec?.emailVerified ?? false, // F-01: only a verified email matches a grant
    );
    const backLink = validatedBackLink(ctx.query['return_to']);
    // While a verification is under way the page reloads itself, so the badge follows the
    // decision. Only for this browser's own session: a hand-off link is single-use, so a reload
    // goes to plain /account (with the validated return link) on the browser's own cookie.
    const refreshUrl =
      (kycShown === 'started' || kycShown === 'pending') && browser?.accountId === accountId
        ? `/account${backLink ? `?return_to=${encodeURIComponent(backLink)}` : ''}`
        : undefined;
    // Adding a passkey acts on this browser's session, so it is offered only
    // when the account shown IS that session's account (not one opened through
    // a hand-off link) and is a user record that can hold a passkey.
    const ownSession = Boolean(rec) && browser?.accountId === accountId;
    const recent = ownSession && isRecentSignIn(browser?.loginTs);
    const addPasskeyToken = recent && browser ? accountActionToken(browser.jti) : undefined;
    const passkeyNeedsReauth = ownSession && !recent;
    // The sign-out actions act on this browser's session, so they are shown
    // only when the account on the page IS that session's account.
    const signedIn =
      sessionControls && browser?.accountId === accountId
        ? { who: rec?.email ?? wallet ?? accountId, token: accountActionToken(browser.jti) }
        : undefined;

    sendHtml(
      ctx.res,
      200,
      renderHub({
        email: rec?.email ?? null,
        signingMethod: rec?.lastSigningMethod ?? null,
        wallet,
        kyc: kycShown,
        verifiedAt: claim?.verified_at,
        refreshUrl,
        expiresAt: claim?.expires_at,
        ent,
        backLink,
        addPasskeyToken,
        passkeyNeedsReauth,
        signedIn,
      }),
    );
  });
}
