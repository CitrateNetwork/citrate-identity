/**
 * SIWE ↔ panva integration (IDP-S1.5).
 *
 * Mounts two routes on the provider's Koa app:
 *
 *   GET  /siwe/challenge → `{ nonce }`  (fresh, single-use, short TTL)
 *   POST /siwe/verify    → verify an EIP-4361 message and LOG THE USER IN
 *
 * How SIWE becomes an OIDC login (the panva integration, made real):
 *
 *   A) **Interaction-resume (the production OIDC path).** When an RP sends the
 *      user through `/auth`, panva creates an *interaction* and redirects the
 *      browser to it. The wallet UI then calls `/siwe/challenge` + `/siwe/verify`
 *      WITH that interaction's cookie present. On a valid signature we call
 *      `provider.interactionResult(req, res, { login: { accountId } })`, which
 *      is exactly how a username/password form would resume the flow — panva
 *      then mints the authorization code / ID token / access token through its
 *      normal machinery, and `findAccount` (config.ts) populates the
 *      `wallet_address` claim from the accountId.
 *
 *   B) **Direct-token (headless / API login).** When `/siwe/verify` is called
 *      WITHOUT an active interaction (no OIDC `/auth` in front of it — e.g. a
 *      CLI or a test asserting "a token is issued"), we mint a real RS256 OIDC
 *      ID token signed by the SAME JWKS the authority publishes, so it verifies
 *      against `/jwks`. Claims come from the same `findAccount`, so
 *      `wallet_address` is populated identically. This is not a fake token: it
 *      is signed by the authority key and carries the standard OIDC claims.
 *
 * Both paths share one verification core (`verifySiweLogin`) and one account
 * model (`findAccount`), so security checks and claims can never diverge.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import { randomBytes, randomUUID } from 'node:crypto';
import { SignJWT, importJWK, type JWK } from 'jose';
import type Provider from 'oidc-provider';
import type { Account } from 'oidc-provider';
import {
  CITRATE_CHAIN_ID,
  InMemoryNonceStore,
  SiweVerificationError,
  verifySiweLogin,
  type NonceStore,
  type VerifySiweResult,
} from './siwe.js';
import type { PublicClient } from 'viem';
import { isTrustedFirstPartyClient } from './config.js';
import { PQ_SIG_MEMBER, pqCosignCompact } from './dual-jws.js';

export interface SiweRouteOptions {
  /**
   * The authority host SIWE messages must be bound to (domain binding). Derived
   * from the issuer URL (e.g. `auth.citrate.ai`, or `127.0.0.1:PORT` in tests).
   */
  expectedDomain: string;
  /** Issuer URL — the `iss` of direct-path tokens and the SIWE message `uri`. */
  issuer: string;
  /** The RS256 signing JWK (private) the authority publishes via JWKS. */
  signingJwk: JWK;
  /**
   * The ML-DSA-65 signing JWK (private) the authority publishes via JWKS (AUTH-HARDEN). Every
   * direct-path id_token carries its detached ML-DSA-65 entry as `citrate_pq_sig`.
   */
  pqSigningJwk?: JWK;
  /** Nonce store (defaults to in-memory; Redis in multi-instance prod). */
  nonceStore?: NonceStore;
  /** Optional viem public client enabling EIP-1271 (smart-contract wallets). */
  publicClient?: PublicClient;
  /** Audience for direct-path tokens. Defaults to the explorer client. */
  audience?: string;
  /** ID-token lifetime for the direct path, seconds. */
  idTokenTtlSeconds?: number;
  /**
   * Chain the interaction page tells the wallet to bind the SIWE message to.
   * Defaults to {@link CITRATE_CHAIN_ID}; overridable for tests / other chains.
   */
  chainId?: number;
  /**
   * WalletConnect Cloud project id. When set, the interaction page additionally
   * offers the WalletConnect (QR / mobile) connector — it lazy-loads
   * `@walletconnect/ethereum-provider` from a CDN and `personal_sign`s the SAME
   * EIP-4361 message. When UNSET the WalletConnect button is omitted entirely and
   * only the injected (`window.ethereum`) connector is shown — injected login is
   * never blocked by a missing project id (not fail-closed).
   */
  walletConnectProjectId?: string;
  /**
   * FUA-IDENTITY-01 (SECREM-02): enable the out-of-band "Path B" direct ID-token
   * mint on `/siwe/verify` (a token signed by the authority JWKS for a caller
   * with NO active OIDC interaction — no PKCE, no consent, no redirect_uri). This
   * sidesteps the authorization-code machinery, so it is **disabled by default**
   * (fail closed). Enable ONLY for a deliberate headless/server integration, in
   * which case {@link audience} MUST name a registered first-party client so the
   * minted token is bound to a real RP. Browser RPs use the code flow (Path A)
   * and never need this.
   */
  allowDirectTokenGrant?: boolean;
  /**
   * True iff Google federation is configured (env `CITRATE_AA_GOOGLE_CLIENT_ID`
   * set). When true the interaction page renders an active "Continue with
   * Google" button on the Google tab; when false the tab still appears but
   * shows a one-line "not enabled" message. The actual /auth/google/* routes
   * are mounted in a follow-up WP — this flag only governs the UI.
   */
  googleEnabled?: boolean;
  /**
   * #87.3 — True iff the GitHub / Discord / X OAuth2 provider is configured (its
   * `CITRATE_AA_<P>_CLIENT_ID` + `_CLIENT_SECRET` are set). When true, the Social
   * panel renders an active "Continue with <provider>" button linking to
   * `/auth/<name>/start`; when false the button is omitted. Mirrors googleEnabled.
   */
  githubEnabled?: boolean;
  discordEnabled?: boolean;
  xEnabled?: boolean;
  /**
   * Build version surfaced in the interaction page footer (e.g. the package
   * version). Defaults to "dev" so tests don't need to thread it.
   */
  version?: string;
}

/** Read a JSON request body with a hard size cap (anti-DoS). */
async function readJson(req: IncomingMessage, maxBytes = 64 * 1024): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    size += buf.length;
    if (size > maxBytes) throw new Error('payload too large');
    chunks.push(buf);
  }
  if (chunks.length === 0) return {};
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(payload);
}

function sendHtml(
  res: ServerResponse,
  status: number,
  html: string,
  extraHeaders?: Record<string, string>,
): void {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    ...extraHeaders,
  });
  res.end(html);
}

/**
 * A random per-response CSP nonce (base64) for the single inline `<script>`
 * the interaction / consent pages ship, so the page can run under a strict
 * `script-src 'self' 'nonce-…'` with NO `'unsafe-inline'` and NO off-origin
 * source (ID-B-004). 128 bits of entropy per RFC-recommended minimum.
 */
function cspNonce(): string {
  return randomBytes(16).toString('base64');
}

/**
 * Build the Content-Security-Policy for the credential-entry surfaces. The
 * whole point (ID-B-004) is that NO third-party origin can execute script on
 * the auth origin: `script-src` is `'self'` plus the per-response nonce only —
 * esm.sh (or any CDN) is denied, and the vendored `/vendor/*.mjs` modules load
 * because they are same-origin. Inline `<style>` is still allowed (no secret
 * leaks through CSS here) but inline/injected `<script>` without the nonce is
 * rejected. `frame-ancestors 'none'` blocks clickjacking of the sign-in page.
 *
 * When the WalletConnect connector is enabled the page's provider (also
 * self-hosted, `/vendor/walletconnect-ethereum-provider.mjs`) must still reach
 * the WalletConnect relay / web3modal API at runtime — those are `connect-src`
 * (network) endpoints, NOT script sources, so they are allowed there only.
 */
function cspHeader(nonce: string, opts?: { walletConnect?: boolean }): string {
  const connectSrc = opts?.walletConnect
    ? "connect-src 'self' https://*.walletconnect.org https://*.walletconnect.com https://*.web3modal.org wss://*.walletconnect.org wss://*.walletconnect.com"
    : "connect-src 'self'";
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}'`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    connectSrc,
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "object-src 'none'",
  ].join('; ');
}

/** Minimal HTML-attribute/text escaping for the values we interpolate. */
function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Serialize a value as JSON safe to embed inside an inline `<script>` block
 * (FUA-IDENTITY-07). `JSON.stringify` does NOT escape `<`, `>`, `&`, U+2028, or
 * U+2029, so a value containing `</script>` would break out of the script
 * context. We escape those to their `\uXXXX` forms — still valid JS string
 * content, but inert as markup — so a hostile `client_id` (or any embedded
 * value) cannot inject script. Mirrors the standard "JSON for `<script>`" guard.
 */
export function jsonForScript(value: unknown): string {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

/**
 * Reject cross-site state-changing POSTs (FUA-IDENTITY-04 — login-CSRF /
 * forced-consent). The SIWE interaction (`/siwe/verify` Path A) and
 * `/consent/approve` mutate the cookie-bound interaction, so a cross-site POST
 * carrying the victim's interaction cookie must be refused. Returns `true` iff
 * the request is safe to act on:
 *   - `Sec-Fetch-Site` present (modern browsers, unforgeable by page JS): allow
 *     only `same-origin` / `none` (a top-level same-site navigation).
 *   - else fall back to `Origin`: allow only the authority's own origin.
 *   - no browser signals at all → a non-browser client (no ambient cookie / not
 *     a CSRF vector) → allow, so API clients and tests are unaffected.
 * RP origins are intentionally NOT allowed here: these are the authority's own
 * interaction pages, never driven cross-origin by an RP.
 */
function isSameOriginRequest(req: IncomingMessage, issuerOrigin: string): boolean {
  const header = (name: string): string | undefined => {
    const v = req.headers[name];
    return Array.isArray(v) ? v[0] : v;
  };
  const secFetchSite = header('sec-fetch-site');
  if (secFetchSite !== undefined) {
    return secFetchSite === 'same-origin' || secFetchSite === 'none';
  }
  const origin = header('origin');
  if (origin !== undefined) {
    return origin === issuerOrigin;
  }
  return true; // no browser signals → not a browser CSRF vector
}

/**
 * The branded `/interaction/:uid` login surface (WP-6 slice B).
 *
 * Four sign-in methods, served as one self-contained HTML document:
 *
 *   - **PASSKEY** — `/auth/webauthn/authenticate-{options,verify}`. Default
 *     tab. Discoverable credentials: `allowCredentials=[]` so the browser
 *     surfaces any resident credential the user has.
 *   - **EMAIL / PASSWORD** — `/auth/password/{login,register}`. Single form,
 *     "Sign in" + "Register" buttons.
 *   - **GOOGLE** — `/auth/google/start` (UI conditional on
 *     {@link SiweRouteOptions.googleEnabled}). When the env is unset, the
 *     tab is still rendered but shows the "not enabled" copy the §5
 *     acceptance bar names.
 *   - **SIWE** — preserves the existing EIP-4361 flow byte-for-byte: same
 *     `/siwe/challenge` → `/siwe/verify` → `interactionResult` path the
 *     prior page drove, same connector IDs (`signin-injected`,
 *     `signin-walletconnect`) the SIWE e2e test asserts on.
 *
 * The visual system is the explorer's `scan.css` tokens verbatim — warm
 * paper canvas (`#f1eee6`), Citrate accent green (`#8ecc09`), 6px buttons,
 * 9px cards, the evergreen sticky header. Fonts are self-hosted from
 * `/fonts/*` (no CDN); brand SVGs from `/brand/*` (no inline placeholders).
 *
 * The page is dependency-free plain HTML + JS. The SIWE e2e test does not
 * load this page in a browser — it performs the SIWE flow over HTTP with
 * a viem EOA — but this page is the real human surface for the same flow.
 */
function renderInteractionPage(opts: {
  uid: string;
  domain: string;
  uri: string;
  chainId: number;
  statement: string;
  /** A friendly name for the app being signed into (the client_id). */
  clientId: string;
  /** WalletConnect Cloud project id, or undefined to hide that connector. */
  walletConnectProjectId?: string;
  /** True iff `/auth/google/start` is mounted and ready (env was set). */
  googleEnabled: boolean;
  /** #87.3 — True iff the github/discord/x OAuth2 provider is mounted (env set). */
  githubEnabled: boolean;
  discordEnabled: boolean;
  xEnabled: boolean;
  /** Footer build-version string. */
  version: string;
  /** Per-response CSP nonce for the inline `<script>` (ID-B-004). */
  cspNonce: string;
}): string {
  // Values that land inside the inline script as JSON literals. The
  // walletConnectProjectId is included only when configured; its presence is
  // what the page uses to decide whether to render the WalletConnect button.
  // FUA-IDENTITY-07: serialize for the inline <script> with jsonForScript (not
  // raw JSON.stringify) so a hostile clientId / value cannot break out of the
  // script context.
  const cfg = jsonForScript({
    uid: opts.uid,
    domain: opts.domain,
    uri: opts.uri,
    chainId: opts.chainId,
    statement: opts.statement,
    clientId: opts.clientId,
    walletConnectProjectId: opts.walletConnectProjectId ?? null,
  });
  const hasWalletConnect = Boolean(opts.walletConnectProjectId);
  const googleEnabled = opts.googleEnabled;
  const githubEnabled = opts.githubEnabled ?? false;
  const discordEnabled = opts.discordEnabled ?? false;
  const xEnabled = opts.xEnabled ?? false;
  const anySocialEnabled = Boolean(googleEnabled || githubEnabled || discordEnabled || xEnabled);

  // The custom 1.5-stroke `currentColor` icon glyphs lifted verbatim from
  // citrate-explorer/src/scan/icons.tsx. Inlined as SVG strings to avoid
  // shipping a runtime icon dependency.
  const ICON_KEY = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="8" cy="8" r="4"/><path d="M10.8 10.8 L20 20 M17 17 L19 15 M14.5 14.5 L16.5 12.5"/></svg>';
  const ICON_MAIL = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7 L12 13 L21 7"/></svg>';
  const ICON_GOOGLE = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7 v10 M7 12 h10"/></svg>';
  const ICON_WALLET = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="6" width="18" height="13" rx="2.5"/><path d="M3 10 H21 M16.5 14 h.01"/></svg>';
  const ICON_SHIELD = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3 L19 6 V11 c0 5-3 8-7 10 c-4-2-7-5-7-10 V6 Z"/><path d="M9 12 L11 14 L15 9.5"/></svg>';
  const ICON_CHECK = '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5 L10 17.5 L19 7"/></svg>';
  // #87.3 — provider brand marks. Monochrome `currentColor` glyphs to match the rest of the
  // interaction UI (the existing ICON_GOOGLE is a stylised glyph too, not the multicolour G).
  const ICON_SOCIAL = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="9" cy="8" r="3"/><circle cx="17" cy="10" r="2.3"/><path d="M4 19 c0-3 2.2-5 5-5 s5 2 5 5 M15.5 19 c0-2 1-3.5 3-3.5 s2.5 1.5 2.5 3.5"/></svg>';
  const ICON_X = '<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true"><path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24h-6.66l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231 5.45-6.231Zm-1.161 17.52h1.833L7.084 4.126H5.117l11.966 15.644Z"/></svg>';
  const ICON_GITHUB = '<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true"><path d="M12 2C6.48 2 2 6.58 2 12.26c0 4.5 2.87 8.32 6.84 9.67.5.1.68-.22.68-.49 0-.24-.01-.87-.01-1.71-2.78.62-3.37-1.37-3.37-1.37-.45-1.18-1.11-1.5-1.11-1.5-.91-.64.07-.62.07-.62 1 .07 1.53 1.06 1.53 1.06.89 1.56 2.34 1.11 2.91.85.09-.66.35-1.11.63-1.37-2.22-.26-4.56-1.14-4.56-5.06 0-1.12.39-2.03 1.03-2.75-.1-.26-.45-1.3.1-2.71 0 0 .84-.28 2.75 1.05a9.36 9.36 0 0 1 2.5-.34c.85 0 1.71.12 2.5.34 1.91-1.33 2.75-1.05 2.75-1.05.55 1.41.2 2.45.1 2.71.64.72 1.03 1.63 1.03 2.75 0 3.93-2.34 4.79-4.57 5.05.36.32.68.94.68 1.9 0 1.37-.01 2.48-.01 2.82 0 .27.18.6.69.49A10.02 10.02 0 0 0 22 12.26C22 6.58 17.52 2 12 2Z"/></svg>';
  const ICON_DISCORD = '<svg viewBox="0 0 24 24" width="18" height="18" fill="currentColor" aria-hidden="true"><path d="M20.317 4.369A19.79 19.79 0 0 0 15.446 3c-.21.375-.454.88-.622 1.28a18.27 18.27 0 0 0-5.649 0A12.6 12.6 0 0 0 8.552 3 19.74 19.74 0 0 0 3.677 4.37C.99 8.36.26 12.25.626 16.09a19.9 19.9 0 0 0 6.06 3.05c.49-.67.926-1.38 1.3-2.13-.714-.27-1.4-.6-2.045-.99.171-.126.34-.257.502-.39a14.2 14.2 0 0 0 12.114 0c.164.14.332.27.502.39-.647.39-1.334.72-2.048.99.375.75.81 1.46 1.3 2.13a19.85 19.85 0 0 0 6.062-3.05c.43-4.45-.732-8.31-3.06-11.72ZM8.02 13.75c-1.183 0-2.157-1.09-2.157-2.42 0-1.33.955-2.42 2.157-2.42 1.21 0 2.176 1.1 2.157 2.42 0 1.33-.955 2.42-2.157 2.42Zm7.96 0c-1.183 0-2.157-1.09-2.157-2.42 0-1.33.955-2.42 2.157-2.42 1.21 0 2.176 1.1 2.157 2.42 0 1.33-.946 2.42-2.157 2.42Z"/></svg>';

  return `<!doctype html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sign in to Citrate</title>
<style>
/* Self-hosted brand fonts — no Google CDN, no leaks, CSP-tight. */
@font-face { font-family: 'Geist'; src: url('/fonts/Geist-Regular.woff2') format('woff2'); font-weight: 400; font-style: normal; font-display: swap; }
@font-face { font-family: 'Geist'; src: url('/fonts/Geist-Medium.woff2') format('woff2'); font-weight: 500; font-style: normal; font-display: swap; }
@font-face { font-family: 'Geist'; src: url('/fonts/Geist-SemiBold.woff2') format('woff2'); font-weight: 600; font-style: normal; font-display: swap; }
@font-face { font-family: 'Geist Mono'; src: url('/fonts/GeistMono-Regular.woff2') format('woff2'); font-weight: 400; font-style: normal; font-display: swap; }
@font-face { font-family: 'Geist Mono'; src: url('/fonts/GeistMono-Medium.woff2') format('woff2'); font-weight: 500; font-style: normal; font-display: swap; }
@font-face { font-family: 'Space Grotesk'; src: url('/fonts/SpaceGrotesk.ttf') format('truetype'); font-weight: 100 900; font-style: normal; font-display: swap; }
@font-face { font-family: 'Cormorant'; src: url('/fonts/Cormorant.ttf') format('truetype'); font-weight: 300 700; font-style: normal; font-display: swap; }

/* Design tokens — lifted verbatim from citrate-explorer/src/scan/scan.css
   light theme (lines 22-53). The same warm paper canvas + Citrate accent
   green visual system the explorer ships, so the two surfaces agree. */
:root {
  --font-display: 'Space Grotesk', system-ui, sans-serif;
  --font-sans: 'Geist', system-ui, -apple-system, "Segoe UI", sans-serif;
  --font-mono: 'Geist Mono', ui-monospace, "SF Mono", Menlo, monospace;
  --font-serif: 'Cormorant', Georgia, "Times New Roman", serif;
  --tr-eyebrow: 0.14em;
  --r-1: 6px; --r-2: 9px; --r-pill: 999px;
  --canvas:        #f1eee6;
  --surface:       #faf8f3;
  --surface-2:     #ffffff;
  --surface-sunk:  #ecebe4;
  --border:        #dbdcd5;
  --border-2:      #e6e5df;
  --border-strong: #c3c4be;
  --text-1:        #0e0f0c;
  --text-2:        #555851;
  --text-3:        #8a8c84;
  --accent:        #8ecc09;
  --accent-deep:   #5a8205;
  --accent-text:   #4f7304;
  --accent-tint:   #e8f3c6;
  --danger:        #a72414;
  --danger-bg:     #f6e1de;
  --header-bg:     #0f2a1a;
  --header-fg:     #f1eee6;
  --header-fg-2:   #9db8a6;
  --header-border: rgba(205,231,214,.12);
  --header-field:  rgba(255,255,255,.06);
  --shadow-lift:   0 14px 38px -18px rgba(14,15,12,.30), 0 0 0 1px var(--border);
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  background: var(--canvas); color: var(--text-1);
  font-family: var(--font-sans);
  -webkit-font-smoothing: antialiased;
  text-rendering: optimizeLegibility;
  min-height: 100vh; display: flex; flex-direction: column;
}
button { font-family: inherit; cursor: pointer; }
input { font-family: inherit; }
::selection { background: var(--accent); color: #0e0f0c; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

/* Eyebrow — Geist Mono 11px uppercase letter-spaced. */
.eyebrow {
  font-family: var(--font-mono);
  font-size: 11px; font-weight: 500;
  letter-spacing: var(--tr-eyebrow); text-transform: uppercase;
  color: var(--accent-text);
}

/* Sticky evergreen header. */
.hdr {
  position: sticky; top: 0; z-index: 60;
  background: var(--header-bg); color: var(--header-fg);
  border-bottom: 1px solid var(--header-border);
  height: 64px; display: flex; align-items: center; gap: 18px;
  padding: 0 20px;
}
.hdr-logo { display: flex; align-items: center; gap: 10px; flex-shrink: 0; }
.hdr-logo img { height: 24px; display: block; }
.hdr-right { margin-left: auto; display: flex; align-items: center; gap: 12px; }
.chainbadge {
  display: flex; align-items: center; gap: 9px;
  padding: 5px 11px; border-radius: var(--r-pill);
  border: 1px solid var(--header-border);
  font-size: 12px; font-family: var(--font-mono);
}
.chainbadge .dot {
  width: 7px; height: 7px; border-radius: 50%;
  background: var(--accent);
  box-shadow: 0 0 0 3px rgba(142,204,9,.2);
}
.chainbadge .k { color: var(--header-fg-2); }
.chainbadge .v { color: var(--header-fg); font-variant-numeric: tabular-nums; }

/* Main + card. */
.main { flex: 1; display: flex; align-items: center; justify-content: center; padding: 40px 24px; }
.card {
  width: 100%; max-width: 28rem;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--r-2);
  box-shadow: var(--shadow-lift);
  padding: 28px 28px 24px;
}
.card .app-chip {
  display: inline-flex; align-items: center; gap: 6px;
  font-family: var(--font-mono); font-size: 11px; font-weight: 500;
  letter-spacing: 0.03em; text-transform: uppercase;
  color: var(--accent-text);
  background: var(--accent-tint);
  border: 1px solid color-mix(in srgb, var(--accent) 40%, transparent);
  border-radius: var(--r-pill);
  padding: 3px 9px;
}
h1 {
  font-family: var(--font-display); font-weight: 500;
  font-size: 30px; line-height: 1.15; letter-spacing: -0.015em;
  color: var(--text-1);
  margin: 14px 0 8px;
}
.lede {
  font-family: var(--font-serif); font-weight: 400;
  font-size: 16px; line-height: 1.45;
  color: var(--text-2);
  margin: 0 0 22px;
}

/* Method tabs. */
.tabs {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 6px;
  border: 1px solid var(--border);
  background: var(--surface-sunk);
  border-radius: var(--r-1);
  padding: 4px;
  margin-bottom: 22px;
}
.tabs button {
  height: 34px; padding: 0 6px;
  border: 1px solid transparent;
  background: transparent;
  border-radius: 4px;
  font-family: var(--font-mono); font-size: 11px; font-weight: 500;
  letter-spacing: var(--tr-eyebrow); text-transform: uppercase;
  color: var(--text-2);
  display: inline-flex; align-items: center; justify-content: center; gap: 6px;
  transition: background .15s, color .15s, border-color .15s;
}
.tabs button:hover { color: var(--text-1); }
.tabs button[aria-selected="true"] {
  background: var(--surface-2);
  color: var(--accent-text);
  border-color: var(--border);
  box-shadow: 0 1px 2px rgba(14,15,12,.06);
}

.panel { display: none; }
.panel[data-active="true"] { display: block; }

/* Buttons + inputs. */
.btn {
  height: 38px; padding: 0 16px;
  border-radius: var(--r-1); border: 1px solid var(--border);
  background: var(--surface-2); color: var(--text-1);
  font-weight: 500; font-size: 13.5px;
  display: inline-flex; align-items: center; justify-content: center; gap: 8px;
  transition: border-color .15s ease-out, background .15s ease-out;
  width: 100%;
}
.btn:hover:not(:disabled) { border-color: var(--border-strong); }
.btn.primary {
  background: var(--accent); border-color: var(--accent);
  color: #112005; font-weight: 600;
}
.btn.primary:hover:not(:disabled) { filter: brightness(1.04); }
.btn.ghost { background: transparent; border-color: transparent; color: var(--text-2); }
.btn:disabled { opacity: 0.5; cursor: default; }

.field { display: grid; gap: 6px; margin-bottom: 12px; }
.field label {
  font-family: var(--font-mono);
  font-size: 11px; font-weight: 500;
  letter-spacing: var(--tr-eyebrow); text-transform: uppercase;
  color: var(--text-3);
}
.field input {
  height: 38px; padding: 0 12px;
  border-radius: var(--r-1); border: 1px solid var(--border);
  background: var(--surface-2); color: var(--text-1);
  font-size: 14px;
  transition: border-color .15s, background .15s;
}
.field input:focus { outline: none; border-color: var(--accent); }
.actions { display: grid; gap: 10px; margin-top: 4px; }
.row { display: flex; gap: 8px; align-items: center; justify-content: space-between; }

.altlink { display: block; text-align: center; margin-top: 12px; font-size: 13px; color: var(--text-2); background: none; border: none; cursor: pointer; }
.altlink:hover { color: var(--accent-text); }

.note {
  display: flex; gap: 9px; padding: 12px 13px;
  border-radius: var(--r-1);
  font-size: 13px; line-height: 1.5;
  color: var(--text-2);
  background: var(--surface-sunk);
  border: 1px solid var(--border-2);
}
.note .ic { flex-shrink: 0; color: var(--text-3); margin-top: 1px; }

#status {
  margin-top: 14px; min-height: 1.2rem;
  color: var(--text-2); font-size: 13px; line-height: 1.45;
  white-space: pre-wrap;
}
#status.error { color: var(--danger); }

/* Connected hint shown by the SIWE flow when an EOA address is in scope. */
.connected {
  display: none; align-items: center; gap: 8px;
  margin-bottom: 12px; padding: 10px 12px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: var(--r-1);
  font-size: 13px;
}
.connected.show { display: flex; }
.connected .addr { font-family: var(--font-mono); color: var(--text-1); }
/* R1 / TD-EW-A: pre-audit small-value notice — visible wherever the
   smart wallet is presented. */
.audit-note { color: var(--warning); }
.audit-note svg { color: var(--warning); }

/* Footer eyebrow row. */
.footer-eyebrow {
  margin: 18px auto 28px;
  font-family: var(--font-mono);
  font-size: 11px; font-weight: 500;
  letter-spacing: var(--tr-eyebrow); text-transform: uppercase;
  color: var(--text-3);
  text-align: center;
}
.footer-eyebrow .sep { margin: 0 8px; color: var(--border-strong); }

@media (prefers-reduced-motion: reduce) {
  * { transition-duration: .001ms !important; }
}

/* Narrow viewports (phones): 4-column tab row squishes the icons + labels
   under ~480px. Drop to a 2×2 grid + tighter card padding so the whole
   card still fits in the viewport without horizontal scroll. */
@media (max-width: 480px) {
  .main { padding: 16px 12px; }
  .card { padding: 20px 18px 18px; }
  h1 { font-size: 26px; }
  .lede { font-size: 15px; margin-bottom: 18px; }
  .tabs {
    grid-template-columns: repeat(2, 1fr);
    gap: 4px;
  }
  .tabs button { height: 38px; }
  .field input { font-size: 16px; } /* iOS Safari avoids autozoom at >=16px */
  .footer-eyebrow { font-size: 10px; }
}

/* Very narrow (<360px, old/small phones): single column. */
@media (max-width: 360px) {
  .tabs { grid-template-columns: 1fr; }
  .tabs button { height: 36px; }
}
</style>
</head>
<body>
<header class="hdr" role="banner">
  <div class="hdr-logo">
    <img src="/brand/citrate-wordmark-white.svg" alt="Citrate" />
  </div>
  <div class="hdr-right">
    <div class="chainbadge" aria-label="Citrate chain ${opts.chainId}">
      <span class="dot" aria-hidden="true"></span>
      <span class="k">CHAIN</span>
      <span class="v">${opts.chainId}</span>
    </div>
  </div>
</header>

<main class="main">
  <div style="width: 100%; max-width: 28rem;">
    <section class="card" aria-label="Sign in or register">
      <div class="eyebrow" aria-hidden="true">SIGN IN OR REGISTER</div>
      <h1>Welcome to Citrate</h1>
      <p class="lede">Continue to <span class="app-chip" id="app-name">${escapeHtml(opts.clientId)}</span> &mdash; a secure, embedded wallet is created for you on the Citrate network. <span class="audit-note">Citrate smart wallets are pre-audit: small-value only &mdash; audit pending.</span></p>

      <div class="tabs" role="tablist" aria-label="Sign-in methods" data-default-tab="passkey">
        <button id="tab-passkey" role="tab" aria-controls="panel-passkey" aria-selected="true" data-method="passkey">${ICON_KEY}<span>Passkey</span></button>
        <button id="tab-password" role="tab" aria-controls="panel-password" aria-selected="false" data-method="password">${ICON_MAIL}<span>Email</span></button>
        <button id="tab-google" role="tab" aria-controls="panel-google" aria-selected="false" data-method="google">${ICON_SOCIAL}<span>Social</span></button>
        <button id="tab-siwe" role="tab" aria-controls="panel-siwe" aria-selected="false" data-method="siwe">${ICON_WALLET}<span>Wallet</span></button>
      </div>

      <!-- Passkey panel — default active. -->
      <div id="panel-passkey" class="panel" role="tabpanel" aria-labelledby="tab-passkey" data-active="true">
        <p class="note">${ICON_SHIELD}<span>If you've added a passkey to your device for Citrate, your browser will offer it. No password, no phishing.</span></p>
        <div class="actions">
          <button id="signin-passkey" class="btn primary" type="button">Continue with passkey</button>
        </div>
        <button id="signup-passkey" class="altlink" type="button" aria-expanded="false" aria-controls="passkey-signup">New to Citrate? Create an account with a passkey.</button>
        <!-- Creating an account is its own action and needs a verified email (2026-11-13):
             a failed or dismissed sign-in never leads here by itself. -->
        <div id="passkey-signup" hidden>
          <div class="eyebrow" aria-hidden="true">CREATE AN ACCOUNT WITH A PASSKEY</div>
          <p class="note">${ICON_MAIL}<span>Enter your email. We'll send a 6-digit code to confirm it, then your device creates a passkey for this account. If the email already has a Citrate account, the passkey is added to it.</span></p>
          <form id="form-passkey-signup" novalidate>
            <div class="field">
              <label for="signup-passkey-email">Email</label>
              <input id="signup-passkey-email" name="email" type="email" autocomplete="email" required />
            </div>
            <div class="field" id="signup-passkey-code-field" hidden>
              <label for="signup-passkey-code">6-digit code</label>
              <input id="signup-passkey-code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]*" maxlength="6" placeholder="000000" style="letter-spacing:.35em;font-family:var(--font-mono)" />
            </div>
            <div class="actions">
              <button id="signup-passkey-submit" class="btn" type="submit">Send code</button>
            </div>
          </form>
        </div>
      </div>

      <!-- Email / password panel. -->
      <div id="panel-password" class="panel" role="tabpanel" aria-labelledby="tab-password" data-active="false">
        <form id="form-password" novalidate>
          <div class="field">
            <label for="pw-email">Email</label>
            <input id="pw-email" name="email" type="email" autocomplete="email" required />
          </div>
          <div class="field">
            <label for="pw-password">Password</label>
            <input id="pw-password" name="password" type="password" autocomplete="current-password" minlength="8" required />
            <p class="note" style="margin-top:6px">Same email &amp; password either way (min 8 characters). New here? Pick <strong>Create account</strong> — or just sign in and we'll set it up.</p>
          </div>
          <div class="actions" style="display:grid;grid-template-columns:1fr 1fr;gap:8px">
            <button id="signin-password" class="btn primary" type="submit">Sign in</button>
            <button id="register-password" class="btn" type="button">Create account</button>
          </div>
        </form>
      </div>

      <!-- Verified-email panel (#87.1) — shown programmatically after register/login returns
           {status:"verification_required"}. The ONLY path that binds the email + mints a session
           is POST /auth/password/verify {email,code}; until then no email/wallet/grant binds. Not
           a tab (no data-method) — the JS toggles data-active and moves focus here. -->
      <div id="panel-verify" class="panel" role="region" aria-label="Confirm your email" data-active="false">
        <div class="eyebrow" aria-hidden="true">CONFIRM YOUR EMAIL</div>
        <p class="note">${ICON_MAIL}<span>We emailed a 6-digit code to <strong id="verify-email"></strong>. Enter it to confirm you own this address &mdash; this is what stops anyone signing up with an email that isn't theirs.</span></p>
        <form id="form-verify" novalidate>
          <div class="field">
            <label for="verify-code">6-digit code</label>
            <input id="verify-code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]*" maxlength="6" placeholder="000000" required style="letter-spacing:.35em;font-family:var(--font-mono)" />
          </div>
          <div class="actions">
            <button id="verify-submit" class="btn primary" type="submit">Confirm email</button>
          </div>
        </form>
        <button id="verify-resend" class="altlink" type="button">Didn't get it? Resend the code.</button>
        <button id="verify-back" class="altlink" type="button">Use a different email</button>
      </div>

      <!-- Social panel (#87.3) — each provider button renders only when its env is set.
           Google keeps the primary style + its stable #signin-google id (e2e asserts on it);
           the OAuth2 providers (github/discord/x) link to /auth/<name>/start exactly like Google.
           An X login proves a handle but no email, so those users complete the verified-email
           step before any email/grant binds — see /auth/password/verify below. -->
      <div id="panel-google" class="panel" role="tabpanel" aria-labelledby="tab-google" data-active="false">
        ${
          anySocialEnabled
            ? `<div class="actions" style="display:flex;flex-direction:column;gap:8px">
                 ${googleEnabled ? `<a id="signin-google" class="btn primary" href="/auth/google/start" rel="noopener">${ICON_GOOGLE}<span>Continue with Google</span></a>` : ''}
                 ${githubEnabled ? `<a id="signin-github" class="btn" href="/auth/github/start" rel="noopener">${ICON_GITHUB}<span>Continue with GitHub</span></a>` : ''}
                 ${discordEnabled ? `<a id="signin-discord" class="btn" href="/auth/discord/start" rel="noopener">${ICON_DISCORD}<span>Continue with Discord</span></a>` : ''}
                 ${xEnabled ? `<a id="signin-x" class="btn" href="/auth/x/start" rel="noopener">${ICON_X}<span>Continue with X</span></a>` : ''}
               </div>
               <p class="note" style="margin-top:12px">${ICON_SHIELD}<span>We only ever record an email a provider has verified you own. X doesn't share email &mdash; you'll add and verify one after.</span></p>`
            : `<p class="note">${ICON_SHIELD}<span>Social sign-in is not enabled on this server. Use a passkey, email + password, or your wallet to continue.</span></p>`
        }
      </div>

      <!-- SIWE panel — the existing EIP-4361 flow, restyled. Preserves the
           injected/walletconnect button IDs the SIWE e2e test asserts on. -->
      <div id="panel-siwe" class="panel" role="tabpanel" aria-labelledby="tab-siwe" data-active="false">
        <div class="connected" id="connected" role="status">
          ${ICON_WALLET}<span>Connected as <span class="addr" id="connected-addr"></span></span>
        </div>
        <div class="actions">
          <button id="signin-injected" class="btn primary" type="button">Connect a browser wallet</button>
          ${hasWalletConnect ? '<button id="signin-walletconnect" class="btn" type="button">Use WalletConnect (mobile / QR)</button>' : ''}
        </div>
        <p class="note" style="margin-top: 12px;">${ICON_SHIELD}<span>You'll sign a Sign-In with Ethereum (EIP-4361) message bound to <span style="font-family: var(--font-mono);">${escapeHtml(opts.domain)}</span> on chain ${opts.chainId}. It proves you control your address &mdash; never a transaction.</span></p>
      </div>

      <!-- Post-signin wallet interstitial (EW-S1 WP-6 item 23): shown in
           place of the method tabs once a sign-in/signup response carries
           the predicted smart-wallet address, so the user SEES their
           Citrate wallet before leaving for the relying party. -->
      <div id="panel-wallet-success" class="panel" role="region" aria-label="Your Citrate wallet" data-active="false">
        <div class="eyebrow" aria-hidden="true">YOUR CITRATE WALLET</div>
        <p class="note">${ICON_CHECK}<span>You're signed in. This is your Citrate smart-wallet address &mdash; the same address on every device you link.</span></p>
        <div class="connected" role="status" style="display:flex">
          ${ICON_WALLET}<span class="addr" id="wallet-success-addr"></span>
        </div>
        <p class="note audit-note">${ICON_SHIELD}<span>Small-value only &mdash; the Citrate wallet contracts are awaiting external audit.</span></p>

        <!-- WP-10 item 23/31: optional guardian nomination, stored now and
             installed on-chain with the wallet's first deploy. -->
        <div id="guardian-setup">
          <button id="guardian-toggle" class="altlink" type="button">Add recovery guardians (optional)</button>
          <div id="guardian-form" style="display:none">
            <p class="note">${ICON_SHIELD}<span>Nominate 2&ndash;3 wallet addresses of people you trust. If you lose this passkey, M of them can approve a rotation to a new one. Citrate is never a guardian.</span></p>
            <div class="field"><label for="guardian-1">Guardian 1</label><input id="guardian-1" type="text" placeholder="0x&hellip;" autocomplete="off" /></div>
            <div class="field"><label for="guardian-2">Guardian 2</label><input id="guardian-2" type="text" placeholder="0x&hellip;" autocomplete="off" /></div>
            <div class="field"><label for="guardian-3">Guardian 3 (optional)</label><input id="guardian-3" type="text" placeholder="0x&hellip;" autocomplete="off" /></div>
            <div class="field"><label for="guardian-threshold">Approvals required</label>
              <select id="guardian-threshold"><option value="2" selected>2</option><option value="1">1</option><option value="3">3</option></select>
            </div>
            <div class="actions">
              <button id="guardian-save" class="btn" type="button">Save guardians</button>
            </div>
            <p id="guardian-status" role="status" aria-live="polite"></p>
          </div>
        </div>

        <div class="actions">
          <button id="wallet-success-continue" class="btn primary" type="button">Continue</button>
        </div>
      </div>

      <p id="status" role="status" aria-live="polite"></p>
    </section>

    <p class="footer-eyebrow">${escapeHtml(opts.domain)}<span class="sep">·</span>CHAIN ${opts.chainId}<span class="sep">·</span>VERSION ${escapeHtml(opts.version)}</p>
  </div>
</main>

<script nonce="${opts.cspNonce}">
const CFG = ${cfg};
const statusEl = document.getElementById('status');

function setStatus(msg, isError) {
  statusEl.textContent = msg || '';
  statusEl.classList.toggle('error', Boolean(isError));
}
function describeError(err) {
  if (err && (err.code === 4001 || err.code === 'ACTION_REJECTED')) {
    return 'You declined the request. Try again when ready.';
  }
  return (err && err.message ? err.message : String(err));
}

// --- Tab switching. ---
const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
const panels = Array.from(document.querySelectorAll('[role="tabpanel"]'));
function activate(method) {
  tabs.forEach((t) => t.setAttribute('aria-selected', t.dataset.method === method ? 'true' : 'false'));
  panels.forEach((p) => p.setAttribute('data-active', p.id === 'panel-' + method ? 'true' : 'false'));
  setStatus('');
}
tabs.forEach((t) => t.addEventListener('click', () => activate(t.dataset.method)));

// --- Post-signin wallet interstitial (WP-6 item 23). ---
// When the sign-in/signup response carries the predicted smart-wallet
// address, show it (with the pre-audit small-value notice) BEFORE
// resuming the OIDC flow; the user clicks Continue to head to the RP.
// Without a walletAddress (AA env not configured) redirect immediately —
// the pre-change behaviour.
function finishSignin(body) {
  if (!body.walletAddress) { window.location = body.redirectTo; return; }
  document.querySelector('.tabs').style.display = 'none';
  panels.forEach((p) => p.setAttribute('data-active', 'false'));
  document.getElementById('wallet-success-addr').textContent = body.walletAddress;
  const successPanel = document.getElementById('panel-wallet-success');
  successPanel.setAttribute('data-active', 'true');
  const cont = document.getElementById('wallet-success-continue');
  cont.addEventListener('click', () => { cont.disabled = true; window.location = body.redirectTo; });
  setStatus('');
}

// --- WP-10: guardian nomination on the wallet success panel. ---
const guardianToggle = document.getElementById('guardian-toggle');
guardianToggle.addEventListener('click', () => {
  const form = document.getElementById('guardian-form');
  const open = form.style.display !== 'none';
  form.style.display = open ? 'none' : 'block';
  guardianToggle.textContent = open
    ? 'Add recovery guardians (optional)'
    : 'Hide recovery guardians';
});
document.getElementById('guardian-save').addEventListener('click', async () => {
  const saveBtn = document.getElementById('guardian-save');
  const statusEl2 = document.getElementById('guardian-status');
  const guardians = ['guardian-1', 'guardian-2', 'guardian-3']
    .map((id) => document.getElementById(id).value.trim())
    .filter((v) => v !== '');
  const threshold = Number(document.getElementById('guardian-threshold').value);
  saveBtn.disabled = true;
  statusEl2.textContent = 'Saving…';
  try {
    const res = await fetch('/auth/guardians', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ guardians, threshold }),
    });
    const out = await res.json();
    if (!res.ok) {
      statusEl2.textContent = 'Could not save: ' + (out.reason || out.error || res.status);
      saveBtn.disabled = false;
      return;
    }
    statusEl2.textContent = 'Guardians saved — they activate with your wallet\\u2019s first transaction.';
  } catch (err) {
    statusEl2.textContent = 'Error: ' + describeError(err);
    saveBtn.disabled = false;
  }
});

// --- PASSKEY flow (/auth/webauthn/authenticate-{options,verify}). ---
// A failed or dismissed passkey prompt is reported as such. It never leads into
// creating an account: the passkey may be on another device (choose "use a phone
// or tablet" in the browser prompt), or the account may use another method.
function passkeyNotFound(prefix) {
  setStatus((prefix ? prefix + ' ' : '') + 'No passkey was used. If your passkey is on another device, choose "use a phone or tablet" in the prompt. Otherwise sign in with the method you used before (Email, Social or Wallet).', true);
}

const passkeyBtn = document.getElementById('signin-passkey');
passkeyBtn.addEventListener('click', async () => {
  passkeyBtn.disabled = true;
  try {
    if (!window.PublicKeyCredential) {
      setStatus('This browser does not support passkeys.', true);
      passkeyBtn.disabled = false; return;
    }
    setStatus('Asking your device to pick a passkey…');
    const optsRes = await fetch('/auth/webauthn/authenticate-options', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'content-type': 'application/json' }, body: '{}',
    });
    if (!optsRes.ok) {
      const err = await optsRes.json().catch(() => ({}));
      const reason = (err.reason || '') + '';
      setStatus('Could not start passkey sign-in: ' + (reason || optsRes.status), true);
      passkeyBtn.disabled = false; return;
    }
    const options = await optsRes.json();
    // SimpleWebAuthn's browser helper would do this for us; inlined to keep
    // the page dependency-free.
    const publicKey = {
      ...options,
      challenge: b64uToBuf(options.challenge),
      allowCredentials: (options.allowCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) })),
    };
    const assertion = await navigator.credentials.get({ publicKey });
    if (!assertion) {
      passkeyNotFound('');
      passkeyBtn.disabled = false; return;
    }
    const response = serializeAssertion(assertion);
    setStatus('Verifying…');
    const verifyRes = await fetch('/auth/webauthn/authenticate-verify', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ response }),
    });
    const result = await verifyRes.json();
    if (!verifyRes.ok || !result.redirectTo) {
      const reason = (result.reason || result.error || '') + '';
      if (/no.*passkey|no.*credential|unknown.*credential|not.*found|not.*registered/i.test(reason)) {
        passkeyNotFound('That passkey isn’t registered with Citrate.');
      } else {
        setStatus('Passkey sign-in failed: ' + (reason || verifyRes.status), true);
      }
      passkeyBtn.disabled = false; return;
    }
    setStatus('Signed in.');
    finishSignin(result);
  } catch (err) {
    // NotAllowedError is thrown both when there is no credential to select and when
    // the user dismisses the prompt. Neither means "create a new account".
    if (err && (err.name === 'NotAllowedError' || err.name === 'InvalidStateError')) {
      passkeyNotFound('');
    } else {
      setStatus('Error: ' + describeError(err), true);
    }
    passkeyBtn.disabled = false;
  }
});

function b64uToBuf(s) {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const b64 = (s + pad).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}
function bufToB64u(buf) {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.byteLength; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
}
function serializeAssertion(c) {
  return {
    id: c.id,
    rawId: bufToB64u(c.rawId),
    type: c.type,
    response: {
      clientDataJSON: bufToB64u(c.response.clientDataJSON),
      authenticatorData: bufToB64u(c.response.authenticatorData),
      signature: bufToB64u(c.response.signature),
      userHandle: c.response.userHandle ? bufToB64u(c.response.userHandle) : null,
    },
    clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
  };
}
function serializeAttestation(c) {
  return {
    id: c.id,
    rawId: bufToB64u(c.rawId),
    type: c.type,
    response: {
      clientDataJSON: bufToB64u(c.response.clientDataJSON),
      attestationObject: bufToB64u(c.response.attestationObject),
      transports: typeof c.response.getTransports === 'function' ? c.response.getTransports() : [],
    },
    clientExtensionResults: c.getClientExtensionResults ? c.getClientExtensionResults() : {},
  };
}

// --- PASSKEY SIGNUP flow (/auth/webauthn/signup-{email,options,verify}). ---
// An explicit action: open the form, prove the email with a code, then create
// the passkey. Nothing is created until the code is confirmed.
const passkeySignupBtn = document.getElementById('signup-passkey');
const passkeySignupBox = document.getElementById('passkey-signup');
const passkeySignupForm = document.getElementById('form-passkey-signup');
const passkeySignupEmail = document.getElementById('signup-passkey-email');
const passkeySignupCodeField = document.getElementById('signup-passkey-code-field');
const passkeySignupCode = document.getElementById('signup-passkey-code');
const passkeySignupSubmit = document.getElementById('signup-passkey-submit');
passkeySignupBtn.addEventListener('click', () => {
  passkeySignupBox.hidden = false;
  passkeySignupBtn.setAttribute('aria-expanded', 'true');
  try { passkeySignupEmail.focus(); } catch (e) {}
});
passkeySignupForm.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  passkeySignupSubmit.disabled = true;
  const email = (passkeySignupEmail.value || '').trim();
  try {
    if (!window.PublicKeyCredential) {
      setStatus('This browser does not support passkeys.', true);
      passkeySignupSubmit.disabled = false; return;
    }
    if (passkeySignupCodeField.hidden) {
      const res = await fetch('/auth/webauthn/signup-email', {
        method: 'POST', credentials: 'same-origin',
        headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email }),
      });
      const r = await res.json().catch(() => ({}));
      if (!res.ok) {
        setStatus('Could not send the code: ' + (r.reason || res.status), true);
        passkeySignupSubmit.disabled = false; return;
      }
      passkeySignupCodeField.hidden = false;
      passkeySignupSubmit.textContent = 'Confirm and create passkey';
      setStatus('We emailed a 6-digit code to ' + email + '.');
      try { passkeySignupCode.focus(); } catch (e) {}
      passkeySignupSubmit.disabled = false; return;
    }
    const code = (passkeySignupCode.value || '').trim();
    const optsRes = await fetch('/auth/webauthn/signup-options', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, code }),
    });
    if (!optsRes.ok) {
      const err = await optsRes.json().catch(() => ({}));
      setStatus('Could not confirm the code: ' + (err.reason || optsRes.status), true);
      passkeySignupSubmit.disabled = false; return;
    }
    const options = await optsRes.json();
    setStatus('Asking your device to create a passkey for ' + email + '…');
    const publicKey = {
      ...options,
      challenge: b64uToBuf(options.challenge),
      user: { ...options.user, id: b64uToBuf(options.user.id) },
      excludeCredentials: (options.excludeCredentials || []).map((c) => ({ ...c, id: b64uToBuf(c.id) })),
    };
    const attestation = await navigator.credentials.create({ publicKey });
    if (!attestation) {
      setStatus('No passkey was created.', true);
      passkeySignupSubmit.disabled = false; return;
    }
    const response = serializeAttestation(attestation);
    setStatus('Verifying…');
    const verifyRes = await fetch('/auth/webauthn/signup-verify', {
      method: 'POST', credentials: 'same-origin',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ response }),
    });
    const result = await verifyRes.json();
    if (!verifyRes.ok || !result.redirectTo) {
      setStatus('Passkey setup failed: ' + (result.reason || result.error || verifyRes.status), true);
      passkeySignupSubmit.disabled = false; return;
    }
    setStatus('Passkey saved.');
    finishSignin(result);
  } catch (err) {
    if (err && err.name === 'InvalidStateError') {
      setStatus('This device already has a passkey for this account. Use "Continue with passkey".', true);
    } else if (err && err.name === 'NotAllowedError') {
      setStatus('No passkey was created.', true);
    } else {
      setStatus('Error: ' + describeError(err), true);
    }
    passkeySignupSubmit.disabled = false;
  }
});

// --- EMAIL / PASSWORD flow (/auth/password/{login,register,verify}). ---
// #87.1 — register/login no longer sign you in directly: unless it's a VERIFIED account with the
// right password (→ redirectTo), the server emails a 6-digit code and returns
// {status:"verification_required"}. Ownership is proven at /auth/password/verify, the ONLY path
// that binds the email + mints a session. This is what closes the email-squat hole.
const pwForm = document.getElementById('form-password');
const pwSubmit = document.getElementById('signin-password');
const pwRegister = document.getElementById('register-password');
const verifyForm = document.getElementById('form-verify');
const verifySubmit = document.getElementById('verify-submit');
const resendBtn = document.getElementById('verify-resend');
const backBtn = document.getElementById('verify-back');
let pendingVerify = null; // { email, password, path } — the send that triggered verification.

async function pwPost(path, email, password) {
  const res = await fetch(path, {
    method: 'POST', credentials: 'same-origin',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  return { ok: res.ok, status: res.status, body: await res.json().catch(() => ({})) };
}
// Reveal the code-entry region (mirrors finishSignin's non-tab panel swap).
function showVerify(email, password, path) {
  pendingVerify = { email, password, path };
  pwSubmit.disabled = false; pwRegister.disabled = false; // re-enabled for the "different email" path
  document.getElementById('verify-email').textContent = email;
  document.querySelector('.tabs').style.display = 'none';
  panels.forEach((p) => p.setAttribute('data-active', 'false'));
  document.getElementById('panel-verify').setAttribute('data-active', 'true');
  const c = document.getElementById('verify-code');
  c.value = '';
  setStatus('We sent a 6-digit code to ' + email + '.');
  c.focus();
}
// Route a login/register response: verified+password → in; else → code entry.
function handlePwResult(r, email, password, path, failPrefix, btn) {
  if (r.ok && r.body && r.body.status === 'verification_required') { showVerify(email, password, path); return; }
  if (r.ok && r.body && r.body.redirectTo) { setStatus('Signed in.'); finishSignin(r.body); return; }
  setStatus(failPrefix + (r.body.reason || r.body.error || r.status), true);
  btn.disabled = false;
}
pwForm.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  pwSubmit.disabled = true;
  const email = document.getElementById('pw-email').value.trim();
  const password = document.getElementById('pw-password').value;
  if (!email || !password) { setStatus('Email and password are required.', true); pwSubmit.disabled = false; return; }
  setStatus('Signing in…');
  handlePwResult(await pwPost('/auth/password/login', email, password), email, password, '/auth/password/login', 'Sign-in failed: ', pwSubmit);
});
pwRegister.addEventListener('click', async () => {
  pwRegister.disabled = true;
  const email = document.getElementById('pw-email').value.trim();
  const password = document.getElementById('pw-password').value;
  if (!email || !password) { setStatus('Email and password are required to register.', true); pwRegister.disabled = false; return; }
  if (password.length < 8) { setStatus('Password must be at least 8 characters.', true); pwRegister.disabled = false; return; }
  setStatus('Creating your account…');
  handlePwResult(await pwPost('/auth/password/register', email, password), email, password, '/auth/password/register', 'Could not create account: ', pwRegister);
});
// Confirm the code → binds the email + mints the session (the only such path).
verifyForm.addEventListener('submit', async (ev) => {
  ev.preventDefault();
  if (!pendingVerify) { setStatus('Start again from the Email tab.', true); return; }
  const code = document.getElementById('verify-code').value.trim();
  if (!/^[0-9]{6}$/.test(code)) { setStatus('Enter the 6-digit code we emailed.', true); return; }
  verifySubmit.disabled = true;
  setStatus('Confirming…');
  const res = await fetch('/auth/password/verify', {
    method: 'POST', credentials: 'same-origin',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email: pendingVerify.email, code }),
  });
  const body = await res.json().catch(() => ({}));
  if (res.ok && body.redirectTo) { setStatus('Email confirmed.'); finishSignin(body); return; }
  verifySubmit.disabled = false;
  if (res.status === 401) setStatus('That code is wrong or expired — check the latest email, or resend.', true);
  else if (res.status === 429) setStatus('Too many attempts — wait a minute, then resend a code.', true);
  else setStatus('Could not confirm: ' + (body.reason || body.error || res.status), true);
});
resendBtn.addEventListener('click', async () => {
  if (!pendingVerify) return;
  resendBtn.disabled = true;
  setStatus('Sending a new code…');
  const r = await pwPost(pendingVerify.path, pendingVerify.email, pendingVerify.password);
  resendBtn.disabled = false;
  if (r.ok && r.body && r.body.status === 'verification_required') setStatus('New code sent to ' + pendingVerify.email + '.');
  else if (r.ok && r.body && r.body.redirectTo) finishSignin(r.body);
  else if (r.status === 429) setStatus('Too many requests — wait a minute before resending.', true);
  else setStatus('Could not resend: ' + (r.body.reason || r.body.error || r.status), true);
});
backBtn.addEventListener('click', () => {
  pendingVerify = null;
  document.getElementById('panel-verify').setAttribute('data-active', 'false');
  document.querySelector('.tabs').style.display = '';
  activate('password');
});

// --- SIWE flow (preserves /siwe/challenge + /siwe/verify + personal_sign). ---
const injectedBtn = document.getElementById('signin-injected');
const wcBtn = document.getElementById('signin-walletconnect');
const connectedEl = document.getElementById('connected');
const connectedAddrEl = document.getElementById('connected-addr');
function showConnected(address) {
  connectedAddrEl.textContent = address;
  connectedEl.classList.add('show');
}
function setSiweBusy(busy) {
  injectedBtn.disabled = busy;
  if (wcBtn) wcBtn.disabled = busy;
}
// EIP-55 checksum the address. The server parses the SIWE message with
// \`new SiweMessage(...)\` (@spruceid/siwe-parser), which REJECTS a non-checksummed
// address as a "malformed message". Many wallets (and WalletConnect in particular)
// return a lowercase address, so we must checksum it before it goes into the
// signed message. Pure-JS keccak (no bundler / no viem in the page), loaded from
// the SAME-ORIGIN self-hosted vendor bundle — never a third-party CDN, so a CDN
// compromise cannot execute script on the auth origin (ID-B-004).
let _keccak = null;
async function toChecksumAddress(addr) {
  const a = String(addr).toLowerCase().replace(/^0x/, '');
  if (!/^[0-9a-f]{40}$/.test(a)) return addr; // not an address — leave as-is
  if (!_keccak) {
    const mod = await import('/vendor/noble-sha3.mjs');
    _keccak = mod.keccak_256;
  }
  const hash = _keccak(new TextEncoder().encode(a)); // keccak256 of the ascii lowercase hex
  let hex = '';
  for (const b of hash) hex += b.toString(16).padStart(2, '0');
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    out += parseInt(hex[i], 16) >= 8 ? a[i].toUpperCase() : a[i];
  }
  return out;
}
function buildSiweMessage(address, nonce) {
  const issuedAt = new Date();
  const expirationTime = new Date(issuedAt.getTime() + 10 * 60 * 1000);
  const lines = [
    CFG.domain + ' wants you to sign in with your Ethereum account:',
    address,
    '',
    CFG.statement,
    '',
    'URI: ' + CFG.uri,
    'Version: 1',
    'Chain ID: ' + CFG.chainId,
    'Nonce: ' + nonce,
    'Issued At: ' + issuedAt.toISOString(),
    'Expiration Time: ' + expirationTime.toISOString(),
  ];
  return lines.join('\\n');
}
async function completeSiwe(provider, address) {
  // Checksum the address so the signed message parses server-side (EIP-55).
  address = await toChecksumAddress(address);
  setStatus('Fetching challenge…');
  const challengeRes = await fetch('/siwe/challenge', { credentials: 'same-origin' });
  const { nonce } = await challengeRes.json();
  const message = buildSiweMessage(address, nonce);
  setStatus('Check your wallet to sign the message…');
  const signature = await provider.request({ method: 'personal_sign', params: [message, address] });
  setStatus('Verifying…');
  const verifyRes = await fetch('/siwe/verify', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ message, signature }),
  });
  const result = await verifyRes.json();
  if (!verifyRes.ok || !result.redirectTo) {
    setStatus('Sign-in failed: ' + (result.reason || result.error || verifyRes.status), true);
    return false;
  }
  setStatus('Signed in. Redirecting…');
  window.location = result.redirectTo;
  return true;
}
injectedBtn.addEventListener('click', async () => {
  setSiweBusy(true);
  try {
    if (!window.ethereum) {
      setStatus('No browser wallet found. Install one (e.g. MetaMask) or use WalletConnect.', true);
      setSiweBusy(false); return;
    }
    setStatus('Requesting wallet…');
    const accounts = await window.ethereum.request({ method: 'eth_requestAccounts' });
    const address = accounts[0];
    showConnected(address);
    const ok = await completeSiwe(window.ethereum, address);
    if (!ok) setSiweBusy(false);
  } catch (err) {
    setStatus('Error: ' + describeError(err), true);
    setSiweBusy(false);
  }
});
${
  hasWalletConnect
    ? `wcBtn.addEventListener('click', async () => {
  setSiweBusy(true);
  try {
    setStatus('Starting WalletConnect…');
    const { EthereumProvider } = await import('/vendor/walletconnect-ethereum-provider.mjs');
    const wc = await EthereumProvider.init({
      projectId: CFG.walletConnectProjectId,
      chains: [CFG.chainId],
      showQrModal: true,
      metadata: { name: 'Citrate', description: 'Sign in to Citrate', url: CFG.uri, icons: [] },
    });
    setStatus('Scan the QR code or approve in your wallet…');
    await wc.connect();
    const accounts = wc.accounts || (await wc.request({ method: 'eth_accounts' }));
    const address = accounts[0];
    if (!address) throw new Error('WalletConnect returned no account');
    if (typeof wc.chainId === 'number' && wc.chainId !== CFG.chainId) {
      setStatus('Wrong network: please switch your wallet to Citrate (chain ' + CFG.chainId + ').', true);
      try { await wc.disconnect(); } catch (e) {}
      setSiweBusy(false); return;
    }
    showConnected(address);
    const ok = await completeSiwe(wc, address);
    if (!ok) { try { await wc.disconnect(); } catch (e) {} setSiweBusy(false); }
  } catch (err) {
    setStatus('Error: ' + describeError(err), true);
    setSiweBusy(false);
  }
});`
    : ''
}
</script>
</body>
</html>`;
}

/** The subset of a panva consent-prompt `details` we surface to the user. */
interface ConsentPromptDetails {
  missingOIDCScope?: string[];
  missingOIDCClaims?: string[];
  missingResourceScopes?: Record<string, string[]>;
}

/**
 * Interactive consent page for a NON-trusted (third-party) client (TD-8
 * fall-through). Unlike the trusted-set auto-grant, this requires the user to
 * explicitly POST /consent/approve before any Grant is persisted. The page is
 * dependency-free plain HTML+JS, mirroring the SIWE interaction page.
 */
function renderConsentPage(opts: {
  uid: string;
  clientId: string;
  details: ConsentPromptDetails;
  /** Per-response CSP nonce for the inline `<script>` (ID-B-004). */
  cspNonce: string;
}): string {
  const scopes = (opts.details.missingOIDCScope ?? []).join(' ');
  const claims = (opts.details.missingOIDCClaims ?? []).join(', ');
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Authorize ${escapeHtml(opts.clientId)}</title>
<style>
  body { font-family: system-ui, sans-serif; max-width: 28rem; margin: 4rem auto; padding: 0 1rem; color: #111; }
  button { font-size: 1rem; padding: 0.6rem 1.1rem; border-radius: 0.5rem; border: 1px solid #8ecc09; background: #8ecc09; color: #082; cursor: pointer; }
  button:disabled { opacity: 0.6; cursor: default; }
  #status { margin-top: 1rem; color: #555; white-space: pre-wrap; }
  code { background: #f3f3f3; padding: 0.1rem 0.3rem; border-radius: 0.25rem; }
</style>
</head>
<body>
  <h1>Authorize <code>${escapeHtml(opts.clientId)}</code></h1>
  <p>This application is requesting access to your Citrate identity.</p>
  <p>Scopes: <code>${escapeHtml(scopes || '(none)')}</code></p>
  ${claims ? `<p>Claims: <code>${escapeHtml(claims)}</code></p>` : ''}
  <button id="approve" type="button">Approve</button>
  <p id="status" role="status"></p>
<script nonce="${opts.cspNonce}">
const statusEl = document.getElementById('status');
const btn = document.getElementById('approve');
btn.addEventListener('click', async () => {
  btn.disabled = true;
  statusEl.textContent = 'Authorizing…';
  try {
    const res = await fetch('/consent/approve', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      credentials: 'same-origin',
      body: '{}',
    });
    const result = await res.json();
    if (!res.ok || !result.redirectTo) {
      statusEl.textContent = 'Authorization failed: ' + (result.reason || res.status);
      btn.disabled = false;
      return;
    }
    statusEl.textContent = 'Authorized. Redirecting…';
    window.location = result.redirectTo;
  } catch (err) {
    statusEl.textContent = 'Error: ' + (err && err.message ? err.message : String(err));
    btn.disabled = false;
  }
});
</script>
</body>
</html>`;
}

/**
 * Resolve the OIDC account for a wallet address via the provider's configured
 * `findAccount`. Returns the populated claims so the direct path mirrors the
 * interaction path exactly.
 */
async function accountClaimsFor(
  provider: Provider,
  ctx: unknown,
  address: string,
): Promise<Record<string, unknown>> {
  const findAccount = provider.Account.findAccount;
  const account = (await findAccount(
    ctx as never,
    address,
    undefined,
  )) as Account | undefined;
  if (!account) {
    // findAccount is configured in config.ts to always resolve an address →
    // account, so this is a real invariant violation, not an expected branch.
    throw new Error('findAccount did not resolve the authenticated address');
  }
  // Mirror the OIDC `wallet` + `openid` scopes for the direct token.
  return account.claims('id_token', 'openid wallet', {}, []) as Promise<
    Record<string, unknown>
  > as unknown as Record<string, unknown>;
}

/**
 * Mint a real OIDC ID token signed by the authority's JWKS key (direct path).
 */
async function mintIdToken(
  opts: Required<Pick<SiweRouteOptions, 'issuer' | 'signingJwk'>> &
    Pick<SiweRouteOptions, 'audience' | 'idTokenTtlSeconds'>,
  claims: Record<string, unknown>,
): Promise<string> {
  const key = await importJWK(opts.signingJwk, 'RS256');
  const now = Math.floor(Date.now() / 1000);
  const ttl = opts.idTokenTtlSeconds ?? 60 * 60;
  return new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256', kid: opts.signingJwk.kid, typ: 'JWT' })
    .setIssuer(opts.issuer)
    .setAudience(opts.audience ?? 'citrate-explorer')
    .setSubject(String(claims.sub))
    .setIssuedAt(now)
    .setExpirationTime(now + ttl)
    // AUTH-HARDEN: jti from a CSPRNG (was Math.random()).
    .setJti(`${claims.sub}-${now}-${randomUUID()}`)
    .sign(key);
}

/**
 * Auto-consent for a trusted first-party client (TD-8). Builds (or extends) the
 * client's Grant for this account with exactly the OIDC scopes + claims +
 * resource scopes the consent prompt reports as still missing, persists it, and
 * resumes the interaction via `interactionResult({ consent: { grantId } })`.
 * Returns the `redirectTo` URL panva computed for resuming the /auth flow.
 *
 * The trust decision lives in {@link isTrustedFirstPartyClient} (config.ts), so
 * adding/removing an RP is a one-line change to the trusted set — there is no
 * per-client branch here.
 */
async function grantConsent(
  provider: Provider,
  ctx: { req: IncomingMessage; res: ServerResponse },
  interaction: NonNullable<Awaited<ReturnType<typeof provider.interactionDetails>>>,
): Promise<string> {
  const { session, params, prompt, grantId } = interaction;
  const accountId = session?.accountId;
  if (!accountId) {
    // The login prompt always precedes consent, so a consent prompt without a
    // session is an invariant violation rather than an expected branch.
    throw new Error('consent prompt reached without an authenticated session');
  }
  const clientId = String(params.client_id);

  // Reuse an existing grant for this client+account if one is already on the
  // interaction; otherwise mint a fresh one.
  let grant = grantId
    ? await provider.Grant.find(grantId)
    : undefined;
  if (!grant) {
    grant = new provider.Grant({ accountId, clientId });
  }

  const details = prompt.details as {
    missingOIDCScope?: string[];
    missingOIDCClaims?: string[];
    missingResourceScopes?: Record<string, string[]>;
  };
  if (details.missingOIDCScope) {
    grant.addOIDCScope(details.missingOIDCScope.join(' '));
  }
  // Refresh tokens for CLI / headless-agent logins. panva only lists
  // `offline_access` in `missingOIDCScope` when the RP sent `prompt=consent`
  // (see oidc-provider check_scope.js); a connector / device-flow login that
  // doesn't would be granted no `offline_access`, get no refresh token, and
  // expire at the id_token TTL (~1h), forcing a re-login. For a trusted
  // first-party client that allows the refresh_token grant, grant it explicitly
  // so the authorization code carries `offline_access` and a rotating refresh
  // token is issued. Harmless for RPs that already request it.
  const consentClient = await provider.Client.find(clientId);
  if (consentClient?.grantTypeAllowed('refresh_token')) {
    grant.addOIDCScope('offline_access');
  }
  if (details.missingOIDCClaims) {
    grant.addOIDCClaims(details.missingOIDCClaims);
  }
  if (details.missingResourceScopes) {
    for (const [resource, scopes] of Object.entries(details.missingResourceScopes)) {
      grant.addResourceScope(resource, scopes.join(' '));
    }
  }

  const persistedGrantId = await grant.save();
  const redirectTo = await provider.interactionResult(
    ctx.req,
    ctx.res,
    { consent: { grantId: persistedGrantId } },
    { mergeWithLastSubmission: true },
  );
  return redirectTo;
}

/**
 * Mount `/siwe/challenge` and `/siwe/verify` on the provider's Koa app.
 * Returns the nonce store so a caller/test can inspect or swap it.
 */
export function mountSiweRoutes(
  provider: Provider,
  options: SiweRouteOptions,
): NonceStore {
  const nonceStore = options.nonceStore ?? new InMemoryNonceStore();

  // The chainId every SIWE message must bind to, surfaced to the page so the
  // wallet signs for Citrate and the authority's chain check passes.
  const chainId = options.chainId ?? CITRATE_CHAIN_ID;

  // The authority's own origin, for the cross-site (CSRF) guard on the
  // state-changing interaction POSTs (FUA-IDENTITY-04).
  let issuerOrigin: string;
  try {
    issuerOrigin = new URL(options.issuer).origin;
  } catch {
    issuerOrigin = options.issuer;
  }

  // FUA-IDENTITY-01: the out-of-band direct-token path is off unless explicitly
  // enabled. When enabled it MUST be bound to a registered first-party client
  // via `audience` — fail closed at mount rather than mint unbound tokens.
  const directTokenAudience = options.audience ?? 'citrate-explorer';
  if (options.allowDirectTokenGrant && !isTrustedFirstPartyClient(directTokenAudience)) {
    throw new Error(
      `allowDirectTokenGrant requires options.audience to be a registered first-party client (got "${directTokenAudience}")`,
    );
  }

  provider.use(async (ctx, next) => {
    const { method, path } = ctx;

    // GET /interaction/:uid — the custom interaction view. panva 303s here
    // (interactions.url in config) whenever an in-flight /auth request needs a
    // prompt. Two prompts occur for the explorer flow:
    //   - `login`   → render the SIWE sign-in page (Path A drives the rest).
    //   - `consent` → the explorer is a trusted first-party RP, so grant the
    //                 requested OIDC scopes/claims automatically and resume.
    if (method === 'GET' && /^\/interaction\/[^/]+$/.test(path)) {
      const uid = path.slice('/interaction/'.length);
      let interaction: Awaited<
        ReturnType<typeof provider.interactionDetails>
      > | null = null;
      try {
        const details = await provider.interactionDetails(ctx.req, ctx.res);
        // Confirm the cookie-bound interaction matches the requested uid so a
        // stale/forged uid in the URL can't render a usable surface.
        if (details && details.uid === uid) interaction = details;
      } catch {
        interaction = null;
      }
      if (!interaction) {
        sendHtml(
          ctx.res,
          400,
          '<!doctype html><meta charset="utf-8"><p>This sign-in session is invalid or has expired. Start over from the application.</p>',
        );
        return;
      }

      const promptName = interaction.prompt.name;

      if (promptName === 'consent') {
        const clientId = String(interaction.params.client_id);
        // TD-8: auto-consent only for clients in the trusted first-party set
        // (config.ts). Build (or extend) the Grant with exactly the scopes/claims
        // the request is still missing, then resume. This is real consent
        // persisted as a Grant — not a bypass of the authorization model.
        if (isTrustedFirstPartyClient(clientId)) {
          const redirectTo = await grantConsent(provider, ctx, interaction);
          ctx.res.writeHead(303, {
            location: redirectTo,
            'cache-control': 'no-store',
          });
          ctx.res.end();
          return;
        }
        // Untrusted / third-party client: fall through to an explicit consent
        // prompt. The user must POST /consent/approve to grant — no auto-grant.
        const consentNonce = cspNonce();
        sendHtml(
          ctx.res,
          200,
          renderConsentPage({
            uid,
            clientId,
            details: interaction.prompt.details as ConsentPromptDetails,
            cspNonce: consentNonce,
          }),
          { 'content-security-policy': cspHeader(consentNonce) },
        );
        return;
      }

      if (promptName === 'login') {
        // Surface the app being signed into (the client_id) so the page can show
        // it; fall back to a generic label if the interaction has no client_id.
        const clientId = interaction.params.client_id
          ? String(interaction.params.client_id)
          : 'a Citrate app';
        const nonce = cspNonce();
        sendHtml(
          ctx.res,
          200,
          renderInteractionPage({
            uid,
            domain: options.expectedDomain,
            uri: options.issuer,
            chainId,
            statement: 'Sign in to Citrate',
            clientId,
            googleEnabled: options.googleEnabled ?? false,
            githubEnabled: options.githubEnabled ?? false,
            discordEnabled: options.discordEnabled ?? false,
            xEnabled: options.xEnabled ?? false,
            version: options.version ?? 'dev',
            cspNonce: nonce,
            ...(options.walletConnectProjectId
              ? { walletConnectProjectId: options.walletConnectProjectId }
              : {}),
          }),
          {
            'content-security-policy': cspHeader(nonce, {
              walletConnect: Boolean(options.walletConnectProjectId),
            }),
          },
        );
        return;
      }

      // Any other prompt is not supported by this minimal authority.
      sendHtml(
        ctx.res,
        400,
        `<!doctype html><meta charset="utf-8"><p>Unsupported interaction prompt: ${escapeHtml(
          promptName,
        )}.</p>`,
      );
      return;
    }

    if (method === 'GET' && path === '/siwe/challenge') {
      const nonce = await nonceStore.issue();
      sendJson(ctx.res, 200, { nonce });
      return; // handled; do not fall through to panva
    }

    if (method === 'POST' && path === '/siwe/verify') {
      let body: { message?: unknown; signature?: unknown };
      try {
        body = (await readJson(ctx.req)) as typeof body;
      } catch {
        sendJson(ctx.res, 400, { error: 'invalid_request', reason: 'bad_body' });
        return;
      }

      if (typeof body.message !== 'string' || typeof body.signature !== 'string') {
        sendJson(ctx.res, 400, {
          error: 'invalid_request',
          reason: 'message and signature are required strings',
        });
        return;
      }

      let result: VerifySiweResult;
      try {
        result = await verifySiweLogin({
          message: body.message,
          signature: body.signature,
          expectedDomain: options.expectedDomain,
          nonceStore,
          publicClient: options.publicClient,
        });
      } catch (err) {
        if (err instanceof SiweVerificationError) {
          // All policy failures (replay / domain / expiry / chain / malleable /
          // bad sig) fail closed as 401 — no token is ever issued.
          sendJson(ctx.res, 401, {
            error: 'invalid_grant',
            reason: err.reason,
          });
          return;
        }
        sendJson(ctx.res, 400, { error: 'invalid_request' });
        return;
      }

      const accountId = result.address;

      // PATH A — resume an in-flight OIDC interaction if one exists.
      try {
        const interaction = await provider.interactionDetails(ctx.req, ctx.res);
        if (interaction) {
          // FUA-IDENTITY-04: interactionResult resolves the cookie-bound login
          // (a state change). Refuse a cross-site POST carrying the victim's
          // interaction cookie (login-CSRF). Same-origin browser requests and
          // non-browser API clients are unaffected.
          if (!isSameOriginRequest(ctx.req, issuerOrigin)) {
            sendJson(ctx.res, 403, {
              error: 'invalid_request',
              reason: 'cross_site_forbidden',
            });
            return;
          }
          const redirectTo = await provider.interactionResult(
            ctx.req,
            ctx.res,
            { login: { accountId, amr: ['siwe'], acr: 'urn:citrate:siwe' } },
            { mergeWithLastSubmission: false },
          );
          sendJson(ctx.res, 200, {
            address: accountId,
            method: result.method,
            redirectTo,
          });
          return;
        }
      } catch {
        // No active interaction (or its cookie isn't present) → fall through to
        // the direct-token path. This is expected for headless/API logins.
      }

      // PATH B — direct OIDC token, signed by the authority JWKS.
      // FUA-IDENTITY-01: off unless explicitly enabled. This path mints an
      // authority-signed token with no PKCE/consent/redirect_uri, so a default
      // deployment fails closed and directs callers to the code flow (Path A).
      if (!options.allowDirectTokenGrant) {
        sendJson(ctx.res, 400, {
          error: 'invalid_request',
          reason:
            'no active OIDC interaction; the direct token grant is disabled — use the authorization code flow',
        });
        return;
      }
      const claims = await accountClaimsFor(provider, ctx, accountId);
      const idToken = await mintIdToken(
        {
          issuer: options.issuer,
          signingJwk: options.signingJwk,
          // Bound to a registered first-party client (validated at mount).
          audience: directTokenAudience,
          idTokenTtlSeconds: options.idTokenTtlSeconds,
        },
        claims,
      );

      if (!options.pqSigningJwk) {
        // AUTH-HARDEN: no token leaves without its ML-DSA-65 half.
        sendJson(ctx.res, 500, { error: 'server_error', reason: 'pq_signer_unavailable' });
        return;
      }
      sendJson(ctx.res, 200, {
        address: accountId,
        method: result.method,
        token_type: 'Bearer',
        id_token: idToken,
        [PQ_SIG_MEMBER]: pqCosignCompact(idToken, options.pqSigningJwk),
        wallet_address: claims.wallet_address,
      });
      return;
    }

    // POST /consent/approve — explicit user approval for a NON-trusted client's
    // consent prompt (TD-8 fall-through). The cookie-bound interaction must be a
    // live consent prompt; we then persist the same kind of real Grant the
    // trusted path builds and resume the /auth flow.
    if (method === 'POST' && path === '/consent/approve') {
      // FUA-IDENTITY-04: persisting a consent Grant is a state change; refuse a
      // cross-site POST riding the victim's interaction cookie (forced-consent).
      if (!isSameOriginRequest(ctx.req, issuerOrigin)) {
        sendJson(ctx.res, 403, {
          error: 'invalid_request',
          reason: 'cross_site_forbidden',
        });
        return;
      }
      let interaction: Awaited<
        ReturnType<typeof provider.interactionDetails>
      > | null = null;
      try {
        interaction = await provider.interactionDetails(ctx.req, ctx.res);
      } catch {
        interaction = null;
      }
      if (!interaction || interaction.prompt.name !== 'consent') {
        sendJson(ctx.res, 400, {
          error: 'invalid_request',
          reason: 'no active consent interaction',
        });
        return;
      }
      const redirectTo = await grantConsent(provider, ctx, interaction);
      sendJson(ctx.res, 200, { redirectTo });
      return;
    }

    await next();
  });

  return nonceStore;
}
