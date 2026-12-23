/**
 * VERI capture UI (VERI-S2 + branding pass): a self-contained 3-step identity-capture
 * page served by `/verify`. Server-rendered shell + vanilla JS; no build step, so it
 * drops straight into the koa authority the way the Account Hub / branded login do.
 *
 * The JS reads `?session=` (the capture token), fetches the case DEK from `/verify/dek`,
 * and **encrypts every artifact in the browser with WebCrypto (AES-256-GCM) before
 * upload**, producing the exact envelope byte layout `[ver|iv|tag|ct]` that
 * `kyc-crypto.ts` decrypts, so the server only ever receives ciphertext
 * (ADR-2026-07-01-kyc-data-controller-reversal, D2).
 *
 * Steps: (1) BIPA/terms consent + structured identity; (2) ID photo; (3) face photo.
 *
 * THE PERSON TAKES EVERY PHOTO (owner report 2026-12-14). There is no automatic shutter:
 * the sharpness check on the ID frame is guidance only (the green frame), and the face
 * photo is not taken on a timer. Each photo is shown back with "Use this photo" and
 * "Retake". Nothing is encrypted or uploaded until "Use this photo"; "Retake" releases
 * the discarded image on the device (object URL revoked, canvas wiped) and can be
 * repeated. A second upload for the same step replaces the first on the server
 * (`verify-routes.ts`, POST /verify/evidence).
 *
 * The page never decided liveness: the presentation-attack and 1:1 match checks run in
 * the engine on the uploaded ciphertext (`kyc-engine.ts`), and are unchanged.
 *
 * Tested by `test/verify-ui-capture.test.ts`, which runs this inline script as served.
 */

import { COUNTRIES, US_STATES, renderOptions } from './verify-geo.js';
import { citrateLoaderSvg, CITRATE_LOADER_SCRIPT } from './verify-loader.js';

/**
 * @param nonce the nonce of this response's script policy (see `capturePageHeaders`); the one
 *   inline script carries it. Omitted only when the page is rendered outside a response.
 */
export function renderCaptureUI(nonce?: string): string {
  const nonceAttr = nonce && /^[A-Za-z0-9_-]+$/.test(nonce) ? ` nonce="${nonce}"` : '';
  return `<!doctype html>
<html lang="en" data-theme="light"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#0f2a1a">
<title>Verify your identity | Citrate</title>
<style>
@font-face { font-family:'Geist'; src:url('/fonts/Geist-Regular.woff2') format('woff2'); font-weight:400; font-style:normal; font-display:swap; }
@font-face { font-family:'Geist'; src:url('/fonts/Geist-Medium.woff2') format('woff2'); font-weight:500; font-style:normal; font-display:swap; }
@font-face { font-family:'Geist'; src:url('/fonts/Geist-SemiBold.woff2') format('woff2'); font-weight:600; font-style:normal; font-display:swap; }
@font-face { font-family:'Geist Mono'; src:url('/fonts/GeistMono-Regular.woff2') format('woff2'); font-weight:400; font-style:normal; font-display:swap; }
@font-face { font-family:'Geist Mono'; src:url('/fonts/GeistMono-Medium.woff2') format('woff2'); font-weight:500; font-style:normal; font-display:swap; }
@font-face { font-family:'Space Grotesk'; src:url('/fonts/SpaceGrotesk.ttf') format('truetype'); font-weight:100 900; font-style:normal; font-display:swap; }
:root {
  --font-display:'Space Grotesk',system-ui,sans-serif;
  --font-sans:'Geist',system-ui,-apple-system,"Segoe UI",sans-serif;
  --font-mono:'Geist Mono',ui-monospace,"SF Mono",Menlo,monospace;
  --canvas:#f1eee6; --surface:#faf8f3; --surface-2:#ffffff; --surface-sunk:#ecebe4;
  --border:#dbdcd5; --border-strong:#c3c4be;
  --text-1:#0e0f0c; --text-2:#555851; --text-3:#666960;
  --accent:#8ecc09; --accent-fg:#112005; --accent-tint:#e8f3c6;
  --success:#4f8a05; --danger:#a72414;
  --header-bg:#0f2a1a; --header-fg:#f1eee6; --header-fg-2:#9db8a6; --header-border:rgba(205,231,214,.14);
  --r-1:6px; --r-2:9px; --tr:0.14em;
  --shadow:0 14px 38px -18px rgba(14,15,12,.30),0 0 0 1px var(--border);
  --focus:0 0 0 3px rgba(142,204,9,.35);
}
* { box-sizing:border-box; }
html,body { margin:0; padding:0; }
body { background:var(--canvas); color:var(--text-1); font-family:var(--font-sans); font-size:16px; line-height:1.5;
  -webkit-font-smoothing:antialiased; text-rendering:optimizeLegibility; max-width:36rem; margin:0 auto; padding:0 1.25rem 3rem; }
.brand { display:flex; align-items:center; gap:.6rem; background:var(--header-bg); color:var(--header-fg);
  margin:0 -1.25rem 0; padding:.85rem 1.25rem; border-bottom:1px solid var(--header-border); }
.brand .mark { width:22px; height:22px; border-radius:5px; background:var(--accent); display:inline-block; box-shadow:0 0 0 3px rgba(142,204,9,.18); }
.brand .word { font-family:var(--font-display); font-weight:600; letter-spacing:-.01em; font-size:15px; }
.brand .tag { font-family:var(--font-mono); font-size:10px; letter-spacing:var(--tr); text-transform:uppercase; color:var(--header-fg-2); margin-left:auto; }
h1 { font-family:var(--font-display); font-weight:500; font-size:29px; line-height:1.15; letter-spacing:-.015em; margin:22px 0 8px; }
h2 { font-family:var(--font-display); font-weight:500; font-size:1.05rem; line-height:1.2; letter-spacing:-.011em; margin:0 0 .5rem; }
.lede { color:var(--text-2); font-size:14.5px; line-height:1.5; }
.card { background:var(--surface); border:1px solid var(--border); border-radius:var(--r-2); box-shadow:var(--shadow); padding:1.25rem; margin:1rem 0; }
.hidden { display:none !important; }
label { display:block; margin:.7rem 0 .25rem; font-family:var(--font-mono); font-size:11px; font-weight:500; letter-spacing:var(--tr); text-transform:uppercase; color:var(--text-3); }
input[type=text],input[type=date],select { width:100%; height:40px; padding:0 12px; border-radius:var(--r-1); border:1px solid var(--border); background:var(--surface-2); color:var(--text-1); font-family:inherit; font-size:14px; }
input[type=file] { font-size:13px; font-family:inherit; }
input:focus,select:focus { outline:none; border-color:var(--accent); box-shadow:var(--focus); }
button:focus-visible,a:focus-visible,input[type=file]:focus-visible,input[type=checkbox]:focus-visible { outline:3px solid var(--text-1); outline-offset:2px; }
h2:focus { outline:none; }
.grid2 { display:grid; grid-template-columns:1fr 1fr; gap:0 .75rem; }
@media (max-width:26rem){ .grid2 { grid-template-columns:1fr; } }
button { height:40px; padding:0 18px; border-radius:var(--r-1); border:1px solid var(--accent); background:var(--accent); color:var(--accent-fg); font-family:var(--font-sans); font-weight:600; font-size:13.5px; cursor:pointer; transition:filter .15s,border-color .15s; }
button:hover:not(:disabled) { filter:brightness(1.04); }
button:disabled { opacity:.5; cursor:default; }
button.secondary { background:var(--surface-2); color:var(--text-1); border-color:var(--border); font-weight:500; }
button.secondary:hover:not(:disabled) { border-color:var(--border-strong); filter:none; }
button.link { height:auto; padding:0; border:0; background:none; color:var(--success); font-weight:400; font-size:.82rem; text-decoration:underline; }
.actions { display:flex; flex-wrap:wrap; gap:.5rem; margin-top:.75rem; }
.actions.center { justify-content:center; }
.consent { font-size:13.5px; margin-top:.9rem; }
.consent label { display:flex; gap:.55rem; align-items:flex-start; font-family:var(--font-sans); font-size:13px; font-weight:400; letter-spacing:0; text-transform:none; color:var(--text-2); margin:.4rem 0; }
.consent input { margin-top:.15rem; accent-color:var(--accent); }
a { color:var(--success); }
video,canvas,img.preview { width:100%; border-radius:var(--r-1); background:#0002; margin-top:.5rem; }
.muted { color:var(--text-3); font-size:.82rem; }
.err { color:var(--danger); } .ok { color:var(--success); }
.dek-retry { margin:.5rem 0 0; }
#alert { font-size:.82rem; font-weight:500; }
.steps { display:flex; gap:.35rem; font-family:var(--font-mono); font-size:10px; letter-spacing:.06em; text-transform:uppercase; margin:1rem 0 .25rem; }
.steps span { flex:1; text-align:center; padding:.4rem .25rem; border-radius:var(--r-1); background:var(--surface-sunk); color:var(--text-3); }
.steps span.active { background:var(--accent); color:var(--accent-fg); }
.qr { display:flex; gap:1rem; align-items:center; margin-top:.75rem; }
.qr .code { width:150px; height:150px; flex:0 0 auto; background:var(--surface-2); border:1px solid var(--border); border-radius:var(--r-1); padding:8px; }
.qr .code svg { width:100%; height:100%; display:block; }
/* ID camera: the frame turns green when the picture looks sharp (guidance only) */
.scan { position:relative; width:100%; aspect-ratio:1.585; border-radius:var(--r-1); overflow:hidden; background:#0b1f13; }
.scan video { width:100%; height:100%; object-fit:cover; display:block; }
.id-guide { position:absolute; inset:8% 6%; border:3px solid rgba(255,255,255,.55); border-radius:10px; box-shadow:0 0 0 100vmax rgba(11,31,19,.45); transition:border-color .2s, box-shadow .2s; display:flex; align-items:flex-end; justify-content:center; pointer-events:none; }
.id-guide.ready { border-color:var(--accent); box-shadow:0 0 0 100vmax rgba(11,31,19,.25), 0 0 22px rgba(142,204,9,.5) inset; }
.id-guide span { font-family:var(--font-mono); font-size:10px; letter-spacing:var(--tr); text-transform:uppercase; color:#f1eee6; background:rgba(15,42,26,.75); padding:.2rem .5rem; border-radius:999px; margin-bottom:8px; }
.id-guide.ready span { background:var(--accent); color:var(--accent-fg); }
/* liveness ring */
.live-wrap { position:relative; width:230px; height:230px; margin:.5rem auto; }
.live-wrap video,.live-wrap img { position:absolute; inset:8px; width:calc(100% - 16px); height:calc(100% - 16px); object-fit:cover; border-radius:50%; transform:scaleX(-1); background:#0b1f13; }
.live-ring { position:absolute; inset:0; width:100%; height:100%; transform:rotate(-90deg); }
.live-ring #ring-bg { fill:none; stroke:var(--accent); stroke-width:4; }
/* finalize / processing */
.finalize { text-align:center; padding:1.5rem 1.25rem; }
.citrate-loader { width:110px; height:110px; display:block; margin:0 auto .25rem; overflow:visible; }
.citrate-loader .pc { fill:var(--accent); }
.finalize h2 { margin:.6rem 0 .35rem; }
.bar { height:7px; width:100%; max-width:280px; margin:1rem auto .25rem; background:var(--surface-sunk); border-radius:999px; overflow:hidden; }
.bar > i { display:block; height:100%; width:0%; background:var(--accent); border-radius:999px; transition:width .5s ease; }
.checks { list-style:none; padding:0; margin:1rem auto 0; max-width:300px; text-align:left; }
.checks li { display:flex; align-items:center; gap:.5rem; padding:.35rem 0; font-size:14px; color:var(--text-2); opacity:.4; transition:opacity .3s; }
.checks li.on { opacity:1; color:var(--text-1); }
.checks li .tick { display:inline-flex; width:20px; height:20px; flex:0 0 auto; align-items:center; justify-content:center; border-radius:999px; background:var(--accent-tint); color:var(--success); font-size:12px; font-weight:700; }
::selection { background:var(--accent); color:#0e0f0c; }
</style></head>
<body>
<header class="brand"><span class="mark"></span><span class="word">Citrate</span><span class="tag">Identity</span></header>
<h1>Verify your identity</h1>
<p class="lede">We use this only to confirm your identity and that you're a real person, and to respond if lawfully subpoenaed. Your ID and face are <strong>encrypted on this device before upload</strong>. You take each photo yourself and can retake it before it is sent. Your face photo is deleted right after the match.</p>
<div class="steps"><span id="s1" class="active">1 · Consent</span><span id="s2">2 · Document</span><span id="s3">3 · Face</span></div>
<div id="status" class="muted" role="status" aria-live="polite" aria-atomic="true"></div>
<div id="alert" class="err" role="alert" aria-live="assertive" aria-atomic="true"></div>
<p id="dek-retry" class="dek-retry hidden"><button type="button" id="btn-dek-retry" class="secondary">Retry secure setup</button></p>

<div id="step-consent" class="card">
  <h2 id="h-consent" tabindex="-1">Step 1: Consent and details</h2>
  <label for="name">Full legal name (as on your ID)</label><input type="text" id="name" autocomplete="name">
  <label for="dob">Date of birth</label><input type="date" id="dob">
  <label for="idtype">ID you'll use to verify</label>
  <select id="idtype">
    <option value="" selected disabled>Select…</option>
    <option value="passport">Passport</option>
    <option value="dl">Driver's license</option>
    <option value="state_id">State ID card</option>
    <option value="national_id">National ID card</option>
  </select>
  <label for="street">Street address</label><input type="text" id="street" autocomplete="street-address">
  <div class="grid2">
    <div><label for="city">City</label><input type="text" id="city" autocomplete="address-level2"></div>
    <div><label for="state">State / region</label><select id="state">${renderOptions(US_STATES, 'Select…')}</select></div>
  </div>
  <div class="grid2">
    <div><label for="zip">ZIP / postal code</label><input type="text" id="zip" autocomplete="postal-code"></div>
    <div><label for="country">Country</label><select id="country">${renderOptions(COUNTRIES, 'Select…')}</select></div>
  </div>
  <label for="nationality">Nationality (citizenship)</label><select id="nationality">${renderOptions(COUNTRIES, 'Select…')}</select>
  <div class="consent">
    <label><input type="checkbox" id="c-bipa"> I consent to Citrate capturing a photo of my face for a one-time liveness/identity match. I understand it is <strong>deleted immediately after the match</strong>, never sold, and never reused. (Biometric consent, BIPA)</label>
    <label><input type="checkbox" id="c-terms"> I agree to the identity-verification <a href="/verify/terms" target="_blank">terms</a>.</label>
  </div>
  <p style="margin-top:1rem"><button type="button" id="btn-consent" disabled>Continue</button></p>
</div>

<div id="step-document" class="card hidden">
  <h2 id="h-document" tabindex="-1">Step 2: Photograph your ID</h2>
  <p class="muted" id="doc-hint">Hold your ID inside the frame, then press Take photo.</p>
  <div class="scan" id="id-scan"><video id="id-cam" autoplay playsinline muted aria-label="Camera view of your ID"></video><div class="id-guide" id="id-guide"><span id="id-guide-label">Front of ID</span></div></div>
  <canvas id="id-canvas" class="hidden"></canvas>
  <div class="actions" id="id-cam-actions"><button type="button" id="btn-id-capture" disabled>Take photo</button></div>
  <div id="id-review" class="hidden">
    <img id="id-review-img" class="preview" alt="">
    <div class="actions"><button type="button" id="btn-id-use" disabled>Use this photo</button> <button type="button" id="btn-id-retake" class="secondary">Retake</button></div>
  </div>
  <div class="actions hidden" id="id-cam-problem"><button type="button" id="btn-id-retry-cam" class="secondary">Try camera again</button></div>
  <p class="muted" id="id-upload-offer"><button type="button" class="link" id="id-upload-toggle">Trouble with the camera? Upload photos instead</button></p>
  <div id="id-upload" class="hidden">
    <p class="muted">Choose a clear photo of your ID. To change a photo, choose a different file. Nothing is sent until you press the button below.</p>
    <label for="doc-file">Front of ID</label><input type="file" id="doc-file" accept="image/*" capture="environment">
    <img id="doc-preview" class="preview hidden" alt="The photo you chose for the front of your ID">
    <div id="back-wrap" class="hidden"><label for="doc-back-file">Back of ID</label><input type="file" id="doc-back-file" accept="image/*" capture="environment">
    <img id="doc-back-preview" class="preview hidden" alt="The photo you chose for the back of your ID"></div>
    <div class="actions"><button type="button" id="btn-document" disabled>Use this photo</button></div>
  </div>
</div>

<div id="step-liveness" class="card hidden">
  <h2 id="h-liveness" tabindex="-1">Step 3: Take a photo of your face</h2>
  <p class="muted" id="live-hint">Fit your face in the circle and look at the camera, then press Take photo. You can retake it before it is sent. The photo is deleted right after the check.</p>
  <div class="live-wrap" id="live-wrap">
    <video id="cam" autoplay playsinline muted aria-label="Camera view of your face"></video>
    <img id="live-review-img" class="hidden" alt="">
    <svg class="live-ring" viewBox="0 0 100 100" aria-hidden="true"><circle id="ring-bg" cx="50" cy="50" r="46"></circle></svg>
  </div>
  <canvas id="shot" class="hidden"></canvas>
  <div class="actions center" id="live-actions"><button type="button" id="btn-live-capture" disabled>Take photo</button></div>
  <div class="actions center hidden" id="live-review"><button type="button" id="btn-live-use" disabled>Use this photo</button> <button type="button" id="btn-live-retake" class="secondary">Retake</button></div>
  <div class="actions center hidden" id="live-problem"><button type="button" id="btn-live-retry-cam" class="secondary">Try camera again</button></div>
</div>

<div id="step-done" class="card finalize hidden">
  ${citrateLoaderSvg('kyc-loader')}
  <h2 id="fin-title" tabindex="-1">Finalizing verification…</h2>
  <p class="muted" id="fin-sub">Checking what you sent. This only takes a moment.</p>
  <div class="bar"><i id="fin-bar"></i></div>
  <ul class="checks hidden" id="fin-checks">
    <li id="chk-life"><span class="tick">✓</span> Face matched to your ID</li>
    <li id="chk-id"><span class="tick">✓</span> Screening cleared</li>
  </ul>
  <p id="fin-actions" class="hidden" style="margin-top:1.1rem">
    <button type="button" id="fin-retry" class="secondary">Try again</button>
    <button type="button" id="fin-continue">Continue →</button>
  </p>
</div>

<div class="card">
  <h2>Continue on your phone</h2>
  <p class="muted">Prefer to use your phone's camera? Scan this code, or press the button to show it.</p>
  <p style="margin-top:.5rem"><button type="button" id="btn-handoff" class="secondary">Show phone hand-off →</button></p>
  <div id="handoff" class="hidden" style="margin-top:.5rem">
    <div class="qr">
      <div class="code" id="qr-code" aria-label="Scan to continue on your phone"></div>
      <div>
        <p class="muted" style="margin:0 0 .35rem">Scan with your phone camera, or open this link:</p>
        <p style="margin:0"><a id="handoff-url" href="#" target="_blank" style="word-break:break-all; font-family:var(--font-mono); font-size:11px"></a></p>
        <p class="muted" id="handoff-poll" style="margin-top:.5rem">Waiting for the phone to complete…</p>
      </div>
    </div>
  </div>
</div>

<script${nonceAttr}>
${CITRATE_LOADER_SCRIPT}
(() => {
  const qs = (id) => document.getElementById(id);
  const session = new URLSearchParams(location.search).get('session');
  // Two live regions, both in the page from the start (a region whose role changes later is
  // not announced reliably): progress goes to the polite one, errors to the alert one. Only
  // one has text at a time. The same error twice in a row is still a change of text, so it
  // is announced again.
  let alertFlip = false;
  const setStatus = (msg, cls) => {
    const s = qs('status'), a = qs('alert'), isErr = cls === 'err';
    s.textContent = isErr ? '' : (msg || ''); s.className = isErr ? 'muted' : (cls || 'muted');
    if (!isErr || !msg) { a.textContent = ''; return; }
    alertFlip = a.textContent === msg ? !alertFlip : false;
    a.textContent = alertFlip ? msg + '\u00a0' : msg;
  };
  const show = (id, on) => qs(id).classList.toggle('hidden', !on);
  const focusOn = (id) => { const el = qs(id); if (el && el.focus) el.focus(); };
  const HEADING = { consent:'h-consent', document:'h-document', liveness:'h-liveness', done:'fin-title' };
  const step = (name) => {
    for (const k of ['consent','document','liveness','done']) qs('step-'+k).classList.toggle('hidden', k !== name);
    qs('s1').classList.toggle('active', name==='consent');
    qs('s2').classList.toggle('active', name==='document');
    qs('s3').classList.toggle('active', name==='liveness');
    focusOn(HEADING[name]);
  };
  if (!session) { setStatus('Missing or invalid session link.', 'err'); return; }

  let dek = null;
  let dekLoadInFlight = null;
  let needsBack = false;
  const hasReadyDek = () => dek !== null && dek instanceof CryptoKey;
  const NOT_READY = 'Secure encryption is not ready. Retry secure setup.';
  function syncEncryptionControls() {
    const ready = hasReadyDek();
    qs('btn-consent').disabled = !ready;
    qs('btn-id-use').disabled = !ready || docBusy;
    qs('btn-live-use').disabled = !ready || liveBusy;
    qs('btn-document').disabled = !ready || docBusy || !(frontBlob && (!needsBack || backBlob));
  }
  async function importKey(raw) { return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']); }
  async function sealBytes(bytes) {
    if (!hasReadyDek()) throw new Error(NOT_READY);
    const key = dek;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const out = new Uint8Array(await crypto.subtle.encrypt({ name:'AES-GCM', iv, tagLength:128 }, key, bytes));
    const ct = out.slice(0, out.length - 16), tag = out.slice(out.length - 16);
    const env = new Uint8Array(1 + 12 + 16 + ct.length);
    env[0] = 1; env.set(iv, 1); env.set(tag, 13); env.set(ct, 29);
    let bin = ''; for (const b of env) bin += String.fromCharCode(b); return btoa(bin);
  }
  const sealText = (s) => sealBytes(new TextEncoder().encode(s));
  const blobToSealed = async (b) => sealBytes(new Uint8Array(await b.arrayBuffer()));

  async function api(path, body) {
    const r = await fetch(path, { method:'POST', headers:{'content-type':'application/json'}, body: JSON.stringify({ session, ...body }) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { const e = new Error(j.reason || j.error || ('HTTP '+r.status)); e.status = r.status; e.code = j.error; throw e; }
    return j;
  }

  const EXPIRED = 'This verification link has expired. Go back to where you started and open a new one.';
  // An honest reason for a failed upload. The photo is still in memory, so the same button retries.
  function uploadProblem(e) {
    const kept = ' Your photo is still on this device and was not sent.';
    if (!e || !e.status) return 'The upload did not go through.' + kept + ' Check your connection, then try again.';
    if (e.status === 401) return EXPIRED;
    if (e.status === 403) return 'This link only works in the browser that started the verification. Open it there, or scan the phone code it shows.';
    if (e.status === 409) return 'This verification is closed, so its photos can no longer be changed.';
    if (e.status === 503) return 'The photo could not be saved just now.' + kept + ' Try again in a moment.';
    if (e.status === 429) return 'Too many photos were sent for this step. Wait a while, then try again.' + kept;
    if (e.status === 400 || e.status === 413) return 'That photo is too large to send. Retake it or choose a smaller file.';
    return 'The upload failed.' + kept + ' Try again in a moment.';
  }

  // Camera start, with the reason when it fails: 'denied' | 'none' | 'busy'.
  async function openCamera(video) {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) throw { name: 'NotFoundError' };
    return navigator.mediaDevices.getUserMedia({ video });
  }
  function cameraProblem(e) {
    const n = e && e.name;
    if (n === 'NotAllowedError' || n === 'SecurityError') return 'denied';
    if (n === 'NotFoundError' || n === 'OverconstrainedError') return 'none';
    return 'busy';
  }
  const CAMERA_COPY = {
    denied: 'Camera access is blocked. Allow the camera for this site in your browser settings, then press Try camera again.',
    none: 'No camera was found on this device.',
    busy: 'The camera could not start. Close other apps that are using it, then press Try camera again.',
  };
  const NOT_SENT_YET = 'Camera is on. Nothing is sent until you press Use this photo.';
  // A <video> that was hidden during review can come back paused (iOS Safari): start it again.
  const resume = (v) => { if (v.play) { const p = v.play(); if (p && p.catch) p.catch(() => {}); } };
  // A captured frame must not stay behind in the scratch canvas.
  const wipeCanvas = (id) => { const c = qs(id); c.width = 0; c.height = 0; };

  function loadDek() {
    if (dekLoadInFlight) return dekLoadInFlight;
    dekLoadInFlight = (async () => {
      dek = null;
      qs('dek-retry').classList.add('hidden');
      setStatus('Preparing secure encryption…');
      syncEncryptionControls();
      try {
        const r = await fetch('/verify/dek?session=' + encodeURIComponent(session));
        if (!r.ok) throw new Error(r.status === 401 ? EXPIRED : 'Try again in a moment.');
        const { dek: b64 } = await r.json();
        const raw = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
        const key = await importKey(raw);
        if (!(key instanceof CryptoKey)) throw new Error('invalid encryption key');
        dek = key;
        setStatus('');
      } catch (e) {
        dek = null;
        setStatus('Secure setup failed: ' + String(e.message || e), 'err');
        qs('dek-retry').classList.remove('hidden');
      }
      syncEncryptionControls();
    })().finally(() => { dekLoadInFlight = null; });
    return dekLoadInFlight;
  }
  qs('btn-dek-retry').onclick = () => { void loadDek(); };

  // Step 1: structured identity
  qs('btn-consent').onclick = async () => {
    if (!qs('c-bipa').checked || !qs('c-terms').checked) return setStatus('Please accept both consents.', 'err');
    const val = (id) => (qs(id).value || '').trim();
    const idType = qs('idtype').value;
    const identity = {
      name: val('name'), dob: qs('dob').value, idType,
      address: { street: val('street'), city: val('city'), state: qs('state').value, zip: val('zip'), country: qs('country').value },
      nationality: qs('nationality').value,
    };
    if (!identity.name || !identity.dob) return setStatus('Name and date of birth are required.', 'err');
    if (!idType) return setStatus("Please choose the ID you'll use to verify.", 'err');
    if (!identity.address.street || !identity.address.city || !identity.address.country) return setStatus('Street, city and country are required.', 'err');
    if (identity.address.country === 'US' && !identity.address.state) return setStatus('Please select your state.', 'err');
    if (!identity.nationality) return setStatus('Please select your nationality.', 'err');
    if (!hasReadyDek()) return setStatus(NOT_READY, 'err');
    try {
      setStatus('Encrypting…');
      await api('/verify/consent', { consent:{ bipa:true, terms:true }, identityCt: await sealText(JSON.stringify(identity)) });
      setStatus('');
      // Driver's licenses and state/national ID cards carry the machine-readable data on
      // the BACK, so it is required. Passports have everything on the photo page.
      needsBack = idType === 'dl' || idType === 'state_id' || idType === 'national_id';
      qs('btn-document').textContent = needsBack ? 'Use these photos' : 'Use this photo';
      step('document');
      await startIdCamera();
    } catch (e) { setStatus(e && e.status === 401 ? EXPIRED : String(e.message || e), 'err'); }
  };

  // ---- Step 2: ID photo. The person presses the shutter, reviews, then keeps or retakes. ----
  // frontBlob/backBlob: photos the person accepted. idPending: the photo under review.
  let frontBlob = null, backBlob = null, idPending = null, idTaking = false;
  let idStream = null, idRAF = 0, idSide = 'front', docBusy = false, uploadMode = false;
  const upUrl = { front: null, back: null };

  function frameSharpness(video) {
    const c = qs('id-canvas'), w = 168, h = 106; c.width = w; c.height = h;
    const ctx = c.getContext('2d');
    const vw = video.videoWidth, vh = video.videoHeight;
    ctx.drawImage(video, vw * 0.06, vh * 0.08, vw * 0.88, vh * 0.84, 0, 0, w, h);
    const d = ctx.getImageData(0, 0, w, h).data;
    const g = (i) => 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2];
    let sum = 0, sum2 = 0, n = 0;
    for (let y = 1; y < h - 1; y++) for (let x = 1; x < w - 1; x++) {
      const i = (y * w + x) * 4;
      const lap = 4 * g(i) - g(i - 4) - g(i + 4) - g(i - w * 4) - g(i + w * 4);
      sum += lap; sum2 += lap * lap; n++;
    }
    return sum2 / n - (sum / n) * (sum / n); // Laplacian variance, a focus/edge-energy measure
  }
  const SHARP = 90;
  const sideLabel = () => (idSide === 'front' ? 'Front of ID' : 'Back of ID');
  // GUIDANCE ONLY: turns the frame green when the picture looks sharp. It never takes the photo.
  function guideLoop() {
    const v = qs('id-cam');
    if (v && v.videoWidth) {
      const sharp = frameSharpness(v) > SHARP;
      qs('id-guide').classList.toggle('ready', sharp);
      qs('id-guide-label').textContent = sharp ? 'Looks sharp' : sideLabel();
      qs('btn-id-capture').disabled = false;
    }
    idRAF = requestAnimationFrame(guideLoop);
  }
  function stopGuide() { if (idRAF) cancelAnimationFrame(idRAF); idRAF = 0; }
  function stopIdCamera() {
    stopGuide(); if (idStream) idStream.getTracks().forEach((t) => t.stop());
    idStream = null; qs('id-cam').srcObject = null;
  }
  // Release the photo under review: its preview URL, the <img>, and the scratch canvas.
  function dropIdPending() {
    if (idPending) URL.revokeObjectURL(idPending.url);
    idPending = null; qs('id-review-img').removeAttribute('src'); wipeCanvas('id-canvas');
  }
  function setUploadPhoto(side, file) {
    const img = qs(side === 'front' ? 'doc-preview' : 'doc-back-preview');
    if (upUrl[side]) URL.revokeObjectURL(upUrl[side]);
    upUrl[side] = file ? URL.createObjectURL(file) : null;
    if (file) img.src = upUrl[side]; else img.removeAttribute('src');
    img.classList.toggle('hidden', !file);
    if (side === 'front') frontBlob = file || null; else backBlob = file || null;
    syncEncryptionControls();
  }
  function clearUploadPhotos() {
    setUploadPhoto('front', null); setUploadPhoto('back', null);
    qs('doc-file').value = ''; qs('doc-back-file').value = '';
  }
  function showIdCamera() {
    show('id-review', false); show('id-cam-problem', false); show('id-scan', true); show('id-cam-actions', true);
    qs('id-guide').classList.remove('ready'); qs('id-guide-label').textContent = sideLabel();
    qs('doc-hint').textContent = idSide === 'back'
      ? 'Turn your ID over. Hold the back inside the frame, then press Take photo.'
      : (needsBack ? 'Hold the front of your ID inside the frame, then press Take photo. The back comes next.'
                   : 'Hold your passport photo page inside the frame, then press Take photo.');
    const v = qs('id-cam');
    qs('btn-id-capture').disabled = !v.videoWidth;
    v.onloadedmetadata = () => { qs('btn-id-capture').disabled = false; };
    resume(v); stopGuide(); guideLoop();
  }
  async function startIdCamera() {
    uploadMode = false; clearUploadPhotos(); dropIdPending(); idSide = 'front';
    show('id-upload', false); show('id-upload-offer', true);
    try { idStream = await openCamera({ facingMode: 'environment', width: { ideal: 1920 } }); }
    catch (e) { return idCameraFailed(cameraProblem(e)); }
    qs('id-cam').srcObject = idStream;
    showIdCamera(); setStatus(NOT_SENT_YET);
  }
  function showUpload() {
    uploadMode = true; stopIdCamera(); dropIdPending(); frontBlob = null; backBlob = null;
    show('id-scan', false); show('id-cam-actions', false); show('id-review', false);
    show('id-upload', true); show('id-upload-offer', false); show('back-wrap', needsBack);
    qs('doc-hint').textContent = 'Upload a photo of your ID instead.';
    qs('btn-document').disabled = true;
  }
  function idCameraFailed(kind) {
    showUpload(); show('id-cam-problem', true); show('btn-id-retry-cam', kind !== 'none');
    setStatus(CAMERA_COPY[kind] + ' You can also upload photos of your ID below.', 'err');
    focusOn(kind !== 'none' ? 'btn-id-retry-cam' : 'doc-file');
  }
  function takeIdPhoto() {
    const v = qs('id-cam');
    if (!idStream || !v.videoWidth || idPending || idTaking || docBusy) return;
    idTaking = true; // set before the photo is encoded: a second press does nothing
    const sharp = frameSharpness(v) > SHARP;
    stopGuide();
    const c = qs('id-canvas'); c.width = v.videoWidth; c.height = v.videoHeight;
    c.getContext('2d').drawImage(v, 0, 0);
    c.toBlob((blob) => {
      wipeCanvas('id-canvas'); idTaking = false;
      if (!blob) { setStatus('The photo could not be taken. Press Take photo again.', 'err'); guideLoop(); return; }
      dropIdPending(); // never two previews: an earlier one is released first
      idPending = { blob, url: URL.createObjectURL(blob) };
      const img = qs('id-review-img'); img.src = idPending.url;
      img.alt = 'The photo you just took of the ' + (idSide === 'front' ? 'front' : 'back') + ' of your ID';
      show('id-scan', false); show('id-cam-actions', false); show('id-review', true);
      qs('doc-hint').textContent = 'Check the photo: all four corners in view, text easy to read, no glare.';
      setStatus(sharp ? 'Photo taken. Use it, or retake it.'
                      : 'Photo taken. It may be blurry. Check that the text is easy to read, or retake it.', sharp ? 'ok' : 'muted');
      focusOn('btn-id-use');
    }, 'image/jpeg', 0.92);
  }
  function setDocBusy(on) {
    docBusy = on; qs('btn-id-retake').disabled = on;
    syncEncryptionControls();
  }
  // Encrypt and send the accepted photo(s). Runs only from a "Use" button.
  async function submitDocument() {
    if (docBusy || !frontBlob || (needsBack && !backBlob)) return;
    if (!hasReadyDek()) return setStatus(NOT_READY, 'err');
    setDocBusy(true);
    try {
      setStatus('Encrypting and sending…');
      await api('/verify/evidence', { kind: 'document', ciphertext: await blobToSealed(frontBlob) });
      if (needsBack) await api('/verify/evidence', { kind: 'document-back', ciphertext: await blobToSealed(backBlob) });
    } catch (e) {
      setDocBusy(false); setStatus(uploadProblem(e), 'err'); focusOn(uploadMode ? 'btn-document' : 'btn-id-use'); return;
    }
    // Sent: nothing of the ID stays in this page.
    stopIdCamera(); dropIdPending(); clearUploadPhotos(); frontBlob = null; backBlob = null; setDocBusy(false);
    setStatus(''); step('liveness'); await startLiveness();
  }
  qs('btn-id-capture').onclick = takeIdPhoto;
  qs('btn-id-retake').onclick = () => {
    if (docBusy) return;
    dropIdPending(); showIdCamera();
    setStatus('Photo discarded. Take a new one when you are ready.'); focusOn('btn-id-capture');
  };
  qs('btn-id-use').onclick = async () => {
    if (!idPending || docBusy) return;
    if (idSide === 'front') frontBlob = idPending.blob; else backBlob = idPending.blob;
    if (idSide === 'front' && needsBack) {
      dropIdPending(); idSide = 'back'; showIdCamera();
      setStatus('Front photo kept on this device. Now the back.', 'ok'); focusOn('btn-id-capture'); return;
    }
    await submitDocument();
  };
  qs('btn-id-retry-cam').onclick = startIdCamera;
  qs('id-upload-toggle').onclick = () => { showUpload(); show('id-cam-problem', true); show('btn-id-retry-cam', true); setStatus(''); focusOn('doc-file'); };
  qs('doc-file').onchange = () => { const f = qs('doc-file').files; setUploadPhoto('front', (f && f[0]) || null); };
  qs('doc-back-file').onchange = () => { const f = qs('doc-back-file').files; setUploadPhoto('back', (f && f[0]) || null); };
  qs('btn-document').onclick = submitDocument;

  // ---- Step 3: face photo. Same rule: the person presses the shutter, reviews, keeps or retakes. ----
  // The page does not judge liveness. The presentation-attack and face-match checks run on
  // the server against the uploaded photo.
  let liveStream = null, livePending = null, liveBusy = false, liveTaking = false;
  function stopLiveCamera() { if (liveStream) liveStream.getTracks().forEach((t) => t.stop()); liveStream = null; qs('cam').srcObject = null; }
  function dropLivePending() {
    if (livePending) URL.revokeObjectURL(livePending.url);
    livePending = null; qs('live-review-img').removeAttribute('src'); wipeCanvas('shot');
  }
  function showLiveCamera() {
    show('live-problem', false); show('live-review', false); show('live-review-img', false);
    show('live-wrap', true); show('cam', true); show('live-actions', true);
    const v = qs('cam');
    qs('btn-live-capture').disabled = !v.videoWidth;
    v.onloadedmetadata = () => { qs('btn-live-capture').disabled = false; };
    resume(v);
  }
  async function startLiveness() {
    dropLivePending();
    try { liveStream = await openCamera({ facingMode: 'user' }); }
    catch (e) {
      const kind = cameraProblem(e);
      show('live-wrap', false); show('live-actions', false); show('live-review', false);
      show('live-problem', true); show('btn-live-retry-cam', kind !== 'none');
      setStatus(CAMERA_COPY[kind] + ' You can also continue on your phone with the code below.', 'err');
      focusOn(kind !== 'none' ? 'btn-live-retry-cam' : 'btn-handoff');
      return;
    }
    qs('cam').srcObject = liveStream;
    showLiveCamera(); setStatus(NOT_SENT_YET);
  }
  function takeLivePhoto() {
    const v = qs('cam');
    if (!liveStream || !v.videoWidth || livePending || liveTaking || liveBusy) return;
    liveTaking = true;
    const c = qs('shot'); c.width = v.videoWidth; c.height = v.videoHeight;
    c.getContext('2d').drawImage(v, 0, 0, c.width, c.height);
    c.toBlob((blob) => {
      wipeCanvas('shot'); liveTaking = false;
      if (!blob) { setStatus('The photo could not be taken. Press Take photo again.', 'err'); return; }
      dropLivePending();
      livePending = { blob, url: URL.createObjectURL(blob) };
      const img = qs('live-review-img'); img.src = livePending.url; img.alt = 'The photo you just took of your face';
      show('cam', false); show('live-review-img', true); show('live-actions', false); show('live-review', true);
      setStatus('Photo taken. Use it, or retake it.', 'ok'); focusOn('btn-live-use');
    }, 'image/jpeg', 0.9);
  }
  function setLiveBusy(on) { liveBusy = on; qs('btn-live-retake').disabled = on; syncEncryptionControls(); }
  qs('btn-live-capture').onclick = takeLivePhoto;
  qs('btn-live-retake').onclick = () => {
    if (liveBusy) return;
    dropLivePending(); showLiveCamera();
    setStatus('Photo discarded. Take a new one when you are ready.'); focusOn('btn-live-capture');
  };
  qs('btn-live-retry-cam').onclick = startLiveness;
  qs('btn-live-use').onclick = async () => {
    if (!livePending || liveBusy) return;
    if (!hasReadyDek()) return setStatus(NOT_READY, 'err');
    setLiveBusy(true);
    try {
      setStatus('Encrypting and sending…');
      await api('/verify/evidence', { kind: 'liveness', ciphertext: await blobToSealed(livePending.blob) });
      await api('/verify/complete', {});
    } catch (e) { setLiveBusy(false); setStatus(uploadProblem(e), 'err'); focusOn('btn-live-use'); return; }
    setLiveBusy(false); setStatus(''); finalize();
  };

  // Device hand-off: self-hosted QR (SVG injected from the server; token stays on-origin)
  qs('btn-handoff').onclick = async () => {
    try {
      const { mobileUrl, qrSvg } = await api('/verify/handoff', {});
      qs('handoff').classList.remove('hidden');
      if (qrSvg) qs('qr-code').innerHTML = qrSvg;
      const a = qs('handoff-url'); a.href = mobileUrl; a.textContent = mobileUrl;
      const poll = setInterval(async () => {
        try { const r = await fetch('/verify/status?session=' + encodeURIComponent(session)); const j = await r.json();
          if (j.captureComplete) { clearInterval(poll); qs('handoff-poll').textContent = '✓ Completed on your phone.'; finalize(); }
        } catch {}
      }, 3000);
    } catch (e) { setStatus(e && e.status === 401 ? EXPIRED : String(e.message || e), 'err'); }
  };

  // Finalize: federated-mark loader + progress while we poll for the decision, then an
  // HONEST outcome: verified (confirm and auto-advance), rejected (say so), or still
  // pending ("submitted for review", never a made-up pass).
  function finalize() {
    // Capture is over (here or on the phone): cameras off, no photo left in the page.
    stopIdCamera(); dropIdPending(); clearUploadPhotos(); frontBlob = null; backBlob = null;
    stopLiveCamera(); dropLivePending();
    step('done');
    const bar = qs('fin-bar');
    if (window.startCitrateLoader) { try { window.startCitrateLoader(qs('kyc-loader')); } catch {} }
    let pct = 8; bar.style.width = pct + '%';
    const tick = setInterval(() => { pct = Math.min(pct + 6, 90); bar.style.width = pct + '%'; }, 700);
    let polls = 0;
    const stop = () => { clearInterval(tick); clearInterval(poll); };
    const poll = setInterval(async () => {
      polls++;
      try {
        const r = await fetch('/verify/status?session=' + encodeURIComponent(session));
        const j = await r.json();
        if (j.status === 'verified') {
          stop(); bar.style.width = '100%';
          qs('fin-title').textContent = "You're verified"; qs('fin-title').className = 'ok';
          qs('fin-sub').textContent = 'Redirecting you back…';
          qs('fin-checks').classList.remove('hidden');
          setTimeout(() => qs('chk-life').classList.add('on'), 150);
          setTimeout(() => qs('chk-id').classList.add('on'), 650);
          setTimeout(() => { location.href = '/kyc/return'; }, 2400);
        } else if (j.status === 'rejected') {
          // Rare: a manual compliance decision. Keep it gentle and retryable.
          stop(); bar.style.width = '100%';
          qs('fin-title').textContent = "Let's try that again"; qs('fin-title').className = '';
          // This verification is closed and its photos cannot be changed: the way forward is
          // a new verification, so the reload button is not offered here.
          qs('fin-sub').textContent = "We weren't able to confirm your identity from these photos. This verification is now closed. To try again, press Continue and start a new verification with a clear, well-lit photo of your ID and your face, or contact support if this keeps happening.";
          show('fin-retry', false);
          qs('fin-actions').classList.remove('hidden');
        } else if (j.decision === 'needs-review' || polls >= 8) {
          // Could not auto-verify (for example a low-resolution ID photo). NOT a failure:
          // confirm receipt and promise the email once a person confirms it. Offer a retry.
          stop(); bar.style.width = '100%';
          qs('fin-title').textContent = '✓ Received. Almost there'; qs('fin-title').className = 'ok';
          qs('fin-sub').innerHTML = "Thanks! We just need a moment to finish confirming your identity. <strong>We'll email you as soon as it's approved</strong>, usually shortly. You can retry with clearer photos, or head back and we'll take it from here.";
          qs('fin-actions').classList.remove('hidden');
        }
      } catch {}
    }, 2500);
    qs('fin-retry').onclick = () => { location.reload(); };
    qs('fin-continue').onclick = () => { location.href = '/kyc/return'; };
  }
  // Start only after all capture and busy state is initialized.
  void loadDek();
})();
</script>
</body></html>`;
}
