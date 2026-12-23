/**
 * KYC capture page: the person takes the photo, sees it, and can retake it before anything
 * is sent. This drives the REAL inline script that /verify serves (`renderCaptureUI()`),
 * against a small in-test DOM, with real WebCrypto: what the page uploads is decrypted here
 * with `openBytes`, the same call the engine uses.
 *
 * Not covered here (needs a real browser and camera): the live video, the real canvas
 * pixels, the browser permission prompt. See the manual check in the pull request.
 */
import { describe, expect, it } from 'vitest';
import { randomBytes } from 'node:crypto';
import { renderCaptureUI } from '../src/verify-ui.js';
import { openBytes } from '../src/kyc-crypto.js';

const EM_DASH = '—';

class FakeClassList {
  constructor(private readonly el: FakeEl) {}
  private get set(): Set<string> {
    return new Set(this.el.className.split(/\s+/).filter(Boolean));
  }
  private put(s: Set<string>): void {
    this.el.className = [...s].join(' ');
  }
  add(c: string): void {
    const s = this.set;
    s.add(c);
    this.put(s);
  }
  remove(c: string): void {
    const s = this.set;
    s.delete(c);
    this.put(s);
  }
  contains(c: string): boolean {
    return this.set.has(c);
  }
  toggle(c: string, force?: boolean): boolean {
    const on = force === undefined ? !this.contains(c) : force;
    if (on) this.add(c);
    else this.remove(c);
    return on;
  }
}

class FakeEl {
  className = '';
  textContent = '';
  innerHTML = '';
  value = '';
  checked = false;
  disabled = false;
  files: Blob[] = [];
  srcObject: unknown = null;
  alt = '';
  href = '';
  style: Record<string, string> = {};
  width = 0;
  height = 0;
  videoWidth = 0;
  videoHeight = 0;
  onclick: ((e: unknown) => unknown) | null = null;
  onchange: ((e: unknown) => unknown) | null = null;
  onloadedmetadata: ((e: unknown) => unknown) | null = null;
  readonly classList = new FakeClassList(this);
  readonly attrs = new Map<string, string>();
  toBlobCalls = 0;

  constructor(
    readonly page: Page,
    readonly tag: string,
    readonly id: string,
  ) {}

  get src(): string {
    return this.attrs.get('src') ?? '';
  }
  set src(v: string) {
    this.attrs.set('src', v);
  }
  setAttribute(k: string, v: string): void {
    this.attrs.set(k, String(v));
  }
  getAttribute(k: string): string | null {
    return this.attrs.get(k) ?? null;
  }
  removeAttribute(k: string): void {
    this.attrs.delete(k);
  }
  focus(): void {
    this.page.focused = this.id;
  }
  getContext(): unknown {
    const page = this.page;
    return {
      drawImage: () => undefined,
      getImageData: (_x: number, _y: number, w: number, h: number) => {
        const data = new Uint8ClampedArray(w * h * 4);
        if (page.sharp) for (let i = 0; i < w * h; i++) data.fill((i + Math.floor(i / w)) % 2 ? 255 : 0, i * 4, i * 4 + 3);
        return { data };
      },
    };
  }
  toBlob(cb: (b: Blob | null) => void, type: string): void {
    this.toBlobCalls++;
    const n = ++this.page.frames;
    queueMicrotask(() => cb(new Blob([`frame-${n}`], { type })));
  }
  async click(): Promise<void> {
    if (this.disabled) throw new Error(`#${this.id} is disabled`);
    if (this.classList.contains('hidden')) throw new Error(`#${this.id} is hidden`);
    if (!this.onclick) throw new Error(`#${this.id} has no click handler`);
    await this.onclick({ preventDefault: () => undefined });
  }
}

interface Call {
  path: string;
  body: Record<string, unknown>;
}
type Fail = { network: true } | { status: number; body: Record<string, unknown> };

class Page {
  readonly html = renderCaptureUI();
  readonly els = new Map<string, FakeEl>();
  readonly dek = randomBytes(32);
  focused = '';
  sharp = false;
  frames = 0;
  readonly calls: Call[] = [];
  readonly fail = new Map<string, Fail[]>();
  readonly made: string[] = [];
  readonly revoked: string[] = [];
  readonly streams: { stopped: boolean; constraints: unknown }[] = [];
  /** Queue of getUserMedia outcomes; empty means success. */
  readonly cameraErrors: string[] = [];
  hasMediaDevices = true;
  private raf: (() => void)[] = [];
  private timeouts: (() => void)[] = [];

  constructor() {
    for (const m of this.html.matchAll(/<([a-zA-Z0-9]+)\b([^>]*?)\sid="([^"]+)"([^>]*)>/g)) {
      const el = new FakeEl(this, m[1]!.toLowerCase(), m[3]!);
      const attrs = `${m[2]} ${m[4]}`;
      el.className = /\sclass="([^"]*)"/.exec(attrs)?.[1] ?? '';
      el.disabled = /\sdisabled\b/.test(attrs);
      for (const a of attrs.matchAll(/\s([a-z-]+)="([^"]*)"/g)) el.attrs.set(a[1]!, a[2]!);
      const inner = new RegExp(`id="${m[3]}"[^>]*>([^<]*)<`).exec(this.html)?.[1];
      if (inner) el.textContent = inner;
      if (el.tag === 'video') {
        el.videoWidth = 1280;
        el.videoHeight = 720;
      }
      this.els.set(el.id, el);
    }
  }

  el(id: string): FakeEl {
    const e = this.els.get(id);
    if (!e) throw new Error(`no element #${id} in the served page`);
    return e;
  }
  visible(id: string): boolean {
    return !this.el(id).classList.contains('hidden');
  }
  /** The message the person sees: the alert region when it has text, else the status region. */
  status(): string {
    return this.el('alert').textContent || this.el('status').textContent;
  }
  /** True while an error is shown (and announced by the alert region). */
  hasError(): boolean {
    return this.el('alert').textContent !== '';
  }
  evidence(): Call[] {
    return this.calls.filter((c) => c.path === '/verify/evidence');
  }
  plain(c: Call): string {
    return openBytes(String(c.body['ciphertext']), this.dek).toString('utf8');
  }
  liveCameras(): number {
    return this.streams.filter((s) => !s.stopped).length;
  }

  boot(): void {
    // The page has one inline script. Cut it out by position (this reads our own page; it
    // is not HTML filtering).
    const open = this.html.indexOf('<script>');
    const close = this.html.lastIndexOf('</script>');
    if (open < 0 || close < open) throw new Error('no inline script in the served page');
    const script = this.html.slice(open + '<script>'.length, close);
    const page = this;
    const document = { getElementById: (id: string) => this.els.get(id) ?? null };
    const location = { search: '?session=tok-1', href: '', reload: () => undefined };
    const mediaDevices = {
      getUserMedia: async (constraints: unknown) => {
        const err = page.cameraErrors.shift();
        if (err) throw Object.assign(new Error(err), { name: err });
        const s = { stopped: false, constraints };
        page.streams.push(s);
        return { getTracks: () => [{ stop: () => { s.stopped = true; } }] };
      },
    };
    const navigator = this.hasMediaDevices ? { mediaDevices } : {};
    const url = {
      createObjectURL: () => {
        const u = `blob:test/${page.made.length + 1}`;
        page.made.push(u);
        return u;
      },
      revokeObjectURL: (u: string) => {
        page.revoked.push(u);
      },
    };
    const fetchFake = async (path: string, init?: { method?: string; body?: string }) => {
      const p = path.split('?')[0]!;
      const body = init?.body ? (JSON.parse(init.body) as Record<string, unknown>) : {};
      const f = page.fail.get(p)?.shift();
      if (f && 'network' in f) throw new TypeError('Failed to fetch');
      page.calls.push({ path: p, body });
      if (f) return { ok: false, status: f.status, json: async () => f.body };
      if (p === '/verify/dek') return { ok: true, status: 200, json: async () => ({ dek: page.dek.toString('base64') }) };
      if (p === '/verify/status') return { ok: true, status: 200, json: async () => ({ status: 'pending' }) };
      return { ok: true, status: 200, json: async () => ({ ok: true }) };
    };
    const window: Record<string, unknown> = {};
    const run = new Function(
      'document', 'window', 'location', 'navigator', 'URL', 'fetch',
      'requestAnimationFrame', 'cancelAnimationFrame', 'setTimeout', 'clearTimeout', 'setInterval', 'clearInterval',
      script,
    );
    run(
      document, window, location, navigator, url, fetchFake,
      (cb: () => void) => { this.raf.push(cb); return this.raf.length; },
      () => { this.raf = []; },
      (cb: () => void) => { this.timeouts.push(cb); return this.timeouts.length; },
      () => undefined,
      () => 0,
      () => undefined,
    );
  }

  /** Run n animation frames (each runs the callbacks queued by the one before). */
  pump(n: number): void {
    for (let i = 0; i < n; i++) {
      const q = this.raf;
      this.raf = [];
      for (const cb of q) cb();
    }
  }
  /** Fire every pending timeout, and the ones those schedule, with real async gaps between. */
  async runTimers(rounds = 8): Promise<void> {
    for (let i = 0; i < rounds; i++) {
      const q = this.timeouts;
      this.timeouts = [];
      for (const cb of q) cb();
      await tick();
    }
  }
}

const tick = () => new Promise<void>((r) => setTimeout(r, 5));
async function until(cond: () => boolean, what: string): Promise<void> {
  for (let i = 0; i < 400; i++) {
    if (cond()) return;
    await tick();
  }
  throw new Error(`timed out waiting for: ${what}`);
}

/** Fill step 1 and continue, landing on the document step. */
async function toDocument(page: Page, idType: 'passport' | 'dl'): Promise<void> {
  page.boot();
  await tick();
  page.el('c-bipa').checked = true;
  page.el('c-terms').checked = true;
  page.el('name').value = 'Ada Lovelace';
  page.el('dob').value = '1990-12-10';
  page.el('idtype').value = idType;
  page.el('street').value = '1 Main St';
  page.el('city').value = 'London';
  page.el('zip').value = 'N1';
  page.el('country').value = 'GB';
  page.el('nationality').value = 'GB';
  await until(() => !page.el('btn-consent').disabled, 'the case key');
  await page.el('btn-consent').click();
  await until(() => page.visible('step-document'), 'the document step');
  expect(page.visible('step-document')).toBe(true);
  await tick();
}
async function takeId(page: Page): Promise<void> {
  await page.el('btn-id-capture').click();
  await until(() => page.visible('id-review'), 'the ID photo review');
}
/** Go through the document step with one accepted photo, landing on the face step. */
async function toFace(page: Page): Promise<void> {
  await toDocument(page, 'passport');
  await takeId(page);
  await page.el('btn-id-use').click();
  await until(() => page.visible('step-liveness'), 'the face step');
  await tick();
}
async function takeFace(page: Page): Promise<void> {
  await page.el('btn-live-capture').click();
  await until(() => page.visible('live-review'), 'the face photo review');
}

describe('capture page: controls and copy', () => {
  const page = new Page();
  it('has a labelled, keyboard-reachable shutter plus Use and Retake for both photos', () => {
    for (const id of ['btn-id-capture', 'btn-live-capture']) {
      expect(page.el(id).tag).toBe('button');
      expect(page.el(id).textContent.trim()).toBe('Take photo');
      expect(page.el(id).getAttribute('tabindex')).toBeNull(); // native button, in the tab order
    }
    for (const id of ['btn-id-use', 'btn-live-use']) expect(page.el(id).textContent.trim()).toBe('Use this photo');
    for (const id of ['btn-id-retake', 'btn-live-retake']) expect(page.el(id).textContent.trim()).toBe('Retake');
  });
  it('announces state changes and shows keyboard focus', () => {
    expect(page.el('status').getAttribute('aria-live')).toBe('polite');
    expect(page.el('status').getAttribute('role')).toBe('status');
    // Errors have their own region, present from the first render with a fixed role.
    expect(page.el('alert').getAttribute('role')).toBe('alert');
    expect(page.el('alert').getAttribute('aria-live')).toBe('assertive');
    expect(page.html).not.toMatch(/setAttribute\('role'/);
    expect(page.html).toMatch(/button:focus-visible[^{]*\{[^}]*outline:/);
  });
  it('labels every form field for assistive technology', () => {
    for (const m of page.html.matchAll(/<(input|select)\b[^>]*\sid="([^"]+)"/g)) {
      const id = m[2]!;
      const wrapped = new RegExp(`<label>\\s*<input[^>]*id="${id}"`).test(page.html);
      expect(wrapped || page.html.includes(`<label for="${id}"`), `label for #${id}`).toBe(true);
    }
  });
  it('does not promise automatic capture, and has no em-dash', () => {
    expect(page.html).not.toMatch(/capture it automatically|captured automatically|auto-capture/i);
    expect(page.html).not.toContain(EM_DASH);
    expect(page.html).not.toContain('&mdash;');
  });
});

/** The opening tags of the page's script elements, cut out by position (this reads our own page). */
function scriptOpenTags(html: string): string[] {
  const out: string[] = [];
  for (let i = html.indexOf('<script'); i >= 0; i = html.indexOf('<script', i + 1)) out.push(html.slice(i, html.indexOf('>', i) + 1));
  return out;
}

/** WCAG 2 contrast ratio of two #rrggbb colours. */
function contrast(a: string, b: string): number {
  const lum = (hex: string) => {
    const [r, g, bl] = [1, 3, 5].map((i) => {
      const c = parseInt(hex.slice(i, i + 2), 16) / 255;
      return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r! + 0.7152 * g! + 0.0722 * bl!;
  };
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (hi! + 0.05) / (lo! + 0.05);
}

describe('capture page: errors are announced and hints are readable', () => {
  it('hint, label and error text meet 4.5:1 on every surface they sit on', () => {
    const page = new Page();
    const v = (name: string) => new RegExp(`--${name}:(#[0-9a-fA-F]{6})`).exec(page.html)?.[1] ?? '';
    // .muted hints and field labels use --text-3; the step chips put it on --surface-sunk.
    expect(page.html).toMatch(/\.muted \{ color:var\(--text-3\)/);
    for (const fg of ['text-3', 'text-2', 'danger']) {
      for (const bg of ['canvas', 'surface', 'surface-2', 'surface-sunk']) {
        expect(contrast(v(fg), v(bg)), `${fg} on ${bg}`).toBeGreaterThanOrEqual(4.5);
      }
    }
  });

  it('the same error twice in a row changes the alert text both times, so it is announced again', async () => {
    const page = new Page();
    page.cameraErrors.push('NotAllowedError', 'NotAllowedError', 'NotAllowedError');
    await toDocument(page, 'passport');
    await until(() => page.hasError(), 'the camera error');
    const seen = [page.el('alert').textContent];
    for (let i = 0; i < 2; i++) {
      await page.el('btn-id-retry-cam').click(); // still blocked: the same message again
      await tick();
      expect(page.status()).toMatch(/blocked/i);
      seen.push(page.el('alert').textContent);
    }
    expect(seen[1]).not.toBe(seen[0]);
    expect(seen[2]).not.toBe(seen[1]);
    // The words the person reads are the same each time.
    expect(new Set(seen.map((t) => t.trim())).size).toBe(1);
  });

  it('progress and success messages clear the alert region', async () => {
    const page = new Page();
    await toDocument(page, 'passport');
    await takeId(page);
    page.fail.set('/verify/evidence', [{ network: true }]);
    await page.el('btn-id-use').click();
    await until(() => page.hasError(), 'the upload error');
    await page.el('btn-id-retake').click();
    expect(page.hasError()).toBe(false);
    expect(page.el('status').textContent).toMatch(/discarded/i);
  });

  it('a refused save (503) says the photo is still on the device', async () => {
    const page = new Page();
    await toDocument(page, 'passport');
    await takeId(page);
    page.fail.set('/verify/evidence', [{ status: 503, body: { error: 'not_saved' } }]);
    await page.el('btn-id-use').click();
    await until(() => page.hasError(), 'the error');
    expect(page.status()).toMatch(/could not be saved/i);
    expect(page.status()).toMatch(/still on this device/i);
  });
});

describe('capture page: one photo per press', () => {
  it('pressing Take photo twice before the first photo is ready takes one ID photo and makes one preview', async () => {
    const page = new Page();
    await toDocument(page, 'passport');
    const first = page.el('btn-id-capture').click();
    const second = page.el('btn-id-capture').click();
    await Promise.all([first, second]);
    await until(() => page.visible('id-review'), 'the ID photo review');
    expect(page.el('id-canvas').toBlobCalls).toBe(1);
    expect(page.made).toHaveLength(1);
    expect(page.el('id-review-img').src).toBe(page.made[0]);
    // After a retake the shutter works again.
    await page.el('btn-id-retake').click();
    await takeId(page);
    expect(page.el('id-canvas').toBlobCalls).toBe(2);
    expect(page.revoked).toContain(page.made[0]);
  });

  it('the same for the face photo', async () => {
    const page = new Page();
    await toFace(page);
    const before = page.made.length;
    const first = page.el('btn-live-capture').click();
    const second = page.el('btn-live-capture').click();
    await Promise.all([first, second]);
    await until(() => page.visible('live-review'), 'the face photo review');
    expect(page.el('shot').toBlobCalls).toBe(1);
    expect(page.made).toHaveLength(before + 1);
  });

  it('a rejected result does not offer to resend photos to the closed verification', () => {
    const html = renderCaptureUI();
    const at = html.indexOf("j.status === 'rejected'");
    const branch = html.slice(at, html.indexOf('} else if', at));
    expect(at).toBeGreaterThan(0);
    expect(branch).toContain("show('fin-retry', false)");
    expect(branch).toMatch(/start a new verification/);
    expect(branch).not.toMatch(/Please try again with/);
  });

  it('the page script carries the response nonce when one is given, and only then', () => {
    expect(scriptOpenTags(renderCaptureUI('abcDEF123_-xyz'))).toEqual(['<script nonce="abcDEF123_-xyz">']);
    expect(scriptOpenTags(renderCaptureUI())).toEqual(['<script>']);
    expect(scriptOpenTags(renderCaptureUI('"><x'))).toEqual(['<script>']);
  });
});

describe('capture page: ID photo', () => {
  it('never takes the photo on its own, however sharp the frame', async () => {
    const page = new Page();
    await toDocument(page, 'passport');
    page.sharp = true;
    page.pump(60);
    await tick();
    expect(page.el('id-guide').classList.contains('ready')).toBe(true); // guidance stays
    expect(page.el('id-canvas').toBlobCalls).toBe(0);
    expect(page.made).toHaveLength(0);
    expect(page.visible('id-review')).toBe(false);
    expect(page.evidence()).toHaveLength(0);
  });

  it('Take photo shows the photo with Use this photo and Retake; nothing is sent', async () => {
    const page = new Page();
    await toDocument(page, 'passport');
    await takeId(page);
    expect(page.el('id-review-img').src).toBe(page.made[0]);
    expect(page.el('id-review-img').alt).not.toBe('');
    expect(page.visible('id-scan')).toBe(false);
    expect(page.focused).toBe('btn-id-use');
    expect(page.status()).toMatch(/photo taken/i);
    expect(page.evidence()).toHaveLength(0);
  });

  it('warns when the photo looks blurry but still lets the person decide', async () => {
    const page = new Page();
    await toDocument(page, 'passport');
    page.sharp = false;
    await takeId(page);
    expect(page.status()).toMatch(/blurry/i);
    expect(page.el('btn-id-use').disabled).toBe(false);
  });

  it('Retake discards the photo on the device and can be repeated without limit', async () => {
    const page = new Page();
    await toDocument(page, 'passport');
    for (let i = 1; i <= 6; i++) {
      await takeId(page);
      expect(page.el('id-canvas').width).toBe(0); // the captured frame is not left in the canvas
      await page.el('btn-id-retake').click();
      expect(page.revoked).toEqual(page.made); // every earlier preview URL is released
      expect(page.el('id-review-img').src).toBe('');
      expect(page.visible('id-review')).toBe(false);
      expect(page.visible('id-scan')).toBe(true);
      expect(page.focused).toBe('btn-id-capture');
    }
    expect(page.evidence()).toHaveLength(0);
    expect(page.liveCameras()).toBe(1); // the camera stays on for the next attempt
  });

  it('Use this photo sends only the photo the person kept, then releases it', async () => {
    const page = new Page();
    await toDocument(page, 'passport');
    await takeId(page); // frame-1, discarded
    await page.el('btn-id-retake').click();
    await takeId(page); // frame-2, kept
    await page.el('btn-id-use').click();
    await until(() => page.visible('step-liveness'), 'the face step');
    expect(page.evidence().map((c) => [c.body['kind'], page.plain(c)])).toEqual([['document', 'frame-2']]);
    expect(page.revoked).toEqual(page.made);
    expect(page.streams[0]!.stopped).toBe(true); // the rear camera is released
  });

  it('two-sided ID: front then back, each reviewed, both sent only after the back is accepted', async () => {
    const page = new Page();
    await toDocument(page, 'dl');
    await takeId(page);
    await page.el('btn-id-use').click();
    await until(() => page.visible('id-scan'), 'the camera for the back');
    expect(page.el('id-guide-label').textContent).toMatch(/back/i);
    expect(page.evidence()).toHaveLength(0);

    await takeId(page); // frame-2, a bad back
    await page.el('btn-id-retake').click();
    await takeId(page); // frame-3
    await page.el('btn-id-use').click();
    await until(() => page.visible('step-liveness'), 'the face step');
    expect(page.evidence().map((c) => [c.body['kind'], page.plain(c)])).toEqual([
      ['document', 'frame-1'],
      ['document-back', 'frame-3'],
    ]);
  });

  it('a failed upload says so, keeps the photo, and the same button tries again', async () => {
    const page = new Page();
    await toDocument(page, 'passport');
    await takeId(page);
    page.fail.set('/verify/evidence', [{ network: true }]);
    await page.el('btn-id-use').click();
    await until(() => page.hasError(), 'the upload error');
    expect(page.status()).toMatch(/did not go through/i);
    expect(page.status()).toMatch(/still on this device/i);
    // The error is in the alert region, which has been in the page since it loaded; the
    // polite region is empty, so nothing is announced twice.
    expect(page.el('alert').textContent).toMatch(/did not go through/i);
    expect(page.el('status').textContent).toBe('');
    expect(page.el('status').getAttribute('role')).toBe('status');
    expect(page.visible('id-review')).toBe(true);
    expect(page.el('btn-id-use').disabled).toBe(false);
    expect(page.el('btn-id-retake').disabled).toBe(false);
    expect(page.visible('step-liveness')).toBe(false);

    await page.el('btn-id-use').click();
    await until(() => page.visible('step-liveness'), 'the face step');
    expect(page.evidence().map((c) => page.plain(c))).toEqual(['frame-1']);
  });

  it('an expired link is reported as expired, not as a network problem', async () => {
    const page = new Page();
    await toDocument(page, 'passport');
    await takeId(page);
    page.fail.set('/verify/evidence', [{ status: 401, body: { error: 'invalid_or_expired_session' } }]);
    await page.el('btn-id-use').click();
    await until(() => page.hasError(), 'the error');
    expect(page.status()).toMatch(/expired/i);
  });

  it('camera permission denied: says how to fix it, offers Try camera again and file upload', async () => {
    const page = new Page();
    page.cameraErrors.push('NotAllowedError');
    await toDocument(page, 'passport');
    await until(() => page.hasError(), 'the camera error');
    expect(page.status()).toMatch(/blocked/i);
    expect(page.visible('id-scan')).toBe(false);
    expect(page.visible('id-upload')).toBe(true);
    expect(page.visible('btn-id-retry-cam')).toBe(true);

    await page.el('btn-id-retry-cam').click(); // permission now granted
    await until(() => page.visible('id-scan'), 'the camera');
    expect(page.visible('id-upload')).toBe(false);
    expect(page.el('btn-id-capture').disabled).toBe(false);
  });

  it('no camera: says so, with file upload as the way forward and no dead retry button', async () => {
    const page = new Page();
    page.cameraErrors.push('NotFoundError');
    await toDocument(page, 'passport');
    await until(() => page.hasError(), 'the camera error');
    expect(page.status()).toMatch(/no camera/i);
    expect(page.visible('id-upload')).toBe(true);
    expect(page.visible('btn-id-retry-cam')).toBe(false);
  });

  it('a browser with no camera API at all gets the same honest state', async () => {
    const page = new Page();
    page.hasMediaDevices = false;
    await toDocument(page, 'passport');
    await until(() => page.hasError(), 'the camera error');
    expect(page.status()).toMatch(/no camera/i);
    expect(page.visible('id-upload')).toBe(true);
  });

  it('file upload: choosing another file replaces the first; only the kept file is sent', async () => {
    const page = new Page();
    page.cameraErrors.push('NotFoundError');
    await toDocument(page, 'passport');
    await until(() => page.visible('id-upload'), 'the upload fallback');
    expect(page.el('btn-document').disabled).toBe(true);

    page.el('doc-file').files = [new Blob(['file-bad'])];
    await page.el('doc-file').onchange!({});
    expect(page.el('doc-preview').src).toBe(page.made[0]);
    page.el('doc-file').files = [new Blob(['file-good'])];
    await page.el('doc-file').onchange!({});
    expect(page.revoked).toEqual([page.made[0]]);
    expect(page.el('doc-preview').src).toBe(page.made[1]);
    expect(page.evidence()).toHaveLength(0);

    await page.el('btn-document').click();
    await until(() => page.visible('step-liveness'), 'the face step');
    expect(page.evidence().map((c) => [c.body['kind'], page.plain(c)])).toEqual([['document', 'file-good']]);
    expect(page.revoked).toEqual(page.made);
  });
});

describe('capture page: face photo', () => {
  it('never takes the photo on a timer', async () => {
    const page = new Page();
    await toFace(page);
    await page.runTimers();
    expect(page.el('shot').toBlobCalls).toBe(0);
    expect(page.visible('live-review')).toBe(false);
    expect(page.el('btn-live-capture').disabled).toBe(false);
    expect(page.evidence().filter((c) => c.body['kind'] === 'liveness')).toHaveLength(0);
  });

  it('the shutter stays disabled until the camera has a picture', async () => {
    const page = new Page();
    page.el('cam').videoWidth = 0;
    await toFace(page);
    expect(page.el('btn-live-capture').disabled).toBe(true);
    page.el('cam').videoWidth = 640;
    page.el('cam').onloadedmetadata!({});
    expect(page.el('btn-live-capture').disabled).toBe(false);
  });

  it('Take photo, Retake, Take photo, Use this photo: only the kept photo is sent, then the case completes', async () => {
    const page = new Page();
    await toFace(page);
    const before = page.made.length;
    await takeFace(page); // frame-2 (frame-1 was the ID)
    expect(page.el('live-review-img').src).toBe(page.made[before]);
    expect(page.focused).toBe('btn-live-use');
    expect(page.calls.some((c) => c.path === '/verify/complete')).toBe(false);

    await page.el('btn-live-retake').click();
    expect(page.revoked).toContain(page.made[before]);
    expect(page.el('live-review-img').src).toBe('');
    expect(page.el('shot').width).toBe(0);
    expect(page.focused).toBe('btn-live-capture');
    expect(page.evidence().filter((c) => c.body['kind'] === 'liveness')).toHaveLength(0);

    await takeFace(page); // frame-3
    await page.el('btn-live-use').click();
    await until(() => page.visible('step-done'), 'the final step');
    const sent = page.calls.filter((c) => c.path === '/verify/evidence' || c.path === '/verify/complete');
    expect(sent.map((c) => (c.path === '/verify/complete' ? 'complete' : `${String(c.body['kind'])}:${page.plain(c)}`))).toEqual([
      'document:frame-1',
      'liveness:frame-3',
      'complete',
    ]);
    expect(page.revoked).toEqual(page.made);
    expect(page.liveCameras()).toBe(0);
  });

  it('a failed upload keeps the photo and does not complete the case; trying again works', async () => {
    const page = new Page();
    await toFace(page);
    await takeFace(page);
    page.fail.set('/verify/evidence', [{ network: true }]);
    await page.el('btn-live-use').click();
    await until(() => page.hasError(), 'the upload error');
    expect(page.status()).toMatch(/still on this device/i);
    expect(page.visible('live-review')).toBe(true);
    expect(page.calls.some((c) => c.path === '/verify/complete')).toBe(false);

    await page.el('btn-live-use').click();
    await until(() => page.visible('step-done'), 'the final step');
    expect(page.calls.filter((c) => c.path === '/verify/complete')).toHaveLength(1);
  });

  it('camera permission denied: says how to fix it, offers Try camera again and the phone hand-off', async () => {
    const page = new Page();
    await toDocument(page, 'passport');
    await takeId(page);
    page.cameraErrors.push('NotAllowedError');
    await page.el('btn-id-use').click();
    await until(() => page.visible('step-liveness') && page.hasError(), 'the camera error');
    expect(page.status()).toMatch(/blocked/i);
    expect(page.status()).toMatch(/phone/i);
    expect(page.visible('btn-live-retry-cam')).toBe(true);
    expect(page.visible('live-actions')).toBe(false);

    await page.el('btn-live-retry-cam').click();
    await until(() => page.visible('live-actions'), 'the shutter');
    expect(page.el('btn-live-capture').disabled).toBe(false);
  });
});

describe('capture page secure setup', () => {
  it('disables all encryption actions during initial setup while leaving handoff available', async () => {
    const page = new Page();
    page.boot();
    for (const id of ['btn-consent', 'btn-document', 'btn-id-use', 'btn-live-use']) expect(page.el(id).disabled).toBe(true);
    expect(page.el('btn-handoff').disabled).toBe(false);
    await until(() => !page.el('btn-consent').disabled, 'the case key');
    expect(page.el('btn-document').disabled).toBe(true);
    expect(page.evidence()).toHaveLength(0);
  });

  it('retains inputs and shares one in-flight retry when initial key setup fails', async () => {
    const page = new Page();
    page.fail.set('/verify/dek', [{ status: 503, body: {} }]);
    page.boot();
    page.el('name').value = 'Sample Name';
    await until(() => page.hasError(), 'secure setup failure');
    expect(page.el('btn-consent').disabled).toBe(true);
    expect(page.visible('dek-retry')).toBe(true);
    await Promise.all([page.el('btn-dek-retry').click(), page.el('btn-dek-retry').click()]);
    await until(() => !page.el('btn-consent').disabled, 'successful key setup retry');
    expect(page.calls.filter((c) => c.path === '/verify/dek')).toHaveLength(2);
    expect(page.visible('dek-retry')).toBe(false);
    expect(page.el('name').value).toBe('Sample Name');
    expect(page.hasError()).toBe(false);
  });
});
