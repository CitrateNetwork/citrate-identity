/**
 * AUTH-HARDEN (owner decision 2026-12-08 round 3 item 6): the brute-force hardening standard
 * on the identity authority.
 *   - Argon2id at 64 MiB / t=3 for passwords; older digests are upgraded on sign-in.
 *   - Exponential backoff on failed guesses (per account + IP, per account, per IP) on top of
 *     the fixed windows, with lockout alerts (operator log + mail, owner notice).
 *   - The device flow's user-code entry is rate-limited per IP.
 */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createHash, randomBytes } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { Algorithm, hash as argon2Hash } from '@node-rs/argon2';
import { createProvider } from '../src/server.js';
import { setUserStore, InMemoryUserStore, getUserStore } from '../src/auth/stores.js';
import { setEmailVerificationStore, InMemoryEmailVerificationStore } from '../src/auth/email-verification-pg.js';
import { setEmailSender, resetEmailSender, type EmailMessage } from '../src/email-send.js';
import { ARGON2_OPTIONS, hashPassword, needsRehash, verifyPassword } from '../src/auth/password.js';
import {
  BACKOFF_POLICIES,
  createBackoff,
  InMemoryBackoffStore,
  lockoutMs,
  type LockoutEvent,
} from '../src/auth/backoff.js';
import { DEVICE_SUBMITS_PER_IP } from '../src/auth/device-guard.js';
import type { RateLimiter } from '../src/auth/rate-limit.js';

describe('Argon2id floor (64 MiB, t=3)', () => {
  it('hashes new passwords at m=65536, t=3 and verifies them', async () => {
    expect(ARGON2_OPTIONS.memoryCost).toBeGreaterThanOrEqual(65536);
    expect(ARGON2_OPTIONS.timeCost).toBeGreaterThanOrEqual(3);
    const h = await hashPassword('correct horse battery');
    expect(h).toMatch(/^\$argon2id\$v=19\$m=65536,t=3,p=1\$/);
    expect(needsRehash(h)).toBe(false);
    expect(await verifyPassword('correct horse battery', h)).toBe(true);
  });

  it('flags a digest under the floor (the old 19 MiB / t=2) or not Argon2id for re-hash', async () => {
    const old = await argon2Hash('pw pw pw pw', { algorithm: Algorithm.Argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
    expect(needsRehash(old)).toBe(true);
    expect(needsRehash('$argon2i$v=19$m=65536,t=3,p=1$abc$def')).toBe(true);
    expect(needsRehash('$argon2id$v=19$m=65536,t=2,p=1$abc$def')).toBe(true);
  });
});

describe('exponential backoff', () => {
  it('doubles from the first lockout and stops at the cap', () => {
    const p = BACKOFF_POLICIES.acctIp;
    expect(lockoutMs(p, p.free)).toBe(0);
    expect(lockoutMs(p, p.free + 1)).toBe(p.baseMs);
    expect(lockoutMs(p, p.free + 2)).toBe(2 * p.baseMs);
    expect(lockoutMs(p, p.free + 3)).toBe(4 * p.baseMs);
    expect(lockoutMs(p, p.free + 60)).toBe(p.capMs);
    expect(BACKOFF_POLICIES.acct.capMs).toBeLessThan(BACKOFF_POLICIES.acctIp.capMs);
  });

  it('locks a key after its free failures, alerts once, and a success clears the account keys', async () => {
    let t = 1_000_000;
    const store = new InMemoryBackoffStore(() => t);
    const alerts: LockoutEvent[] = [];
    const b = createBackoff(store, async (e) => void alerts.push(e));
    const keys = [
      { kind: 'ip' as const, key: 'x:ip:1.2.3.4' },
      { kind: 'acctIp' as const, key: 'x:acct-ip:a@x|1.2.3.4' },
      { kind: 'acct' as const, key: 'x:acct:a@x' },
    ];
    const free = BACKOFF_POLICIES.acctIp.free;
    for (let i = 0; i < free; i++) await b.fail(keys, { surface: 's', ip: '1.2.3.4', accountEmail: 'a@x' });
    expect(await b.lockedFor(keys)).toBe(0);
    expect(alerts).toHaveLength(0);
    await b.fail(keys, { surface: 's', ip: '1.2.3.4', accountEmail: 'a@x' });
    expect(await b.lockedFor(keys)).toBe(BACKOFF_POLICIES.acctIp.baseMs);
    expect(alerts.map((a) => a.kind)).toEqual(['acctIp']);
    // Only the account-wide key notifies the owner.
    expect(alerts[0]!.accountEmail).toBeUndefined();
    expect(alerts[0]!.keyHash).not.toContain('a@x');
    t += BACKOFF_POLICIES.acctIp.baseMs + 1;
    expect(await b.lockedFor(keys)).toBe(0);
    await b.fail(keys, { surface: 's', ip: '1.2.3.4' });
    expect(await b.lockedFor(keys)).toBe(2 * BACKOFF_POLICIES.acctIp.baseMs);
    expect(alerts).toHaveLength(1);
    await b.succeed(keys);
    expect(await store.lockedFor(keys[1]!.key)).toBe(0);
    expect(await store.lockedFor(keys[2]!.key)).toBe(0);
  });

  it('alerts the owner when the account-wide key locks', async () => {
    const alerts: LockoutEvent[] = [];
    const b = createBackoff(new InMemoryBackoffStore(), async (e) => void alerts.push(e));
    for (let i = 0; i <= BACKOFF_POLICIES.acct.free; i++) {
      await b.fail([{ kind: 'acct', key: 'y:acct:v@x' }], { surface: 's', ip: `10.0.0.${i}`, accountEmail: 'v@x' });
    }
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toMatchObject({ kind: 'acct', accountEmail: 'v@x', failures: BACKOFF_POLICIES.acct.free + 1 });
  });
});

// ── against a running authority ──────────────────────────────────────────────
class Jar {
  m = new Map<string, string>();
  absorb(r: Response): void {
    for (const sc of r.headers.getSetCookie()) {
      const [p] = sc.split(';');
      const i = p!.indexOf('=');
      const k = p!.slice(0, i).trim(), v = p!.slice(i + 1).trim();
      if (!v) this.m.delete(k); else this.m.set(k, v);
    }
  }
  header(): string { return [...this.m].map(([k, v]) => `${k}=${v}`).join('; '); }
}
const b64u = (b: Buffer): string => b.toString('base64url');
/** Lets every request through, so only the backoff decides (the fixed windows are tested elsewhere). */
const permissive: RateLimiter = { hit: async () => true };
const alerts: LockoutEvent[] = [];
const sent: EmailMessage[] = [];
let server: Server;
let baseUrl: string;

beforeAll(async () => {
  const probe = createServer();
  await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
  const { port } = probe.address() as AddressInfo;
  probe.close();
  baseUrl = `http://127.0.0.1:${port}`;
  const provider = await createProvider(baseUrl, {
    googleEnabled: false,
    rateLimiter: permissive,
    backoff: createBackoff(new InMemoryBackoffStore(), async (e) => void alerts.push(e)),
  });
  server = createServer(provider.callback());
  await new Promise<void>((r) => server.listen(port, '127.0.0.1', r));
});
afterAll(async () => {
  resetEmailSender();
  await new Promise<void>((r) => server.close(() => r()));
});
beforeEach(() => {
  setUserStore(new InMemoryUserStore());
  setEmailVerificationStore(new InMemoryEmailVerificationStore());
  setEmailSender(async (m) => (sent.push(m), true));
});

async function interaction(): Promise<Jar> {
  const jar = new Jar();
  const ch = b64u(createHash('sha256').update(b64u(randomBytes(32))).digest());
  const a = await fetch(`${baseUrl}/auth?response_type=code&client_id=citrate-explorer&redirect_uri=${encodeURIComponent('http://localhost:3001/auth/callback')}&scope=openid&code_challenge=${ch}&code_challenge_method=S256&state=s`, { redirect: 'manual' });
  jar.absorb(a);
  jar.absorb(await fetch(`${baseUrl}${new URL(a.headers.get('location')!, baseUrl).pathname}`, { headers: { cookie: jar.header() }, redirect: 'manual' }));
  return jar;
}
const login = (jar: Jar, email: string, password: string, ip: string) =>
  fetch(`${baseUrl}/auth/password/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', cookie: jar.header(), 'x-forwarded-for': ip },
    body: JSON.stringify({ email, password }),
    redirect: 'manual',
  });

describe('password login backoff (running authority)', () => {
  it('locks one source after its free failures, even for the right password, and alerts', async () => {
    const u = await getUserStore().createWithEmailPassword({ email: 'bf@example.com', passwordHash: await hashPassword('the real password 123') });
    await getUserStore().markEmailVerified(u.id);
    const jar = await interaction();
    const free = BACKOFF_POLICIES.acctIp.free;
    for (let i = 0; i <= free; i++) {
      expect((await login(jar, 'bf@example.com', `wrong ${i} xxxxxxxx`, '198.51.100.7')).status).toBe(401);
    }
    const locked = await login(jar, 'bf@example.com', 'the real password 123', '198.51.100.7');
    expect(locked.status).toBe(429);
    expect(Number(locked.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
    expect(alerts.some((a) => a.surface === 'password-login' && a.kind === 'acctIp')).toBe(true);
    // Another source is not locked out by this one (no single-source victim lockout).
    expect((await login(jar, 'bf@example.com', 'the real password 123', '198.51.100.8')).status).toBe(200);
  });

  it('upgrades an old 19 MiB / t=2 digest to 64 MiB / t=3 on a successful sign-in', async () => {
    const old = await argon2Hash('upgrade me please', { algorithm: Algorithm.Argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
    const u = await getUserStore().createWithEmailPassword({ email: 'old@example.com', passwordHash: old });
    await getUserStore().markEmailVerified(u.id);
    const jar = await interaction();
    expect((await login(jar, 'old@example.com', 'upgrade me please', '198.51.100.20')).status).toBe(200);
    const after = (await getUserStore().findByEmail('old@example.com'))!.passwordHash!;
    expect(after).not.toBe(old);
    expect(needsRehash(after)).toBe(false);
    expect(await verifyPassword('upgrade me please', after)).toBe(true);
  });
});

describe('device flow user-code entry (running authority)', () => {
  it('refuses user-code submissions past the per-IP budget', async () => {
    // A limiter with real state for this one: the authority above is permissive.
    const probe = createServer();
    await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
    const { port } = probe.address() as AddressInfo;
    probe.close();
    const url = `http://127.0.0.1:${port}`;
    const provider = await createProvider(url, { googleEnabled: false });
    const s = createServer(provider.callback());
    await new Promise<void>((r) => s.listen(port, '127.0.0.1', r));
    try {
      const statuses: number[] = [];
      for (let i = 0; i < DEVICE_SUBMITS_PER_IP + 2; i++) {
        const r = await fetch(`${url}/device`, {
          method: 'POST',
          headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-forwarded-for': '203.0.113.50' },
          body: new URLSearchParams({ user_code: `${10000000 + i}`, xsrf: 'x' }).toString(),
          redirect: 'manual',
        });
        statuses.push(r.status);
      }
      expect(statuses.slice(0, DEVICE_SUBMITS_PER_IP).includes(429)).toBe(false);
      expect(statuses.slice(DEVICE_SUBMITS_PER_IP).every((x) => x === 429)).toBe(true);
    } finally {
      await new Promise<void>((r) => s.close(() => r()));
    }
  });
});
