/**
 * AUTH-HARDEN (owner decision 2026-12-08 round 3 item 6): exponential backoff and lockout
 * alerts on every guessable sign-in surface, on top of the fixed-window budgets in
 * rate-limit.ts.
 *
 * Each FAILED attempt counts against its keys (per account, per account + source IP, per IP).
 * After `free` failures on a key, that key is locked for base * 2^(failures - free), capped.
 * A success clears the account's keys. Failures are remembered for a day.
 *
 * Victim lockout: the account-wide key allows more failures and has a shorter cap than the
 * account + IP key, so one source runs into its own lockout long before the account is locked
 * (the same reasoning as LOGIN_LIMITS).
 *
 * Alerts: the first time a key locks, and each time its lockout doubles past an hour, an
 * `auth_lockout` record is written to the operator log, mailed to AUTH_ALERT_EMAIL when that is
 * set, and (the account-wide key only, verified accounts only) the account owner gets a notice. The
 * record carries the surface, a short hash of the account and the IP, never a password or code.
 *
 * Backends: Redis (shared across instances; prod) or in-memory (dev/test).
 */
import { createHash } from 'node:crypto';
import type { RedisLike } from '../redis.js';
import { sendEmail } from '../email-send.js';

export interface BackoffPolicy {
  /** Failures allowed before the first lockout. */
  free: number;
  /** First lockout, in ms. */
  baseMs: number;
  /** Longest lockout, in ms. */
  capMs: number;
}

/**
 * Per-key-kind policies. `free` equals the largest fixed-window budget of that kind
 * (LOGIN_LIMITS: 5 per account + IP, 15 per account, 30 per IP), so the first window behaves
 * exactly as before and every failure past it, across windows, doubles the wait. The
 * account-wide key caps shorter (see header).
 */
export const BACKOFF_POLICIES = {
  acctIp: { free: 5, baseMs: 2_000, capMs: 60 * 60 * 1000 },
  ip: { free: 30, baseMs: 2_000, capMs: 60 * 60 * 1000 },
  acct: { free: 15, baseMs: 2_000, capMs: 15 * 60 * 1000 },
} as const satisfies Record<string, BackoffPolicy>;

export type BackoffKind = keyof typeof BACKOFF_POLICIES;

/** How long failures are remembered. */
export const FAILURE_MEMORY_MS = 24 * 60 * 60 * 1000;

export function lockoutMs(policy: BackoffPolicy, failures: number): number {
  if (failures <= policy.free) return 0;
  const exp = Math.min(failures - policy.free - 1, 30);
  return Math.min(policy.baseMs * 2 ** exp, policy.capMs);
}

export interface BackoffKey {
  kind: BackoffKind;
  /** The raw key, e.g. `pw-login:acct:<email>`; hashed before it is logged. */
  key: string;
}

export interface LockoutEvent {
  surface: string;
  kind: BackoffKind;
  keyHash: string;
  ip: string;
  failures: number;
  lockoutMs: number;
  /** Set for account keys: who to notify (the caller only sets it for a verified account). */
  accountEmail?: string;
}

export interface BackoffStore {
  /** Remaining lockout of `key` in ms (0 when free). */
  lockedFor(key: string): Promise<number>;
  /** Count one failure; set the lockout; return the new failure count. */
  fail(key: string, lockoutFor: (failures: number) => number): Promise<number>;
  clear(key: string): Promise<void>;
}

export class InMemoryBackoffStore implements BackoffStore {
  private readonly m = new Map<string, { failures: number; until: number; forgetAt: number }>();
  constructor(private readonly now: () => number = Date.now) {}

  async lockedFor(key: string): Promise<number> {
    const e = this.m.get(key);
    const t = this.now();
    if (!e || t >= e.forgetAt) return 0;
    return Math.max(0, e.until - t);
  }

  async fail(key: string, lockoutFor: (failures: number) => number): Promise<number> {
    const t = this.now();
    const e = this.m.get(key);
    const failures = e && t < e.forgetAt ? e.failures + 1 : 1;
    this.m.set(key, { failures, until: t + lockoutFor(failures), forgetAt: t + FAILURE_MEMORY_MS });
    if (this.m.size > 100_000) {
      for (const [k, v] of this.m) if (t >= v.forgetAt) this.m.delete(k);
    }
    return failures;
  }

  async clear(key: string): Promise<void> {
    this.m.delete(key);
  }
}

// One atomic step: count the failure (remembered FAILURE_MEMORY_MS) and return the count. The
// lockout deadline is written by the caller with SET PX (its length depends on the count).
const FAIL_LUA = `
local n = redis.call('INCR', KEYS[1])
redis.call('PEXPIRE', KEYS[1], ARGV[1])
return n
`;

declare module '../redis.js' {
  interface RedisLike {
    backoffFail?(key: string, memoryMs: number): Promise<number>;
  }
}

export class RedisBackoffStore implements BackoffStore {
  constructor(private readonly redis: RedisLike) {
    if (typeof redis.backoffFail !== 'function') {
      redis.defineCommand('backoffFail', { numberOfKeys: 1, lua: FAIL_LUA });
    }
  }

  async lockedFor(key: string): Promise<number> {
    const until = Number(await this.redis.get(`backoff:until:${key}`));
    return Number.isFinite(until) ? Math.max(0, until - Date.now()) : 0;
  }

  async fail(key: string, lockoutFor: (failures: number) => number): Promise<number> {
    const n = Number(await this.redis.backoffFail!(`backoff:n:${key}`, FAILURE_MEMORY_MS));
    const ms = lockoutFor(n);
    if (ms > 0) await this.redis.set(`backoff:until:${key}`, String(Date.now() + ms), 'PX', ms);
    return n;
  }

  async clear(key: string): Promise<void> {
    await this.redis.del(`backoff:n:${key}`, `backoff:until:${key}`);
  }
}

export function createBackoffStore(redis?: RedisLike): BackoffStore {
  return redis ? new RedisBackoffStore(redis) : new InMemoryBackoffStore();
}

export function keyHash(key: string): string {
  return createHash('sha256').update(`citrate-auth-backoff:${key}`).digest('hex').slice(0, 16);
}

/** True when this failure count starts a lockout, or doubles one that is already an hour+. */
function shouldAlert(policy: BackoffPolicy, failures: number): boolean {
  if (failures === policy.free + 1) return true;
  return lockoutMs(policy, failures) >= policy.capMs && lockoutMs(policy, failures - 1) < policy.capMs;
}

/** Default alert sink: operator log line, operator mail, owner notice. Never throws. */
export async function defaultLockoutAlert(e: LockoutEvent): Promise<void> {
  const record = {
    event: 'auth_lockout',
    surface: e.surface,
    kind: e.kind,
    key: e.keyHash,
    ip: e.ip,
    failures: e.failures,
    lockout_s: Math.ceil(e.lockoutMs / 1000),
    at: new Date().toISOString(),
  };
  // eslint-disable-next-line no-console
  console.warn(`[citrate-identity][auth-alert] ${JSON.stringify(record)}`);
  const ops = (process.env.AUTH_ALERT_EMAIL ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const text = Object.entries(record)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n');
  for (const to of ops) {
    try {
      await sendEmail({
        to,
        subject: `[Citrate auth] lockout on ${e.surface} (${e.kind})`,
        text: `Repeated failed sign-in attempts were paused.\n\n${text}\n\nNo password or code is included.`,
        html: `<pre>${text.replace(/[<>&]/g, '')}</pre>`,
      });
    } catch {
      /* a notification never blocks sign-in */
    }
  }
  if (e.accountEmail) {
    try {
      await sendEmail({
        to: e.accountEmail,
        subject: 'Sign-in attempts on your Citrate account were paused',
        text: [
          'Several sign-in attempts on your Citrate account failed, so we paused further attempts for a while.',
          '',
          'If this was you, wait a few minutes and try again.',
          "If it wasn't you, your account is still safe; consider changing your password, and contact security@citrate.ai if it keeps happening.",
          '',
          'Citrate Network',
        ].join('\n'),
        html:
          '<p>Several sign-in attempts on your Citrate account failed, so we paused further attempts for a while.</p>' +
          "<p>If this was you, wait a few minutes and try again. If it wasn't you, your account is still safe; consider changing your password, and contact <a href=\"mailto:security@citrate.ai\">security@citrate.ai</a> if it keeps happening.</p>",
      });
    } catch {
      /* never blocks */
    }
  }
}

export interface Backoff {
  /** Longest remaining lockout over `keys` (ms); 0 when every key is free. */
  lockedFor(keys: BackoffKey[]): Promise<number>;
  /** Record a failure on every key; alert where a key starts (or doubles) a lockout. */
  fail(
    keys: BackoffKey[],
    ctx: { surface: string; ip: string; accountEmail?: string },
  ): Promise<void>;
  /** Clear keys after a success. */
  succeed(keys: BackoffKey[]): Promise<void>;
}

export function createBackoff(
  store: BackoffStore,
  alert: (e: LockoutEvent) => Promise<void> = defaultLockoutAlert,
): Backoff {
  return {
    async lockedFor(keys) {
      let ms = 0;
      for (const k of keys) ms = Math.max(ms, await store.lockedFor(k.key));
      return ms;
    },
    async fail(keys, ctx) {
      for (const k of keys) {
        const policy = BACKOFF_POLICIES[k.kind];
        const failures = await store.fail(k.key, (n) => lockoutMs(policy, n));
        if (shouldAlert(policy, failures)) {
          await alert({
            surface: ctx.surface,
            kind: k.kind,
            keyHash: keyHash(k.key),
            ip: ctx.ip,
            failures,
            lockoutMs: lockoutMs(policy, failures),
            // The owner hears once, when the ACCOUNT-wide key locks (not per source).
            ...(k.kind === 'acct' && ctx.accountEmail ? { accountEmail: ctx.accountEmail } : {}),
          });
        }
      }
    },
    async succeed(keys) {
      for (const k of keys) if (k.kind !== 'ip') await store.clear(k.key);
    },
  };
}
