/**
 * GET /membership/standing and /membership/standing/0x<account> (owner decision D4, 2026-12-14):
 * a signed-in member reads their OWN membership standing, so the app can say why a sponsored
 * operation was refused. Red first.
 *
 * Driven over real HTTP on a minimal Koa-shaped provider (the membership-kyc-status.test.ts
 * harness). The verified branch is the real `checkKycPerson`; the stores are in-memory doubles.
 */
import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import RedisMock from 'ioredis-mock';
import type Provider from 'oidc-provider';

import { InMemoryRateLimiter, createRateLimiter, type RateLimiter } from '../src/auth/rate-limit.js';
import type { RedisLike } from '../src/redis.js';
import type { PaidMembershipClient } from '../src/sbt/paid-membership.js';
import { InMemoryWalletRegistry } from '../src/identity-registry.js';
import type { KycCase } from '../src/kyc-cases-pg.js';
import {
  MEMBERSHIP_STANDING_PATH,
  STANDING_REQUESTS_PER_USER_PER_HOUR,
  memberKycStanding,
  mountMembershipStandingRoute,
  type MembershipStandingDeps,
} from '../src/sbt/standing-routes.js';

type Mw = (ctx: unknown, next: () => Promise<void>) => Promise<void>;
const NOW = 1_800_000_000_000;
const ACCOUNT = '0x5aD411c52aF440461aDC66C13078aFb6801Ba843';
const OTHER = '0x000000000000000000000000000000000000c052';

let server: Server | null = null;
let base = '';

interface World {
  cases: Map<string, Partial<KycCase>>;
  adult: Map<string, 'adult' | 'minor' | 'unknown'>;
  persons: Map<string, { personId: string; status: 'live' | 'revoked' }>;
  bindings: Map<string, string>;
  registry: InMemoryWalletRegistry;
  fail: boolean;
}

function world(): World {
  return { cases: new Map(), adult: new Map(), persons: new Map(), bindings: new Map(), registry: new InMemoryWalletRegistry(), fail: false };
}

function depsOf(w: World): MembershipStandingDeps {
  return {
    cases: {
      async getLatestCaseForUser(sub) {
        if (w.fail) throw new Error('db down');
        return w.cases.get(sub) as KycCase | undefined;
      },
      async getAdultCheck(caseId) {
        return w.adult.get(caseId) ?? null;
      },
    },
    dedup: { async caseBinding(caseId) { return w.persons.get(caseId) ?? null; } },
    bindings: { async getByAccount(a) { const sub = w.bindings.get(a.toLowerCase()); return sub ? { sub } : null; } },
    registry: { ownerOf: (a) => w.registry.ownerOf(a) },
  };
}

function verified(w: World, sub: string, expiresAt = NOW + 86_400_000): void {
  const caseId = `case-${sub}`;
  w.cases.set(sub, { caseId, externalUserId: sub, status: 'verified', expiresAt });
  w.adult.set(caseId, 'adult');
  w.persons.set(caseId, { personId: `p-${sub}`, status: 'live' });
}

/** A bearer names its subject and client directly: `<client>|<sub>`. */
async function mount(opts: { w?: World | null; limiter?: RateLimiter; paid?: PaidMembershipClient | null; registrations?: MembershipStandingDeps['registrations'] } = {}): Promise<void> {
  const mws: Mw[] = [];
  const w = opts.w === undefined ? world() : opts.w;
  mountMembershipStandingRoute({ use: (fn: Mw) => { mws.push(fn); } } as unknown as Provider, {
    ...(w ? { deps: { ...depsOf(w), ...(opts.registrations ? { registrations: opts.registrations } : {}) } } : {}),
    ...(opts.limiter ? { limiter: opts.limiter } : {}),
    ...(opts.paid !== undefined ? { paid: opts.paid } : {}),
    now: () => NOW,
    resolve: async (_p, ctx) => {
      const h = (ctx as unknown as { req: IncomingMessage }).req.headers.authorization;
      if (typeof h !== 'string' || !h.startsWith('Bearer ')) return null;
      const [clientId, accountId] = h.slice(7).split('|');
      return clientId && accountId ? { accountId, clientId } : null;
    },
  });
  server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const u = new URL(req.url ?? '/', 'http://x');
    const ctx = { method: req.method, path: u.pathname, query: Object.fromEntries(u.searchParams), req, res };
    void mws[0]!(ctx, async () => { res.writeHead(404); res.end('{"error":"fell_through"}'); });
  });
  await new Promise<void>((r) => server!.listen(0, '127.0.0.1', () => r()));
  base = `http://127.0.0.1:${(server!.address() as AddressInfo).port}`;
}

async function get(sub: string | null, tail = '', client = 'citrate-core', method = 'GET') {
  const res = await fetch(`${base}${MEMBERSHIP_STANDING_PATH}${tail}`, {
    method,
    headers: sub === null ? {} : { authorization: `Bearer ${client}|${sub}` },
  });
  return {
    status: res.status,
    json: (await res.json()) as Record<string, unknown>,
    cache: res.headers.get('cache-control'),
    retryAfter: res.headers.get('retry-after'),
  };
}

afterEach(async () => {
  if (server) await new Promise<void>((r) => server!.close(() => r()));
  server = null;
});

describe('GET /membership/standing: the member\'s own session only', () => {
  it('refuses a request with no access token (401) and a client that is not first-party (403)', async () => {
    const w = world();
    verified(w, 'u1');
    await mount({ w });
    expect((await get(null)).status).toBe(401);
    const r = await get('u1', '', 'some-other-rp');
    expect(r.status).toBe(403);
    expect(JSON.stringify(r.json)).not.toContain('verified');
  });

  it('is off (503) without its stores, and answers only GET', async () => {
    await mount({ w: null });
    expect((await get('u1')).status).toBe(503);
    if (server) await new Promise<void>((r) => server!.close(() => r()));
    await mount({});
    expect((await get('u1', '', 'citrate-core', 'POST')).status).toBe(405);
  });

  it('is never cached and carries no subject, person or case reference', async () => {
    const w = world();
    verified(w, 'u1');
    await mount({ w });
    const r = await get('u1');
    expect(r.status).toBe(200);
    expect(r.cache).toBe('no-store');
    expect(r.json).toEqual({ kyc: 'verified', kycExpiresAt: NOW + 86_400_000, payment: 'unknown', registration: 'unknown' });
    const text = JSON.stringify(r.json);
    expect(text).not.toContain('u1');
    expect(text).not.toContain('case-');
    expect(text).not.toContain('p-u1');
  });

  it('answers for the caller only: another member\'s standing is never read', async () => {
    const w = world();
    verified(w, 'u1');
    w.cases.set('u2', { caseId: 'c2', externalUserId: 'u2', status: 'rejected', decision: 'rejected' });
    await mount({ w });
    expect((await get('u1')).json.kyc).toBe('verified');
    expect((await get('u2')).json.kyc).toBe('rejected');
    // No parameter selects another subject.
    expect((await get('u2', '?sub=u1')).status).toBe(400);
  });

  it('fits Core\'s hourly polling pattern, shares the counter via Redis, and returns Retry-After on 429', async () => {
    // Core's member-token loop (30s clamp = 120/h) plus active onboarding UI polls (~240/h)
    // must stay comfortably under the per-member hourly ceiling (#139).
    expect(STANDING_REQUESTS_PER_USER_PER_HOUR).toBeGreaterThanOrEqual(360);
    const w = world();
    verified(w, 'u1');
    verified(w, 'u2');
    const sharedRedis = new RedisMock() as unknown as RedisLike;
    const limiterA = createRateLimiter(sharedRedis);
    await mount({ w, limiter: limiterA });

    // Simulate Core polling 360 times across an hour — every call succeeds.
    for (let i = 0; i < 360; i++) expect((await get('u1')).status).toBe(200);

    // Simulate a process restart (new server + new limiter instance pointing at the same Redis).
    await new Promise<void>((r) => server!.close(() => r()));
    server = null;
    const limiterB = createRateLimiter(sharedRedis);
    await mount({ w, limiter: limiterB });
    for (let i = 360; i < STANDING_REQUESTS_PER_USER_PER_HOUR; i++) expect((await get('u1')).status).toBe(200);

    const denied = await get('u1');
    expect(denied.status).toBe(429);
    expect(denied.retryAfter).not.toBeNull();
    const sec = Number(denied.retryAfter);
    expect(Number.isInteger(sec)).toBe(true);
    expect(sec).toBeGreaterThanOrEqual(1);
    expect(sec).toBeLessThanOrEqual(3600);
    // One member never spends another's budget.
    expect((await get('u2')).status).toBe(200);
  });

  it('server.ts wires the shared Redis client into mountMembershipKycStatusFromEnv (#139)', () => {
    const serverSrc = readFileSync(fileURLToPath(new URL('../src/server.ts', import.meta.url)), 'utf8');
    expect(serverSrc).toMatch(/mountMembershipKycStatusFromEnv\(provider,\s*process\.env,\s*\{[^}]*redis:\s*options\.redis/);
  });

  it('a store failure answers 502 with no detail', async () => {
    const w = world();
    w.fail = true;
    await mount({ w });
    const r = await get('u1');
    expect(r.status).toBe(502);
    expect(r.json).toEqual({ error: 'store_unavailable' });
  });
});

describe('the KYC standing states', () => {
  const state = async (w: World, sub = 'u1') => (await memberKycStanding(depsOf(w), sub, NOW)).kyc;

  it('no case: not_started', async () => {
    expect(await state(world())).toBe('not_started');
  });

  it('a case opened but not finished: started', async () => {
    const w = world();
    w.cases.set('u1', { caseId: 'c', externalUserId: 'u1', status: 'created' });
    expect(await state(w)).toBe('started');
  });

  it('a finished capture with no decision: pending', async () => {
    const w = world();
    w.cases.set('u1', { caseId: 'c', externalUserId: 'u1', status: 'pending' });
    expect(await state(w)).toBe('pending');
  });

  it('a case waiting for a person to review it: needs_review', async () => {
    const w = world();
    w.cases.set('u1', { caseId: 'c', externalUserId: 'u1', status: 'pending', decision: 'needs-review' });
    expect(await state(w)).toBe('needs_review');
  });

  it('rejected and revoked cases', async () => {
    const w = world();
    w.cases.set('u1', { caseId: 'c', externalUserId: 'u1', status: 'rejected', decision: 'rejected' });
    expect(await state(w)).toBe('rejected');
    w.cases.set('u1', { caseId: 'c', externalUserId: 'u1', status: 'revoked' });
    expect(await state(w)).toBe('revoked');
  });

  it('a verified case goes through the one membership gate: expired, not adult, no person, person revoked, verified', async () => {
    const w = world();
    verified(w, 'u1', NOW - 1);
    expect(await state(w)).toBe('kyc_expired');
    verified(w, 'u1');
    w.adult.set('case-u1', 'unknown');
    expect(await state(w)).toBe('not_adult');
    w.adult.set('case-u1', 'adult');
    w.persons.delete('case-u1');
    expect(await state(w)).toBe('no_person');
    w.persons.set('case-u1', { personId: 'p', status: 'revoked' });
    expect(await state(w)).toBe('person_revoked');
    verified(w, 'u1');
    expect(await memberKycStanding(depsOf(w), 'u1', NOW)).toEqual({ kyc: 'verified', kycExpiresAt: NOW + 86_400_000 });
  });

  it('MEMBER-TOKEN-064: an open case opened after a current verification answers verified, as the gate does', async () => {
    const w = world();
    verified(w, 'u1');
    const decided = w.cases.get('u1') as KycCase;
    const deps = depsOf(w);
    const withDecided: MembershipStandingDeps = {
      ...deps,
      cases: { ...deps.cases, getLatestDecidedCaseForUser: async (sub) => (sub === 'u1' ? decided : undefined) },
    };
    for (const status of ['created', 'pending'] as const) {
      w.cases.set('u1', { caseId: 'c-open', externalUserId: 'u1', status });
      expect(await memberKycStanding(withDecided, 'u1', NOW)).toEqual({ kyc: 'verified', kycExpiresAt: NOW + 86_400_000 });
    }
    // with no current verification behind it, an open case still says where the capture stands
    const none: MembershipStandingDeps = { ...deps, cases: { ...deps.cases, getLatestDecidedCaseForUser: async () => undefined } };
    w.cases.set('u1', { caseId: 'c-open', externalUserId: 'u1', status: 'created' });
    expect((await memberKycStanding(none, 'u1', NOW)).kyc).toBe('started');
    w.cases.set('u1', { caseId: 'c-open', externalUserId: 'u1', status: 'pending', decision: 'needs-review' });
    expect((await memberKycStanding(none, 'u1', NOW)).kyc).toBe('needs_review');
  });

  it('only a verified standing carries an expiry', async () => {
    const w = world();
    verified(w, 'u1', NOW - 1);
    expect(await memberKycStanding(depsOf(w), 'u1', NOW)).toEqual({ kyc: 'kyc_expired' });
  });
});

describe('GET /membership/standing/0x<account>: is this account registered to me', () => {
  it('bound through the account\'s own binding, and through the account linked to the identity', async () => {
    const w = world();
    verified(w, 'u1');
    w.bindings.set(ACCOUNT.toLowerCase(), 'u1');
    await mount({ w });
    expect((await get('u1', `/${ACCOUNT}`)).json).toEqual({ kyc: 'verified', kycExpiresAt: NOW + 86_400_000, payment: 'unknown', registration: 'unknown', account: 'bound' });
    w.bindings.clear();
    await w.registry.link('u1', ACCOUNT);
    expect((await get('u1', `/${ACCOUNT.toLowerCase()}`)).json.account).toBe('bound');
  });

  it('an account nobody registered and an account another member registered give the SAME answer', async () => {
    const w = world();
    verified(w, 'u1');
    verified(w, 'u2');
    w.bindings.set(OTHER.toLowerCase(), 'u2');
    await mount({ w });
    const nobody = await get('u1', `/${ACCOUNT}`);
    const theirs = await get('u1', `/${OTHER}`);
    expect(nobody.status).toBe(200);
    expect(theirs.status).toBe(200);
    expect(nobody.json).toEqual(theirs.json);
    expect(nobody.json.account).toBe('not_bound');
    // The caller's own KYC standing is all the answer carries; nothing of u2's.
    expect(theirs.json.kyc).toBe('verified');
  });

  it('an account another member registered tells a caller nothing about that member\'s KYC', async () => {
    const w = world();
    w.cases.set('u2', { caseId: 'c2', externalUserId: 'u2', status: 'rejected', decision: 'rejected' });
    w.bindings.set(OTHER.toLowerCase(), 'u2');
    await mount({ w });
    const r = await get('u1', `/${OTHER}`);
    expect(r.json).toEqual({ kyc: 'not_started', payment: 'unknown', registration: 'unknown', account: 'not_bound' });
  });

  it('my account also claimed by a second identity: conflict (the sponsor refuses it)', async () => {
    const w = world();
    verified(w, 'u1');
    w.bindings.set(ACCOUNT.toLowerCase(), 'u1');
    await w.registry.link('u9', ACCOUNT);
    await mount({ w });
    expect((await get('u1', `/${ACCOUNT}`)).json.account).toBe('conflict');
    // The other identity sees the same word and nothing else about u1.
    expect((await get('u9', `/${ACCOUNT}`)).json).toEqual({ kyc: 'not_started', payment: 'unknown', registration: 'unknown', account: 'conflict' });
  });

  it('refuses anything that is not one address (400) and any query parameter', async () => {
    await mount({});
    expect((await get('u1', '/0x12')).status).toBe(400);
    expect((await get('u1', `/${ACCOUNT}/extra`)).status).toBe(400);
    expect((await get('u1', `/${ACCOUNT}?cosigners=${OTHER}`)).status).toBe(400);
    expect((await get('u1', '/')).status).toBe(400);
  });

  it('other paths fall through', async () => {
    await mount({});
    const res = await fetch(`${base}/membership/standingx`, { headers: { authorization: 'Bearer citrate-core|u1' } });
    expect(res.status).toBe(404);
  });
});

describe('MEMBER-TOKEN-064: the standing says whether the member has paid', () => {
  it('paid, not_paid, and unknown when core-membership is not configured or does not answer', async () => {
    const answers: Record<string, 'paid' | 'not_paid' | 'unavailable'> = { u1: 'paid', u2: 'not_paid', u3: 'unavailable' };
    const asked: string[] = [];
    await mount({ paid: { check: async (sub) => { asked.push(sub); return answers[sub] ?? 'unavailable'; } } });
    expect((await get('u1')).json.payment).toBe('paid');
    expect((await get('u2')).json.payment).toBe('not_paid');
    expect((await get('u3')).json.payment).toBe('unknown');
    expect(asked).toEqual(['u1', 'u2', 'u3']);
  });
});

describe('MEMBER-TOKEN-064: the standing says whether the member token registration is live or revoked', () => {
  it('none, active, revoked; unknown without a store or when it cannot be read (the standing still answers)', async () => {
    const rows: Record<string, { status: 'active' | 'revoked' } | null> = { u1: null, u2: { status: 'active' }, u3: { status: 'revoked' } };
    await mount({
      registrations: {
        async getBySub(sub) {
          if (sub === 'u4') throw new Error('relation "stark_member_commitments" does not exist');
          return rows[sub] ?? null;
        },
      },
    });
    expect((await get('u1')).json.registration).toBe('none');
    expect((await get('u2')).json.registration).toBe('active');
    expect((await get('u3')).json.registration).toBe('revoked');
    const down = await get('u4');
    expect(down.status).toBe(200);
    expect(down.json.registration).toBe('unknown');
  });
});
