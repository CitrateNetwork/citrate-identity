/**
 * GET /membership/kyc-status (owner decision 2026-12-09): the paymaster sponsor's service check
 * before it sponsors a membership mint. Red first.
 *
 * Driven over real HTTP on a minimal Koa-shaped provider (the kyc-status-secrets.test.ts harness).
 * The KYC person gate is the real `checkKycPerson`; its stores are in-memory test doubles.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import type Provider from 'oidc-provider';

import { InMemoryWalletRegistry } from '../src/identity-registry.js';
import type { KycCase } from '../src/kyc-cases-pg.js';
import {
  assertMembershipSecretsDistinct,
  mountMembershipKycStatusFromEnv,
  mountMembershipKycStatusRoute,
  type MembershipKycStatusDeps,
} from '../src/sbt/kyc-status-routes.js';
import type { PaidMembershipClient } from '../src/sbt/paid-membership.js';

type Mw = (ctx: unknown, next: () => Promise<void>) => Promise<void>;
const SHARED_FIXTURE = 'sponsor-secret-0123456789abcdef';
const NOW = 1_800_000_000_000;
const ACCOUNT = '0x5aD411c52aF440461aDC66C13078aFb6801Ba843';
const COSIGNER = '0x000000000000000000000000000000000000c051';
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

function depsOf(w: World): MembershipKycStatusDeps {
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

async function mount(opts: { secrets?: string; webhookSecret?: string; w?: World | null; paid?: PaidMembershipClient | null }): Promise<void> {
  const mws: Mw[] = [];
  const w = opts.w === undefined ? world() : opts.w;
  mountMembershipKycStatusRoute({ use: (fn: Mw) => { mws.push(fn); } } as unknown as Provider, {
    secrets: opts.secrets ?? `paymaster-sponsor:${SHARED_FIXTURE}`,
    webhookSecret: opts.webhookSecret ?? 'webhook-secret-0123456789',
    ...(w ? { deps: depsOf(w) } : {}),
    ...(opts.paid !== undefined ? { paid: opts.paid } : {}),
    now: () => NOW,
  });
  server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const u = new URL(req.url ?? '/', 'http://x');
    const ctx = { method: req.method, path: u.pathname, query: Object.fromEntries(u.searchParams), req, res };
    void mws[0]!(ctx, async () => { res.writeHead(404); res.end('{}'); });
  });
  await new Promise<void>((r) => server!.listen(0, '127.0.0.1', () => r()));
  base = `http://127.0.0.1:${(server!.address() as AddressInfo).port}`;
}

async function get(qs: string, secret: string | null = SHARED_FIXTURE) {
  const res = await fetch(`${base}/membership/kyc-status?${qs}`, { headers: secret === null ? {} : { authorization: `Bearer ${secret}` } });
  return { status: res.status, json: (await res.json()) as Record<string, unknown> };
}

afterEach(async () => {
  if (server) await new Promise<void>((r) => server!.close(() => r()));
  server = null;
});

describe('GET /membership/kyc-status: service auth, never a user token', () => {
  it('is off (503) without MEMBERSHIP_KYC_STATUS_SECRETS', async () => {
    await mount({ secrets: '' });
    expect((await get(`account=${ACCOUNT}`)).status).toBe(503);
  });

  it('is off (503) when a secret equals the webhook secret', async () => {
    await mount({ secrets: `paymaster-sponsor:${SHARED_FIXTURE}`, webhookSecret: SHARED_FIXTURE });
    expect((await get(`account=${ACCOUNT}`)).status).toBe(503);
  });

  it('refuses a missing or wrong secret (401)', async () => {
    await mount({});
    expect((await get(`account=${ACCOUNT}`, null)).status).toBe(401);
    expect((await get(`account=${ACCOUNT}`, 'not-the-secret-0123456789')).status).toBe(401);
  });

  it('is off (503) without its stores', async () => {
    await mount({ w: null });
    expect((await get(`account=${ACCOUNT}`)).status).toBe(503);
  });
});

describe('GET /membership/kyc-status: the membership KYC person gate for an account', () => {
  it('verified member through the PQAccount binding', async () => {
    const w = world();
    w.bindings.set(ACCOUNT.toLowerCase(), 'u1');
    verified(w, 'u1');
    await mount({ w });
    const r = await get(`account=${ACCOUNT}`);
    expect(r.status).toBe(200);
    expect(r.json).toEqual({ account: ACCOUNT, status: 'verified', expiresAt: NOW + 86_400_000, payment: 'unknown' });
    expect(JSON.stringify(r.json)).not.toContain('u1');
  });

  it('verified member through the account itself linked to the identity (proof of control)', async () => {
    const w = world();
    await w.registry.link('u2', ACCOUNT);
    verified(w, 'u2');
    await mount({ w });
    expect((await get(`account=${ACCOUNT}`)).json.status).toBe('verified');
  });

  it('expired KYC answers kyc_expired', async () => {
    const w = world();
    w.bindings.set(ACCOUNT.toLowerCase(), 'u3');
    verified(w, 'u3', NOW - 1);
    await mount({ w });
    const r = await get(`account=${ACCOUNT}`);
    expect(r.status).toBe(200);
    expect(r.json.status).toBe('kyc_expired');
  });

  it('a revoked person answers person_revoked; no case answers kyc_not_verified', async () => {
    const w = world();
    w.bindings.set(ACCOUNT.toLowerCase(), 'u4');
    verified(w, 'u4');
    w.persons.set('case-u4', { personId: 'p', status: 'revoked' });
    await mount({ w });
    expect((await get(`account=${ACCOUNT}`)).json.status).toBe('person_revoked');
    w.cases.delete('u4');
    expect((await get(`account=${ACCOUNT}`)).json.status).toBe('kyc_not_verified');
  });

  it('no identity -> 404; binding and registry naming two identities -> 409 (the caller refuses)', async () => {
    const w = world();
    await mount({ w });
    expect((await get(`account=${ACCOUNT}`)).status).toBe(404);
    w.bindings.set(ACCOUNT.toLowerCase(), 'u5');
    await w.registry.link('u6', ACCOUNT);
    verified(w, 'u5');
    verified(w, 'u6');
    const r = await get(`account=${ACCOUNT}`);
    expect(r.status).toBe(409);
    expect(r.json.error).toBe('ambiguous_identity');
  });

  it('bad input -> 400; store failure -> 502', async () => {
    const w = world();
    await mount({ w });
    expect((await get('account=0x12')).status).toBe(400);
    expect((await get('account=')).status).toBe(400);
    expect((await get(`account=${ACCOUNT}&extra=1`)).status).toBe(400);
    w.bindings.set(ACCOUNT.toLowerCase(), 'u7');
    w.fail = true;
    expect((await get(`account=${ACCOUNT}`)).status).toBe(502);
  });
});

describe('REVIEWER-C3 on #95: identity only from proof of control', () => {
  it('KYC borrowing: an unbound account naming a verified member\'s wallet as a co-signer is NOT that member', async () => {
    const w = world();
    await w.registry.link('victim', COSIGNER);
    verified(w, 'victim');
    await mount({ w });
    // Co-signer addresses are no longer an input: the query parameter is refused outright.
    const r = await get(`account=${ACCOUNT}&cosigners=${OTHER},${COSIGNER}`);
    expect(r.status).toBe(400);
    expect(JSON.stringify(r.json)).not.toContain('verified');
    // And without it, the unbound account resolves to nobody.
    expect((await get(`account=${ACCOUNT}`)).status).toBe(404);
  });

  it('KYC oracle: a wallet address cannot be probed through cosigners', async () => {
    const w = world();
    await w.registry.link('minor', COSIGNER);
    w.cases.set('minor', { caseId: 'c-minor', externalUserId: 'minor', status: 'verified', expiresAt: NOW + 1000 });
    w.adult.set('c-minor', 'minor');
    w.persons.set('c-minor', { personId: 'p', status: 'live' });
    await mount({ w });
    const r = await get(`account=${OTHER}&cosigners=${COSIGNER}`);
    expect(r.status).toBe(400);
    expect(JSON.stringify(r.json)).not.toContain('not_adult');
  });

  it('boot refuses a membership secret that is also a /kyc/status secret (either list)', async () => {
    const base = { MEMBERSHIP_KYC_STATUS_SECRETS: `paymaster-sponsor:${SHARED_FIXTURE}` };
    expect(() => assertMembershipSecretsDistinct({ ...base, KYC_STATUS_SECRET: SHARED_FIXTURE })).toThrow(/MEMBERSHIP_KYC_STATUS_SECRETS/);
    expect(() => assertMembershipSecretsDistinct({ ...base, KYC_STATUS_SECRETS: `dataroom:${SHARED_FIXTURE}` })).toThrow(/MEMBERSHIP_KYC_STATUS_SECRETS/);
    expect(() => assertMembershipSecretsDistinct({ ...base, KYC_STATUS_SECRETS: 'dataroom:another-value-0123456789' })).not.toThrow();
    const env = { ...base, KYC_STATUS_SECRET: SHARED_FIXTURE, DATABASE_URL: '' };
    await expect(mountMembershipKycStatusFromEnv({ use: () => undefined } as unknown as Provider, env)).rejects.toThrow(/MEMBERSHIP_KYC_STATUS_SECRETS/);
  });
});

describe('wallet registry ownerOf', () => {
  it('returns the one identity a wallet is linked to, case-insensitively', async () => {
    const r = new InMemoryWalletRegistry();
    await r.link('u8', COSIGNER);
    expect(await r.ownerOf(COSIGNER.toUpperCase().replace('0X', '0x'))).toBe('u8');
    expect(await r.ownerOf(OTHER)).toBeNull();
  });
});

describe('MEMBER-TOKEN-064: kyc-status says whether the member has paid (the sponsor gates re-proofs on it)', () => {
  it('paid, not_paid, and unknown when unconfigured or core-membership did not answer; asked for the account owner', async () => {
    const w = world();
    w.bindings.set(ACCOUNT.toLowerCase(), 'u1');
    verified(w, 'u1');
    const asked: string[] = [];
    let answer: 'paid' | 'not_paid' | 'unavailable' = 'paid';
    await mount({ w, paid: { check: async (sub) => (asked.push(sub), answer) } });
    expect((await get(`account=${ACCOUNT}`)).json).toMatchObject({ status: 'verified', payment: 'paid' });
    answer = 'not_paid';
    expect((await get(`account=${ACCOUNT}`)).json).toMatchObject({ status: 'verified', payment: 'not_paid' });
    answer = 'unavailable';
    expect((await get(`account=${ACCOUNT}`)).json).toMatchObject({ status: 'verified', payment: 'unknown' });
    expect(asked).toEqual(['u1', 'u1', 'u1']);
  });
});
