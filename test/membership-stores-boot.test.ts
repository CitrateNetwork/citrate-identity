/**
 * R-2 (0.6.2 devnet): a failed schema step at boot must not leave GET /membership/kyc-status and
 * GET /membership/standing answering 503 until the process restarts. Red first.
 *
 * On a fresh Postgres the step lost a create race to another boot task
 * (`duplicate key value violates unique constraint "pg_type_typname_nsp_index"`), both routes
 * were mounted without their stores, and only a restart brought them back while /health said ok.
 *
 * `pg` is the in-memory database here (pg-mem), driven through the production wiring
 * (`mountMembershipKycStatusFromEnv` with DATABASE_URL set); a query interceptor makes the first
 * CREATE statements fail the way Postgres does.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type Provider from 'oidc-provider';

const h = vi.hoisted(() => ({
  db: undefined as undefined | { adapters: { createPg(): { Pool: new (...a: unknown[]) => unknown } } },
}));

vi.mock('pg', () => {
  class Pool {
    constructor() {
      if (!h.db) throw new Error('test: no database');
      return new (h.db.adapters.createPg().Pool)() as Pool;
    }
  }
  return { Pool, default: { Pool } };
});

import { newDb } from 'pg-mem';
import { membershipStoresHealth, mountMembershipKycStatusFromEnv } from '../src/sbt/kyc-status-routes.js';

type Mw = (ctx: unknown, next: () => Promise<void>) => Promise<void>;
const SPONSOR_FIXTURE = 'sponsor-secret-0123456789abcdef';
const ACCOUNT = '0x5aD411c52aF440461aDC66C13078aFb6801Ba843';
const ENV = {
  MEMBERSHIP_KYC_STATUS_SECRETS: `paymaster-sponsor:${SPONSOR_FIXTURE}`,
  KYC_WEBHOOK_SECRET: 'webhook-secret-0123456789',
  DATABASE_URL: 'postgres://test/fresh',
} as NodeJS.ProcessEnv;

let server: Server | null = null;
let base = '';
let failCreates = 0;
let failWith: () => Error = () => new Error('unset');

const raceLoss = (): Error =>
  Object.assign(new Error('duplicate key value violates unique constraint "pg_type_typname_nsp_index"'), {
    code: '23505',
    constraint: 'pg_type_typname_nsp_index',
  });
const starting = (): Error => Object.assign(new Error('the database system is starting up'), { code: '57P03' });

// The route reads its secret list from the process environment, as the server does.
const saved = { m: process.env.MEMBERSHIP_KYC_STATUS_SECRETS, w: process.env.KYC_WEBHOOK_SECRET };
beforeAll(() => {
  process.env.MEMBERSHIP_KYC_STATUS_SECRETS = ENV.MEMBERSHIP_KYC_STATUS_SECRETS;
  process.env.KYC_WEBHOOK_SECRET = ENV.KYC_WEBHOOK_SECRET;
});
afterAll(() => {
  process.env.MEMBERSHIP_KYC_STATUS_SECRETS = saved.m;
  process.env.KYC_WEBHOOK_SECRET = saved.w;
  if (saved.m === undefined) delete process.env.MEMBERSHIP_KYC_STATUS_SECRETS;
  if (saved.w === undefined) delete process.env.KYC_WEBHOOK_SECRET;
});

beforeEach(() => {
  const db = newDb();
  db.public.interceptQueries((sql: string) => {
    if (failCreates > 0 && /^\s*CREATE\s/i.test(sql)) {
      failCreates -= 1;
      throw failWith();
    }
    return null;
  });
  h.db = db as unknown as typeof h.db;
  failCreates = 0;
});

afterEach(async () => {
  if (server) await new Promise<void>((r) => server!.close(() => r()));
  server = null;
});

async function boot() {
  const mws: Mw[] = [];
  const provider = { use: (fn: Mw) => { mws.push(fn); } } as unknown as Provider;
  const r = await mountMembershipKycStatusFromEnv(provider, ENV, { retry: { baseMs: 5, maxMs: 20 } });
  server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const u = new URL(req.url ?? '/', 'http://x');
    const ctx = { method: req.method, path: u.pathname, query: Object.fromEntries(u.searchParams), req, res, headers: req.headers };
    const run = (i: number): Promise<void> =>
      mws[i] ? mws[i]!(ctx, () => run(i + 1)) : (res.writeHead(404), res.end('{}'), Promise.resolve());
    void run(0);
  });
  await new Promise<void>((res) => server!.listen(0, '127.0.0.1', () => res()));
  base = `http://127.0.0.1:${(server!.address() as AddressInfo).port}`;
  return r;
}

async function kycStatus(): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await fetch(`${base}/membership/kyc-status?account=${ACCOUNT}`, { headers: { authorization: `Bearer ${SPONSOR_FIXTURE}` } });
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

async function standing(): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await fetch(`${base}/membership/standing`);
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

describe('R-2: the membership stores at boot', () => {
  it('a schema step that loses a create race is re-run: both routes serve from the first request', async () => {
    failWith = raceLoss;
    failCreates = 1;
    await boot();
    // The stores are up: an unknown account is answered by the stores (404), not 503.
    expect(await kycStatus()).toMatchObject({ status: 404, body: { error: 'no_identity' } });
    // The standing route has its stores: it now asks for the member's token (401), not 503.
    expect((await standing()).status).toBe(401);
    expect(membershipStoresHealth()).toMatchObject({ ready: true, state: 'up' });
  });

  it('a step that keeps failing is retried in the background; /health shows not ready until the routes come up', async () => {
    failWith = starting;
    failCreates = 3;
    const r = await boot();
    expect(membershipStoresHealth()).toMatchObject({ ready: false, state: 'retrying' });
    expect((await kycStatus()).status).toBe(503);
    expect((await standing()).status).toBe(503);

    await r.ready;
    expect(membershipStoresHealth()).toMatchObject({ ready: true, state: 'up' });
    expect(await kycStatus()).toMatchObject({ status: 404, body: { error: 'no_identity' } });
    expect((await standing()).status).toBe(401);
  });

  it('without DATABASE_URL the routes stay off by configuration and /health says so', async () => {
    const mws: Mw[] = [];
    const r = await mountMembershipKycStatusFromEnv({ use: (fn: Mw) => { mws.push(fn); } } as unknown as Provider, { ...ENV, DATABASE_URL: '' });
    expect(membershipStoresHealth()).toMatchObject({ ready: false, state: 'off' });
    await expect(r.ready).resolves.toBe(false);
  });
});
