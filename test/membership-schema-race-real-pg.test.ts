/**
 * R-2 (0.6.2 devnet) against a REAL Postgres (opt-in: set TEST_DATABASE_URL to a scratch
 * database; this file drops and recreates the KYC and binding tables in it).
 *
 * At boot the membership routes' schema step (`mountMembershipKycStatusFromEnv`: KYC cases,
 * dedup index, PQAccount bindings) ran while two background boot tasks created the same tables
 * on their own pools: the one-person gate (`getDedupGate`: DedupIndex) and the STARK attestor
 * (`bootStarkMembership`: DedupIndex, KycCaseStore). Two concurrent creators of one table collide
 * in the catalog (`pg_type_typname_nsp_index`), the loser threw, and the routes stayed 503.
 * The in-memory database cannot show this (one session, no catalog race), so this file can.
 *
 * Every round starts from a fresh schema and boots the routes beside those creators, each on
 * its own pool like the server. Every round must answer from the stores on the first request,
 * and no creator may fail.
 *
 * Run: TEST_DATABASE_URL=postgres://postgres:x@127.0.0.1:55432/postgres npx vitest run test/membership-schema-race-real-pg.test.ts
 * (files that use the scratch database share its tables: run them with --no-file-parallelism)
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type Provider from 'oidc-provider';

import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { DedupIndex } from '../src/kyc-dedup.js';
import { mountMembershipKycStatusFromEnv } from '../src/sbt/kyc-status-routes.js';

const URL = process.env.TEST_DATABASE_URL;
const SPONSOR_FIXTURE = 'sponsor-secret-0123456789abcdef';
const ACCOUNT = '0x5aD411c52aF440461aDC66C13078aFb6801Ba843';
const TABLES = [
  'kyc_cases',
  'kyc_evidence',
  'kyc_unlock_requests',
  'kyc_dsar_requests',
  'kyc_adult_checks',
  'kyc_decision_evidence',
  'kyc_dedup_persons',
  'kyc_dedup_tags',
  'kyc_dedup_case_links',
  'kyc_dedup_issuers',
  'kyc_dedup_sbt_tags',
  'pq_account_binding',
];
const ROUNDS = 24;

type Mw = (ctx: unknown, next: () => Promise<void>) => Promise<void>;
type Pool = { query(sql: string): Promise<unknown>; end(): Promise<void> };

describe.skipIf(!URL)('R-2 on real Postgres: the membership routes boot beside the other schema creators', () => {
  const pools: Pool[] = [];
  const newPool = async (): Promise<Pool> => {
    const { Pool } = await import('pg');
    const p = new Pool({ connectionString: URL, max: 4 }) as unknown as Pool;
    pools.push(p);
    return p;
  };
  // The route reads its secret list from the process environment, as the server does.
  const saved = { m: process.env.MEMBERSHIP_KYC_STATUS_SECRETS, w: process.env.KYC_WEBHOOK_SECRET };
  beforeAll(() => {
    process.env.MEMBERSHIP_KYC_STATUS_SECRETS = `paymaster-sponsor:${SPONSOR_FIXTURE}`;
    process.env.KYC_WEBHOOK_SECRET = 'webhook-secret-0123456789';
  });
  afterAll(async () => {
    process.env.MEMBERSHIP_KYC_STATUS_SECRETS = saved.m;
    process.env.KYC_WEBHOOK_SECRET = saved.w;
    if (saved.m === undefined) delete process.env.MEMBERSHIP_KYC_STATUS_SECRETS;
    if (saved.w === undefined) delete process.env.KYC_WEBHOOK_SECRET;
    await Promise.all(pools.map((p) => p.end().catch(() => undefined)));
  });

  it(`answers from the stores on the first request in every one of ${ROUNDS} fresh boots`, async () => {
    const admin = await newPool();
    const dead: number[] = [];
    const creatorFailures: string[] = [];
    for (let round = 0; round < ROUNDS; round += 1) {
      await admin.query(`DROP TABLE IF EXISTS ${TABLES.join(', ')} CASCADE`);

      const mws: Mw[] = [];
      const provider = { use: (fn: Mw) => { mws.push(fn); } } as unknown as Provider;
      const env = {
        MEMBERSHIP_KYC_STATUS_SECRETS: `paymaster-sponsor:${SPONSOR_FIXTURE}`,
        KYC_WEBHOOK_SECRET: 'webhook-secret-0123456789',
        DATABASE_URL: URL,
      } as NodeJS.ProcessEnv;
      // The one-person gate and the STARK attestor boot, each on its own pool, at the same time.
      // Which one reaches the catalog first is timing: alternate who starts first, and sweep the
      // background tasks' start across the routes' schema step (0 to 66 ms, 6 ms apart).
      const lagMs = round % 2 === 0 ? (round / 2) * 6 : 0;
      const lag = (): Promise<void> => new Promise((r) => setTimeout(r, lagMs));
      const gateBoot = async (): Promise<void> => {
        await lag();
        await new DedupIndex((await newPool()) as never).ensureSchema();
      };
      const starkBoot = async (): Promise<void> => {
        await lag();
        const pool = await newPool();
        await new DedupIndex(pool as never).ensureSchema();
        await new KycCaseStore(pool as never).ensureSchema();
      };
      let gate: Promise<void>;
      let stark: Promise<void>;
      let routes: Promise<unknown>;
      if (round % 2 === 0) {
        routes = mountMembershipKycStatusFromEnv(provider, env);
        gate = gateBoot();
        stark = starkBoot();
      } else {
        gate = gateBoot();
        stark = starkBoot();
        routes = mountMembershipKycStatusFromEnv(provider, env);
      }
      const settled = await Promise.allSettled([gate, stark, routes]);
      for (const s of settled.slice(0, 2)) if (s.status === 'rejected') creatorFailures.push(String((s.reason as Error).message));
      if (settled[2]!.status === 'rejected') throw (settled[2] as PromiseRejectedResult).reason;

      // The first request after boot, as the sponsor makes it.
      let status = 0;
      const res = {
        statusCode: 0,
        setHeader: () => undefined,
        end: () => { status = res.statusCode; },
      };
      const ctx = {
        method: 'GET',
        path: '/membership/kyc-status',
        query: { account: ACCOUNT },
        req: { headers: { authorization: `Bearer ${SPONSOR_FIXTURE}` } },
        res,
      };
      await mws[0]!(ctx, async () => undefined);
      if (status !== 404) dead.push(round);
    }
    expect({ deadRounds: dead, creatorFailures }).toEqual({ deadRounds: [], creatorFailures: [] });
  });
});
