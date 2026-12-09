/**
 * HTTP surface + wiring of STARK-mode membership (owner round 8 item 5; `stark-membership.ts`):
 *
 *   POST /membership/stark/commitment  body {"commitment": "0x<96 hex>", "replace"?: true}
 *        -> { status, commitment, attestor, scope, leafIndex?, root?, siblings?, pathIndex? }
 *   GET  /membership/stark/commitment  -> the caller's commitment and its path (404 when none)
 *
 *   Bearer access token of a first-party wallet client (AA_PERMIT_CLIENT_IDS), as /sbt/membership.
 *   Errors: 400 invalid_commitment | invalid_request; 403 kyc_not_verified | kyc_expired |
 *   not_adult | no_person | person_revoked; 409 commitment_in_use | commitment_already_registered |
 *   person_has_other_account; 429 too_many_requests | rotate_too_soon; 503
 *   stark_attestor_unconfigured | attestor_halted; 502 chain_or_store_unavailable.
 *
 * Mounted unconditionally; every call answers 503 unless CITRATE_MEMBERSHIP_ATTESTOR=stark, every
 * input below is set, and the chain agrees at boot: MemberSBTv2 is in MODE_STARK (1), its
 * registry's log reproduces, the attestor account is the hybrid 1-of-1 the key files sign for and
 * holds the KYC-individual scope. The fallback mint (/sbt/membership) stays gated on
 * MODE_ATTESTOR (2), so at most one of the two paths is ever live on a genesis.
 *
 *   CITRATE_MEMBERSHIP_ATTESTOR=stark       explicit opt-in (the soak genesis is MODE_STARK)
 *   ATTESTOR_REGISTRY_FROM_BLOCK            first block of registry events (the genesis: 0)
 *   STARK_ATTESTOR_BATCH                    commitments per root post, 1..64 (default 32)
 *   STARK_ATTESTOR_FLUSH_SEC                longest wait of a pending addition, 30..86400 (default 600)
 *   STARK_ATTESTOR_TICK_SEC                 worker interval, 10..3600 (default 60)
 *   STARK_COMMITMENT_ROTATE_MIN_DAYS        shortest interval between renewals, 0..365 (default 30)
 *   shared with the fallback mint (same attestor account, keys and sponsor):
 *   CITRATE_SBT_ADDRESS, CITRATE_ENTRY_POINT, SBT_ATTESTOR_ACCOUNT, SBT_ATTESTOR_FACTORY_DATA,
 *   SBT_ATTESTOR_SIGNER_INDEX, SBT_MINT_PAYMASTER, SBT_ATTESTOR_MLDSA_SEED_FILE,
 *   SBT_ATTESTOR_SECP_KEY_FILE, SBT_MINT_BUNDLER_URL, SBT_MINT_SPONSOR_URL,
 *   CITRATE_PQ_ACCOUNT_* and DATABASE_URL.
 * The registry address is read from MemberSBTv2.registry(), never configured.
 */
import type { ServerResponse } from 'node:http';
import type Provider from 'oidc-provider';
import { getAddress, isHex, type Address, type Hex } from 'viem';

import { AA_PERMIT_CLIENT_IDS, readJsonBody, resolveCaller } from '../aa/aa-routes.js';
import { createRateLimiter, type RateLimiter } from '../auth/rate-limit.js';
import { getKycAuditLog } from '../kyc-audit-pg.js';
import { KycCaseStore } from '../kyc-cases-pg.js';
import { DedupIndex } from '../kyc-dedup.js';
import { parsePqAccountEnv, verifyPqStackOnChain } from '../pq-account/routes.js';
import { mldsaSupported } from '../pq-recovery/crypto.js';
import type { RedisLike } from '../redis.js';
import { createCitratePublicClient } from '../siwe.js';
import { checkAttestorAccount, loadFileAttestorBackend } from '../sbt/attestor-key.js';
import { MODE_STARK, SBT_READ_ABI, checkRpcUrl, jsonRpc, rpcUserOpTransport, viemSbtChain } from '../sbt/chain.js';
import { checkAttestorOrigin, envAddress, envInt, envRequired } from '../sbt/routes.js';
import { AttestorClient, AttestorHalted } from './attestor-client.js';
import { PgAttestorOutbox } from './outbox-pg.js';
import { SCOPE_KYC_INDIVIDUAL } from './registry-port.js';
import { userOpAttestorRegistry } from './registry-userop.js';
import { PgStarkCommitmentStore } from './stark-commitment-store.js';
import { StarkMembershipService, StarkRefused } from './stark-membership.js';

type Ctx = Parameters<Parameters<Provider['use']>[0]>[0];
type Next = Parameters<Parameters<Provider['use']>[0]>[1];

export const STARK_COMMITMENT_PATH = '/membership/stark/commitment';
export const REGISTER_REQUESTS_PER_USER_PER_HOUR = 6;
export const STATUS_REQUESTS_PER_USER_PER_HOUR = 120;
/** A decided revocation still unpublished after this long is reported (INV-W1 alert). */
export const REVOCATION_ALERT_MS = 60 * 60 * 1000;

export type CallerResolver = (provider: Provider, ctx: Ctx) => Promise<{ accountId: string; clientId: string } | null>;

export function mountStarkMembershipRoutes(
  provider: Provider,
  opts: { service?: StarkMembershipService; resolve?: CallerResolver; limiter?: RateLimiter },
): void {
  const resolve = opts.resolve ?? resolveCaller;
  const limiter = opts.limiter ?? createRateLimiter();
  provider.use(async (ctx: Ctx, next: Next) => {
    if (ctx.path !== STARK_COMMITMENT_PATH || (ctx.method !== 'GET' && ctx.method !== 'POST')) return next();
    const svc = opts.service;
    if (!svc) return respond(ctx.res, 503, { error: 'stark_attestor_unconfigured' });
    const caller = await resolve(provider, ctx);
    if (!caller) return respond(ctx.res, 401, { error: 'unauthorized', reason: 'access token required' });
    if (!AA_PERMIT_CLIENT_IDS.has(caller.clientId)) return respond(ctx.res, 403, { error: 'client_not_permitted' });
    try {
      if (ctx.method === 'GET') {
        if (!(await limiter.hit(`stark-status:${caller.accountId}`, STATUS_REQUESTS_PER_USER_PER_HOUR, 60 * 60 * 1000))) {
          return respond(ctx.res, 429, { error: 'too_many_requests' });
        }
        const v = await svc.status(caller.accountId);
        return v ? respond(ctx.res, 200, v) : respond(ctx.res, 404, { error: 'not_found' });
      }
      if (!(await limiter.hit(`stark-register:${caller.accountId}`, REGISTER_REQUESTS_PER_USER_PER_HOUR, 60 * 60 * 1000))) {
        return respond(ctx.res, 429, { error: 'too_many_requests' });
      }
      const body = await readJsonBody(ctx);
      if (!body || typeof body.commitment !== 'string' || (body.replace !== undefined && typeof body.replace !== 'boolean')) {
        return respond(ctx.res, 400, { error: 'invalid_request', reason: 'body {"commitment": "0x<96 hex>", "replace"?: boolean}' });
      }
      return respond(ctx.res, 200, await svc.register(caller.accountId, body.commitment, body.replace === true));
    } catch (e) {
      if (e instanceof StarkRefused) return respond(ctx.res, e.status, { error: e.code });
      if (e instanceof AttestorHalted) {
        // eslint-disable-next-line no-console
        console.error(`[stark-attestor] halted: ${e.reason}`);
        return respond(ctx.res, 503, { error: 'attestor_halted' });
      }
      // eslint-disable-next-line no-console
      console.error('[stark-attestor] request failed');
      return respond(ctx.res, 502, { error: 'chain_or_store_unavailable' });
    }
  });
}

export interface StarkAttestorEnv {
  sbt: Address;
  entryPoint: Address;
  attestor: Address;
  attestorFactoryData: Hex;
  paymaster: Address;
  signerIndex: number;
  seedFile: string;
  secpKeyFile: string;
  bundlerUrl: string;
  sponsorUrl: string;
  fromBlock: bigint;
  batch: number;
  flushSec: number;
  tickSec: number;
  rotateMinDays: number;
}

/** Null when STARK membership is not enabled; throws when it is enabled but malformed. */
export function parseStarkAttestorEnv(env: NodeJS.ProcessEnv): StarkAttestorEnv | null {
  const mode = env.CITRATE_MEMBERSHIP_ATTESTOR?.trim();
  if (!mode) return null;
  if (mode !== 'stark') throw new Error('CITRATE_MEMBERSHIP_ATTESTOR must be "stark" (the fallback mint is CITRATE_SBT_MINT_PATH=attestor)');
  for (const raw of ['SBT_ATTESTOR_MLDSA_SEED', 'SBT_ATTESTOR_SECP_KEY', 'SBT_ATTESTOR_PRIVATE_KEY']) {
    if (env[raw] !== undefined) throw new Error(`${raw} is set; attestor keys are taken from files only`);
  }
  const factoryData = envRequired(env, 'SBT_ATTESTOR_FACTORY_DATA');
  if (!isHex(factoryData)) throw new Error('SBT_ATTESTOR_FACTORY_DATA must be hex');
  const fb = envRequired(env, 'ATTESTOR_REGISTRY_FROM_BLOCK');
  if (!/^\d+$/.test(fb)) throw new Error('ATTESTOR_REGISTRY_FROM_BLOCK must be a block number');
  return {
    sbt: envAddress(env, 'CITRATE_SBT_ADDRESS'),
    entryPoint: envAddress(env, 'CITRATE_ENTRY_POINT'),
    attestor: envAddress(env, 'SBT_ATTESTOR_ACCOUNT'),
    attestorFactoryData: factoryData,
    paymaster: envAddress(env, 'SBT_MINT_PAYMASTER'),
    signerIndex: envInt(env, 'SBT_ATTESTOR_SIGNER_INDEX', 0, 0, 15),
    seedFile: envRequired(env, 'SBT_ATTESTOR_MLDSA_SEED_FILE'),
    secpKeyFile: envRequired(env, 'SBT_ATTESTOR_SECP_KEY_FILE'),
    bundlerUrl: checkRpcUrl(envRequired(env, 'SBT_MINT_BUNDLER_URL'), 'SBT_MINT_BUNDLER_URL'),
    sponsorUrl: checkRpcUrl(envRequired(env, 'SBT_MINT_SPONSOR_URL'), 'SBT_MINT_SPONSOR_URL'),
    fromBlock: BigInt(fb),
    batch: envInt(env, 'STARK_ATTESTOR_BATCH', 32, 1, 64),
    flushSec: envInt(env, 'STARK_ATTESTOR_FLUSH_SEC', 600, 30, 86_400),
    tickSec: envInt(env, 'STARK_ATTESTOR_TICK_SEC', 60, 10, 3_600),
    rotateMinDays: envInt(env, 'STARK_COMMITMENT_ROTATE_MIN_DAYS', 30, 0, 365),
  };
}

export async function mountStarkMembershipFromEnv(
  provider: Provider,
  env: NodeJS.ProcessEnv,
  deps: { redis?: RedisLike } = {},
): Promise<StarkMembershipService | undefined> {
  const service = await (async () => {
    const m = parseStarkAttestorEnv(env);
    if (!m) return undefined;
    const pq = parsePqAccountEnv(env);
    const db = env.DATABASE_URL?.trim();
    if (!pq || !db) throw new Error('needs the PQAccount env (CITRATE_PQ_ACCOUNT_*) and DATABASE_URL');
    if (!mldsaSupported()) throw new Error('this Node build has no ML-DSA-65 (needs Node >= 24.7)');
    const audit = getKycAuditLog();
    if (!audit) throw new Error('no KYC audit log (KYC_PROVIDER=inhouse boots it); refusing to attest unaudited');
    const origin = checkAttestorOrigin(pq.factory, pq.implementation, m.attestor, m.attestorFactoryData);
    if (origin) throw new Error(origin);

    const client = createCitratePublicClient(pq.rpcUrl);
    const problems = await verifyPqStackOnChain(client, pq);
    if (problems.length > 0) throw new Error(problems.join('; '));
    const sbt = viemSbtChain(client, { sbt: m.sbt, entryPoint: m.entryPoint });
    const mode = await sbt.membershipMode();
    if (mode !== MODE_STARK) throw new Error(`MemberSBTv2 is in mode ${mode}, not MODE_STARK (1); STARK membership stays off`);
    if (!(await sbt.attestorHasScope(m.attestor))) throw new Error('the attestor account does not hold the KYC-individual scope');
    const registry = getAddress(await client.readContract({ address: m.sbt, abi: SBT_READ_ABI, functionName: 'registry' }));
    const key = loadFileAttestorBackend(m.seedFile, m.secpKeyFile);
    const keyProblems = checkAttestorAccount(await sbt.attestorAccount(m.attestor), key, m.signerIndex);
    if (keyProblems.length > 0) throw new Error(keyProblems.join('; '));

    const { Pool } = await import('pg');
    const pool = new Pool({ connectionString: db });
    const outbox = new PgAttestorOutbox(pool, m.attestor);
    await outbox.ensureSchema();
    const store = new PgStarkCommitmentStore(pool);
    await store.ensureSchema();
    const index = new DedupIndex(pool);
    await index.ensureSchema();
    const cases = await KycCaseStore.connect(db);

    const port = userOpAttestorRegistry(
      {
        chainId: pq.chainId,
        entryPoint: m.entryPoint,
        attestor: m.attestor,
        attestorFactoryData: m.attestorFactoryData,
        paymaster: m.paymaster,
        signerIndex: m.signerIndex,
        registry,
        fromBlock: m.fromBlock,
      },
      {
        client,
        transport: rpcUserOpTransport({ bundler: jsonRpc(m.bundlerUrl), sponsor: jsonRpc(m.sponsorUrl), entryPoint: m.entryPoint, chainId: pq.chainId }),
        key,
      },
    );
    const attestor = AttestorClient.create({ attestor: m.attestor, registry: port, outbox, options: { maxBatch: m.batch } });
    // The registry's whole log must reproduce before this service adds to it.
    await attestor.sync(SCOPE_KYC_INDIVIDUAL);
    const svc = new StarkMembershipService({
      config: { batch: m.batch, flushMs: m.flushSec * 1000, rotateMinMs: m.rotateMinDays * 86_400_000 },
      client: attestor,
      outbox,
      store,
      cases,
      dedup: {
        async caseBinding(caseId) {
          const personId = await index.personForCase(caseId);
          if (!personId) return null;
          const p = await index.getPerson(personId);
          return p ? { personId, status: p.status } : null;
        },
      },
      audit,
    });
    let running = false;
    const timer = setInterval(() => {
      if (running) return; // never two overlapping worker passes in one process
      running = true;
      void (async () => {
        await svc.tick();
        const late = await outbox.overdue('revoke', REVOCATION_ALERT_MS);
        // eslint-disable-next-line no-console
        if (late.length > 0) console.error(`[stark-attestor] ALERT ${late.length} revocation(s) unpublished for over 1 h`);
      })()
        .catch((e: unknown) => {
          // eslint-disable-next-line no-console
          console.error(`[stark-attestor] worker step failed${e instanceof AttestorHalted ? ` (halted: ${e.reason})` : ''}`);
        })
        .finally(() => {
          running = false;
        });
    }, m.tickSec * 1000);
    timer.unref();
    return svc;
  })().catch((err: unknown) => {
    // eslint-disable-next-line no-console
    console.error(`[stark-attestor] disabled: ${err instanceof Error ? err.message : 'setup failed'}`);
    return undefined;
  });
  mountStarkMembershipRoutes(provider, { ...(service ? { service } : {}), limiter: createRateLimiter(deps.redis) });
  return service;
}

function respond(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}
