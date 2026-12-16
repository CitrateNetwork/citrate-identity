/**
 * HTTP surface + wiring of the attestor-path MemberSBT mint (owner round 7 item 5):
 *
 *   POST /sbt/membership  -> { status, account, tokenId?, userOpHash?, txHash?, reason? }
 *        Bearer access token of a first-party wallet client (AA_PERMIT_CLIENT_IDS). Checks the
 *        caller's KYC + one-person record + PQAccount binding, records the request
 *        (idempotent) and runs one step. Repeat calls report progress; they never mint twice.
 *   GET  /sbt/membership  -> the caller's mint state (404 when none)
 *
 * A worker steps every due mint each SBT_MINT_WORKER_INTERVAL_SEC.
 *
 * Mounted unconditionally; unless CITRATE_SBT_MINT_PATH=attestor and every input below is set
 * and checked against the chain at boot, every call answers 503 (fail closed).
 *
 *   CITRATE_SBT_MINT_PATH=attestor        explicit opt-in (the soak genesis is MODE_ATTESTOR)
 *   CITRATE_SBT_ADDRESS                   MemberSBTv2 (block-0 book)
 *   CITRATE_ENTRY_POINT                   ERC-4337 v0.7 EntryPoint (block-0 book)
 *   CITRATE_PQ_ACCOUNT_FACTORY/_IMPL/_CHAIN_ID/_RPC_URL   (shared with /aa/pq-account)
 *   SBT_ATTESTOR_ACCOUNT                  role:InitialAttestor PQAccount (block-0 book)
 *   SBT_ATTESTOR_FACTORY_DATA             its createAccount(cfg, userSalt) calldata (book)
 *   SBT_ATTESTOR_SIGNER_INDEX             the service's signer slot (default 0)
 *   SBT_MINT_PAYMASTER                    Tok1bVerifyingPaymaster (block-0 book); the only one accepted
 *   SBT_ATTESTOR_MLDSA_SEED_FILE, SBT_ATTESTOR_SECP_KEY_FILE   key files (0400/0600)
 *   SBT_MINT_BUNDLER_URL, SBT_MINT_SPONSOR_URL                 https (http on loopback only)
 *   SBT_MINT_MAX_PER_HOUR                 required, 1..500 (registry attestor_mint_cap_per_epoch)
 *   DATABASE_URL                          KYC cases, dedup index, PQ bindings, mint rows
 */
import type { ServerResponse } from 'node:http';
import type Provider from 'oidc-provider';
import { decodeFunctionData, getAddress, isAddress, isHex, type Address, type Hex } from 'viem';

import { AA_PERMIT_CLIENT_IDS, resolveCaller } from '../aa/aa-routes.js';
import { createRateLimiter, type RateLimiter } from '../auth/rate-limit.js';
import { getKycAuditLog } from '../kyc-audit-pg.js';
import { KycCaseStore } from '../kyc-cases-pg.js';
import { DedupIndex } from '../kyc-dedup.js';
import { FACTORY_ABI, predictPqAccount } from '../pq-account/account.js';
import { parsePqAccountEnv, verifyPqStackOnChain } from '../pq-account/routes.js';
import { PgPqAccountBindingStore } from '../pq-account/service.js';
import { mldsaSupported } from '../pq-recovery/crypto.js';
import type { PqConfigV2 } from '../pq-recovery/config-v2.js';
import type { RedisLike } from '../redis.js';
import { createCitratePublicClient } from '../siwe.js';
import { checkAttestorAccount, loadFileAttestorBackend } from './attestor-key.js';
import { AttestorMintService, MintRefused, type AttestorMintConfig } from './attestor-mint.js';
import { MODE_ATTESTOR, checkRpcUrl, viemSbtChain } from './chain.js';
import { PgMintStore } from './mint-store-pg.js';
import { serviceOpTransport } from './sponsored-op.js';
import { pgPoolOptions } from '../pg-schema.js';

type Ctx = Parameters<Parameters<Provider['use']>[0]>[0];
type Next = Parameters<Parameters<Provider['use']>[0]>[1];

export const MINT_REQUESTS_PER_USER_PER_HOUR = 6;
/** AttestorRegistry.maxMintCap bound (owner 2026-11-30 06:45Z: 500 per 3,600 s epoch). */
export const MAX_MINTS_PER_HOUR_CEILING = 500;

export type CallerResolver = (provider: Provider, ctx: Ctx) => Promise<{ accountId: string; clientId: string } | null>;

export function mountSbtMintRoutes(
  provider: Provider,
  opts: { service?: AttestorMintService; resolve?: CallerResolver; limiter?: RateLimiter },
): void {
  const resolve = opts.resolve ?? resolveCaller;
  const limiter = opts.limiter ?? createRateLimiter();
  provider.use(async (ctx: Ctx, next: Next) => {
    if (ctx.path !== '/sbt/membership' || (ctx.method !== 'GET' && ctx.method !== 'POST')) return next();
    const svc = opts.service;
    if (!svc) return respond(ctx.res, 503, { error: 'sbt_mint_unconfigured' });
    const caller = await resolve(provider, ctx);
    if (!caller) return respond(ctx.res, 401, { error: 'unauthorized', reason: 'access token required' });
    if (!AA_PERMIT_CLIENT_IDS.has(caller.clientId)) {
      return respond(ctx.res, 403, { error: 'client_not_permitted' });
    }
    try {
      if (ctx.method === 'GET') {
        const v = await svc.status(caller.accountId);
        return v ? respond(ctx.res, 200, v) : respond(ctx.res, 404, { error: 'not_found' });
      }
      if (!(await limiter.hit(`sbt-mint:${caller.accountId}`, MINT_REQUESTS_PER_USER_PER_HOUR, 60 * 60 * 1000))) {
        return respond(ctx.res, 429, { error: 'too_many_requests' });
      }
      return respond(ctx.res, 200, await svc.request(caller.accountId));
    } catch (e) {
      if (e instanceof MintRefused) return respond(ctx.res, e.status, { error: e.code });
      // eslint-disable-next-line no-console
      console.error('[sbt-mint] request failed');
      return respond(ctx.res, 502, { error: 'chain_or_store_unavailable' });
    }
  });
}

export interface SbtMintEnv {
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
  maxMintsPerHour: number;
  workerIntervalSec: number;
}

const addr = (env: NodeJS.ProcessEnv, k: string): Address => {
  const v = env[k]?.trim() ?? '';
  if (!isAddress(v, { strict: false })) throw new Error(`${k} must be a 20-byte address`);
  return getAddress(v);
};
const req = (env: NodeJS.ProcessEnv, k: string): string => {
  const v = env[k]?.trim();
  if (!v) throw new Error(`${k} is required`);
  return v;
};
const int = (env: NodeJS.ProcessEnv, k: string, dflt: number | undefined, lo: number, hi: number): number => {
  const raw = env[k]?.trim();
  if (!raw) {
    if (dflt === undefined) throw new Error(`${k} is required (no default)`);
    return dflt;
  }
  if (!/^\d+$/.test(raw) || Number(raw) < lo || Number(raw) > hi) throw new Error(`${k} must be an integer in ${lo}..${hi}`);
  return Number(raw);
};

/** The same env readers for the STARK attestor (`../attestor/stark-routes.ts`), which shares the account. */
export { addr as envAddress, req as envRequired, int as envInt };

/** Null when the attestor mint path is not enabled; throws when it is enabled but malformed. */
export function parseSbtMintEnv(env: NodeJS.ProcessEnv): SbtMintEnv | null {
  const path = env.CITRATE_SBT_MINT_PATH?.trim();
  if (!path) return null;
  if (path !== 'attestor') throw new Error('CITRATE_SBT_MINT_PATH must be "attestor" (the STARK path mints from the app)');
  for (const raw of ['SBT_ATTESTOR_MLDSA_SEED', 'SBT_ATTESTOR_SECP_KEY', 'SBT_ATTESTOR_PRIVATE_KEY']) {
    if (env[raw] !== undefined) throw new Error(`${raw} is set; attestor keys are taken from files only`);
  }
  const factoryData = req(env, 'SBT_ATTESTOR_FACTORY_DATA');
  if (!isHex(factoryData)) throw new Error('SBT_ATTESTOR_FACTORY_DATA must be hex');
  return {
    sbt: addr(env, 'CITRATE_SBT_ADDRESS'),
    entryPoint: addr(env, 'CITRATE_ENTRY_POINT'),
    attestor: addr(env, 'SBT_ATTESTOR_ACCOUNT'),
    attestorFactoryData: factoryData,
    paymaster: addr(env, 'SBT_MINT_PAYMASTER'),
    signerIndex: int(env, 'SBT_ATTESTOR_SIGNER_INDEX', 0, 0, 15),
    seedFile: req(env, 'SBT_ATTESTOR_MLDSA_SEED_FILE'),
    secpKeyFile: req(env, 'SBT_ATTESTOR_SECP_KEY_FILE'),
    bundlerUrl: checkRpcUrl(req(env, 'SBT_MINT_BUNDLER_URL'), 'SBT_MINT_BUNDLER_URL'),
    sponsorUrl: checkRpcUrl(req(env, 'SBT_MINT_SPONSOR_URL'), 'SBT_MINT_SPONSOR_URL'),
    maxMintsPerHour: int(env, 'SBT_MINT_MAX_PER_HOUR', undefined, 1, MAX_MINTS_PER_HOUR_CEILING),
    workerIntervalSec: int(env, 'SBT_MINT_WORKER_INTERVAL_SEC', 60, 10, 3600),
  };
}

/** The attestor account named by its factory calldata must be SBT_ATTESTOR_ACCOUNT. */
export function checkAttestorOrigin(factory: Address, implementation: Address, attestor: Address, factoryData: Hex): string | null {
  let cfg: PqConfigV2;
  let salt: Hex;
  try {
    const d = decodeFunctionData({ abi: FACTORY_ABI, data: factoryData });
    [cfg, salt] = d.args as unknown as [PqConfigV2, Hex];
  } catch {
    return 'SBT_ATTESTOR_FACTORY_DATA is not createAccount(cfg, userSalt) calldata';
  }
  return predictPqAccount(factory, implementation, cfg, salt) === getAddress(attestor)
    ? null
    : 'SBT_ATTESTOR_FACTORY_DATA does not create SBT_ATTESTOR_ACCOUNT';
}

export async function mountSbtMintFromEnv(
  provider: Provider,
  env: NodeJS.ProcessEnv,
  deps: { redis?: RedisLike } = {},
): Promise<AttestorMintService | undefined> {
  const service = await (async () => {
    const m = parseSbtMintEnv(env);
    if (!m) return undefined;
    const pq = parsePqAccountEnv(env);
    const db = env.DATABASE_URL?.trim();
    if (!pq || !db) throw new Error('needs the PQAccount env (CITRATE_PQ_ACCOUNT_*) and DATABASE_URL');
    if (!mldsaSupported()) throw new Error('this Node build has no ML-DSA-65 (needs Node >= 24.7)');
    const audit = getKycAuditLog();
    if (!audit) throw new Error('no KYC audit log (KYC_PROVIDER=inhouse boots it); refusing to mint unaudited');
    const origin = checkAttestorOrigin(pq.factory, pq.implementation, m.attestor, m.attestorFactoryData);
    if (origin) throw new Error(origin);

    const client = createCitratePublicClient(pq.rpcUrl);
    const problems = await verifyPqStackOnChain(client, pq);
    if (problems.length > 0) throw new Error(problems.join('; '));
    const chain = viemSbtChain(client, { sbt: m.sbt, entryPoint: m.entryPoint });
    const mode = await chain.membershipMode();
    if (mode !== MODE_ATTESTOR) throw new Error(`MemberSBTv2 is in mode ${mode}, not MODE_ATTESTOR (2); the attestor path stays off`);
    const key = loadFileAttestorBackend(m.seedFile, m.secpKeyFile);
    const keyProblems = checkAttestorAccount(await chain.attestorAccount(m.attestor), key, m.signerIndex);
    if (keyProblems.length > 0) throw new Error(keyProblems.join('; '));

    const { Pool } = await import('pg');
    const pool = new Pool(pgPoolOptions(db));
    const store = new PgMintStore(pool);
    await store.ensureSchema();
    const index = new DedupIndex(pool);
    await index.ensureSchema();
    const cases = await KycCaseStore.connect(db);
    const config: AttestorMintConfig = {
      chainId: pq.chainId,
      entryPoint: m.entryPoint,
      sbt: m.sbt,
      attestor: m.attestor,
      attestorFactoryData: m.attestorFactoryData,
      paymaster: m.paymaster,
      signerIndex: m.signerIndex,
      maxMintsPerHour: m.maxMintsPerHour,
    };
    const svc = new AttestorMintService({
      config,
      cases,
      dedup: {
        async caseBinding(caseId) {
          const personId = await index.personForCase(caseId);
          if (!personId) return null;
          const p = await index.getPerson(personId);
          return p ? { personId, status: p.status } : null;
        },
        sbtPersonTag: (personId) => index.sbtTagOf(personId),
      },
      accounts: await PgPqAccountBindingStore.connect(db),
      store,
      chain,
      transport: serviceOpTransport({
        bundlerUrl: m.bundlerUrl,
        sponsorUrl: m.sponsorUrl,
        entryPoint: m.entryPoint,
        chainId: pq.chainId,
        senderFactoryData: m.attestorFactoryData,
      }),
      key,
      audit,
    });
    let running = false;
    const timer = setInterval(() => {
      if (running) return; // never two overlapping worker passes in one process
      running = true;
      void svc
        .processDue()
        .catch(() => {
          // eslint-disable-next-line no-console
          console.error('[sbt-mint] worker step failed');
        })
        .finally(() => {
          running = false;
        });
    }, m.workerIntervalSec * 1000);
    timer.unref();
    return svc;
  })().catch((err: unknown) => {
    // eslint-disable-next-line no-console
    console.error(`[sbt-mint] disabled: ${err instanceof Error ? err.message : 'setup failed'}`);
    return undefined;
  });
  mountSbtMintRoutes(provider, { ...(service ? { service } : {}), limiter: createRateLimiter(deps.redis) });
  return service;
}

function respond(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}

