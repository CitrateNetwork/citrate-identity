/**
 * HTTP surface + wiring of the starter claim (`starter-claim.ts`; owner decision D1, 2026-12-14):
 *
 *   GET  /faucet/starter  -> { state, amountWei, account?, userOpHash?, txHash?, reason? }
 *        Where the caller stands. Sends nothing, records nothing.
 *   POST /faucet/starter  -> the same view after recording the claim (idempotent) and one step.
 *        No body: the caller names neither a recipient nor an amount.
 *
 *   Bearer access token of a first-party wallet client (AA_PERMIT_CLIENT_IDS), as /sbt/membership.
 *   Both answer 200 with a `state` for every member-side case (eligible, not_verified,
 *   no_account, account_not_active, not_member, pending, sent, refused, paused, empty), so the
 *   app never infers a state from a status code.
 *   Errors: 401 unauthorized; 403 client_not_permitted; 429 too_many_requests; 503
 *   faucet_unconfigured | faucet_starting; 502 chain_or_store_unavailable.
 *
 * Mounted unconditionally; every call answers 503 unless FAUCET_STARTER=on, every input below is
 * set (none has a default amount or cap), and the chain agrees at boot: the faucet account is the
 * 1-of-1 hybrid PQAccount its factory calldata creates and the key files sign for. The boot runs
 * in the background and never delays the server (the 2026-12-13 lesson of the STARK attestor).
 *
 *   FAUCET_STARTER=on                     explicit opt-in
 *   FAUCET_STARTER_ACCOUNT                the faucet's PQAccount (never the attestor's)
 *   FAUCET_STARTER_FACTORY_DATA           its createAccount(cfg, userSalt) calldata
 *   FAUCET_STARTER_SIGNER_INDEX           the service's signer slot (default 0)
 *   FAUCET_STARTER_MLDSA_SEED_FILE, FAUCET_STARTER_SECP_KEY_FILE   key files (0400/0600), never env values
 *   FAUCET_STARTER_AMOUNT_WEI             required; what one claim pays (at most 1,000 SALT)
 *   FAUCET_STARTER_MAX_PER_DAY            required; claims per rolling 24 hours, 1..10000
 *   FAUCET_STARTER_TOTAL_BUDGET_WEI       required; the most the faucet ever pays
 *   FAUCET_STARTER_PAUSED                 "true" pauses (read at boot)
 *   FAUCET_STARTER_PAUSE_FILE             optional path; while the file exists, claims are paused (no restart)
 *   FAUCET_STARTER_WORKER_INTERVAL_SEC    10..3600 (default 60)
 *   shared with the membership paths: CITRATE_SBT_ADDRESS, CITRATE_ENTRY_POINT, SBT_MINT_PAYMASTER,
 *   SBT_MINT_BUNDLER_URL, SBT_MINT_SPONSOR_URL, CITRATE_PQ_ACCOUNT_* and DATABASE_URL.
 *
 * Data sources (Rule 7): the member's session (oidc-provider access token); Postgres (KYC cases,
 * the dedup index, PQAccount bindings, `faucet_starter_*`); the TOK1B chain through
 * CITRATE_PQ_ACCOUNT_RPC_URL (eth_getCode, eth_getBalance, eth_gasPrice, MemberSBTv2.balanceOf,
 * EntryPoint.getNonce, the faucet account's signer set); the bundler and the ERC-7677 sponsor.
 */
import { existsSync } from 'node:fs';
import type { ServerResponse } from 'node:http';
import type Provider from 'oidc-provider';
import { getAddress, isHex, type Address, type Hex } from 'viem';

import { AA_PERMIT_CLIENT_IDS, resolveCaller } from '../aa/aa-routes.js';
import { createRateLimiter, type RateLimiter } from '../auth/rate-limit.js';
import { getKycAuditLog } from '../kyc-audit-pg.js';
import { KycCaseStore } from '../kyc-cases-pg.js';
import { DedupIndex } from '../kyc-dedup.js';
import { parsePqAccountEnv, verifyPqStackOnChain } from '../pq-account/routes.js';
import { PgPqAccountBindingStore } from '../pq-account/service.js';
import { mldsaSupported } from '../pq-recovery/crypto.js';
import type { RedisLike } from '../redis.js';
import { createCitratePublicClient } from '../siwe.js';
import { checkAttestorAccount, loadFileAttestorBackend } from '../sbt/attestor-key.js';
import { checkRpcUrl, jsonRpc, rpcUserOpTransport, viemSbtChain } from '../sbt/chain.js';
import { checkAttestorOrigin, envAddress, envInt, envRequired } from '../sbt/routes.js';
import { MAX_AMOUNT_WEI, MAX_CLAIMS_PER_DAY_CEILING, StarterClaimService, type StarterChain, type StarterClaimConfig } from './starter-claim.js';
import { PgStarterClaimStore } from './starter-store-pg.js';

type Ctx = Parameters<Parameters<Provider['use']>[0]>[0];
type Next = Parameters<Parameters<Provider['use']>[0]>[1];

export const STARTER_PATH = '/faucet/starter';
export const CLAIM_REQUESTS_PER_USER_PER_HOUR = 6;
export const STATUS_REQUESTS_PER_USER_PER_HOUR = 120;
/** The gate's header carrying a deployed account's creation proof (citrate-bundler gate). */
export const CREATION_HEADER = 'x-citrate-pq-account-creation';

export type CallerResolver = (provider: Provider, ctx: Ctx) => Promise<{ accountId: string; clientId: string } | null>;

/** The service once its boot checks passed; `starting` while they run. */
export interface StarterHolder {
  service?: Pick<StarterClaimService, 'status' | 'request'>;
  starting?: boolean;
}

export function mountStarterClaimRoutes(
  provider: Provider,
  opts: { holder: StarterHolder; resolve?: CallerResolver; limiter?: RateLimiter },
): void {
  const resolve = opts.resolve ?? resolveCaller;
  const limiter = opts.limiter ?? createRateLimiter();
  provider.use(async (ctx: Ctx, next: Next) => {
    if (ctx.path !== STARTER_PATH || (ctx.method !== 'GET' && ctx.method !== 'POST')) return next();
    const svc = opts.holder.service;
    if (!svc) return respond(ctx.res, 503, { error: opts.holder.starting ? 'faucet_starting' : 'faucet_unconfigured' });
    const caller = await resolve(provider, ctx);
    if (!caller) return respond(ctx.res, 401, { error: 'unauthorized', reason: 'access token required' });
    if (!AA_PERMIT_CLIENT_IDS.has(caller.clientId)) return respond(ctx.res, 403, { error: 'client_not_permitted' });
    try {
      const post = ctx.method === 'POST';
      const allowed = post
        ? await limiter.hit(`faucet-starter:${caller.accountId}`, CLAIM_REQUESTS_PER_USER_PER_HOUR, 60 * 60 * 1000)
        : await limiter.hit(`faucet-starter-status:${caller.accountId}`, STATUS_REQUESTS_PER_USER_PER_HOUR, 60 * 60 * 1000);
      if (!allowed) return respond(ctx.res, 429, { error: 'too_many_requests' });
      return respond(ctx.res, 200, post ? await svc.request(caller.accountId) : await svc.status(caller.accountId));
    } catch {
      // eslint-disable-next-line no-console
      console.error('[faucet-starter] request failed');
      return respond(ctx.res, 502, { error: 'chain_or_store_unavailable' });
    }
  });
}

export interface StarterEnv {
  sbt: Address;
  entryPoint: Address;
  faucet: Address;
  faucetFactoryData: Hex;
  paymaster: Address;
  signerIndex: number;
  seedFile: string;
  secpKeyFile: string;
  bundlerUrl: string;
  sponsorUrl: string;
  amountWei: bigint;
  maxPerDay: number;
  totalBudgetWei: bigint;
  paused: boolean;
  pauseFile?: string;
  workerIntervalSec: number;
}

function wei(env: NodeJS.ProcessEnv, k: string): bigint {
  const raw = env[k]?.trim();
  if (!raw) throw new Error(`${k} is required (no default)`);
  if (!/^[1-9][0-9]{0,38}$/.test(raw)) throw new Error(`${k} must be a positive decimal amount in wei`);
  return BigInt(raw);
}

/** Null when starter claims are not enabled; throws when they are enabled but malformed. */
export function parseStarterEnv(env: NodeJS.ProcessEnv): StarterEnv | null {
  const on = env.FAUCET_STARTER?.trim();
  if (!on) return null;
  if (on !== 'on') throw new Error('FAUCET_STARTER must be "on" or unset');
  for (const raw of ['FAUCET_STARTER_MLDSA_SEED', 'FAUCET_STARTER_SECP_KEY', 'FAUCET_STARTER_PRIVATE_KEY']) {
    if (env[raw] !== undefined) throw new Error(`${raw} is set; faucet keys are taken from files only`);
  }
  const factoryData = envRequired(env, 'FAUCET_STARTER_FACTORY_DATA');
  if (!isHex(factoryData)) throw new Error('FAUCET_STARTER_FACTORY_DATA must be hex');
  const faucet = envAddress(env, 'FAUCET_STARTER_ACCOUNT');
  const attestor = env.SBT_ATTESTOR_ACCOUNT?.trim();
  if (attestor && attestor.toLowerCase() === faucet.toLowerCase()) {
    throw new Error('FAUCET_STARTER_ACCOUNT must not be the attestor account (separate keys, separate balance)');
  }
  const amountWei = wei(env, 'FAUCET_STARTER_AMOUNT_WEI');
  if (amountWei > MAX_AMOUNT_WEI) throw new Error('FAUCET_STARTER_AMOUNT_WEI is above the 1,000 SALT ceiling');
  const totalBudgetWei = wei(env, 'FAUCET_STARTER_TOTAL_BUDGET_WEI');
  if (totalBudgetWei < amountWei) throw new Error('FAUCET_STARTER_TOTAL_BUDGET_WEI must cover at least one claim');
  const pausedRaw = env.FAUCET_STARTER_PAUSED?.trim();
  if (pausedRaw !== undefined && pausedRaw !== '' && pausedRaw !== 'true' && pausedRaw !== 'false') {
    throw new Error('FAUCET_STARTER_PAUSED must be "true" or "false"');
  }
  const pauseFile = env.FAUCET_STARTER_PAUSE_FILE?.trim();
  if (pauseFile !== undefined && pauseFile !== '' && !pauseFile.startsWith('/')) {
    throw new Error('FAUCET_STARTER_PAUSE_FILE must be an absolute path');
  }
  return {
    sbt: envAddress(env, 'CITRATE_SBT_ADDRESS'),
    entryPoint: envAddress(env, 'CITRATE_ENTRY_POINT'),
    faucet,
    faucetFactoryData: factoryData,
    paymaster: envAddress(env, 'SBT_MINT_PAYMASTER'),
    signerIndex: envInt(env, 'FAUCET_STARTER_SIGNER_INDEX', 0, 0, 15),
    seedFile: envRequired(env, 'FAUCET_STARTER_MLDSA_SEED_FILE'),
    secpKeyFile: envRequired(env, 'FAUCET_STARTER_SECP_KEY_FILE'),
    bundlerUrl: checkRpcUrl(envRequired(env, 'SBT_MINT_BUNDLER_URL'), 'SBT_MINT_BUNDLER_URL'),
    sponsorUrl: checkRpcUrl(envRequired(env, 'SBT_MINT_SPONSOR_URL'), 'SBT_MINT_SPONSOR_URL'),
    amountWei,
    maxPerDay: envInt(env, 'FAUCET_STARTER_MAX_PER_DAY', undefined, 1, MAX_CLAIMS_PER_DAY_CEILING),
    totalBudgetWei,
    paused: pausedRaw === 'true',
    ...(pauseFile ? { pauseFile } : {}),
    workerIntervalSec: envInt(env, 'FAUCET_STARTER_WORKER_INTERVAL_SEC', 60, 10, 3600),
  };
}

/** The pause switch: the boot-time flag, or the pause file existing now. */
export function pauseSwitch(e: Pick<StarterEnv, 'paused' | 'pauseFile'>, exists: (path: string) => boolean = existsSync): () => boolean {
  return () => e.paused || (e.pauseFile !== undefined && exists(e.pauseFile));
}

/** A fetch that adds the faucet account's creation proof for the bundler gate. */
export function withCreationProof(factoryData: Hex, base: typeof fetch = fetch): typeof fetch {
  return ((input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) =>
    base(input, { ...init, headers: { ...(init?.headers as Record<string, string> | undefined), [CREATION_HEADER]: factoryData } })) as typeof fetch;
}

async function boot(m: StarterEnv, env: NodeJS.ProcessEnv): Promise<{ service: StarterClaimService; workerIntervalSec: number }> {
  const pq = parsePqAccountEnv(env);
  const db = env.DATABASE_URL?.trim();
  if (!pq || !db) throw new Error('needs the PQAccount env (CITRATE_PQ_ACCOUNT_*) and DATABASE_URL');
  if (!mldsaSupported()) throw new Error('this Node build has no ML-DSA-65 (needs Node >= 24.7)');
  const audit = getKycAuditLog();
  if (!audit) throw new Error('no KYC audit log (KYC_PROVIDER=inhouse boots it); refusing to pay unaudited');
  if (checkAttestorOrigin(pq.factory, pq.implementation, m.faucet, m.faucetFactoryData)) {
    throw new Error('FAUCET_STARTER_FACTORY_DATA is not the createAccount(cfg, userSalt) calldata of FAUCET_STARTER_ACCOUNT');
  }

  const client = createCitratePublicClient(pq.rpcUrl);
  const problems = await verifyPqStackOnChain(client, pq);
  if (problems.length > 0) throw new Error(problems.join('; '));
  const sbtChain = viemSbtChain(client, { sbt: m.sbt, entryPoint: m.entryPoint });
  const code = (await client.getCode({ address: m.faucet })) ?? '0x';
  if (/^0x0*$/.test(code)) throw new Error('FAUCET_STARTER_ACCOUNT has no code (deploy the account first)');
  let key;
  try {
    key = loadFileAttestorBackend(m.seedFile, m.secpKeyFile);
  } catch {
    throw new Error('the faucet key files could not be loaded (FAUCET_STARTER_MLDSA_SEED_FILE, FAUCET_STARTER_SECP_KEY_FILE: 32 bytes each, mode 0400 or 0600, owned by the service user)');
  }
  if (checkAttestorAccount(await sbtChain.attestorAccount(m.faucet), key, m.signerIndex).length > 0) {
    throw new Error('FAUCET_STARTER_ACCOUNT is not a 1-of-1 hybrid account of the faucet key files at FAUCET_STARTER_SIGNER_INDEX');
  }

  const { Pool } = await import('pg');
  const pool = new Pool({ connectionString: db });
  const store = new PgStarterClaimStore(pool);
  await store.ensureSchema();
  const index = new DedupIndex(pool);
  await index.ensureSchema();
  const cases = await KycCaseStore.connect(db);
  const chain: StarterChain = {
    memberTokens: (a) => sbtChain.balanceOf(a),
    getCode: async (a) => ((await client.getCode({ address: a })) ?? '0x') as Hex,
    getBalance: (a) => client.getBalance({ address: a }),
    getNonce: (sender, k) => sbtChain.getNonce(sender, k),
    async fees() {
      // The network's gas price for both fields, as the member app does (citrate-core pq_member_account).
      const p = await client.getGasPrice();
      return { maxFeePerGas: p, maxPriorityFeePerGas: p };
    },
  };
  const config: StarterClaimConfig = {
    chainId: pq.chainId,
    entryPoint: m.entryPoint,
    faucet: m.faucet,
    faucetFactoryData: m.faucetFactoryData,
    paymaster: m.paymaster,
    signerIndex: m.signerIndex,
    amountWei: m.amountWei,
    maxPerDay: m.maxPerDay,
    totalBudgetWei: m.totalBudgetWei,
  };
  const service = new StarterClaimService({
    config,
    cases,
    dedup: {
      async caseBinding(caseId) {
        const personId = await index.personForCase(caseId);
        if (!personId) return null;
        const p = await index.getPerson(personId);
        return p ? { personId, status: p.status } : null;
      },
    },
    accounts: await PgPqAccountBindingStore.connect(db),
    store,
    chain,
    transport: rpcUserOpTransport({
      bundler: jsonRpc(m.bundlerUrl, { fetchImpl: withCreationProof(m.faucetFactoryData) }),
      sponsor: jsonRpc(m.sponsorUrl),
      entryPoint: m.entryPoint,
      chainId: pq.chainId,
    }),
    key,
    audit,
    paused: pauseSwitch(m),
  });
  // eslint-disable-next-line no-console
  console.log(
    `[faucet-starter] on: account ${getAddress(m.faucet)}, ${m.amountWei} wei per claim, ${m.maxPerDay} per day, budget ${m.totalBudgetWei} wei` +
      (pauseSwitch(m)() ? ' (PAUSED)' : ''),
  );
  return { service, workerIntervalSec: m.workerIntervalSec };
}

/**
 * Mounts the routes and starts the boot in the background. Returns the holder and a promise that
 * settles when the boot has finished either way (tests await it; the server does not).
 */
export function mountStarterClaimFromEnv(
  provider: Provider,
  env: NodeJS.ProcessEnv,
  deps: { redis?: RedisLike; boot?: typeof boot } = {},
): { holder: StarterHolder; ready: Promise<void> } {
  const holder: StarterHolder = {};
  mountStarterClaimRoutes(provider, { holder, limiter: createRateLimiter(deps.redis) });
  let m: StarterEnv | null = null;
  try {
    m = parseStarterEnv(env);
  } catch (err) {
    // eslint-disable-next-line no-console
    console.error(`[faucet-starter] disabled: ${err instanceof Error ? err.message : 'setup failed'}`);
  }
  if (!m) return { holder, ready: Promise.resolve() };
  holder.starting = true;
  const parsed = m;
  const ready = (deps.boot ?? boot)(parsed, env)
    .then(({ service, workerIntervalSec }) => {
      holder.service = service;
      let running = false;
      const timer = setInterval(() => {
        if (running) return; // never two overlapping worker passes in one process
        running = true;
        void service
          .processDue()
          .catch(() => {
            // eslint-disable-next-line no-console
            console.error('[faucet-starter] worker step failed');
          })
          .finally(() => {
            running = false;
          });
      }, workerIntervalSec * 1000);
      timer.unref();
    })
    .catch((err: unknown) => {
      // eslint-disable-next-line no-console
      console.error(`[faucet-starter] disabled: ${err instanceof Error ? err.message : 'setup failed'}`);
    })
    .finally(() => {
      holder.starting = false;
    });
  return { holder, ready };
}

function respond(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}
