/**
 * HTTP surface + wiring of the starter claim (`starter-claim.ts`; owner decision D1, 2026-12-14):
 *
 *   GET  /faucet/starter  -> { state, amountWei, account?, userOpHash?, txHash?, reason?, period?, nextEligibleAt? }
 *        Where the caller stands. Sends nothing, records nothing. `period: "daily"` and, after a
 *        closed round, `nextEligibleAt` (ISO 8601, while still ahead) appear in daily mode only.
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
 * hybrid PQAccount its factory calldata creates, it has exactly one signer pair (the one in the
 * key files) and no guardian or recovery setting, its configuration on chain is still the one it
 * was created with, and its keys are not a signer of the attestor account. The boot runs in the
 * background and never delays the server (the 2026-12-13 lesson of the STARK attestor).
 * A refused boot (a config error or a check the chain does not pass) leaves the faucet off with
 * its reason logged; a boot that could not read the chain or the database is retried in the
 * background with backoff (1 s doubling to 60 s) until it passes (N-1, #115). /health shows the
 * state as `faucetStarter` (`starterFaucetHealth`).
 *
 *   FAUCET_STARTER=on                     explicit opt-in
 *   FAUCET_STARTER_ACCOUNT                the faucet's PQAccount (never the attestor's)
 *   FAUCET_STARTER_FACTORY_DATA           its createAccount(cfg, userSalt) calldata
 *   FAUCET_STARTER_SIGNER_INDEX           the service's signer slot (default 0; the boot accepts only 0, the one pair)
 *   FAUCET_STARTER_MLDSA_SEED_FILE, FAUCET_STARTER_SECP_KEY_FILE   key files (0400/0600), never env values
 *   FAUCET_STARTER_AMOUNT_WEI             required; what one claim pays (at most 1,000 SALT)
 *   FAUCET_STARTER_MAX_PER_DAY            required; claims per rolling 24 hours, 1..10000
 *   FAUCET_STARTER_PERIOD                 optional; "once" (default: one claim per verified person, ever) or
 *                                         "daily" (one claim per verified person per rolling 24 hours)
 *   FAUCET_STARTER_TOTAL_BUDGET_WEI       required; the most the faucet ever pays
 *   FAUCET_STARTER_PAUSED                 "true" pauses (read at boot)
 *   FAUCET_STARTER_PAUSE_FILE             optional path; while anything exists at it, claims are paused (no
 *                                         restart). Fails safe: a file or folder that cannot be read also
 *                                         pauses, and the boot refuses a path whose folder is not readable
 *   FAUCET_STARTER_WORKER_INTERVAL_SEC    10..3600 (default 60)
 *   shared with the membership paths: CITRATE_SBT_ADDRESS, CITRATE_ENTRY_POINT, SBT_MINT_PAYMASTER,
 *   SBT_MINT_BUNDLER_URL, SBT_MINT_SPONSOR_URL, CITRATE_PQ_ACCOUNT_* and DATABASE_URL.
 *
 * Data sources (Rule 7): the member's session (oidc-provider access token); Postgres (KYC cases,
 * the dedup index, PQAccount bindings, `faucet_starter_*`); the TOK1B chain through
 * CITRATE_PQ_ACCOUNT_RPC_URL (eth_getCode, eth_getBalance, eth_gasPrice, MemberSBTv2.balanceOf,
 * EntryPoint.getNonce, the faucet account's signer set); the bundler and the ERC-7677 sponsor.
 */
import { accessSync, constants as fsConstants, statSync } from 'node:fs';
import { dirname } from 'node:path';
import type { ServerResponse } from 'node:http';
import type Provider from 'oidc-provider';
import { bytesToHex, decodeFunctionData, getAddress, isAddressEqual, isHex, keccak256, type Address, type Hex } from 'viem';

import { AA_PERMIT_CLIENT_IDS, resolveCaller } from '../aa/aa-routes.js';
import { createRateLimiter, type RateLimiter } from '../auth/rate-limit.js';
import { getKycAuditLog } from '../kyc-audit-pg.js';
import { KycCaseStore } from '../kyc-cases-pg.js';
import { DedupIndex } from '../kyc-dedup.js';
import { FACTORY_ABI } from '../pq-account/account.js';
import { parsePqAccountEnv, verifyPqStackOnChain } from '../pq-account/routes.js';
import { PgPqAccountBindingStore } from '../pq-account/service.js';
import { MODE_HYBRID, localConfigHash, type PqConfigV2 } from '../pq-recovery/config-v2.js';
import { mldsaSupported } from '../pq-recovery/crypto.js';
import type { RedisLike } from '../redis.js';
import { createCitratePublicClient } from '../siwe.js';
import { loadFileAttestorBackend, type AttestorAccountView, type AttestorKeyBackend } from '../sbt/attestor-key.js';
import { checkRpcUrl, viemSbtChain } from '../sbt/chain.js';
import { checkAttestorOrigin, envAddress, envInt, envRequired } from '../sbt/routes.js';
import { networkFees, serviceOpTransport } from '../sbt/sponsored-op.js';
import { MAX_AMOUNT_WEI, MAX_CLAIMS_PER_DAY_CEILING, StarterClaimService, type StarterChain, type StarterClaimConfig, type StarterPeriod } from './starter-claim.js';
import { PgStarterClaimStore } from './starter-store-pg.js';
import { pgPoolOptions } from '../pg-schema.js';

type Ctx = Parameters<Parameters<Provider['use']>[0]>[0];
type Next = Parameters<Parameters<Provider['use']>[0]>[1];

export const STARTER_PATH = '/faucet/starter';
export const CLAIM_REQUESTS_PER_USER_PER_HOUR = 6;
export const STATUS_REQUESTS_PER_USER_PER_HOUR = 120;
export { CREATION_HEADER, withCreationProof } from '../sbt/sponsored-op.js';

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
  period: StarterPeriod;
  paused: boolean;
  pauseFile?: string;
  /** The attestor account, when one is configured: the faucet keys must not be a signer of it. */
  attestorAccount?: Address;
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
  const seedFile = envRequired(env, 'FAUCET_STARTER_MLDSA_SEED_FILE');
  const secpKeyFile = envRequired(env, 'FAUCET_STARTER_SECP_KEY_FILE');
  if (seedFile === secpKeyFile) throw new Error('FAUCET_STARTER_MLDSA_SEED_FILE and FAUCET_STARTER_SECP_KEY_FILE must be two different files');
  const attestorFiles = [env.SBT_ATTESTOR_MLDSA_SEED_FILE?.trim(), env.SBT_ATTESTOR_SECP_KEY_FILE?.trim()];
  if (attestorFiles.includes(seedFile) || attestorFiles.includes(secpKeyFile)) {
    throw new Error('the faucet key files must not be the attestor key files (separate keys)');
  }
  const amountWei = wei(env, 'FAUCET_STARTER_AMOUNT_WEI');
  if (amountWei > MAX_AMOUNT_WEI) throw new Error('FAUCET_STARTER_AMOUNT_WEI is above the 1,000 SALT ceiling');
  const totalBudgetWei = wei(env, 'FAUCET_STARTER_TOTAL_BUDGET_WEI');
  if (totalBudgetWei < amountWei) throw new Error('FAUCET_STARTER_TOTAL_BUDGET_WEI must cover at least one claim');
  const periodRaw = env.FAUCET_STARTER_PERIOD?.trim() || 'once';
  if (periodRaw !== 'once' && periodRaw !== 'daily') throw new Error('FAUCET_STARTER_PERIOD must be "once" or "daily"');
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
    seedFile,
    secpKeyFile,
    bundlerUrl: checkRpcUrl(envRequired(env, 'SBT_MINT_BUNDLER_URL'), 'SBT_MINT_BUNDLER_URL'),
    sponsorUrl: checkRpcUrl(envRequired(env, 'SBT_MINT_SPONSOR_URL'), 'SBT_MINT_SPONSOR_URL'),
    amountWei,
    maxPerDay: envInt(env, 'FAUCET_STARTER_MAX_PER_DAY', undefined, 1, MAX_CLAIMS_PER_DAY_CEILING),
    totalBudgetWei,
    period: periodRaw,
    paused: pausedRaw === 'true',
    ...(pauseFile ? { pauseFile } : {}),
    ...(attestor ? { attestorAccount: getAddress(attestor) } : {}),
    workerIntervalSec: envInt(env, 'FAUCET_STARTER_WORKER_INTERVAL_SEC', 60, 10, 3600),
  };
}

/** What the pause switch asks of the file system, and where it logs a change. */
export interface PauseIo {
  /** `fs.statSync`. */
  stat(path: string): { isDirectory(): boolean };
  /** Throws unless the folder can be listed and entered. */
  access(path: string): void;
  log(line: string): void;
}

const realPauseIo: PauseIo = {
  stat: (p) => statSync(p),
  access: (p) => accessSync(p, fsConstants.R_OK | fsConstants.X_OK),
  // eslint-disable-next-line no-console
  log: (l) => console.log(l),
};

/** Why the pause file pauses now, or null when its folder can be read and nothing is at its path. */
function pauseFileState(path: string, io: PauseIo): 'present' | 'unreadable' | null {
  const dir = dirname(path);
  try {
    if (!io.stat(dir).isDirectory()) return 'unreadable';
    io.access(dir);
  } catch {
    return 'unreadable';
  }
  try {
    io.stat(path);
    return 'present';
  } catch (e) {
    return (e as { code?: unknown } | null)?.code === 'ENOENT' ? null : 'unreadable';
  }
}

/**
 * The pause switch: the boot-time flag, or the pause file, read on every call. It fails safe:
 * claims run only while the file's folder can be read and nothing exists at the file's path.
 * Anything at the path pauses, whatever it is or holds; a file or a folder that cannot be read
 * pauses too. One line is logged each time the switch changes.
 */
export function pauseSwitch(e: Pick<StarterEnv, 'paused' | 'pauseFile'>, io: Partial<PauseIo> = {}): () => boolean {
  const use: PauseIo = { ...realPauseIo, ...io };
  let last: string | null = null;
  return () => {
    const why = e.paused ? 'flag' : e.pauseFile !== undefined ? pauseFileState(e.pauseFile, use) : null;
    if (why !== last) {
      if (why === null) use.log('[faucet-starter] pause switch: claims resumed');
      else if (why === 'unreadable') use.log('[faucet-starter] pause switch: claims paused (the pause file or its folder cannot be read)');
      else if (why === 'present') use.log('[faucet-starter] pause switch: claims paused (pause file present)');
      last = why;
    }
    return why !== null;
  };
}

/** Boot check: a configured pause file must sit in a folder the service can read. */
export function checkPauseFolder(pauseFile: string | undefined, io: Partial<PauseIo> = {}): void {
  if (pauseFile === undefined) return;
  const use: PauseIo = { ...realPauseIo, ...io };
  const dir = dirname(pauseFile);
  let ok = false;
  try {
    ok = use.stat(dir).isDirectory();
    use.access(dir);
  } catch {
    ok = false;
  }
  if (!ok) throw new Error('the folder of FAUCET_STARTER_PAUSE_FILE is not a readable folder in this container (mount it, or the pause file could never be seen)');
}

/**
 * Boot check of the faucet account. Returns every problem found; empty means the account is the
 * hybrid PQAccount its creation data describes, with exactly one signer pair (the one in the key
 * files), no guardian and no recovery setting, unchanged on chain since it was created, and with
 * keys that are not a signer of the attestor account.
 */
export function checkFaucetAccount(a: {
  /** The account's signer set, threshold and mode, read from the chain. */
  view: AttestorAccountView;
  /** `PQAccount.currentConfigHash()`, read from the chain. */
  currentConfigHash: Hex;
  /** FAUCET_STARTER_FACTORY_DATA. */
  factoryData: Hex;
  key: AttestorKeyBackend;
  signerIndex: number;
  /** The attestor account's signer set, when an attestor account is configured. */
  attestor?: AttestorAccountView;
}): string[] {
  const p: string[] = [];
  const slot = keccak256(bytesToHex(a.key.mldsaPublicKey)).toLowerCase();
  const { view } = a;
  if (view.mode !== MODE_HYBRID) p.push('the faucet account is not HYBRID');
  if (view.threshold !== 1) p.push('the faucet account threshold is not 1');
  if (view.signers.length !== 1 || view.signerCosigners.length !== 1) p.push('the faucet account must have exactly one signer pair');
  if (a.signerIndex !== 0) p.push('FAUCET_STARTER_SIGNER_INDEX must be 0 (the one signer pair)');
  if (view.signers[a.signerIndex]?.toLowerCase() !== slot) p.push('the ML-DSA-65 key file is not the account signer');
  const co = view.signerCosigners[a.signerIndex];
  if (!co || !isAddressEqual(co, a.key.cosigner)) p.push('the secp256k1 key file is not that signer\'s co-signer');

  let cfg: PqConfigV2 | undefined;
  try {
    cfg = (decodeFunctionData({ abi: FACTORY_ABI, data: a.factoryData }).args as unknown as [PqConfigV2, Hex])[0];
  } catch {
    p.push('FAUCET_STARTER_FACTORY_DATA is not createAccount(cfg, userSalt) calldata');
  }
  if (cfg) {
    if (cfg.signers.length !== 1 || cfg.signerCosigners.length !== 1 || Number(cfg.threshold) !== 1 || Number(cfg.mode) !== MODE_HYBRID) {
      p.push('the creation data must describe exactly one signer pair, threshold 1, HYBRID');
    }
    if (cfg.guardians.length !== 0 || cfg.guardianCosigners.length !== 0 || Number(cfg.guardianThreshold) !== 0 || Number(cfg.recoveryDelay) !== 0) {
      p.push('the creation data carries a guardian or recovery setting; the faucet account must have none');
    }
    const created = localConfigHash({
      ...cfg,
      threshold: Number(cfg.threshold),
      mode: Number(cfg.mode),
      guardianThreshold: Number(cfg.guardianThreshold),
      recoveryDelay: Number(cfg.recoveryDelay),
    });
    if (created.toLowerCase() !== a.currentConfigHash.toLowerCase()) {
      p.push('the account configuration on chain is not the one in the creation data (it was changed after creation)');
    }
  }
  if (a.attestor) {
    const shared =
      a.attestor.signers.some((s) => s.toLowerCase() === slot) || a.attestor.signerCosigners.some((c) => isAddressEqual(c, a.key.cosigner));
    if (shared) p.push('the faucet key files are also a signer of the attestor account (separate keys)');
  }
  return p;
}

const CURRENT_CONFIG_HASH_ABI = [
  { type: 'function', name: 'currentConfigHash', stateMutability: 'view', inputs: [], outputs: [{ type: 'bytes32' }] },
] as const;

/**
 * A boot refusal: a config error or a boot check the chain does not pass. The faucet stays off
 * (with this reason logged) until the operator fixes it and restarts. Any other boot failure
 * (an RPC or database error) is retried in the background (N-1, #115).
 */
export class StarterBootRefused extends Error {
  override name = 'StarterBootRefused';
}

/** Run a config step; whatever it throws is a refusal. */
function asRefusal<T>(step: () => T): T {
  try {
    return step();
  } catch (e) {
    if (e instanceof StarterBootRefused) throw e;
    throw new StarterBootRefused(e instanceof Error ? e.message : 'config refused');
  }
}

async function boot(m: StarterEnv, env: NodeJS.ProcessEnv): Promise<{ service: StarterClaimService; workerIntervalSec: number }> {
  // Config: everything here is local and deterministic, so a failure is a refusal.
  const { pq, db, audit } = asRefusal(() => {
    const pq = parsePqAccountEnv(env);
    const db = env.DATABASE_URL?.trim();
    if (!pq || !db) throw new Error('needs the PQAccount env (CITRATE_PQ_ACCOUNT_*) and DATABASE_URL');
    if (!mldsaSupported()) throw new Error('this Node build has no ML-DSA-65 (needs Node >= 24.7)');
    const audit = getKycAuditLog();
    if (!audit) throw new Error('no KYC audit log (KYC_PROVIDER=inhouse boots it); refusing to pay unaudited');
    checkPauseFolder(m.pauseFile);
    if (checkAttestorOrigin(pq.factory, pq.implementation, m.faucet, m.faucetFactoryData)) {
      throw new Error('FAUCET_STARTER_FACTORY_DATA is not the createAccount(cfg, userSalt) calldata of FAUCET_STARTER_ACCOUNT');
    }
    return { pq, db, audit };
  });
  // Chain checks: a check the chain does not pass is a refusal; a failed read is retried.

  const client = createCitratePublicClient(pq.rpcUrl);
  const problems = await verifyPqStackOnChain(client, pq);
  if (problems.length > 0) throw new StarterBootRefused(problems.join('; '));
  const sbtChain = viemSbtChain(client, { sbt: m.sbt, entryPoint: m.entryPoint });
  const code = (await client.getCode({ address: m.faucet })) ?? '0x';
  if (/^0x0*$/.test(code)) throw new StarterBootRefused('FAUCET_STARTER_ACCOUNT has no code (deploy the account first)');
  let key;
  try {
    key = loadFileAttestorBackend(m.seedFile, m.secpKeyFile);
  } catch {
    throw new StarterBootRefused('the faucet key files could not be loaded (FAUCET_STARTER_MLDSA_SEED_FILE, FAUCET_STARTER_SECP_KEY_FILE: 32 bytes each, mode 0400 or 0600, owned by the service user)');
  }
  // The attestor account is read whenever one is configured; a failed read fails the boot.
  const faucetProblems = checkFaucetAccount({
    view: await sbtChain.attestorAccount(m.faucet),
    currentConfigHash: await client.readContract({ address: m.faucet, abi: CURRENT_CONFIG_HASH_ABI, functionName: 'currentConfigHash' }),
    factoryData: m.faucetFactoryData,
    key,
    signerIndex: m.signerIndex,
    ...(m.attestorAccount ? { attestor: await sbtChain.attestorAccount(m.attestorAccount) } : {}),
  });
  if (faucetProblems.length > 0) throw new StarterBootRefused(`FAUCET_STARTER_ACCOUNT failed its boot check: ${faucetProblems.join('; ')}`);

  // Stores: one pool, closed again if a schema step fails (the boot is then retried).
  const { Pool } = await import('pg');
  const pool = new Pool(pgPoolOptions(db));
  const store = new PgStarterClaimStore(pool);
  const index = new DedupIndex(pool);
  const cases = new KycCaseStore(pool);
  const accounts = new PgPqAccountBindingStore(pool);
  try {
    await store.ensureSchema();
    await index.ensureSchema();
    await cases.ensureSchema();
    await accounts.ensureSchema();
  } catch (e) {
    await pool.end().catch(() => undefined);
    throw e;
  }
  const chain: StarterChain = {
    memberTokens: (a) => sbtChain.balanceOf(a),
    getCode: async (a) => ((await client.getCode({ address: a })) ?? '0x') as Hex,
    getBalance: (a) => client.getBalance({ address: a }),
    getNonce: (sender, k) => sbtChain.getNonce(sender, k),
    fees: () => networkFees(client),
  };
  const paused = pauseSwitch(m);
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
    period: m.period,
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
    accounts,
    store,
    chain,
    transport: serviceOpTransport({
      bundlerUrl: m.bundlerUrl,
      sponsorUrl: m.sponsorUrl,
      entryPoint: m.entryPoint,
      chainId: pq.chainId,
      senderFactoryData: m.faucetFactoryData,
    }),
    key,
    audit,
    paused,
  });
  // eslint-disable-next-line no-console
  console.log(
    `[faucet-starter] on: account ${getAddress(m.faucet)}, ${m.amountWei} wei per claim, ${m.period === 'daily' ? 'one claim per person per 24 h' : 'one claim per person'}, ${m.maxPerDay} per day, budget ${m.totalBudgetWei} wei` +
      (paused() ? ' (PAUSED)' : ''),
  );
  return { service, workerIntervalSec: m.workerIntervalSec };
}

/**
 * Mounts the routes and starts the boot in the background. Returns the holder and a promise that
 * settles when the boot has finished either way (tests await it; the server does not).
 */
/**
 * The starter faucet's state, shown on /health as `faucetStarter` (N-1, #115). Informational:
 * /health still answers 200.
 *   unconfigured  FAUCET_STARTER unset (not shown on /health);
 *   starting      the boot checks are running;
 *   retrying      a boot check could not be read (an RPC or database error): the routes answer
 *                 503 faucet_starting and the boot is retried with backoff until it passes;
 *   on            the faucet serves claims;
 *   off           refused (a config error or a boot check the chain does not pass): the reason is
 *                 in the log; fix it and restart.
 */
export interface StarterFaucetHealth {
  ready: boolean;
  state: 'unconfigured' | 'starting' | 'retrying' | 'on' | 'off';
  reason?: 'refused';
  /** Failed boot attempts so far (retrying, or on after a retry). */
  failures?: number;
}

let faucetHealth: StarterFaucetHealth = { ready: false, state: 'unconfigured' };

/** A snapshot for /health; never throws. */
export function starterFaucetHealth(): StarterFaucetHealth {
  return { ...faucetHealth };
}

const why = (err: unknown): string => (err instanceof Error ? err.message : 'setup failed');

export function mountStarterClaimFromEnv(
  provider: Provider,
  env: NodeJS.ProcessEnv,
  deps: { redis?: RedisLike; boot?: typeof boot; retry?: { baseMs: number; maxMs: number } } = {},
): { holder: StarterHolder; ready: Promise<void> } {
  const holder: StarterHolder = {};
  mountStarterClaimRoutes(provider, { holder, limiter: createRateLimiter(deps.redis) });
  let m: StarterEnv | null = null;
  try {
    m = parseStarterEnv(env);
  } catch (err) {
    faucetHealth = { ready: false, state: 'off', reason: 'refused' };
    // eslint-disable-next-line no-console
    console.error(`[faucet-starter] disabled: ${why(err)}`);
    return { holder, ready: Promise.resolve() };
  }
  if (!m) {
    faucetHealth = { ready: false, state: 'unconfigured' };
    return { holder, ready: Promise.resolve() };
  }
  holder.starting = true;
  faucetHealth = { ready: false, state: 'starting' };
  const parsed = m;
  const run = deps.boot ?? boot;
  const baseMs = deps.retry?.baseMs ?? 1_000;
  const maxMs = deps.retry?.maxMs ?? 60_000;
  let failures = 0;

  const start = (service: StarterClaimService, workerIntervalSec: number): void => {
    holder.service = service;
    faucetHealth = { ready: true, state: 'on', ...(failures > 0 ? { failures } : {}) };
    if (failures > 0) {
      // eslint-disable-next-line no-console
      console.log(`[faucet-starter] boot checks passed after ${failures} failed attempt(s)`);
    }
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
  };

  const ready = new Promise<void>((resolve) => {
    const attempt = (): void => {
      run(parsed, env)
        .then(({ service, workerIntervalSec }) => {
          start(service, workerIntervalSec);
          holder.starting = false;
          resolve();
        })
        .catch((err: unknown) => {
          if (err instanceof StarterBootRefused) {
            faucetHealth = { ready: false, state: 'off', reason: 'refused' };
            holder.starting = false;
            // eslint-disable-next-line no-console
            console.error(`[faucet-starter] disabled: ${why(err)}`);
            resolve();
            return;
          }
          failures += 1;
          faucetHealth = { ready: false, state: 'retrying', failures };
          const delay = Math.min(maxMs, baseMs * 2 ** Math.min(30, failures - 1));
          // eslint-disable-next-line no-console
          console.error(`[faucet-starter] boot checks could not complete (attempt ${failures}): ${why(err)}; retrying in ${Math.round(delay / 1000)} s`);
          const t = setTimeout(attempt, delay);
          t.unref?.();
        });
    };
    attempt();
  });
  return { holder, ready };
}

function respond(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}
