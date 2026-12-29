/**
 * HTTP surface + wiring of STARK-mode membership (owner round 8 item 5; `stark-membership.ts`):
 *
 *   POST /membership/stark/commitment  body {"commitment": "0x<96 hex>", "replace"?: true}
 *        -> { status, commitment, attestor, scope, kycStatus, kycExpiresAt?, leafIndex?, root?, siblings?, pathIndex? }
 *   GET  /membership/stark/commitment  -> the caller's commitment and its path (404 when none).
 *        kycStatus != 'verified' (e.g. 'kyc_expired'): the leaf stays, the path is withheld and the
 *        app should ask the member to re-verify (owner decision 2026-12-09).
 *
 *   Bearer access token of a first-party wallet client (AA_PERMIT_CLIENT_IDS), as /sbt/membership.
 *   Errors: 400 invalid_commitment | invalid_request; 403 kyc_not_verified | kyc_expired |
 *   not_adult | no_person | person_revoked; 409 commitment_in_use | commitment_already_registered |
 *   person_has_other_account; 413 body_too_large (over 4 KiB); 429 too_many_requests | rotate_too_soon; 503
 *   stark_attestor_starting | stark_attestor_unconfigured | attestor_halted; 502 chain_or_store_unavailable.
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
 *   STARK_ATTESTOR_SYNC_MAX_SEC             longest background boot (chain checks + registry history),
 *                                           60..86400 (default 1800); past it the attestor is disabled
 *   ATTESTOR_ALERT_EMAIL                    operator alert mail (falls back to AUTH_ALERT_EMAIL);
 *                                           states on /health as `starkAttestor` (`stark-health.ts`)
 *   shared with the fallback mint (same attestor account, keys and sponsor):
 *   CITRATE_SBT_ADDRESS, CITRATE_ENTRY_POINT, SBT_ATTESTOR_ACCOUNT, SBT_ATTESTOR_FACTORY_DATA,
 *   SBT_ATTESTOR_SIGNER_INDEX, SBT_MINT_PAYMASTER, SBT_ATTESTOR_MLDSA_SEED_FILE,
 *   SBT_ATTESTOR_SECP_KEY_FILE, SBT_MINT_BUNDLER_URL, SBT_MINT_SPONSOR_URL,
 *   CITRATE_PQ_ACCOUNT_* and DATABASE_URL.
 * The registry address is read from MemberSBTv2.registry(), never configured.
 *
 * The boot never blocks the server (identity live 2026-12-13: an awaited 131-page history read
 * kept the server from listening and OIDC answered 503). It runs in the background; until it
 * finishes these two routes answer 503 stark_attestor_starting, and everything else is served.
 */
import type { ServerResponse } from 'node:http';
import type Provider from 'oidc-provider';
import { getAddress, isHex, type Address, type Hex } from 'viem';

import { AA_PERMIT_CLIENT_IDS, BodyTooLargeError, readJsonBody, resolveCaller } from '../aa/aa-routes.js';
import { createRateLimiter, type RateLimiter } from '../auth/rate-limit.js';
import { getKycAuditLog } from '../kyc-audit-pg.js';
import { KycCaseStore } from '../kyc-cases-pg.js';
import { DedupIndex } from '../kyc-dedup.js';
import { parsePqAccountEnv, verifyPqStackOnChain } from '../pq-account/routes.js';
import { mldsaSupported } from '../pq-recovery/crypto.js';
import type { RedisLike } from '../redis.js';
import { createCitratePublicClient } from '../siwe.js';
import { checkAttestorAccount, loadFileAttestorBackend } from '../sbt/attestor-key.js';
import { MODE_STARK, SBT_READ_ABI, checkRpcUrl, viemSbtChain } from '../sbt/chain.js';
import { checkAttestorOrigin, envAddress, envInt, envRequired } from '../sbt/routes.js';
import { MAX_OP_GAS, OpOverGasCap, serviceOpTransport } from '../sbt/sponsored-op.js';
import { sendAttestorOp } from '../sbt/attestor-op.js';
import { paidMembershipFromEnv } from '../sbt/paid-membership.js';
import { AttestorClient, AttestorHalted, type AttestorOutbox } from './attestor-client.js';
import { PgAttestorOutbox } from './outbox-pg.js';
import { SCOPE_KYC_INDIVIDUAL } from './registry-port.js';
import { probeCallFromAttestor, userOpAttestorRegistry } from './registry-userop.js';
import { starkAttestorMonitor, type StarkAttestorMonitor } from './stark-health.js';
import { PgStarkCommitmentStore } from './stark-commitment-store.js';
import { StarkMembershipService, StarkRefused } from './stark-membership.js';
import { RELAY_REQUESTS_PER_USER_PER_HOUR, RelayRefused, STARK_RELAY_BODY_MAX_BYTES, STARK_RELAY_PATH, StarkRelayService } from './stark-relay.js';
import { pgPoolOptions } from '../pg-schema.js';

type Ctx = Parameters<Parameters<Provider['use']>[0]>[0];
type Next = Parameters<Parameters<Provider['use']>[0]>[1];

export const STARK_COMMITMENT_PATH = '/membership/stark/commitment';
export const REGISTER_REQUESTS_PER_USER_PER_HOUR = 6;
/** The body is {"commitment": 98 chars, "replace": bool}, about 120 bytes; anything past 4 KiB is refused unread. */
export const STARK_BODY_MAX_BYTES = 4096;
export const STATUS_REQUESTS_PER_USER_PER_HOUR = 120;
/** A decided revocation still unpublished after this long is reported (INV-W1 alert). */
export const REVOCATION_ALERT_MS = 60 * 60 * 1000;

export type CallerResolver = (provider: Provider, ctx: Ctx) => Promise<{ accountId: string; clientId: string } | null>;

export function mountStarkMembershipRoutes(
  provider: Provider,
  opts: {
    service?: StarkMembershipService;
    /** The background boot's state: `service` once it is up, `starting` while it runs. */
    boot?: StarkBootState;
    resolve?: CallerResolver;
    limiter?: RateLimiter;
    monitor?: StarkAttestorMonitor;
  },
): void {
  const monitor = opts.monitor ?? starkAttestorMonitor;
  const resolve = opts.resolve ?? resolveCaller;
  const limiter = opts.limiter ?? createRateLimiter();
  provider.use(async (ctx: Ctx, next: Next) => {
    if (ctx.path !== STARK_COMMITMENT_PATH || (ctx.method !== 'GET' && ctx.method !== 'POST')) return next();
    const svc = opts.service ?? opts.boot?.service;
    if (!svc) return respond(ctx.res, 503, { error: opts.boot?.starting ? 'stark_attestor_starting' : 'stark_attestor_unconfigured' });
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
      const body = await readJsonBody(ctx, { maxBytes: STARK_BODY_MAX_BYTES });
      if (!body || typeof body.commitment !== 'string' || (body.replace !== undefined && typeof body.replace !== 'boolean')) {
        return respond(ctx.res, 400, { error: 'invalid_request', reason: 'body {"commitment": "0x<96 hex>", "replace"?: boolean}' });
      }
      return respond(ctx.res, 200, await svc.register(caller.accountId, body.commitment, body.replace === true));
    } catch (e) {
      if (e instanceof StarkRefused) return respond(ctx.res, e.status, { error: e.code });
      if (e instanceof BodyTooLargeError) {
        ctx.res.setHeader('connection', 'close');
        return respond(ctx.res, 413, { error: 'body_too_large', maxBytes: e.maxBytes });
      }
      if (e instanceof AttestorHalted) {
        await monitor.halted(e.reason); // alerts once on the transition; the runbook says restart
        return respond(ctx.res, 503, { error: 'attestor_halted' });
      }
      // eslint-disable-next-line no-console
      console.error('[stark-attestor] request failed');
      return respond(ctx.res, 502, { error: 'chain_or_store_unavailable' });
    }
  });
}

/**
 * POST /membership/stark/relay (MEMBER-TOKEN-064, `stark-relay.ts`): identity's attestor account
 * sends the member's device-made MemberSBTv2 mint or re-proof. Same auth as the commitment route.
 */
export function mountStarkRelayRoute(
  provider: Provider,
  opts: { relay?: StarkRelayService; boot?: StarkBootState; resolve?: CallerResolver; limiter?: RateLimiter },
): void {
  const resolve = opts.resolve ?? resolveCaller;
  const limiter = opts.limiter ?? createRateLimiter();
  provider.use(async (ctx: Ctx, next: Next) => {
    if (ctx.path !== STARK_RELAY_PATH) return next();
    if (ctx.method !== 'POST') return respond(ctx.res, 405, { error: 'method_not_allowed' });
    const relay = opts.relay ?? opts.boot?.relay;
    if (!relay) return respond(ctx.res, 503, { error: opts.boot?.starting ? 'stark_attestor_starting' : 'stark_attestor_unconfigured' });
    const caller = await resolve(provider, ctx);
    if (!caller) return respond(ctx.res, 401, { error: 'unauthorized', reason: 'access token required' });
    if (!AA_PERMIT_CLIENT_IDS.has(caller.clientId)) return respond(ctx.res, 403, { error: 'client_not_permitted' });
    try {
      if (!(await limiter.hit(`stark-relay:${caller.accountId}`, RELAY_REQUESTS_PER_USER_PER_HOUR, 60 * 60 * 1000))) {
        return respond(ctx.res, 429, { error: 'too_many_requests' });
      }
      const body = await readJsonBody(ctx, { maxBytes: STARK_RELAY_BODY_MAX_BYTES });
      if (!body || typeof body.kind !== 'string' || typeof body.calldata !== 'string') {
        return respond(ctx.res, 400, { error: 'invalid_request', reason: 'body {"kind": "mint" | "reprove", "calldata": "0x..."}' });
      }
      return respond(ctx.res, 200, await relay.relay(caller.accountId, body.kind, body.calldata));
    } catch (e) {
      if (e instanceof RelayRefused) return respond(ctx.res, e.status, { error: e.code });
      // A proof whose operation cannot fit the sponsor's per-op cap: nothing was signed or sent.
      if (e instanceof OpOverGasCap) return respond(ctx.res, 422, { error: 'over_gas_cap' });
      if (e instanceof BodyTooLargeError) {
        ctx.res.setHeader('connection', 'close');
        return respond(ctx.res, 413, { error: 'body_too_large', maxBytes: e.maxBytes });
      }
      // eslint-disable-next-line no-console
      console.error('[stark-relay] request failed');
      return respond(ctx.res, 502, { error: 'chain_or_bundler_unavailable' });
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
  syncMaxSec: number;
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
    syncMaxSec: envInt(env, 'STARK_ATTESTOR_SYNC_MAX_SEC', 1800, 60, 86_400),
  };
}

/**
 * One worker pass, with its health: posts what is due, then records the outcome on `monitor`
 * (which alerts on state changes). Never throws.
 */
export async function runStarkTick(
  svc: Pick<StarkMembershipService, 'tick'>,
  outbox: Pick<AttestorOutbox, 'pending'>,
  monitor: StarkAttestorMonitor,
): Promise<void> {
  try {
    const r = await svc.tick();
    const p = await outbox.pending(SCOPE_KYC_INDIVIDUAL);
    const counts = { pendingAdds: p.adds.length, pendingRevokes: p.revokes.length };
    if (r?.gaveUp && r.lastUnknown?.code) {
      // A cause a retry cannot fix (G-19: the node refuses eth_call from the attestor account).
      await monitor.blocked(r.lastUnknown.code, counts);
    } else if (r?.gaveUp) {
      await monitor.degraded(`root_post_failed: ${(r.lastUnknown?.cause ?? 'unknown').slice(0, 160)}`, counts);
    } else if (r?.paused) {
      await monitor.degraded('registry_paused', counts);
    } else {
      await monitor.ok({ ...counts, posted: (r?.landed.length ?? 0) > 0 });
    }
  } catch (e) {
    if (e instanceof AttestorHalted) await monitor.halted(e.reason);
    else await monitor.degraded(`worker_error: ${e instanceof Error ? e.name : 'unknown'}`);
  }
}

/** The background boot's state, read by the routes on every request. */
export interface StarkBootState {
  starting: boolean;
  /** True when the env turns the STARK attestor on (whether or not its boot succeeded). */
  enabled?: boolean;
  service?: StarkMembershipService;
  /** The member mint / re-proof relay (MEMBER-TOKEN-064), set by the boot with the service. */
  relay?: StarkRelayService;
}

/** What the background boot is given: the cap's abort signal and a history progress sink. */
export interface StarkBootContext {
  monitor: StarkAttestorMonitor;
  signal: AbortSignal;
  onHistoryProgress: (read: bigint, head: bigint) => void;
  /** Receives the relay once the boot has built it (MEMBER-TOKEN-064). */
  onRelay?: (relay: StarkRelayService) => void;
}

export type StarkBoot = (m: StarkAttestorEnv, env: NodeJS.ProcessEnv, ctx: StarkBootContext) => Promise<StarkMembershipService>;

/** viem timeout for the attestor's RPC client (one 1,000-block eth_getLogs page is about 10 s). */
export const BOOT_RPC_TIMEOUT_MS = 60_000;
/** Shortest gap between two history progress lines. */
const PROGRESS_LOG_MS = 30_000;

/**
 * Mounts the STARK membership routes at once and boots the attestor in the BACKGROUND: the
 * returned promise resolves before any chain or database call, so the server listens and serves
 * OIDC whatever the chain does. `ready` settles when the boot does (the service, or undefined
 * when it is off or refused) and never rejects. The boot is capped at STARK_ATTESTOR_SYNC_MAX_SEC.
 */
/** Initial backoff before retrying a transient STARK attestor boot failure (issue #138). */
export const BOOT_RETRY_BASE_MS = 30_000;
/** Ceiling for exponential backoff between boot retries. */
export const BOOT_RETRY_MAX_MS = 300_000;

export async function mountStarkMembershipFromEnv(
  provider: Provider,
  env: NodeJS.ProcessEnv,
  deps: {
    redis?: RedisLike;
    monitor?: StarkAttestorMonitor;
    boot?: StarkBoot;
    log?: Pick<Console, 'log' | 'error'>;
    bootRetryBaseMs?: number;
    bootRetryMaxMs?: number;
  } = {},
): Promise<{ state: StarkBootState; ready: Promise<StarkMembershipService | undefined> }> {
  const monitor = deps.monitor ?? starkAttestorMonitor;
  const log = deps.log ?? console;
  const retryBaseMs = deps.bootRetryBaseMs ?? BOOT_RETRY_BASE_MS;
  const retryMaxMs = Math.max(retryBaseMs, deps.bootRetryMaxMs ?? BOOT_RETRY_MAX_MS);
  const state: StarkBootState = { starting: false };
  mountStarkMembershipRoutes(provider, { boot: state, limiter: createRateLimiter(deps.redis), monitor });
  mountStarkRelayRoute(provider, { boot: state, limiter: createRateLimiter(deps.redis) });

  const disable = async (err: unknown, enabled: boolean): Promise<undefined> => {
    const why = err instanceof Error ? err.message : 'setup failed';
    log.error(`[stark-attestor] disabled: ${why}`);
    await monitor.disabled(err instanceof AttestorHalted ? `halted_at_boot: ${err.reason}` : 'boot_refused', enabled);
    return undefined;
  };
  let parsed: StarkAttestorEnv | null;
  try {
    parsed = parseStarkAttestorEnv(env);
  } catch (err) {
    // As before: a malformed env is reported, not alerted (the operator is at the console).
    return { state, ready: disable(err, false) };
  }
  if (!parsed) {
    await monitor.disabled('not_configured', false);
    return { state, ready: Promise.resolve(undefined) };
  }

  const m = parsed;
  state.enabled = true;
  state.starting = true;
  const boot = deps.boot ?? bootStarkMembership;

  const attemptBoot = async (): Promise<{ svc: StarkMembershipService | undefined; retryable: boolean }> => {
    state.starting = true;
    const ac = new AbortController();
    let cap: ReturnType<typeof setTimeout> | undefined;
    const began = Date.now();
    let lastLog = 0;
    const secs = (): number => Math.round((Date.now() - began) / 1000);
    const onHistoryProgress = (read: bigint, head: bigint): void => {
      if (read < head && Date.now() - lastLog < PROGRESS_LOG_MS) return;
      lastLog = Date.now();
      log.log(`[stark-attestor] registry history: block ${read} of ${head} (${secs()} s)`);
    };
    try {
      await monitor.degraded('starting');
      log.log(`[stark-attestor] starting in the background (cap ${m.syncMaxSec} s); ${STARK_COMMITMENT_PATH} answers 503 until it is up`);
      const capped = new Promise<never>((_, reject) => {
        cap = setTimeout(() => {
          ac.abort();
          reject(new Error(`boot exceeded STARK_ATTESTOR_SYNC_MAX_SEC (${m.syncMaxSec} s)`));
        }, m.syncMaxSec * 1000);
        cap.unref?.();
      });
      const svc = await Promise.race([
        boot(m, env, { monitor, signal: ac.signal, onHistoryProgress, onRelay: (r) => (state.relay = r) }),
        capped,
      ]);
      state.service = svc;
      log.log(`[stark-attestor] up after ${secs()} s`);
      return { svc, retryable: false };
    } catch (err) {
      ac.abort();
      await disable(err, true);
      return { svc: undefined, retryable: !(err instanceof AttestorHalted) };
    } finally {
      if (cap) clearTimeout(cap);
      state.starting = false;
    }
  };

  const scheduleRetry = (attempt: number): void => {
    if (retryBaseMs <= 0 || state.service) return;
    const delay = Math.min(retryMaxMs, retryBaseMs * 2 ** Math.min(attempt, 10));
    const t = setTimeout(() => {
      if (state.service) return;
      void attemptBoot().then(({ svc, retryable }) => {
        if (!svc && retryable) scheduleRetry(attempt + 1);
      });
    }, delay);
    t.unref?.();
  };

  const ready = (async (): Promise<StarkMembershipService | undefined> => {
    const { svc, retryable } = await attemptBoot();
    if (!svc && retryable) scheduleRetry(0);
    return svc;
  })();
  return { state, ready };
}

/**
 * The member token revoke for a lowered entitlement (MEMBER-TOKEN-064, owner decision
 * 2026-12-20): the leaf is revoked ONLY when the money was returned (refund, chargeback, SLA
 * refund). A cancellation or an expiry (or a lowering with no reason) keeps the leaf: the relay
 * and the sponsor refuse re-proofs while the member is unpaid, so the token lapses within the
 * revocation limit and re-proves on the same leaf once the member pays again. A revoked leaf can
 * never be restored for that account (AttestorRegistry never re-adds a commitment).
 * Attestor off: there is no leaf to revoke. Attestor on but not up (starting, or its boot
 * refused): throws, so the admin route answers 503 and the caller retries; the revoke is never
 * dropped while leaves may exist.
 */
export const MONEY_RETURNED_REASONS: ReadonlySet<string> = new Set(['refund', 'chargeback', 'sla_refund']);

export async function revokeMemberTokenOnLowered(state: StarkBootState, sub: string, reason: string | null): Promise<void> {
  if (!reason || !MONEY_RETURNED_REASONS.has(reason)) return;
  if (!state.enabled) return;
  if (!state.service) throw new Error(state.starting ? 'stark attestor starting' : 'stark attestor not running');
  await state.service.revokeForSub(sub);
}

/**
 * The relay's pre-send eth_call of a member call FROM the attestor account, with an explicit gas
 * (MEMBER-TOKEN-064 E-8): without one the node simulates with its 1,000,000 default and every
 * mint, whose proof check needs far more, reads as a revert. The sponsor's per-op cap bounds what
 * the sent operation could ever use, so it is the simulation's bound too.
 */
export function relaySimulation(
  client: { call(args: { account: Address; to: Address; data: Hex; gas: bigint }): Promise<unknown> },
  attestor: Address,
  sbt: Address,
): (data: Hex) => Promise<void> {
  return async (data) => {
    await client.call({ account: attestor, to: sbt, data, gas: MAX_OP_GAS });
  };
}

/** The attestor boot: chain and key checks, the registry history, then the worker. */
export async function bootStarkMembership(m: StarkAttestorEnv, env: NodeJS.ProcessEnv, ctx: StarkBootContext): Promise<StarkMembershipService> {
  const { monitor } = ctx;
  const pq = parsePqAccountEnv(env);
  const db = env.DATABASE_URL?.trim();
  if (!pq || !db) throw new Error('needs the PQAccount env (CITRATE_PQ_ACCOUNT_*) and DATABASE_URL');
  if (!mldsaSupported()) throw new Error('this Node build has no ML-DSA-65 (needs Node >= 24.7)');
  const audit = getKycAuditLog();
  if (!audit) throw new Error('no KYC audit log (KYC_PROVIDER=inhouse boots it); refusing to attest unaudited');
  const origin = checkAttestorOrigin(pq.factory, pq.implementation, m.attestor, m.attestorFactoryData);
  if (origin) throw new Error(origin);

  // A 1,000-block eth_getLogs page takes about 10 s on a Citrate node: viem's 10 s default would
  // time every page out and retry it.
  const client = createCitratePublicClient(pq.rpcUrl, { timeoutMs: BOOT_RPC_TIMEOUT_MS });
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
  const pool = new Pool(pgPoolOptions(db));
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
      signal: ctx.signal,
      onHistoryProgress: ctx.onHistoryProgress,
    },
    {
      client,
      transport: serviceOpTransport({
        bundlerUrl: m.bundlerUrl,
        sponsorUrl: m.sponsorUrl,
        entryPoint: m.entryPoint,
        chainId: pq.chainId,
        senderFactoryData: m.attestorFactoryData,
      }),
      key,
    },
  );
  const attestor = AttestorClient.create({ attestor: m.attestor, registry: port, outbox, options: { maxBatch: m.batch } });
  // The registry's whole log must reproduce before this service adds to it.
  await attestor.sync(SCOPE_KYC_INDIVIDUAL);
  // Past the cap the boot was already reported disabled: start nothing.
  if (ctx.signal.aborted) throw new Error('stopped at STARK_ATTESTOR_SYNC_MAX_SEC');
  // Every root post is simulated as an eth_call FROM the attestor account. A node that refuses
  // that (EIP-3607 on eth_call, G-19) blocks all posts: say so now, loudly, and keep queueing.
  // No bypass: posting unsimulated would spend sponsored gas on reverts.
  const probe = await probeCallFromAttestor(client, registry, m.attestor);
  if (!probe.ok) {
    // eslint-disable-next-line no-console
    console.error(
      `[stark-attestor] BLOCKED: the RPC refused an eth_call from the attestor account (${probe.code ?? 'eth_call_failed'}: ${probe.cause.slice(0, 200)}). ` +
        'Registrations are accepted and queued; no root can be posted until the node accepts eth_call from contract accounts (G-19).',
    );
    await monitor.blocked(probe.code ?? 'eth_call_from_attestor_failed');
  } else {
    await monitor.ok();
  }
  // MEMBER-TOKEN-064 (owner 2026-12-20): paid and verified only. Not configured = every
  // registration and relayed mint is refused (payment_status_unavailable); say so at boot.
  const paid = paidMembershipFromEnv(env);
  if (!paid) {
    // eslint-disable-next-line no-console
    console.error('[stark-attestor] CORE_MEMBERSHIP_PAID_STATUS_URL/SECRET not set: commitment registrations and relayed mints are refused until it is');
  }
  const svc = new StarkMembershipService({
    paid,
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
      await runStarkTick(svc, outbox, monitor);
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
  // MEMBER-TOKEN-064: the member mint / re-proof relay, from the same attestor account and keys.
  const { PgPqAccountBindingStore } = await import('../pq-account/service.js');
  const bindings = new PgPqAccountBindingStore(pool);
  const relayTransport = serviceOpTransport({
    bundlerUrl: m.bundlerUrl,
    sponsorUrl: m.sponsorUrl,
    entryPoint: m.entryPoint,
    chainId: pq.chainId,
    senderFactoryData: m.attestorFactoryData,
  });
  const relayConfig = {
    chainId: pq.chainId,
    entryPoint: m.entryPoint,
    attestor: m.attestor,
    attestorFactoryData: m.attestorFactoryData,
    paymaster: m.paymaster,
    signerIndex: m.signerIndex,
  };
  ctx.onRelay?.(
    new StarkRelayService({
      sbt: m.sbt,
      attestor: m.attestor,
      cases,
      dedup: {
        async caseBinding(caseId) {
          const personId = await index.personForCase(caseId);
          if (!personId) return null;
          const p = await index.getPerson(personId);
          return p ? { personId, status: p.status } : null;
        },
      },
      bindings,
      chain: {
        async ownerOf(tokenId) {
          try {
            return await sbt.ownerOf(tokenId);
          } catch {
            return null; // ownerOf reverts for a token never minted
          }
        },
        simulate: relaySimulation(client, m.attestor, m.sbt),
      },
      send: (exec, nonceKey) => sendAttestorOp({ config: relayConfig, chain: sbt, transport: relayTransport, key }, exec, nonceKey),
      audit,
      paid,
    }),
  );
  return svc;
}

function respond(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}
