/**
 * HTTP surface of the opt-in PQ recovery service (ADR_PQ_ACCOUNTS 13.2):
 *
 *   POST /pq-recovery/challenge  { account, csrf }                          -> { challenge, expiresAt }
 *   POST /pq-recovery/opt-in     { account, challenge, signature, contacts?, csrf }
 *                                -> { guardianKeyHash, guardianCosigner, mldsaPublicKey, kycLevel }
 *   POST /pq-recovery/step-up    { account, action: 'recover'|'opt-out', newConfig?, csrf }
 *                                -> { options }  (WebAuthn request options, bound to the action)
 *   POST /pq-recovery/opt-out    { account, assertion, csrf }               -> { status }
 *   GET  /pq-recovery/status?account=0x...                                  -> StatusView
 *   POST /pq-recovery/recover    { account, newConfig, assertion, csrf }
 *                                -> { digest, guardianIndex, mldsaPublicKey, mldsaSignature, ecdsaSignature, ... }
 *
 * Authorised like the account page's passkey routes: the browser session
 * (oidc-provider Session), the session-bound account-action token (account-csrf.ts)
 * and a same-origin check. Mounted unconditionally; without a store, RPC or signing
 * backend every state-changing route answers 503 service_unconfigured (fail closed),
 * so the feature is never on by default and never silently half-on.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import type Provider from 'oidc-provider';

import { isCrossSite, isValidAccountActionToken } from '../account-csrf.js';
import { clientIp } from '../auth/rate-limit.js';
import { getUserStore, getWebAuthnStore } from '../auth/stores.js';
import type { RelyingPartyConfig } from '../auth/webauthn.js';
import { getKycStore } from '../kyc.js';
import { createCitratePublicClient } from '../siwe.js';
import { createViemPqAccountReader } from './chain.js';
import { mldsaSupported } from './crypto.js';
import type { JWK } from 'jose';
import { loadKmsGuardianBackend } from './kms-backend.js';
import { emailRecoveryNotifier } from './notify.js';
import { KYC_TIER_RECOVERY, kycEvidenceFromStore, PqRecoveryRefusal, PqRecoveryService, type RequesterSession } from './service.js';
import { PasskeyStepUp } from './step-up.js';
import { PgPqRecoveryStore } from './store-pg.js';
import { loadWorkloadTokenWriterFromEnv, WorkloadTokenError, type WorkloadTokenWriter } from './workload-token.js';

type Ctx = Parameters<Parameters<Provider['use']>[0]>[0];
type Next = Parameters<Parameters<Provider['use']>[0]>[1];

const PATHS = new Set([
  '/pq-recovery/challenge',
  '/pq-recovery/opt-in',
  '/pq-recovery/step-up',
  '/pq-recovery/opt-out',
  '/pq-recovery/recover',
]);

export function mountPqRecoveryRoutes(provider: Provider, opts: { service?: PqRecoveryService }): void {
  const issuerOrigin = new URL(provider.issuer).origin;
  provider.use(async (ctx: Ctx, next: Next) => {
    const isStatus = ctx.method === 'GET' && ctx.path === '/pq-recovery/status';
    const isPost = ctx.method === 'POST' && PATHS.has(ctx.path);
    if (!isStatus && !isPost) return next();

    const svc = opts.service;
    if (!svc) return respond(ctx.res, 503, { error: 'service_unconfigured' });
    if (isPost && isCrossSite(ctx.req, issuerOrigin)) {
      return respond(ctx.res, 403, { error: 'invalid_request', reason: 'cross_site_forbidden' });
    }
    let session: { jti: string; accountId?: string } | undefined;
    try {
      session = (await provider.Session.get(ctx)) as unknown as typeof session;
    } catch {
      session = undefined;
    }
    if (!session?.accountId) return respond(ctx.res, 401, { error: 'unauthorized', reason: 'sign in first' });
    const who: RequesterSession = {
      sub: session.accountId,
      sessionId: session.jti,
      ip: clientIp(ctx.req, provider.proxy === true),
    };

    try {
      if (isStatus) {
        const account = typeof ctx.query['account'] === 'string' ? ctx.query['account'] : '';
        return respond(ctx.res, 200, await svc.status(who, account));
      }
      let body: Record<string, unknown>;
      try {
        body = await readJson(ctx.req);
      } catch {
        return respond(ctx.res, 400, { error: 'invalid_request', reason: 'bad_body' });
      }
      if (!isValidAccountActionToken(session.jti, body.csrf)) {
        return respond(ctx.res, 403, { error: 'invalid_request', reason: 'invalid_csrf_token' });
      }
      const account = String(body.account ?? '');
      switch (ctx.path) {
        case '/pq-recovery/challenge':
          return respond(ctx.res, 200, await svc.issueChallenge(who, account));
        case '/pq-recovery/opt-in':
          return respond(
            ctx.res,
            200,
            await svc.optIn(who, {
              account,
              challenge: String(body.challenge ?? ''),
              signature: String(body.signature ?? ''),
              contacts: body.contacts,
            }),
          );
        case '/pq-recovery/step-up':
          return respond(
            ctx.res,
            200,
            await svc.stepUpOptions(who, {
              account,
              action: String(body.action ?? ''),
              ...(body.newConfig !== undefined ? { newConfig: String(body.newConfig) } : {}),
            }),
          );
        case '/pq-recovery/opt-out':
          return respond(ctx.res, 200, await svc.optOut(who, { account, assertion: body.assertion }));
        default:
          return respond(
            ctx.res,
            200,
            await svc.coSign(who, { account, newConfig: String(body.newConfig ?? ''), assertion: body.assertion }),
          );
      }
    } catch (err) {
      if (err instanceof PqRecoveryRefusal) {
        if (err.retryAfterMs) ctx.res.setHeader('retry-after', String(Math.ceil(err.retryAfterMs / 1000)));
        return respond(ctx.res, err.status, { error: err.code });
      }
      // eslint-disable-next-line no-console
      console.error(`[pq-recovery] ${ctx.path} failed (${err instanceof Error ? err.name : 'Error'})`);
      return respond(ctx.res, 500, { error: 'server_error' });
    }
  });
}

/**
 * Builds the service from the environment and mounts the routes. Any missing or
 * broken dependency mounts the routes WITHOUT a service (503 on every call) rather
 * than failing boot: a recovery outage must not take sign-in down with it.
 *
 *   DATABASE_URL                 the store (required)
 *   PQ_RECOVERY_RPC_URL          eth_call data source (else CITRATE_RPC_URL; required)
 *   PQ_RECOVERY_CHAIN_ID         the pinned chain id (required); eth_chainId must equal it at boot
 *   PQ_RECOVERY_KMS_REGION       the signing backend (kms-backend.ts), credentials from the
 *                                AWS role chain only (no static keys); unset = status only,
 *                                opt-in and co-sign refuse. AWS_REGION stands in for it when
 *                                AWS_ROLE_ARN + AWS_WEB_IDENTITY_TOKEN_FILE are set.
 *   PQ_RECOVERY_WORKLOAD_TOKEN   `self` = this authority signs its own AWS web-identity token
 *                                (workload-token.ts) into AWS_WEB_IDENTITY_TOKEN_FILE (tmpfs,
 *                                0600, refreshed every 30 min) with the active /jwks key
 *   PQ_RECOVERY_MIN_KYC_LEVEL    KYC tier required at opt-in (default and floor
 *                                KYC_TIER_RECOVERY = 2: name + address + government ID + liveness)
 */
export async function mountPqRecoveryFromEnv(
  provider: Provider,
  env: NodeJS.ProcessEnv,
  opts: { rp: RelyingPartyConfig; workloadToken?: { issuer: string; signingJwk: JWK } },
): Promise<void> {
  // The AWS web-identity token is kept fresh independently of the service: the KMS staging
  // proof (kms-staging-proof.ts) runs on it BEFORE any opt-in route is switched on. Without
  // a token every KMS call refuses (fail closed), so a writer failure only logs.
  await startWorkloadToken(env, opts.workloadToken).catch((err: unknown) => {
    // eslint-disable-next-line no-console
    console.error(`[pq-recovery] workload token off: ${err instanceof WorkloadTokenError ? err.message : 'setup failed'}`);
  });
  const service = await buildService(env, opts.rp).catch((err: unknown) => {
    // eslint-disable-next-line no-console
    console.error(`[pq-recovery] disabled: ${err instanceof Error ? err.message : 'setup failed'}`);
    return undefined;
  });
  mountPqRecoveryRoutes(provider, service ? { service } : {});
}

/** Starts the self-issued AWS web-identity token writer when PQ_RECOVERY_WORKLOAD_TOKEN=self. */
export async function startWorkloadToken(
  env: NodeJS.ProcessEnv,
  signer: { issuer: string; signingJwk: JWK } | undefined,
): Promise<WorkloadTokenWriter | undefined> {
  if (!env.PQ_RECOVERY_WORKLOAD_TOKEN?.trim()) return undefined;
  if (!signer) throw new WorkloadTokenError('PQ_RECOVERY_WORKLOAD_TOKEN=self but no signing key was handed over');
  const writer = loadWorkloadTokenWriterFromEnv(env, signer);
  await writer?.start();
  return writer;
}

/** Parses the recovery env; throws on anything unsafe (exported for tests). */
export function parsePqRecoveryEnv(env: NodeJS.ProcessEnv): { chainId: number; minKycLevel: number } {
  const rawChain = env.PQ_RECOVERY_CHAIN_ID?.trim() ?? '';
  const chainId = Number(rawChain);
  if (!/^[1-9]\d*$/.test(rawChain) || !Number.isSafeInteger(chainId)) {
    throw new Error('PQ_RECOVERY_CHAIN_ID must be set to the chain id (pinned, never read from the RPC)');
  }
  const minKycLevel = Number(env.PQ_RECOVERY_MIN_KYC_LEVEL ?? String(KYC_TIER_RECOVERY));
  if (!Number.isInteger(minKycLevel) || minKycLevel < KYC_TIER_RECOVERY) {
    throw new Error(`PQ_RECOVERY_MIN_KYC_LEVEL must be an integer >= ${KYC_TIER_RECOVERY} (name + address + government ID + liveness)`);
  }
  return { chainId, minKycLevel };
}

async function buildService(env: NodeJS.ProcessEnv, rp: RelyingPartyConfig): Promise<PqRecoveryService | undefined> {
  const db = env.DATABASE_URL?.trim();
  const rpc = (env.PQ_RECOVERY_RPC_URL ?? env.CITRATE_RPC_URL)?.trim();
  if (!db || !rpc) return undefined;
  // A signature this process cannot verify locally is never released (signer.ts).
  if (!mldsaSupported()) throw new Error('this Node build has no ML-DSA-65 (needs Node >= 24.7)');
  const { chainId, minKycLevel } = parsePqRecoveryEnv(env);
  const backend = loadKmsGuardianBackend(env);
  const client = createCitratePublicClient(rpc);
  // The RPC must serve the pinned chain; checked once at boot, never trusted per request.
  const rpcChainId = await client.getChainId();
  if (rpcChainId !== chainId) throw new Error('the recovery RPC serves another chain than PQ_RECOVERY_CHAIN_ID');
  const store = await PgPqRecoveryStore.connect(db);
  return new PqRecoveryService({
    store,
    reader: createViemPqAccountReader(client),
    backend,
    kyc: (sub) => kycEvidenceFromStore(getKycStore(), sub),
    stepUp: new PasskeyStepUp({ rp, credentials: getWebAuthnStore, store }),
    ownerContacts: async (sub) => {
      const rec = await getUserStore()
        .findById(sub)
        .catch(() => undefined);
      return rec?.email && rec.emailVerified ? [rec.email] : [];
    },
    notifier: emailRecoveryNotifier,
    chainId,
    minKycLevel,
  });
}

async function readJson(req: IncomingMessage, maxBytes = 64 * 1024): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    size += buf.length;
    if (size > maxBytes) throw new Error('payload too large');
    chunks.push(buf);
  }
  if (chunks.length === 0) return {};
  const v = JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('not an object');
  return v as Record<string, unknown>;
}

function respond(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}
