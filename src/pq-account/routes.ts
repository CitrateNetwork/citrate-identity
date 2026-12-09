/**
 * HTTP surface for new-user hybrid PQAccounts (CUTOVER G-3):
 *
 *   POST /aa/pq-account  { config, userSalt, expiresAt, signature }
 *        -> { account, configHash, chainId, factory, factoryData, deployed, warnings }
 *        Bearer access token of a first-party wallet client (AA_PERMIT_CLIENT_IDS). The
 *        account signs bindingHash(sub, account, chainId, configHash, expiresAt) through its
 *        own ERC-1271 scheme (account.ts). One account per identity; idempotent.
 *   GET  /aa/pq-account  -> the caller's binding (404 when none)
 *
 * The wallet then deploys the account with its first UserOp (initCode = factory || factoryData),
 * sponsored by the paymaster service (citrate-bundler sponsor/), or through the fee-free EOA
 * bootstrap call to the factory.
 *
 * Mounted unconditionally; without CITRATE_PQ_ACCOUNT_FACTORY / _IMPL / _CHAIN_ID, an RPC and
 * DATABASE_URL, or when the chain does not show the pinned factory and implementation, every
 * call answers 503 (fail closed on the money path, never on sign-in).
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import type Provider from 'oidc-provider';
import { getAddress, isAddress, type Address, type Hex, type PublicClient } from 'viem';

import { AA_PERMIT_CLIENT_IDS, resolveCaller } from '../aa/aa-routes.js';
import { createRateLimiter, type RateLimiter } from '../auth/rate-limit.js';
import type { RedisLike } from '../redis.js';
import { createViemPqAccountReader } from '../pq-recovery/chain.js';
import { mldsaSupported } from '../pq-recovery/crypto.js';
import { createCitratePublicClient } from '../siwe.js';
import { PgPqAccountBindingStore, PqAccountRefusal, PqAccountService } from './service.js';

type Ctx = Parameters<Parameters<Provider['use']>[0]>[0];
type Next = Parameters<Parameters<Provider['use']>[0]>[1];

export const BINDS_PER_USER_PER_HOUR = 5;

export type CallerResolver = (provider: Provider, ctx: Ctx) => Promise<{ accountId: string; clientId: string } | null>;

export function mountPqAccountRoutes(
  provider: Provider,
  opts: { service?: PqAccountService; resolve?: CallerResolver; limiter?: RateLimiter },
): void {
  const resolve = opts.resolve ?? resolveCaller;
  const limiter = opts.limiter ?? createRateLimiter();
  provider.use(async (ctx: Ctx, next: Next) => {
    if (ctx.path !== '/aa/pq-account' || (ctx.method !== 'GET' && ctx.method !== 'POST')) return next();
    const svc = opts.service;
    if (!svc) return respond(ctx.res, 503, { error: 'pq_accounts_unconfigured' });
    const caller = await resolve(provider, ctx);
    if (!caller) return respond(ctx.res, 401, { error: 'unauthorized', reason: 'access token required' });
    if (!AA_PERMIT_CLIENT_IDS.has(caller.clientId)) {
      return respond(ctx.res, 403, { error: 'client_not_permitted', reason: 'this client may not bind wallets' });
    }
    try {
      if (ctx.method === 'GET') {
        const v = await svc.get(caller.accountId);
        return v ? respond(ctx.res, 200, v) : respond(ctx.res, 404, { error: 'not_found' });
      }
      if (!(await limiter.hit(`pq-account-bind:${caller.accountId}`, BINDS_PER_USER_PER_HOUR, 60 * 60 * 1000))) {
        return respond(ctx.res, 429, { error: 'too_many_requests' });
      }
      let body: Record<string, unknown>;
      try {
        body = await readJson(ctx.req);
      } catch {
        return respond(ctx.res, 400, { error: 'invalid_request', reason: 'JSON object body required' });
      }
      const out = await svc.bind(caller.accountId, {
        config: body.config,
        userSalt: body.userSalt,
        expiresAt: body.expiresAt,
        signature: body.signature,
      });
      return respond(ctx.res, 200, out);
    } catch (e) {
      if (e instanceof PqAccountRefusal) return respond(ctx.res, e.status, { error: e.code });
      // eslint-disable-next-line no-console
      console.error('[pq-account] request failed');
      return respond(ctx.res, 502, { error: 'chain_or_store_unavailable' });
    }
  });
}

export interface PqAccountEnvConfig {
  factory: Address;
  implementation: Address;
  chainId: number;
  rpcUrl: string;
}

/** Parses the PQAccount env; null when it is not configured; throws when it is malformed. */
export function parsePqAccountEnv(env: NodeJS.ProcessEnv): PqAccountEnvConfig | null {
  const factory = env.CITRATE_PQ_ACCOUNT_FACTORY?.trim() ?? '';
  const implementation = env.CITRATE_PQ_ACCOUNT_IMPL?.trim() ?? '';
  const rawChain = env.CITRATE_PQ_ACCOUNT_CHAIN_ID?.trim() ?? '';
  const rpcUrl = (env.CITRATE_PQ_ACCOUNT_RPC_URL ?? env.CITRATE_RPC_URL ?? '').trim();
  if (!factory && !implementation) return null;
  if (!isAddress(factory, { strict: false }) || !isAddress(implementation, { strict: false })) {
    throw new Error('CITRATE_PQ_ACCOUNT_FACTORY and CITRATE_PQ_ACCOUNT_IMPL must both be 20-byte addresses');
  }
  const chainId = Number(rawChain);
  if (!/^[1-9]\d*$/.test(rawChain) || !Number.isSafeInteger(chainId)) {
    throw new Error('CITRATE_PQ_ACCOUNT_CHAIN_ID must be set to the chain id (pinned, never read from the RPC)');
  }
  if (!rpcUrl) throw new Error('CITRATE_PQ_ACCOUNT_RPC_URL (or CITRATE_RPC_URL) is required');
  return { factory: getAddress(factory), implementation: getAddress(implementation), chainId, rpcUrl };
}

const FACTORY_IMPL_ABI = [
  { type: 'function', name: 'implementation', stateMutability: 'view', inputs: [], outputs: [{ type: 'address' }] },
] as const;

/** Boot checks: the RPC serves the pinned chain and the factory clones the pinned implementation. */
export async function verifyPqStackOnChain(client: PublicClient, cfg: PqAccountEnvConfig): Promise<string[]> {
  const problems: string[] = [];
  if ((await client.getChainId()) !== cfg.chainId) problems.push('the RPC serves another chain than CITRATE_PQ_ACCOUNT_CHAIN_ID');
  const [fCode, iCode] = await Promise.all([client.getCode({ address: cfg.factory }), client.getCode({ address: cfg.implementation })]);
  if (!fCode || fCode === '0x') problems.push('no code at CITRATE_PQ_ACCOUNT_FACTORY');
  if (!iCode || iCode === '0x') problems.push('no code at CITRATE_PQ_ACCOUNT_IMPL');
  if (problems.length === 0) {
    const impl = (await client.readContract({ address: cfg.factory, abi: FACTORY_IMPL_ABI, functionName: 'implementation' })) as Address;
    if (impl.toLowerCase() !== cfg.implementation.toLowerCase()) problems.push('the factory does not clone CITRATE_PQ_ACCOUNT_IMPL');
  }
  return problems;
}

export async function mountPqAccountFromEnv(
  provider: Provider,
  env: NodeJS.ProcessEnv,
  deps: { bindWallet(sub: string, account: Address): Promise<void>; redis?: RedisLike },
): Promise<void> {
  const service = await (async () => {
    const cfg = parsePqAccountEnv(env);
    const db = env.DATABASE_URL?.trim();
    if (!cfg || !db) return undefined;
    if (!mldsaSupported()) throw new Error('this Node build has no ML-DSA-65 (needs Node >= 24.7)');
    const client = createCitratePublicClient(cfg.rpcUrl);
    const problems = await verifyPqStackOnChain(client, cfg);
    if (problems.length > 0) throw new Error(problems.join('; '));
    const reader = createViemPqAccountReader(client);
    return new PqAccountService({
      factory: cfg.factory,
      implementation: cfg.implementation,
      chainId: cfg.chainId,
      store: await PgPqAccountBindingStore.connect(db),
      chain: {
        getCode: async (a) => ((await client.getCode({ address: a })) ?? '0x') as Hex,
        isValidSignature: (a, h, s) => reader.isValidSignature(a, h, s),
      },
      bindWallet: deps.bindWallet,
    });
  })().catch((err: unknown) => {
    // eslint-disable-next-line no-console
    console.error(`[pq-account] disabled: ${err instanceof Error ? err.message : 'setup failed'}`);
    return undefined;
  });
  mountPqAccountRoutes(provider, { ...(service ? { service } : {}), limiter: createRateLimiter(deps.redis) });
}

async function readJson(req: IncomingMessage, maxBytes = 32 * 1024): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    size += buf.length;
    if (size > maxBytes) throw new Error('payload too large');
    chunks.push(buf);
  }
  const v = JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('not an object');
  return v as Record<string, unknown>;
}

function respond(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
}
