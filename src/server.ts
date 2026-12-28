import Provider from 'oidc-provider';
import {
  assertProductionConfig,
  buildConfiguration,
  envFlag,
  loadOrCreateJwks,
  siweDomainFromIssuer,
  ISSUER_URL,
  PORT,
  WALLETCONNECT_PROJECT_ID,
} from './config.js';
import { mountSiweRoutes } from './siwe-routes.js';
import { loadOrCreatePqJwks, mountDualJws } from './dual-jws.js';
import {
  mountKycRoutes,
  mountKycStartRoute,
  mountKycWebhookRoute,
  mountKycStatusRoute,
  mountKycReturnRoute,
} from './kyc-routes.js';
import { getKycProvider, initKycProviderFromEnv } from './kyc-providers/index.js';
import { InhouseKycProvider } from './kyc-providers/inhouse.js';
import { deliverKycDecision } from './kyc-decision-delivery.js';
import { redeliverMissingVerifiedClaims } from './kyc-claim-redeliver.js';
import { mountVerifyRoutes } from './verify-routes.js';
import { getDedupGate } from './kyc-dedup-key-file.js';
import { reviewerReadingMode } from './kyc-person-link.js';
import { kycPolicyFromEnv } from './kyc-policy.js';
import { mountAdminKycRoutes } from './admin-kyc-routes.js';
import { mountLogoutRoutes } from './logout-routes.js';
import { mountAccountRoute } from './account-routes.js';
import { mountKycHandoffRoute } from './kyc-handoff-routes.js';
import { createHandoffStore, type HandoffStore } from './handoff-store.js';
import { mountAdminEntitlementsRoute } from './admin-routes.js';
import { mountAlfEnrollRoute } from './alf-routes.js';
import { mountHttpExtras } from './http-extras.js';
import { mountOAuthBounce } from './oauth-bounce.js';
import { mountAaRoutes, parseAaStack } from './aa/aa-routes.js';
import { mountPqAccountFromEnv } from './pq-account/routes.js';
import { mountSbtMintFromEnv } from './sbt/routes.js';
import { mountStarterClaimFromEnv, starterFaucetHealth } from './faucet/starter-routes.js';
import { mountStarkMembershipFromEnv, revokeMemberTokenOnLowered, type StarkBoot, type StarkBootState } from './attestor/stark-routes.js';
import { membershipStoresHealth, mountMembershipKycStatusFromEnv } from './sbt/kyc-status-routes.js';
import { starkAttestorMonitor } from './attestor/stark-health.js';
import { mountGuardianRoutes } from './aa/guardian-routes.js';
import { mountPqRecoveryFromEnv } from './pq-recovery/routes.js';
import { mountBundlerKeyRoutes } from './aa/bundler-key-routes.js';
import { parseAdminSubs } from './aa/bundler-keys.js';
import { setWalletClaimsConfig } from './aa/wallet-claims.js';
import { loadAaConfig } from './aa/config.js';
import { verifyAaStackOnChain, formatAaStackProblems } from './aa/verify-stack.js';
import { mountStaticAssets } from './static-assets.js';
import { mountPasswordRoutes } from './auth/password-routes.js';
import { createRateLimiter, type RateLimiter } from './auth/rate-limit.js';
import { createBackoff, createBackoffStore, type Backoff } from './auth/backoff.js';
import { mountDeviceGuard } from './auth/device-guard.js';
import { mountLinkedInRelay } from './oauth-relay/linkedin.js';
import { mountOAuthRelay, type OAuthRelayOptions } from './oauth-relay/routes.js';
import { initAccountEpochStore, mountSessionEpochGuard } from './auth/account-epoch.js';
import {
  ACCOUNT_REAUTH_CALLBACK_PATH,
  ACCOUNT_REAUTH_CLIENT_ID,
  mountAccountPasskeyRoutes,
  mountWebauthnRoutes,
  RedisChallengeStore,
} from './auth/webauthn-routes.js';
import { initAccountSessionIndex, trackAccountSessions } from './auth/account-sessions.js';
import { mountGoogleRoutes } from './auth/google-routes.js';
import { mountConfiguredOAuth2Providers } from './auth/oauth2-provider.js';
import { initAuthStoresFromEnv } from './auth/stores.js';
import { rpIdFromIssuer } from './auth/webauthn.js';
import { initKycStoreFromEnv, getKycStore } from './kyc.js';
import { PgKycStore } from './kyc-pg.js';
import { resolve } from 'node:path';
import { readFileSync } from 'node:fs';

/** Resolve the package version once at boot for the interaction-page footer. */
function readPackageVersion(): string {
  try {
    const raw = readFileSync(
      resolve(process.cwd(), 'package.json'),
      'utf8',
    );
    const parsed = JSON.parse(raw) as { version?: unknown };
    return typeof parsed.version === 'string' ? parsed.version : 'dev';
  } catch {
    return 'dev';
  }
}
import { createCitratePublicClient, CITRATE_CHAIN_ID, InMemoryNonceStore, type NonceStore } from './siwe.js';
import { assertPqEndpointSettings } from './pq-tls.js';
import { getWalletRegistry, mountIdentityRegistryRoutes, setWalletRegistry } from './identity-registry.js';
import { initWalletRegistryFromEnv } from './wallet-registry-pg.js';
import { mountDirectoryRoutes, setDirectoryStore } from './directory.js';
import { initDirectoryStoreFromEnv } from './directory-pg.js';
import { initEmailVerificationStoreFromEnv } from './auth/email-verification-pg.js';
import { getUserStore } from './auth/stores.js';
/** Canonical lowercase UUID — only UUID-keyed subs have a user record to bind. */
const REGISTRY_UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
import { RedisNonceStore } from './nonce-redis.js';
import { RedisSessionBus, getSessionBus, setSessionBus } from './session-bus.js';
import { createRedis, type RedisLike } from './redis.js';
import type { PublicClient } from 'viem';

export interface CreateProviderOptions {
  /**
   * RPC URL for EIP-1271 (smart-contract / Safe wallet) signature verification.
   * When set, SIWE verification can check `isValidSignature` on-chain. Reads
   * `CITRATE_RPC_URL` from the environment by default; when absent, only EOA
   * (ECDSA) signatures are accepted and 1271 logins are declined (fail closed).
   */
  rpcUrl?: string;
  /** Inject a viem public client directly (tests). Overrides `rpcUrl`. */
  publicClient?: PublicClient;
  /**
   * Shared secret guarding the KYC vendor-webhook endpoints (POST /kyc/_set,
   * /kyc/_revoke). Overrides `KYC_WEBHOOK_SECRET` from the environment; tests
   * pass it explicitly. When neither is set the endpoints fail closed.
   */
  kycWebhookSecret?: string;
  /**
   * Shared Redis client (HA / restart-safe). When provided, the persistent panva
   * adapter is installed and the SIWE nonce store is Redis-backed. The
   * cross-instance session bus is installed separately at boot (see
   * {@link initRedisFromEnv}). When omitted (dev) the in-memory adapter + nonce
   * store are used, leaving the single-instance behaviour unchanged.
   */
  redis?: RedisLike;
  /**
   * Nonce store override. Defaults to a {@link RedisNonceStore} when `redis` is
   * provided, else mountSiweRoutes falls back to its in-memory store. Tests pass
   * one explicitly.
   */
  nonceStore?: NonceStore;
  /**
   * Hand-off store override (item 2, 2026-08-06). Defaults to a
   * {@link RedisHandoffStore} when `redis` is provided, else an in-memory store.
   * Tests pass one explicitly to assert the /kyc/handoff → /kyc/start round-trip.
   */
  handoffStore?: HandoffStore;
  /**
   * Override the `/health` Redis probe. Defaults to a round-trip against the
   * `redis` client when one is provided (and omitted entirely otherwise, so the
   * `redis` field is absent from the health body in dev). Tests inject one.
   */
  pingRedis?: () => Promise<boolean>;
  /**
   * Override the `/health` Postgres probe. Defaults to {@link PgKycStore.ping}
   * when the live KYC store is Postgres-backed (omitted otherwise). Tests inject
   * one.
   */
  pingDb?: () => Promise<boolean>;
  /**
   * WalletConnect Cloud project id surfaced to the SIWE interaction page so it
   * offers the QR / mobile connector. Defaults to `WALLETCONNECT_PROJECT_ID` from
   * the environment; when unset the page shows only the injected connector (NOT
   * fail-closed). Tests pass it explicitly to assert both-connectors rendering.
   */
  walletConnectProjectId?: string;
  /**
   * FUA-IDENTITY-01: enable the out-of-band direct ID-token mint on
   * `/siwe/verify` (no PKCE/consent). Off by default (fail closed). When set,
   * `audience` must name a registered first-party client. Browser RPs use the
   * authorization-code flow and never need this; tests of the direct path opt in.
   */
  allowDirectTokenGrant?: boolean;
  /**
   * Override the Google federation tab state on the interaction page. Defaults
   * to `Boolean(CITRATE_AA_GOOGLE_CLIENT_ID)` from the environment. Tests pass
   * `false` explicitly to keep the assertion deterministic regardless of the
   * shell environment, and `true` to assert the active-button rendering.
   */
  googleEnabled?: boolean;
  /**
   * PBA-L3a-002 / -011: login rate limiter override (tests). Defaults to a
   * Redis-backed limiter when `redis` is provided, else per-process.
   */
  rateLimiter?: RateLimiter;
  /** STARK attestor boot override (tests: a slow or hanging boot must not hold the server). */
  starkBoot?: StarkBoot;
  /**
   * AUTH-HARDEN: failed-guess backoff override (tests). Defaults to a Redis-backed store when
   * `redis` is provided, else per-process.
   */
  backoff?: Backoff;
  /**
   * L6-WP04 OAuth token relay seams (tests): outbound fetch, the environment the
   * provider credentials and OAUTH_RELAY are read from, the logger, and budgets.
   * Defaults: global fetch, process.env, console, RELAY_LIMITS.
   */
  oauthRelay?: OAuthRelayOptions;
}

/**
 * Select + install the Redis-backed authority state from the environment (HA /
 * restart-safe). Mirrors {@link initKycStoreFromEnv}:
 *
 *   - `REDIS_URL` set  → connect one shared `ioredis` client, install the
 *     cross-instance {@link RedisSessionBus} as the live session bus, and return
 *     the client so the caller can build the {@link RedisNonceStore} + pass the
 *     persistent panva adapter. State survives restarts + is multi-instance.
 *   - `REDIS_URL` unset → return undefined; the in-memory nonce/bus + panva's
 *     in-memory adapter are used (dev), with a one-line warning. In PRODUCTION an
 *     unset REDIS_URL never reaches here: {@link assertProductionConfig} throws
 *     first (fail-closed, same posture as DATABASE_URL).
 *
 * `ioredis` is imported lazily inside {@link createRedis}, so dev/test that use
 * the in-memory path never pull the driver in.
 */
export async function initRedisFromEnv(
  env: { REDIS_URL?: string } = process.env,
): Promise<RedisLike | undefined> {
  const url = env.REDIS_URL;
  if (url && url.trim() !== '') {
    const redis = await createRedis(url);
    const bus = new RedisSessionBus(redis);
    await bus.start();
    setSessionBus(bus);
    return redis;
  }
  // eslint-disable-next-line no-console
  console.warn(
    '[citrate-identity] REDIS_URL unset — using the in-memory OIDC adapter, ' +
      'nonce store, and session bus (authority state is lost on restart and not ' +
      'shared across instances). Set REDIS_URL to back sessions/grants/tokens + ' +
      'nonces + the logout bus with Redis (required in production).',
  );
  return undefined;
}

/**
 * Construct the Citrate OIDC authority Provider. Exposed as a factory so tests
 * can mount it on an ephemeral port without binding a fixed socket. Also mounts
 * the SIWE (EIP-4361) login routes (`/siwe/challenge`, `/siwe/verify`) that log
 * a wallet in as an OIDC account (IDP-S1.5).
 */
export async function createProvider(
  issuer: string = ISSUER_URL,
  options: CreateProviderOptions = {},
): Promise<Provider> {
  // HA / restart-safe: when a Redis client is provided, panva persists all
  // authority state via the RedisAdapter; otherwise its in-memory default (dev).
  const configuration = await buildConfiguration(options.redis);
  // /account/reauth signs a member in again before adding a passkey. Same-origin
  // with THIS issuer (so the redirect can only come back here), openid only, no
  // refresh grant; its code is never exchanged.
  configuration.clients = [
    ...(configuration.clients ?? []),
    {
      client_id: ACCOUNT_REAUTH_CLIENT_ID,
      token_endpoint_auth_method: 'none',
      application_type: 'web',
      grant_types: ['authorization_code'],
      response_types: ['code'],
      redirect_uris: [`${new URL(issuer).origin}${ACCOUNT_REAUTH_CALLBACK_PATH}`],
      scope: 'openid',
    },
  ];
  const provider = new Provider(issuer, configuration);
  // Behind a TLS-terminating proxy (auth.citrate.ai) we trust X-Forwarded-* so
  // discovery advertises https URLs and secure cookies behave.
  provider.proxy = true;

  // AUTH-HARDEN: every token is dual-signed (RS256 RSA-3072 + ML-DSA-65). Mounted first so
  // its post-processing wraps panva's own `/jwks` and `/token` answers: `/jwks` also
  // publishes the ML-DSA-65 key, and each id_token response gains `citrate_pq_sig`.
  // loadOrCreatePqJwks refuses to boot on a runtime without ML-DSA-65.
  const pqJwks = loadOrCreatePqJwks();
  mountDualJws(provider as never, pqJwks);

  // Branded static assets (brand marks + self-hosted fonts) are served from
  // /brand/* and /fonts/*. Mounted FIRST so a request for a font/logo never
  // touches panva's OIDC routing.
  mountStaticAssets(provider, {
    publicRoot: resolve(process.cwd(), 'public'),
  });

  // CORS + /health first, so the cross-origin RP routes carry CORS headers and
  // the liveness probe answers without ever touching panva's OIDC routing.
  //   - Redis probe: a cheap round-trip (EXISTS on a throwaway key) against the
  //     shared client when REDIS_URL wired one; omitted in dev so `redis` is
  //     absent from the body. Swallows errors → false (never throws).
  //   - DB probe: PgKycStore.ping() when the live KYC store is Postgres-backed;
  //     omitted in dev (in-memory store) so `db` is absent.
  const kycStore = getKycStore();
  const defaultPingRedis = options.redis
    ? async (): Promise<boolean> => {
        try {
          await options.redis!.exists('citrate-identity:health-probe');
          return true;
        } catch {
          return false;
        }
      }
    : undefined;
  const defaultPingDb =
    kycStore instanceof PgKycStore
      ? (): Promise<boolean> => kycStore.ping()
      : undefined;
  const pingRedis = options.pingRedis ?? defaultPingRedis;
  const pingDb = options.pingDb ?? defaultPingDb;
  mountHttpExtras(provider, {
    ...(pingRedis ? { pingRedis } : {}),
    ...(pingDb ? { pingDb } : {}),
    // R-2: membershipStores is not ready while /membership/kyc-status and /membership/standing
    // wait on their stores (retried in the background, no restart needed); omitted when off
    // (no DATABASE_URL), like starkAttestor when unconfigured.
    components: () => {
      const membershipStores = membershipStoresHealth();
      const faucetStarter = starterFaucetHealth();
      return {
        starkAttestor: starkAttestorMonitor.health(),
        ...(membershipStores.state === 'off' ? {} : { membershipStores }),
        // N-1 (#115): the starter faucet's boot state; omitted when FAUCET_STARTER is unset.
        ...(faucetStarter.state === 'unconfigured' ? {} : { faucetStarter }),
      };
    },
  });

  // PBA-L3a-008: account-wide revocation epoch (password reset / log out
  // everywhere). Shared via Redis when wired; the guard ends stale browser
  // sessions before any route reads them.
  initAccountEpochStore(options.redis);
  mountSessionEpochGuard(provider);
  // "Sign out of all sessions": index every saved Session/Grant by account so
  // they can all be ended (auth/account-sessions.ts). Shared via Redis when wired.
  // Behind ACCOUNT_SESSION_CONTROLS=1; off, nothing is indexed (as before).
  const sessionControls = envFlag('ACCOUNT_SESSION_CONTROLS');
  if (sessionControls) {
    initAccountSessionIndex(options.redis);
    trackAccountSessions(provider);
  }

  // Hosted OAuth redirect bounce (GET /oauth/callback) for Citrate Core desktop
  // MCP sign-in: providers that reject the http-loopback redirect (Notion) point
  // at https://auth.citrate.ai/oauth/callback, which 302s the browser back to the
  // app's loopback listener. Stateless, no secret, no token exchange. See ADR-3 /
  // OAUTH_SETUP_RUNBOOK.md and src/oauth-bounce.ts.
  mountOAuthBounce(provider);

  // L6-WP04: server-side OAuth token relay (POST /oauth/relay/v1/{provider}/
  // token|refresh|revoke). Adds the provider client secret server side so the
  // desktop build never holds one; signed-in desktop members only; per-IP and
  // per-account budgets (Redis when wired). OAUTH_RELAY=0 turns it off.
  // See src/oauth-relay/routes.ts and docs/OAUTH_RELAY.md.
  const relayLimiter = options.rateLimiter ?? createRateLimiter(options.redis);
  mountOAuthRelay(provider, { ...(options.oauthRelay ?? {}), rateLimiter: relayLimiter });
  // LinkedIn social-identity relay (GET /oauth/linkedin/start|callback): the
  // server-side code exchange returns only a signed assertion to the loopback;
  // the LinkedIn token never leaves this authority. State in Redis when wired.
  // Mounted below, once the signing key is loaded.
  // See src/oauth-relay/linkedin.ts and citrate-core docs/LINKEDIN_RELAY_SPEC.md.

  // SIWE login. The signing JWK is the same RS256 key the authority publishes
  // via JWKS, so direct-path ID tokens verify against `/jwks`. `keys[0]` is
  // the ACTIVE signer by invariant (loadOrCreateJwks/rotateJwks); any further
  // keys are published-but-retiring verify-only keys kept for the rotation
  // overlap window (FUA-IDENTITY-06).
  const jwks = await loadOrCreateJwks();
  // The LinkedIn relay signs its social assertion with the same active key
  // (`keys[0]`), so Core verifies it against this authority's `/jwks` (L6-WP16a).
  mountLinkedInRelay(provider, {
    ...(options.oauthRelay ?? {}),
    rateLimiter: relayLimiter,
    ...(options.redis ? { redis: options.redis } : {}),
    assertionSigner: { signingJwk: jwks.keys[0], pqSigningJwk: pqJwks.keys[0], issuer },
  });
  const rpcUrl = options.rpcUrl ?? process.env.CITRATE_RPC_URL;
  const publicClient =
    options.publicClient ??
    (rpcUrl ? createCitratePublicClient(rpcUrl) : undefined);

  // Single-use nonce store: Redis-backed (one-time across instances) when a
  // Redis client is provided, else mountSiweRoutes falls back to in-memory.
  const nonceStore =
    options.nonceStore ??
    (options.redis ? new RedisNonceStore(options.redis) : undefined);

  // Authenticated hand-off store (item 2, 2026-08-06): subject-bound single-use
  // nonces minted at POST /kyc/handoff and consumed by /kyc/start + /account, so
  // those surfaces open for the desktop app's subject rather than the browser
  // cookie's. Redis-backed (one-time across instances) when a client is wired,
  // else in-memory — the same posture as the SIWE nonce store above.
  const handoffStore = options.handoffStore ?? createHandoffStore(options.redis);

  // WalletConnect: explicit option wins, else the env var. Undefined → the page
  // hides the WalletConnect button (injected still works; not fail-closed).
  const walletConnectProjectId =
    options.walletConnectProjectId ?? WALLETCONNECT_PROJECT_ID;

  // Google federation: ungated UI shows the tab unconditionally with a
  // clear "not enabled" message; the active "Continue with Google" button
  // (and the matching /auth/google/* routes — follow-up WP) only render
  // when CITRATE_AA_GOOGLE_CLIENT_ID is set. No env wired yet anywhere; the
  // flag is plumbed through so the prod deploy can turn it on later.
  // Google federation requires BOTH the public client id (UI gate) AND the
  // server-side secret (route gate). If either is missing the UI renders
  // the "not enabled" copy and `mountGoogleRoutes` is skipped below — both
  // must agree or a user clicks "Continue with Google" and hits a 404.
  const googleEnabled =
    options.googleEnabled ??
    Boolean(
      process.env.CITRATE_AA_GOOGLE_CLIENT_ID &&
        process.env.CITRATE_AA_GOOGLE_CLIENT_SECRET,
    );
  // #87.3 — the OAuth2 federation providers (github/discord/x) render a button on
  // the interaction page ONLY when their CLIENT_ID + CLIENT_SECRET are set, exactly
  // like Google. This governs the UI; `mountConfiguredOAuth2Providers` mounts the
  // actual /auth/<name>/* routes below under the identical env gate, so the button
  // and the route can never disagree.
  const githubEnabled = Boolean(
    process.env.CITRATE_AA_GITHUB_CLIENT_ID && process.env.CITRATE_AA_GITHUB_CLIENT_SECRET,
  );
  const discordEnabled = Boolean(
    process.env.CITRATE_AA_DISCORD_CLIENT_ID && process.env.CITRATE_AA_DISCORD_CLIENT_SECRET,
  );
  const xEnabled = Boolean(
    process.env.CITRATE_AA_X_CLIENT_ID && process.env.CITRATE_AA_X_CLIENT_SECRET,
  );
  // Footer build version: read once from package.json. Best-effort so dev/test
  // never crash if the file's missing — we just label the build "dev".
  const version = readPackageVersion();

  mountSiweRoutes(provider, {
    expectedDomain: siweDomainFromIssuer(issuer),
    issuer,
    signingJwk: jwks.keys[0],
    pqSigningJwk: pqJwks.keys[0],
    publicClient,
    googleEnabled,
    githubEnabled,
    discordEnabled,
    xEnabled,
    version,
    ...(nonceStore ? { nonceStore } : {}),
    ...(walletConnectProjectId ? { walletConnectProjectId } : {}),
    ...(options.allowDirectTokenGrant ? { allowDirectTokenGrant: true } : {}),
  });

  // EW-S1 WP-6 slice B — email/password + WebAuthn login routes that the
  // branded /interaction/:uid page calls. Read/write the user + credential
  // stores wired by initAuthStoresFromEnv (Postgres in prod, in-memory in
  // dev — same posture as the KYC store).
  // AUTH-HARDEN: bound user-code guessing on the device flow (per IP).
  mountDeviceGuard(provider, options.rateLimiter ?? createRateLimiter(options.redis));

  mountPasswordRoutes(provider, {
    rateLimiter: options.rateLimiter ?? createRateLimiter(options.redis),
    // AUTH-HARDEN: exponential backoff + lockout alerts, shared across instances via Redis.
    backoff: options.backoff ?? createBackoff(createBackoffStore(options.redis)),
  });

  // IDP-S3: identity ↔ wallet registry. The link proof rides the SAME
  // one-time nonce store SIWE uses (Redis in prod), so a proof can
  // never be replayed; canonical = first wallet per the ADR.
  mountIdentityRegistryRoutes(provider, {
    rateLimiter: options.rateLimiter ?? createRateLimiter(options.redis),
    authority: siweDomainFromIssuer(issuer),
    chainId: CITRATE_CHAIN_ID,
    nonceStore: nonceStore ?? new InMemoryNonceStore(),
    // A proven canonical link becomes the user's bound `primaryWallet`, which
    // `findAccount` already prefers over the counterfactual CREATE2 prediction
    // when minting `wallet_address`. Without this the claim was ALWAYS the
    // predicted smart-wallet address — an address no private key can spend
    // from, so anything paying it (the 32k validator bond) stranded the funds.
    //
    // Only UUID-keyed users have a record to bind: a SIWE sub IS its address,
    // and `findAccount` returns it directly, so there is nothing to set.
    onCanonicalWalletChange: async (sub, address) => {
      if (!REGISTRY_UUID_RE.test(sub)) return;
      await getUserStore().setPrimaryWallet(sub, address);
    },
  });

  // citrate-core#61: the self-published bindings directory ("find-via-X"). A
  // member publishes a signed, revocable `(platform, handle) ↔ address` binding
  // (opt-in, self-published only — NO X API); lookup/search return ONLY published,
  // non-revoked bindings, Bearer-gated + rate-limited so it is not a scraper. Both
  // the app's social-ownership attestation AND a directory-intent signature must
  // verify before a binding is stored. Postgres in prod, in-memory in dev.
  mountDirectoryRoutes(provider);

  const rpId = rpIdFromIssuer(issuer);
  // WebAuthn origin allowlist. The browser/OIDC ceremony runs on the issuer
  // (https://auth.citrate.ai in prod), so that's always allowed. FWA #87.2: the
  // desktop app may run the passkey ceremony from its own webview origin — add
  // those via CITRATE_WEBAUTHN_EXTRA_ORIGINS (comma-separated) so passkeys work
  // FROM THE APP without a code change. The rpID stays auth.citrate.ai for all
  // (Apple binds the credential to the RP ID, not the invoking origin).
  const extraOrigins = (process.env.CITRATE_WEBAUTHN_EXTRA_ORIGINS ?? '')
    .split(',')
    .map((o) => o.trim())
    .filter((o) => o.length > 0);
  const webauthnRp = {
    rpId,
    rpName: 'Citrate',
    expectedOrigin: extraOrigins.length > 0 ? [issuer, ...extraOrigins] : issuer,
  };
  mountWebauthnRoutes(provider, {
    rp: webauthnRp,
    // PBA-L3a-013: challenges shared across instances when Redis is wired.
    ...(options.redis ? { challengeStore: new RedisChallengeStore(options.redis) } : {}),
    // Budgets on the passkey-signup email code (issuance + guesses).
    rateLimiter: options.rateLimiter ?? createRateLimiter(options.redis),
  });
  // "Add a passkey" on the account page, for a member already signed in.
  mountAccountPasskeyRoutes(provider, {
    rp: webauthnRp,
    ...(options.redis ? { challengeStore: new RedisChallengeStore(options.redis) } : {}),
  });

  // EW-S1 WP-6 slice C — Google federation. Mount the OAuth start +
  // callback routes ONLY when both the public client id (also the UI
  // gate) AND the server-side secret are set. Without both, the
  // interaction page falls back to the "not enabled" copy and these
  // routes never register (a hit on /auth/google/start gets a 404
  // from panva's catch-all).
  const googleClientSecret = process.env.CITRATE_AA_GOOGLE_CLIENT_SECRET;
  const googleClientId = process.env.CITRATE_AA_GOOGLE_CLIENT_ID;
  if (googleEnabled && googleClientId && googleClientSecret) {
    mountGoogleRoutes(provider, {
      clientId: googleClientId,
      clientSecret: googleClientSecret,
      // The redirect URI Google compares byte-for-byte against the OAuth
      // client's "Authorized redirect URIs" list. ISSUER_URL is
      // https://auth.citrate.ai in prod and http://localhost:PORT in dev,
      // so the operator just registers `<ISSUER_URL>/auth/google/callback`
      // with Google and we mirror that here.
      redirectUri: `${issuer}/auth/google/callback`,
      // HA (FWA-C6-02): share the OAuth state/nonce/verifier across instances
      // via the same Redis client backing nonces/sessions. Omitted in dev →
      // in-process state store (single-instance, same single-use + TTL).
      ...(options.redis ? { redis: options.redis } : {}),
    });
  } else if (googleEnabled && !googleClientSecret) {
    // eslint-disable-next-line no-console
    console.warn(
      '[citrate-identity] CITRATE_AA_GOOGLE_CLIENT_ID is set but ' +
        'CITRATE_AA_GOOGLE_CLIENT_SECRET is not — Google tab will render as ' +
        '"not enabled" since the routes were not mounted.',
    );
  }

  // FWA #87.3: GitHub / Discord / X federation. Each mounts ONLY when its
  // CITRATE_AA_<PROVIDER>_CLIENT_ID + _SECRET are set (same gate as Google), and
  // binds an email ONLY when the provider proves ownership. Callback is
  // <ISSUER_URL>/auth/<name>/callback — register that exact URL in each app.
  {
    const mountedProviders = mountConfiguredOAuth2Providers(
      provider,
      process.env,
      issuer,
      options.redis,
    );
    if (mountedProviders.length > 0) {
      // eslint-disable-next-line no-console
      console.log(
        `[citrate-identity] OAuth2 federation mounted: ${mountedProviders.join(', ')}`,
      );
    }
  }

  // IDP-KYC: the vendor-webhook stand-in that writes the LIVE KYC claim record
  // into the store /userinfo reads from. Guarded by KYC_WEBHOOK_SECRET; fails
  // closed when unset. Stores ONLY the claim record — no PII (ADR-2026-06-03).
  mountKycRoutes(provider, options.kycWebhookSecret !== undefined
    ? { webhookSecret: options.kycWebhookSecret }
    : {});

  // Portal-registration WP-C: user-facing /kyc/start. Requires an active OIDC
  // interaction whose session carries an accountId. 503 when KYC_PROVIDER is
  // unset (the env init left the singleton undefined). The route reads the
  // active vendor name from KYC_PROVIDER to choose the SDK URL pattern.
  mountKycStartRoute(provider, { handoffStore });

  // Item 2 (2026-08-06): POST /kyc/handoff — the desktop app proves who it is with
  // its access token and gets a subject-bound nonce URL to open in the browser, so
  // /kyc/start + /account bind to the app's user, not the browser's session.
  mountKycHandoffRoute(provider, handoffStore);

  // COMP-S1: the REAL vendor webhook (Sumsub HMAC over the raw body), distinct
  // from the /kyc/_set bearer stand-in. Verifies via the active KycProvider,
  // then writes the live claim keyed on externalUserId (= the OIDC accountId).
  // Fails closed (503) when KYC_PROVIDER is unset.
  mountKycWebhookRoute(provider);

  // Dataroom hand-off C.2/C.3: /kyc/return (post-KYC landing back at the RP) and
  // /kyc/status?sub= (service-guarded owner re-check; fail-closed without a secret).
  mountKycReturnRoute(provider);
  mountKycStatusRoute(provider);

  // VERI-S2: the in-house 3-step capture flow (token-gated /verify/*). Active only
  // when KYC_PROVIDER=inhouse; otherwise a passthrough. Serves the capture UI and
  // accepts client-encrypted artifacts into the S1 encrypted case store.
  mountVerifyRoutes(provider);
  // TOK1B one-person gate: check the 0400 dedup key file at boot (KYC_DEDUP_KEY_REF) when the
  // in-house engine is on. A bad file, or no reference (required in production; elsewhere only
  // KYC_DEDUP_GATE=off turns it off), is reported now, and every case then stays pending for
  // review until it is fixed: no case is verified without the gate.
  if (process.env.KYC_PROVIDER?.trim() === 'inhouse') {
    void getDedupGate().catch((e: unknown) => {
      // eslint-disable-next-line no-console
      console.error(`[kyc] one-person gate refused to start: ${e instanceof Error ? e.message : 'unusable key'}`);
    });
  }

  // A reviewer-entered document reading (KYC_REVIEWER_READING=on) is refused in production and
  // stays off; a refused or malformed setting is reported here so it is seen at boot.
  if (process.env.KYC_PROVIDER?.trim() === 'inhouse') {
    try {
      reviewerReadingMode(process.env);
    } catch (e: unknown) {
      // eslint-disable-next-line no-console
      console.error(`[kyc] ${e instanceof Error ? e.message : 'KYC_REVIEWER_READING refused'}; reviewer-entered readings stay off`);
    }
  }

  // KYC_POLICY (kyc-policy.ts): reported at boot so the policy in force is seen. A bad value is
  // refused and the strict policy stays in force.
  if (process.env.KYC_PROVIDER?.trim() === 'inhouse') {
    try {
      const p = kycPolicyFromEnv(process.env);
      // eslint-disable-next-line no-console
      console.log(`[kyc] decision policy: ${p.name}${p.name === 'lenient' ? ` (no-face-match ${p.allowNoFaceMatch ? 'allowed' : 'held for review'})` : ''}`);
    } catch (e: unknown) {
      // eslint-disable-next-line no-console
      console.error(`[kyc] ${e instanceof Error ? e.message : 'KYC_POLICY refused'}; the strict policy stays in force`);
    }
  }

  // VERI-S4: admin/compliance dashboard routes (/admin/kyc/*), gated by the
  // KYC_ADMIN_SUBS session-subject allowlist. Case review, dual-control subpoena
  // unlock, delete-user, DSAR, and the immutable audit log. Inhouse-only.
  // Set once the STARK attestor routes mount (below); read at request time by the hooks here.
  let starkState: StarkBootState | undefined;
  // KYC-MOVE-065: the move's held old leaf revoke is confirmed through the STARK attestor, which
  // boots in the background below; read at request time.
  mountAdminKycRoutes(provider, { starkAttestor: () => starkState?.service });

  // AUTHSPINE S1-WP3: the Account Hub (/account) — the universal authenticated
  // surface every RP links to (identity, wallet, KYC status + CTA, access tier).
  mountAccountRoute(provider, { handoffStore, sessionControls });

  // ADR_PQ_ACCOUNTS 13.2: the opt-in Citrate PQ recovery guardian (/pq-recovery/*).
  // Always mounted; every opt-in and co-sign answers 503 unless DATABASE_URL, an RPC
  // and the recovery KMS (PQ_RECOVERY_KMS_REGION) are configured. Never default-on.
  // Co-sign and opt-out need a passkey step-up against the same relying party.
  // Its AWS web-identity token (PQ_RECOVERY_WORKLOAD_TOKEN=self) is signed with the ACTIVE
  // /jwks key, the one AWS STS fetches from <issuer>/jwks to verify it.
  await mountPqRecoveryFromEnv(provider, process.env, {
    rp: webauthnRp,
    workloadToken: { issuer, signingJwk: jwks.keys[0]! },
  });

  // AUTHSPINE S1-WP4: admin entitlement grant API (service-guarded; fail-closed
  // when ENTITLEMENTS_ADMIN_SECRET is unset). Grants/raises higher tiers + roles.
  // MEMBER-TOKEN-064: a `public` grant for a sub whose reason says the money was returned
  // (refund, chargeback, SLA refund) also revokes that member's token leaf. The STARK attestor
  // mounts below; the hook reads its state at request time.
  mountAdminEntitlementsRoute(provider, {
    onLowered: (sub, reason) => revokeMemberTokenOnLowered(starkState ?? { starting: false }, sub, reason),
  });

  // American Learning Federation enroll API (service-guarded; fail-closed when
  // ALF_ENROLL_SECRET is unset). Least-privilege: grants ONLY academic/orgId:alf,
  // and ONLY to a live-KYC-verified principal.
  mountAlfEnrollRoute(provider);

  // IDP-S2 / TD-5 (authority side): POST /logout revokes the presented token,
  // ends its session, and publishes a `logout` on the session bus; GET
  // /sessions/events streams those events to subscribed relying parties (SSE).
  mountLogoutRoutes(provider, { endIndexedSessions: sessionControls });

  // CUTOVER G-3: which wallet stack new users get. `pq` (TOK1B): new wallets are
  // hybrid PQAccounts from the block-0 factory (/aa/pq-account); the Kernel routes
  // below stay read-only (creation answers 410), no Kernel guardian nominations,
  // and no predicted Kernel address is ever put in a token. An unknown value
  // refuses the boot.
  const aaStack = parseAaStack(process.env.CITRATE_AA_STACK);
  // The bound PQAccount becomes the identity's canonical wallet and primaryWallet,
  // so the wallet_address claim names it (same wire as onCanonicalWalletChange).
  await mountPqAccountFromEnv(provider, process.env, {
    ...(options.redis ? { redis: options.redis } : {}),
    bindWallet: async (sub, account) => {
      const registry = getWalletRegistry();
      await registry.link(sub, account);
      await registry.setCanonical(sub, account);
      if (REGISTRY_UUID_RE.test(sub)) await getUserStore().setPrimaryWallet(sub, account);
    },
  });

  // Owner round 7 item 5: the AttestorRegistry fallback MemberSBT mint (/sbt/membership), sent
  // by the attestor's PQAccount as a sponsored UserOp. Off unless CITRATE_SBT_MINT_PATH=attestor
  // and the chain shows MemberSBTv2 in MODE_ATTESTOR; answers 503 otherwise.
  await mountSbtMintFromEnv(provider, process.env, { ...(options.redis ? { redis: options.redis } : {}) });
  // Owner round 8 item 5 (B21): STARK-mode membership (/membership/stark/commitment): the KYC-gated
  // member commitment register and the attestor's Poseidon2-KoalaBear tree roots, posted by the
  // same attestor PQAccount. Off unless CITRATE_MEMBERSHIP_ATTESTOR=stark and the chain shows
  // MemberSBTv2 in MODE_STARK; answers 503 otherwise.
  // Never awaits the chain: the attestor boots in the background (503 stark_attestor_starting on its
  // two routes until it is up), so the server listens and serves OIDC at once (identity 2026-12-13).
  starkState = (
    await mountStarkMembershipFromEnv(provider, process.env, {
      ...(options.redis ? { redis: options.redis } : {}),
      ...(options.starkBoot ? { boot: options.starkBoot } : {}),
    })
  ).state;
  // Owner decision 2026-12-09: the paymaster sponsor refuses a membership mint for a member whose
  // KYC is expired; it asks GET /membership/kyc-status (service secret, the same KYC person gate
  // as the two membership paths). 503 unless MEMBERSHIP_KYC_STATUS_SECRETS and DATABASE_URL.
  await mountMembershipKycStatusFromEnv(provider, process.env, { ...(options.redis ? { redis: options.redis } : {}) });

  // Owner decision D1 (2026-12-14): starter SALT for testing the network (/faucet/starter), one
  // claim per verified person, sent from the faucet's own PQAccount as a sponsored UserOp. Off
  // unless FAUCET_STARTER=on with every limit set; answers 503 otherwise. Never awaits the chain:
  // the boot checks run in the background.
  mountStarterClaimFromEnv(provider, process.env, { ...(options.redis ? { redis: options.redis } : {}) });

  // EW-S1 WP-5: /aa/* — smart-wallet address prediction + deploy-permit
  // signing for the Citrate ERC-4337 stack. Only enabled when the AA env
  // is set (CITRATE_AA_FACTORY etc.); production refuses to boot via
  // loadAaConfig if the env is partial.
  if (process.env.CITRATE_AA_FACTORY) {
    const aaCfg = loadAaConfig(process.env);
    const rpc = process.env.CITRATE_AA_RPC_URL ?? process.env.CITRATE_RPC_URL ?? 'https://rpc.citrate.ai';

    // 2026-07-25 incident guard. `loadAaConfig` validates the SHAPE of the AA
    // env, not its identity — so a stale-but-well-formed factory/impl from a
    // wiped chain passed every check and the authority served embedded-wallet
    // addresses the factory will never deploy to (a money-loss path). Ask the
    // chain instead: does the factory exist, and does it clone the
    // implementation we predict against?
    //
    // FAIL CLOSED ON THE MONEY PATH, NOT ON LOGIN: a mismatch declines to
    // mount /aa/* rather than aborting boot. Serving no wallet address is
    // recoverable; serving a wrong one is not, and taking OIDC down with it
    // would turn a wallet bug into a total outage.
    const aaProblems =
      process.env.CITRATE_AA_SKIP_ONCHAIN_VERIFY === '1'
        ? []
        : await verifyAaStackOnChain({
            factory: aaCfg.factory,
            walletImpl: aaCfg.kernelImpl,
            rpcUrl: rpc,
            chainId: aaCfg.chainId,
          });
    if (aaProblems.length > 0) {
      // eslint-disable-next-line no-console
      console.error(
        '[aa-config] REFUSING to mount /aa/* — the configured AA stack does not ' +
          `match the chain at ${rpc}:\n${formatAaStackProblems(aaProblems)}\n` +
          '  Fix the env against contracts/addresses/<chainId>.json and redeploy. ' +
          '(Set CITRATE_AA_SKIP_ONCHAIN_VERIFY=1 to bypass — UNSAFE, offline use only.)',
      );
    } else {
      mountAaRoutes(provider, {
        config: aaCfg,
        stack: aaStack,
        rpcUrl: rpc,
        // Permit budget shared across instances (R2 verifier nit, PBA-L3a-004).
        redis: options.redis,
        ...(process.env.CITRATE_AA_GUARDIAN_RECOVERY
          ? { recoveryModule: process.env.CITRATE_AA_GUARDIAN_RECOVERY as `0x${string}` }
          : {}),
      });
    // EW-S1 WP-10 item 31: guardian nominations — stored at signup,
    // installed on-chain with the wallet's first deploy (the SDK appends
    // the served initConfig entry to initialize()). Citrate's own signer
    // can never be nominated. Kernel-only: PQAccount guardians are hybrid
    // ML-DSA keys inside the account config, so the PQ stack skips this.
    if (aaStack === 'kernel') mountGuardianRoutes(provider, {
        ...(process.env.CITRATE_AA_GUARDIAN_RECOVERY
          ? { recoveryModule: process.env.CITRATE_AA_GUARDIAN_RECOVERY as `0x${string}` }
          : {}),
        ...(aaCfg.identitySignerAddr ? { forbidden: [aaCfg.identitySignerAddr] } : {}),
      });
    }
    // EW-S1 WP-6: with the AA stack configured, every UUID-keyed user's
    // ID token carries their (counterfactual) smart-wallet address —
    // findAccount predicts it through this seam.
    if (aaStack === 'kernel') {
      setWalletClaimsConfig({
        factory: aaCfg.factory,
        kernelImpl: aaCfg.kernelImpl,
      });
    }
  }

  // EW-S1 WP-4 slice B (item 12): admin-gated `bk_` bundler-API-key minting.
  // Mounted unconditionally so POST /aa/bundler-keys returns a clear 503 when
  // unconfigured (rather than 404). Enabled only when BOTH the bundler's Redis
  // (BUNDLER_REDIS_URL — the set the gate reads) and an operator allowlist
  // (BUNDLER_KEY_ADMIN_SUBS) are set; a bk_ key authorizes paymaster-sponsored
  // UserOps, so minting is never open self-serve.
  const bundlerRedis = process.env.BUNDLER_REDIS_URL
    ? await createRedis(process.env.BUNDLER_REDIS_URL)
    : undefined;
  mountBundlerKeyRoutes(provider, {
    ...(bundlerRedis ? { redis: bundlerRedis } : {}),
    adminSubs: parseAdminSubs(process.env.BUNDLER_KEY_ADMIN_SUBS),
  });

  return provider;
}

/** Boot the authority and listen. Entry point for `npm run dev`. */
async function main(): Promise<void> {
  // TD-1: fail-closed config gate. In production this THROWS on any deploy-unsafe
  // default (dev cookie key, localhost issuer/origins) so we never boot with a
  // forgeable cookie secret. In dev it returns the same problems as warnings.
  const { warnings } = assertProductionConfig(process.env);
  for (const w of warnings) {
    // eslint-disable-next-line no-console
    console.warn(`[citrate-identity] config warning: ${w}`);
  }
  // An endpoint the hybrid-required transport would refuse (plain http to a non-local host)
  // is refused here, by name, in every environment, not at the first call (pq-tls.ts).
  assertPqEndpointSettings(process.env);

  // TD-2: install the KYC store for this environment. With DATABASE_URL set this
  // connects Postgres and ensures the schema; without it (dev) it warns and uses
  // the in-memory store. assertProductionConfig above already refused to start in
  // production if DATABASE_URL was unset, so this only falls back to memory in dev.
  await initKycStoreFromEnv(process.env);

  // WP-6 WP-B: install the user + WebAuthn credential stores. Same DATABASE_URL
  // gate as KYC — Postgres in prod, in-memory in dev — so /auth/password/* and
  // /auth/webauthn/* persist user records as soon as DATABASE_URL is set.
  await initAuthStoresFromEnv(process.env);

  // Install the identity↔wallet registry. Postgres in prod, in-memory in dev.
  // Until this existed the registry was ALWAYS in-memory: every redeploy wiped
  // the links, `canonicalFor` went null, and a member linking a second wallet
  // afterwards silently repointed `primary_wallet` — i.e. their pay-to address.
  await initWalletRegistryFromEnv(process.env, setWalletRegistry);

  // citrate-core#61: install the self-published bindings directory store.
  // Postgres in prod (same DATABASE_URL gate as the wallet registry), in-memory
  // in dev — so /directory/* persists bindings as soon as DATABASE_URL is set.
  await initDirectoryStoreFromEnv(process.env, setDirectoryStore);

  // FWA #87.1: install the email-verification (Resend OTP) store. Same
  // DATABASE_URL gate — Postgres in prod, in-memory in dev. Backs the
  // verified-email gate on /auth/password/{register,login,verify}.
  await initEmailVerificationStoreFromEnv(process.env);

  // Portal-registration WP-C: install the KycProvider singleton from env.
  // With KYC_PROVIDER unset, /kyc/start fails closed (503). Production
  // routinely sets KYC_PROVIDER=sumsub; dev/test set =mock.
  await initKycProviderFromEnv(process.env);

  // HA / restart-safe: install the Redis-backed authority state for this env.
  // With REDIS_URL set this connects one shared client, installs the
  // cross-instance logout bus, and returns the client for the persistent panva
  // adapter + Redis nonce store; without it (dev) it warns and uses the in-memory
  // adapter/nonce/bus. assertProductionConfig already refused to start in
  // production if REDIS_URL was unset, so this only falls back to memory in dev.
  const redis = await initRedisFromEnv(process.env);

  const provider = await createProvider(ISSUER_URL, redis ? { redis } : {});
  const server = provider.listen(PORT, () => {
    // eslint-disable-next-line no-console
    console.log(
      `citrate-identity listening on ${ISSUER_URL} — discovery at ${ISSUER_URL}/.well-known/openid-configuration`,
    );
    void redeliverKycClaimsOnBoot();
  });

  // Clean shutdown: stop accepting connections, then close the shared Redis
  // client (and, via the live bus's own close, its dedicated subscriber). On a
  // rolling deploy this lets in-flight requests drain and releases the Redis
  // sockets instead of leaking them until the TCP timeout.
  const shutdown = (signal: string): void => {
    // eslint-disable-next-line no-console
    console.log(`[citrate-identity] ${signal} received — shutting down`);
    server.close(() => {
      void (async () => {
        try {
          const bus = getSessionBus();
          if (bus instanceof RedisSessionBus) await bus.close();
          if (redis) await redis.quit();
        } finally {
          process.exit(0);
        }
      })();
    });
  };
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  process.once('SIGINT', () => shutdown('SIGINT'));
}

/**
 * Lane TIER-064: once the listener is up, re-deliver verified decisions whose claim was never
 * written (kyc-claim-redeliver.ts). In-house KYC only; `KYC_REDELIVER_ON_BOOT=off` skips it. Logs
 * counts only. Never throws.
 */
async function redeliverKycClaimsOnBoot(): Promise<void> {
  if ((process.env.KYC_REDELIVER_ON_BOOT ?? '').trim().toLowerCase() === 'off') return;
  const p = getKycProvider();
  const webhookSecret = process.env.KYC_INHOUSE_WEBHOOK_SECRET ?? '';
  if (!(p instanceof InhouseKycProvider) || !webhookSecret) return;
  try {
    const sum = await redeliverMissingVerifiedClaims({
      cases: p.caseStore,
      claims: getKycStore(),
      userExists: async (sub) => (await getUserStore().findById(sub)) !== undefined,
      webhookSecret,
      deliver: (signed) => deliverKycDecision(signed),
    });
    // eslint-disable-next-line no-console
    console.log(
      `[kyc] claim re-delivery: ${sum.candidates} current verified, ${sum.delivered} delivered, ${sum.failed} failed, ` +
        `${sum.skippedHasClaim} already have a claim, ${sum.skippedNoAccount} without an account`,
    );
  } catch (e) {
    // eslint-disable-next-line no-console
    console.warn(`[kyc] claim re-delivery skipped: ${(e as Error).message}`);
  }
}

// Only auto-listen when run directly (tsx src/server.ts), not when imported by tests.
const invokedDirectly =
  process.argv[1] !== undefined && import.meta.url === `file://${process.argv[1]}`;
if (invokedDirectly) {
  main().catch((err) => {
    // eslint-disable-next-line no-console
    console.error('failed to start citrate-identity', err);
    process.exit(1);
  });
}
