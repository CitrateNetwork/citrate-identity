/**
 * KycProvider selection + factory.
 *
 * Caller code never imports a concrete adapter. It imports
 * {@link selectKycProvider} from this module and binds by env.
 *
 * The factory enforces three invariants:
 *
 *   1. `KYC_PROVIDER` env names the adapter. Unknown name → error.
 *   2. The `mock` adapter refuses to load in production (NODE_ENV ===
 *      'production' or CITRATE_ENV === 'production').
 *   3. The `clear` adapter refuses to load in production until the
 *      partnership closes and the stub is replaced.
 *
 * See `ADR-2026-06-05-kyc-vendor-order` and
 * `ADR-2026-06-05-kyc-provider-abstraction`.
 */

import { ClearKycProvider, type ClearKycProviderConfig } from './clear.js';
import { InhouseKycProvider, type InhouseKycProviderConfig } from './inhouse.js';
import { MockKycProvider, type MockKycProviderConfig } from './mock.js';
import type { KycProvider } from './types.js';
import { masterKeyFromEnv } from '../kyc-crypto.js';
import { KycPqEscrow, PgPqEscrowStore, PQ_ESCROW_FLAG } from '../kyc-pq-escrow.js';
import { KycCaseStore } from '../kyc-cases-pg.js';
import { startRetentionScheduler } from '../kyc-retention.js';
import { KycAuditLog, setKycAuditLog } from '../kyc-audit-pg.js';
import { initSanctionsFromEnv } from '../kyc-sanctions.js';
import { isProductionEnv } from '../production-env.js';

export * from './types.js';
export { KYC_LEVELS, type KycLevel, isKycLevel } from './level-hints.js';
export { ClearKycProvider, ClearAdapterNotImplementedError } from './clear.js';
export { MockKycProvider } from './mock.js';
export { InhouseKycProvider } from './inhouse.js';

// Sumsub removed (VERI-S5 / ADR-2026-07-01-kyc-inhouse-provider): the in-house
// server-blind provider replaces it; CLEAR remains the future official primary.
export type KycProviderName = 'clear' | 'mock' | 'inhouse';

/**
 * Per-provider config bag the factory accepts. Production callers populate
 * only the field for the active provider; the rest can be omitted.
 */
export interface KycProviderFactoryEnv {
  provider: KycProviderName | string | undefined;
  isProduction: boolean;
  clear?: ClearKycProviderConfig;
  mock?: MockKycProviderConfig;
  inhouse?: InhouseKycProviderConfig;
}

/**
 * Process-wide KycProvider singleton. The `/kyc/start` route reads from
 * this at request time. Tests can swap via {@link setKycProvider} to
 * drive a deterministic mock without touching env. Mirrors the
 * `getKycStore` / `setKycStore` pattern in src/kyc.ts.
 *
 * Undefined until {@link initKycProviderFromEnv} runs; that's how the
 * route can tell KYC is unconfigured and return a fail-closed 503.
 */
let liveKycProvider: KycProvider | undefined;

/** The live KYC vendor adapter the user-facing routes call. */
export function getKycProvider(): KycProvider | undefined {
  return liveKycProvider;
}

/** Swap the live KYC vendor adapter (production wiring / tests). */
export function setKycProvider(provider: KycProvider | undefined): void {
  liveKycProvider = provider;
}

/**
 * Install the right KycProvider for the running environment, called
 * once at server boot. Mirrors {@link initKycStoreFromEnv}:
 *
 *   - `KYC_PROVIDER=inhouse` → build the {@link InhouseKycProvider} (the
 *     server-blind Citrate verifier) from `KYC_MASTER_KEY`,
 *     `KYC_SESSION_SECRET`, `KYC_INHOUSE_WEBHOOK_SECRET`, and the case store
 *     over `DATABASE_URL`. See ADR-2026-07-01-kyc-inhouse-provider.
 *   - `KYC_PROVIDER=mock` → install a {@link MockKycProvider}. Refuses
 *     in production via the factory.
 *   - `KYC_PROVIDER` unset → leave the singleton undefined; the
 *     `/kyc/start` route returns 503 with a clear "KYC not configured"
 *     reason. In production the upstream config gate refuses to boot
 *     before reaching here.
 */
export async function initKycProviderFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): Promise<KycProvider | undefined> {
  const name = env.KYC_PROVIDER?.trim();
  if (!name) {
    // eslint-disable-next-line no-console
    console.warn(
      '[citrate-identity] KYC_PROVIDER unset — /kyc/start will return 503 ' +
        '(KYC not configured). Set KYC_PROVIDER=inhouse for production or ' +
        '=mock for dev/test to enable user-facing identity verification.',
    );
    setKycProvider(undefined);
    return undefined;
  }
  const isProduction =
    isProductionEnv(env);

  const factoryEnv: KycProviderFactoryEnv = {
    provider: name,
    isProduction,
  };

  if (name === 'mock') {
    factoryEnv.mock = { mode: 'sandbox' };
  } else if (name === 'clear') {
    factoryEnv.clear = { mode: isProduction ? 'prod' : 'sandbox' };
  } else if (name === 'inhouse') {
    const databaseUrl = env.DATABASE_URL;
    const sessionSecret = env.KYC_SESSION_SECRET;
    const webhookSecret = env.KYC_INHOUSE_WEBHOOK_SECRET;
    if (!databaseUrl || !sessionSecret || !webhookSecret) {
      throw new Error(
        'KYC_PROVIDER=inhouse requires DATABASE_URL, KYC_SESSION_SECRET, and ' +
          'KYC_INHOUSE_WEBHOOK_SECRET (plus KYC_MASTER_KEY). See VERI-S1 / ' +
          'ADR-2026-07-01-kyc-inhouse-provider.',
      );
    }
    // Master key is validated here (fail-closed if unset/wrong length).
    const masterKey = masterKeyFromEnv(env);
    const store = await KycCaseStore.connect(databaseUrl);
    // L9-WP17: post-quantum escrow of case DEKs, behind KYC_PQ_ESCROW=1 (off until the owner's
    // offline recovery key exists); on with no valid key refuses to boot.
    let pqEscrow: KycPqEscrow | undefined;
    if (env[PQ_ESCROW_FLAG]?.trim() === '1') {
      const { Pool } = await import('pg');
      const escrowStore = new PgPqEscrowStore(new Pool({ connectionString: databaseUrl }));
      await escrowStore.ensureSchema();
      pqEscrow = KycPqEscrow.fromEnv(env, escrowStore);
    }
    // Boot the retention/destruction sweep (VERI-S1-WP4). Unref'd timer — never
    // keeps the process alive on its own; sweeps tier-2 biometrics + tier-1 expiry.
    startRetentionScheduler(store);
    // Boot the immutable audit log (VERI-S4) that the admin routes write to.
    setKycAuditLog(await KycAuditLog.connect(databaseUrl));
    // Boot the sanctions screener (VERI-S3-WP3): load the DB snapshot + daily CSL refresh.
    // Fire-and-forget so a slow/failed feed fetch never blocks boot (screening degrades to
    // the last snapshot, or empty on a first-ever boot until the fetch completes).
    void initSanctionsFromEnv(databaseUrl);
    // Use `||` (not `??`): compose passes `${VAR:-}` as an EMPTY STRING, not
    // undefined, so `??` would keep the empty value → a relative redirect that
    // bounces back to /kyc/start. Trim + `||` falls through empties to the default.
    const captureBaseUrl =
      env.KYC_CAPTURE_BASE_URL?.trim() ||
      `${(env.ISSUER_URL?.trim() || 'http://localhost:3000').replace(/\/+$/, '')}/verify`;
    factoryEnv.inhouse = {
      mode: isProduction ? 'prod' : 'sandbox',
      store,
      masterKey,
      sessionSecret,
      webhookSecret,
      captureBaseUrl,
      ...(env.KYC_RETENTION_DAYS ? { retentionDays: Number(env.KYC_RETENTION_DAYS) } : {}),
      ...(pqEscrow ? { pqEscrow } : {}),
    };
  }

  const provider = selectKycProvider(factoryEnv);
  setKycProvider(provider);
  return provider;
}

/**
 * Build a {@link KycProvider} instance for the active env. Throws with a
 * clear, fail-closed message on any misconfiguration — caller is
 * `assertProductionConfig` style code in `server.ts`.
 */
export function selectKycProvider(env: KycProviderFactoryEnv): KycProvider {
  const name = env.provider;
  if (!name) {
    throw new Error(
      'KYC_PROVIDER is not set. Set KYC_PROVIDER=inhouse (production) or =mock (dev/test).',
    );
  }

  switch (name as KycProviderName) {
    case 'clear': {
      if (env.isProduction) {
        throw new Error(
          'KYC_PROVIDER=clear refuses to boot in production until the CLEAR adapter ' +
            'is implemented (see ADR-2026-06-05-kyc-vendor-order). Use KYC_PROVIDER=inhouse.',
        );
      }
      if (!env.clear) {
        throw new Error('KYC_PROVIDER=clear but CLEAR config is missing');
      }
      return new ClearKycProvider(env.clear);
    }

    case 'mock': {
      if (env.isProduction) {
        throw new Error(
          'KYC_PROVIDER=mock refuses to boot in production. The mock provider is ' +
            'dev/test only.',
        );
      }
      return new MockKycProvider(env.mock);
    }

    case 'inhouse': {
      if (!env.inhouse) {
        throw new Error('KYC_PROVIDER=inhouse but in-house config is missing');
      }
      return new InhouseKycProvider(env.inhouse);
    }

    default:
      throw new Error(
        `KYC_PROVIDER="${name}" is not a recognised provider. ` +
          'Expected one of: inhouse, clear, mock.',
      );
  }
}
