/**
 * The one place that decides whether this process is running in production. Two questions,
 * two rules, used by every gate in the service:
 *
 *   - {@link isProductionEnv}: the environment SAYS production (NODE_ENV or CITRATE_ENV is
 *     `production`). Used where production adds requirements.
 *   - {@link isRecognisedNonProduction}: the environment NAMES itself as a recognised
 *     non-production one. Used where a non-production-only behaviour is being asked for:
 *     an unset, empty, misspelt or unknown value counts as production (an allow-list).
 */
interface EnvLike {
  NODE_ENV?: string | undefined;
  CITRATE_ENV?: string | undefined;
}

/** NODE_ENV or CITRATE_ENV is exactly `production`. */
export function isProductionEnv(env: EnvLike): boolean {
  return env.NODE_ENV === 'production' || env.CITRATE_ENV === 'production';
}

/** The only NODE_ENV values that name a non-production environment. */
const NON_PRODUCTION_NODE_ENVS: ReadonlySet<string> = new Set(['test', 'development']);
/** The only CITRATE_ENV values (besides unset) that do. */
const NON_PRODUCTION_CITRATE_ENVS: ReadonlySet<string> = new Set(['', 'test', 'development']);

/**
 * True only when the environment NAMES itself as a recognised non-production one: NODE_ENV is
 * exactly `test` or `development` (case and surrounding space ignored), and CITRATE_ENV is
 * unset or one of the same. Anything else is production: an unset or empty NODE_ENV, a
 * misspelt or unknown value, `staging`, and of course `production`.
 */
export function isRecognisedNonProduction(env: EnvLike): boolean {
  const node = (env.NODE_ENV ?? '').trim().toLowerCase();
  const citrate = (env.CITRATE_ENV ?? '').trim().toLowerCase();
  return NON_PRODUCTION_NODE_ENVS.has(node) && NON_PRODUCTION_CITRATE_ENVS.has(citrate);
}
