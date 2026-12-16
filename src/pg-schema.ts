/**
 * One owner for schema creation at boot (R-2, 0.6.2 devnet).
 *
 * Several boot tasks create the same Postgres tables on their own pools: the membership routes
 * (`sbt/kyc-status-routes.ts`), the one-person gate (`kyc-dedup-key-file.ts`), the STARK
 * attestor and the starter faucet (both started in the background). Two concurrent
 * `CREATE TABLE` statements for one table collide in the catalog
 * (`duplicate key value violates unique constraint "pg_type_typname_nsp_index"`), and the loser
 * threw. Every store's `ensureSchema` now runs through {@link serializeSchema}:
 *
 *   - in this process, one schema step at a time (a re-entrant queue), so the boot tasks never
 *     race each other;
 *   - a step that still loses a create race (another process creating the same table, such as a
 *     second instance booting on the same database) is run again after a short wait: the other
 *     creator has committed by the time Postgres reports the collision, so the re-run finds the
 *     object and goes on. Every `ensureSchema` is idempotent (probe or IF NOT EXISTS), so a
 *     re-run is safe.
 *
 * Any other failure is thrown at once, unchanged.
 */
import { AsyncLocalStorage } from 'node:async_hooks';

/** The catalog indexes two concurrent creators of one name collide on. */
const CATALOG_NAME_INDEXES = new Set(['pg_type_typname_nsp_index', 'pg_class_relname_nsp_index', 'pg_namespace_nspname_index']);

/**
 * True when a Postgres error means another session created the same object at the same time:
 * a unique violation on a catalog name index (23505), duplicate_table (42P07) or
 * duplicate_object (42710). A unique violation on any other index is a real conflict.
 */
export function isConcurrentCreateError(e: unknown): boolean {
  if (!e || typeof e !== 'object') return false;
  const { code, constraint } = e as { code?: unknown; constraint?: unknown };
  if (code === '42P07' || code === '42710') return true;
  return code === '23505' && typeof constraint === 'string' && CATALOG_NAME_INDEXES.has(constraint);
}

export interface SerializeSchemaOptions {
  /** Runs in all for a step that keeps losing a create race. Default 5. */
  attempts?: number;
  /** First wait before a re-run, doubled each time. Default 50 ms. */
  baseDelayMs?: number;
}

const holding = new AsyncLocalStorage<true>();
let tail: Promise<unknown> = Promise.resolve();

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

async function runWithRetry<T>(fn: () => Promise<T>, opts: SerializeSchemaOptions): Promise<T> {
  const attempts = Math.max(1, opts.attempts ?? 5);
  const base = opts.baseDelayMs ?? 50;
  for (let i = 1; ; i += 1) {
    try {
      return await fn();
    } catch (e) {
      if (i >= attempts || !isConcurrentCreateError(e)) throw e;
      await sleep(base * 2 ** (i - 1));
    }
  }
}

/**
 * Run a schema step (CREATE / ALTER / index) alone in this process, re-running it when it loses a
 * create race to another process. A step started from inside another step runs at once (the
 * outer one already holds the queue).
 */
export function serializeSchema<T>(fn: () => Promise<T>, opts: SerializeSchemaOptions = {}): Promise<T> {
  if (holding.getStore()) return runWithRetry(fn, opts);
  const run = tail.then(() => holding.run(true, () => runWithRetry(fn, opts)));
  // The queue moves on whether the step passed or failed; the caller still sees its own result.
  tail = run.catch(() => undefined);
  return run;
}

/**
 * How long a pool waits for a new Postgres connection before it fails (#118). Without it a
 * connect that never answers waits forever, and with schema steps serialized one hung boot
 * step would hold every later one. A failed connect fails the step, and the caller's own
 * handling (the background retry of the membership routes and the starter faucet) takes over.
 */
export const PG_CONNECT_TIMEOUT_MS = 10_000;

/** Options for a service pool: the connection string plus the bounded connect timeout. */
export function pgPoolOptions(connectionString: string): { connectionString: string; connectionTimeoutMillis: number } {
  return { connectionString, connectionTimeoutMillis: PG_CONNECT_TIMEOUT_MS };
}
