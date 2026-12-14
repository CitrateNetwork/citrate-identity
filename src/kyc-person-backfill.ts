/**
 * TOK1B I1-2 backfill: bind cases that were VERIFIED before every verified path ran the
 * one-person step (admin adjudications before the fix; cases verified before the dedup gate
 * existed) to their deduplicated person. Without a person the membership gate
 * (`sbt/eligibility.ts` checkKycPerson) refuses `no_person` (or `not_adult` first, when no
 * adult document reading was recorded), so these members cannot register a membership
 * commitment or mint.
 *
 * Same code path as the engine and an adjudication: `bindVerifiedCaseToPerson`
 * (admin-kyc-actions.ts) -> `linkCaseToPerson` (kyc-person-link.ts) -> DedupGate.commit. The
 * attributes come only from the engine's document analyzer over the stored document; a case
 * the analyzer cannot read is counted `needs_reviewer_reading` and left for a reviewer.
 *
 * Only each user's LATEST case is considered: that is the case the membership gate reads, and
 * binding an older case of the same person would be refused as a duplicate anyway.
 *
 * Usage (inside the identity container, by the lead with owner approval):
 *   node dist/kyc-person-backfill.js                 dry run (default): read-only, counts only
 *   node dist/kyc-person-backfill.js --apply --expect=<N>
 *       binds; <N> must equal the dry run's `candidates` count, so a changed population stops it.
 *
 * Output is counts only: no case id, no user id, no attribute, no person id, no key.
 */

import { pathToFileURL } from 'node:url';

import { bindVerifiedCaseToPerson, type AdjudicationOnePerson } from './admin-kyc-actions.js';
import type { KycCaseStore, PgLike } from './kyc-cases-pg.js';
import type { DedupGate } from './kyc-dedup.js';
import type { DocumentReading } from './kyc-person-link.js';

export interface BackfillCounts {
  /** Non-tombstoned cases with status `verified`. */
  verified: number;
  /** Verified cases that are not their user's latest case (the gate never reads them). */
  superseded: number;
  /** Latest verified cases already bound to a person. */
  linked: number;
  /** Latest verified cases past their expiry (a fresh verification is needed, not a backfill). */
  expired: number;
  /** Latest verified unbound cases with no captured document: nothing to read; re-verification needed. */
  no_document: number;
  /** Latest verified unbound cases with a document: what --apply works on. */
  candidates: number;
  /** Candidates by stored adult check (`none` = the engine never ran on the case). */
  candidates_adult: Record<'adult' | 'minor' | 'unknown' | 'none', number>;
}

export interface BackfillApplyCounts {
  bound: Record<string, number>;
  refused: Record<string, number>;
}

interface Row {
  case_id: string;
  external_user_id: string;
  status: string;
  expires_at: string | number | null;
  created_at: string | number;
}

/** The latest verified case of each user, plus the counts. Read-only. */
async function survey(
  pool: PgLike,
  now: number,
): Promise<{ counts: BackfillCounts; candidateIds: string[] }> {
  const all = (
    await pool.query(
      `SELECT case_id, external_user_id, status, expires_at, created_at FROM kyc_cases
       WHERE tombstoned_at IS NULL ORDER BY created_at ASC, case_id ASC`,
    )
  ).rows as unknown as Row[];
  const latest = new Map<string, Row>();
  for (const r of all) latest.set(r.external_user_id, r); // ascending: the last one wins
  const verified = all.filter((r) => r.status === 'verified');
  const latestVerified = [...latest.values()].filter((r) => r.status === 'verified');

  const linkedIds = new Set(
    ((await pool.query('SELECT case_id FROM kyc_dedup_case_links')).rows as { case_id: string }[]).map((r) => String(r.case_id)),
  );
  const docIds = new Set(
    (
      (
        await pool.query(
          `SELECT DISTINCT case_id FROM kyc_evidence
           WHERE kind IN ('document', 'document-back') AND ciphertext IS NOT NULL`,
        )
      ).rows as { case_id: string }[]
    ).map((r) => String(r.case_id)),
  );
  const adultOf = new Map(
    ((await pool.query('SELECT case_id, result FROM kyc_adult_checks')).rows as { case_id: string; result: string }[]).map(
      (r) => [String(r.case_id), String(r.result)],
    ),
  );

  const counts: BackfillCounts = {
    verified: verified.length,
    superseded: verified.length - latestVerified.length,
    linked: 0,
    expired: 0,
    no_document: 0,
    candidates: 0,
    candidates_adult: { adult: 0, minor: 0, unknown: 0, none: 0 },
  };
  const candidateIds: string[] = [];
  for (const r of latestVerified) {
    if (linkedIds.has(r.case_id)) counts.linked++;
    else if (r.expires_at !== null && Number(r.expires_at) <= now) counts.expired++;
    else if (!docIds.has(r.case_id)) counts.no_document++;
    else {
      counts.candidates++;
      const a = adultOf.get(r.case_id);
      counts.candidates_adult[a === 'adult' || a === 'minor' || a === 'unknown' ? a : 'none']++;
      candidateIds.push(r.case_id);
    }
  }
  return { counts, candidateIds };
}

/** Dry run: counts only, inside a READ ONLY transaction. Needs no key and decrypts nothing. */
export async function backfillDryRun(pool: PgLike & { connect?: () => Promise<PgLike & { release(): void }> }, now = Date.now()): Promise<BackfillCounts> {
  const client = pool.connect ? await pool.connect() : undefined;
  const q: PgLike = client ?? pool;
  try {
    if (client) await q.query('BEGIN READ ONLY');
    return (await survey(q, now)).counts;
  } finally {
    if (client) {
      await q.query('ROLLBACK').catch(() => undefined);
      client.release();
    }
  }
}

/**
 * Apply: bind each candidate through `bindVerifiedCaseToPerson`. Refuses to start unless
 * `expect` equals the current candidate count. Never changes a case's decision or expiry.
 */
export async function backfillApply(deps: {
  pool: PgLike;
  store: KycCaseStore;
  gate: DedupGate;
  readDocument: (caseId: string) => Promise<DocumentReading | undefined>;
  expect: number;
  now?: number;
}): Promise<{ counts: BackfillCounts; result: BackfillApplyCounts }> {
  const now = deps.now ?? Date.now();
  const { counts, candidateIds } = await survey(deps.pool, now);
  if (counts.candidates !== deps.expect) {
    throw new Error(`candidate count is ${counts.candidates}, not the expected ${deps.expect}; re-run the dry run`);
  }
  const op: AdjudicationOnePerson = { gate: deps.gate, required: true, readDocument: deps.readDocument };
  const result: BackfillApplyCounts = { bound: {}, refused: {} };
  const inc = (m: Record<string, number>, k: string) => (m[k] = (m[k] ?? 0) + 1);
  for (const caseId of candidateIds) {
    let r: Awaited<ReturnType<typeof bindVerifiedCaseToPerson>>;
    try {
      r = await bindVerifiedCaseToPerson(deps.store, caseId, op, now);
    } catch {
      inc(result.refused, 'error');
      continue;
    }
    if (r.ok) inc(result.bound, r.outcome);
    // A case the analyzer cannot read (or reads as not adult) needs a reviewer's reading.
    else inc(result.refused, refusalKey(r.error));
  }
  return { counts, result };
}

/** A count key for a refusal: codes only (the one-person reason is a code, never an attribute). */
function refusalKey(error: string): string {
  if (error === 'document_reading_required' || error === 'adult_check_not_passed') return 'needs_reviewer_reading';
  if (error.startsWith('one_person_check_refused:')) return error;
  return error.split(':')[0]; // e.g. 'adult_check_minor', 'no_document_captured'
}

function parseArgs(argv: string[]): { apply: boolean; expect?: number } {
  const apply = argv.includes('--apply');
  const e = argv.find((a) => a.startsWith('--expect='));
  const expect = e ? Number(e.slice('--expect='.length)) : undefined;
  for (const a of argv) {
    if (a !== '--apply' && !a.startsWith('--expect=')) throw new Error(`unknown argument ${a}`);
  }
  if (apply && (expect === undefined || !Number.isInteger(expect) || expect < 0)) {
    throw new Error('--apply needs --expect=<candidates from the dry run>');
  }
  return { apply, ...(expect !== undefined ? { expect } : {}) };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const db = process.env.DATABASE_URL?.trim();
  if (!db) throw new Error('DATABASE_URL is unset');
  const { Pool } = await import('pg');
  const pool = new Pool({ connectionString: db, max: 2 });
  try {
    if (!args.apply) {
      // eslint-disable-next-line no-console
      console.log(JSON.stringify({ mode: 'dry-run', ...(await backfillDryRun(pool)) }));
      return;
    }
    const { KycCaseStore } = await import('./kyc-cases-pg.js');
    const { masterKeyFromEnv, unwrapDek, openBytes } = await import('./kyc-crypto.js');
    const { getDedupGate } = await import('./kyc-dedup-key-file.js');
    const { inferenceAnalyzersFromEnv } = await import('./kyc-inference-client.js');
    const { documentReaderOf } = await import('./kyc-person-link.js');
    const gate = await getDedupGate();
    if (!gate) throw new Error('the one-person gate is off (KYC_DEDUP_GATE=off); nothing to bind against');
    const analyzer = inferenceAnalyzersFromEnv(process.env).document;
    if (!analyzer) throw new Error('KYC_INFERENCE_URL is unset: no document analyzer to read the stored documents');
    const store = new KycCaseStore(pool);
    const master = masterKeyFromEnv(process.env);
    const getDek = async (id: string) => {
      const c = await store.getCase(id);
      return c ? unwrapDek(c.wrappedDek, master) : null;
    };
    const out = await backfillApply({
      pool,
      store,
      gate,
      readDocument: documentReaderOf({ store, getDek, analyzer, openBytes }),
      expect: args.expect!,
    });
    master.fill(0);
    // eslint-disable-next-line no-console
    console.log(JSON.stringify({ mode: 'apply', ...out.counts, ...out.result }));
  } finally {
    await pool.end();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e: unknown) => {
    // eslint-disable-next-line no-console
    console.error(`[kyc-person-backfill] ${(e as Error).message}`);
    process.exit(1);
  });
}
