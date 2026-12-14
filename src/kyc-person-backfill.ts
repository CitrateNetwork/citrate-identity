/**
 * TOK1B I1-2 backfill: bind cases that were VERIFIED before every verified path ran the
 * one-person step (admin adjudications before the fix; cases verified before the dedup gate
 * existed) to their deduplicated person. Without a person the membership gate
 * (`sbt/eligibility.ts` checkKycPerson) refuses `no_person` (or `not_adult` first, when no
 * adult document reading was recorded), so these members cannot register a membership
 * commitment or mint.
 *
 * Same code path as the engine and an adjudication: `bindVerifiedCaseToPerson`
 * (admin-kyc-actions.ts) -> `linkCaseToPerson` (kyc-person-link.ts) -> DedupGate.commit, one
 * transaction per case under the case lock. The attributes come only from the engine's document
 * analyzer over the stored document (an authentic reading).
 *
 * What --apply binds, and what it leaves exactly as it is:
 *   - only each user's LATEST case (the case the membership gate reads);
 *   - only a case that meets what the engine path needs and that is on record: the engine ran
 *     on it (it has an adult-check row, and that row is not `minor`) and its screening result is
 *     `clear`. A case the engine never ran on, or whose screening is not clear, is counted and
 *     left alone (the member verifies again). The liveness result is not stored, so it is not
 *     re-checked here: for a hand-approved case the reviewer's approval stands for it;
 *   - status, tombstone, expiry and "still the latest case" are read again per case, under the
 *     lock, at the moment of the bind;
 *   - a case the analyzer cannot read, or reads as under 18, is counted and NOTHING is written
 *     for it: no adult row, no decision, no expiry. The member verifies again;
 *   - a bind never changes the case's decision, `verifiedAt` or `expiresAt`;
 *   - every bind writes an audit row (`case.person.backfill`, actor = `--operator`) in the same
 *     transaction as the person;
 *   - `--operator` must be one of the admin subjects (KYC_ADMIN_SUBS). The operator never binds
 *     a case of their own (same subject, or a subject the service's records link to them:
 *     kyc-subject-link.ts); such a case is counted `operator_is_case_owner` and left alone;
 *   - a case whose latest recorded approval was written by its own member is counted
 *     `self_approved_not_bound` and left alone: it is reported, never bound here;
 *   - a case whose capture evidence is newer than its decision is counted
 *     `evidence_changed_since_decision` and left alone.
 *
 * The audit chain is verified (read-only) before the first bind and after the last one, and
 * both results are printed. Run `node dist/kyc-audit-verify.js` on its own for the same check.
 *
 * Usage (inside the identity container, by the lead with owner approval, with the admin
 * console idle; see docs/KYC_PERSON_LINK_DEPLOY.md):
 *   node dist/kyc-person-backfill.js                 dry run (default): read-only, counts only
 *   node dist/kyc-person-backfill.js --apply --expect=<N> --operator=<admin subject>
 *       binds; <N> must equal the dry run's `candidates` count, so a changed population stops it.
 *
 * Output is counts only: no case id, no user id, no attribute, no person id, no key.
 */

import { pathToFileURL } from 'node:url';

import { bindVerifiedCaseToPerson } from './admin-kyc-actions.js';
import type { KycAuditLog } from './kyc-audit-pg.js';
import type { KycCase, KycCaseStore, PgLike } from './kyc-cases-pg.js';
import type { DedupGate } from './kyc-dedup.js';
import type { DocumentReading } from './kyc-person-link.js';
import { sameSubject, type SubjectLinkage } from './kyc-subject-link.js';

export interface ChainCheck {
  ok: boolean;
  count: number;
  breaks: number;
}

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
  /**
   * Candidates that meet the engine path's preconditions on record (the engine ran, the stored
   * adult check is not `minor`, screening is `clear`): the only ones --apply will try to bind.
   */
  candidates_eligible: number;
  /**
   * Candidates whose latest recorded approval was written under the case's own subject. Counted
   * here by subject equality only; --apply also follows recorded links between subjects. These
   * are reported and never bound.
   */
  candidates_self_approved: number;
}

export interface BackfillApplyCounts {
  bound: Record<string, number>;
  refused: Record<string, number>;
}

interface Row {
  case_id: string;
  external_user_id: string;
  status: string;
  screening_result: string | null;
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
      `SELECT case_id, external_user_id, status, screening_result, expires_at, created_at FROM kyc_cases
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
    candidates_eligible: 0,
    candidates_self_approved: 0,
  };
  // The latest recorded approval of each case (ascending, so the last one wins). Actors only.
  const approvedBy = new Map<string, string>();
  for (const r of (
    await pool.query(`SELECT case_id, actor, detail FROM kyc_audit WHERE action = 'case.adjudicate' ORDER BY at ASC, audit_id ASC`)
  ).rows as { case_id: string | null; actor: string; detail: string | null }[]) {
    if (!r.case_id) continue;
    let decision: unknown;
    try {
      decision = r.detail ? (JSON.parse(String(r.detail)) as { decision?: unknown }).decision : undefined;
    } catch {
      decision = undefined;
    }
    if (decision === 'verified') approvedBy.set(String(r.case_id), String(r.actor));
  }
  const candidateIds: string[] = [];
  for (const r of latestVerified) {
    if (linkedIds.has(r.case_id)) counts.linked++;
    else if (r.expires_at !== null && Number(r.expires_at) <= now) counts.expired++;
    else if (!docIds.has(r.case_id)) counts.no_document++;
    else {
      counts.candidates++;
      const a = adultOf.get(r.case_id);
      counts.candidates_adult[a === 'adult' || a === 'minor' || a === 'unknown' ? a : 'none']++;
      if (ineligibility(a ?? null, r.screening_result) === null) counts.candidates_eligible++;
      const approver = approvedBy.get(r.case_id);
      if (approver !== undefined && sameSubject(approver, r.external_user_id)) counts.candidates_self_approved++;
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
 * Why a verified case does not meet the engine path's preconditions on record, or null when it
 * does. The engine verifies only a case it ran on, with a clear screening and an adult document
 * reading; the adult reading itself is taken again from the document at the bind.
 */
function ineligibility(storedAdult: string | null, screeningResult: string | null | undefined): string | null {
  if (storedAdult === null) return 'engine_never_ran';
  if (storedAdult === 'minor') return 'stored_adult_minor';
  if (screeningResult !== 'clear') return 'screening_not_clear';
  return null;
}

/**
 * Apply: bind each candidate through `bindVerifiedCaseToPerson`. Refuses to start unless
 * `expect` equals the current candidate count. Never changes a case's decision or expiry, and
 * writes nothing for a case it does not bind.
 */
export async function backfillApply(deps: {
  pool: PgLike;
  store: KycCaseStore;
  audit: KycAuditLog;
  gate: DedupGate;
  readDocument: (caseId: string) => Promise<DocumentReading | undefined>;
  declaredDob?: (caseId: string) => Promise<string | undefined>;
  /** The admin subject running the backfill: the actor of every audit row. Must be in `adminSubs`. */
  operator: string;
  /** The admin subjects (KYC_ADMIN_SUBS). */
  adminSubs: string[];
  /** The recorded links between subjects, so the operator never binds a case of their own. */
  linkage?: SubjectLinkage;
  expect: number;
  now?: number;
}): Promise<{ counts: BackfillCounts; result: BackfillApplyCounts; chain: { before: ChainCheck; after: ChainCheck } }> {
  const now = deps.now ?? Date.now();
  if (!deps.operator.trim()) throw new Error('an operator (admin subject) is required: it is the actor of the audit rows');
  if (!deps.adminSubs.some((a) => sameSubject(a, deps.operator))) {
    throw new Error('the operator is not one of the admin subjects (KYC_ADMIN_SUBS); refusing');
  }
  const chainOf = async (): Promise<ChainCheck> => {
    const v = await deps.audit.verifyChain();
    return { ok: v.ok, count: v.count, breaks: v.breaks };
  };
  const before = await chainOf();
  const { counts, candidateIds } = await survey(deps.pool, now);
  if (counts.candidates !== deps.expect) {
    throw new Error(`candidate count is ${counts.candidates}, not the expected ${deps.expect}; re-run the dry run`);
  }
  const result: BackfillApplyCounts = { bound: {}, refused: {} };
  const inc = (m: Record<string, number>, k: string) => (m[k] = (m[k] ?? 0) + 1);
  for (const caseId of candidateIds) {
    let r: Awaited<ReturnType<typeof bindVerifiedCaseToPerson>>;
    try {
      r = await bindVerifiedCaseToPerson(deps.store, deps.audit, {
        actor: deps.operator,
        caseId,
        now,
        onePerson: { gate: deps.gate, required: true, readDocument: deps.readDocument, ...(deps.declaredDob ? { declaredDob: deps.declaredDob } : {}) },
        // Read under the case lock, at the moment of the bind.
        eligible: async (c: KycCase, s: KycCaseStore) => ineligibility(await s.getAdultCheck(c.caseId), c.screeningResult),
        ...(deps.linkage ? { linkage: deps.linkage } : {}),
        reportSelfApproved: true,
      });
    } catch {
      inc(result.refused, 'error');
      continue;
    }
    if (r.ok) inc(result.bound, r.outcome);
    else inc(result.refused, refusalKey(r.error));
  }
  return { counts, result, chain: { before, after: await chainOf() } };
}

/** A count key for a refusal: codes only (the one-person reason is a code, never an attribute). */
function refusalKey(error: string): string {
  // A case the analyzer cannot read: the member verifies again with a readable document.
  if (error === 'document_unreadable_reverify_required' || error === 'adult_check_not_passed') return 'needs_reverification';
  if (error.startsWith('adult_check_minor')) return 'analyzer_read_minor';
  if (error.startsWith('one_person_check_refused:')) return error;
  return error.split(':')[0]; // e.g. 'engine_never_ran', 'case_not_verified', 'no_document_captured'
}

/** Usage error: the message is the usage line, not a failure of the run. */
export class BackfillUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BackfillUsageError';
  }
}

const USAGE = 'usage: kyc-person-backfill [--apply --expect=<candidates from the dry run> --operator=<admin subject>]';

export function parseArgs(argv: string[]): { apply: boolean; expect?: number; operator?: string } {
  let apply = false;
  let expect: number | undefined;
  let operator: string | undefined;
  for (const a of argv) {
    if (a === '--apply') apply = true;
    else if (a.startsWith('--expect=')) {
      const v = a.slice('--expect='.length);
      // Digits only: an empty value, a sign, an exponent or a fraction is a usage error.
      if (!/^\d+$/.test(v) || !Number.isSafeInteger(Number(v))) throw new BackfillUsageError(`--expect needs a whole number. ${USAGE}`);
      expect = Number(v);
    } else if (a.startsWith('--operator=')) {
      const v = a.slice('--operator='.length).trim();
      if (!v || v.length > 200) throw new BackfillUsageError(`--operator needs an admin subject. ${USAGE}`);
      operator = v;
    } else throw new BackfillUsageError(`unknown argument ${a}. ${USAGE}`);
  }
  if (apply && expect === undefined) throw new BackfillUsageError(`--apply needs --expect. ${USAGE}`);
  if (apply && operator === undefined) throw new BackfillUsageError(`--apply needs --operator. ${USAGE}`);
  return { apply, ...(expect !== undefined ? { expect } : {}), ...(operator !== undefined ? { operator } : {}) };
}

/**
 * The apply run with its key material: `master` (the KYC master key) is zeroed on EVERY exit,
 * also when the run throws, and so is each per-case key once its case is done.
 */
export async function runApply(deps: {
  pool: PgLike;
  store: KycCaseStore;
  audit: KycAuditLog;
  gate: DedupGate;
  master: Buffer;
  unwrapDek: (wrapped: string, master: Buffer) => Buffer;
  openBytes: (ciphertext: string, dek: Buffer) => Buffer;
  analyzer: { analyze(input: { docImage: Buffer }): Promise<{ authentic: boolean; extracted?: DocumentReading }> };
  operator: string;
  adminSubs: string[];
  linkage?: SubjectLinkage;
  expect: number;
  now?: number;
}): Promise<{ counts: BackfillCounts; result: BackfillApplyCounts; chain: { before: ChainCheck; after: ChainCheck } }> {
  const { documentReaderOf, declaredDobReaderOf } = await import('./kyc-person-link.js');
  const issued: Buffer[] = [];
  const getDek = async (id: string) => {
    const c = await deps.store.getCase(id);
    if (!c) return null;
    const dek = deps.unwrapDek(c.wrappedDek, deps.master);
    issued.push(dek);
    return dek;
  };
  /** Run a per-case read, then zero the per-case keys it was handed. */
  const scoped = <T>(read: (id: string) => Promise<T>) => async (id: string): Promise<T> => {
    try {
      return await read(id);
    } finally {
      for (const k of issued.splice(0)) k.fill(0);
    }
  };
  try {
    return await backfillApply({
      pool: deps.pool,
      store: deps.store,
      audit: deps.audit,
      gate: deps.gate,
      readDocument: scoped(documentReaderOf({ store: deps.store, getDek, analyzer: deps.analyzer, openBytes: deps.openBytes })),
      declaredDob: scoped(declaredDobReaderOf({ store: deps.store, getDek })),
      operator: deps.operator,
      adminSubs: deps.adminSubs,
      ...(deps.linkage ? { linkage: deps.linkage } : {}),
      expect: deps.expect,
      ...(deps.now !== undefined ? { now: deps.now } : {}),
    });
  } finally {
    for (const k of issued.splice(0)) k.fill(0);
    deps.master.fill(0);
  }
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const db = process.env.DATABASE_URL?.trim();
  if (!db) throw new Error('DATABASE_URL is unset');
  const { Pool } = await import('pg');
  const pool = new Pool({ connectionString: db, max: 2 });
  try {
    const { KycAuditLog } = await import('./kyc-audit-pg.js');
    if (!args.apply) {
      const v = await new KycAuditLog(pool).verifyChain(); // a read
      // eslint-disable-next-line no-console
      console.log(JSON.stringify({ mode: 'dry-run', ...(await backfillDryRun(pool)), audit_chain: { ok: v.ok, count: v.count, breaks: v.breaks } }));
      return;
    }
    const { KycCaseStore } = await import('./kyc-cases-pg.js');
    const { parseAdminSubs } = await import('./aa/bundler-keys.js');
    const { subjectLinkageOf } = await import('./kyc-subject-link.js');
    const { PgWalletRegistry } = await import('./wallet-registry-pg.js');
    const { PgUserStore } = await import('./auth/users-pg.js');
    const adminSubs = parseAdminSubs(process.env.KYC_ADMIN_SUBS);
    if (!adminSubs.some((a) => sameSubject(a, args.operator!))) {
      throw new BackfillUsageError(`--operator must be one of the admin subjects (KYC_ADMIN_SUBS). ${USAGE}`);
    }
    const { masterKeyFromEnv, unwrapDek, openBytes } = await import('./kyc-crypto.js');
    const { getDedupGate } = await import('./kyc-dedup-key-file.js');
    const { inferenceAnalyzersFromEnv } = await import('./kyc-inference-client.js');
    const gate = await getDedupGate();
    if (!gate) throw new Error('the one-person gate is off (KYC_DEDUP_GATE=off); nothing to bind against');
    const analyzer = inferenceAnalyzersFromEnv(process.env).document;
    if (!analyzer) throw new Error('KYC_INFERENCE_URL is unset: no document analyzer to read the stored documents');
    const store = new KycCaseStore(pool);
    const audit = new KycAuditLog(pool);
    // The tables this version adds exist once the server has started on it; make sure of it here.
    await store.ensureSchema();
    await audit.ensureSchema();
    const linkage = subjectLinkageOf({ registry: new PgWalletRegistry(pool), users: new PgUserStore(pool) });
    // The master key exists from here on; runApply zeroes it on every exit, also a throw.
    const out = await runApply({
      pool,
      store,
      audit,
      gate,
      adminSubs,
      linkage,
      master: masterKeyFromEnv(process.env),
      unwrapDek,
      openBytes,
      analyzer,
      operator: args.operator!,
      expect: args.expect!,
    });
    // eslint-disable-next-line no-console
    console.log(JSON.stringify({ mode: 'apply', ...out.counts, ...out.result, audit_chain_before: out.chain.before, audit_chain_after: out.chain.after }));
  } finally {
    await pool.end();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e: unknown) => {
    // eslint-disable-next-line no-console
    console.error(`[kyc-person-backfill] ${(e as Error).message}`);
    process.exit(e instanceof BackfillUsageError ? 2 : 1);
  });
}
