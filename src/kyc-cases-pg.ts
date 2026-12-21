/**
 * VERI in-house KYC case store (VERI-S1-WP2/WP3/WP4).
 *
 * This is the DELIBERATE REVERSAL of the no-PII posture in `kyc-pg.ts`
 * (`ADR-2026-07-01-kyc-data-controller-reversal`): with Sumsub gone, Citrate is
 * the data controller, so we hold identity + evidence — but **only as ciphertext**.
 * Every PII field and evidence blob is sealed with a per-case DEK; the DEK is
 * stored wrapped by the master key (`kyc-crypto.ts`). A DB/blob exfil yields only
 * `{ wrapped_dek, ciphertext }`.
 *
 * Three data tiers (`ADR-2026-07-01-kyc-not-msb-retention-erasure`, planset D3):
 *   Tier 1  retained identity record   → `kyc_cases.identity_ct` + decision fields;
 *           kept a short policy window (`retention_until`), tombstonable.
 *   Tier 2  biometric/liveness evidence → `kyc_evidence` rows with `tier=2`,
 *           `destroy_after` set so the destruction job wipes them after the match.
 *   Tier 3  convenience evidence        → `kyc_evidence` rows with `tier=3`.
 *
 * SQL is parameterized; `ensureSchema` gates CREATE on an information_schema probe
 * so it is idempotent on real Postgres AND pg-mem (same reasons as `kyc-pg.ts`).
 * Instants are epoch-ms bigints. This store holds ciphertext + metadata only — it
 * never imports `kyc-crypto`; sealing/opening is the caller's (adapter's) job, so
 * the store cannot accidentally hold a key.
 */

import type { Pool, PoolClient, QueryResult } from 'pg';
import { randomUUID } from 'node:crypto';
import { pgPoolOptions, serializeSchema } from './pg-schema.js';

/** Minimal `pg`-compatible surface (satisfied by `pg.Pool` and pg-mem). */
export interface PgLike {
  query(text: string, params?: unknown[]): Promise<QueryResult>;
  end?(): Promise<void>;
}

/** `revoked`: a verified credential revoked after re-screening (TOK1B X-2); never live again. */
export type CaseStatus = 'created' | 'pending' | 'verified' | 'rejected' | 'revoked';
export type CaseDecision = 'verified' | 'rejected' | 'needs-review';
export type EvidenceKind = 'document' | 'document-back' | 'liveness' | 'selfie' | 'other';

export interface KycCase {
  caseId: string;
  externalUserId: string;
  status: CaseStatus;
  wrappedDek: string;
  /** Sealed Tier-1 identity fields (opaque ciphertext), or undefined until captured. */
  identityCt?: string;
  decision?: CaseDecision;
  decisionAt?: number;
  screeningResult?: string;
  verifiedAt?: number;
  expiresAt?: number;
  retentionUntil?: number;
  legalHold: boolean;
  tombstonedAt?: number;
  createdAt: number;
  updatedAt: number;
}

export interface EvidenceRow {
  evidenceId: string;
  caseId: string;
  kind: EvidenceKind;
  tier: number;
  /** Sealed blob (base64), or undefined once destroyed. */
  ciphertext?: string;
  destroyAfter?: number;
  destroyedAt?: number;
  createdAt: number;
}

const CREATE_CASES_SQL = `
CREATE TABLE IF NOT EXISTS kyc_cases (
  case_id          text   PRIMARY KEY,
  external_user_id text   NOT NULL,
  status           text   NOT NULL,
  wrapped_dek      text   NOT NULL,
  identity_ct      text,
  decision         text,
  decision_at      bigint,
  screening_result text,
  verified_at      bigint,
  expires_at       bigint,
  retention_until  bigint,
  legal_hold       boolean NOT NULL DEFAULT false,
  tombstoned_at    bigint,
  created_at       bigint NOT NULL,
  updated_at       bigint NOT NULL
)`;

const CREATE_EVIDENCE_SQL = `
CREATE TABLE IF NOT EXISTS kyc_evidence (
  evidence_id   text   PRIMARY KEY,
  case_id       text   NOT NULL,
  kind          text   NOT NULL,
  tier          integer NOT NULL,
  ciphertext    text,
  destroy_after bigint,
  destroyed_at  bigint,
  created_at    bigint NOT NULL
)`;

const CREATE_UNLOCK_SQL = `
CREATE TABLE IF NOT EXISTS kyc_unlock_requests (
  unlock_id    text   PRIMARY KEY,
  case_id      text   NOT NULL,
  requested_by text   NOT NULL,
  reason       text   NOT NULL,
  approved_by  text,
  created_at   bigint NOT NULL,
  consumed_at  bigint
)`;

/** PBA-L3a-006: dual-control DSAR export requests (request by one admin, approve by another). */
const CREATE_DSAR_SQL = `
CREATE TABLE IF NOT EXISTS kyc_dsar_requests (
  request_id   text   PRIMARY KEY,
  sub          text   NOT NULL,
  requested_by text   NOT NULL,
  reason       text   NOT NULL,
  approved_by  text,
  created_at   bigint NOT NULL,
  consumed_at  bigint
)`;

/** TOK1B X-1: the engine's adult-check result per case (enum only, never the date). */
const CREATE_ADULT_SQL = `
CREATE TABLE IF NOT EXISTS kyc_adult_checks (
  case_id    text   PRIMARY KEY,
  result     text   NOT NULL,
  checked_at bigint NOT NULL
)`;
/**
 * What the verification engine decided on, per case: the ids of the capture evidence rows that
 * existed when it decided, which document row it read, and whether its face match against that
 * document passed. Ids and enums only. A hand approval is accepted only while this still
 * describes what is stored (admin-kyc-actions.ts).
 */
const CREATE_DECISION_EVIDENCE_SQL = `
CREATE TABLE IF NOT EXISTS kyc_decision_evidence (
  case_id      text   PRIMARY KEY,
  evidence_ids text   NOT NULL,
  document_id  text,
  face_match   text   NOT NULL,
  decided_at   bigint NOT NULL
)`;
/**
 * The policy a case was decided under and the assurance of a `verified` decision (kyc-policy.ts):
 * `standard`, or the reduced markers such as `self_attested_document` / `no_face_match`; `none`
 * for a decision that did not verify. Enums only. Kept so cases can be found and reviewed again
 * if the policy tightens; cleared with the decision evidence.
 */
const CREATE_ASSURANCE_SQL = `
CREATE TABLE IF NOT EXISTS kyc_case_assurance (
  case_id    text   PRIMARY KEY,
  policy     text   NOT NULL,
  assurance  text   NOT NULL,
  decided_at bigint NOT NULL
)`;
const ASSURANCE_EXISTS_SQL = `SELECT 1 FROM information_schema.tables WHERE table_name = 'kyc_case_assurance' LIMIT 1`;
const DECISION_EVIDENCE_EXISTS_SQL = `SELECT 1 FROM information_schema.tables WHERE table_name = 'kyc_decision_evidence' LIMIT 1`;
const ADULT_EXISTS_SQL = `SELECT 1 FROM information_schema.tables WHERE table_name = 'kyc_adult_checks' LIMIT 1`;

const DSAR_EXISTS_SQL = `SELECT 1 FROM information_schema.tables WHERE table_name = 'kyc_dsar_requests' LIMIT 1`;

const CASES_EXISTS_SQL = `SELECT 1 FROM information_schema.tables WHERE table_name = 'kyc_cases' LIMIT 1`;
const EVIDENCE_EXISTS_SQL = `SELECT 1 FROM information_schema.tables WHERE table_name = 'kyc_evidence' LIMIT 1`;
const UNLOCK_EXISTS_SQL = `SELECT 1 FROM information_schema.tables WHERE table_name = 'kyc_unlock_requests' LIMIT 1`;

export interface UnlockRequest {
  unlockId: string;
  caseId: string;
  requestedBy: string;
  reason: string;
  approvedBy?: string;
  createdAt: number;
  consumedAt?: number;
}

export interface DsarRequest {
  requestId: string;
  sub: string;
  requestedBy: string;
  reason: string;
  approvedBy?: string;
  createdAt: number;
  consumedAt?: number;
}

/**
 * Whether the engine's face match against the document it read passed, failed, did not run, or
 * could not run because the face-match service was unavailable (unreachable, timed out or not
 * ready). `unavailable` is not a result about the member: it is recorded apart from `fail` so the
 * console does not say "not matched" when no match ran. It never admits an approval.
 */
export type FaceMatch = 'pass' | 'fail' | 'none' | 'unavailable';

export interface DecisionEvidence {
  /** Ids of the capture evidence rows (document, document back, face) present at the decision, sorted. */
  evidenceIds: string[];
  /** The document row the engine read, if any. */
  documentId?: string;
  faceMatch: FaceMatch;
  decidedAt: number;
}

const CAPTURE_KINDS: ReadonlySet<string> = new Set(['document', 'document-back', 'liveness', 'selfie']);

/** True for the evidence kinds a decision is made on (the document and the face capture). */
export function isCaptureKind(kind: string): boolean {
  return CAPTURE_KINDS.has(kind);
}

/** The ids of a case's capture evidence rows (destroyed or not), sorted: the set a decision is bound to. */
export function captureEvidenceIds(evidence: { evidenceId: string; kind: string }[]): string[] {
  return evidence
    .filter((e) => isCaptureKind(e.kind))
    .map((e) => e.evidenceId)
    .sort();
}

/**
 * A case-bound unit could not start in time: another unit holds the case (or the database did
 * not answer). Nothing was written; the caller may try again.
 */
export class CaseBusyError extends Error {
  constructor(message = 'the case is busy; try again') {
    super(message);
    this.name = 'CaseBusyError';
  }
}

/** Limits of a case-bound unit (milliseconds). */
export interface CaseLockLimits {
  /** Longest wait for the case row lock. */
  lockTimeoutMs: number;
  /** Longest single statement inside the unit. */
  statementTimeoutMs: number;
  /** Longest wait behind earlier units of the same case in this process. */
  queueTimeoutMs: number;
}
export const DEFAULT_CASE_LOCK_LIMITS: CaseLockLimits = { lockTimeoutMs: 5_000, statementTimeoutMs: 15_000, queueTimeoutMs: 20_000 };

/** A pooled connection (`pg.PoolClient`): one session, handed back with `release`. */
type Releasable = PgLike & { release(destroy?: boolean): void };

/** True for a connection pool (`pg.Pool`): it hands out sessions; it is not one itself. */
function isPool(p: PgLike): p is PgLike & { connect(): Promise<Releasable> } {
  const o = p as { connect?: unknown; release?: unknown };
  return typeof o.connect === 'function' && typeof o.release !== 'function' && 'totalCount' in (p as object);
}

/**
 * Units of work queue per key in this process: per case on a connection pool (two different
 * cases never wait for each other), and per connection on a single shared session (which can
 * hold only one transaction). The row lock taken inside the transaction is what serialises two
 * processes (the server and an operator tool). A unit that waits longer than `queueTimeoutMs`
 * behind earlier ones is refused with {@link CaseBusyError} and never runs.
 */
const unitTails = new WeakMap<object, Map<string, Promise<unknown>>>();
function serialised<T>(owner: object, key: string, queueTimeoutMs: number, fn: () => Promise<T>): Promise<T> {
  let tails = unitTails.get(owner);
  if (!tails) unitTails.set(owner, (tails = new Map()));
  const prev = tails.get(key) ?? Promise.resolve();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let gaveUp = false;
  const turn = new Promise<void>((resolve, reject) => {
    timer = setTimeout(() => {
      gaveUp = true;
      reject(new CaseBusyError());
    }, queueTimeoutMs);
    const go = () => resolve();
    prev.then(go, go);
  });
  const run = turn.then(() => {
    clearTimeout(timer);
    return fn();
  });
  // The next unit waits for this one to finish; a unit that gave up waiting holds nobody up
  // beyond the units it was itself waiting for.
  const tail: Promise<unknown> = run.then(
    () => undefined,
    () => (gaveUp ? prev.then(() => undefined, () => undefined) : undefined),
  );
  tails.set(key, tail);
  void tail.then(() => {
    if (tails.get(key) === tail) tails.delete(key);
  });
  return run;
}

/** Postgres: lock_not_available (lock_timeout) and query_canceled (statement_timeout). */
function isTimeoutError(e: unknown): boolean {
  const code = (e as { code?: unknown } | null)?.code;
  return code === '55P03' || code === '57014';
}

function num(v: unknown): number | undefined {
  if (v === null || v === undefined) return undefined;
  const n = typeof v === 'string' ? Number(v) : (v as number);
  return Number.isFinite(n) ? n : undefined;
}
function str(v: unknown): string | undefined {
  return v === null || v === undefined ? undefined : String(v);
}

const CASE_COLS =
  'case_id, external_user_id, status, wrapped_dek, identity_ct, decision, decision_at, screening_result, verified_at, expires_at, retention_until, legal_hold, tombstoned_at, created_at, updated_at';

function rowToCase(r: Record<string, unknown>): KycCase {
  return {
    caseId: String(r.case_id),
    externalUserId: String(r.external_user_id),
    status: String(r.status) as CaseStatus,
    wrappedDek: String(r.wrapped_dek),
    identityCt: str(r.identity_ct),
    decision: str(r.decision) as CaseDecision | undefined,
    decisionAt: num(r.decision_at),
    screeningResult: str(r.screening_result),
    verifiedAt: num(r.verified_at),
    expiresAt: num(r.expires_at),
    retentionUntil: num(r.retention_until),
    legalHold: r.legal_hold === true || r.legal_hold === 'true' || r.legal_hold === 't',
    tombstonedAt: num(r.tombstoned_at),
    createdAt: num(r.created_at) ?? 0,
    updatedAt: num(r.updated_at) ?? 0,
  };
}

function rowToEvidence(r: Record<string, unknown>): EvidenceRow {
  return {
    evidenceId: String(r.evidence_id),
    caseId: String(r.case_id),
    kind: String(r.kind) as EvidenceKind,
    tier: num(r.tier) ?? 0,
    ciphertext: str(r.ciphertext),
    destroyAfter: num(r.destroy_after),
    destroyedAt: num(r.destroyed_at),
    createdAt: num(r.created_at) ?? 0,
  };
}

export class KycCaseStore {
  private readonly limits: CaseLockLimits;

  constructor(
    private readonly pool: PgLike,
    limits: Partial<CaseLockLimits> = {},
  ) {
    this.limits = { ...DEFAULT_CASE_LOCK_LIMITS, ...limits };
  }

  static async connect(databaseUrl: string): Promise<KycCaseStore> {
    const { Pool } = await import('pg');
    const pool: Pool = new Pool(pgPoolOptions(databaseUrl));
    const store = new KycCaseStore(pool);
    await store.ensureSchema();
    return store;
  }

  /**
   * The database session this store reads and writes. For stores whose tables live in the same
   * database (the verification move reads the member records next to the cases with it), so no
   * caller reaches into this class's fields.
   */
  get database(): PgLike {
    return this.pool;
  }

  /** This store over another connection: the session of a {@link withCaseLock} transaction. */
  on(q: PgLike): KycCaseStore {
    return new KycCaseStore(q, this.limits);
  }

  /**
   * Run `fn` as ONE transaction that holds the case's row lock. Everything `fn` writes through
   * the session it is given (`store.on(q)`, `audit.on(q)`, `gate.on(q)`) is committed together
   * when it returns `commit: true`, and none of it otherwise (also when it throws). Two units
   * for the same case never overlap: the second starts after the first has committed or rolled
   * back, and so reads what the first left. Units of different cases do not wait for each other.
   *
   * Bounded: the wait for the row lock, each statement, and the wait behind earlier units of the
   * same case all have a limit ({@link CaseLockLimits}). When one is exceeded the unit is rolled
   * back (or never starts) and {@link CaseBusyError} is thrown; nothing is written.
   */
  async withCaseLock<T>(caseId: string, fn: (q: PgLike) => Promise<{ commit: boolean; value: T }>): Promise<T> {
    const pool = this.pool;
    const pooled = isPool(pool);
    const { lockTimeoutMs, statementTimeoutMs, queueTimeoutMs } = this.limits;
    return serialised(pool, pooled ? caseId : '*', queueTimeoutMs, async () => {
      const session = pooled ? await pool.connect() : undefined;
      const q: PgLike = session ?? pool;
      let broken = false;
      try {
        await q.query('BEGIN');
        // Whole milliseconds, built from numbers only (SET takes no parameters).
        await q.query(`SET LOCAL lock_timeout = '${Math.max(1, Math.floor(lockTimeoutMs))}ms'`);
        await q.query(`SET LOCAL statement_timeout = '${Math.max(1, Math.floor(statementTimeoutMs))}ms'`);
        await q.query('SELECT case_id FROM kyc_cases WHERE case_id = $1 FOR UPDATE', [caseId]);
        const r = await fn(q);
        await q.query(r.commit ? 'COMMIT' : 'ROLLBACK');
        return r.value;
      } catch (e) {
        try {
          await q.query('ROLLBACK');
        } catch {
          broken = true; // the session is unusable: drop it instead of returning it to the pool
        }
        if (isTimeoutError(e)) throw new CaseBusyError();
        throw e;
      } finally {
        session?.release(broken);
      }
    });
  }

  /**
   * Take the row lock of a SECOND case inside a {@link withCaseLock} unit (call it on
   * `store.on(q)`). Bounded by the unit's lock timeout, so a unit holding the other case in the
   * opposite order makes this one fail with {@link CaseBusyError} instead of waiting. Used by the
   * super-admin verification move (admin-kyc-actions.ts), which changes two cases in one unit.
   */
  async lockCaseRow(caseId: string): Promise<void> {
    await this.pool.query('SELECT case_id FROM kyc_cases WHERE case_id = $1 FOR UPDATE', [caseId]);
  }

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      if ((await this.pool.query(CASES_EXISTS_SQL)).rows.length === 0) {
        await this.pool.query(CREATE_CASES_SQL);
      }
      if ((await this.pool.query(EVIDENCE_EXISTS_SQL)).rows.length === 0) {
        await this.pool.query(CREATE_EVIDENCE_SQL);
      }
      if ((await this.pool.query(UNLOCK_EXISTS_SQL)).rows.length === 0) {
        await this.pool.query(CREATE_UNLOCK_SQL);
      }
      if ((await this.pool.query(DSAR_EXISTS_SQL)).rows.length === 0) {
        await this.pool.query(CREATE_DSAR_SQL);
      }
      if ((await this.pool.query(ADULT_EXISTS_SQL)).rows.length === 0) {
        await this.pool.query(CREATE_ADULT_SQL);
      }
      if ((await this.pool.query(DECISION_EVIDENCE_EXISTS_SQL)).rows.length === 0) {
        await this.pool.query(CREATE_DECISION_EVIDENCE_SQL);
      }
      if ((await this.pool.query(ASSURANCE_EXISTS_SQL)).rows.length === 0) {
        await this.pool.query(CREATE_ASSURANCE_SQL);
      }
    });
  }

  /** Record what the engine decided on for a case (latest decision wins). */
  async setDecisionEvidence(caseId: string, d: Omit<DecisionEvidence, 'decidedAt'>, now: number): Promise<void> {
    await this.pool.query(`DELETE FROM kyc_decision_evidence WHERE case_id = $1`, [caseId]);
    await this.pool.query(
      `INSERT INTO kyc_decision_evidence (case_id, evidence_ids, document_id, face_match, decided_at) VALUES ($1, $2, $3, $4, $5)`,
      [caseId, JSON.stringify([...d.evidenceIds].sort()), d.documentId ?? null, d.faceMatch, now],
    );
  }

  /** What the engine decided on for a case, or null when no engine decision is on record. */
  async getDecisionEvidence(caseId: string): Promise<DecisionEvidence | null> {
    const r = await this.pool.query(
      `SELECT evidence_ids, document_id, face_match, decided_at FROM kyc_decision_evidence WHERE case_id = $1`,
      [caseId],
    );
    const row = r.rows[0] as Record<string, unknown> | undefined;
    if (!row) return null;
    let ids: unknown;
    try {
      ids = JSON.parse(String(row.evidence_ids));
    } catch {
      return null; // an unreadable record is no record (fail closed)
    }
    if (!Array.isArray(ids) || ids.some((x) => typeof x !== 'string')) return null;
    const fm = String(row.face_match);
    return {
      evidenceIds: (ids as string[]).slice().sort(),
      documentId: str(row.document_id),
      faceMatch: fm === 'pass' || fm === 'fail' || fm === 'unavailable' ? fm : 'none',
      decidedAt: num(row.decided_at) ?? 0,
    };
  }

  async clearDecisionEvidence(caseId: string): Promise<void> {
    await this.pool.query(`DELETE FROM kyc_decision_evidence WHERE case_id = $1`, [caseId]);
    await this.pool.query(`DELETE FROM kyc_case_assurance WHERE case_id = $1`, [caseId]);
  }

  /** Record the policy and assurance of a case's decision (latest decision wins). */
  async setAssurance(caseId: string, a: { policy: string; assurance: string }, now: number): Promise<void> {
    await this.pool.query(`DELETE FROM kyc_case_assurance WHERE case_id = $1`, [caseId]);
    await this.pool.query(
      `INSERT INTO kyc_case_assurance (case_id, policy, assurance, decided_at) VALUES ($1, $2, $3, $4)`,
      [caseId, a.policy, a.assurance, now],
    );
  }

  /** The policy and assurance on record for a case, or null. */
  async getAssurance(caseId: string): Promise<{ policy: string; assurance: string; decidedAt: number } | null> {
    const r = await this.pool.query(`SELECT policy, assurance, decided_at FROM kyc_case_assurance WHERE case_id = $1`, [caseId]);
    const row = r.rows[0] as Record<string, unknown> | undefined;
    if (!row) return null;
    return { policy: String(row.policy), assurance: String(row.assurance), decidedAt: num(row.decided_at) ?? 0 };
  }

  /** Record the engine's adult-check result for a case (latest run wins). */
  async setAdultCheck(caseId: string, result: 'adult' | 'minor' | 'unknown', now: number): Promise<void> {
    await this.pool.query(`DELETE FROM kyc_adult_checks WHERE case_id = $1`, [caseId]);
    await this.pool.query(`INSERT INTO kyc_adult_checks (case_id, result, checked_at) VALUES ($1, $2, $3)`, [caseId, result, now]);
  }

  async clearAdultCheck(caseId: string): Promise<void> {
    await this.pool.query(`DELETE FROM kyc_adult_checks WHERE case_id = $1`, [caseId]);
  }

  /**
   * Take an undecided-again case back to capture: the decision, its time and the screening
   * result are removed and the case is `pending`. Only for a case waiting for review, inside
   * the unit that changes its capture (see `kyc-capture.ts`); the retention window is kept.
   */
  async clearDecision(caseId: string): Promise<void> {
    await this.pool.query(
      `UPDATE kyc_cases SET status = 'pending', decision = NULL, decision_at = NULL, screening_result = NULL, updated_at = $2
       WHERE case_id = $1`,
      [caseId, Date.now()],
    );
  }

  /**
   * Take a REJECTED case back to capture (the admin "Reopen case" action, admin-kyc-actions.ts
   * reopenRejectedCase): status `created`, the decision, its time, the screening result and the
   * verified/expiry dates removed. Changes only a row that is still `rejected` and not deleted;
   * returns whether it did. The retention window is kept. Run it inside the case lock, together
   * with the audit row.
   */
  async reopenRejected(caseId: string): Promise<boolean> {
    const r = await this.pool.query(
      `UPDATE kyc_cases SET status = 'created', decision = NULL, decision_at = NULL, screening_result = NULL,
         verified_at = NULL, expires_at = NULL, updated_at = $2
       WHERE case_id = $1 AND status = 'rejected' AND tombstoned_at IS NULL`,
      [caseId, Date.now()],
    );
    return (r.rowCount ?? 0) === 1;
  }

  async getAdultCheck(caseId: string): Promise<'adult' | 'minor' | 'unknown' | null> {
    const r = await this.pool.query(`SELECT result FROM kyc_adult_checks WHERE case_id = $1`, [caseId]);
    const row = r.rows[0] as { result: string } | undefined;
    return row ? (String(row.result) as 'adult' | 'minor' | 'unknown') : null;
  }

  // --- dual-control subpoena unlock (VERI-S4-WP3) ---
  async createUnlockRequest(caseId: string, requestedBy: string, reason: string): Promise<UnlockRequest> {
    const now = Date.now();
    const unlockId = `unl_${randomUUID()}`;
    await this.pool.query(
      `INSERT INTO kyc_unlock_requests (unlock_id, case_id, requested_by, reason, created_at) VALUES ($1,$2,$3,$4,$5)`,
      [unlockId, caseId, requestedBy, reason, now],
    );
    return { unlockId, caseId, requestedBy, reason, createdAt: now };
  }

  async getUnlockRequest(unlockId: string): Promise<UnlockRequest | undefined> {
    const res = await this.pool.query(`SELECT * FROM kyc_unlock_requests WHERE unlock_id = $1`, [unlockId]);
    const r = res.rows[0] as Record<string, unknown> | undefined;
    if (!r) return undefined;
    return {
      unlockId: String(r.unlock_id),
      caseId: String(r.case_id),
      requestedBy: String(r.requested_by),
      reason: String(r.reason),
      approvedBy: r.approved_by ? String(r.approved_by) : undefined,
      createdAt: num(r.created_at) ?? 0,
      consumedAt: num(r.consumed_at),
    };
  }

  /**
   * Atomically approve + consume an unlock request: succeeds for exactly one
   * caller, only while unconsumed, and only for an approver who is not the
   * requester. Returns the case id, or undefined when the claim failed.
   * (PBA-L3a-006 variant: the old read-check-then-write let N concurrent
   * approvals all decrypt.)
   */
  async claimUnlockRequest(
    unlockId: string,
    approvedBy: string,
    now: number = Date.now(),
    maxAgeMs: number = Number.MAX_SAFE_INTEGER,
  ): Promise<string | undefined> {
    // created_at >= now - maxAge: an expired request can never be claimed.
    const res = await this.pool.query(
      `UPDATE kyc_unlock_requests SET approved_by = $2, consumed_at = $3
        WHERE unlock_id = $1 AND consumed_at IS NULL AND requested_by <> $2 AND created_at >= $4
        RETURNING case_id`,
      [unlockId, approvedBy, now, now - maxAgeMs],
    );
    const r = res.rows[0] as Record<string, unknown> | undefined;
    return r ? String(r.case_id) : undefined;
  }

  // --- dual-control DSAR export (PBA-L3a-006) ---
  async createDsarRequest(sub: string, requestedBy: string, reason: string): Promise<DsarRequest> {
    const now = Date.now();
    const requestId = `dsar_${randomUUID()}`;
    await this.pool.query(
      `INSERT INTO kyc_dsar_requests (request_id, sub, requested_by, reason, created_at) VALUES ($1,$2,$3,$4,$5)`,
      [requestId, sub, requestedBy, reason, now],
    );
    return { requestId, sub, requestedBy, reason, createdAt: now };
  }

  async getDsarRequest(requestId: string): Promise<DsarRequest | undefined> {
    const res = await this.pool.query(`SELECT * FROM kyc_dsar_requests WHERE request_id = $1`, [requestId]);
    const r = res.rows[0] as Record<string, unknown> | undefined;
    if (!r) return undefined;
    return {
      requestId: String(r.request_id),
      sub: String(r.sub),
      requestedBy: String(r.requested_by),
      reason: String(r.reason),
      approvedBy: r.approved_by ? String(r.approved_by) : undefined,
      createdAt: num(r.created_at) ?? 0,
      consumedAt: num(r.consumed_at),
    };
  }

  /** Atomic single-use approval by a DISTINCT admin (same rule as {@link claimUnlockRequest}). */
  async claimDsarRequest(
    requestId: string,
    approvedBy: string,
    now: number = Date.now(),
    maxAgeMs: number = Number.MAX_SAFE_INTEGER,
  ): Promise<DsarRequest | undefined> {
    const res = await this.pool.query(
      `UPDATE kyc_dsar_requests SET approved_by = $2, consumed_at = $3
        WHERE request_id = $1 AND consumed_at IS NULL AND requested_by <> $2 AND created_at >= $4
        RETURNING request_id, sub, requested_by, reason, created_at`,
      [requestId, approvedBy, now, now - maxAgeMs],
    );
    const r = res.rows[0] as Record<string, unknown> | undefined;
    if (!r) return undefined;
    return {
      requestId: String(r.request_id),
      sub: String(r.sub),
      requestedBy: String(r.requested_by),
      reason: String(r.reason),
      approvedBy,
      createdAt: num(r.created_at) ?? 0,
      consumedAt: now,
    };
  }

  /** Mark an unlock approved + consumed (single-use). */
  async consumeUnlockRequest(unlockId: string, approvedBy: string, now: number = Date.now()): Promise<void> {
    await this.pool.query(
      `UPDATE kyc_unlock_requests SET approved_by = $2, consumed_at = $3 WHERE unlock_id = $1`,
      [unlockId, approvedBy, now],
    );
  }

  /** Create a new case. `wrappedDek` is the case DEK wrapped by the master key. */
  async createCase(externalUserId: string, wrappedDek: string): Promise<KycCase> {
    const now = Date.now();
    const caseId = `case_${randomUUID()}`;
    await this.pool.query(
      `INSERT INTO kyc_cases (case_id, external_user_id, status, wrapped_dek, legal_hold, created_at, updated_at)
       VALUES ($1, $2, 'created', $3, false, $4, $4)`,
      [caseId, externalUserId, wrappedDek, now],
    );
    const c = await this.getCase(caseId);
    if (!c) throw new Error('kyc-cases: createCase failed to read back the row');
    return c;
  }

  async getCase(caseId: string): Promise<KycCase | undefined> {
    const res = await this.pool.query(
      `SELECT ${CASE_COLS} FROM kyc_cases WHERE case_id = $1`,
      [caseId],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? rowToCase(row) : undefined;
  }

  /** The most recent (non-tombstoned) case for a user, if any. */
  async getLatestCaseForUser(externalUserId: string): Promise<KycCase | undefined> {
    const res = await this.pool.query(
      `SELECT ${CASE_COLS} FROM kyc_cases
       WHERE external_user_id = $1 AND tombstoned_at IS NULL
       ORDER BY created_at DESC LIMIT 1`,
      [externalUserId],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? rowToCase(row) : undefined;
  }

  /** Every case of a member that is not tombstoned, oldest first (KYC-RESET-065). */
  async listCasesForUser(externalUserId: string): Promise<KycCase[]> {
    const res = await this.pool.query(
      `SELECT ${CASE_COLS} FROM kyc_cases
       WHERE external_user_id = $1 AND tombstoned_at IS NULL
       ORDER BY created_at ASC, case_id ASC`,
      [externalUserId],
    );
    return (res.rows as Record<string, unknown>[]).map(rowToCase);
  }

  /**
   * The member's latest DECIDED case (any status but `created` / `pending`), not tombstoned
   * (lane TIER-064). An open case is a capture under way, not a decision, so it never hides an
   * earlier verification from the membership gate (sbt/eligibility.ts) or from /kyc/start.
   */
  async getLatestDecidedCaseForUser(externalUserId: string): Promise<KycCase | undefined> {
    const res = await this.pool.query(
      `SELECT ${CASE_COLS} FROM kyc_cases
       WHERE external_user_id = $1 AND tombstoned_at IS NULL AND status NOT IN ('created', 'pending')
       ORDER BY created_at DESC LIMIT 1`,
      [externalUserId],
    );
    const row = res.rows[0] as Record<string, unknown> | undefined;
    return row ? rowToCase(row) : undefined;
  }

  /**
   * One case per member: each member's latest decided case, when it is `verified`, not tombstoned
   * and not expired at `now` (lane TIER-064, the claim re-delivery at boot). Ordered by member.
   */
  async listCurrentVerifiedCases(now: number): Promise<KycCase[]> {
    const res = await this.pool.query(
      `SELECT ${CASE_COLS} FROM kyc_cases
       WHERE tombstoned_at IS NULL AND status NOT IN ('created', 'pending')
       ORDER BY external_user_id, created_at DESC`,
    );
    const out: KycCase[] = [];
    let last: string | undefined;
    for (const row of res.rows as Record<string, unknown>[]) {
      const c = rowToCase(row);
      if (c.externalUserId === last) continue;
      last = c.externalUserId;
      if (c.status === 'verified' && (c.expiresAt === undefined || c.expiresAt > now)) out.push(c);
    }
    return out;
  }

  /**
   * Ids of every live credential: verified, not tombstoned, not expired at `now` (TOK1B X-2
   * re-screening). Ids only; the caller opens each case under its DEK.
   */
  async listLiveVerifiedCaseIds(now: number): Promise<string[]> {
    const res = await this.pool.query(
      `SELECT case_id FROM kyc_cases
       WHERE status = 'verified' AND tombstoned_at IS NULL AND (expires_at IS NULL OR expires_at > $1)
       ORDER BY case_id`,
      [now],
    );
    return (res.rows as { case_id: string }[]).map((r) => String(r.case_id));
  }

  async setStatus(caseId: string, status: CaseStatus): Promise<void> {
    await this.pool.query(
      `UPDATE kyc_cases SET status = $2, updated_at = $3 WHERE case_id = $1`,
      [caseId, status, Date.now()],
    );
  }

  /** Store the sealed Tier-1 identity fields for a case. */
  async setIdentityCiphertext(caseId: string, identityCt: string): Promise<void> {
    await this.pool.query(
      `UPDATE kyc_cases SET identity_ct = $2, updated_at = $3 WHERE case_id = $1`,
      [caseId, identityCt, Date.now()],
    );
  }

  /** Record the verification decision + derived lifecycle fields. */
  async setDecision(
    caseId: string,
    d: {
      decision: CaseDecision;
      screeningResult?: string;
      verifiedAt?: number;
      expiresAt?: number;
      retentionUntil?: number;
    },
  ): Promise<void> {
    const now = Date.now();
    const status: CaseStatus =
      d.decision === 'verified' ? 'verified' : d.decision === 'rejected' ? 'rejected' : 'pending';
    await this.pool.query(
      `UPDATE kyc_cases SET
         status = $2, decision = $3, decision_at = $4, screening_result = $5,
         verified_at = $6, expires_at = $7, retention_until = $8, updated_at = $4
       WHERE case_id = $1`,
      [
        caseId,
        status,
        d.decision,
        now,
        d.screeningResult ?? null,
        d.verifiedAt ?? null,
        d.expiresAt ?? null,
        d.retentionUntil ?? null,
      ],
    );
  }

  async setLegalHold(caseId: string, hold: boolean): Promise<void> {
    await this.pool.query(
      `UPDATE kyc_cases SET legal_hold = $2, updated_at = $3 WHERE case_id = $1`,
      [caseId, hold, Date.now()],
    );
  }

  /** Add an evidence row (sealed ciphertext). Tier-2 sets `destroyAfter`. */
  async addEvidence(input: {
    caseId: string;
    kind: EvidenceKind;
    tier: number;
    ciphertext: string;
    destroyAfter?: number;
  }): Promise<EvidenceRow> {
    const now = Date.now();
    const evidenceId = `ev_${randomUUID()}`;
    await this.pool.query(
      `INSERT INTO kyc_evidence (evidence_id, case_id, kind, tier, ciphertext, destroy_after, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [evidenceId, input.caseId, input.kind, input.tier, input.ciphertext, input.destroyAfter ?? null, now],
    );
    return {
      evidenceId,
      caseId: input.caseId,
      kind: input.kind,
      tier: input.tier,
      ciphertext: input.ciphertext,
      destroyAfter: input.destroyAfter,
      createdAt: now,
    };
  }

  /**
   * RETAKE (owner report 2026-12-14): destroy the ciphertext of every not-yet-destroyed
   * evidence row of the given kinds for one case, stamping `destroyed_at`. Called before a
   * replacement capture is stored, so a discarded ID photo or face image never stays
   * readable next to the one the person kept. The rows stay as the record that they
   * existed (same destruction primitive as {@link destroyBiometricsForCase}). Returns the
   * count destroyed. `other` rows (consent record, capture marker) are never replaceable.
   */
  async supersedeEvidence(caseId: string, kinds: readonly EvidenceKind[], now: number = Date.now()): Promise<number> {
    const replaceable = kinds.filter((k) => k !== 'other');
    if (replaceable.length === 0) return 0;
    const slots = replaceable.map((_, i) => `$${i + 3}`).join(', ');
    const res = await this.pool.query(
      `UPDATE kyc_evidence SET ciphertext = NULL, destroyed_at = $2
       WHERE case_id = $1 AND kind IN (${slots}) AND ciphertext IS NOT NULL`,
      [caseId, now, ...replaceable],
    );
    return res.rowCount ?? 0;
  }

  /** How many evidence rows of the given kinds the case received since `since` (destroyed ones count). */
  async countEvidenceSince(caseId: string, kinds: readonly EvidenceKind[], since: number): Promise<number> {
    if (kinds.length === 0) return 0;
    const slots = kinds.map((_, i) => `$${i + 3}`).join(', ');
    const res = await this.pool.query(
      `SELECT evidence_id FROM kyc_evidence WHERE case_id = $1 AND created_at >= $2 AND kind IN (${slots})`,
      [caseId, since, ...kinds],
    );
    return res.rows.length;
  }

  async listEvidence(caseId: string): Promise<EvidenceRow[]> {
    const res = await this.pool.query(
      `SELECT evidence_id, case_id, kind, tier, ciphertext, destroy_after, destroyed_at, created_at
       FROM kyc_evidence WHERE case_id = $1 ORDER BY created_at ASC`,
      [caseId],
    );
    return (res.rows as Record<string, unknown>[]).map(rowToEvidence);
  }

  /**
   * DESTRUCTION JOB PRIMITIVE (VERI-S1-WP4, BIPA D3.2):
   * null out the ciphertext of every not-yet-destroyed Tier-2 (biometric) row whose
   * `destroy_after <= now`, stamping `destroyed_at`. Returns the count destroyed.
   * Idempotent: already-destroyed rows are skipped (ciphertext IS NULL guard).
   */
  async destroyDueBiometrics(now: number = Date.now()): Promise<number> {
    const res = await this.pool.query(
      `UPDATE kyc_evidence
         SET ciphertext = NULL, destroyed_at = $1
       WHERE tier = 2 AND ciphertext IS NOT NULL
         AND destroy_after IS NOT NULL AND destroy_after <= $1`,
      [now],
    );
    return res.rowCount ?? 0;
  }

  /**
   * IMMEDIATE biometric destruction for one case (VERI-S3, BIPA D3.2): wipe the
   * ciphertext of every not-yet-destroyed Tier-2 evidence row for the case, right
   * after the 1:1 match decision — regardless of `destroy_after`. Returns the count.
   */
  async destroyBiometricsForCase(caseId: string, now: number = Date.now()): Promise<number> {
    const res = await this.pool.query(
      `UPDATE kyc_evidence SET ciphertext = NULL, destroyed_at = $2
       WHERE case_id = $1 AND tier = 2 AND ciphertext IS NOT NULL`,
      [caseId, now],
    );
    return res.rowCount ?? 0;
  }

  /**
   * Delete a user's case (planset D3). No AML retention duty (not an MSB), so:
   *   - legal_hold set → **tombstone** (lock the record, wipe evidence ciphertext,
   *     keep the row for the hold);
   *   - otherwise → **hard delete** the case + its evidence.
   * Returns the mode taken.
   */
  async deleteCase(caseId: string): Promise<'tombstoned' | 'deleted' | 'absent'> {
    const c = await this.getCase(caseId);
    if (!c) return 'absent';
    if (c.legalHold) {
      const now = Date.now();
      await this.pool.query(
        `UPDATE kyc_evidence SET ciphertext = NULL, destroyed_at = $2 WHERE case_id = $1 AND ciphertext IS NOT NULL`,
        [caseId, now],
      );
      await this.pool.query(
        `UPDATE kyc_cases SET tombstoned_at = $2, identity_ct = NULL, status = 'rejected', updated_at = $2 WHERE case_id = $1`,
        [caseId, now],
      );
      await this.pool.query(`DELETE FROM kyc_adult_checks WHERE case_id = $1`, [caseId]);
      await this.pool.query(`DELETE FROM kyc_decision_evidence WHERE case_id = $1`, [caseId]);
      await this.pool.query(`DELETE FROM kyc_case_assurance WHERE case_id = $1`, [caseId]);
      return 'tombstoned';
    }
    await this.pool.query(`DELETE FROM kyc_adult_checks WHERE case_id = $1`, [caseId]);
    await this.pool.query(`DELETE FROM kyc_decision_evidence WHERE case_id = $1`, [caseId]);
    await this.pool.query(`DELETE FROM kyc_case_assurance WHERE case_id = $1`, [caseId]);
    await this.pool.query(`DELETE FROM kyc_evidence WHERE case_id = $1`, [caseId]);
    await this.pool.query(`DELETE FROM kyc_cases WHERE case_id = $1`, [caseId]);
    return 'deleted';
  }

  /**
   * TIER-1 RETENTION ENFORCEMENT (VERI-S1-WP4, planset D3): hard-delete every case
   * whose `retention_until <= now`, is NOT on legal hold, and is NOT already
   * tombstoned — plus its evidence. Not an MSB → no AML duty to keep them. Returns
   * the count purged.
   */
  async purgeExpiredCases(now: number = Date.now()): Promise<number> {
    const due = await this.pool.query(
      `SELECT case_id FROM kyc_cases
       WHERE retention_until IS NOT NULL AND retention_until <= $1
         AND legal_hold = false AND tombstoned_at IS NULL`,
      [now],
    );
    const ids = (due.rows as Record<string, unknown>[]).map((r) => String(r.case_id));
    for (const id of ids) {
      await this.pool.query(`DELETE FROM kyc_adult_checks WHERE case_id = $1`, [id]);
      await this.pool.query(`DELETE FROM kyc_decision_evidence WHERE case_id = $1`, [id]);
      await this.pool.query(`DELETE FROM kyc_case_assurance WHERE case_id = $1`, [id]);
      await this.pool.query(`DELETE FROM kyc_evidence WHERE case_id = $1`, [id]);
      await this.pool.query(`DELETE FROM kyc_cases WHERE case_id = $1`, [id]);
    }
    return ids.length;
  }

  async ping(): Promise<boolean> {
    try {
      await this.pool.query('SELECT 1');
      return true;
    } catch {
      return false;
    }
  }

  async close(): Promise<void> {
    await this.pool.end?.();
  }
}

export type { Pool, PoolClient };
