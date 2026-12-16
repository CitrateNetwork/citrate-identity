/**
 * TOK-COMP gap 2 (TOK1B X-1, I1-2): reason codes for automatic refusals and a contest route.
 *
 * The engine never auto-rejects for these reasons; it holds the case (needs-review). Each
 * hold still needs a stable, machine-readable reason code the applicant can be told, and a
 * path to ask for a human decision. Counsel reads GDPR Art 22 separately; this is the
 * mechanism, not the legal analysis.
 *
 * Who can overturn what (ADR one-person-one-SBT section 2):
 *   - an adult-check hold: one reviewer, who reads the date of birth on the document;
 *   - a one-person hold (duplicate, namesake, conflicting records): two distinct reviewers,
 *     because overturning it creates a second person record;
 *   - a renewal with a new secret: never overturnable. Only the recovery path (revoke the old
 *     credential, wait d) helps, so a contest can only be upheld and routed there;
 *   - an unavailable or insufficient check: one reviewer (it re-runs once fixed).
 * The applicant can never decide their own contest. No free text is stored: the contest
 * carries a code, and the reviewer contacts the applicant through the case.
 *
 * The code is NEVER taken from the caller: the engine records each refusal with
 * `recordRefusal(caseId, subject, code)` and `file()` reads it back, so an applicant cannot
 * re-label a two-reviewer or non-overturnable hold as a one-reviewer one.
 * Identities: `subject` and `Reviewer.sub` are OIDC subjects (the case's `externalUserId`);
 * `Reviewer.id` is the admin principal (the `actor` of admin actions).
 * Applying an overturn: the one place that changes the case on an overturned contest must call
 * `isOverturned()`, which re-checks the reviewer rule from the stored row.
 */

import { randomUUID } from 'node:crypto';
import type { PgLike } from './kyc-cases-pg.js';
import { serializeSchema } from './pg-schema.js';

export const REFUSAL_CODES = Object.freeze({
  ADULT_UNDER_18: { overturnable: true, reviewersToOverturn: 1 },
  ADULT_DOB_UNREADABLE: { overturnable: true, reviewersToOverturn: 1 },
  DEDUP_DUPLICATE: { overturnable: true, reviewersToOverturn: 2 },
  DEDUP_NAMESAKE: { overturnable: true, reviewersToOverturn: 2 },
  DEDUP_CONFLICT: { overturnable: true, reviewersToOverturn: 2 },
  DEDUP_RENEWAL_SECRET: { overturnable: false },
  DEDUP_RENEWAL_UNAVAILABLE: { overturnable: false },
  DEDUP_REVOKED: { overturnable: false },
  DEDUP_INSUFFICIENT: { overturnable: true, reviewersToOverturn: 1 },
  DEDUP_UNAVAILABLE: { overturnable: true, reviewersToOverturn: 1 },
} as const satisfies Record<string, { overturnable: boolean; reviewersToOverturn?: 1 | 2 }>);

export type RefusalCode = keyof typeof REFUSAL_CODES;

export function codeForAdult(result: 'adult' | 'minor' | 'unknown'): RefusalCode | null {
  return result === 'minor' ? 'ADULT_UNDER_18' : result === 'unknown' ? 'ADULT_DOB_UNREADABLE' : null;
}

const DEDUP_CODES: Record<string, RefusalCode> = {
  'duplicate-person': 'DEDUP_DUPLICATE',
  'possible-namesake': 'DEDUP_NAMESAKE',
  'conflicting-records': 'DEDUP_CONFLICT',
  'renewal-secret-mismatch': 'DEDUP_RENEWAL_SECRET',
  'renewal-proof-unavailable': 'DEDUP_RENEWAL_UNAVAILABLE',
  'person-revoked': 'DEDUP_REVOKED',
  'insufficient-attributes': 'DEDUP_INSUFFICIENT',
  'dedup-unavailable': 'DEDUP_UNAVAILABLE',
};

/** Map a one-person gate refusal (`kyc-dedup.ts` DedupRefusal) to its code. */
export function codeForDedup(reason: string): RefusalCode | null {
  return DEDUP_CODES[reason] ?? null;
}

export class ContestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ContestError';
  }
}

export type ContestState = 'open' | 'overturn-proposed' | 'overturned' | 'upheld';

export interface Contest {
  contestId: string;
  caseId: string;
  code: RefusalCode;
  state: ContestState;
  filedAt: number;
  firstReviewer?: string;
  decidedBy?: string;
  decidedAt?: number;
}

export interface Reviewer {
  /** Admin principal id. */
  id: string;
  /** The reviewer's own OIDC subject, when they have one (a reviewer may never decide their own case). */
  sub?: string;
}

const SCHEMA_REFUSALS = `CREATE TABLE IF NOT EXISTS kyc_refusals (
  case_id     text PRIMARY KEY,
  subject     text NOT NULL,
  code        text NOT NULL,
  recorded_at bigint NOT NULL
)`;

/** One row per case with an open contest: the primary key enforces one open contest per case. */
const SCHEMA_OPEN = `CREATE TABLE IF NOT EXISTS kyc_contest_open (
  case_id    text PRIMARY KEY,
  contest_id text NOT NULL
)`;

const SCHEMA = `CREATE TABLE IF NOT EXISTS kyc_contests (
  contest_id     text PRIMARY KEY,
  case_id        text NOT NULL,
  applicant      text NOT NULL,
  code           text NOT NULL,
  state          text NOT NULL,
  filed_at       bigint NOT NULL,
  first_reviewer text,
  decided_by     text,
  decided_at     bigint
)`;

const OPEN_STATES = ['open', 'overturn-proposed'];

export class ContestStore {
  constructor(private readonly pool: PgLike) {}

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      await this.pool.query(SCHEMA);
      await this.pool.query(SCHEMA_REFUSALS);
      await this.pool.query(SCHEMA_OPEN);
    });
  }

  /** The engine records a coded refusal for a case (latest wins). */
  async recordRefusal(caseId: string, subject: string, code: RefusalCode, now: number): Promise<void> {
    if (!(code in REFUSAL_CODES)) throw new ContestError(`unknown refusal code ${String(code)}`);
    await this.pool.query('DELETE FROM kyc_refusals WHERE case_id = $1', [caseId]);
    await this.pool.query('INSERT INTO kyc_refusals (case_id, subject, code, recorded_at) VALUES ($1, $2, $3, $4)', [
      caseId,
      subject,
      code,
      now,
    ]);
  }

  private async row(contestId: string): Promise<(Contest & { applicant: string }) | null> {
    const r = await this.pool.query('SELECT * FROM kyc_contests WHERE contest_id = $1', [contestId]);
    const x = r.rows[0] as Record<string, unknown> | undefined;
    if (!x) return null;
    return {
      contestId: String(x.contest_id),
      caseId: String(x.case_id),
      applicant: String(x.applicant),
      code: String(x.code) as RefusalCode,
      state: String(x.state) as ContestState,
      filedAt: Number(x.filed_at),
      firstReviewer: x.first_reviewer == null ? undefined : String(x.first_reviewer),
      decidedBy: x.decided_by == null ? undefined : String(x.decided_by),
      decidedAt: x.decided_at == null ? undefined : Number(x.decided_at),
    };
  }

  /** The case subject asks for a human decision on the case's RECORDED refusal. */
  async file(caseId: string, applicant: string, now: number): Promise<Contest> {
    const rr = await this.pool.query('SELECT subject, code FROM kyc_refusals WHERE case_id = $1', [caseId]);
    const refusal = rr.rows[0] as { subject: string; code: string } | undefined;
    if (!refusal) throw new ContestError('no recorded refusal for this case');
    if (String(refusal.subject) !== applicant) throw new ContestError('only the case subject can contest');
    const contestId = `contest_${randomUUID()}`;
    await this.pool.query('INSERT INTO kyc_contest_open (case_id, contest_id) VALUES ($1, $2) ON CONFLICT (case_id) DO NOTHING', [
      caseId,
      contestId,
    ]);
    const owner = await this.pool.query('SELECT contest_id FROM kyc_contest_open WHERE case_id = $1', [caseId]);
    if (String((owner.rows[0] as { contest_id: string }).contest_id) !== contestId) {
      throw new ContestError('a contest is already open for this case');
    }
    await this.pool.query(
      `INSERT INTO kyc_contests (contest_id, case_id, applicant, code, state, filed_at) VALUES ($1, $2, $3, $4, 'open', $5)`,
      [contestId, caseId, applicant, String(refusal.code), now],
    );
    return (await this.row(contestId))!;
  }

  /** True only for a stored, rule-conformant overturn (two distinct reviewers where required). */
  async isOverturned(contestId: string): Promise<boolean> {
    const c = await this.row(contestId);
    if (!c || c.state !== 'overturned') return false;
    const rule = REFUSAL_CODES[c.code];
    if (!rule.overturnable) return false;
    if (rule.reviewersToOverturn === 2) return !!c.firstReviewer && !!c.decidedBy && c.firstReviewer !== c.decidedBy;
    return true;
  }

  /** A reviewer decides. Overturning a one-person hold takes two distinct reviewers. */
  async decide(contestId: string, who: Reviewer, outcome: 'overturn' | 'uphold', now: number): Promise<Contest> {
    const c = await this.row(contestId);
    if (!c) throw new ContestError('contest not found');
    if (!OPEN_STATES.includes(c.state)) throw new ContestError('contest is closed');
    if (who.sub !== undefined && who.sub === c.applicant) throw new ContestError('a reviewer cannot decide their own case');
    const reviewer = who.id;
    const rule = REFUSAL_CODES[c.code];
    if (outcome === 'uphold') {
      await this.close(contestId, 'upheld', reviewer, now);
    } else if (!rule.overturnable) {
      throw new ContestError('this refusal cannot be overturned; route the applicant to the recovery path');
    } else if (rule.reviewersToOverturn === 2 && c.state === 'open') {
      await this.pool.query(
        `UPDATE kyc_contests SET state = 'overturn-proposed', first_reviewer = $2 WHERE contest_id = $1 AND state = 'open'`,
        [contestId, reviewer],
      );
    } else if (rule.reviewersToOverturn === 2 && c.firstReviewer === reviewer) {
      throw new ContestError('a second reviewer must confirm the overturn');
    } else {
      await this.close(contestId, 'overturned', reviewer, now);
    }
    return (await this.row(contestId))!;
  }

  private async close(contestId: string, state: 'upheld' | 'overturned', reviewer: string, now: number): Promise<void> {
    await this.pool.query(
      `UPDATE kyc_contests SET state = $2, decided_by = $3, decided_at = $4
       WHERE contest_id = $1 AND state IN ('open', 'overturn-proposed')`,
      [contestId, state, reviewer, now],
    );
    await this.pool.query('DELETE FROM kyc_contest_open WHERE contest_id = $1', [contestId]);
  }

  /** Open contests for the review queue: ids, codes and times only. */
  async listOpen(): Promise<{ contestId: string; caseId: string; code: RefusalCode; state: ContestState; filedAt: number }[]> {
    const r = await this.pool.query(
      `SELECT contest_id, case_id, code, state, filed_at FROM kyc_contests
       WHERE state IN ('open', 'overturn-proposed') ORDER BY filed_at, contest_id`,
    );
    return (r.rows as Record<string, unknown>[]).map((x) => ({
      contestId: String(x.contest_id),
      caseId: String(x.case_id),
      code: String(x.code) as RefusalCode,
      state: String(x.state) as ContestState,
      filedAt: Number(x.filed_at),
    }));
  }
}
