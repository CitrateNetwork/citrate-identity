/**
 * TOK1B X-2 (2/2): ongoing sanctions re-screening of live credentials, and the revocation
 * time limit.
 *
 * Paper v0.4 H.4 "Revocation": attestors re-screen members against sanctions lists; on a
 * designation the attestor revokes, and the token loses its weight within d = 30 days of the
 * revocation being recorded on the ledger (INV-W1, INV-I7). That bound only means something if
 * the attestor's own path from "the list changed" to "the revocation is on the ledger" is
 * bounded too. {@link REVOCATION_LIMITS} is that bound, stage by stage, and
 * {@link RevocationQueue.overdue} reports every case that has missed a stage.
 *
 * Flow: `rescreenLiveCases` screens every verified, unexpired case against the current list.
 * A NEW name match flags the case for human adjudication (the engine's lenient posture: no
 * automatic revocation). A reviewer decides `revoke` or `clear`; a revoke must then be
 * published (AttestorRegistry revocation tree, ID-S2 I2-3) within the publication limit.
 *
 * The job opens each identity record to screen it (server-side, under the case DEK) and
 * keeps nothing: it stores case ids, states and deadlines only, and logs counts only.
 */

import { createHash } from 'node:crypto';
import type { KycCaseStore, PgLike } from './kyc-cases-pg.js';
import { openField } from './kyc-crypto.js';
import type { SanctionsEntry, SanctionsScreener } from './kyc-screening.js';
import { serializeSchema } from './pg-schema.js';

export class RescreenError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RescreenError';
  }
}

/** Fingerprint of a public LIST entry (never of the member): which entries a decision saw. */
function entryFingerprint(e: SanctionsEntry): string {
  return createHash('sha256')
    .update(`${e.source}\x1f${e.name}\x1f${e.dob ?? ''}\x1f${[...e.programs].sort().join(',')}`)
    .digest('base64url')
    .slice(0, 22);
}

const H = 3600_000;

/**
 * Attestor-side stages from a list update to a published revocation. Their sum must not
 * exceed `totalMs` (pinned by test). Changing a stage is a compliance decision: say so in
 * the PR and in the paper's revocation text.
 */
export const REVOCATION_LIMITS = Object.freeze({
  /** Re-screen every live credential at least this often (matches the daily list refresh). */
  rescreenIntervalMs: 24 * H,
  /** The list snapshot may be at most this old (`kyc-sanctions.ts` STALE_MS). */
  listStaleMs: 36 * H,
  /** A flagged case is adjudicated by a human within this. */
  adjudicationMs: 72 * H,
  /** A decided revocation is published to the ledger within this. */
  publicationMs: 24 * H,
  /** Designation in the list to revocation on the ledger, end to end. */
  totalMs: 7 * 24 * H,
});

export type RevocationState = 'flagged' | 'revoke-decided' | 'cleared' | 'published';

export interface RevocationItem {
  caseId: string;
  state: RevocationState;
  /** Short machine reason, e.g. `sanctions-hit`; never a name or list entry. */
  reason: string;
  flaggedAt: number;
  adjudicateBy: number;
  decidedAt?: number;
  decidedBy?: string;
  publishBy?: number;
  publishedAt?: number;
}

const SCHEMA = `CREATE TABLE IF NOT EXISTS kyc_revocations (
  case_id       text PRIMARY KEY,
  state         text NOT NULL,
  reason        text NOT NULL,
  flagged_at    bigint NOT NULL,
  adjudicate_by bigint NOT NULL,
  decided_at    bigint,
  decided_by    text,
  publish_by    bigint,
  published_at  bigint,
  match_fp      text NOT NULL DEFAULT '[]'
)`;

const n = (v: unknown): number | undefined => (v == null ? undefined : Number(v));

export class RevocationQueue {
  /** `cases` is the case store: a revoke decision takes the case out of `verified` at once. */
  constructor(
    private readonly pool: PgLike,
    private readonly cases: Pick<KycCaseStore, 'setStatus'>,
  ) {}

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      await this.pool.query(SCHEMA);
    });
  }

  async get(caseId: string): Promise<RevocationItem | null> {
    const r = await this.pool.query('SELECT * FROM kyc_revocations WHERE case_id = $1', [caseId]);
    const x = r.rows[0] as Record<string, unknown> | undefined;
    if (!x) return null;
    return {
      caseId: String(x.case_id),
      state: String(x.state) as RevocationState,
      reason: String(x.reason),
      flaggedAt: Number(x.flagged_at),
      adjudicateBy: Number(x.adjudicate_by),
      decidedAt: n(x.decided_at),
      decidedBy: x.decided_by == null ? undefined : String(x.decided_by),
      publishBy: n(x.publish_by),
      publishedAt: n(x.published_at),
    };
  }

  /**
   * Flag a case. Idempotent while a flag is open (deadline unchanged). A CLEARED case is
   * flagged again only when the match includes a list entry the cleared decision did not see
   * (fingerprints of list entries, never of the member). Returns true when a flag was raised.
   */
  async flag(caseId: string, reason: string, now: number, fingerprints: string[] = []): Promise<boolean> {
    const fp = JSON.stringify([...new Set(fingerprints)].sort());
    const item = await this.get(caseId);
    if (!item) {
      await this.pool.query(
        `INSERT INTO kyc_revocations (case_id, state, reason, flagged_at, adjudicate_by, match_fp)
         VALUES ($1, 'flagged', $2, $3, $4, $5) ON CONFLICT (case_id) DO NOTHING`,
        [caseId, reason, now, now + REVOCATION_LIMITS.adjudicationMs, fp],
      );
      return true;
    }
    if (item.state !== 'cleared') return false;
    const r = await this.pool.query('SELECT match_fp FROM kyc_revocations WHERE case_id = $1', [caseId]);
    const seen = new Set(JSON.parse(String((r.rows[0] as { match_fp: string }).match_fp)) as string[]);
    if (fingerprints.every((f) => seen.has(f))) return false;
    const u = await this.pool.query(
      `UPDATE kyc_revocations SET state = 'flagged', reason = $2, flagged_at = $3, adjudicate_by = $4, match_fp = $5,
         decided_at = NULL, decided_by = NULL
       WHERE case_id = $1 AND state = 'cleared' RETURNING case_id`,
      [caseId, reason, now, now + REVOCATION_LIMITS.adjudicationMs, fp],
    );
    return u.rows.length === 1;
  }

  /** Adjudicate a flagged case. The state guard in the UPDATE makes a concurrent second decision a no-op. */
  async decide(caseId: string, outcome: 'revoke' | 'clear', actor: string, now: number): Promise<void> {
    const item = await this.get(caseId);
    if (!item || item.state !== 'flagged') throw new Error(`kyc-rescreen: ${caseId} is not a flagged case`);
    const r =
      outcome === 'clear'
        ? await this.pool.query(
            `UPDATE kyc_revocations SET state = 'cleared', decided_at = $2, decided_by = $3
             WHERE case_id = $1 AND state = 'flagged' RETURNING case_id`,
            [caseId, now, actor],
          )
        : await this.pool.query(
            `UPDATE kyc_revocations SET state = 'revoke-decided', decided_at = $2, decided_by = $3, publish_by = $4
             WHERE case_id = $1 AND state = 'flagged' RETURNING case_id`,
            [caseId, now, actor, now + REVOCATION_LIMITS.publicationMs],
          );
    // A concurrent decision got there first: this one did not stand.
    if (r.rows.length !== 1) throw new Error(`kyc-rescreen: ${caseId} was decided concurrently; this decision did not apply`);
    // A revoked person stops being a live credential now, not at publication (no new export).
    if (outcome === 'revoke') await this.cases.setStatus(caseId, 'revoked');
  }

  /** Record that the revocation reached the ledger (the I2-3 attestor client calls this). */
  async markPublished(caseId: string, now: number): Promise<void> {
    const item = await this.get(caseId);
    if (!item || item.state !== 'revoke-decided') throw new Error(`kyc-rescreen: ${caseId} is not a decided revocation`);
    const r = await this.pool.query(
      `UPDATE kyc_revocations SET state = 'published', published_at = $2 WHERE case_id = $1 AND state = 'revoke-decided' RETURNING case_id`,
      [caseId, now],
    );
    if (r.rows.length !== 1) throw new Error(`kyc-rescreen: ${caseId} was published concurrently`);
  }

  /** Every case past a stage deadline. Ids and deadlines only. */
  async overdue(now: number): Promise<{ caseId: string; stage: 'adjudication' | 'publication'; dueAt: number }[]> {
    const r = await this.pool.query(
      `SELECT case_id, state, adjudicate_by, publish_by FROM kyc_revocations
       WHERE (state = 'flagged' AND adjudicate_by < $1) OR (state = 'revoke-decided' AND publish_by < $1)
       ORDER BY case_id`,
      [now],
    );
    return (r.rows as Record<string, unknown>[]).map((x) =>
      String(x.state) === 'flagged'
        ? { caseId: String(x.case_id), stage: 'adjudication' as const, dueAt: Number(x.adjudicate_by) }
        : { caseId: String(x.case_id), stage: 'publication' as const, dueAt: Number(x.publish_by) },
    );
  }
}

/**
 * Re-screen every live (verified, unexpired, not tombstoned) case. A strong or weak NAME
 * match flags the case; an embargo-only review is not re-flagged (the nationality was
 * already adjudicated at verification). A case that cannot be opened is an error, never
 * a clean result.
 */
export async function rescreenLiveCases(deps: {
  store: KycCaseStore;
  getDek: (caseId: string) => Promise<Buffer | null>;
  screener: SanctionsScreener;
  /** Snapshot metadata (`kyc-sanctions.ts` sanctionsStatus): an empty or stale list is refused. */
  list: { count: number; ingestedAt: number; version: string };
  queue: RevocationQueue;
  now: number;
}): Promise<{ screened: number; flagged: number; errors: number }> {
  const { store, getDek, screener, queue, now, list } = deps;
  // Fail closed: screening against an empty or stale list would report every member clean.
  if (list.count <= 0) throw new RescreenError('sanctions list is empty; re-screen refused');
  if (now - list.ingestedAt > REVOCATION_LIMITS.listStaleMs) throw new RescreenError('sanctions list is stale; re-screen refused');
  let screened = 0;
  let flagged = 0;
  let errors = 0;
  for (const caseId of await store.listLiveVerifiedCaseIds(now)) {
    try {
      const c = await store.getCase(caseId);
      const dek = await getDek(caseId);
      if (!c?.identityCt || !dek) {
        errors++;
        continue;
      }
      const identity = JSON.parse(openField(c.identityCt, dek)) as { name?: string; nationality?: string; dob?: string };
      const r = screener.screen({ name: identity.name ?? '', nationality: identity.nationality, dob: identity.dob }, now);
      screened++;
      if (r.hits.length > 0 && (r.result === 'hit' || r.result === 'review')) {
        const fps = r.hits.map((h) => entryFingerprint(h.entry));
        if (await queue.flag(caseId, r.result === 'hit' ? 'sanctions-hit' : 'sanctions-weak-match', now, fps)) flagged++;
      }
    } catch {
      errors++;
    }
  }
  // Counts only: never a name, list entry or case content.
  // eslint-disable-next-line no-console
  console.log(`[kyc] re-screen: ${screened} screened, ${flagged} flagged, ${errors} errors`);
  return { screened, flagged, errors };
}

/**
 * Data-subject access (TOK-COMP gap 3): the subject's revocation-queue entries, for
 * `dsarExport({ sections })`. Structurally a `DsarSection` (`admin-kyc-actions.ts`).
 */
export function revocationDsarSection(queue: RevocationQueue): { name: string; collect(caseIds: string[]): Promise<unknown> } {
  return {
    name: 'revocations',
    async collect(caseIds: string[]) {
      const entries: RevocationItem[] = [];
      for (const caseId of caseIds) {
        const item = await queue.get(caseId);
        if (item) entries.push(item);
      }
      return { entries };
    },
  };
}
