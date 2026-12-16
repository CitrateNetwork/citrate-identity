/**
 * Postgres store for the opt-in PQ recovery service (ADR_PQ_ACCOUNTS 13.2).
 *
 *   pq_recovery_enrollment  one row per opted-in account: the bound identity (sub),
 *                           KYC tier and non-PII evidence at opt-in, KMS key
 *                           REFERENCES, the public guardian key and its hash,
 *                           contacts, status, and the single open-request slot
 *                           (atomic conditional UPDATE): a short in-flight lease
 *                           while a request runs, a 14-day hold once it is signed.
 *   pq_recovery_request     every co-sign request (for the 3-per-30-days limit).
 *   pq_recovery_challenge   single-use opt-in challenges (ERC-1271 binding).
 *   pq_recovery_stepup      single-use WebAuthn step-up challenges bound to
 *                           (sub, action, account, proposed config).
 *   pq_recovery_backoff     per IP / per session failure counters (exponential backoff).
 *   pq_recovery_audit       append-only, hash-chained (as kyc-audit-pg.ts):
 *                           hash = SHA256(prev_hash || canonical(entry)); prev_hash
 *                           is UNIQUE, so two concurrent appends cannot fork the
 *                           chain (the loser re-reads the tail and retries).
 *
 * No private key bytes exist here (custody is the KMS). The audit detail carries key
 * references and signature HASHES, never signatures or mu. pg-mem-safe schema
 * (information_schema probe, like the other stores).
 */
import { createHash, randomBytes } from 'node:crypto';
import { pgPoolOptions, serializeSchema } from '../pg-schema.js';

export interface PgLike {
  query(text: string, params?: unknown[]): Promise<{ rows: unknown[]; rowCount?: number | null }>;
  end?(): Promise<void>;
}

export const PQ_RECOVERY_TABLES = [
  'pq_recovery_enrollment',
  'pq_recovery_request',
  'pq_recovery_challenge',
  'pq_recovery_stepup',
  'pq_recovery_backoff',
  'pq_recovery_audit',
] as const;

const SCHEMA: Record<(typeof PQ_RECOVERY_TABLES)[number], string> = {
  pq_recovery_enrollment: `CREATE TABLE pq_recovery_enrollment (
    account           text   PRIMARY KEY,
    sub               text   NOT NULL,
    chain_id          bigint NOT NULL,
    kyc_level         int    NOT NULL,
    kyc_evidence      text   NOT NULL,
    backend           text   NOT NULL,
    mldsa_key_ref     text   NOT NULL,
    secp_key_ref      text   NOT NULL,
    mldsa_public_key  text   NOT NULL,
    guardian_key_hash text   NOT NULL,
    secp_address      text   NOT NULL,
    contacts          text   NOT NULL,
    status            text   NOT NULL,
    opted_in_at       bigint NOT NULL,
    opt_out_at        bigint,
    deletion_at       bigint,
    open_request_id   text,
    open_since        bigint,
    open_kind         text
  )`,
  pq_recovery_request: `CREATE TABLE pq_recovery_request (
    request_id      text   PRIMARY KEY,
    account         text   NOT NULL,
    sub             text   NOT NULL,
    status          text   NOT NULL,
    created_at      bigint NOT NULL,
    finished_at     bigint
  )`,
  pq_recovery_challenge: `CREATE TABLE pq_recovery_challenge (
    challenge  text    PRIMARY KEY,
    sub        text    NOT NULL,
    account    text    NOT NULL,
    issued_at  bigint  NOT NULL,
    expires_at bigint  NOT NULL,
    used       boolean NOT NULL
  )`,
  pq_recovery_stepup: `CREATE TABLE pq_recovery_stepup (
    challenge  text    PRIMARY KEY,
    sub        text    NOT NULL,
    binding    text    NOT NULL,
    expires_at bigint  NOT NULL,
    used       boolean NOT NULL
  )`,
  pq_recovery_backoff: `CREATE TABLE pq_recovery_backoff (
    key             text   PRIMARY KEY,
    failures        int    NOT NULL,
    next_allowed_at bigint NOT NULL
  )`,
  pq_recovery_audit: `CREATE TABLE pq_recovery_audit (
    audit_id  text   PRIMARY KEY,
    account   text,
    actor     text   NOT NULL,
    action    text   NOT NULL,
    detail    text,
    prev_hash text   NOT NULL UNIQUE,
    hash      text   NOT NULL,
    at        bigint NOT NULL
  )`,
};

export type EnrollmentStatus = 'active' | 'pending_removal' | 'deletion_scheduled';

/** Non-PII KYC evidence recorded at opt-in: which checks were completed, and a hash of the vendor reference. */
export interface KycEvidenceRecord {
  name: boolean;
  address: boolean;
  government_id: boolean;
  liveness: boolean;
  vendorRefHash: string | null;
}

export interface Enrollment {
  account: string;
  sub: string;
  chainId: number;
  kycLevel: number;
  kycEvidence: KycEvidenceRecord;
  backend: string;
  mldsaKeyRef: string;
  secpKeyRef: string;
  /** 0x-hex of the 1952-byte public key (public data). */
  mldsaPublicKey: string;
  guardianKeyHash: string;
  secpAddress: string;
  contacts: string[];
  status: EnrollmentStatus;
  optedInAt: number;
  optOutAt?: number;
  deletionAt?: number;
}

export interface AuditEntry {
  actor: string;
  action: string;
  account?: string;
  detail?: Record<string, unknown>;
}

export interface AuditRow extends AuditEntry {
  auditId: string;
  prevHash: string;
  hash: string;
  at: number;
}

const GENESIS = 'pq-recovery-audit-genesis';
const num = (v: unknown) => (v === null || v === undefined ? undefined : Number(v));

function auditDigest(prevHash: string, e: AuditEntry & { at: number }): string {
  const canonical = JSON.stringify({
    prevHash,
    actor: e.actor,
    action: e.action,
    account: e.account ?? null,
    detail: e.detail ?? null,
    at: e.at,
  });
  return createHash('sha256').update(canonical).digest('hex');
}

let counter = 0;

export class PgPqRecoveryStore {
  constructor(private readonly pool: PgLike) {}

  static async connect(databaseUrl: string): Promise<PgPqRecoveryStore> {
    const { Pool } = await import('pg');
    const store = new PgPqRecoveryStore(new Pool(pgPoolOptions(databaseUrl)));
    await store.ensureSchema();
    return store;
  }

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      for (const t of PQ_RECOVERY_TABLES) {
        const exists = await this.pool.query('SELECT 1 FROM information_schema.tables WHERE table_name = $1 LIMIT 1', [t]);
        if (exists.rows.length === 0) await this.pool.query(SCHEMA[t]);
      }
    });
  }

  // ── challenges ──
  async putChallenge(c: { challenge: string; sub: string; account: string; issuedAt: number; expiresAt: number }): Promise<void> {
    await this.pool.query(
      'INSERT INTO pq_recovery_challenge (challenge, sub, account, issued_at, expires_at, used) VALUES ($1, $2, $3, $4, $5, false)',
      [c.challenge.toLowerCase(), c.sub, c.account, c.issuedAt, c.expiresAt],
    );
  }

  /** Opt-in challenges issued to `sub` after `since` (per-identity issuance limit). */
  async countChallengesSince(sub: string, since: number): Promise<number> {
    const res = await this.pool.query('SELECT challenge FROM pq_recovery_challenge WHERE sub = $1 AND issued_at > $2', [sub, since]);
    return res.rows.length;
  }

  // ── step-up challenges ──
  async putStepUp(c: { challenge: string; sub: string; binding: string; expiresAt: number }): Promise<void> {
    await this.pool.query('INSERT INTO pq_recovery_stepup (challenge, sub, binding, expires_at, used) VALUES ($1, $2, $3, $4, false)', [
      c.challenge,
      c.sub,
      c.binding.toLowerCase(),
      c.expiresAt,
    ]);
  }

  /** Consumes the step-up challenge iff it is unused, unexpired and issued to (sub, binding). */
  async takeStepUp(challenge: string, sub: string, binding: string, now: number): Promise<boolean> {
    const res = await this.pool.query(
      `UPDATE pq_recovery_stepup SET used = true
       WHERE challenge = $1 AND sub = $2 AND binding = $3 AND used = false AND expires_at > $4`,
      [challenge, sub, binding.toLowerCase(), now],
    );
    return res.rowCount === 1;
  }

  /** Consumes the challenge iff it is unused, unexpired and issued to (sub, account). */
  async takeChallenge(challenge: string, sub: string, account: string, now: number): Promise<boolean> {
    const res = await this.pool.query(
      `UPDATE pq_recovery_challenge SET used = true
       WHERE challenge = $1 AND sub = $2 AND account = $3 AND used = false AND expires_at > $4`,
      [challenge.toLowerCase(), sub, account, now],
    );
    return res.rowCount === 1;
  }

  // ── enrollments ──
  async getEnrollment(account: string): Promise<Enrollment | undefined> {
    const res = await this.pool.query('SELECT * FROM pq_recovery_enrollment WHERE account = $1', [account]);
    const r = res.rows[0] as Record<string, unknown> | undefined;
    if (!r) return undefined;
    return {
      account: String(r.account),
      sub: String(r.sub),
      chainId: Number(r.chain_id),
      kycLevel: Number(r.kyc_level),
      kycEvidence: JSON.parse(String(r.kyc_evidence)) as KycEvidenceRecord,
      backend: String(r.backend),
      mldsaKeyRef: String(r.mldsa_key_ref),
      secpKeyRef: String(r.secp_key_ref),
      mldsaPublicKey: String(r.mldsa_public_key),
      guardianKeyHash: String(r.guardian_key_hash),
      secpAddress: String(r.secp_address),
      contacts: JSON.parse(String(r.contacts)) as string[],
      status: String(r.status) as EnrollmentStatus,
      optedInAt: Number(r.opted_in_at),
      ...(num(r.opt_out_at) !== undefined ? { optOutAt: num(r.opt_out_at)! } : {}),
      ...(num(r.deletion_at) !== undefined ? { deletionAt: num(r.deletion_at)! } : {}),
    };
  }

  async insertEnrollment(e: Enrollment): Promise<void> {
    await this.pool.query(
      `INSERT INTO pq_recovery_enrollment (account, sub, chain_id, kyc_level, kyc_evidence, backend, mldsa_key_ref, secp_key_ref,
         mldsa_public_key, guardian_key_hash, secp_address, contacts, status, opted_in_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
      [
        e.account,
        e.sub,
        e.chainId,
        e.kycLevel,
        JSON.stringify(e.kycEvidence),
        e.backend,
        e.mldsaKeyRef,
        e.secpKeyRef,
        e.mldsaPublicKey,
        e.guardianKeyHash,
        e.secpAddress,
        JSON.stringify(e.contacts),
        e.status,
        e.optedInAt,
      ],
    );
  }

  /** Enrollments of `sub` that still hold (or are about to release) KMS keys. */
  async countLiveEnrollmentsForSub(sub: string): Promise<number> {
    const res = await this.pool.query(
      "SELECT account FROM pq_recovery_enrollment WHERE sub = $1 AND status <> 'deletion_scheduled'",
      [sub],
    );
    return res.rows.length;
  }

  /** Removes a row whose keys are already scheduled for deletion (re-opt-in). */
  async deleteRetiredEnrollment(account: string): Promise<void> {
    await this.pool.query("DELETE FROM pq_recovery_enrollment WHERE account = $1 AND status = 'deletion_scheduled'", [account]);
  }

  async markPendingRemoval(account: string, at: number): Promise<void> {
    await this.pool.query(
      "UPDATE pq_recovery_enrollment SET status = 'pending_removal', opt_out_at = $2 WHERE account = $1 AND status = 'active'",
      [account, at],
    );
  }

  async markDeletionScheduled(account: string, at: number): Promise<void> {
    await this.pool.query(
      "UPDATE pq_recovery_enrollment SET status = 'deletion_scheduled', deletion_at = $2 WHERE account = $1 AND status = 'pending_removal'",
      [account, at],
    );
  }

  // ── requests and the open slot ──
  /**
   * Takes the account's single open-request slot as an in-flight lease. The slot is
   * free when empty, when an in-flight lease is older than `leaseStaleBefore` (the
   * request crashed), or when a signed hold is older than `holdStaleBefore`.
   */
  async tryOpenRequest(
    account: string,
    requestId: string,
    now: number,
    leaseStaleBefore: number,
    holdStaleBefore: number,
  ): Promise<boolean> {
    const res = await this.pool.query(
      `UPDATE pq_recovery_enrollment SET open_request_id = $1, open_since = $2, open_kind = 'in_flight'
       WHERE account = $3 AND (open_request_id IS NULL
         OR (open_kind = 'in_flight' AND open_since < $4)
         OR (open_kind = 'signed' AND open_since < $5))`,
      [requestId, now, account, leaseStaleBefore, holdStaleBefore],
    );
    return res.rowCount === 1;
  }

  /** Refreshes the in-flight lease; false when this request no longer holds the slot. */
  async renewLease(account: string, requestId: string, now: number): Promise<boolean> {
    const res = await this.pool.query(
      "UPDATE pq_recovery_enrollment SET open_since = $3 WHERE account = $1 AND open_request_id = $2 AND open_kind = 'in_flight'",
      [account, requestId, now],
    );
    return res.rowCount === 1;
  }

  /** Converts the lease into the signed hold (one recovery in flight per timelock). */
  async holdSignedRequest(account: string, requestId: string, at: number): Promise<void> {
    await this.pool.query(
      "UPDATE pq_recovery_enrollment SET open_kind = 'signed', open_since = $3 WHERE account = $1 AND open_request_id = $2",
      [account, requestId, at],
    );
  }

  async releaseRequest(account: string, requestId: string): Promise<void> {
    await this.pool.query(
      'UPDATE pq_recovery_enrollment SET open_request_id = NULL, open_since = NULL, open_kind = NULL WHERE account = $1 AND open_request_id = $2',
      [account, requestId],
    );
  }

  async insertRequest(r: { requestId: string; account: string; sub: string; createdAt: number }): Promise<void> {
    await this.pool.query(
      "INSERT INTO pq_recovery_request (request_id, account, sub, status, created_at) VALUES ($1, $2, $3, 'open', $4)",
      [r.requestId, r.account, r.sub, r.createdAt],
    );
  }

  async finishRequest(requestId: string, status: 'signed' | 'refused', at: number): Promise<void> {
    await this.pool.query('UPDATE pq_recovery_request SET status = $2, finished_at = $3 WHERE request_id = $1', [
      requestId,
      status,
      at,
    ]);
  }

  async countRequestsSince(account: string, since: number): Promise<number> {
    const res = await this.pool.query('SELECT request_id FROM pq_recovery_request WHERE account = $1 AND created_at > $2', [
      account,
      since,
    ]);
    return res.rows.length;
  }

  // ── backoff ──
  async getBackoff(key: string): Promise<{ failures: number; nextAllowedAt: number } | undefined> {
    const res = await this.pool.query('SELECT failures, next_allowed_at FROM pq_recovery_backoff WHERE key = $1', [key]);
    const r = res.rows[0] as Record<string, unknown> | undefined;
    return r ? { failures: Number(r.failures), nextAllowedAt: Number(r.next_allowed_at) } : undefined;
  }

  async setBackoff(key: string, failures: number, nextAllowedAt: number): Promise<void> {
    const res = await this.pool.query('UPDATE pq_recovery_backoff SET failures = $2, next_allowed_at = $3 WHERE key = $1', [
      key,
      failures,
      nextAllowedAt,
    ]);
    if (res.rowCount !== 1) {
      await this.pool.query('INSERT INTO pq_recovery_backoff (key, failures, next_allowed_at) VALUES ($1, $2, $3)', [
        key,
        failures,
        nextAllowedAt,
      ]);
    }
  }

  async clearBackoff(key: string): Promise<void> {
    await this.pool.query('DELETE FROM pq_recovery_backoff WHERE key = $1', [key]);
  }

  // ── audit (append-only, hash-chained) ──
  /** The chain tail: the one row whose hash no other row names as its prev_hash. */
  private async tailHash(): Promise<string> {
    const res = await this.pool.query('SELECT prev_hash, hash FROM pq_recovery_audit');
    const rows = res.rows as { prev_hash: unknown; hash: unknown }[];
    if (rows.length === 0) return GENESIS;
    const prevs = new Set(rows.map((r) => String(r.prev_hash)));
    const tails = rows.map((r) => String(r.hash)).filter((h) => !prevs.has(h));
    // A well-formed chain has exactly one tail; anything else is refused (UNIQUE then fails).
    return tails.length === 1 ? tails[0]! : GENESIS;
  }

  /**
   * Appends one entry. `prev_hash` is UNIQUE, so a concurrent append that read the
   * same tail fails its INSERT instead of forking the chain; it then re-reads the
   * tail and retries. Gives up (throws) after a few lost races.
   */
  async appendAudit(entry: AuditEntry, at: number): Promise<AuditRow> {
    let lastErr: unknown;
    for (let attempt = 0; attempt < 32; attempt++) {
      const prevHash = await this.tailHash();
      const hash = auditDigest(prevHash, { ...entry, at });
      counter = (counter + 1) % 1e6;
      const auditId = `pqr_${at.toString(36)}_${counter.toString(36).padStart(4, '0')}_${randomBytes(4).toString('hex')}`;
      try {
        await this.pool.query(
          `INSERT INTO pq_recovery_audit (audit_id, account, actor, action, detail, prev_hash, hash, at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
          [auditId, entry.account ?? null, entry.actor, entry.action, entry.detail ? JSON.stringify(entry.detail) : null, prevHash, hash, at],
        );
        return { auditId, prevHash, hash, at, ...entry };
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error('audit append failed');
  }

  async listAudit(account: string): Promise<AuditRow[]> {
    const res = await this.pool.query('SELECT * FROM pq_recovery_audit WHERE account = $1 ORDER BY at ASC, audit_id ASC', [account]);
    return (res.rows as Record<string, unknown>[]).map(rowToAudit);
  }

  /** Walks the chain from the genesis by prev_hash; every row must be on it exactly once. */
  async verifyAuditChain(): Promise<{ ok: boolean; brokenAt?: string; count: number }> {
    const res = await this.pool.query('SELECT * FROM pq_recovery_audit');
    const rows = (res.rows as Record<string, unknown>[]).map(rowToAudit);
    const byPrev = new Map(rows.map((r) => [r.prevHash, r]));
    let prev = GENESIS;
    const onChain = new Set<string>();
    for (;;) {
      const r = byPrev.get(prev);
      if (!r || onChain.has(r.auditId)) break;
      if (r.hash !== auditDigest(prev, r)) return { ok: false, brokenAt: r.auditId, count: rows.length };
      onChain.add(r.auditId);
      prev = r.hash;
    }
    const off = rows.find((r) => !onChain.has(r.auditId));
    if (off) return { ok: false, brokenAt: off.auditId, count: rows.length };
    return { ok: true, count: rows.length };
  }
}

function rowToAudit(r: Record<string, unknown>): AuditRow {
  return {
    auditId: String(r.audit_id),
    ...(r.account ? { account: String(r.account) } : {}),
    actor: String(r.actor),
    action: String(r.action),
    ...(r.detail ? { detail: JSON.parse(String(r.detail)) as Record<string, unknown> } : {}),
    prevHash: String(r.prev_hash),
    hash: String(r.hash),
    at: Number(r.at),
  };
}
