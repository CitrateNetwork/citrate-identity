/**
 * TOK1B I1-2: one person, one credential. Deduplication by a keyed index.
 *
 * Decision: `docs/ADR-2026-11-30-one-person-one-sbt.md` section 2. Planset: TOK1B
 * 02_ARCHITECTURE section 2.2 (assumption A-1), 05 ID-S1 I1-2.
 *
 * Before the attestor signs a credential it computes keyed tags over the normalised
 * attributes of EVERY document the person presents:
 *   - `name_dob`    HMAC(key, normalised name, date of birth as YYMMDD)
 *   - `national_id` HMAC(key, issuing country, national identity number), when present
 *   - `document`    HMAC(key, issuing country, document number), when present
 * and checks them against the index. A hit links the case to the existing person, and a
 * second credential is refused unless the holder proves renewal continuity (same holder
 * secret, `renewal_continuity`, verified by an injected verifier; absent until ID-S3, so
 * renewals fail closed). There is NO one-to-many face search anywhere in this module.
 *
 * The key is used for this index only (never the KYC master key) and is resolved BY
 * REFERENCE (`KYC_DEDUP_KEY_REF`, an op:// or kms:// reference) through an injected
 * {@link SecretResolver}. A raw key value in the environment is refused.
 *
 * PII: this module never logs, and stores only tags (keyed hashes), opaque person ids,
 * holder commitments (hiding, chosen by the holder) and timestamps.
 */

import { createHmac, randomUUID } from 'node:crypto';
import type { PgLike } from './kyc-cases-pg.js';
import { serializeSchema } from './pg-schema.js';

const KEY_LEN = 32;
const DOMAIN = 'citrate-identity/dedup/v1';
/**
 * Domain of the MemberSBTv2 attestor-path person tag (src/sbt/person-tag.ts,
 * docs/SBT_PERSON_TAG.md). Same key as the index, its own domain: a dedup tag is never a
 * person tag.
 */
export const SBT_PERSON_TAG_DOMAIN = 'citrate-identity/sbt-person-tag/v1';

export class DedupKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DedupKeyError';
  }
}

// ── normalisation ─────────────────────────────────────────────────────────────

/**
 * Name: NFKD, strip combining marks, lowercase, keep letters and digits of every script,
 * split on everything else, sort tokens (documents disagree on given/family order).
 */
export function normaliseName(s: string | undefined): string {
  if (!s) return '';
  const tokens = s
    .normalize('NFKD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter(Boolean);
  return tokens.sort().join(' ');
}

/**
 * Date of birth, canonical form `YYMMDD`. Accepts a full ISO date (YYYY-MM-DD, optional
 * time suffix) or the MRZ form YYMMDD (`src/kyc-mrz.ts`), and validates month and day.
 * The century is deliberately dropped: an MRZ carries only two year digits, and inferring
 * the century from today's date would change a person's tag over time. Two people with the
 * same normalised name and the same YYMMDD a century apart is a negligible collision.
 * Ambiguous forms (17/04/1991, year only) are refused, never guessed.
 */
export function normaliseDob(s: string | undefined): string | null {
  if (!s) return null;
  const t = s.trim();
  let yy: string, mo: string, d: string, fullYear: number | null;
  const iso = /^(\d{4})-(\d{2})-(\d{2})(?:[T ].*)?$/.exec(t);
  const mrz = /^(\d{2})(\d{2})(\d{2})$/.exec(t);
  if (iso) {
    [yy, mo, d, fullYear] = [iso[1].slice(2), iso[2], iso[3], Number(iso[1])];
  } else if (mrz) {
    [yy, mo, d, fullYear] = [mrz[1], mrz[2], mrz[3], null];
  } else {
    return null;
  }
  // Validate against a leap year when the century is unknown (accepts 29 Feb of any YY
  // divisible by 4, the most permissive reading of an MRZ date).
  const y = fullYear ?? 2000 + Number(yy);
  const dt = new Date(Date.UTC(y, Number(mo) - 1, Number(d)));
  if (dt.getUTCMonth() !== Number(mo) - 1 || dt.getUTCDate() !== Number(d)) return null;
  return `${yy}${mo}${d}`;
}

/** Identity numbers: issuing country (ICAO / ISO code, 1-3 letters, e.g. MRZ `D`) plus uppercase alphanumerics. */
export function normaliseIdNumber(country: string | undefined, number: string | undefined): string | null {
  const c = (country ?? '').trim().toUpperCase();
  const n = (number ?? '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (!/^[A-Z]{1,3}$/.test(c) || n.length === 0) return null;
  return `${c}:${n}`;
}

// ── tags ──────────────────────────────────────────────────────────────────────

export interface DedupAttributes {
  name?: string;
  dob?: string;
  nationalId?: { country: string; number: string };
  document?: { country: string; number: string };
}

export type DedupTagKind = 'name_dob' | 'national_id' | 'document';

export interface DedupTag {
  kind: DedupTagKind;
  tag: string;
}

function mac(key: Buffer, kind: string, value: string): string {
  return createHmac('sha256', key).update(`${DOMAIN}\x1f${kind}\x1f${value}`, 'utf8').digest('base64url');
}

function assertKey(key: Buffer): void {
  if (key.length !== KEY_LEN) throw new DedupKeyError(`dedup key must be ${KEY_LEN} bytes; got ${key.length}`);
}

export class PersonTagError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PersonTagError';
  }
}

/** The normalised person-tag input `name 0x1f YYMMDD`, or null when unusable. */
export function personTagValue(name: string | undefined, dob: string | undefined): string | null {
  const n = normaliseName(name);
  const d = normaliseDob(dob);
  return n && d ? `${n}\x1f${d}` : null;
}

/**
 * The SBT person tag of a normalised value: HMAC-SHA256(key, SBT_PERSON_TAG_DOMAIN 0x1f
 * "name_dob" 0x1f value), 32 bytes as 0x hex (a Solidity bytes32).
 */
export function personTagOfValue(key: Buffer, value: string): `0x${string}` {
  assertKey(key);
  const mac = createHmac('sha256', key).update(`${SBT_PERSON_TAG_DOMAIN}\x1fname_dob\x1f${value}`, 'utf8').digest();
  // MemberSBTv2 refuses a zero tag; HMAC-SHA256 gives one with probability 2^-256.
  if (mac.every((b) => b === 0)) throw new PersonTagError('person tag is zero');
  return `0x${mac.toString('hex')}`;
}

/**
 * The person tag of the admitted documents: the smallest tag over every document whose name
 * and date of birth are usable (deterministic when two documents spell a name differently).
 */
function sbtPersonTagOf(documents: DedupAttributes[], key: Buffer): `0x${string}` | undefined {
  let best: `0x${string}` | undefined;
  for (const d of documents) {
    const v = personTagValue(d.name, d.dob);
    if (v === null) continue;
    const t = personTagOfValue(key, v);
    if (best === undefined || t < best) best = t;
  }
  return best;
}

/** Unique tags (deduplicated) over every presented document. */
export function dedupTags(documents: DedupAttributes[], key: Buffer): DedupTag[] {
  assertKey(key);
  const out = new Map<string, DedupTag>();
  const add = (kind: DedupTagKind, value: string | null) => {
    if (!value) return;
    const tag = mac(key, kind, value);
    out.set(tag, { kind, tag });
  };
  for (const d of documents) {
    const name = normaliseName(d.name);
    const dob = normaliseDob(d.dob);
    if (name && dob) add('name_dob', `${name}\x1f${dob}`);
    if (d.nationalId) add('national_id', normaliseIdNumber(d.nationalId.country, d.nationalId.number));
    if (d.document) add('document', normaliseIdNumber(d.document.country, d.document.number));
  }
  return [...out.values()];
}

/** Keyed tags of the national-id ISSUERS (non-unique: many people share one), for namesakes. */
function issuerTags(documents: DedupAttributes[], key: Buffer): string[] {
  const s = new Set<string>();
  for (const d of documents) {
    const c = d.nationalId && normaliseIdNumber(d.nationalId.country, d.nationalId.number);
    if (c) s.add(mac(key, 'nid_issuer', c.split(':')[0]));
  }
  return [...s];
}

// ── key by reference ──────────────────────────────────────────────────────────

/** Resolves a secret REFERENCE (op://vault/item/field or kms://...) to bytes. Backend-specific. */
export interface SecretResolver {
  resolve(ref: string): Promise<Buffer>;
}

export interface DedupKeySource {
  /** The reference, for audit. Never the key. */
  readonly keyRef: string;
  getKey(): Promise<Buffer>;
}

/**
 * op://vault/item/field, kms://..., or file:///absolute/path (a 0400 key file on the identity
 * host, lead decision 2026-12-09T12:39:58Z; resolved by src/kyc-dedup-key-file.ts).
 */
const REF_RE = /^(op:\/\/[^/\s]+\/[^/\s]+\/[^/\s]+|kms:\/\/\S+|file:\/\/\/[^\s]+)$/;

/**
 * Build the key source from `KYC_DEDUP_KEY_REF`. Fails closed: no reference, a malformed
 * reference, a raw `KYC_DEDUP_KEY` value, or no resolver backend all throw.
 */
export function resolveDedupKeySource(
  env: NodeJS.ProcessEnv,
  opts: { resolver?: SecretResolver },
): DedupKeySource {
  if (env.KYC_DEDUP_KEY !== undefined) {
    throw new DedupKeyError('KYC_DEDUP_KEY holds a raw key; the dedup key is taken by reference only (KYC_DEDUP_KEY_REF)');
  }
  const ref = env.KYC_DEDUP_KEY_REF?.trim();
  if (!ref) throw new DedupKeyError('KYC_DEDUP_KEY_REF is unset (op://<vault>/<item>/<field> or kms://...)');
  if (!REF_RE.test(ref)) throw new DedupKeyError('KYC_DEDUP_KEY_REF is not an op://, kms:// or file:/// reference');
  const resolver = opts.resolver;
  if (!resolver) throw new DedupKeyError('no secret resolver backend is wired for KYC_DEDUP_KEY_REF; refusing (fail closed)');
  return {
    keyRef: ref,
    async getKey() {
      const k = await resolver.resolve(ref);
      assertKey(k);
      return k;
    },
  };
}

// ── index store ───────────────────────────────────────────────────────────────

export interface DedupPerson {
  personId: string;
  /** Latest holder commitment (hiding), if one was bound. */
  commitment?: string;
  status: 'live' | 'revoked';
  createdAt: number;
  updatedAt: number;
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS kyc_dedup_persons (
    person_id  text PRIMARY KEY,
    commitment text,
    status     text NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS kyc_dedup_tags (
    tag        text PRIMARY KEY,
    kind       text NOT NULL,
    person_id  text NOT NULL,
    created_at bigint NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS kyc_dedup_case_links (
    case_id    text PRIMARY KEY,
    person_id  text NOT NULL,
    created_at bigint NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS kyc_dedup_issuers (
    person_id  text NOT NULL,
    issuer_tag text NOT NULL,
    PRIMARY KEY (person_id, issuer_tag)
  )`,
  // The MemberSBTv2 attestor-path person tag (keyed PRF output, public once minted). One per
  // person, fixed at the person's first admission so later documents never re-tag them.
  `CREATE TABLE IF NOT EXISTS kyc_dedup_sbt_tags (
    person_id  text PRIMARY KEY,
    person_tag text NOT NULL UNIQUE,
    created_at bigint NOT NULL
  )`,
];

export class DedupIndex {
  constructor(private readonly pool: PgLike) {}

  /** This index over another connection (the session of a case-lock transaction). */
  on(q: PgLike): DedupIndex {
    return new DedupIndex(q);
  }

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      for (const sql of SCHEMA) await this.pool.query(sql);
    });
  }

  /** tag -> person id, for the tags already bound. */
  async lookup(tags: string[]): Promise<Map<string, string>> {
    const m = new Map<string, string>();
    if (tags.length === 0) return m;
    // Expanded IN list rather than `= ANY($1)`: portable across pg and the pg-mem test double.
    const params = tags.map((_, i) => `$${i + 1}`).join(', ');
    const r = await this.pool.query(`SELECT tag, person_id FROM kyc_dedup_tags WHERE tag IN (${params})`, tags);
    for (const row of r.rows as { tag: string; person_id: string }[]) m.set(row.tag, row.person_id);
    return m;
  }

  async getPerson(personId: string): Promise<DedupPerson | null> {
    const r = await this.pool.query(
      'SELECT person_id, commitment, status, created_at, updated_at FROM kyc_dedup_persons WHERE person_id = $1',
      [personId],
    );
    const row = r.rows[0] as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      personId: String(row.person_id),
      commitment: row.commitment == null ? undefined : String(row.commitment),
      status: String(row.status) as DedupPerson['status'],
      createdAt: Number(row.created_at),
      updatedAt: Number(row.updated_at),
    };
  }

  async issuerTagsOf(personId: string): Promise<Set<string>> {
    const r = await this.pool.query('SELECT issuer_tag FROM kyc_dedup_issuers WHERE person_id = $1', [personId]);
    return new Set((r.rows as { issuer_tag: string }[]).map((x) => x.issuer_tag));
  }

  async personKinds(personId: string): Promise<Set<string>> {
    const r = await this.pool.query('SELECT kind FROM kyc_dedup_tags WHERE person_id = $1', [personId]);
    return new Set((r.rows as { kind: string }[]).map((x) => x.kind));
  }

  async createPerson(commitment: string | undefined, now: number): Promise<string> {
    const personId = `p_${randomUUID()}`;
    await this.pool.query(
      'INSERT INTO kyc_dedup_persons (person_id, commitment, status, created_at, updated_at) VALUES ($1, $2, $3, $4, $4)',
      [personId, commitment ?? null, 'live', now],
    );
    return personId;
  }

  /**
   * Bind tags to a person in sorted tag order, stopping at the first tag someone else holds.
   * Sorted order means two concurrent cases for one person race on the same first shared
   * tag, so one of them wins everything instead of each winning one tag and both being
   * refused. Returns the conflicting tag (if any) and the tags this call newly bound, so a
   * caller can undo exactly those.
   */
  async bindTags(personId: string, tags: DedupTag[], now: number): Promise<{ taken: string[]; inserted: string[] }> {
    const inserted: string[] = [];
    for (const t of [...tags].sort((a, b) => (a.tag < b.tag ? -1 : a.tag > b.tag ? 1 : 0))) {
      if ((await this.lookup([t.tag])).get(t.tag) === personId) continue; // already this person's
      await this.pool.query(
        'INSERT INTO kyc_dedup_tags (tag, kind, person_id, created_at) VALUES ($1, $2, $3, $4) ON CONFLICT (tag) DO NOTHING',
        [t.tag, t.kind, personId, now],
      );
      // The primary key decides the race; read back the owner instead of trusting rowCount.
      if ((await this.lookup([t.tag])).get(t.tag) !== personId) return { taken: [t.tag], inserted };
      inserted.push(t.tag);
    }
    return { taken: [], inserted };
  }

  /**
   * Fix the person's SBT person tag, once. `kept` when the person already has one (it never
   * changes), `taken` when another person holds this tag.
   */
  async bindSbtTag(personId: string, personTag: string, now: number): Promise<'bound' | 'kept' | 'taken'> {
    if (await this.sbtTagOf(personId)) return 'kept';
    await this.pool.query(
      'INSERT INTO kyc_dedup_sbt_tags (person_id, person_tag, created_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING',
      [personId, personTag, now],
    );
    const r = await this.pool.query('SELECT person_id FROM kyc_dedup_sbt_tags WHERE person_tag = $1', [personTag]);
    const owner = (r.rows[0] as { person_id?: string } | undefined)?.person_id;
    if (owner === personId) return 'bound';
    return (await this.sbtTagOf(personId)) ? 'kept' : 'taken';
  }

  async sbtTagOf(personId: string): Promise<`0x${string}` | null> {
    const r = await this.pool.query('SELECT person_tag FROM kyc_dedup_sbt_tags WHERE person_id = $1', [personId]);
    const t = (r.rows[0] as { person_tag?: string } | undefined)?.person_tag;
    return t ? (t as `0x${string}`) : null;
  }

  /** Remove tags this person holds (undo of a refused bind). */
  async unbindTags(personId: string, tags: string[]): Promise<void> {
    for (const tag of tags) {
      await this.pool.query('DELETE FROM kyc_dedup_tags WHERE tag = $1 AND person_id = $2', [tag, personId]);
    }
  }

  async bindIssuers(personId: string, issuers: string[]): Promise<void> {
    for (const i of issuers) {
      await this.pool.query(
        'INSERT INTO kyc_dedup_issuers (person_id, issuer_tag) VALUES ($1, $2) ON CONFLICT (person_id, issuer_tag) DO NOTHING',
        [personId, i],
      );
    }
  }

  /**
   * Compare-and-swap the holder commitment: succeeds only if the person is still live and
   * still holds `prior`. Two renewals checked against the same prior cannot both succeed,
   * and a revocation after the check makes the swap fail.
   */
  async swapCommitment(personId: string, prior: string, next: string, now: number): Promise<boolean> {
    const r = await this.pool.query(
      `UPDATE kyc_dedup_persons SET commitment = $3, updated_at = $4
       WHERE person_id = $1 AND status = 'live' AND commitment = $2 RETURNING person_id`,
      [personId, prior, next, now],
    );
    return r.rows.length === 1;
  }

  async markRevoked(personId: string, now: number): Promise<void> {
    await this.pool.query("UPDATE kyc_dedup_persons SET status = 'revoked', updated_at = $2 WHERE person_id = $1", [
      personId,
      now,
    ]);
  }

  /**
   * Record which person a verified case was bound to (the SBT credential export needs it).
   * A case has one link, and the first one stays: returns the person the case is linked to
   * after this call, which is `personId` only when this call's link is the one that holds.
   */
  async linkCase(caseId: string, personId: string, now: number): Promise<string> {
    await this.pool.query(
      'INSERT INTO kyc_dedup_case_links (case_id, person_id, created_at) VALUES ($1, $2, $3) ON CONFLICT (case_id) DO NOTHING',
      [caseId, personId, now],
    );
    // The primary key decides; read back the holder instead of trusting the insert.
    return (await this.personForCase(caseId)) ?? personId;
  }

  /**
   * Remove a case's link to a person (KYC-MOVE-065: the old account's case after a super-admin
   * move). Only the link row of that case and that person; the person and its tags stay.
   */
  async unlinkCase(caseId: string, personId: string): Promise<void> {
    await this.pool.query('DELETE FROM kyc_dedup_case_links WHERE case_id = $1 AND person_id = $2', [caseId, personId]);
  }

  async personForCase(caseId: string): Promise<string | null> {
    const r = await this.pool.query('SELECT person_id FROM kyc_dedup_case_links WHERE case_id = $1', [caseId]);
    const row = r.rows[0] as { person_id: string } | undefined;
    return row ? String(row.person_id) : null;
  }

  /** The cases linked to a person (any account). */
  async casesOfPerson(personId: string): Promise<string[]> {
    const r = await this.pool.query('SELECT case_id FROM kyc_dedup_case_links WHERE person_id = $1 ORDER BY case_id', [personId]);
    return (r.rows as Record<string, unknown>[]).map((x) => String(x.case_id));
  }

  /** Erase a person and every tag (right to erasure, retention end). */
  async erasePerson(personId: string): Promise<void> {
    await this.pool.query('DELETE FROM kyc_dedup_tags WHERE person_id = $1', [personId]);
    await this.pool.query('DELETE FROM kyc_dedup_issuers WHERE person_id = $1', [personId]);
    await this.pool.query('DELETE FROM kyc_dedup_case_links WHERE person_id = $1', [personId]);
    await this.pool.query('DELETE FROM kyc_dedup_sbt_tags WHERE person_id = $1', [personId]);
    await this.pool.query('DELETE FROM kyc_dedup_persons WHERE person_id = $1', [personId]);
  }
}

// ── gate ──────────────────────────────────────────────────────────────────────

/** Verifier for the ID-S3 `renewal_continuity` proof. None exists yet: renewals fail closed. */
export interface RenewalContinuityVerifier {
  verify(input: { priorCommitment: string; newCommitment: string; proof: string }): Promise<boolean>;
}

export type DedupRefusal =
  | 'duplicate-person'
  | 'renewal-secret-mismatch'
  | 'renewal-proof-unavailable'
  | 'possible-namesake'
  | 'conflicting-records'
  | 'person-revoked'
  | 'insufficient-attributes';

export interface DedupVerdict {
  outcome: 'new-person' | 'renewal' | 'refused';
  reason?: DedupRefusal;
  /** The linked person, when one exists. Opaque; not PII. */
  personId?: string;
  /** Internal: tags to bind on commit. Keyed hashes only. */
  tags: DedupTag[];
  issuers: string[];
  newCommitment?: string;
  /** Renewal only: the commitment the continuity proof was checked against (for the CAS). */
  priorCommitment?: string;
  /** Internal: the MemberSBTv2 person tag of these documents (bound on a new person only). */
  sbtPersonTag?: `0x${string}`;
}

export class DedupGate {
  constructor(
    private readonly deps: {
      index: DedupIndex;
      keySource: DedupKeySource;
      continuity?: RenewalContinuityVerifier;
    },
  ) {}

  /** This gate over another connection (the session of a case-lock transaction). Same key. */
  on(q: PgLike): DedupGate {
    return new DedupGate({ ...this.deps, index: this.deps.index.on(q) });
  }

  /** Whether the person holds a name and date-of-birth tag (every completed binding does). */
  async holdsNameDob(personId: string): Promise<boolean> {
    return (await this.deps.index.personKinds(personId)).has('name_dob');
  }

  /** The person a case was already bound to, with that person's status, or null. */
  async caseBinding(caseId: string): Promise<{ personId: string; status: DedupPerson['status'] } | null> {
    const personId = await this.deps.index.personForCase(caseId);
    if (!personId) return null;
    const p = await this.deps.index.getPerson(personId);
    return p ? { personId, status: p.status } : null;
  }

  /** The cases linked to a person, from any account (KYC-RESET-065). */
  async casesOfPerson(personId: string): Promise<string[]> {
    return this.deps.index.casesOfPerson(personId);
  }

  /**
   * KYC-RESET-065: release a person's one-person record so the same document can verify again:
   * the person, its tags, issuer tags, member-token person tag and case links are removed (the
   * same rows as the right-to-erasure path, DedupIndex.erasePerson). Run on the reset's
   * transaction session. The audit row of the reset keeps only a hash of the person id.
   */
  async releasePerson(personId: string): Promise<void> {
    await this.deps.index.erasePerson(personId);
  }

  /**
   * KYC-MOVE-065: move a person's case link from one case to another (a super admin moving a
   * member's verification to their new account). Writes nothing to the person or its tags, so the
   * one-person record stays one person. Run inside the target case's lock, with this gate bound to
   * that transaction (`gate.on(q)`); the caller then runs {@link linkCaseToPerson} on the target so
   * the target's own document readings must lead to this person (kyc-person-link.ts).
   *   - `from_not_linked`: the source case is not linked to `personId` (nothing written);
   *   - `to_linked_elsewhere`: the target case is linked to another person (nothing written).
   */
  async moveCaseLink(
    fromCaseId: string,
    toCaseId: string,
    personId: string,
    now: number,
  ): Promise<'moved' | 'from_not_linked' | 'to_linked_elsewhere'> {
    const { index } = this.deps;
    if ((await index.personForCase(fromCaseId)) !== personId) return 'from_not_linked';
    const holder = await index.personForCase(toCaseId);
    if (holder !== null && holder !== personId) return 'to_linked_elsewhere';
    if (holder === null && (await index.linkCase(toCaseId, personId, now)) !== personId) return 'to_linked_elsewhere';
    await index.unlinkCase(fromCaseId, personId);
    return 'moved';
  }

  /** The person's MemberSBTv2 person tag, fixed at first admission; null if none. */
  async sbtPersonTag(personId: string): Promise<`0x${string}` | null> {
    return this.deps.index.sbtTagOf(personId);
  }

  /** Decide whether a credential may be issued for these documents. Read-only. */
  async check(input: {
    documents: DedupAttributes[];
    newCommitment?: string;
    continuityProof?: string;
  }): Promise<DedupVerdict> {
    const key = await this.deps.keySource.getKey();
    const tags = dedupTags(input.documents, key);
    const issuers = issuerTags(input.documents, key);
    const base = { tags, issuers, newCommitment: input.newCommitment, sbtPersonTag: sbtPersonTagOf(input.documents, key) };
    if (!tags.some((t) => t.kind === 'name_dob')) {
      return { ...base, outcome: 'refused', reason: 'insufficient-attributes' };
    }

    const hits = await this.deps.index.lookup(tags.map((t) => t.tag));
    const persons = new Set(hits.values());
    if (persons.size === 0) return { ...base, outcome: 'new-person' };
    if (persons.size > 1) return { ...base, outcome: 'refused', reason: 'conflicting-records' };

    const personId = [...persons][0];
    const person = await this.deps.index.getPerson(personId);
    if (!person) return { ...base, outcome: 'refused', reason: 'conflicting-records' };
    if (person.status === 'revoked') return { ...base, outcome: 'refused', reason: 'person-revoked', personId };

    // Namesake: only the name_dob tag matched, and both sides hold a national id from the
    // same issuer whose numbers differ (a national id is lifelong per person).
    const hitKinds = new Set(tags.filter((t) => hits.has(t.tag)).map((t) => t.kind));
    if (hitKinds.size === 1 && hitKinds.has('name_dob') && tags.some((t) => t.kind === 'national_id')) {
      const theirs = await this.deps.index.issuerTagsOf(personId);
      if (issuers.some((i) => theirs.has(i))) {
        return { ...base, outcome: 'refused', reason: 'possible-namesake', personId };
      }
    }

    // Same person. Only a renewal that proves the same holder secret may proceed.
    if (!input.continuityProof || !input.newCommitment || !person.commitment) {
      return { ...base, outcome: 'refused', reason: 'duplicate-person', personId };
    }
    if (!this.deps.continuity) {
      return { ...base, outcome: 'refused', reason: 'renewal-proof-unavailable', personId };
    }
    const ok = await this.deps.continuity.verify({
      priorCommitment: person.commitment,
      newCommitment: input.newCommitment,
      proof: input.continuityProof,
    });
    if (!ok) return { ...base, outcome: 'refused', reason: 'renewal-secret-mismatch', personId };
    return { ...base, outcome: 'renewal', personId, priorCommitment: person.commitment };
  }

  /**
   * Bind an admitted verdict after the credential decision is final. Race-safe: if another
   * case bound any of these tags first, this one is refused and its rows are removed.
   */
  async commit(v: DedupVerdict, now: number, caseId?: string): Promise<DedupVerdict> {
    const { index } = this.deps;
    if (v.outcome === 'refused') return v;
    if (caseId && v.outcome === 'renewal' && v.personId) {
      // A case linked to someone else is never renewed into this person.
      const linked = await index.personForCase(caseId);
      if (linked && linked !== v.personId) return { ...v, outcome: 'refused', reason: 'conflicting-records' };
    }
    const bound = await this.bind(v, now, caseId);
    if (caseId && bound.outcome === 'renewal' && bound.personId) await index.linkCase(caseId, bound.personId, now);
    return bound;
  }

  private async bind(v: DedupVerdict, now: number, caseId?: string): Promise<DedupVerdict> {
    const { index } = this.deps;
    if (v.outcome === 'renewal') {
      const { personId, priorCommitment, newCommitment } = v;
      if (!personId || !priorCommitment || !newCommitment) return { ...v, outcome: 'refused', reason: 'conflicting-records' };
      // Compare-and-swap FIRST: a concurrent renewal or a revocation since check() fails here.
      if (!(await index.swapCommitment(personId, priorCommitment, newCommitment, now))) {
        const p = await index.getPerson(personId);
        return { ...v, outcome: 'refused', reason: p?.status === 'revoked' ? 'person-revoked' : 'conflicting-records' };
      }
      const { taken, inserted } = await index.bindTags(personId, v.tags, now);
      if (taken.length > 0) {
        await index.unbindTags(personId, inserted);
        await index.swapCommitment(personId, newCommitment, priorCommitment, now); // undo the swap
        return { ...v, outcome: 'refused', reason: 'conflicting-records' };
      }
      await index.bindIssuers(personId, v.issuers);
      // A person admitted before person tags existed gets one now; an existing tag never changes.
      if (v.sbtPersonTag) await index.bindSbtTag(personId, v.sbtPersonTag, now);
      return v;
    }
    const personId = await index.createPerson(v.newCommitment, now);
    // Link the case BEFORE binding tags: if a later write fails, a re-run finds the case's own
    // person instead of refusing the case against an orphaned binding. A lost race erases the
    // person and, with it, this link.
    if (caseId && (await index.linkCase(caseId, personId, now)) !== personId) {
      // The case is linked to another person already: this bind lost. Nothing of it stays.
      await index.erasePerson(personId);
      return { ...v, outcome: 'refused', reason: 'conflicting-records' };
    }
    const { taken } = await index.bindTags(personId, v.tags, now);
    if (taken.length > 0) {
      const owner = (await index.lookup(taken)).values().next().value as string | undefined;
      await index.erasePerson(personId);
      return { ...v, outcome: 'refused', reason: 'duplicate-person', personId: owner };
    }
    await index.bindIssuers(personId, v.issuers);
    if (v.sbtPersonTag && (await index.bindSbtTag(personId, v.sbtPersonTag, now)) === 'taken') {
      // Another person holds this name and date of birth's tag: the name_dob index tag would
      // have refused it, so this is a conflicting record, never a second token.
      await index.erasePerson(personId);
      return { ...v, outcome: 'refused', reason: 'conflicting-records' };
    }
    return { ...v, personId };
  }
}
