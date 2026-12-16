/**
 * TOK1B I1-5: the KYB tier (T4), institutions with beneficial ownership.
 *
 * Decision: `docs/ADR-2026-11-30-one-person-one-sbt.md` section 6. An institution is not a
 * person: it gets an organisation credential and an OrgSBT, its fleet weight comes from the
 * institution pool (paper H.3), and it never votes. AML law needs its beneficial owners
 * identified either way. This module decides whether an organisation may be approved:
 *
 *   - every beneficial owner (ownership at or above 25%, or control) must be a verified,
 *     adult natural person bound to a deduplicated person record (I1-2, X-1);
 *   - if nobody reaches the threshold, a controlling person (senior managing official) must
 *     be named and verified;
 *   - the entity is screened against the sanctions list, its jurisdiction against the
 *     embargo list;
 *   - one organisation, one record: a keyed tag over (jurisdiction, registration number)
 *     refuses a second registration (same keyed-hash posture as I1-2);
 *   - a registry extract cannot be machine-verified yet (no registry backend), so even a
 *     complete application is held for human review, and approval needs a second admin.
 *
 * Staff operators (owner-accepted P1-4 fix, planset 02 section 3.2): a person's SBT is bound
 * as staff operator to at most one institution (INV-W6, `kyb_staff` primary key), and the
 * staff bound `2 x S_O` counts distinct staff across EVERY institution the beneficial owner
 * O holds (INV-W3), so splitting a fleet across companies adds nothing (`ownerAggregate`).
 *
 * Output: `ultimateOwners`, opaque person refs of the identified beneficial owners. No legal
 * name, registration number or owner identity is stored in clear.
 */

import { createHmac, randomBytes, randomUUID } from 'node:crypto';
import type { PgLike } from './kyc-cases-pg.js';
import type { SanctionsScreener } from './kyc-screening.js';
import { COUNTRIES } from './verify-geo.js';
import { serializeSchema } from './pg-schema.js';

/** FATF / EU AMLD beneficial-ownership threshold: 25%, in basis points. */
export const BENEFICIAL_OWNER_THRESHOLD_BP = 2500;

export class KybValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KybValidationError';
  }
}

export interface KybOwner {
  /** The owner's own KYC case (a natural person). */
  caseId: string;
  /** Ownership in basis points (0..10000). */
  ownershipBp: number;
  /** Control by other means (voting rights, board appointment, senior managing official). */
  control: boolean;
}

export interface KybApplication {
  legalName: string;
  /** ISO alpha-2 of the registering jurisdiction. */
  jurisdiction: string;
  registrationNumber: string;
  /** ISO alpha-2 of the headquarters (paper D.5 "headquartered in"). */
  headquartersCountry: string;
  /** ISO alpha-2 of the ultimate parent ("ultimately owned from"); null when there is none. */
  ultimateParentCountry: string | null;
  /** ISO alpha-2 of every site where granted equipment is delivered or operated. */
  deliverySites: string[];
  owners: KybOwner[];
}

export interface KybLocations {
  jurisdiction: string;
  headquarters: string;
  ultimateParent: string | null;
  deliverySites: string[];
}

/**
 * Destinations for which advanced-computing hardware needs a licence (paper D.5). The
 * CONTENTS come from export-control counsel; until they do, the list is unconfigured and
 * every grant eligibility check fails closed.
 */
export type AdvancedComputingDestinationList =
  | { configured: false }
  | { configured: true; version: string; source: string; licenceRequired: ReadonlySet<string> };

export const NO_ADVANCED_COMPUTING_LIST: AdvancedComputingDestinationList = Object.freeze({ configured: false });

/** Grant eligibility by location. Licence handling is out of scope: a listed location is refused. */
export function grantEligibility(
  loc: KybLocations,
  list: AdvancedComputingDestinationList,
): { eligible: true } | { eligible: false; reason: string } {
  if (!list.configured) return { eligible: false, reason: 'destination list not configured' };
  const places = [loc.jurisdiction, loc.headquarters, ...(loc.ultimateParent ? [loc.ultimateParent] : []), ...loc.deliverySites];
  const hit = places.find((c) => list.licenceRequired.has(c));
  return hit ? { eligible: false, reason: `licence required for a listed location (${hit})` } : { eligible: true };
}

/** Resolves a KYC case to its verification facts. `personRef` is the I1-2 person id, if bound. */
export type PersonLookup = (
  caseId: string,
) => Promise<{ verified: boolean; adult: boolean; personRef: string | null } | null>;

export interface KybAssessment {
  decision: 'needs-review';
  /** True when only the human registry review remains. */
  approvable: boolean;
  reasons: string[];
  orgTag: string;
  jurisdiction: string;
  locations: KybLocations;
  ultimateOwners: string[];
}

const COUNTRY_NAME = new Map(COUNTRIES.map(([code, name]) => [code, name]));
/**
 * Countries with embargoed REGIONS (the covered regions of Ukraine). Locations are country
 * codes, so a site there cannot be told apart from a covered region: it is held for review.
 */
const REGION_EMBARGO_COUNTRIES = new Set(['UA']);

function orgTagOf(key: Buffer, jurisdiction: string, registrationNumber: string): string {
  const reg = registrationNumber.toUpperCase().replace(/[^A-Z0-9]/g, '');
  return createHmac('sha256', key).update(`citrate-identity/kyb/v1\x1f${jurisdiction}\x1f${reg}`, 'utf8').digest('base64url');
}

function validate(a: KybApplication): void {
  if (!COUNTRY_NAME.has(a.jurisdiction)) throw new KybValidationError('jurisdiction must be an ISO alpha-2 country code');
  if (!a.registrationNumber.replace(/[^A-Za-z0-9]/g, '')) throw new KybValidationError('registration number is required');
  if (!a.legalName.trim()) throw new KybValidationError('legal name is required');
  if (!COUNTRY_NAME.has(a.headquartersCountry)) throw new KybValidationError('headquarters country must be an ISO alpha-2 code');
  if (a.ultimateParentCountry !== null && !COUNTRY_NAME.has(a.ultimateParentCountry)) {
    throw new KybValidationError('ultimate parent country must be an ISO alpha-2 code or null');
  }
  if (a.deliverySites.length === 0 || a.deliverySites.some((c) => !COUNTRY_NAME.has(c))) {
    throw new KybValidationError('at least one delivery site, each an ISO alpha-2 code, is required');
  }
  let total = 0;
  for (const o of a.owners) {
    if (!Number.isInteger(o.ownershipBp) || o.ownershipBp < 0 || o.ownershipBp > 10000) {
      throw new KybValidationError('ownership must be an integer between 0 and 10000 basis points');
    }
    total += o.ownershipBp;
  }
  if (total > 10000) throw new KybValidationError('ownership adds up to more than 100%');
}

const isAdultPerson = (p: Awaited<ReturnType<PersonLookup>>): p is { verified: true; adult: true; personRef: string } =>
  !!p && p.verified && p.adult && !!p.personRef;

export async function assessKyb(
  a: KybApplication,
  deps: {
    lookupPerson: PersonLookup;
    screener: SanctionsScreener;
    keySource: { getKey(): Promise<Buffer> };
    store: KybStore;
  },
): Promise<KybAssessment> {
  validate(a);
  const reasons: string[] = [];

  // Beneficial owners: at or over the threshold, or with control.
  const bos = a.owners.filter((o) => o.ownershipBp >= BENEFICIAL_OWNER_THRESHOLD_BP || o.control);
  if (bos.length === 0) reasons.push('no beneficial owner or controlling person identified');
  const ultimate = new Set<string>();
  let unverifiedBo = false;
  for (const o of bos) {
    const p = await deps.lookupPerson(o.caseId);
    if (isAdultPerson(p)) ultimate.add(p.personRef);
    else unverifiedBo = true;
  }
  if (unverifiedBo) reasons.push('beneficial owner not a verified, person-bound adult');

  // Entity screening (name) and jurisdiction (embargo list, by country name).
  const s = deps.screener.screen({ name: a.legalName, nationality: COUNTRY_NAME.get(a.jurisdiction) });
  if (s.result === 'hit') reasons.push('entity sanctions match');
  else if (s.result === 'review') reasons.push(`entity screening review: ${s.reviewReason ?? 'weak match'}`);

  // Every location against the embargo list (by country name; the name match is empty).
  const places = [a.headquartersCountry, ...(a.ultimateParentCountry ? [a.ultimateParentCountry] : []), ...a.deliverySites];
  if (places.some((c) => deps.screener.screen({ name: '', nationality: COUNTRY_NAME.get(c) }).result !== 'clear')) {
    reasons.push('a location is in an embargoed jurisdiction');
  }
  if (places.some((c) => REGION_EMBARGO_COUNTRIES.has(c))) {
    reasons.push('a location is in a country with embargoed regions: review the site');
  }

  // One organisation, one record.
  const orgTag = orgTagOf(await deps.keySource.getKey(), a.jurisdiction, a.registrationNumber);
  if (await deps.store.findByTag(orgTag)) reasons.push('organisation already registered');

  const approvable = reasons.length === 0;
  reasons.push('registry extract not machine-verified: human review');
  return {
    decision: 'needs-review',
    approvable,
    reasons,
    orgTag,
    jurisdiction: a.jurisdiction,
    locations: {
      jurisdiction: a.jurisdiction,
      headquarters: a.headquartersCountry,
      ultimateParent: a.ultimateParentCountry,
      deliverySites: [...new Set(a.deliverySites)],
    },
    ultimateOwners: [...ultimate],
  };
}

export interface KybOrg {
  orgId: string;
  status: 'pending' | 'verified';
  jurisdiction: string;
  approvable: boolean;
  ultimateOwners: string[];
  locations: KybLocations;
  requestedBy: string;
  approvedBy?: string;
}

const SCHEMA = `CREATE TABLE IF NOT EXISTS kyb_orgs (
  org_id         text PRIMARY KEY,
  org_tag        text NOT NULL UNIQUE,
  status         text NOT NULL,
  jurisdiction   text NOT NULL,
  approvable     boolean NOT NULL,
  owners         jsonb NOT NULL,
  locations      jsonb NOT NULL,
  requested_by   text NOT NULL,
  approved_by    text,
  created_at     bigint NOT NULL,
  updated_at     bigint NOT NULL
)`;

/**
 * Owner groups (TOK1B INTERFACE X7): one opaque id per connected component of the beneficial
 * owner graph; it is the chain's `beneficialOwner` for every institution in the component.
 */
const SCHEMA_GROUPS = `CREATE TABLE IF NOT EXISTS kyb_owner_groups (
  person_ref text PRIMARY KEY,
  group_id   text NOT NULL
)`;
const SCHEMA_ORG_GROUP = `CREATE TABLE IF NOT EXISTS kyb_org_group (
  org_id   text PRIMARY KEY,
  group_id text NOT NULL
)`;
/** Institutions whose owner group changed by a merge (the chain needs a beneficialOwner update). */
const SCHEMA_RELABELS = `CREATE TABLE IF NOT EXISTS kyb_relabels (
  org_id text PRIMARY KEY,
  at     bigint NOT NULL
)`;

/** A one-row DB mutex for group assignment (`PgLike` is a pool, so no single-client transaction). */
const SCHEMA_GROUP_LOCK = `CREATE TABLE IF NOT EXISTS kyb_group_lock (
  id    integer PRIMARY KEY,
  token text NOT NULL,
  at    bigint NOT NULL
)`;
const GROUP_LOCK_STALE_MS = 10_000;

const SCHEMA_OWNERS = `CREATE TABLE IF NOT EXISTS kyb_org_owners (
  org_id     text NOT NULL,
  person_ref text NOT NULL,
  PRIMARY KEY (org_id, person_ref)
)`;

/** INV-W6: one row per person, so a person is staff of at most one institution. */
const SCHEMA_STAFF = `CREATE TABLE IF NOT EXISTS kyb_staff (
  person_ref text PRIMARY KEY,
  org_id     text NOT NULL,
  bound_at   bigint NOT NULL
)`;

export class KybStore {
  constructor(private readonly pool: PgLike) {}

  async ensureSchema(): Promise<void> {
    await serializeSchema(async () => {
      await this.pool.query(SCHEMA);
      await this.pool.query(SCHEMA_OWNERS);
      await this.pool.query(SCHEMA_STAFF);
      await this.pool.query(SCHEMA_GROUPS);
      await this.pool.query(SCHEMA_ORG_GROUP);
      await this.pool.query(SCHEMA_RELABELS);
      await this.pool.query(SCHEMA_GROUP_LOCK);
    });
  }

  async findByTag(orgTag: string): Promise<string | null> {
    const r = await this.pool.query('SELECT org_id FROM kyb_orgs WHERE org_tag = $1', [orgTag]);
    return (r.rows[0] as { org_id: string } | undefined)?.org_id ?? null;
  }

  /** Record an assessment as a pending organisation. The tag's UNIQUE constraint decides races. */
  async record(a: KybAssessment, requestedBy: string, now: number): Promise<string> {
    const orgId = `org_${randomUUID()}`;
    await this.pool.query(
      `INSERT INTO kyb_orgs (org_id, org_tag, status, jurisdiction, approvable, owners, locations, requested_by, created_at, updated_at)
       VALUES ($1, $2, 'pending', $3, $4, $5, $6, $7, $8, $8)`,
      [orgId, a.orgTag, a.jurisdiction, a.approvable, JSON.stringify(a.ultimateOwners), JSON.stringify(a.locations), requestedBy, now],
    );
    for (const ref of a.ultimateOwners) {
      await this.pool.query(
        'INSERT INTO kyb_org_owners (org_id, person_ref) VALUES ($1, $2) ON CONFLICT (org_id, person_ref) DO NOTHING',
        [orgId, ref],
      );
    }
    return orgId;
  }

  /**
   * Put an APPROVED institution in its owners' group, under the group lock. No group yet: a new random id (never derived
   * from identity attributes). Owners already in several groups: merge into the smallest id
   * and record every re-labelled institution.
   */
  private async withGroupLock<T>(fn: () => Promise<T>): Promise<T> {
    const token = randomUUID();
    for (let i = 0; ; i++) {
      await this.pool.query('DELETE FROM kyb_group_lock WHERE id = 1 AND at < $1', [Date.now() - GROUP_LOCK_STALE_MS]);
      await this.pool.query('INSERT INTO kyb_group_lock (id, token, at) VALUES (1, $1, $2) ON CONFLICT (id) DO NOTHING', [token, Date.now()]);
      const r = await this.pool.query('SELECT token FROM kyb_group_lock WHERE id = 1');
      if ((r.rows[0] as { token: string } | undefined)?.token === token) break;
      if (i > 500) throw new KybValidationError('owner-group lock not acquired');
      await new Promise((res) => setTimeout(res, 10));
    }
    try {
      return await fn();
    } finally {
      await this.pool.query('DELETE FROM kyb_group_lock WHERE id = 1 AND token = $1', [token]);
    }
  }

  private async assignGroup(orgId: string, owners: string[], now: number): Promise<void> {
    if (owners.length === 0) return;
    await this.withGroupLock(() => this.assignGroupLocked(orgId, owners, now));
  }

  private async assignGroupLocked(orgId: string, owners: string[], now: number): Promise<void> {
    const params = owners.map((_, i) => `$${i + 1}`).join(', ');
    const r = await this.pool.query(`SELECT DISTINCT group_id FROM kyb_owner_groups WHERE person_ref IN (${params})`, owners);
    const existing = (r.rows as { group_id: string }[]).map((x) => String(x.group_id)).sort();
    const group = existing[0] ?? `0x${randomBytes(32).toString('hex')}`;
    for (const other of existing.slice(1)) {
      await this.pool.query('UPDATE kyb_owner_groups SET group_id = $2 WHERE group_id = $1', [other, group]);
      const moved = await this.pool.query('SELECT org_id FROM kyb_org_group WHERE group_id = $1', [other]);
      for (const row of moved.rows as { org_id: string }[]) {
        await this.pool.query('UPDATE kyb_org_group SET group_id = $2 WHERE org_id = $1', [row.org_id, group]);
        await this.pool.query('INSERT INTO kyb_relabels (org_id, at) VALUES ($1, $2) ON CONFLICT (org_id) DO NOTHING', [row.org_id, now]);
      }
    }
    for (const ref of owners) {
      await this.pool.query('DELETE FROM kyb_owner_groups WHERE person_ref = $1', [ref]);
      await this.pool.query('INSERT INTO kyb_owner_groups (person_ref, group_id) VALUES ($1, $2)', [ref, group]);
    }
    await this.pool.query('INSERT INTO kyb_org_group (org_id, group_id) VALUES ($1, $2) ON CONFLICT (org_id) DO NOTHING', [orgId, group]);
  }

  /** The chain's `beneficialOwner` for an institution (X7), or null without identified owners. */
  async ownerGroupOf(orgId: string): Promise<string | null> {
    const r = await this.pool.query('SELECT group_id FROM kyb_org_group WHERE org_id = $1', [orgId]);
    return (r.rows[0] as { group_id: string } | undefined)?.group_id ?? null;
  }

  /** Institutions re-labelled by a group merge, for the attestor's chain update. */
  async relabelled(): Promise<string[]> {
    const r = await this.pool.query('SELECT org_id FROM kyb_relabels ORDER BY org_id');
    return (r.rows as { org_id: string }[]).map((x) => String(x.org_id));
  }

  /** INV-W3 inputs per owner group: approved institutions in it, distinct staff, 2 x S. */
  async groupAggregate(groupId: string): Promise<{ institutions: number; distinctStaff: number; staffBound: number }> {
    const orgs = await this.pool.query(
      `SELECT m.org_id FROM kyb_org_group m JOIN kyb_orgs g ON g.org_id = m.org_id
       WHERE m.group_id = $1 AND g.status = 'verified'`,
      [groupId],
    );
    const ids = (orgs.rows as { org_id: string }[]).map((x) => String(x.org_id));
    const staff = new Set<string>();
    for (const id of ids) for (const ref of await this.staffOf(id)) staff.add(ref);
    return { institutions: ids.length, distinctStaff: staff.size, staffBound: 2 * staff.size };
  }

  /**
   * Release a person's staff binding (they changed employer, the institution retired, or the
   * person was revoked), so INV-W6 does not block them for ever. Mirrors chain releaseStaff.
   */
  async releaseStaff(personRef: string, _now: number): Promise<void> {
    await this.pool.query('DELETE FROM kyb_staff WHERE person_ref = $1', [personRef]);
  }

  async get(orgId: string): Promise<KybOrg | null> {
    const r = await this.pool.query('SELECT * FROM kyb_orgs WHERE org_id = $1', [orgId]);
    const x = r.rows[0] as Record<string, unknown> | undefined;
    if (!x) return null;
    const owners = typeof x.owners === 'string' ? JSON.parse(x.owners) : x.owners;
    const locations = typeof x.locations === 'string' ? JSON.parse(x.locations) : x.locations;
    return {
      orgId: String(x.org_id),
      status: String(x.status) as KybOrg['status'],
      jurisdiction: String(x.jurisdiction),
      approvable: x.approvable === true || x.approvable === 't' || x.approvable === 'true',
      ultimateOwners: owners as string[],
      locations: locations as KybLocations,
      requestedBy: String(x.requested_by),
      approvedBy: x.approved_by == null ? undefined : String(x.approved_by),
    };
  }

  /** Dual control: the approver must differ from the admin who recorded the assessment. */
  async approve(orgId: string, approver: string, now: number): Promise<void> {
    const org = await this.get(orgId);
    if (!org) throw new KybValidationError('organisation not found');
    if (org.requestedBy === approver) throw new KybValidationError('dual control: approver must differ from requester');
    if (!org.approvable) throw new KybValidationError('assessment is not approvable');
    await this.pool.query(
      `UPDATE kyb_orgs SET status = 'verified', approved_by = $2, updated_at = $3 WHERE org_id = $1 AND status = 'pending'`,
      [orgId, approver, now],
    );
    // Groups form only for approved institutions, so an application that is never approved
    // cannot join two owners' caps (TOK-REV-1). Serialised by the group lock.
    await this.assignGroup(orgId, org.ultimateOwners, now);
  }

  /**
   * Bind a verified, person-bound adult as staff operator of an approved institution.
   * INV-W6: refused if the person is already staff of another institution; idempotent for
   * the same institution. The primary key decides a race.
   */
  async bindStaff(orgId: string, caseId: string, lookupPerson: PersonLookup, now: number): Promise<void> {
    const org = await this.get(orgId);
    if (!org || org.status !== 'verified') throw new KybValidationError('staff can be bound only to an approved institution');
    const p = await lookupPerson(caseId);
    if (!isAdultPerson(p)) throw new KybValidationError('staff operator must be a verified, person-bound adult');
    await this.pool.query(
      'INSERT INTO kyb_staff (person_ref, org_id, bound_at) VALUES ($1, $2, $3) ON CONFLICT (person_ref) DO NOTHING',
      [p.personRef, orgId, now],
    );
    const r = await this.pool.query('SELECT org_id FROM kyb_staff WHERE person_ref = $1', [p.personRef]);
    const boundTo = (r.rows[0] as { org_id: string } | undefined)?.org_id;
    if (boundTo !== orgId) throw new KybValidationError('person is already staff operator of another institution');
  }

  /** Opaque person refs of an institution's staff operators. */
  async staffOf(orgId: string): Promise<string[]> {
    const r = await this.pool.query('SELECT person_ref FROM kyb_staff WHERE org_id = $1 ORDER BY person_ref', [orgId]);
    return (r.rows as { person_ref: string }[]).map((x) => String(x.person_ref));
  }

  /**
   * INV-W3 inputs for beneficial owner O: approved institutions O owns, and S_O, the distinct
   * staff operators across all of them. `staffBound` = 2 x S_O.
   */
  async ownerAggregate(ownerRef: string): Promise<{ institutions: number; distinctStaff: number; staffBound: number }> {
    const orgs = await this.pool.query(
      `SELECT o.org_id FROM kyb_org_owners o JOIN kyb_orgs g ON g.org_id = o.org_id
       WHERE o.person_ref = $1 AND g.status = 'verified'`,
      [ownerRef],
    );
    const ids = (orgs.rows as { org_id: string }[]).map((x) => String(x.org_id));
    const staff = new Set<string>();
    for (const id of ids) for (const ref of await this.staffOf(id)) staff.add(ref);
    return { institutions: ids.length, distinctStaff: staff.size, staffBound: 2 * staff.size };
  }
}
