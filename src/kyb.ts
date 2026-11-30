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
 * Output: `ultimateOwners`, opaque person refs of the identified beneficial owners. How
 * staff operators bind to an institution's weight is NOT decided here: it waits on an owner
 * ruling, so this module records no staff-operator rule. No legal name,
 * registration number or owner identity is stored in clear.
 */

import { createHmac, randomUUID } from 'node:crypto';
import type { PgLike } from './kyc-cases-pg.js';
import type { SanctionsScreener } from './kyc-screening.js';
import { COUNTRIES } from './verify-geo.js';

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
  owners: KybOwner[];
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
  ultimateOwners: string[];
}

const COUNTRY_NAME = new Map(COUNTRIES.map(([code, name]) => [code, name]));

function orgTagOf(key: Buffer, jurisdiction: string, registrationNumber: string): string {
  const reg = registrationNumber.toUpperCase().replace(/[^A-Z0-9]/g, '');
  return createHmac('sha256', key).update(`citrate-identity/kyb/v1\x1f${jurisdiction}\x1f${reg}`, 'utf8').digest('base64url');
}

function validate(a: KybApplication): void {
  if (!COUNTRY_NAME.has(a.jurisdiction)) throw new KybValidationError('jurisdiction must be an ISO alpha-2 country code');
  if (!a.registrationNumber.replace(/[^A-Za-z0-9]/g, '')) throw new KybValidationError('registration number is required');
  if (!a.legalName.trim()) throw new KybValidationError('legal name is required');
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
    ultimateOwners: [...ultimate],
  };
}

export interface KybOrg {
  orgId: string;
  status: 'pending' | 'verified';
  jurisdiction: string;
  approvable: boolean;
  ultimateOwners: string[];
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
  requested_by   text NOT NULL,
  approved_by    text,
  created_at     bigint NOT NULL,
  updated_at     bigint NOT NULL
)`;

export class KybStore {
  constructor(private readonly pool: PgLike) {}

  async ensureSchema(): Promise<void> {
    await this.pool.query(SCHEMA);
  }

  async findByTag(orgTag: string): Promise<string | null> {
    const r = await this.pool.query('SELECT org_id FROM kyb_orgs WHERE org_tag = $1', [orgTag]);
    return (r.rows[0] as { org_id: string } | undefined)?.org_id ?? null;
  }

  /** Record an assessment as a pending organisation. The tag's UNIQUE constraint decides races. */
  async record(a: KybAssessment, requestedBy: string, now: number): Promise<string> {
    const orgId = `org_${randomUUID()}`;
    await this.pool.query(
      `INSERT INTO kyb_orgs (org_id, org_tag, status, jurisdiction, approvable, owners, requested_by, created_at, updated_at)
       VALUES ($1, $2, 'pending', $3, $4, $5, $6, $7, $7)`,
      [orgId, a.orgTag, a.jurisdiction, a.approvable, JSON.stringify(a.ultimateOwners), requestedBy, now],
    );
    return orgId;
  }

  async get(orgId: string): Promise<KybOrg | null> {
    const r = await this.pool.query('SELECT * FROM kyb_orgs WHERE org_id = $1', [orgId]);
    const x = r.rows[0] as Record<string, unknown> | undefined;
    if (!x) return null;
    const owners = typeof x.owners === 'string' ? JSON.parse(x.owners) : x.owners;
    return {
      orgId: String(x.org_id),
      status: String(x.status) as KybOrg['status'],
      jurisdiction: String(x.jurisdiction),
      approvable: x.approvable === true || x.approvable === 't' || x.approvable === 'true',
      ultimateOwners: owners as string[],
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
  }
}
