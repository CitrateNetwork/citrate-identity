import { describe, expect, it, beforeEach } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import { loadSanctionsList } from '../src/kyc-screening.js';
import {
  BENEFICIAL_OWNER_THRESHOLD_BP,
  KybStore,
  KybValidationError,
  NO_ADVANCED_COMPUTING_LIST,
  assessKyb,
  grantEligibility,
  type KybApplication,
  type PersonLookup,
} from '../src/kyb.js';

/**
 * TOK1B I1-5: the KYB tier (T4) with beneficial ownership (ADR one-person-one-SBT section 6),
 * one staff binding per SBT (INV-W6) and the per-owner staff bound (INV-W3).
 * Synthetic organisations and person references only.
 */
const KEY = randomBytes(32);
const keySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };

/** Verified, adult, person-bound KYC cases (as the I1-2 / X-1 engine would leave them). */
const PEOPLE: Record<string, { verified: boolean; adult: boolean; personRef: string | null }> = {
  'case-alice': { verified: true, adult: true, personRef: 'p_alice' },
  'case-bob': { verified: true, adult: true, personRef: 'p_bob' },
  'case-carol': { verified: true, adult: true, personRef: 'p_carol' },
  'case-unverified': { verified: false, adult: true, personRef: null },
  'case-unbound': { verified: true, adult: true, personRef: null },
};
const lookup: PersonLookup = async (caseId) => PEOPLE[caseId] ?? null;
const screener = loadSanctionsList(
  [{ name: 'Testco Sanctioned Holdings', type: 'entity', programs: ['TEST'], source: 'TEST-LIST' }],
  'CSL-test',
);

function app(over: Partial<KybApplication> = {}): KybApplication {
  return {
    legalName: 'Testco Example Ltd',
    jurisdiction: 'GB',
    registrationNumber: '00000001',
    headquartersCountry: 'GB',
    ultimateParentCountry: null,
    deliverySites: ['GB'],
    owners: [
      { caseId: 'case-alice', ownershipBp: 6000, control: true },
      { caseId: 'case-bob', ownershipBp: 4000, control: false },
    ],
    ...over,
  };
}

describe('assessKyb', () => {
  let store: KybStore;
  beforeEach(async () => {
    store = new KybStore(new (newDb().adapters.createPg().Pool)());
    await store.ensureSchema();
  });
  const deps = () => ({ lookupPerson: lookup, screener, keySource, store });

  it('the threshold is 25% (basis points)', () => {
    expect(BENEFICIAL_OWNER_THRESHOLD_BP).toBe(2500);
  });

  it('a complete application is held for registry review (no registry backend: fail closed)', async () => {
    const r = await assessKyb(app(), deps());
    expect(r.decision).toBe('needs-review');
    expect(r.reasons).toContain('registry extract not machine-verified: human review');
    expect(r.ultimateOwners.sort()).toEqual(['p_alice', 'p_bob']);
    expect(r.orgTag).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it('RED I1-5: a beneficial owner who is not a verified, person-bound adult blocks approval', async () => {
    for (const caseId of ['case-unverified', 'case-unbound', 'case-nobody']) {
      const r = await assessKyb(app({ owners: [{ caseId, ownershipBp: 10000, control: true }] }), deps());
      expect(r.decision).toBe('needs-review');
      expect(r.reasons).toContain('beneficial owner not a verified, person-bound adult');
      expect(r.approvable).toBe(false);
    }
  });

  it('an owner under the threshold without control need not be verified', async () => {
    const r = await assessKyb(
      app({
        owners: [
          { caseId: 'case-alice', ownershipBp: 9000, control: true },
          { caseId: 'case-unverified', ownershipBp: 1000, control: false },
        ],
      }),
      deps(),
    );
    expect(r.approvable).toBe(true);
    expect(r.ultimateOwners).toEqual(['p_alice']);
  });

  it('boundary: exactly 25% without control, or control with 0%, makes a beneficial owner', async () => {
    for (const unverified of [
      { caseId: 'case-unverified', ownershipBp: 2500, control: false },
      { caseId: 'case-unverified', ownershipBp: 0, control: true },
    ]) {
      const r = await assessKyb(app({ owners: [{ caseId: 'case-alice', ownershipBp: 7500, control: false }, unverified] }), deps());
      expect(r.approvable).toBe(false);
      expect(r.reasons).toContain('beneficial owner not a verified, person-bound adult');
    }
    const under = await assessKyb(
      app({ owners: [{ caseId: 'case-alice', ownershipBp: 7501, control: false }, { caseId: 'case-unverified', ownershipBp: 2499, control: false }] }),
      deps(),
    );
    expect(under.approvable).toBe(true);
  });

  it('no owner at or over the threshold and no controlling person: held', async () => {
    const owners = [0, 1, 2, 3, 4].map(() => ({ caseId: 'case-alice', ownershipBp: 2000, control: false }));
    const r = await assessKyb(app({ owners }), deps());
    expect(r.approvable).toBe(false);
    expect(r.reasons).toContain('no beneficial owner or controlling person identified');
  });

  it('rejects malformed input', async () => {
    await expect(assessKyb(app({ owners: [{ caseId: 'case-alice', ownershipBp: 10001, control: true }] }), deps())).rejects.toThrow(KybValidationError);
    await expect(
      assessKyb(app({ owners: [{ caseId: 'case-alice', ownershipBp: 6000, control: true }, { caseId: 'case-bob', ownershipBp: 6000, control: false }] }), deps()),
    ).rejects.toThrow(/100%/);
    await expect(assessKyb(app({ jurisdiction: 'Atlantis' }), deps())).rejects.toThrow(/jurisdiction/);
    await expect(assessKyb(app({ registrationNumber: ' ' }), deps())).rejects.toThrow(/registration/);
  });

  it('an entity sanctions match is held and not approvable', async () => {
    const r = await assessKyb(app({ legalName: 'Testco Sanctioned Holdings' }), deps());
    expect(r.approvable).toBe(false);
    expect(r.reasons.some((x) => /sanctions/.test(x))).toBe(true);
  });

  it('RED I1-5: the same organisation registered twice is refused (one org, one OrgSBT)', async () => {
    const first = await assessKyb(app(), deps());
    await store.record(first, 'admin-a', Date.now());
    const again = await assessKyb(app({ legalName: 'Testco Example Limited', registrationNumber: '0000-0001' }), deps());
    expect(again.approvable).toBe(false);
    expect(again.reasons).toContain('organisation already registered');
  });

});

describe('KybStore dual control', () => {
  it('approval needs a second admin and an approvable assessment', async () => {
    const store = new KybStore(new (newDb().adapters.createPg().Pool)());
    await store.ensureSchema();
    const r = await assessKyb(app(), { lookupPerson: lookup, screener, keySource, store });
    const orgId = await store.record(r, 'admin-a', 1000);
    await expect(store.approve(orgId, 'admin-a', 2000)).rejects.toThrow(/dual control/);
    await store.approve(orgId, 'admin-b', 2000);
    const org = await store.get(orgId);
    expect(org?.status).toBe('verified');
    expect(org?.ultimateOwners.sort()).toEqual(['p_alice', 'p_bob']);
    expect(JSON.stringify(org)).not.toContain('Testco'); // no legal name stored in clear

    const bad = await assessKyb(
      app({ registrationNumber: '00000002', owners: [{ caseId: 'case-unbound', ownershipBp: 10000, control: true }] }),
      { lookupPerson: lookup, screener, keySource, store },
    );
    const badId = await store.record(bad, 'admin-a', 3000);
    await expect(store.approve(badId, 'admin-b', 4000)).rejects.toThrow(/not approvable/);
  });
});

describe('staff operators (INV-W6) and the per-owner staff bound (INV-W3)', () => {
  let store: KybStore;
  const deps = () => ({ lookupPerson: lookup, screener, keySource, store });

  beforeEach(async () => {
    store = new KybStore(new (newDb().adapters.createPg().Pool)());
    await store.ensureSchema();
  });

  /** Register and approve an organisation owned 100% by `ownerCase`. */
  async function org(registrationNumber: string, ownerCase = 'case-alice') {
    const r = await assessKyb(app({ registrationNumber, owners: [{ caseId: ownerCase, ownershipBp: 10000, control: true }] }), deps());
    const id = await store.record(r, 'admin-a', 1000);
    await store.approve(id, 'admin-b', 2000);
    return id;
  }

  it('RED I1-5: the same person as staff in a second institution is refused', async () => {
    const a = await org('A-0001');
    const b = await org('B-0002');
    await store.bindStaff(a, 'case-alice', lookup, 3000);
    await expect(store.bindStaff(b, 'case-alice', lookup, 4000)).rejects.toThrow(/already staff/);
    // Re-binding to the same institution is a no-op, not an error.
    await expect(store.bindStaff(a, 'case-alice', lookup, 5000)).resolves.toBeUndefined();
  });

  it('RED I1-5: an owner with two companies cannot exceed the aggregate staff bound', async () => {
    // BDD F3 "Splitting a fleet across companies adds no weight".
    const a = await org('A-0001');
    const b = await org('B-0002');
    await store.bindStaff(a, 'case-alice', lookup, 3000);
    await expect(store.bindStaff(b, 'case-alice', lookup, 3000)).rejects.toThrow(/already staff/);
    expect(await store.ownerAggregate('p_alice')).toEqual({ institutions: 2, distinctStaff: 1, staffBound: 2 });

    // Distinct staff across both companies, never a per-company sum.
    await store.bindStaff(b, 'case-bob', lookup, 4000);
    expect(await store.ownerAggregate('p_alice')).toEqual({ institutions: 2, distinctStaff: 2, staffBound: 4 });
    const perCompany = await Promise.all([a, b].map((id) => store.staffOf(id)));
    expect(perCompany.map((s) => s.length)).toEqual([1, 1]);
  });

  it('staff must be verified, person-bound adults, bound to an approved institution', async () => {
    const a = await org('A-0001');
    await expect(store.bindStaff(a, 'case-unbound', lookup, 3000)).rejects.toThrow(/verified, person-bound adult/);
    await expect(store.bindStaff(a, 'case-nobody', lookup, 3000)).rejects.toThrow(/verified, person-bound adult/);
    const pending = await store.record(
      await assessKyb(app({ registrationNumber: 'P-0003' }), deps()),
      'admin-a',
      1000,
    );
    await expect(store.bindStaff(pending, 'case-carol', lookup, 3000)).rejects.toThrow(/approved/);
  });

  it('an owner of nothing has an empty aggregate', async () => {
    expect(await store.ownerAggregate('p_carol')).toEqual({ institutions: 0, distinctStaff: 0, staffBound: 0 });
  });
});

describe('locations and grant eligibility (paper D.5; TOK-COMP export-control gap)', () => {
  let store: KybStore;
  const deps = () => ({ lookupPerson: lookup, screener, keySource, store });
  beforeEach(async () => {
    store = new KybStore(new (newDb().adapters.createPg().Pool)());
    await store.ensureSchema();
  });

  it('RED: headquarters, parent and delivery-site countries are required and validated', async () => {
    await expect(assessKyb(app({ headquartersCountry: '' }), deps())).rejects.toThrow(/headquarters/);
    await expect(assessKyb(app({ ultimateParentCountry: 'Atlantis' }), deps())).rejects.toThrow(/parent/);
    await expect(assessKyb(app({ deliverySites: [] }), deps())).rejects.toThrow(/delivery/);
    const r = await assessKyb(app({ ultimateParentCountry: 'US', deliverySites: ['GB', 'IE'] }), deps());
    expect(r.locations).toEqual({ jurisdiction: 'GB', headquarters: 'GB', ultimateParent: 'US', deliverySites: ['GB', 'IE'] });
  });

  it('RED: a headquarters or parent in an embargoed jurisdiction is held', async () => {
    for (const over of [{ headquartersCountry: 'IR' }, { ultimateParentCountry: 'KP' }, { deliverySites: ['GB', 'CU'] }]) {
      const r = await assessKyb(app(over), deps());
      expect(r.approvable).toBe(false);
      expect(r.reasons).toContain('a location is in an embargoed jurisdiction');
    }
  });

  it('RED: grant eligibility fails closed while the advanced-computing list is not configured', async () => {
    const r = await assessKyb(app(), deps());
    expect(NO_ADVANCED_COMPUTING_LIST.configured).toBe(false);
    expect(grantEligibility(r.locations, NO_ADVANCED_COMPUTING_LIST)).toEqual({ eligible: false, reason: 'destination list not configured' });
  });

  it('with a configured list, any listed location needs a licence', async () => {
    // SYNTHETIC list for the test only. The real contents come from counsel.
    const list = { configured: true as const, version: 'test', source: 'test fixture', licenceRequired: new Set(['NZ']) };
    const r = await assessKyb(app({ ultimateParentCountry: 'NZ' }), deps());
    expect(grantEligibility(r.locations, list)).toEqual({ eligible: false, reason: 'licence required for a listed location (NZ)' });
    const ok = await assessKyb(app({ registrationNumber: '00000009' }), deps());
    expect(grantEligibility(ok.locations, list)).toEqual({ eligible: true });
  });
});

describe('review TOK-REV-1 on #71', () => {
  let store: KybStore;
  const deps = () => ({ lookupPerson: lookup, screener, keySource, store });
  beforeEach(async () => {
    store = new KybStore(new (newDb().adapters.createPg().Pool)());
    await store.ensureSchema();
  });
  async function approved(registrationNumber: string, owners: KybApplication['owners']) {
    const id = await store.record(await assessKyb(app({ registrationNumber, owners }), deps()), 'admin-a', 1000);
    await store.approve(id, 'admin-b', 2000);
    return id;
  }

  it('RED (1): institutions that share a beneficial owner get ONE opaque owner-group id', async () => {
    const a = await approved('A-1', [{ caseId: 'case-alice', ownershipBp: 6000, control: true }]);
    const b = await approved('B-2', [
      { caseId: 'case-bob', ownershipBp: 6000, control: true },
      { caseId: 'case-alice', ownershipBp: 4000, control: false },
    ]);
    const c = await approved('C-3', [{ caseId: 'case-carol', ownershipBp: 10000, control: true }]);
    const [ga, gb, gc] = await Promise.all([a, b, c].map((id) => store.ownerGroupOf(id)));
    expect(ga).toMatch(/^0x[0-9a-f]{64}$/);
    expect(gb).toBe(ga);
    expect(gc).not.toBe(ga);
    await store.bindStaff(a, 'case-alice', lookup, 3000);
    await store.bindStaff(b, 'case-bob', lookup, 3000);
    expect(await store.groupAggregate(ga!)).toEqual({ institutions: 2, distinctStaff: 2, staffBound: 4 });
  });

  it('RED (1): a new institution that links two groups merges them and reports the re-labelled ones', async () => {
    const a = await approved('A-1', [{ caseId: 'case-alice', ownershipBp: 10000, control: true }]);
    const c = await approved('C-3', [{ caseId: 'case-carol', ownershipBp: 10000, control: true }]);
    const [ga, gc] = [await store.ownerGroupOf(a), await store.ownerGroupOf(c)];
    const r = await assessKyb(app({ registrationNumber: 'D-4', owners: [
      { caseId: 'case-alice', ownershipBp: 5000, control: true },
      { caseId: 'case-carol', ownershipBp: 5000, control: true },
    ] }), deps());
    const id = await store.record(r, 'admin-a', 1000);
    // Recording alone merges nothing (review TOK-REV-1 re-check, item 2).
    expect(await store.ownerGroupOf(a)).toBe(ga);
    expect(await store.ownerGroupOf(c)).toBe(gc);
    await store.approve(id, 'admin-b', 2000);
    const merged = [ga!, gc!].sort()[0];
    expect(await store.ownerGroupOf(id)).toBe(merged);
    expect(await store.ownerGroupOf(a)).toBe(merged);
    expect(await store.ownerGroupOf(c)).toBe(merged);
    expect((await store.relabelled()).sort()).toEqual([ga === merged ? c : a].sort());
  });

  it('RED (2): a staff binding can be released, then the person can join another institution', async () => {
    const a = await approved('A-1', [{ caseId: 'case-alice', ownershipBp: 10000, control: true }]);
    const b = await approved('B-2', [{ caseId: 'case-bob', ownershipBp: 10000, control: true }]);
    await store.bindStaff(a, 'case-carol', lookup, 3000);
    await expect(store.bindStaff(b, 'case-carol', lookup, 3000)).rejects.toThrow(/already staff/);
    await store.releaseStaff('p_carol', 4000);
    await store.bindStaff(b, 'case-carol', lookup, 5000);
    expect(await store.staffOf(b)).toEqual(['p_carol']);
    expect(await store.staffOf(a)).toEqual([]);
  });

  it('RED (3): a location in a country with embargoed regions is held for region review', async () => {
    const r = await assessKyb(app({ deliverySites: ['GB', 'UA'] }), deps());
    expect(r.approvable).toBe(false);
    expect(r.reasons).toContain('a location is in a country with embargoed regions: review the site');
  });

  it('RED (re-check 1): concurrent approvals with a shared owner end in ONE group', async () => {
    const mk = async (reg: string) =>
      store.record(await assessKyb(app({ registrationNumber: reg, owners: [{ caseId: 'case-alice', ownershipBp: 10000, control: true }] }), deps()), 'admin-a', 1000);
    const [x, y] = [await mk('X-1'), await mk('Y-2')];
    await Promise.all([store.approve(x, 'admin-b', 2000), store.approve(y, 'admin-b', 2000)]);
    const [gx, gy] = [await store.ownerGroupOf(x), await store.ownerGroupOf(y)];
    expect(gx).not.toBeNull();
    expect(gy).toBe(gx);
  });

  it('RED (re-check 2): an application that is never approved does not create or merge groups', async () => {
    const r = await assessKyb(app({ registrationNumber: 'P-9' }), deps());
    const id = await store.record(r, 'admin-a', 1000);
    expect(await store.ownerGroupOf(id)).toBeNull();
  });
});
