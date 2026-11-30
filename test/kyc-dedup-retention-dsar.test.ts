import { describe, expect, it, beforeEach } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import { dsarExport } from '../src/admin-kyc-actions.js';
import {
  DEDUP_ERASURE_HOLD_MS,
  DEDUP_ORPHAN_MS,
  DedupGate,
  DedupIndex,
  dedupDsarSection,
  purgeExpiredDedup,
  type DedupKeySource,
} from '../src/kyc-dedup.js';

/**
 * TOK-COMP gaps on TOK1B I1-2: (1) the dedup index has its own retention, no longer than the
 * 12-month identity record it was derived from, enforced in code; (3) data-subject access
 * exports include the dedup tables. Synthetic identities only.
 */
const KEY = randomBytes(32);
const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };
const DAY = 864e5;
const T0 = Date.UTC(2026, 10, 30);

describe('dedup retention and DSAR', () => {
  let store: KycCaseStore;
  let index: DedupIndex;
  let audit: KycAuditLog;
  const master = randomBytes(32);
  const getDek = async (id: string) => { const c = await store.getCase(id); return c ? unwrapDek(c.wrappedDek, master) : null; };

  beforeEach(async () => {
    const pool = new (newDb().adapters.createPg().Pool)();
    store = new KycCaseStore(pool);
    await store.ensureSchema();
    index = new DedupIndex(pool);
    await index.ensureSchema();
    audit = new KycAuditLog(pool);
    await audit.ensureSchema();
  });

  async function boundCase(sub: string, name: string, retentionUntil: number) {
    const dek = newDek();
    const c = await store.createCase(sub, wrapDek(dek, master));
    await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name, dob: '1980-01-01' }), dek));
    await store.setDecision(c.caseId, { decision: 'verified', verifiedAt: T0, expiresAt: retentionUntil, retentionUntil });
    const g = new DedupGate({ index, keySource });
    await g.commit(await g.check({ documents: [{ name, dob: '1980-01-01' }] }), T0, c.caseId);
    return c.caseId;
  }

  it('RED: a person is erased once every linked identity record is past its retention', async () => {
    const id = await boundCase('sub-a', 'Testa Retenida', T0 + 365 * DAY);
    const person = (await index.personForCase(id))!;
    expect(await purgeExpiredDedup(index, store, T0 + 364 * DAY)).toBe(0);
    expect(await index.getPerson(person)).not.toBeNull();
    expect(await purgeExpiredDedup(index, store, T0 + 366 * DAY)).toBe(1);
    expect(await index.getPerson(person)).toBeNull();
    expect(await index.personForCase(id)).toBeNull();
  });

  it('a person with one record still in retention is kept', async () => {
    const a = await boundCase('sub-a', 'Testa Retenida', T0 + 10 * DAY);
    const person = (await index.personForCase(a))!;
    // A later renewal case for the same person, linked to the same person record.
    const dek = newDek();
    const c = await store.createCase('sub-a', wrapDek(dek, master));
    await store.setDecision(c.caseId, { decision: 'verified', verifiedAt: T0, expiresAt: T0 + 400 * DAY, retentionUntil: T0 + 400 * DAY });
    await index.linkCase(c.caseId, person, T0);
    expect(await purgeExpiredDedup(index, store, T0 + 20 * DAY)).toBe(0);
    expect(await index.getPerson(person)).not.toBeNull();
  });

  it('RED: an erased case holds the index for d before it is erased (no immediate re-enrolment)', async () => {
    const id = await boundCase('sub-a', 'Testa Retenida', T0 + 365 * DAY);
    const person = (await index.personForCase(id))!;
    await store.deleteCase(id); // erasure request
    expect(await purgeExpiredDedup(index, store, T0 + DAY)).toBe(0); // schedules, does not erase
    expect(await index.getPerson(person)).not.toBeNull();
    expect(await purgeExpiredDedup(index, store, T0 + DAY + DEDUP_ERASURE_HOLD_MS - 1)).toBe(0);
    expect(await purgeExpiredDedup(index, store, T0 + DAY + DEDUP_ERASURE_HOLD_MS + 1)).toBe(1);
    expect(await index.getPerson(person)).toBeNull();
  });

  it('an orphan person (no linked case) is erased after the orphan window', async () => {
    const g = new DedupGate({ index, keySource });
    await g.commit(await g.check({ documents: [{ name: 'Orfa Testa', dob: '1981-01-01' }] }), T0);
    expect(await purgeExpiredDedup(index, store, T0 + DEDUP_ORPHAN_MS - 1)).toBe(0);
    expect(await purgeExpiredDedup(index, store, T0 + DEDUP_ORPHAN_MS + 1)).toBe(1);
  });

  it('RED: the DSAR export includes the dedup records for the subject', async () => {
    const id = await boundCase('sub-dsar', 'Testa Acceso', T0 + 365 * DAY);
    await boundCase('sub-other', 'Otra Persona', T0 + 365 * DAY);
    const exp = await dsarExport(store, audit, { actor: 'admin-1', sub: 'sub-dsar', getDek, sections: [dedupDsarSection(index)] });
    const section = exp.sections.dedup as { persons: { personId: string; status: string; cases: string[]; tags: { kind: string }[] }[] };
    expect(section.persons).toHaveLength(1);
    expect(section.persons[0].cases).toEqual([id]);
    expect(section.persons[0].tags.map((t) => t.kind)).toEqual(['name_dob']);
    expect(JSON.stringify(exp.sections)).not.toContain('Otra');
  });

  it('dsarExport without sections is unchanged', async () => {
    await boundCase('sub-dsar', 'Testa Acceso', T0 + 365 * DAY);
    const exp = await dsarExport(store, audit, { actor: 'admin-1', sub: 'sub-dsar', getDek });
    expect(exp.sections).toEqual({});
    expect(exp.cases).toHaveLength(1);
  });

  it('review TOK-REV-3 P3: a refused renewal leaves no case link', async () => {
    const secrets = new Map<string, string>();
    const verifier = { async verify({ priorCommitment, newCommitment }: { priorCommitment: string; newCommitment: string }) { return secrets.get(priorCommitment) === secrets.get(newCommitment); } };
    const g = new DedupGate({ index, keySource, continuity: verifier });
    secrets.set('c-old', 's'); secrets.set('c-new', 's');
    const doc = { name: 'Testa Renova', dob: '1982-02-02' };
    await g.commit(await g.check({ documents: [doc], newCommitment: 'c-old' }), T0, 'case-first');
    const nid = { country: 'PL', number: '82020200001' };
    const v = await g.check({ documents: [{ ...doc, nationalId: nid }], newCommitment: 'c-new', continuityProof: 'p' });
    expect(v.outcome).toBe('renewal');
    // Someone else binds the national id after the check.
    await g.commit(await g.check({ documents: [{ name: 'Otra Persona', dob: '1970-01-01', nationalId: nid }] }), T0);
    const r = await g.commit(v, T0, 'case-renewal');
    expect(r.outcome).toBe('refused');
    expect(await index.personForCase('case-renewal')).toBeNull();
  });
});
