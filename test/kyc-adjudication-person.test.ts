import { describe, expect, it, beforeEach } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, openBytes, sealBytes, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import { adjudicateCase, type AdjudicationOnePerson } from '../src/admin-kyc-actions.js';
import { DedupGate, DedupIndex, type DedupKeySource } from '../src/kyc-dedup.js';
import { documentReaderOf, parseDocumentReading, type DocumentReading } from '../src/kyc-person-link.js';
import { checkKycPerson } from '../src/sbt/eligibility.js';
import { backfillApply, backfillDryRun } from '../src/kyc-person-backfill.js';

/**
 * TOK1B I1-2: a hand-verified (adjudicated) case binds its deduplicated person through the
 * engine's one-person path, idempotently, and never creates a second person for one document.
 * Before this, an adjudication set `verified` without a person, and the membership gate refused
 * every such member (`not_adult` / `no_person`). Synthetic identities only.
 */
const KEY = randomBytes(32);
const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };

const ADA: DocumentReading = { name: 'Testa Personne', dob: '1988-08-08', docNumber: 'TT0000001', issuingCountry: 'FRA' };
const BOB: DocumentReading = { name: 'Other Sample', dob: '1990-01-02' };
const MINOR: DocumentReading = { name: 'Young Sample', dob: `${new Date().getUTCFullYear() - 10}-01-01` };

describe('admin adjudication binds the one-person record (TOK1B I1-2)', () => {
  const master = randomBytes(32);
  let pool: InstanceType<ReturnType<ReturnType<typeof newDb>['adapters']['createPg']>['Pool']>;
  let store: KycCaseStore;
  let audit: KycAuditLog;
  let index: DedupIndex;
  let gate: DedupGate;
  /** What the injected analyzer reads per case (keyed by the case id stored as the image bytes). */
  const analyzerReads = new Map<string, { authentic: boolean; extracted?: DocumentReading }>();
  const analyzer = {
    async analyze({ docImage }: { docImage: Buffer }) {
      return analyzerReads.get(docImage.toString('utf8')) ?? { authentic: false };
    },
  };
  const getDek = async (id: string) => {
    const c = await store.getCase(id);
    return c ? unwrapDek(c.wrappedDek, master) : null;
  };
  const readDocument = () => documentReaderOf({ store, getDek, analyzer, openBytes });

  beforeEach(async () => {
    const pg = newDb().adapters.createPg();
    pool = new pg.Pool();
    store = new KycCaseStore(pool);
    audit = new KycAuditLog(pool);
    index = new DedupIndex(pool);
    await store.ensureSchema();
    await audit.ensureSchema();
    await index.ensureSchema();
    gate = new DedupGate({ index, keySource });
    analyzerReads.clear();
  });

  async function pendingCase(sub: string, opts: { document?: boolean; status?: 'pending' | 'verified' } = {}) {
    const dek = newDek();
    const c = await store.createCase(sub, wrapDek(dek, master));
    await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name: 'typed by applicant', dob: '1970-01-01' }), dek));
    if (opts.document !== false) {
      await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from(c.caseId), dek) });
    }
    await store.addEvidence({ caseId: c.caseId, kind: 'other', tier: 3, ciphertext: 'consent' });
    if (opts.status === 'verified') {
      await store.setDecision(c.caseId, { decision: 'verified', verifiedAt: Date.now(), expiresAt: Date.now() + 365 * 864e5, retentionUntil: Date.now() + 365 * 864e5 });
    } else {
      await store.setDecision(c.caseId, { decision: 'needs-review', retentionUntil: Date.now() + 864e5 });
    }
    return c.caseId;
  }

  const onePerson = (extra: Partial<AdjudicationOnePerson> = {}): AdjudicationOnePerson => ({ gate, required: true, ...extra });
  const approve = (caseId: string, op: AdjudicationOnePerson | undefined = onePerson()) =>
    adjudicateCase(store, audit, { actor: 'admin-1', caseId, decision: 'verified', reason: 'manual review', webhookSecret: 'wh', ...(op ? { onePerson: op } : {}) });
  const persons = async () => Number((await pool.query('SELECT count(*)::int AS n FROM kyc_dedup_persons')).rows[0].n);
  const memberGate = (sub: string) => checkKycPerson({ cases: store, dedup: gate }, sub, Date.now());

  it('a verified adjudication with the reviewer reading creates the person, links the case, and passes the membership gate', async () => {
    const id = await pendingCase('sub-ada');
    expect(await memberGate('sub-ada')).toEqual({ ok: false, code: 'kyc_not_verified' });

    const r = await approve(id, onePerson({ reading: ADA }));
    expect(r.ok).toBe(true);
    expect((await store.getCase(id))?.status).toBe('verified');
    expect(await store.getAdultCheck(id)).toBe('adult');
    expect((await gate.caseBinding(id))?.status).toBe('live');
    expect(await persons()).toBe(1);
    // The STARK commitment route and the attestor mint read exactly this gate.
    const m = await memberGate('sub-ada');
    expect(m.ok).toBe(true);
    // The audit row carries the outcome, never the reading.
    const row = (await audit.list({ caseId: id })).find((e) => e.action === 'case.adjudicate')!;
    expect(JSON.stringify(row)).not.toContain('Testa');
    expect(JSON.stringify(row)).toContain('new-person');
  });

  it('is idempotent: approving the same case again keeps one person and one link', async () => {
    const id = await pendingCase('sub-ada');
    expect((await approve(id, onePerson({ reading: ADA }))).ok).toBe(true);
    const first = await gate.caseBinding(id);
    expect((await approve(id)).ok).toBe(true); // no reading: already bound + adult
    expect((await approve(id, onePerson({ reading: ADA }))).ok).toBe(true); // same document: same person
    expect(await gate.caseBinding(id)).toEqual(first);
    expect(await persons()).toBe(1);
    expect(Number((await pool.query('SELECT count(*)::int AS n FROM kyc_dedup_case_links')).rows[0].n)).toBe(1);
  });

  it('one person, one SBT: a second account presenting the same document is refused and stays unverified', async () => {
    const a = await pendingCase('sub-ada');
    const b = await pendingCase('sub-ada-again');
    expect((await approve(a, onePerson({ reading: ADA }))).ok).toBe(true);
    const r = await approve(b, onePerson({ reading: { ...ADA, name: 'PERSONNE TESTA', dob: '880808' } }));
    expect(r).toEqual({ ok: false, error: 'one_person_check_refused:duplicate-person' });
    expect((await store.getCase(b))?.status).not.toBe('verified');
    expect(await gate.caseBinding(b)).toBeNull();
    expect(await persons()).toBe(1);
    expect(await memberGate('sub-ada-again')).toEqual({ ok: false, code: 'kyc_not_verified' });
    expect((await audit.list({ caseId: b }))[0].action).toBe('case.adjudicate.refused');
  });

  it('a bound case whose new reading leads to someone else is refused (conflicting records)', async () => {
    const a = await pendingCase('sub-ada');
    const b = await pendingCase('sub-bob');
    expect((await approve(a, onePerson({ reading: ADA }))).ok).toBe(true);
    expect((await approve(b, onePerson({ reading: BOB }))).ok).toBe(true);
    expect(await approve(a, onePerson({ reading: BOB }))).toEqual({ ok: false, error: 'one_person_check_refused:conflicting-records' });
  });

  it('without a reviewer reading the engine analyzer reads the stored document', async () => {
    const id = await pendingCase('sub-ada');
    analyzerReads.set(id, { authentic: true, extracted: ADA });
    expect((await approve(id, onePerson({ readDocument: readDocument() }))).ok).toBe(true);
    expect((await gate.caseBinding(id))?.status).toBe('live');
  });

  it('an unreadable or doubted document needs the reviewer reading; the case is left as it was', async () => {
    const id = await pendingCase('sub-ada');
    analyzerReads.set(id, { authentic: true, extracted: { name: 'Testa Personne' } }); // no date of birth
    expect(await approve(id, onePerson({ readDocument: readDocument() }))).toEqual({ ok: false, error: 'document_reading_required' });
    analyzerReads.set(id, { authentic: false, extracted: ADA });
    expect(await approve(id, onePerson({ readDocument: readDocument() }))).toEqual({ ok: false, error: 'document_reading_required' });
    expect((await store.getCase(id))?.status).not.toBe('verified');
    expect(await persons()).toBe(0);
  });

  it('a case with no captured document cannot be hand-verified into a person', async () => {
    const id = await pendingCase('sub-nodoc', { document: false });
    expect(await approve(id, onePerson({ reading: ADA }))).toEqual({ ok: false, error: 'no_document_captured' });
    expect((await store.getCase(id))?.status).not.toBe('verified');
    expect(await persons()).toBe(0);
  });

  it('a minor reading is refused and recorded; an unreadable date of birth is refused', async () => {
    const id = await pendingCase('sub-minor');
    const r = await approve(id, onePerson({ reading: MINOR }));
    expect(r.ok).toBe(false);
    expect(await store.getAdultCheck(id)).toBe('minor');
    const id2 = await pendingCase('sub-bad-dob');
    expect(await approve(id2, onePerson({ reading: { name: 'Some Body', dob: '17/04/1991' } }))).toEqual({ ok: false, error: 'adult_check_not_passed' });
    expect(await persons()).toBe(0);
  });

  it('fails closed when the gate is required but unavailable; a rejection needs no gate', async () => {
    const id = await pendingCase('sub-ada');
    expect(await approve(id, { required: true, reading: ADA })).toEqual({ ok: false, error: 'one_person_gate_unavailable' });
    expect((await store.getCase(id))?.status).not.toBe('verified');
    const rej = await adjudicateCase(store, audit, { actor: 'admin-1', caseId: id, decision: 'rejected', reason: 'x', webhookSecret: 'wh', onePerson: { required: true } });
    expect(rej.ok).toBe(true);
  });

  it('parseDocumentReading accepts name + date of birth and drops malformed parts', () => {
    expect(parseDocumentReading(undefined)).toBeUndefined();
    expect(parseDocumentReading({ name: 'A B' })).toBeUndefined();
    expect(parseDocumentReading({ name: 'A B', dob: '1990-01-02', docNumber: 'X1' })).toEqual({ name: 'A B', dob: '1990-01-02' });
    expect(parseDocumentReading({ name: 'A B', dob: '1990-01-02', nationalId: { country: 'FR', number: '1' } })).toEqual({
      name: 'A B',
      dob: '1990-01-02',
      nationalId: { country: 'FR', number: '1' },
    });
    expect(parseDocumentReading({ name: 'x'.repeat(201), dob: '1990-01-02' })).toBeUndefined();
  });

  describe('backfill of cases verified without a person', () => {
    it('dry run counts only; apply binds the latest verified case per user through the same path, idempotently', async () => {
      // Owner-like user: two older verified cases and a latest verified case, none linked.
      await pendingCase('sub-owner', { status: 'verified' });
      await new Promise((r) => setTimeout(r, 2));
      await pendingCase('sub-owner', { status: 'verified' });
      await new Promise((r) => setTimeout(r, 2));
      const ownerLatest = await pendingCase('sub-owner', { status: 'verified' });
      // A verified case with no document (consent only): needs re-verification, not a backfill.
      await pendingCase('sub-nodoc', { status: 'verified', document: false });
      // A case the analyzer cannot read: left for a reviewer.
      const unreadable = await pendingCase('sub-unreadable', { status: 'verified' });
      // An already-linked user.
      const linked = await pendingCase('sub-linked');
      expect((await approve(linked, onePerson({ reading: BOB }))).ok).toBe(true);

      analyzerReads.set(ownerLatest, { authentic: true, extracted: ADA });
      analyzerReads.set(unreadable, { authentic: true, extracted: { name: 'No Date' } });

      const dry = await backfillDryRun(pool);
      expect(dry).toEqual({
        verified: 6,
        superseded: 2,
        linked: 1,
        expired: 0,
        no_document: 1,
        candidates: 2,
        candidates_adult: { adult: 0, minor: 0, unknown: 0, none: 2 },
      });
      // The dry run wrote nothing.
      expect(await persons()).toBe(1);
      expect(JSON.stringify(dry)).not.toMatch(/case_|sub-/);

      await expect(backfillApply({ pool, store, gate, readDocument: readDocument(), expect: 3 })).rejects.toThrow(/candidate count/);
      const out = await backfillApply({ pool, store, gate, readDocument: readDocument(), expect: 2 });
      expect(out.result).toEqual({ bound: { 'new-person': 1 }, refused: { needs_reviewer_reading: 1 } });
      expect((await gate.caseBinding(ownerLatest))?.status).toBe('live');
      expect((await memberGate('sub-owner')).ok).toBe(true);
      // The decision and expiry are untouched.
      expect((await store.getCase(ownerLatest))?.status).toBe('verified');

      // Re-run: the owner is now linked; only the unreadable case remains a candidate.
      const again = await backfillDryRun(pool);
      expect(again.linked).toBe(2);
      expect(again.candidates).toBe(1);
      const out2 = await backfillApply({ pool, store, gate, readDocument: readDocument(), expect: 1 });
      expect(out2.result).toEqual({ bound: {}, refused: { needs_reviewer_reading: 1 } });
      expect(await persons()).toBe(2);
    });
  });
});
