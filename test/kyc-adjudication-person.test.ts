import { recordEngineDecision } from './helpers/kyc-engine-decided.js';
import { describe, expect, it, beforeEach } from 'vitest';
import { newDb } from 'pg-mem';
import { createHmac, randomBytes } from 'node:crypto';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, openBytes, sealBytes, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import { adjudicateCase, bindVerifiedCaseToPerson, type AdjudicationOnePerson } from '../src/admin-kyc-actions.js';
import { DedupGate, DedupIndex, type DedupKeySource } from '../src/kyc-dedup.js';
import {
  declaredDobReaderOf,
  documentReaderOf,
  parseReviewerReading,
  reviewerReadingMode,
  type DocumentReading,
} from '../src/kyc-person-link.js';
import { adultCheck } from '../src/kyc-adult.js';
import { checkKycPerson } from '../src/sbt/eligibility.js';
import { BackfillUsageError, backfillApply, backfillDryRun, parseArgs, runApply } from '../src/kyc-person-backfill.js';

/**
 * TOK1B I1-2: a hand-verified (adjudicated) case binds its deduplicated person through the
 * engine's one-person path, idempotently, and never creates a second person for one document.
 * Before this, an adjudication set `verified` without a person, and the membership gate refused
 * every such member (`not_adult` / `no_person`). Synthetic identities only.
 *
 * The person is bound from the analyzer's authentic reading of the stored document. A reading
 * typed by a reviewer is off by default, refused in production, and never replaces the
 * analyzer's reading.
 */
const KEY = randomBytes(32);
const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };

const ADA: DocumentReading = { name: 'Testa Personne', dob: '1988-08-08', docNumber: 'TT0000001', issuingCountry: 'FRA' };
const BOB: DocumentReading = { name: 'Other Sample', dob: '1990-01-02', docNumber: 'TT0000002', issuingCountry: 'FRA' };
const MINOR: DocumentReading = { name: 'Young Sample', dob: `${new Date().getUTCFullYear() - 10}-01-01`, docNumber: 'TT0000003', issuingCountry: 'FRA' };

describe('admin adjudication binds the one-person record (TOK1B I1-2)', () => {
  const master = randomBytes(32);
  let pool: InstanceType<ReturnType<ReturnType<typeof newDb>['adapters']['createPg']>['Pool']>;
  let store: KycCaseStore;
  let audit: KycAuditLog;
  let index: DedupIndex;
  let gate: DedupGate;
  /** What the injected analyzer reads per case (keyed by the case id stored as the image bytes). */
  const analyzerReads = new Map<string, { authentic: boolean; extracted?: DocumentReading }>();
  let analyzerCalls = 0;
  const analyzer = {
    async analyze({ docImage }: { docImage: Buffer }) {
      analyzerCalls++;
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
    analyzerCalls = 0;
  });

  async function pendingCase(
    sub: string,
    opts: {
      document?: boolean;
      status?: 'pending' | 'verified';
      /** What the analyzer reads off this case's document (authentic). */
      reads?: DocumentReading;
      declaredDob?: string;
      /** Simulate an engine run: an adult-check row and a screening result on record. */
      engine?: { adult: 'adult' | 'minor' | 'unknown'; screening?: string };
      verifiedAt?: number;
      expiresAt?: number;
    } = {},
  ) {
    const dek = newDek();
    const c = await store.createCase(sub, wrapDek(dek, master));
    await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name: 'typed by applicant', dob: opts.declaredDob ?? '1970-01-01' }), dek));
    if (opts.document !== false) {
      await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from(c.caseId), dek) });
    }
    await store.addEvidence({ caseId: c.caseId, kind: 'other', tier: 3, ciphertext: 'consent' });
    // A case waiting for review was decided by the engine (screening on record); a case verified
    // before the fix may have no engine result at all.
    const screeningResult = opts.engine ? (opts.engine.screening ?? 'clear') : opts.status === 'verified' ? undefined : 'clear';
    if (opts.status === 'verified') {
      const verifiedAt = opts.verifiedAt ?? Date.now();
      const expiresAt = opts.expiresAt ?? verifiedAt + 365 * 864e5;
      await store.setDecision(c.caseId, { decision: 'verified', screeningResult, verifiedAt, expiresAt, retentionUntil: expiresAt });
    } else {
      await store.setDecision(c.caseId, { decision: 'needs-review', screeningResult, retentionUntil: Date.now() + 864e5 });
      await recordEngineDecision(store, c.caseId);
    }
    if (opts.engine) await store.setAdultCheck(c.caseId, opts.engine.adult, Date.now());
    if (opts.reads) analyzerReads.set(c.caseId, { authentic: true, extracted: opts.reads });
    return c.caseId;
  }

  /** Production shape: the analyzer reads the stored document; no reviewer reading. */
  const onePerson = (extra: Partial<AdjudicationOnePerson> = {}): AdjudicationOnePerson => ({
    gate,
    required: true,
    readDocument: readDocument(),
    declaredDob: declaredDobReaderOf({ store, getDek }),
    ...extra,
  });
  /** Outside production with the opt-in: a reviewer reading is accepted. */
  const withReviewer = (reading: DocumentReading, extra: Partial<AdjudicationOnePerson> = {}) =>
    onePerson({ reviewerReading: reading, reviewerReadingEnabled: true, ...extra });
  const approve = (caseId: string, op: AdjudicationOnePerson = onePerson(), actor = 'admin-1') =>
    adjudicateCase(store, audit, { actor, caseId, decision: 'verified', reason: 'manual review', webhookSecret: 'wh', onePerson: op });
  const count = async (table: string) => Number((await pool.query(`SELECT count(*)::int AS n FROM ${table}`)).rows[0].n);
  const persons = () => count('kyc_dedup_persons');
  const memberGate = (sub: string) => checkKycPerson({ cases: store, dedup: gate }, sub, Date.now());
  const auditRows = async (caseId: string, action: string) => (await audit.list({ caseId })).filter((e) => e.action === action);

  it('a verified adjudication binds the person from the analyzer reading, links the case, and passes the membership gate', async () => {
    const id = await pendingCase('sub-ada', { reads: ADA });
    expect(await memberGate('sub-ada')).toEqual({ ok: false, code: 'kyc_not_verified' });

    const r = await approve(id);
    expect(r.ok).toBe(true);
    expect((await store.getCase(id))?.status).toBe('verified');
    expect(await store.getAdultCheck(id)).toBe('adult');
    expect((await gate.caseBinding(id))?.status).toBe('live');
    expect(await persons()).toBe(1);
    // The STARK commitment route and the attestor mint read exactly this gate.
    expect((await memberGate('sub-ada')).ok).toBe(true);
    // The audit row carries the outcome and the reading source, never the reading.
    const row = (await auditRows(id, 'case.adjudicate'))[0]!;
    expect(JSON.stringify(row)).not.toContain('Testa');
    expect(row.detail).toMatchObject({ decision: 'verified', person: 'new-person', readingSource: 'analyzer' });
    expect((await audit.verifyChain()).ok).toBe(true);
  });

  it('is idempotent: approving the same case again keeps one person and one link', async () => {
    const id = await pendingCase('sub-ada', { reads: ADA });
    expect((await approve(id)).ok).toBe(true);
    const first = await gate.caseBinding(id);
    expect((await approve(id)).ok).toBe(true);
    expect((await approve(id)).ok).toBe(true);
    expect(await gate.caseBinding(id)).toEqual(first);
    expect(await persons()).toBe(1);
    expect(await count('kyc_dedup_case_links')).toBe(1);
    const rows = await auditRows(id, 'case.adjudicate');
    expect(rows.map((r) => r.detail?.['readingSource']).sort()).toEqual(['analyzer', 'stored', 'stored']);
  });

  it('one person, one SBT: a second account presenting the same document is refused and stays unverified', async () => {
    const a = await pendingCase('sub-ada', { reads: ADA });
    const b = await pendingCase('sub-ada-again', { reads: { ...ADA, name: 'PERSONNE TESTA', dob: '880808' } });
    expect((await approve(a)).ok).toBe(true);
    expect(await approve(b)).toEqual({ ok: false, error: 'one_person_check_refused:duplicate-person' });
    expect((await store.getCase(b))?.status).not.toBe('verified');
    expect(await gate.caseBinding(b)).toBeNull();
    expect(await persons()).toBe(1);
    expect(await memberGate('sub-ada-again')).toEqual({ ok: false, code: 'kyc_not_verified' });
    const refused = (await auditRows(b, 'case.adjudicate.refused'))[0]!;
    expect(refused.detail).toMatchObject({ error: 'one_person_check_refused:duplicate-person', readingSource: 'analyzer' });
  });

  describe('a reviewer-typed reading never replaces or overrides the analyzer reading (finding 1, 2, 4)', () => {
    it('is refused outright when the reviewer-reading path is off (the default and production)', async () => {
      const id = await pendingCase('sub-ada', { reads: ADA });
      // Off by default: the body carried a reading, the path is not enabled.
      const r = await approve(id, onePerson({ reviewerReading: ADA }));
      expect(r).toEqual({ ok: false, error: 'reviewer_reading_disabled' });
      expect((await store.getCase(id))?.status).not.toBe('verified');
      expect(await persons()).toBe(0);
      expect((await auditRows(id, 'case.adjudicate.refused'))[0]!.detail).toMatchObject({ error: 'reviewer_reading_disabled' });
      // No analyzer call and no person for a refused request.
      expect(analyzerCalls).toBe(0);
    });

    it('with the path off, an unreadable document refuses with the re-verify code and creates nobody', async () => {
      const noDob = await pendingCase('sub-nodob', { reads: { name: 'Testa Personne' } });
      expect(await approve(noDob)).toEqual({ ok: false, error: 'document_unreadable_reverify_required' });
      const doubted = await pendingCase('sub-doubted');
      analyzerReads.set(doubted, { authentic: false, extracted: ADA }); // not authentic: not a reading
      expect(await approve(doubted)).toEqual({ ok: false, error: 'document_unreadable_reverify_required' });
      const badDob = await pendingCase('sub-baddob', { reads: { name: 'Some Body', dob: '17/04/1991' } });
      expect(await approve(badDob)).toEqual({ ok: false, error: 'document_unreadable_reverify_required' });
      for (const id of [noDob, doubted, badDob]) expect((await store.getCase(id))?.status).not.toBe('verified');
      expect(await persons()).toBe(0);
    });

    it('with no analyzer at all the refusal says so (an operator problem, not the member)', async () => {
      const id = await pendingCase('sub-ada', { reads: ADA });
      expect(await approve(id, { gate, required: true })).toEqual({ ok: false, error: 'document_analyzer_unavailable' });
      expect(await persons()).toBe(0);
    });

    it('a duplicate-person refusal cannot be turned into a new person by a typed reading, even where typed readings are on', async () => {
      const a = await pendingCase('sub-ada', { reads: ADA });
      const b = await pendingCase('sub-ada-again', { reads: ADA });
      expect((await approve(a)).ok).toBe(true);
      expect(await approve(b)).toEqual({ ok: false, error: 'one_person_check_refused:duplicate-person' });
      // A typed reading that differs from what the analyzer read.
      const typed: DocumentReading = { name: 'Testa Q Personne', dob: '1988-08-08', docNumber: 'ZZ9999999', issuingCountry: 'FRA' };
      const r = await approve(b, withReviewer(typed));
      expect(r).toEqual({ ok: false, error: 'one_person_check_refused:duplicate-person' });
      expect(await persons()).toBe(1);
      expect((await store.getCase(b))?.status).not.toBe('verified');
      expect(await memberGate('sub-ada-again')).toEqual({ ok: false, code: 'kyc_not_verified' });
      const refused = (await auditRows(b, 'case.adjudicate.refused'))[0]!;
      expect(refused.detail).toMatchObject({ readingSource: 'analyzer+reviewer' });
    });

    it('a typed reading alone is refused for a case with a one-person refusal on record', async () => {
      const a = await pendingCase('sub-ada', { reads: ADA });
      const b = await pendingCase('sub-ada-again', { reads: ADA });
      expect((await approve(a)).ok).toBe(true);
      expect((await approve(b)).ok).toBe(false); // duplicate-person, on record
      // The analyzer then stops reading the document (a new model, an outage): the typed reading
      // would be the only source.
      analyzerReads.delete(b);
      const typed: DocumentReading = { name: 'Entirely Different', dob: '1971-03-04', docNumber: 'ZZ9999999', issuingCountry: 'FRA' };
      expect(await approve(b, withReviewer(typed))).toEqual({ ok: false, error: 'one_person_refusal_on_record' });
      expect(await persons()).toBe(1);
    });

    it('where typed readings are on and the analyzer read nothing, the typed reading binds and the audit row says reviewer', async () => {
      const id = await pendingCase('sub-bob'); // the analyzer reads nothing authentic
      const r = await approve(id, withReviewer(BOB));
      expect(r.ok).toBe(true);
      expect((await auditRows(id, 'case.adjudicate'))[0]!.detail).toMatchObject({ person: 'new-person', readingSource: 'reviewer' });
    });

    it('where both exist both are checked: a typed reading that leads to someone else is refused', async () => {
      const a = await pendingCase('sub-ada', { reads: ADA });
      const b = await pendingCase('sub-bob', { reads: BOB });
      expect((await approve(a)).ok).toBe(true);
      // The analyzer reads BOB (a new person); the typed reading is ADA's document.
      expect(await approve(b, withReviewer(ADA))).toEqual({ ok: false, error: 'one_person_check_refused:duplicate-person' });
      expect(await persons()).toBe(1);
    });

    it('the config switch: off by default, on only outside production, refused in production', () => {
      expect(reviewerReadingMode({})).toBe('off');
      expect(reviewerReadingMode({ KYC_REVIEWER_READING: 'off' })).toBe('off');
      expect(reviewerReadingMode({ KYC_REVIEWER_READING: ' ON ', NODE_ENV: 'test' })).toBe('on');
      expect(() => reviewerReadingMode({ KYC_REVIEWER_READING: 'yes' })).toThrow(/accepts only/);
      expect(() => reviewerReadingMode({ KYC_REVIEWER_READING: 'on', NODE_ENV: 'production' })).toThrow(/refused in production/);
      expect(() => reviewerReadingMode({ KYC_REVIEWER_READING: 'on', CITRATE_ENV: 'production' })).toThrow(/refused in production/);
      expect(reviewerReadingMode({ NODE_ENV: 'production' })).toBe('off');
    });
  });

  it('an admin cannot decide their own case, either way (finding 2)', async () => {
    const id = await pendingCase('0xAbCd00000000000000000000000000000000Ef01', { reads: ADA });
    for (const decision of ['verified', 'rejected'] as const) {
      const r = await adjudicateCase(store, audit, {
        actor: '0xabcd00000000000000000000000000000000ef01', // same subject, different case
        caseId: id,
        decision,
        reason: 'x',
        webhookSecret: 'wh',
        onePerson: onePerson(),
      });
      expect(r).toEqual({ ok: false, error: 'self_adjudication_refused' });
    }
    expect((await store.getCase(id))?.status).toBe('pending');
    expect(await persons()).toBe(0);
    expect((await auditRows(id, 'case.adjudicate.refused')).length).toBe(2);
    // Another admin can.
    expect((await approve(id, onePerson(), 'admin-2')).ok).toBe(true);
  });

  it('a bound case whose new reading leads to someone else is refused (conflicting records)', async () => {
    const a = await pendingCase('sub-ada', { reads: ADA });
    const b = await pendingCase('sub-bob', { reads: BOB });
    expect((await approve(a)).ok).toBe(true);
    expect((await approve(b)).ok).toBe(true);
    expect(await approve(a, withReviewer(BOB))).toEqual({ ok: false, error: 'one_person_check_refused:conflicting-records' });
  });

  it('a case with no captured document cannot be hand-verified into a person', async () => {
    const id = await pendingCase('sub-nodoc', { document: false });
    expect(await approve(id)).toEqual({ ok: false, error: 'no_document_captured' });
    expect(await approve(id, withReviewer(ADA))).toEqual({ ok: false, error: 'no_document_captured' });
    expect((await store.getCase(id))?.status).not.toBe('verified');
    expect(await persons()).toBe(0);
  });

  it('a minor reading of a pending case is refused and recorded', async () => {
    const id = await pendingCase('sub-minor', { reads: MINOR });
    const r = await approve(id);
    expect(r.ok).toBe(false);
    expect(await store.getAdultCheck(id)).toBe('minor');
    expect(await persons()).toBe(0);
  });

  it('the declared date of birth is passed to the adult check: a declared minor holds the case (finding 10)', async () => {
    const declaredMinor = `${new Date().getUTCFullYear() - 12}-06-01`;
    const id = await pendingCase('sub-declared-minor', { reads: ADA, declaredDob: declaredMinor });
    const r = await approve(id);
    expect(r).toEqual({ ok: false, error: 'adult_check_minor: re-run the engine after correcting the document reading' });
    expect((await store.getCase(id))?.status).not.toBe('verified');
    expect(await persons()).toBe(0);
    // The same document with an adult declaration is fine.
    const ok = await pendingCase('sub-declared-adult', { reads: BOB });
    expect((await approve(ok)).ok).toBe(true);
  });

  it('fails closed when the gate is required but unavailable; a rejection needs no gate', async () => {
    const id = await pendingCase('sub-ada', { reads: ADA });
    expect(await approve(id, { required: true, readDocument: readDocument() })).toEqual({ ok: false, error: 'one_person_gate_unavailable' });
    expect((await store.getCase(id))?.status).not.toBe('verified');
    const rej = await adjudicateCase(store, audit, { actor: 'admin-1', caseId: id, decision: 'rejected', reason: 'x', webhookSecret: 'wh', onePerson: { required: true } });
    expect(rej.ok).toBe(true);
  });

  it('onePerson is required: a verified adjudication without it is refused at runtime (finding 8)', async () => {
    const id = await pendingCase('sub-ada', { reads: ADA });
    const r = await adjudicateCase(store, audit, {
      actor: 'admin-1',
      caseId: id,
      decision: 'verified',
      reason: 'x',
      webhookSecret: 'wh',
      // @ts-expect-error onePerson is required at the type level
      onePerson: undefined,
    });
    expect(r).toEqual({ ok: false, error: 'one_person_inputs_required' });
    expect((await store.getCase(id))?.status).not.toBe('verified');
    // No path here yields verified without a person: every verified case is bound.
    expect((await approve(id)).ok).toBe(true);
    expect((await gate.caseBinding(id))?.status).toBe('live');
  });

  describe('re-approving a verified case never renews it (finding 5)', () => {
    it('binding an already verified case keeps verifiedAt and expiresAt, and the webhook carries the original time', async () => {
      const verifiedAt = Date.now() - 200 * 864e5;
      const expiresAt = verifiedAt + 365 * 864e5;
      // Verified by hand before the fix: the engine ran (adult result and screening on record).
      const id = await pendingCase('sub-ada', { status: 'verified', reads: ADA, verifiedAt, expiresAt, engine: { adult: 'unknown' } });
      const r = await approve(id);
      expect(r.ok).toBe(true);
      if (!r.ok) return;
      expect(r.alreadyVerified).toBe(true);
      const c = (await store.getCase(id))!;
      expect(c.status).toBe('verified');
      expect(c.verifiedAt).toBe(verifiedAt);
      expect(c.expiresAt).toBe(expiresAt);
      expect((await gate.caseBinding(id))?.status).toBe('live');
      const body = JSON.parse(r.signedWebhook.body.toString('utf8')) as { occurredAt: number; kind: string };
      expect(body).toMatchObject({ kind: 'verified', occurredAt: verifiedAt });
      expect(r.signedWebhook.headers['x-citrate-kyc-sig']).toBe(createHmac('sha256', 'wh').update(r.signedWebhook.body).digest('hex'));
      expect((await auditRows(id, 'case.adjudicate'))[0]!.detail).toMatchObject({ alreadyVerified: true, person: 'new-person' });
      // And again, now bound: still nothing moves.
      expect((await approve(id)).ok).toBe(true);
      expect((await store.getCase(id))!.verifiedAt).toBe(verifiedAt);
      expect((await store.getCase(id))!.expiresAt).toBe(expiresAt);
    });

    it('an expired verified case is not approved again; a revoked case never is', async () => {
      const old = Date.now() - 400 * 864e5;
      const expired = await pendingCase('sub-expired', { status: 'verified', reads: ADA, verifiedAt: old, expiresAt: old + 365 * 864e5 });
      expect(await approve(expired)).toEqual({ ok: false, error: 'case_expired_reverify_required' });
      expect((await store.getCase(expired))!.expiresAt).toBe(old + 365 * 864e5);
      expect(await persons()).toBe(0);
      const revoked = await pendingCase('sub-revoked', { reads: BOB });
      await store.setStatus(revoked, 'revoked');
      expect(await approve(revoked)).toEqual({ ok: false, error: 'case_revoked' });
      expect((await store.getCase(revoked))!.status).toBe('revoked');
      expect(await persons()).toBe(0);
    });

    it('a refused approval of a verified case writes no adult row', async () => {
      const id = await pendingCase('sub-v-minor', { status: 'verified', reads: MINOR });
      expect((await approve(id)).ok).toBe(false);
      expect(await store.getAdultCheck(id)).toBeNull();
      expect((await store.getCase(id))!.status).toBe('verified');
    });
  });

  describe('the bind is one transaction on one session (finding 3, 6)', () => {
    // The in-memory database does not roll back across statements, so the rollback itself is
    // proven on a real Postgres (kyc-person-bind-real-pg.test.ts). Here: what is SENT. Every
    // write of an approval goes to one session between BEGIN and COMMIT, the case row is locked
    // first, the audit row is the last write, and a failure sends ROLLBACK and no COMMIT.
    function recording() {
      const log: string[] = [];
      const q = {
        async query(text: string, params?: unknown[]) {
          log.push(text.replace(/\s+/g, ' ').trim());
          return pool.query(text, params as never);
        },
      };
      return { q, log };
    }
    const isWrite = (t: string) => /^(INSERT|UPDATE|DELETE)\b/i.test(t);

    it('an approval: lock, person, link, tags, adult row, decision, audit row, commit', async () => {
      const id = await pendingCase('sub-ada', { reads: ADA });
      const { q, log } = recording();
      const s = new KycCaseStore(q as never);
      const g = new DedupGate({ index: new DedupIndex(q as never), keySource });
      const r = await adjudicateCase(s, new KycAuditLog(q as never), {
        actor: 'admin-1',
        caseId: id,
        decision: 'verified',
        reason: 'x',
        webhookSecret: 'wh',
        onePerson: { gate: g, required: true, readDocument: readDocument() },
      });
      expect(r.ok).toBe(true);
      const begin = log.indexOf('BEGIN');
      const commit = log.indexOf('COMMIT');
      expect(begin).toBeGreaterThanOrEqual(0);
      expect(commit).toBeGreaterThan(begin);
      expect(log.filter((t) => t === 'BEGIN').length).toBe(1);
      expect(log).not.toContain('ROLLBACK');
      // The transaction sets its limits, then takes the case row lock before anything else.
      expect(log[begin + 1]).toMatch(/^SET LOCAL lock_timeout = '\d+ms'$/);
      expect(log[begin + 2]).toMatch(/^SET LOCAL statement_timeout = '\d+ms'$/);
      expect(log[begin + 3]).toMatch(/^SELECT case_id FROM kyc_cases WHERE case_id = \$1 FOR UPDATE$/);
      // No write happens outside the transaction.
      expect(log.filter((t, i) => isWrite(t) && (i < begin || i > commit))).toEqual([]);
      const writes = log.slice(begin, commit).filter(isWrite).map((t) => /^(?:INSERT INTO|UPDATE|DELETE FROM) (\w+)/i.exec(t)![1]);
      for (const table of ['kyc_dedup_persons', 'kyc_dedup_case_links', 'kyc_dedup_tags', 'kyc_adult_checks', 'kyc_cases', 'kyc_audit']) {
        expect(writes, table).toContain(table);
      }
      // The audit row is the last write: it commits with the person or not at all.
      expect(writes[writes.length - 1]).toBe('kyc_audit');
      expect(log[commit - 1]).toMatch(/^INSERT INTO kyc_audit/);
    });

    it('a failure inside sends ROLLBACK and never COMMIT, and the error reaches the caller', async () => {
      const id = await pendingCase('sub-ada', { reads: ADA });
      const { q, log } = recording();
      const s = new KycCaseStore(q as never);
      const g = new DedupGate({ index: new DedupIndex(q as never), keySource });
      const failing = new KycAuditLog(q as never);
      failing.on = (session) => {
        const inner = new KycAuditLog(session);
        inner.record = async (entry) => {
          if (entry.action === 'case.adjudicate') throw new Error('audit store down');
          return KycAuditLog.prototype.record.call(inner, entry);
        };
        return inner;
      };
      await expect(
        adjudicateCase(s, failing, {
          actor: 'admin-1',
          caseId: id,
          decision: 'verified',
          reason: 'x',
          webhookSecret: 'wh',
          onePerson: { gate: g, required: true, readDocument: readDocument() },
        }),
      ).rejects.toThrow(/audit store down/);
      expect(log).toContain('BEGIN');
      expect(log).toContain('ROLLBACK');
      expect(log).not.toContain('COMMIT');
      expect(log.indexOf('ROLLBACK')).toBe(log.length - 1);
    });

    it('a refusal inside the lock sends ROLLBACK, and the refused audit row is written after it', async () => {
      const a = await pendingCase('sub-ada', { reads: ADA });
      const b = await pendingCase('sub-ada-again', { reads: ADA });
      expect((await approve(a)).ok).toBe(true);
      const { q, log } = recording();
      const s = new KycCaseStore(q as never);
      const g = new DedupGate({ index: new DedupIndex(q as never), keySource });
      const r = await adjudicateCase(s, new KycAuditLog(q as never), {
        actor: 'admin-1',
        caseId: b,
        decision: 'verified',
        reason: 'x',
        webhookSecret: 'wh',
        onePerson: { gate: g, required: true, readDocument: readDocument() },
      });
      expect(r).toEqual({ ok: false, error: 'one_person_check_refused:duplicate-person' });
      const rollback = log.indexOf('ROLLBACK');
      expect(rollback).toBeGreaterThan(log.indexOf('BEGIN'));
      expect(log).not.toContain('COMMIT');
      expect(log.slice(log.indexOf('BEGIN'), rollback).filter(isWrite)).toEqual([]);
      expect(log.slice(rollback).filter(isWrite).length).toBe(1);
      expect(log[log.length - 1]).toMatch(/^INSERT INTO kyc_audit/);
    });
  });

  it('audit rows written in the same millisecond keep their order and the chain stays intact (finding 6)', async () => {
    const at = Date.now();
    for (let i = 0; i < 80; i++) await audit.record({ actor: 'a', action: 'case.view', caseId: `c${i}` }, at);
    expect(await audit.verifyChain()).toMatchObject({ ok: true, count: 80 });
    expect((await audit.list({ limit: 1 }))[0]!.caseId).toBe('c79');
  });

  it('a binding whose person holds no name and date-of-birth tag is not taken as bound (finding 3)', async () => {
    const id = await pendingCase('sub-ada', { reads: ADA, engine: { adult: 'adult' } });
    // A link to a person with no tags (what an interrupted write used to leave).
    const orphan = await index.createPerson(undefined, Date.now());
    await index.linkCase(id, orphan, Date.now());
    const r = await approve(id);
    expect(r).toEqual({ ok: false, error: 'one_person_check_refused:conflicting-records' });
    expect((await store.getCase(id))?.status).not.toBe('verified');
  });

  describe('reviewer reading format and plausibility (finding 4, 9)', () => {
    const now = Date.UTC(2026, 11, 14);
    const full = { name: 'A B', dob: '1990-01-02', docNumber: 'X1234567', issuingCountry: 'FRA' };
    it('needs name, date of birth, document number and issuing state', () => {
      expect(parseReviewerReading(undefined, now)).toEqual({ kind: 'absent' });
      expect(parseReviewerReading(null, now)).toEqual({ kind: 'absent' });
      expect(parseReviewerReading(full, now)).toEqual({ kind: 'reading', reading: full });
      expect(parseReviewerReading({ name: 'A B', dob: '1990-01-02' }, now)).toEqual({ kind: 'invalid' });
      expect(parseReviewerReading({ ...full, docNumber: undefined }, now)).toEqual({ kind: 'invalid' });
      expect(parseReviewerReading({ ...full, issuingCountry: 'FRANCE' }, now)).toEqual({ kind: 'invalid' });
      expect(parseReviewerReading({ ...full, docNumber: '---' }, now)).toEqual({ kind: 'invalid' });
      expect(parseReviewerReading({ ...full, name: 'x'.repeat(201) }, now)).toEqual({ kind: 'invalid' });
      expect(parseReviewerReading('A B', now)).toEqual({ kind: 'invalid' });
      expect(parseReviewerReading([full], now)).toEqual({ kind: 'invalid' });
      expect(parseReviewerReading({ ...full, nationalId: { country: 'FR', number: '1' } }, now)).toEqual({
        kind: 'reading',
        reading: { ...full, nationalId: { country: 'FR', number: '1' } },
      });
      expect(parseReviewerReading({ ...full, nationalId: { country: 'FR' } }, now)).toEqual({ kind: 'invalid' });
    });
    it('takes the date only as an exact, real, plausible YYYY-MM-DD', () => {
      for (const dob of ['1988-08-08Tanything', '1988-08-08 00:00', '880808', '1988-8-8', '08/08/1988', '1988-02-30', '1066-10-14', '2031-01-01', '']) {
        expect(parseReviewerReading({ ...full, dob }, now), dob).toEqual({ kind: 'invalid' });
      }
      expect(parseReviewerReading({ ...full, dob: '1907-01-01' }, now).kind).toBe('reading'); // 119 years
      expect(parseReviewerReading({ ...full, dob: '1905-01-01' }, now).kind).toBe('invalid'); // 121 years
    });
    it('the adult check itself never calls an implausible age adult (every reading source)', () => {
      expect(adultCheck({ documentDob: '1066-10-14' }, now).result).toBe('unknown');
      expect(adultCheck({ documentDob: '1905-01-01' }, now).result).toBe('unknown');
      expect(adultCheck({ documentDob: '1907-01-01' }, now).result).toBe('adult');
      expect(adultCheck({ documentDob: '1988-08-08' }, now).result).toBe('adult');
    });
    it('an analyzer reading with an implausible date is not a reading: the member re-verifies', async () => {
      const id = await pendingCase('sub-old', { reads: { ...ADA, dob: '1066-10-14' } });
      expect(await approve(id)).toEqual({ ok: false, error: 'document_unreadable_reverify_required' });
      expect(await persons()).toBe(0);
    });
  });

  describe('backfill of cases verified without a person (finding 6, 7)', () => {
    const apply = (expect: number, extra: Partial<Parameters<typeof backfillApply>[0]> = {}) =>
      backfillApply({
        pool,
        store,
        audit,
        gate,
        readDocument: readDocument(),
        declaredDob: declaredDobReaderOf({ store, getDek }),
        operator: 'admin-operator',
        adminSubs: ['admin-operator'],
        expect,
        ...extra,
      });

    it('dry run counts only; apply binds eligible latest verified cases through the same path, idempotently, with an audit row each', async () => {
      // Owner-like user: two older verified cases and a latest verified case, none linked.
      await pendingCase('sub-owner', { status: 'verified', engine: { adult: 'unknown' } });
      await new Promise((r) => setTimeout(r, 2));
      await pendingCase('sub-owner', { status: 'verified', engine: { adult: 'unknown' } });
      await new Promise((r) => setTimeout(r, 2));
      const verifiedAt = Date.now() - 5 * 864e5;
      const ownerLatest = await pendingCase('sub-owner', { status: 'verified', engine: { adult: 'unknown' }, reads: ADA, verifiedAt });
      // A verified case with no document (consent only): needs re-verification, not a backfill.
      await pendingCase('sub-nodoc', { status: 'verified', document: false });
      // A case the analyzer cannot read: the member verifies again.
      const unreadable = await pendingCase('sub-unreadable', { status: 'verified', engine: { adult: 'unknown' }, reads: { name: 'No Date' } });
      // A case the engine never ran on (hand-verified with a document but no engine record).
      const neverRan = await pendingCase('sub-never-ran', { status: 'verified', reads: BOB });
      // A case whose screening is not clear.
      const flagged = await pendingCase('sub-flagged', { status: 'verified', engine: { adult: 'adult', screening: 'review' }, reads: { ...BOB, name: 'Flagged Sample', docNumber: 'TT0000009' } });
      // An already-linked user.
      const linked = await pendingCase('sub-linked', { reads: { ...BOB, name: 'Linked Sample', docNumber: 'TT0000008' } });
      expect((await approve(linked)).ok).toBe(true);

      const dry = await backfillDryRun(pool);
      expect(dry).toEqual({
        verified: 8,
        superseded: 2,
        linked: 1,
        expired: 0,
        no_document: 1,
        candidates: 4,
        candidates_adult: { adult: 1, minor: 0, unknown: 2, none: 1 },
        candidates_eligible: 2,
        candidates_self_approved: 0,
      });
      // The dry run wrote nothing.
      expect(await persons()).toBe(1);
      expect(JSON.stringify(dry)).not.toMatch(/case_|sub-/);

      await expect(apply(5)).rejects.toThrow(/candidate count/);
      const before = JSON.stringify((await pool.query('SELECT * FROM kyc_cases ORDER BY case_id')).rows);
      const adultBefore = JSON.stringify((await pool.query('SELECT * FROM kyc_adult_checks ORDER BY case_id')).rows);
      const out = await apply(4);
      expect(out.result).toEqual({
        bound: { 'new-person': 1 },
        refused: { needs_reverification: 1, engine_never_ran: 1, screening_not_clear: 1 },
      });
      expect((await gate.caseBinding(ownerLatest))?.status).toBe('live');
      expect((await memberGate('sub-owner')).ok).toBe(true);
      // No case row changed at all: not a decision, not verifiedAt, not expiresAt.
      expect(JSON.stringify((await pool.query('SELECT * FROM kyc_cases ORDER BY case_id')).rows)).toBe(before);
      expect((await store.getCase(ownerLatest))!.verifiedAt).toBe(verifiedAt);
      // Only the bound case got an adult row; the refused ones are exactly as they were.
      expect(await store.getAdultCheck(ownerLatest)).toBe('adult');
      for (const id of [unreadable, neverRan, flagged]) {
        expect(await gate.caseBinding(id)).toBeNull();
        expect(await auditRows(id, 'case.person.backfill')).toEqual([]);
      }
      expect(await store.getAdultCheck(neverRan)).toBeNull();
      expect(JSON.parse(adultBefore).length).toBe((await count('kyc_adult_checks')));
      // One audit row for the one bind, in the operator's name, with the reading source.
      const row = (await auditRows(ownerLatest, 'case.person.backfill'))[0]!;
      expect(row.actor).toBe('admin-operator');
      expect(row.detail).toEqual({ person: 'new-person', readingSource: 'analyzer' });
      expect((await audit.verifyChain()).ok).toBe(true);

      // Re-run: the owner is now linked; the other three remain candidates and stay refused.
      const again = await backfillDryRun(pool);
      expect(again.linked).toBe(2);
      expect(again.candidates).toBe(3);
      const out2 = await apply(3);
      expect(out2.result).toEqual({ bound: {}, refused: { needs_reverification: 1, engine_never_ran: 1, screening_not_clear: 1 } });
      expect(await persons()).toBe(2);
      expect((await auditRows(ownerLatest, 'case.person.backfill')).length).toBe(1);
    });

    it('an analyzer reading under 18 is reported and changes nothing: no minor row, no decision (finding 7a)', async () => {
      const id = await pendingCase('sub-misread', { status: 'verified', engine: { adult: 'unknown' }, reads: MINOR });
      const before = JSON.stringify((await pool.query('SELECT * FROM kyc_cases')).rows);
      const out = await apply(1);
      expect(out.result).toEqual({ bound: {}, refused: { analyzer_read_minor: 1 } });
      expect(await store.getAdultCheck(id)).toBe('unknown'); // exactly what the engine left
      expect(JSON.stringify((await pool.query('SELECT * FROM kyc_cases')).rows)).toBe(before);
      expect((await store.getCase(id))!.status).toBe('verified');
      expect(await persons()).toBe(0);
      // A hand approval is not blocked by anything the backfill wrote.
      analyzerReads.set(id, { authentic: true, extracted: ADA });
      expect((await approve(id)).ok).toBe(true);
    });

    it('status, tombstone, expiry and latest are read again per case at apply time (finding 7c)', async () => {
      const mk = (sub: string, n: number) =>
        pendingCase(sub, { status: 'verified', engine: { adult: 'adult' }, reads: { name: `Sample ${sub}`, dob: '1980-02-0' + n, docNumber: 'TT000010' + n, issuingCountry: 'FRA' } });
      const rejected = await mk('sub-r', 1);
      const expiring = await mk('sub-e', 2);
      const superseded = await mk('sub-s', 3);
      const fine = await mk('sub-f', 4);
      const t0 = Date.now();
      // The survey sees four candidates. Each change lands after the survey, before that case's bind.
      let surveyed = false;
      const racing = {
        query: async (text: string, params?: unknown[]) => {
          const r = await pool.query(text, params as never);
          if (!surveyed && /FROM kyc_adult_checks/.test(text)) {
            surveyed = true; // the last read of the survey
            await store.setDecision(rejected, { decision: 'rejected' });
            await pool.query('UPDATE kyc_cases SET expires_at = $2 WHERE case_id = $1', [expiring, t0 - 1]);
            await new Promise((res) => setTimeout(res, 3));
            await pendingCase('sub-s'); // a newer case for the same user
          }
          return r;
        },
      };
      const out = await apply(4, { pool: racing as never, now: t0 });
      expect(out.result).toEqual({
        bound: { 'new-person': 1 },
        refused: { case_not_verified: 1, case_expired_reverify_required: 1, case_superseded: 1 },
      });
      expect((await gate.caseBinding(fine))?.status).toBe('live');
      for (const id of [rejected, expiring, superseded]) expect(await gate.caseBinding(id)).toBeNull();
      expect(await persons()).toBe(1);
    });

    it('bindVerifiedCaseToPerson refuses a tombstoned or unknown case and needs the gate', async () => {
      const op = onePerson();
      expect(await bindVerifiedCaseToPerson(store, audit, { actor: 'op', caseId: 'case_missing', onePerson: op })).toEqual({ ok: false, error: 'case_not_found' });
      const id = await pendingCase('sub-t', { status: 'verified', engine: { adult: 'adult' }, reads: ADA });
      await store.setLegalHold(id, true);
      await store.deleteCase(id); // tombstoned under the hold
      expect(await bindVerifiedCaseToPerson(store, audit, { actor: 'op', caseId: id, onePerson: op })).toEqual({ ok: false, error: 'case_tombstoned' });
      expect(await bindVerifiedCaseToPerson(store, audit, { actor: 'op', caseId: id, onePerson: { required: true } })).toEqual({ ok: false, error: 'one_person_gate_unavailable' });
      expect(await persons()).toBe(0);
    });

    it('--expect and --operator are strict: empty, signed, exponent or fractional values are usage errors (finding 7d)', () => {
      expect(parseArgs([])).toEqual({ apply: false });
      expect(parseArgs(['--apply', '--expect=3', '--operator=admin-1'])).toEqual({ apply: true, expect: 3, operator: 'admin-1' });
      expect(parseArgs(['--apply', '--expect=0', '--operator=admin-1'])).toEqual({ apply: true, expect: 0, operator: 'admin-1' });
      for (const bad of ['--expect=', '--expect=1e1', '--expect=-1', '--expect=+1', '--expect=1.0', '--expect= 1', '--expect=0x10', '--expect=abc', '--expect=99999999999999999999']) {
        expect(() => parseArgs(['--apply', bad, '--operator=admin-1']), bad).toThrow(BackfillUsageError);
      }
      expect(() => parseArgs(['--apply', '--operator=admin-1'])).toThrow(BackfillUsageError);
      expect(() => parseArgs(['--apply', '--expect=1'])).toThrow(BackfillUsageError);
      expect(() => parseArgs(['--apply', '--expect=1', '--operator='])).toThrow(BackfillUsageError);
      expect(() => parseArgs(['--aply'])).toThrow(BackfillUsageError);
    });

    it('key material is zeroed on every exit, also when the run throws (finding 7e)', async () => {
      await pendingCase('sub-k', { status: 'verified', engine: { adult: 'adult' }, reads: ADA });
      const deks: Buffer[] = [];
      const base = {
        pool,
        store,
        audit,
        gate,
        unwrapDek: (w: string, m: Buffer) => {
          const d = unwrapDek(w, m);
          deks.push(d);
          return d;
        },
        openBytes,
        analyzer,
        operator: 'admin-operator',
        adminSubs: ['admin-operator'],
      };
      // Throws before any case is read (the expected count is wrong).
      const m1 = Buffer.from(master);
      await expect(runApply({ ...base, master: m1, expect: 7 })).rejects.toThrow(/candidate count/);
      expect(m1.every((b) => b === 0)).toBe(true);
      // Throws from inside a bind (the transaction fails).
      const m2 = Buffer.from(master);
      const failingStore = Object.create(store) as KycCaseStore;
      failingStore.withCaseLock = async () => {
        throw new Error('database down');
      };
      const out = await runApply({ ...base, store: failingStore, master: m2, expect: 1 });
      expect(out.result).toEqual({ bound: {}, refused: { error: 1 } });
      expect(m2.every((b) => b === 0)).toBe(true);
      expect(deks.length).toBeGreaterThan(0);
      expect(deks.every((d) => d.every((b) => b === 0))).toBe(true);
      expect(await persons()).toBe(0);
      // The normal exit zeroes it too, after binding.
      const m3 = Buffer.from(master);
      const ok = await runApply({ ...base, master: m3, expect: 1 });
      expect(ok.result).toEqual({ bound: { 'new-person': 1 }, refused: {} });
      expect(m3.every((b) => b === 0)).toBe(true);
      expect(deks.every((d) => d.every((b) => b === 0))).toBe(true);
    });
  });
});
