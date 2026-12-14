import { describe, expect, it, beforeEach } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import { adultCheck, ageOn, resolveBirthDate, ADULT_AGE, ADULT_CHECK_MARGIN_MS } from '../src/kyc-adult.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { adjudicateCase } from '../src/admin-kyc-actions.js';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { newDek, sealBytes, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import { loadSanctionsList } from '../src/kyc-screening.js';
import { VerificationEngine, type DocumentAnalyzer, type LivenessAnalyzer } from '../src/kyc-engine.js';

/**
 * TOK1B X-1: only adults may be members (paper D.9; ADR-2026-11-30-one-person-one-sbt 1.3).
 * Synthetic dates only. "now" is pinned so the tests do not age.
 */
const NOW = Date.UTC(2026, 10, 30, 12, 0, 0); // 2026-11-30

describe('birth date resolution', () => {
  it('ISO full dates resolve as written', () => {
    expect(resolveBirthDate('2008-11-30', NOW)).toEqual({ y: 2008, m: 11, d: 30 });
  });

  it('MRZ YYMMDD takes the latest century that is not in the future', () => {
    expect(resolveBirthDate('081130', NOW)).toEqual({ y: 2008, m: 11, d: 30 });
    expect(resolveBirthDate('261201', NOW)).toEqual({ y: 1926, m: 12, d: 1 }); // 2026-12-01 is in the future
    expect(resolveBirthDate('261130', NOW)).toEqual({ y: 2026, m: 11, d: 30 }); // today: a newborn, not 100
    expect(resolveBirthDate('750312', NOW)).toEqual({ y: 1975, m: 3, d: 12 });
  });

  it('refuses ambiguous or invalid input', () => {
    for (const s of ['', '1990', '30/11/2008', '081330', '2008-02-30', '2030-01-01', undefined]) {
      expect(resolveBirthDate(s, NOW)).toBeNull();
    }
  });
});

describe('age', () => {
  it('turns 18 on the birthday, not the day before', () => {
    expect(ageOn({ y: 2008, m: 11, d: 30 }, NOW)).toBe(18);
    expect(ageOn({ y: 2008, m: 12, d: 1 }, NOW)).toBe(17);
  });

  it('a 29 February birthday counts from 1 March in a common year', () => {
    expect(ageOn({ y: 2008, m: 2, d: 29 }, Date.UTC(2026, 1, 28))).toBe(17);
    expect(ageOn({ y: 2008, m: 2, d: 29 }, Date.UTC(2026, 2, 1))).toBe(18);
  });
});

describe('adultCheck', () => {
  it('adult from the document', () => {
    expect(adultCheck({ documentDob: '1990-01-01' }, NOW)).toEqual({ result: 'adult', basis: 'document' });
    // Exactly 18 today in UTC, but still 17 in the westernmost zone until 12:00 UTC.
    const noonUtc = Date.UTC(2026, 10, 30, 12, 0, 1);
    expect(adultCheck({ documentDob: '081130' }, noonUtc).result).toBe('adult');
    expect(adultCheck({ documentDob: '081130' }, Date.UTC(2026, 10, 30, 6)).result).toBe('minor');
    expect(ADULT_CHECK_MARGIN_MS).toBe(12 * 3600_000);
  });

  it('minor from the document', () => {
    expect(adultCheck({ documentDob: '2008-12-01' }, NOW).result).toBe('minor');
    expect(adultCheck({ documentDob: '101010' }, NOW).result).toBe('minor');
  });

  it('no readable document date of birth: unknown (never adult)', () => {
    expect(adultCheck({}, NOW).result).toBe('unknown');
    expect(adultCheck({ documentDob: '1990' }, NOW).result).toBe('unknown');
  });

  it('a self-declared date never makes a case adult, but a declared minor is held', () => {
    expect(adultCheck({ declaredDob: '1990-01-01' }, NOW).result).toBe('unknown');
    expect(adultCheck({ documentDob: '1990-01-01', declaredDob: '2010-01-01' }, NOW).result).toBe('minor');
  });

  it('the threshold is 18', () => {
    expect(ADULT_AGE).toBe(18);
  });
});

describe('VerificationEngine adult check (TOK1B X-1)', () => {
  let store: KycCaseStore;
  const master = randomBytes(32);
  const passLiveness: LivenessAnalyzer = { async analyze() { return { pass: true, confidence: 0.99 }; } };
  const docWith = (dob?: string): DocumentAnalyzer => ({
    async analyze() { return { authentic: true, extracted: dob === undefined ? undefined : { dob } }; },
  });

  beforeEach(async () => {
    store = new KycCaseStore(new (newDb().adapters.createPg().Pool)());
    await store.ensureSchema();
  });

  async function captured(declaredDob = '1990-01-01') {
    const dek = newDek();
    const c = await store.createCase('sub-x1', wrapDek(dek, master));
    await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name: 'Testa Adulta', dob: declaredDob, nationality: 'FR' }), dek));
    await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from('DOC'), dek) });
    await store.addEvidence({ caseId: c.caseId, kind: 'liveness', tier: 2, ciphertext: sealBytes(Buffer.from('FACE'), dek), destroyAfter: NOW + 864e5 });
    return c.caseId;
  }
  const engine = (document: DocumentAnalyzer) =>
    new VerificationEngine({
      store,
      getDek: async (id) => { const c = await store.getCase(id); return c ? unwrapDek(c.wrappedDek, master) : null; },
      screener: loadSanctionsList([], 'test'),
      webhookSecret: 'wh',
      liveness: passLiveness,
      document,
    });

  it('RED X-1: a minor by the document is never verified', async () => {
    const res = (await engine(docWith('2009-06-01')).runCase(await captured(), NOW))!;
    expect(res.decision).toBe('needs-review');
    expect(res.adult).toBe('minor');
    // Generic reason (reasons reach server logs); the result itself is in `adult`.
    expect(res.reasons).toContain('adult check not passed');
    expect(res.reasons.join(' ')).not.toMatch(/under 18/);
  });

  it('RED X-1: no date of birth on the document is never verified', async () => {
    const res = (await engine(docWith(undefined)).runCase(await captured(), NOW))!;
    expect(res.decision).toBe('needs-review');
    expect(res.adult).toBe('unknown');
  });

  it('an adult by the document verifies', async () => {
    const res = (await engine(docWith('880808')).runCase(await captured(), NOW))!;
    expect(res.decision).toBe('verified');
    expect(res.adult).toBe('adult');
  });

  it('the result never carries the date itself', async () => {
    const res = (await engine(docWith('1988-08-08')).runCase(await captured(), NOW))!;
    expect(JSON.stringify({ adult: res.adult, reasons: res.reasons })).not.toContain('1988');
  });

  it('RED (TOK-REV-3 1): the adult result is stored with the decision (enum only)', async () => {
    const id = await captured();
    await engine(docWith('2009-06-01')).runCase(id, NOW);
    expect(await store.getAdultCheck(id)).toBe('minor');
    const id2 = await captured();
    await engine(docWith('1980-01-01')).runCase(id2, NOW);
    expect(await store.getAdultCheck(id2)).toBe('adult');
  });

  it('RED (TOK-REV-3 1): an admin cannot mark a stored minor verified', async () => {
    const audit = new KycAuditLog((store as unknown as { pool: never }).pool);
    await audit.ensureSchema();
    const id = await captured();
    await engine(docWith('2009-06-01')).runCase(id, NOW);
    const r = await adjudicateCase(store, audit, { actor: 'admin-1', caseId: id, decision: 'verified', reason: 'x', webhookSecret: 'wh', onePerson: { required: true } });
    expect(r).toEqual({ ok: false, error: 'adult_check_minor: re-run the engine after correcting the document reading' });
    const rej = await adjudicateCase(store, audit, { actor: 'admin-1', caseId: id, decision: 'rejected', reason: 'x', webhookSecret: 'wh', onePerson: { required: false } });
    expect(rej.ok).toBe(true);
  });

  it('RED (TOK-REV-3): the stored adult result goes with its case (erasure and retention purge)', async () => {
    const a = await captured();
    await engine(docWith('1980-01-01')).runCase(a, NOW);
    expect(await store.deleteCase(a)).toBe('deleted');
    expect(await store.getAdultCheck(a)).toBeNull();
    const b = await captured();
    await engine(docWith('1980-01-01')).runCase(b, NOW);
    expect(await store.getAdultCheck(b)).toBe('adult');
    await store.purgeExpiredCases(NOW + 400 * 864e5);
    expect(await store.getAdultCheck(b)).toBeNull();
    const held = await captured();
    await engine(docWith('1980-01-01')).runCase(held, NOW);
    await store.setLegalHold(held, true);
    expect(await store.deleteCase(held)).toBe('tombstoned');
    expect(await store.getAdultCheck(held)).toBeNull();
  });
});
