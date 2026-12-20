import { describe, expect, it, beforeEach } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, sealBytes, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import { loadSanctionsList, type SanctionsEntry } from '../src/kyc-screening.js';
import { VerificationEngine, type DocumentAnalyzer, type DocumentResult, type LivenessAnalyzer, type LivenessResult } from '../src/kyc-engine.js';
import { DedupGate, DedupIndex, type DedupKeySource } from '../src/kyc-dedup.js';
import type { KycPolicy } from '../src/kyc-policy.js';

/**
 * KYC_POLICY=lenient in the engine: a case verifies with no admin step unless a major red flag
 * is present; an unreadable document falls back to the member's own entry (assurance
 * `self_attested_document`); a face match that could not run holds the case unless the
 * sub-switch is on. Every recorded decision writes a `case.auto_decision` audit row.
 * Synthetic identities only.
 */
const LENIENT: KycPolicy = { name: 'lenient', allowNoFaceMatch: false };
const LENIENT_NO_FM: KycPolicy = { name: 'lenient', allowNoFaceMatch: true };
const SANCTIONS: SanctionsEntry[] = [{ name: 'Vladimir Ivanov', type: 'individual', programs: ['UKRAINE'], source: 'OFAC-SDN' }];
const KEY = randomBytes(32);
const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };

const live = (r: Partial<LivenessResult>): LivenessAnalyzer => ({
  async analyze() {
    return { pass: true, confidence: 0.9, compared: true, matchScore: 0.8, padScore: 0.4, ...r };
  },
});
const doc = (r: Partial<DocumentResult>): DocumentAnalyzer => ({
  async analyze() {
    return {
      authentic: true,
      signals: { mrzValid: false, expired: false, tamper: false, portraitPresent: true },
      ...r,
    };
  },
});
/** A driver's license: no MRZ, portrait found, nothing read. What prod saw for the owner's case. */
const DRIVERS_LICENSE = doc({ reason: 'no MRZ (non-passport ID)' });
const FACE_PASS = live({});

describe('VerificationEngine, KYC_POLICY=lenient', () => {
  let store: KycCaseStore;
  let audit: KycAuditLog;
  let index: DedupIndex;
  const master = randomBytes(32);

  beforeEach(async () => {
    const pg = newDb().adapters.createPg();
    const pool = new pg.Pool();
    store = new KycCaseStore(pool);
    await store.ensureSchema();
    audit = new KycAuditLog(pool);
    await audit.ensureSchema();
    index = new DedupIndex(pool);
    await index.ensureSchema();
  });

  async function captured(declared: { name?: string; dob?: string; nationality?: string }, opts: { face?: boolean; document?: boolean } = {}) {
    const dek = newDek();
    const c = await store.createCase(`sub-${randomBytes(4).toString('hex')}`, wrapDek(dek, master));
    await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ nationality: 'United Kingdom', ...declared }), dek));
    if (opts.document !== false) {
      await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from('ID'), dek) });
    }
    if (opts.face !== false) {
      await store.addEvidence({ caseId: c.caseId, kind: 'liveness', tier: 2, ciphertext: sealBytes(Buffer.from('FACE'), dek), destroyAfter: Date.now() + 864e5 });
    }
    return c.caseId;
  }

  function engine(o: { policy?: KycPolicy; liveness?: LivenessAnalyzer; document?: DocumentAnalyzer; gate?: boolean }) {
    return new VerificationEngine({
      store,
      getDek: async (id) => { const c = await store.getCase(id); return c ? unwrapDek(c.wrappedDek, master) : null; },
      screener: loadSanctionsList(SANCTIONS, 'test'),
      webhookSecret: 'wh',
      liveness: o.liveness,
      document: o.document,
      policy: o.policy,
      audit,
      ...(o.gate === false ? {} : { dedup: new DedupGate({ index, keySource }) }),
    });
  }

  const ADULT = { name: 'Testa Person', dob: '1990-02-03' };

  async function autoRow(caseId: string) {
    const rows = await audit.list({ caseId });
    return rows.find((r) => r.action === 'case.auto_decision');
  }

  it('RED (owner report): strict holds a clear driver\'s license with a passing face match', async () => {
    const id = await captured(ADULT);
    const res = (await engine({ liveness: FACE_PASS, document: DRIVERS_LICENSE }).runCase(id))!;
    expect(res.decision).toBe('needs-review');
    expect(res.policy).toBe('strict');
    expect(res.reasons).toContain('adult check not passed');
    const row = await autoRow(id);
    expect(row?.detail).toMatchObject({ policy: 'strict', decision: 'needs-review', assurance: 'none' });
  });

  it('lenient verifies the same case on the member\'s own entry, recorded as self_attested_document', async () => {
    const id = await captured(ADULT);
    const res = (await engine({ policy: LENIENT, liveness: FACE_PASS, document: DRIVERS_LICENSE }).runCase(id))!;
    expect(res.decision).toBe('verified');
    expect(res.assurance).toBe('self_attested_document');
    expect(res.holds).toEqual([]);
    expect(res.adult).toBe('adult');
    expect(res.dedup?.outcome).toBe('new-person');
    expect((await store.getCase(id))?.status).toBe('verified');
    expect(await store.getAdultCheck(id)).toBe('adult');
    expect(await store.getAssurance(id)).toMatchObject({ policy: 'lenient', assurance: 'self_attested_document' });
    const row = await autoRow(id);
    expect(row?.actor).toBe('system');
    expect(row?.detail).toMatchObject({
      policy: 'lenient',
      decision: 'verified',
      assurance: 'self_attested_document',
      faceMatch: 'pass',
      screening: 'clear',
      holds: [],
      person: 'new-person',
    });
    expect((row?.detail as { flags: Record<string, unknown> }).flags).toMatchObject({ face: 'pass', readingSource: 'self_attested', mrzValid: false });
    // PII-free: neither the name nor the date of birth is in the audit row.
    expect(JSON.stringify(row)).not.toContain('Testa');
    expect(JSON.stringify(row)).not.toContain('1990-02-03');
    // The face capture is destroyed after the decision, as always.
    expect((await store.listEvidence(id)).find((e) => e.kind === 'liveness')?.ciphertext).toBeUndefined();
  });

  it('a valid MRZ reading is used as the document reading (standard assurance)', async () => {
    const id = await captured(ADULT);
    const passport = doc({
      signals: { mrzValid: true, expired: false, tamper: false, portraitPresent: true },
      extracted: { name: 'TESTA PERSON', dob: '900203', docNumber: 'X1234567', issuingCountry: 'GBR' },
    });
    const res = (await engine({ policy: LENIENT, liveness: FACE_PASS, document: passport }).runCase(id))!;
    expect(res.decision).toBe('verified');
    expect(res.assurance).toBe('standard');
  });

  it('the document analyzer being unavailable does not hold the case (self-attested)', async () => {
    const id = await captured(ADULT);
    const down = doc({ authentic: false, signals: { unavailable: true, mrzValid: false, expired: false, tamper: false, portraitPresent: false } });
    const res = (await engine({ policy: LENIENT, liveness: FACE_PASS, document: down }).runCase(id))!;
    expect(res.decision).toBe('verified');
    expect(res.assurance).toBe('self_attested_document');
  });

  const held = (name: string, declared: object, l: LivenessAnalyzer, d: DocumentAnalyzer, hold: string, policy = LENIENT) => {
    it(`holds for review: ${name}`, async () => {
      const id = await captured(declared as { name: string; dob: string });
      const res = (await engine({ policy, liveness: l, document: d }).runCase(id))!;
      expect(res.decision).toBe('needs-review');
      expect(res.holds).toContain(hold);
      expect((await store.getCase(id))?.status).toBe('pending');
      expect((await autoRow(id))?.detail).toMatchObject({ policy: 'lenient', decision: 'needs-review', assurance: 'none' });
      expect(await index.personForCase(id)).toBeFalsy();
    });
  };
  held('a real face comparison below threshold', ADULT, live({ pass: false, matchScore: 0.05, reason: 'selfie does not match the ID portrait' }), DRIVERS_LICENSE, 'face_mismatch');
  held('a presentation attack reported by the service', ADULT, live({ pass: false, spoof: true, reason: 'presentation-attack suspected' }), DRIVERS_LICENSE, 'spoof_detected');
  held('a face match that could not run (switch off)', ADULT, live({ pass: false, unavailable: true, compared: undefined }), DRIVERS_LICENSE, 'face_match_not_run');
  held('no face found to compare (switch off)', ADULT, live({ pass: false, compared: false, matchScore: undefined }), DRIVERS_LICENSE, 'face_match_not_run');
  held('a sanctions hit', { name: 'Vladimir Ivanov', dob: '1970-01-01' }, FACE_PASS, DRIVERS_LICENSE, 'screening_hit');
  held('an embargoed nationality (screening review)', { ...ADULT, nationality: 'Iran' }, FACE_PASS, DRIVERS_LICENSE, 'screening_review');
  held('an entered date of birth under 18', { name: 'Young Person', dob: `${new Date().getUTCFullYear() - 15}-01-01` }, FACE_PASS, DRIVERS_LICENSE, 'under_18');
  held(
    'a document date of birth under 18 (valid MRZ)',
    ADULT,
    FACE_PASS,
    doc({
      signals: { mrzValid: true, expired: false, tamper: false, portraitPresent: true },
      extracted: { name: 'YOUNG PERSON', dob: `${new Date().getUTCFullYear() - 15}-01-01` },
    }),
    'under_18',
  );
  held('an expired document (valid MRZ)', ADULT, FACE_PASS, doc({ authentic: false, signals: { mrzValid: true, expired: true, tamper: false, portraitPresent: true } }), 'document_expired');
  held('a tamper signal', ADULT, FACE_PASS, doc({ authentic: false, signals: { mrzValid: false, expired: false, tamper: true, portraitPresent: true } }), 'document_tamper');
  held('no entered name with an unreadable document', { dob: '1990-02-03' }, FACE_PASS, DRIVERS_LICENSE, 'declared_name_missing');

  it('KYC_LENIENT_ALLOW_NO_FACEMATCH=on: an unavailable face match verifies when all else passes, recorded as no_face_match', async () => {
    const id = await captured(ADULT);
    const res = (await engine({ policy: LENIENT_NO_FM, liveness: live({ pass: false, unavailable: true }), document: DRIVERS_LICENSE }).runCase(id))!;
    expect(res.decision).toBe('verified');
    expect(res.assurance).toBe('no_face_match+self_attested_document');
    expect((await autoRow(id))?.detail).toMatchObject({ faceMatch: 'unavailable', assurance: 'no_face_match+self_attested_document' });
  });

  it('the sub-switch never admits a real failed comparison', async () => {
    const id = await captured(ADULT);
    const res = (await engine({ policy: LENIENT_NO_FM, liveness: live({ pass: false, matchScore: 0.02 }), document: DRIVERS_LICENSE }).runCase(id))!;
    expect(res.decision).toBe('needs-review');
    expect(res.holds).toContain('face_mismatch');
  });

  it('no face capture at all holds the case even with the sub-switch on', async () => {
    const id = await captured(ADULT, { face: false });
    const res = (await engine({ policy: LENIENT_NO_FM, liveness: FACE_PASS, document: DRIVERS_LICENSE }).runCase(id))!;
    expect(res.decision).toBe('needs-review');
    expect(res.holds).toContain('no_face_capture');
  });

  it('a duplicate identity (same name and date of birth already verified) holds the second case', async () => {
    const first = (await engine({ policy: LENIENT, liveness: FACE_PASS, document: DRIVERS_LICENSE }).runCase(await captured(ADULT)))!;
    expect(first.decision).toBe('verified');
    const secondId = await captured(ADULT);
    const second = (await engine({ policy: LENIENT, liveness: FACE_PASS, document: DRIVERS_LICENSE }).runCase(secondId))!;
    expect(second.decision).toBe('needs-review');
    expect(second.holds).toContain('duplicate_identity');
    expect((await autoRow(secondId))?.detail).toMatchObject({ person: 'refused', personReason: 'duplicate-person' });
  });

  it('the bounded tier-3 auto-reject still applies under lenient when enabled', async () => {
    const id = await captured({ name: 'Sergei Volkov', dob: '1975-03-12' });
    const e = new VerificationEngine({
      store,
      getDek: async (cid) => { const c = await store.getCase(cid); return c ? unwrapDek(c.wrappedDek, master) : null; },
      screener: loadSanctionsList([{ name: 'Sergei Volkov', dob: '1975-03-12', type: 'individual', programs: ['UKRAINE'], source: 'OFAC-SDN' }], 'test'),
      webhookSecret: 'wh',
      liveness: FACE_PASS,
      document: DRIVERS_LICENSE,
      policy: LENIENT,
      autoRejectEnabled: true,
      audit,
    });
    const res = (await e.runCase(id))!;
    expect(res.decision).toBe('rejected');
  });
});
