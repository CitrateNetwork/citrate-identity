import { beforeEach, describe, expect, it } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, openBytes, sealBytes, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import { adjudicateCase, type AdjudicationOnePerson } from '../src/admin-kyc-actions.js';
import { DedupGate, DedupIndex, type DedupKeySource } from '../src/kyc-dedup.js';
import { declaredDobReaderOf, declaredIdentityReaderOf, documentReaderOf } from '../src/kyc-person-link.js';
import { loadSanctionsList } from '../src/kyc-screening.js';
import { VerificationEngine, type DocumentAnalyzer } from '../src/kyc-engine.js';

/**
 * Hand approval under KYC_POLICY=lenient: a document the analyzer cannot read no longer refuses
 * the approval. The member's own entered name and date of birth are bound instead (reading source
 * `self_attested`, assurance `self_attested_document`). Strict is unchanged. Synthetic identities.
 */
const KEY = randomBytes(32);
const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };
/** A driver's license: authentic, no MRZ, nothing read. */
const dl: DocumentAnalyzer = { async analyze() { return { authentic: true }; } };

describe('adjudicateCase, KYC_POLICY=lenient', () => {
  const master = randomBytes(32);
  let store: KycCaseStore;
  let audit: KycAuditLog;
  let index: DedupIndex;
  let gate: DedupGate;
  const getDek = async (id: string) => {
    const c = await store.getCase(id);
    return c ? unwrapDek(c.wrappedDek, master) : null;
  };
  const onePerson = (policy: 'strict' | 'lenient'): AdjudicationOnePerson => ({
    gate,
    required: true,
    readDocument: documentReaderOf({ store, getDek, analyzer: dl, openBytes }),
    declaredDob: declaredDobReaderOf({ store, getDek }),
    policy,
    declaredIdentity: declaredIdentityReaderOf({ store, getDek }),
  });
  const decide = (caseId: string, policy: 'strict' | 'lenient', decision: 'verified' | 'rejected' = 'verified') =>
    adjudicateCase(store, audit, { actor: 'admin-1', caseId, decision, reason: 'manual review', webhookSecret: 'wh', onePerson: onePerson(policy) });

  beforeEach(async () => {
    const pool = new (newDb().adapters.createPg().Pool)();
    store = new KycCaseStore(pool);
    audit = new KycAuditLog(pool);
    index = new DedupIndex(pool);
    await store.ensureSchema();
    await audit.ensureSchema();
    await index.ensureSchema();
    gate = new DedupGate({ index, keySource });
  });

  /** A case the strict engine sent to review: face match passed, the document read nothing. */
  async function reviewCase(declared: { name?: string; dob?: string }) {
    const dek = newDek();
    const c = await store.createCase(`sub-${randomBytes(4).toString('hex')}`, wrapDek(dek, master));
    await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ nationality: 'United Kingdom', ...declared }), dek));
    await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from('ID'), dek) });
    await store.addEvidence({ caseId: c.caseId, kind: 'liveness', tier: 2, ciphertext: sealBytes(Buffer.from('FACE'), dek), destroyAfter: Date.now() + 864e5 });
    const res = await new VerificationEngine({
      store,
      getDek,
      screener: loadSanctionsList([], 'test'),
      webhookSecret: 'wh',
      liveness: { async analyze() { return { pass: true, confidence: 0.9 }; } },
      document: dl,
      dedup: gate,
    }).runCase(c.caseId);
    expect(res?.decision).toBe('needs-review');
    return c.caseId;
  }

  it('RED (owner report): strict refuses the approval of an unreadable document', async () => {
    const id = await reviewCase({ name: 'Testa Person', dob: '1990-02-03' });
    expect(await decide(id, 'strict')).toEqual({ ok: false, error: 'document_unreadable_reverify_required' });
    expect((await store.getCase(id))?.status).toBe('pending');
  });

  it('lenient approves it on the member\'s own entry and records self_attested_document', async () => {
    const id = await reviewCase({ name: 'Testa Person', dob: '1990-02-03' });
    const r = await decide(id, 'lenient');
    expect(r.ok).toBe(true);
    expect((await store.getCase(id))?.status).toBe('verified');
    expect(await store.getAdultCheck(id)).toBe('adult');
    expect(await index.personForCase(id)).toMatch(/^p_/);
    expect(await store.getAssurance(id)).toMatchObject({ policy: 'lenient', assurance: 'self_attested_document' });
    const row = (await audit.list({ caseId: id })).find((x) => x.action === 'case.adjudicate');
    expect(row?.detail).toMatchObject({ decision: 'verified', readingSource: 'self_attested', policy: 'lenient', assurance: 'self_attested_document' });
    expect(JSON.stringify(row)).not.toContain('Testa');
  });

  it('lenient still refuses an entered date of birth under 18', async () => {
    const id = await reviewCase({ name: 'Young Person', dob: `${new Date().getUTCFullYear() - 15}-01-01` });
    const r = await decide(id, 'lenient');
    expect(r.ok).toBe(false);
    expect((await store.getCase(id))?.status).toBe('pending');
  });

  it('lenient refuses when the member entered no name (nothing to bind)', async () => {
    const id = await reviewCase({ dob: '1990-02-03' });
    expect(await decide(id, 'lenient')).toEqual({ ok: false, error: 'adult_check_not_passed' });
  });

  it('lenient still lets an admin reject', async () => {
    const id = await reviewCase({ name: 'Testa Person', dob: '1990-02-03' });
    const r = await decide(id, 'lenient', 'rejected');
    expect(r.ok).toBe(true);
    expect((await store.getCase(id))?.status).toBe('rejected');
    expect(await store.getAssurance(id)).toMatchObject({ assurance: 'none' });
  });
});
