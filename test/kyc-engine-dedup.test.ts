import { describe, expect, it, beforeEach } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { newDek, sealBytes, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import { loadSanctionsList } from '../src/kyc-screening.js';
import { VerificationEngine, type DocumentAnalyzer, type LivenessAnalyzer } from '../src/kyc-engine.js';
import { DedupGate, DedupIndex, type DedupKeySource } from '../src/kyc-dedup.js';
import { linkCaseToPerson } from '../src/kyc-person-link.js';

/**
 * TOK1B I1-2 (2/2): the engine verifies a case only when the one-person gate admits it.
 * Synthetic identities only. The document analyzer is injected (as in kyc-engine.test.ts),
 * so "what the document says" is controlled per case.
 */
const KEY = randomBytes(32);
const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };
const passLiveness: LivenessAnalyzer = { async analyze() { return { pass: true, confidence: 0.99 }; } };

type Extracted = NonNullable<Awaited<ReturnType<DocumentAnalyzer['analyze']>>['extracted']>;

describe('VerificationEngine + one-person gate (TOK1B I1-2)', () => {
  let store: KycCaseStore;
  let index: DedupIndex;
  const master = randomBytes(32);
  /** Document attributes per case id, as the analyzer would read them. */
  const docs = new Map<string, Extracted | undefined>();
  const docAnalyzer: DocumentAnalyzer = {
    async analyze({ docImage }) {
      return { authentic: true, extracted: docs.get(docImage.toString('utf8')) };
    },
  };

  beforeEach(async () => {
    const pg = newDb().adapters.createPg();
    const pool = new pg.Pool();
    store = new KycCaseStore(pool);
    await store.ensureSchema();
    index = new DedupIndex(pool);
    await index.ensureSchema();
    docs.clear();
  });

  async function captured(declared: { name: string; dob: string }, onDocument: Extracted | undefined) {
    const dek = newDek();
    const c = await store.createCase(`sub-${randomBytes(4).toString('hex')}`, wrapDek(dek, master));
    await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ ...declared, nationality: 'FR' }), dek));
    // The "image" bytes carry the case id so the injected analyzer can return per-case attributes.
    await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from(c.caseId), dek) });
    await store.addEvidence({ caseId: c.caseId, kind: 'liveness', tier: 2, ciphertext: sealBytes(Buffer.from('FACE'), dek), destroyAfter: Date.now() + 864e5 });
    docs.set(c.caseId, onDocument);
    return c.caseId;
  }

  /** A fresh liveness capture on an existing case (a re-run after the first run destroyed it). */
  async function recapture(caseId: string) {
    const c = (await store.getCase(caseId))!;
    const dek = unwrapDek(c.wrappedDek, master);
    await store.addEvidence({ caseId, kind: 'liveness', tier: 2, ciphertext: sealBytes(Buffer.from('FACE2'), dek), destroyAfter: Date.now() + 864e5 });
  }

  function engine(withGate: boolean | DedupGate = true) {
    return new VerificationEngine({
      store,
      getDek: async (id) => { const c = await store.getCase(id); return c ? unwrapDek(c.wrappedDek, master) : null; },
      screener: loadSanctionsList([], 'test'),
      webhookSecret: 'wh',
      liveness: passLiveness,
      document: docAnalyzer,
      dedup: withGate instanceof DedupGate ? withGate : withGate ? new DedupGate({ index, keySource }) : undefined,
    });
  }

  const PERSON = { name: 'Testa Personne', dob: '1988-08-08' };
  const PASSPORT: Extracted = { name: 'PERSONNE TESTA', dob: '880808', docNumber: 'TT0000001', issuingCountry: 'FRA' };
  const ID_CARD: Extracted = { name: 'Testa Personne', dob: '1988-08-08', nationalId: { country: 'FR', number: '8808080001' } };

  it('first case verifies and binds the person to the case', async () => {
    const id = await captured(PERSON, PASSPORT);
    const res = (await engine().runCase(id))!;
    expect(res.decision).toBe('verified');
    expect(res.dedup).toEqual({ outcome: 'new-person', reason: undefined });
    expect(await index.personForCase(id)).toMatch(/^p_/);
  });

  it('RED I1-2 (engine): the same person passing twice is not verified the second time', async () => {
    const first = (await engine().runCase(await captured(PERSON, PASSPORT)))!;
    expect(first.decision).toBe('verified');
    const secondId = await captured(PERSON, ID_CARD); // other document, same person
    const second = (await engine().runCase(secondId))!;
    expect(second.decision).not.toBe('verified');
    expect(second.decision).toBe('needs-review');
    expect(second.dedup?.reason).toBe('duplicate-person');
    // The reason line is generic (it reaches server logs); the specific outcome is in `dedup`.
    expect(second.reasons).toContain('one-person check refused');
    expect(second.reasons.join(' ')).not.toMatch(/duplicate-person|person-revoked/);
    expect(await index.personForCase(secondId)).toBeNull();
    expect((await store.getCase(secondId))?.status).not.toBe('verified');
  });

  it('RED I1-2 (engine): a renewal with a new secret is not verified', async () => {
    await engine().runCase(await captured(PERSON, PASSPORT), Date.now(), { holderCommitment: 'c-old' });
    const res = (await engine().runCase(await captured(PERSON, ID_CARD), Date.now(), {
      holderCommitment: 'c-new-secret',
      continuityProof: 'any',
    }))!;
    expect(res.decision).toBe('needs-review');
    // No continuity verifier exists yet (ID-S3): refused fail-closed before any proof is checked.
    expect(res.dedup?.reason).toBe('renewal-proof-unavailable');
  });

  it('fails closed when the document gives no name and date of birth', async () => {
    const res = (await engine().runCase(await captured(PERSON, undefined)))!;
    expect(res.decision).toBe('needs-review');
    // With the X-1 adult check (#67) a document without a date of birth is held before the
    // one-person gate runs (the gate is consulted only for a would-be verified case).
    expect(res.adult).toBe('unknown');
    expect(res.dedup).toBeUndefined();
  });

  it('self-declared identity is never indexed: a false declaration cannot block the real person', async () => {
    // An applicant declares the victim's name and date of birth, but their document says otherwise.
    const attacker = (await engine().runCase(
      await captured(PERSON, { name: 'Other Testperson', dob: '1970-01-01' }),
    ))!;
    expect(attacker.decision).toBe('verified');
    // The real person then verifies normally.
    const victim = (await engine().runCase(await captured(PERSON, PASSPORT)))!;
    expect(victim.decision).toBe('verified');
    expect(victim.dedup?.outcome).toBe('new-person');
  });

  it('without a gate the engine behaves as before (no dedup field, second case verifies)', async () => {
    await engine(false).runCase(await captured(PERSON, PASSPORT));
    const res = (await engine(false).runCase(await captured(PERSON, ID_CARD)))!;
    expect(res.decision).toBe('verified');
    expect(res.dedup).toBeUndefined();
  });

  it('a lost race is downgraded to needs-review', async () => {
    const [a, b] = [await captured(PERSON, PASSPORT), await captured(PERSON, ID_CARD)];
    const [ra, rb] = await Promise.all([engine().runCase(a), engine().runCase(b)]);
    const decisions = [ra!.decision, rb!.decision].sort();
    expect(decisions).toEqual(['needs-review', 'verified']);
  });

  it('RED (review TOK-REV-3 1): a gate error destroys the biometric and holds the case', async () => {
    const broken = new DedupGate({ index, keySource: { keyRef: 'op://v/i/f', getKey: async () => { throw new Error('secret store down'); } } });
    const id = await captured(PERSON, PASSPORT);
    const res = (await engine(broken).runCase(id))!;
    expect(res.decision).toBe('needs-review');
    expect(res.dedup?.reason).toBe('dedup-unavailable');
    expect(res.biometricsDestroyed).toBe(1);
    expect((await store.listEvidence(id)).find((e) => e.kind === 'liveness')?.ciphertext).toBeUndefined();
  });

  // A case that holds a final decision is never decided again by an engine run: the run writes
  // nothing. What the one-person path answers for an already bound case is asserted on the path
  // itself (the same call the engine and a hand approval make).
  const onePersonPath = (id: string, reading?: Extracted) => linkCaseToPerson(new DedupGate({ index, keySource }), id, reading, {}, Date.now());

  it('RED (review TOK-REV-3 2): re-running an admitted case writes nothing and makes no new person', async () => {
    const id = await captured(PERSON, PASSPORT);
    const first = (await engine().runCase(id))!;
    expect(first.decision).toBe('verified');
    expect(first.recorded).toBe(true);
    const person = await index.personForCase(id);
    const before = await store.getCase(id);
    await recapture(id); // the first run destroyed the biometric, as it must
    const again = (await engine().runCase(id))!;
    expect(again.recorded).toBe(false);
    expect(await store.getCase(id)).toEqual(before);
    expect(await index.personForCase(id)).toBe(person);
    expect((await onePersonPath(id, PASSPORT)).outcome).toBe('already-bound');
  });

  it('a re-run of an admitted case whose person was revoked is held', async () => {
    const id = await captured(PERSON, PASSPORT);
    await engine().runCase(id);
    await index.markRevoked((await index.personForCase(id))!, Date.now());
    await recapture(id);
    const again = (await engine().runCase(id))!;
    expect(again.recorded).toBe(false);
    expect(await onePersonPath(id, PASSPORT)).toEqual({ outcome: 'refused', reason: 'person-revoked' });
  });

  it('review TOK-REV-3 3: the gate is not consulted when the case would not verify anyway', async () => {
    let reads = 0;
    const counting = new DedupGate({ index, keySource: { keyRef: 'op://v/i/f', getKey: async () => { reads++; return KEY; } } });
    const failing: LivenessAnalyzer = { async analyze() { return { pass: false, confidence: 0.9, reason: 'spoof' }; } };
    const e = new VerificationEngine({
      store,
      getDek: async (id) => { const c = await store.getCase(id); return c ? unwrapDek(c.wrappedDek, master) : null; },
      screener: loadSanctionsList([], 'test'),
      webhookSecret: 'wh',
      liveness: failing,
      document: docAnalyzer,
      dedup: counting,
    });
    const res = (await e.runCase(await captured(PERSON, PASSPORT)))!;
    expect(res.decision).toBe('needs-review');
    expect(reads).toBe(0);
    expect(res.dedup).toBeUndefined();
  });

  it('review TOK-REV-3 1: any error before the decision still destroys the biometric, and propagates', async () => {
    const id = await captured(PERSON, PASSPORT);
    const throwing: DocumentAnalyzer = { async analyze() { throw new Error('model backend down'); } };
    const e = new VerificationEngine({
      store,
      getDek: async (c) => { const k = await store.getCase(c); return k ? unwrapDek(k.wrappedDek, master) : null; },
      screener: loadSanctionsList([], 'test'),
      webhookSecret: 'wh',
      liveness: passLiveness,
      document: throwing,
    });
    await expect(e.runCase(id)).rejects.toThrow(/model backend down/);
    expect((await store.listEvidence(id)).find((x) => x.kind === 'liveness')?.ciphertext).toBeUndefined();
  });

  it('review TOK-REV-3 P3: a bound case re-run with another person\'s documents is refused', async () => {
    const id = await captured(PERSON, PASSPORT);
    expect((await engine().runCase(id))!.decision).toBe('verified');
    await recapture(id);
    const other = { name: 'Other Testperson', dob: '1970-01-01', docNumber: 'OT0000009', issuingCountry: 'FRA' };
    docs.set(id, other);
    const again = (await engine().runCase(id))!;
    expect(again.recorded).toBe(false);
    expect((await store.getCase(id))?.status).toBe('verified');
    expect(await onePersonPath(id, other)).toEqual({ outcome: 'refused', reason: 'conflicting-records' });
  });
});
