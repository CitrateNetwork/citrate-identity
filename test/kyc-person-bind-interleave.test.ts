import { recordEngineDecision } from './helpers/kyc-engine-decided.js';
import { describe, expect, it, beforeEach } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import type { QueryResult } from 'pg';
import { KycCaseStore, type PgLike } from '../src/kyc-cases-pg.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, openBytes, sealBytes, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import { adjudicateCase, bindVerifiedCaseToPerson, type AdjudicationOnePerson } from '../src/admin-kyc-actions.js';
import { DedupGate, DedupIndex, type DedupKeySource } from '../src/kyc-dedup.js';
import { documentReaderOf, type DocumentReading } from '../src/kyc-person-link.js';
import { loadSanctionsList } from '../src/kyc-screening.js';
import { VerificationEngine } from '../src/kyc-engine.js';
import { checkKycPerson } from '../src/sbt/eligibility.js';

/**
 * TOK1B I1-2: the person binding of a case is ONE unit. Two units for the same case (two
 * approvals, an approval and the backfill, an approval and the engine) never interleave, and
 * whatever order they are started in, the end state is a verified case that is linked to one
 * live person holding its tags.
 *
 * A plain `Promise.all` over the in-memory database always takes a harmless order, so these
 * tests FORCE the order: every query goes through a gate that can hold the Nth statement that
 * matches a pattern until the test releases it. Each step waits for the held statement to be
 * reached OR for a short time, so the same script runs to the end whether the units overlap
 * (they must not) or queue. Synthetic identities only.
 */
const KEY = randomBytes(32);
const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };
const ADA: DocumentReading = { name: 'Testa Personne', dob: '1988-08-08', docNumber: 'TT0000001', issuingCountry: 'FRA' };

const STEP_MS = 120;
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const orTimeout = (p: Promise<unknown>) => Promise.race([p.then(() => undefined), sleep(STEP_MS)]);

interface Hold {
  /** Resolves when the held statement is reached. */
  reached: Promise<void>;
  release(): void;
}

/** A connection whose statements the test can hold: the Nth one matching a pattern waits. */
function steppable(inner: PgLike) {
  const holds: { re: RegExp; left: number; arrive: () => void; gate: Promise<void> }[] = [];
  const q: PgLike = {
    async query(text: string, params?: unknown[]): Promise<QueryResult> {
      for (const h of holds) {
        if (!h.re.test(text)) continue;
        h.left--;
        if (h.left === 0) {
          h.arrive();
          await h.gate;
        }
      }
      return inner.query(text, params);
    },
  };
  const hold = (re: RegExp, nth: number): Hold => {
    let arrive!: () => void;
    let release!: () => void;
    const reached = new Promise<void>((r) => (arrive = r));
    const gate = new Promise<void>((r) => (release = r));
    holds.push({ re, left: nth, arrive, gate });
    return { reached, release };
  };
  return { q, hold };
}

describe('the person binding is serialised per case (forced interleave)', () => {
  const master = randomBytes(32);
  let raw: PgLike;
  let q: PgLike;
  let hold: (re: RegExp, nth: number) => Hold;
  let store: KycCaseStore;
  let audit: KycAuditLog;
  let index: DedupIndex;
  let gate: DedupGate;
  const reads = new Map<string, DocumentReading>();
  const analyzer = {
    async analyze({ docImage }: { docImage: Buffer }) {
      const extracted = reads.get(docImage.toString('utf8'));
      return extracted ? { authentic: true, extracted } : { authentic: false };
    },
  };
  const getDek = async (id: string) => {
    const c = await store.getCase(id);
    return c ? unwrapDek(c.wrappedDek, master) : null;
  };

  beforeEach(async () => {
    const pg = newDb().adapters.createPg();
    raw = new pg.Pool() as unknown as PgLike;
    ({ q, hold } = steppable(raw));
    // Every component works over the SAME steppable connection, as the server's do over one database.
    store = new KycCaseStore(q);
    audit = new KycAuditLog(q);
    index = new DedupIndex(q);
    await store.ensureSchema();
    await audit.ensureSchema();
    await index.ensureSchema();
    gate = new DedupGate({ index, keySource });
    reads.clear();
  });

  async function caseWithDocument(sub: string, status: 'pending' | 'verified', withFace = false) {
    const dek = newDek();
    const c = await store.createCase(sub, wrapDek(dek, master));
    await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name: 'typed by applicant', dob: '1970-01-01', nationality: 'FR' }), dek));
    await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from(c.caseId), dek) });
    if (withFace) {
      await store.addEvidence({ caseId: c.caseId, kind: 'liveness', tier: 2, ciphertext: sealBytes(Buffer.from('FACE'), dek), destroyAfter: Date.now() + 864e5 });
    }
    if (status === 'verified') {
      const t = Date.now() - 864e5;
      await store.setDecision(c.caseId, { decision: 'verified', screeningResult: 'clear', verifiedAt: t, expiresAt: t + 365 * 864e5, retentionUntil: t + 365 * 864e5 });
      await store.setAdultCheck(c.caseId, 'unknown', t);
    } else {
      await store.setDecision(c.caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: Date.now() + 864e5 });
      await recordEngineDecision(store, c.caseId);
    }
    reads.set(c.caseId, ADA);
    return c.caseId;
  }

  const onePerson = (): AdjudicationOnePerson => ({ gate, required: true, readDocument: documentReaderOf({ store, getDek, analyzer, openBytes }) });
  const approve = (caseId: string, actor: string) =>
    adjudicateCase(store, audit, { actor, caseId, decision: 'verified', reason: 'manual review', webhookSecret: 'wh', onePerson: onePerson() });
  const count = async (table: string) => Number((await raw.query(`SELECT count(*)::int AS n FROM ${table}`)).rows[0].n);

  /**
   * The forced order: the unit that writes a person row first is held before its first tag
   * row, the other unit is then let run as far as it can, and only then does the first go on.
   */
  async function forceOrder(start: () => Promise<unknown>[]) {
    const p1 = hold(/INSERT INTO kyc_dedup_persons/, 1);
    const p2 = hold(/INSERT INTO kyc_dedup_persons/, 2);
    const t1 = hold(/INSERT INTO kyc_dedup_tags/, 1);
    const units = start();
    const settled = units.map((u) => u.then(() => undefined, () => undefined));
    await orTimeout(Promise.all([p1.reached, p2.reached]));
    p1.release();
    await orTimeout(t1.reached);
    p2.release();
    await orTimeout(Promise.race(settled));
    t1.release();
    return Promise.all(units);
  }

  /** The invariant: a verified case, linked to one live person who holds the document's tags. */
  async function expectBoundOnce(caseId: string, sub: string) {
    expect((await store.getCase(caseId))?.status).toBe('verified');
    const binding = await gate.caseBinding(caseId);
    expect(binding?.status).toBe('live');
    expect(await count('kyc_dedup_persons')).toBe(1);
    expect(await count('kyc_dedup_case_links')).toBe(1);
    expect((await index.personKinds(binding!.personId)).has('name_dob')).toBe(true);
    // Every tag belongs to the linked person: none is left with a person the case is not linked to.
    const owners = (await raw.query('SELECT DISTINCT person_id FROM kyc_dedup_tags')).rows.map((r) => String((r as { person_id: string }).person_id));
    expect(owners).toEqual([binding!.personId]);
    expect(await store.getAdultCheck(caseId)).toBe('adult');
    expect((await checkKycPerson({ cases: store, dedup: gate }, sub, Date.now())).ok).toBe(true);
    expect((await audit.verifyChain()).ok).toBe(true);
  }

  it('two approvals of one case (a double submit, or two admins) end with the case linked to its person', async () => {
    const id = await caseWithDocument('sub-ada', 'pending');
    const [a, b] = (await forceOrder(() => [approve(id, 'admin-1'), approve(id, 'admin-2')])) as Awaited<ReturnType<typeof approve>>[];
    // The end state first: whatever each approval answered, the case must not be left verified
    // with no person.
    await expectBoundOnce(id, 'sub-ada');
    expect(a.ok).toBe(true);
    expect(b.ok).toBe(true);
    // One of them created the person; the other found the case bound.
    const persons = (await audit.list({ caseId: id })).filter((r) => r.action === 'case.adjudicate').map((r) => r.detail?.['person']);
    expect(persons.sort()).toEqual(['already-bound', 'new-person']);
    // A retry is not refused.
    expect((await approve(id, 'admin-1')).ok).toBe(true);
  });

  it('an approval while the backfill binds the same case ends with the case linked, its dates unchanged', async () => {
    const id = await caseWithDocument('sub-ada', 'verified');
    const before = (await store.getCase(id))!;
    const backfill = () =>
      bindVerifiedCaseToPerson(store, audit, { actor: 'admin-operator', caseId: id, onePerson: onePerson() });
    const [a, b] = await forceOrder(() => [backfill(), approve(id, 'admin-2')]);
    await expectBoundOnce(id, 'sub-ada');
    expect((a as { ok: boolean }).ok).toBe(true);
    expect((b as { ok: boolean }).ok).toBe(true);
    const after = (await store.getCase(id))!;
    expect(after.verifiedAt).toBe(before.verifiedAt);
    expect(after.expiresAt).toBe(before.expiresAt);
    // Exactly one audit row says a person was created, whichever unit ran first.
    const rows = (await audit.list({ caseId: id })).filter((r) => r.action === 'case.adjudicate' || r.action === 'case.person.backfill');
    expect(rows.map((r) => r.detail?.['person']).sort()).toEqual(['already-bound', 'new-person']);
  });

  it('an approval while the engine decides the same case ends with the case linked to its person', async () => {
    const id = await caseWithDocument('sub-ada', 'pending', true);
    const engine = new VerificationEngine({
      store,
      getDek,
      screener: loadSanctionsList([], 'test'),
      webhookSecret: 'wh',
      liveness: { async analyze() { return { pass: true, confidence: 0.99 }; } },
      document: analyzer,
      dedup: gate,
    });
    const [e, a] = await forceOrder(() => [engine.runCase(id), approve(id, 'admin-2')]);
    await expectBoundOnce(id, 'sub-ada');
    expect((e as { decision: string }).decision).toBe('verified');
    expect((a as { ok: boolean }).ok).toBe(true);
  });

  it('two cases presenting one document: one person, and the other case stays unverified and unlinked', async () => {
    const a = await caseWithDocument('sub-ada', 'pending');
    const b = await caseWithDocument('sub-ada-again', 'pending');
    const [ra, rb] = (await forceOrder(() => [approve(a, 'admin-1'), approve(b, 'admin-2')])) as Awaited<ReturnType<typeof approve>>[];
    const oks = [ra, rb].filter((r) => r.ok);
    expect(oks.length).toBe(1);
    expect([ra, rb].find((r) => !r.ok)).toEqual({ ok: false, error: 'one_person_check_refused:duplicate-person' });
    const [won, lost] = ra.ok ? [a, b] : [b, a];
    await expectBoundOnce(won, won === a ? 'sub-ada' : 'sub-ada-again');
    expect((await store.getCase(lost))?.status).not.toBe('verified');
    expect(await gate.caseBinding(lost)).toBeNull();
    expect(await store.getAdultCheck(lost)).toBeNull();
  });
});
