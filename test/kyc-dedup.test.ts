import { describe, expect, it, beforeEach, vi } from 'vitest';
import { newDb } from 'pg-mem';
import { createHash, randomBytes } from 'node:crypto';
import {
  DedupGate,
  DedupIndex,
  DedupKeyError,
  dedupTags,
  normaliseDob,
  normaliseIdNumber,
  normaliseName,
  resolveDedupKeySource,
  type DedupKeySource,
  type RenewalContinuityVerifier,
  type SecretResolver,
} from '../src/kyc-dedup.js';

/**
 * TOK1B I1-2: one person, one credential (ADR-2026-11-30-one-person-one-sbt section 2).
 *
 * Every identity below is SYNTHETIC (invented names, dates and numbers). No real person.
 *
 * The two red tests the planset names:
 *   - the same person passes twice  -> the second issuance is refused;
 *   - a renewal with a new secret   -> refused.
 */

const KEY = randomBytes(32);
const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };

/**
 * TEST FIXTURE standing in for the ID-S3 `renewal_continuity` verifier (Rule 1: a fixture,
 * not evidence of a real circuit). It models a sound verifier by knowing each commitment's
 * holder secret: the "proof" is accepted only if both commitments share one secret.
 */
function fixtureCommitment(secret: string, attrs: string): string {
  return createHash('sha256').update(`${secret}|${attrs}|${randomBytes(16).toString('hex')}`).digest('hex');
}
function fixtureVerifier(secrets: Map<string, string>): RenewalContinuityVerifier {
  return {
    async verify({ priorCommitment, newCommitment, proof }) {
      const a = secrets.get(priorCommitment);
      const b = secrets.get(newCommitment);
      return proof === 'fixture-proof' && a !== undefined && a === b;
    },
  };
}

// Synthetic person A (two documents) and a different synthetic person B.
const A_PASSPORT = { name: 'Zofia Testowa-Kowal', dob: '1991-04-17', document: { country: 'PL', number: 'XT0000001' } };
const A_ID_CARD = { name: 'KOWAL ZOFIA TESTOWA', dob: '1991-04-17', nationalId: { country: 'PL', number: '91041700001' } };
const B = { name: 'Testo Ejemplo Ruiz', dob: '1985-12-02', nationalId: { country: 'ES', number: '00000000T' } };

describe('normalisation', () => {
  it('folds case, accents, punctuation and token order; keeps non-Latin letters', () => {
    expect(normaliseName('Zofia Testowa-Kowal')).toBe(normaliseName('KOWAL  ZOFIA testowa'));
    expect(normaliseName('Élodie Exemple')).toBe(normaliseName('elodie exemple'));
    expect(normaliseName('Тест Пример')).not.toBe('');
    expect(normaliseName('Тест Пример')).toBe(normaliseName('пример тест'));
  });

  it('dates of birth: ISO and MRZ forms meet at YYMMDD; ambiguous forms refused', () => {
    expect(normaliseDob('1991-04-17')).toBe('910417');
    expect(normaliseDob(' 1991-04-17T00:00:00Z ')).toBe('910417');
    expect(normaliseDob('910417')).toBe('910417'); // MRZ (src/kyc-mrz.ts birthDate)
    expect(normaliseDob('911317')).toBeNull(); // month 13
    expect(normaliseDob('000229')).toBe('000229');
    expect(normaliseDob('1900-02-29')).toBeNull(); // full year known: not a leap year
    expect(normaliseDob('1991')).toBeNull();
    expect(normaliseDob('17/04/1991')).toBeNull(); // ambiguous order: never guessed
    expect(normaliseDob('1991-02-30')).toBeNull();
    expect(normaliseDob(undefined)).toBeNull();
  });

  it('id numbers: uppercase alphanumerics bound to the issuing country', () => {
    expect(normaliseIdNumber('pl', ' 9104-1700 001 ')).toBe('PL:91041700001');
    expect(normaliseIdNumber('PL', '91041700001')).not.toBe(normaliseIdNumber('CZ', '91041700001'));
    expect(normaliseIdNumber('', '123')).toBeNull();
    expect(normaliseIdNumber('D', 'C01X00T47')).toBe('D:C01X00T47'); // MRZ issuing state for Germany
    expect(normaliseIdNumber('PL', '--')).toBeNull();
  });
});

describe('keyed index', () => {
  it('is keyed, domain separated and carries no plaintext', () => {
    const t1 = dedupTags([A_ID_CARD], KEY);
    const t2 = dedupTags([A_ID_CARD], randomBytes(32));
    expect(t1.map((t) => t.tag)).not.toEqual(t2.map((t) => t.tag));
    expect(new Set(t1.map((t) => t.kind))).toEqual(new Set(['name_dob', 'national_id']));
    const blob = JSON.stringify(t1).toLowerCase();
    for (const s of ['zofia', 'kowal', '1991', '91041700001']) expect(blob).not.toContain(s);
  });

  it('an MRZ date and the ISO date of the same person give the same tag', () => {
    const mrzDoc = { name: 'TESTOWA KOWAL ZOFIA', dob: '910417' };
    const isoDoc = { name: 'Zofia Testowa-Kowal', dob: '1991-04-17' };
    expect(dedupTags([mrzDoc], KEY)[0].tag).toBe(dedupTags([isoDoc], KEY)[0].tag);
  });

  it('the same attributes in two documents give one name_dob tag', () => {
    const tags = dedupTags([A_PASSPORT, A_ID_CARD], KEY);
    expect(tags.filter((t) => t.kind === 'name_dob')).toHaveLength(1);
    expect(tags.filter((t) => t.kind === 'document')).toHaveLength(1);
    expect(tags.filter((t) => t.kind === 'national_id')).toHaveLength(1);
  });

  it('refuses a key that is not 32 bytes', () => {
    expect(() => dedupTags([A_ID_CARD], randomBytes(16))).toThrow(DedupKeyError);
  });
});

describe('key by reference only', () => {
  const resolver: SecretResolver = { resolve: async () => KEY };

  it('refuses a raw key value in the environment', () => {
    expect(() =>
      resolveDedupKeySource({ KYC_DEDUP_KEY: 'c2VjcmV0', KYC_DEDUP_KEY_REF: 'op://v/i/f' }, { resolver }),
    ).toThrow(/reference/);
  });

  it('refuses a missing or malformed reference, or no resolver', () => {
    expect(() => resolveDedupKeySource({}, { resolver })).toThrow(DedupKeyError);
    expect(() => resolveDedupKeySource({ KYC_DEDUP_KEY_REF: 'plain-value' }, { resolver })).toThrow(DedupKeyError);
    expect(() => resolveDedupKeySource({ KYC_DEDUP_KEY_REF: 'op://v/i/f' }, {})).toThrow(/resolver/);
  });

  it('resolves through the resolver and checks the length', async () => {
    const src = resolveDedupKeySource({ KYC_DEDUP_KEY_REF: 'op://vault/item/field' }, { resolver });
    expect(src.keyRef).toBe('op://vault/item/field');
    expect((await src.getKey()).length).toBe(32);
    const short = resolveDedupKeySource(
      { KYC_DEDUP_KEY_REF: 'kms://projects/p/keys/k' },
      { resolver: { resolve: async () => randomBytes(8) } },
    );
    await expect(short.getKey()).rejects.toThrow(DedupKeyError);
  });
});

describe('DedupGate (one person, one credential)', () => {
  let index: DedupIndex;
  let pool: { query(sql: string): Promise<{ rows: unknown[] }> };
  const secrets = new Map<string, string>();

  beforeEach(async () => {
    const pg = newDb().adapters.createPg();
    pool = new pg.Pool();
    index = new DedupIndex(pool as never);
    await index.ensureSchema();
    secrets.clear();
  });

  function gate(withVerifier = true) {
    return new DedupGate({ index, keySource, continuity: withVerifier ? fixtureVerifier(secrets) : undefined });
  }
  function commit(secret: string): string {
    const c = fixtureCommitment(secret, 'attrs');
    secrets.set(c, secret);
    return c;
  }

  it('a new person is admitted and bound', async () => {
    const v = await gate().check({ documents: [A_PASSPORT, A_ID_CARD], newCommitment: commit('sA') });
    expect(v.outcome).toBe('new-person');
    const bound = await gate().commit(v, Date.now());
    expect(bound.outcome).toBe('new-person');
    expect(bound.personId).toMatch(/^p_/);
  });

  it('RED I1-2: the same person passing twice is refused', async () => {
    const g = gate();
    const first = await g.commit(await g.check({ documents: [A_PASSPORT], newCommitment: commit('sA') }), Date.now());
    expect(first.outcome).toBe('new-person');

    // Second attempt: a different document, different name order and case, new secret, no proof.
    const second = await g.check({ documents: [A_ID_CARD], newCommitment: commit('sA2') });
    expect(second.outcome).toBe('refused');
    expect(second.reason).toBe('duplicate-person');
    expect(second.personId).toBe(first.personId);
  });

  it('a second document links through the national id alone', async () => {
    const g = gate();
    await g.commit(await g.check({ documents: [A_PASSPORT, A_ID_CARD], newCommitment: commit('sA') }), Date.now());
    const altered = { ...A_ID_CARD, name: 'Zofia Maria Testowa-Kowal' }; // name differs, national id same
    const v = await g.check({ documents: [altered] });
    expect(v.outcome).toBe('refused');
    expect(v.reason).toBe('duplicate-person');
  });

  it('RED I1-2: a renewal with a new secret is refused', async () => {
    const g = gate();
    await g.commit(await g.check({ documents: [A_PASSPORT], newCommitment: commit('sA') }), Date.now());
    const v = await g.check({ documents: [A_ID_CARD], newCommitment: commit('a-new-secret'), continuityProof: 'fixture-proof' });
    expect(v.outcome).toBe('refused');
    expect(v.reason).toBe('renewal-secret-mismatch');
  });

  it('a renewal with the same secret and a valid proof is accepted and rebinds', async () => {
    const g = gate();
    const first = await g.commit(await g.check({ documents: [A_PASSPORT], newCommitment: commit('sA') }), Date.now());
    const renewedCommitment = commit('sA');
    const v = await g.check({ documents: [A_ID_CARD], newCommitment: renewedCommitment, continuityProof: 'fixture-proof' });
    expect(v.outcome).toBe('renewal');
    const bound = await g.commit(v, Date.now());
    expect(bound.personId).toBe(first.personId);
    expect((await index.getPerson(first.personId!))?.commitment).toBe(renewedCommitment);
    // The ID card's national id is now linked to the same person.
    const again = await g.check({ documents: [{ ...A_ID_CARD, name: 'Other Spelling' }] });
    expect(again.personId).toBe(first.personId);
  });

  it('RED (review H): two concurrent renewals by one holder admit at most one', async () => {
    const g = gate();
    const first = await g.commit(await g.check({ documents: [A_PASSPORT], newCommitment: commit('sA') }), Date.now());
    const [c1, c2] = [commit('sA'), commit('sA')];
    const [v1, v2] = await Promise.all([
      g.check({ documents: [A_ID_CARD], newCommitment: c1, continuityProof: 'fixture-proof' }),
      g.check({ documents: [A_ID_CARD], newCommitment: c2, continuityProof: 'fixture-proof' }),
    ]);
    expect([v1.outcome, v2.outcome]).toEqual(['renewal', 'renewal']);
    const r1 = await g.commit(v1, Date.now());
    const r2 = await g.commit(v2, Date.now());
    expect([r1.outcome, r2.outcome].filter((o) => o === 'renewal')).toHaveLength(1);
    expect(r2.outcome).toBe('refused');
    expect(r2.reason).toBe('conflicting-records');
    expect((await index.getPerson(first.personId!))?.commitment).toBe(c1);
  });

  it('RED (review H): a revocation between check and commit refuses the renewal', async () => {
    const g = gate();
    const first = await g.commit(await g.check({ documents: [A_PASSPORT], newCommitment: commit('sA') }), Date.now());
    const v = await g.check({ documents: [A_ID_CARD], newCommitment: commit('sA'), continuityProof: 'fixture-proof' });
    expect(v.outcome).toBe('renewal');
    await index.markRevoked(first.personId!, Date.now());
    const r = await g.commit(v, Date.now());
    expect(r.outcome).toBe('refused');
    expect(r.reason).toBe('person-revoked');
    // Nothing from the refused renewal stays bound.
    const nid = dedupTags([A_ID_CARD], KEY).find((t) => t.kind === 'national_id')!.tag;
    expect((await index.lookup([nid])).size).toBe(0);
  });

  it('review H: a renewal that meets a tag bound since check() is refused and fully undone', async () => {
    const g = gate();
    const first = await g.commit(await g.check({ documents: [A_PASSPORT], newCommitment: commit('sA') }), Date.now(), 'case-first');
    const prior = (await index.getPerson(first.personId!))!.commitment;
    const nidTag = dedupTags([A_ID_CARD], KEY).find((t) => t.kind === 'national_id')!.tag;
    // A document number whose tag sorts BEFORE the national-id tag, so it is bound first.
    let docNo = '';
    for (let i = 0; i < 200 && !docNo; i++) {
      const t = dedupTags([{ document: { country: 'PL', number: `XR${i}` } }], KEY)[0].tag;
      if (t < nidTag) docNo = `XR${i}`;
    }
    expect(docNo).not.toBe('');
    const renewalDocs = [A_ID_CARD, { name: A_ID_CARD.name, dob: A_ID_CARD.dob, document: { country: 'PL', number: docNo } }];
    const v = await g.check({ documents: renewalDocs, newCommitment: commit('sA'), continuityProof: 'fixture-proof' });
    expect(v.outcome).toBe('renewal');
    // Someone else binds the national id after the check.
    await g.commit(await g.check({ documents: [{ name: 'Other Testperson', dob: '1970-01-01', nationalId: A_ID_CARD.nationalId }] }), Date.now());
    const r = await g.commit(v, Date.now(), 'case-renewal');
    expect(r.outcome).toBe('refused');
    expect(r.reason).toBe('conflicting-records');
    expect(await index.personForCase('case-renewal')).toBeNull();
    expect(await index.personForCase('case-first')).toBe(first.personId);
    const docTag = dedupTags([{ document: { country: 'PL', number: docNo } }], KEY)[0].tag;
    expect((await index.lookup([docTag])).size).toBe(0); // the tag bound before the conflict was undone
    expect((await index.getPerson(first.personId!))?.commitment).toBe(prior); // the swap was undone
  });

  it('fails closed without a continuity verifier (ID-S3 not built yet)', async () => {
    const withV = gate();
    await withV.commit(await withV.check({ documents: [A_PASSPORT], newCommitment: commit('sA') }), Date.now());
    const v = await gate(false).check({ documents: [A_ID_CARD], newCommitment: commit('sA'), continuityProof: 'fixture-proof' });
    expect(v.outcome).toBe('refused');
    expect(v.reason).toBe('renewal-proof-unavailable');
  });

  it('a different person is admitted', async () => {
    const g = gate();
    await g.commit(await g.check({ documents: [A_PASSPORT], newCommitment: commit('sA') }), Date.now());
    const v = await g.check({ documents: [B], newCommitment: commit('sB') });
    expect(v.outcome).toBe('new-person');
  });

  it('a namesake (same name and dob, different national id, same country) is held, not merged', async () => {
    const g = gate();
    await g.commit(await g.check({ documents: [A_ID_CARD], newCommitment: commit('sA') }), Date.now());
    const namesake = { ...A_ID_CARD, nationalId: { country: 'PL', number: '91041700099' } };
    const v = await g.check({ documents: [namesake], newCommitment: commit('sN') });
    expect(v.outcome).toBe('refused');
    expect(v.reason).toBe('possible-namesake');
  });

  it('tags that point at two different persons are refused', async () => {
    const g = gate();
    await g.commit(await g.check({ documents: [A_PASSPORT] }), Date.now());
    await g.commit(await g.check({ documents: [B] }), Date.now());
    const mixed = { name: A_PASSPORT.name, dob: A_PASSPORT.dob, nationalId: B.nationalId };
    const v = await g.check({ documents: [mixed] });
    expect(v.outcome).toBe('refused');
    expect(v.reason).toBe('conflicting-records');
  });

  it('refuses when no document gives a full name and date of birth', async () => {
    const v = await gate().check({ documents: [{ name: 'Testo', dob: '1990' }] });
    expect(v.outcome).toBe('refused');
    expect(v.reason).toBe('insufficient-attributes');
  });

  it('two concurrent first-time cases for one person: only one binds', async () => {
    const g = gate();
    const [v1, v2] = await Promise.all([
      g.check({ documents: [A_PASSPORT], newCommitment: commit('s1') }),
      g.check({ documents: [A_ID_CARD], newCommitment: commit('s2') }),
    ]);
    expect(v1.outcome).toBe('new-person');
    expect(v2.outcome).toBe('new-person');
    const r1 = await g.commit(v1, Date.now());
    const r2 = await g.commit(v2, Date.now());
    expect(r1.outcome).toBe('new-person');
    expect(r2.outcome).toBe('refused');
    expect(r2.reason).toBe('duplicate-person');
  });

  it('review H (a): concurrent first-time cases with shared tags in opposite order: one binds', async () => {
    const g = gate();
    const nidOnly = { nationalId: A_ID_CARD.nationalId };
    const nameDob = { name: A_ID_CARD.name, dob: A_ID_CARD.dob };
    const v1 = await g.check({ documents: [nidOnly, nameDob] }); // tags: national_id, name_dob
    const v2 = await g.check({ documents: [nameDob, nidOnly] }); // tags: name_dob, national_id
    const results = await Promise.all([g.commit(v1, Date.now()), g.commit(v2, Date.now())]);
    expect(results.filter((r) => r.outcome === 'new-person')).toHaveLength(1);
  });

  it('a revoked person cannot be re-admitted through the dedup gate', async () => {
    const g = gate();
    const first = await g.commit(await g.check({ documents: [A_PASSPORT], newCommitment: commit('sA') }), Date.now());
    await index.markRevoked(first.personId!, Date.now());
    const v = await g.check({ documents: [A_ID_CARD], newCommitment: commit('sX') });
    expect(v.outcome).toBe('refused');
    expect(v.reason).toBe('person-revoked');
  });

  it('stores no plaintext attribute and logs none', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m));
    const g = gate();
    await g.commit(await g.check({ documents: [A_PASSPORT, A_ID_CARD], newCommitment: commit('sA') }), Date.now());
    await g.check({ documents: [A_ID_CARD] });
    const logged = spies.flatMap((s) => s.mock.calls.flat().map(String)).join(' ').toLowerCase();
    spies.forEach((s) => s.mockRestore());
    const all: unknown[] = [];
    for (const t of ['kyc_dedup_persons', 'kyc_dedup_tags', 'kyc_dedup_issuers']) all.push(...(await pool.query(`SELECT * FROM ${t}`)).rows);
    const rows = JSON.stringify(all).toLowerCase();
    for (const s of ['zofia', 'kowal', '1991-04-17', '910417', '91041700001', 'xt0000001']) {
      expect(logged).not.toContain(s);
      expect(rows).not.toContain(s);
    }
  });
});
