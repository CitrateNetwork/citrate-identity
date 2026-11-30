import { describe, expect, it, beforeEach, vi } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { newDek, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import { loadSanctionsList, type SanctionsEntry } from '../src/kyc-screening.js';
import {
  REVOCATION_LIMITS,
  RevocationQueue,
  rescreenLiveCases,
  revocationDsarSection,
} from '../src/kyc-rescreen.js';

/**
 * TOK1B X-2 (2/2): ongoing sanctions re-screening of live credentials and the revocation
 * time limit (paper H.4 "Revocation"; INV-I7; ADR one-person-one-SBT section 4).
 * Synthetic identities and synthetic list entries only.
 */
const H = 3600_000;
const T0 = Date.UTC(2026, 10, 30);

describe('revocation time limits', () => {
  it('the attestor-side stages fit inside the revocation time limit', () => {
    const { rescreenIntervalMs, listStaleMs, adjudicationMs, publicationMs, totalMs } = REVOCATION_LIMITS;
    expect(rescreenIntervalMs + listStaleMs + adjudicationMs + publicationMs).toBeLessThanOrEqual(totalMs);
    expect(totalMs).toBeLessThanOrEqual(7 * 24 * H);
  });
});

describe('re-screening live credentials', () => {
  let store: KycCaseStore;
  let queue: RevocationQueue;
  const master = randomBytes(32);
  const getDek = async (id: string) => { const c = await store.getCase(id); return c ? unwrapDek(c.wrappedDek, master) : null; };

  beforeEach(async () => {
    const pool = new (newDb().adapters.createPg().Pool)();
    store = new KycCaseStore(pool);
    await store.ensureSchema();
    queue = new RevocationQueue(pool);
    await queue.ensureSchema();
  });

  async function verifiedCase(name: string, opts: { expiresAt?: number; nationality?: string } = {}) {
    const dek = newDek();
    const c = await store.createCase(`sub-${randomBytes(3).toString('hex')}`, wrapDek(dek, master));
    await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name, dob: '1980-05-05', nationality: opts.nationality ?? 'FR' }), dek));
    await store.setDecision(c.caseId, { decision: 'verified', verifiedAt: T0 - 10 * 24 * H, expiresAt: opts.expiresAt ?? T0 + 300 * 24 * H });
    return c.caseId;
  }

  const listWith = (entries: SanctionsEntry[]) => loadSanctionsList(entries, 'CSL-test');

  it('RED X-2: a member designated after verification is flagged for revocation review', async () => {
    const id = await verifiedCase('Testo Designado');
    const clean = await verifiedCase('Testa Limpia');
    const screener = listWith([{ name: 'Testo Designado', dob: '1980-05-05', type: 'individual', programs: ['TEST'], source: 'TEST-LIST' }]);
    const r = await rescreenLiveCases({ store, getDek, screener, queue, now: T0 });
    expect(r).toEqual({ screened: 2, flagged: 1, errors: 0 });
    const item = await queue.get(id);
    expect(item?.state).toBe('flagged');
    expect(item?.adjudicateBy).toBe(T0 + REVOCATION_LIMITS.adjudicationMs);
    expect(await queue.get(clean)).toBeNull();
  });

  it('skips expired and unverified cases', async () => {
    await verifiedCase('Testo Designado', { expiresAt: T0 - 1 });
    const r = await rescreenLiveCases({
      store, getDek, queue, now: T0,
      screener: listWith([{ name: 'Testo Designado', type: 'individual', programs: ['TEST'], source: 'TEST-LIST' }]),
    });
    expect(r.screened).toBe(0);
  });

  it('is idempotent: a second run does not re-flag or move the deadline', async () => {
    const id = await verifiedCase('Testo Designado');
    const screener = listWith([{ name: 'Testo Designado', type: 'individual', programs: ['TEST'], source: 'TEST-LIST' }]);
    await rescreenLiveCases({ store, getDek, screener, queue, now: T0 });
    const r2 = await rescreenLiveCases({ store, getDek, screener, queue, now: T0 + 24 * H });
    expect(r2.flagged).toBe(0);
    expect((await queue.get(id))?.adjudicateBy).toBe(T0 + REVOCATION_LIMITS.adjudicationMs);
  });

  it('an embargo-only review (nationality known at verification) is not re-flagged daily', async () => {
    await verifiedCase('Testa Limpia', { nationality: 'Iran' }); // a name form both screener versions classify
    const r = await rescreenLiveCases({ store, getDek, screener: listWith([]), queue, now: T0 });
    expect(r.flagged).toBe(0);
  });

  it('RED X-2: a revocation decision must be published within the publication limit; overdue items are reported', async () => {
    const id = await verifiedCase('Testo Designado');
    const screener = listWith([{ name: 'Testo Designado', type: 'individual', programs: ['TEST'], source: 'TEST-LIST' }]);
    await rescreenLiveCases({ store, getDek, screener, queue, now: T0 });

    // Not adjudicated in time.
    expect(await queue.overdue(T0 + REVOCATION_LIMITS.adjudicationMs + 1)).toEqual([
      { caseId: id, stage: 'adjudication', dueAt: T0 + REVOCATION_LIMITS.adjudicationMs },
    ]);

    await queue.decide(id, 'revoke', 'admin-a', T0 + 2 * H);
    expect((await queue.get(id))?.publishBy).toBe(T0 + 2 * H + REVOCATION_LIMITS.publicationMs);
    expect(await queue.overdue(T0 + 3 * H)).toEqual([]);
    expect(await queue.overdue(T0 + 2 * H + REVOCATION_LIMITS.publicationMs + 1)).toEqual([
      { caseId: id, stage: 'publication', dueAt: T0 + 2 * H + REVOCATION_LIMITS.publicationMs },
    ]);

    await queue.markPublished(id, T0 + 5 * H);
    expect(await queue.overdue(T0 + 100 * H)).toEqual([]);
    expect((await queue.get(id))?.state).toBe('published');
  });

  it('a decided case cannot be decided again', async () => {
    const id = await verifiedCase('Testo Designado');
    const screener = listWith([{ name: 'Testo Designado', type: 'individual', programs: ['TEST'], source: 'TEST-LIST' }]);
    await rescreenLiveCases({ store, getDek, screener, queue, now: T0 });
    await queue.decide(id, 'revoke', 'admin-a', T0 + H);
    await expect(queue.decide(id, 'clear', 'admin-b', T0 + 2 * H)).rejects.toThrow(/not a flagged case/);
    expect((await queue.get(id))?.state).toBe('revoke-decided');
  });

  it('a cleared flag closes without a revocation', async () => {
    const id = await verifiedCase('Testo Designado');
    const screener = listWith([{ name: 'Testo Designado', type: 'individual', programs: ['TEST'], source: 'TEST-LIST' }]);
    await rescreenLiveCases({ store, getDek, screener, queue, now: T0 });
    await queue.decide(id, 'clear', 'admin-a', T0 + H);
    expect((await queue.get(id))?.state).toBe('cleared');
    expect(await queue.overdue(T0 + 1000 * H)).toEqual([]);
    await expect(queue.markPublished(id, T0 + 2 * H)).rejects.toThrow(/not a decided revocation/);
  });

  it('a case whose identity cannot be opened counts as an error, never as screened clean', async () => {
    const id = await verifiedCase('Testa Limpia');
    const r = await rescreenLiveCases({
      store, queue, now: T0, screener: listWith([]),
      getDek: async (c) => (c === id ? null : getDek(c)),
    });
    expect(r).toEqual({ screened: 0, flagged: 0, errors: 1 });
  });

  it('RED (TOK-COMP gap 3): a DSAR section returns the subject\'s revocation entries only', async () => {
    const id = await verifiedCase('Testo Designado');
    const other = await verifiedCase('Testo Otro');
    const screener = listWith([
      { name: 'Testo Designado', type: 'individual', programs: ['TEST'], source: 'TEST-LIST' },
      { name: 'Testo Otro', type: 'individual', programs: ['TEST'], source: 'TEST-LIST' },
    ]);
    await rescreenLiveCases({ store, getDek, screener, queue, now: T0 });
    const section = revocationDsarSection(queue);
    expect(section.name).toBe('revocations');
    const out = (await section.collect([id])) as { entries: { caseId: string; state: string }[] };
    expect(out.entries.map((e) => e.caseId)).toEqual([id]);
    expect(JSON.stringify(out)).not.toContain(other);
  });

  it('never logs a name', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m));
    await verifiedCase('Testo Designado');
    await rescreenLiveCases({
      store, getDek, queue, now: T0,
      screener: listWith([{ name: 'Testo Designado', type: 'individual', programs: ['TEST'], source: 'TEST-LIST' }]),
    });
    const logged = spies.flatMap((s) => s.mock.calls.flat().map(String)).join(' ').toLowerCase();
    spies.forEach((s) => s.mockRestore());
    expect(logged).not.toContain('designado');
  });
});
