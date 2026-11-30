import { describe, expect, it, beforeEach } from 'vitest';
import { newDb } from 'pg-mem';
import {
  ContestError,
  ContestStore,
  REFUSAL_CODES,
  codeForAdult,
  codeForDedup,
} from '../src/kyc-contest.js';

/**
 * TOK-COMP gap 2: automatic refusals (under 18, duplicate person, renewal with a new secret)
 * get a stable reason code and a manual-review contest path. Counsel reads GDPR Art 22
 * separately; this is the mechanism. Synthetic case ids only.
 */
describe('reason codes', () => {
  it('map the engine outcomes to stable codes', () => {
    expect(codeForAdult('minor')).toBe('ADULT_UNDER_18');
    expect(codeForAdult('unknown')).toBe('ADULT_DOB_UNREADABLE');
    expect(codeForAdult('adult')).toBeNull();
    expect(codeForDedup('duplicate-person')).toBe('DEDUP_DUPLICATE');
    expect(codeForDedup('renewal-secret-mismatch')).toBe('DEDUP_RENEWAL_SECRET');
    expect(codeForDedup('possible-namesake')).toBe('DEDUP_NAMESAKE');
    expect(codeForDedup('dedup-unavailable')).toBe('DEDUP_UNAVAILABLE');
  });

  it('every code says whether a reviewer may overturn it and how many reviewers that takes', () => {
    for (const c of Object.values(REFUSAL_CODES)) {
      expect(typeof c.overturnable).toBe('boolean');
      if (c.overturnable) expect([1, 2]).toContain(c.reviewersToOverturn);
    }
    expect(REFUSAL_CODES.DEDUP_RENEWAL_SECRET.overturnable).toBe(false); // cryptographic: recovery path only
    expect(REFUSAL_CODES.DEDUP_DUPLICATE.reviewersToOverturn).toBe(2);
    expect(REFUSAL_CODES.ADULT_UNDER_18.reviewersToOverturn).toBe(1);
  });
});

describe('ContestStore', () => {
  let store: ContestStore;
  beforeEach(async () => {
    store = new ContestStore(new (newDb().adapters.createPg().Pool)());
    await store.ensureSchema();
  });

  it('RED: the applicant files a contest by code; one open contest per case', async () => {
    const c = await store.file('case-1', 'sub-1', 'ADULT_UNDER_18', 1000);
    expect(c.state).toBe('open');
    await expect(store.file('case-1', 'sub-1', 'ADULT_UNDER_18', 2000)).rejects.toThrow(/already/);
    await expect(store.file('case-2', 'sub-2', 'NOT_A_CODE' as never, 2000)).rejects.toThrow(ContestError);
  });

  it('RED: an adult-check refusal is overturned by one reviewer, never by the applicant', async () => {
    const c = await store.file('case-1', 'sub-1', 'ADULT_DOB_UNREADABLE', 1000);
    await expect(store.decide(c.contestId, 'sub-1', 'overturn', 2000)).rejects.toThrow(/applicant/);
    const d = await store.decide(c.contestId, 'admin-a', 'overturn', 2000);
    expect(d.state).toBe('overturned');
  });

  it('RED: a duplicate-person refusal needs two distinct reviewers to overturn', async () => {
    const c = await store.file('case-1', 'sub-1', 'DEDUP_DUPLICATE', 1000);
    const first = await store.decide(c.contestId, 'admin-a', 'overturn', 2000);
    expect(first.state).toBe('overturn-proposed');
    await expect(store.decide(c.contestId, 'admin-a', 'overturn', 3000)).rejects.toThrow(/second reviewer/);
    const second = await store.decide(c.contestId, 'admin-b', 'overturn', 3000);
    expect(second.state).toBe('overturned');
  });

  it('RED: a renewal-with-a-new-secret refusal cannot be overturned (recovery path instead)', async () => {
    const c = await store.file('case-1', 'sub-1', 'DEDUP_RENEWAL_SECRET', 1000);
    await expect(store.decide(c.contestId, 'admin-a', 'overturn', 2000)).rejects.toThrow(/recovery/);
    expect((await store.decide(c.contestId, 'admin-a', 'uphold', 2000)).state).toBe('upheld');
  });

  it('a decided contest is closed', async () => {
    const c = await store.file('case-1', 'sub-1', 'ADULT_UNDER_18', 1000);
    await store.decide(c.contestId, 'admin-a', 'uphold', 2000);
    await expect(store.decide(c.contestId, 'admin-b', 'overturn', 3000)).rejects.toThrow(/closed/);
    // A new contest may be filed after the old one closed.
    await expect(store.file('case-1', 'sub-1', 'ADULT_UNDER_18', 4000)).resolves.toMatchObject({ state: 'open' });
  });

  it('lists open contests for reviewers, ids and codes only', async () => {
    await store.file('case-1', 'sub-1', 'ADULT_UNDER_18', 1000);
    await store.file('case-2', 'sub-2', 'DEDUP_DUPLICATE', 1100);
    const open = await store.listOpen();
    expect(open.map((o) => [o.caseId, o.code])).toEqual([['case-1', 'ADULT_UNDER_18'], ['case-2', 'DEDUP_DUPLICATE']]);
  });
});
