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

const A = { id: 'admin-a' };
const B = { id: 'admin-b' };

describe('ContestStore', () => {
  let store: ContestStore;
  beforeEach(async () => {
    store = new ContestStore(new (newDb().adapters.createPg().Pool)());
    await store.ensureSchema();
  });
  async function refused(caseId: string, sub: string, code: Parameters<ContestStore['recordRefusal']>[2]) {
    await store.recordRefusal(caseId, sub, code, 500);
  }

  it('RED (TOK-REV-2 1): the code comes from the recorded refusal, never from the caller', async () => {
    await refused('case-1', 'sub-1', 'DEDUP_DUPLICATE');
    const c = await store.file('case-1', 'sub-1', 1000);
    expect(c.code).toBe('DEDUP_DUPLICATE');
    await expect(store.file('case-2', 'sub-2', 1000)).rejects.toThrow(/no recorded refusal/);
    await refused('case-3', 'sub-3', 'ADULT_UNDER_18');
    await expect(store.file('case-3', 'sub-other', 1000)).rejects.toThrow(/subject/);
  });

  it('RED (TOK-REV-2 2): one open contest per case, also under concurrent filing', async () => {
    await refused('case-1', 'sub-1', 'ADULT_UNDER_18');
    const results = await Promise.allSettled([store.file('case-1', 'sub-1', 1000), store.file('case-1', 'sub-1', 1000)]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    await expect(store.file('case-1', 'sub-1', 2000)).rejects.toThrow(/already/);
  });

  it('RED (TOK-REV-2 3): a reviewer whose own subject is the case subject cannot decide', async () => {
    await refused('case-1', 'sub-1', 'ADULT_DOB_UNREADABLE');
    const c = await store.file('case-1', 'sub-1', 1000);
    await expect(store.decide(c.contestId, { id: 'admin-x', sub: 'sub-1' }, 'overturn', 2000)).rejects.toThrow(/own case/);
    const d = await store.decide(c.contestId, A, 'overturn', 2000);
    expect(d.state).toBe('overturned');
    expect(await store.isOverturned(c.contestId)).toBe(true);
  });

  it('a duplicate-person refusal needs two distinct reviewers to overturn', async () => {
    await refused('case-1', 'sub-1', 'DEDUP_DUPLICATE');
    const c = await store.file('case-1', 'sub-1', 1000);
    expect((await store.decide(c.contestId, A, 'overturn', 2000)).state).toBe('overturn-proposed');
    expect(await store.isOverturned(c.contestId)).toBe(false);
    await expect(store.decide(c.contestId, A, 'overturn', 3000)).rejects.toThrow(/second reviewer/);
    expect((await store.decide(c.contestId, B, 'overturn', 3000)).state).toBe('overturned');
    expect(await store.isOverturned(c.contestId)).toBe(true);
  });

  it('a renewal-with-a-new-secret refusal cannot be overturned (recovery path instead)', async () => {
    await refused('case-1', 'sub-1', 'DEDUP_RENEWAL_SECRET');
    const c = await store.file('case-1', 'sub-1', 1000);
    await expect(store.decide(c.contestId, A, 'overturn', 2000)).rejects.toThrow(/recovery/);
    expect((await store.decide(c.contestId, A, 'uphold', 2000)).state).toBe('upheld');
  });

  it('a decided contest is closed; a new one may follow', async () => {
    await refused('case-1', 'sub-1', 'ADULT_UNDER_18');
    const c = await store.file('case-1', 'sub-1', 1000);
    await store.decide(c.contestId, A, 'uphold', 2000);
    await expect(store.decide(c.contestId, B, 'overturn', 3000)).rejects.toThrow(/closed/);
    await expect(store.file('case-1', 'sub-1', 4000)).resolves.toMatchObject({ state: 'open' });
  });

  it('lists open contests for reviewers, ids and codes only', async () => {
    await refused('case-1', 'sub-1', 'ADULT_UNDER_18');
    await refused('case-2', 'sub-2', 'DEDUP_DUPLICATE');
    await store.file('case-1', 'sub-1', 1000);
    await store.file('case-2', 'sub-2', 1100);
    const open = await store.listOpen();
    expect(open.map((o) => [o.caseId, o.code])).toEqual([['case-1', 'ADULT_UNDER_18'], ['case-2', 'DEDUP_DUPLICATE']]);
  });

  it('review TOK-REV-2 4: isOverturned rejects a one-reviewer overturn written straight to the DB', async () => {
    const pool = new (newDb().adapters.createPg().Pool)();
    const st = new ContestStore(pool);
    await st.ensureSchema();
    await st.recordRefusal('case-1', 'sub-1', 'DEDUP_DUPLICATE', 500);
    const c = await st.file('case-1', 'sub-1', 1000);
    await pool.query(`UPDATE kyc_contests SET state = 'overturned', first_reviewer = 'admin-a', decided_by = 'admin-a' WHERE contest_id = $1`, [c.contestId]);
    expect(await st.isOverturned(c.contestId)).toBe(false);
  });
});
