/**
 * The one-person check fixes each person's SBT person tag at first admission (kyc-dedup.ts).
 * Synthetic identities only.
 */
import { describe, expect, it } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';

import { DedupGate, DedupIndex, type DedupKeySource } from '../../src/kyc-dedup.js';
import { sbtPersonTag } from '../../src/sbt/person-tag.js';

const KEY = randomBytes(32);
const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };
const A = { name: 'Zofia Testowa-Kowal', dob: '1991-04-17', document: { country: 'PL', number: 'XT0000001' } };
const A_OTHER_DOC = { name: 'KOWAL ZOFIA TESTOWA', dob: '1991-04-17', nationalId: { country: 'PL', number: '91041700001' } };
const B = { name: 'Testo Ejemplo Ruiz', dob: '1985-12-02', nationalId: { country: 'ES', number: '00000000T' } };

async function setup() {
  const index = new DedupIndex(new (newDb().adapters.createPg().Pool)());
  await index.ensureSchema();
  return { index, gate: new DedupGate({ index, keySource }) };
}

describe('dedup gate: the SBT person tag', () => {
  it('binds the documents\' tag to a newly admitted person, and only then', async () => {
    const { index, gate } = await setup();
    const v = await gate.check({ documents: [A] });
    expect(v.outcome).toBe('new-person');
    expect(v.sbtPersonTag).toBe(sbtPersonTag(KEY, A.name, A.dob));
    const bound = await gate.commit(v, 1, 'case-1');
    expect(bound.personId).toBeTruthy();
    expect(await gate.sbtPersonTag(bound.personId as string)).toBe(sbtPersonTag(KEY, A.name, A.dob));
    expect(await index.sbtTagOf('p_unknown')).toBeNull();
  });

  it('never re-tags a person, and a second person never takes the tag', async () => {
    const { index, gate } = await setup();
    const a = await gate.commit(await gate.check({ documents: [A] }), 1, 'case-1');
    const pid = a.personId as string;
    const first = await gate.sbtPersonTag(pid);
    expect(await index.bindSbtTag(pid, `0x${'11'.repeat(32)}`, 2)).toBe('kept');
    expect(await gate.sbtPersonTag(pid)).toBe(first);
    const b = await gate.commit(await gate.check({ documents: [B] }), 3, 'case-2');
    expect(await index.bindSbtTag(b.personId as string, first as string, 4)).toBe('kept');
    expect(await index.bindSbtTag('p_new', first as string, 5)).toBe('taken');
    expect(await gate.sbtPersonTag(b.personId as string)).not.toBe(first);
  });

  it('the same person through another document is refused before any second tag', async () => {
    const { gate } = await setup();
    await gate.commit(await gate.check({ documents: [A] }), 1, 'case-1');
    const again = await gate.check({ documents: [A_OTHER_DOC] });
    expect(again.outcome).toBe('refused');
    expect(again.reason).toBe('duplicate-person');
  });

  it('two documents that spell the name differently give one deterministic tag (the smaller)', async () => {
    const { gate } = await setup();
    const X = { name: 'Zofia Testowa-Kowal', dob: '1991-04-17' };
    const Y = { name: 'Zofia Kowal', dob: '1991-04-17' };
    const tx = sbtPersonTag(KEY, X.name, X.dob) as string;
    const ty = sbtPersonTag(KEY, Y.name, Y.dob) as string;
    expect(tx).not.toBe(ty);
    const min = tx < ty ? tx : ty;
    expect((await gate.check({ documents: [X, Y] })).sbtPersonTag).toBe(min);
    expect((await gate.check({ documents: [Y, X] })).sbtPersonTag).toBe(min);
  });

  it('erasure removes the tag with the person', async () => {
    const { index, gate } = await setup();
    const a = await gate.commit(await gate.check({ documents: [A] }), 1, 'case-1');
    await index.erasePerson(a.personId as string);
    expect(await gate.sbtPersonTag(a.personId as string)).toBeNull();
  });
});
