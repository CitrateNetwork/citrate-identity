/**
 * TOK1B I2-3: the Postgres outbox keeps pending work across a restart, so a revocation decided
 * before a crash is still published after it. pg-mem, or a real Postgres when
 * IDENTITY_TEST_PG_URL is set (test/helpers/pg.ts). Synthetic 48-byte STARK commitments only.
 */
import { afterAll, beforeEach, describe, expect, it } from 'vitest';
import { getAddress, type Address, type Hex } from 'viem';
import { AttestorClient } from '../../src/attestor/attestor-client.js';
import { PgAttestorOutbox } from '../../src/attestor/outbox-pg.js';
import { SCOPE_KYB_ORG, SCOPE_KYC_INDIVIDUAL as KYC } from '../../src/attestor/registry-port.js';
import { ZERO_DIGEST } from '../../src/attestor/stark-tree.js';
import { AttestorRegistryModel } from '../helpers/attestor-registry-model.js';
import { testPg } from '../helpers/pg.js';
import { A, B, C, ROOT_ABC } from '../helpers/stark-vectors.js';

const ATT = '0x00000000000000000000000000000000000a77e5';
const OTHER = '0x00000000000000000000000000000000000b0b00';

const db = testPg();
afterAll(() => db.close());
const pool = db.pool as never;
// One schema creation per fresh database (pg-mem refuses a repeated CREATE TABLE IF NOT
// EXISTS with a composite primary key; real Postgres accepts it).
beforeEach(async () => {
  await db.reset(['attestor_outbox']);
  await new PgAttestorOutbox(pool, ATT).ensureSchema();
});

async function outbox(attestor = ATT, now = () => 1_000) {
  return new PgAttestorOutbox(pool, attestor as `0x${string}`, now);
}

describe('PgAttestorOutbox', () => {
  it('keeps FIFO order, is idempotent, and separates scopes, operations and attestors', async () => {
    const o = await outbox();
    await o.add(KYC, 'commit', B);
    await o.add(KYC, 'commit', A);
    await o.add(KYC, 'commit', B);
    await o.add(KYC, 'revoke', C);
    await o.add(SCOPE_KYB_ORG, 'commit', C);
    const other = await outbox(OTHER);
    await other.add(KYC, 'commit', C);
    expect(await o.pending(KYC)).toEqual({ adds: [B, A], revokes: [C] });
    expect(await o.pending(SCOPE_KYB_ORG)).toEqual({ adds: [C], revokes: [] });
    await o.remove(KYC, 'commit', [B]);
    expect(await o.pending(KYC)).toEqual({ adds: [A], revokes: [C] });
    expect(await other.pending(KYC)).toEqual({ adds: [C], revokes: [] });
  });

  it('reports revocations waiting longer than the limit, and keeps the first enqueue time', async () => {
    let t = 1_000;
    const o = await outbox(ATT, () => t);
    await o.add(KYC, 'revoke', A);
    t = 5_000;
    await o.add(KYC, 'revoke', A); // re-enqueue must not reset the clock
    await o.add(KYC, 'revoke', B);
    t = 10_000;
    expect(await o.overdue('revoke', 6_000)).toEqual([{ scope: KYC, commitment: A, waitedMs: 9_000 }]);
    expect(await o.overdue('commit', 0)).toEqual([]);
  });

  it('stores canonical lowercase hex and refuses anything else; reports the oldest pending item', async () => {
    let t = 1_000;
    const o = await outbox(ATT, () => t);
    await o.add(KYC, 'commit', A.toUpperCase().replace('0X', '0x') as Hex);
    t = 2_000;
    await o.add(KYC, 'commit', B);
    expect(await o.pending(KYC)).toEqual({ adds: [A, B], revokes: [] });
    await expect(o.add(KYC, 'commit', ZERO_DIGEST)).rejects.toThrow(/canonical/);
    await expect(o.add(KYC, 'commit', '0x1234' as Hex)).rejects.toThrow(/canonical/);
    expect(await o.oldest(KYC, 'commit')).toBe(1_000);
    expect(await o.oldest(KYC, 'revoke')).toBeUndefined();
    await o.remove(KYC, 'commit', [A.toUpperCase().replace('0X', '0x') as Hex]);
    expect(await o.oldest(KYC, 'commit')).toBe(2_000);
  });

  it('a revocation decided before a restart is published after it', async () => {
    const acct = { address: getAddress('0x00000000000000000000000000000000000c0c0a') as Address };
    const model = new AttestorRegistryModel();
    model.addAttestor(acct.address, KYC);
    const make = async () =>
      AttestorClient.create({
        attestor: acct.address,
        registry: model.port(acct.address),
        outbox: await outbox(acct.address),
        options: { sleep: async () => undefined },
      });

    const first = await make();
    for (const c of [A, B, C]) await first.enqueueCommit(KYC, c);
    await first.flush(KYC);
    expect(model.tree(acct.address, KYC).state.root).toBe(ROOT_ABC);
    await first.enqueueRevoke(KYC, A);
    // The process stops here, before the next flush.

    const second = await make();
    const r = await second.flush(KYC);
    expect(r.landed.map((l) => l.fn)).toEqual(['revoke']);
    expect(model.tree(acct.address, KYC).state.revoked).toBe(1n);
    expect(await (await outbox(acct.address)).pending(KYC)).toEqual({ adds: [], revokes: [] });
  });
});
