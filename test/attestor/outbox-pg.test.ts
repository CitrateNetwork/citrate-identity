/**
 * TOK1B I2-3: the Postgres outbox keeps pending work across a restart, so a revocation decided
 * before a crash is still published after it. pg-mem, or a real Postgres when
 * IDENTITY_TEST_PG_URL is set (test/helpers/pg.ts). Synthetic commitments only.
 */
import { afterAll, beforeEach, describe, expect, it } from 'vitest';
import { generatePrivateKey, privateKeyToAccount, sign } from 'viem/accounts';
import type { Hex } from 'viem';
import { AttestorClient } from '../../src/attestor/attestor-client.js';
import { PgAttestorOutbox } from '../../src/attestor/outbox-pg.js';
import { SCOPE_KYB_ORG, SCOPE_KYC_INDIVIDUAL as KYC } from '../../src/attestor/registry-port.js';
import { AttestorRegistryModel } from '../helpers/attestor-registry-model.js';
import { testPg } from '../helpers/pg.js';

const A = 13187176149728769244101763559390332181682905872547719203790072394306152140768n;
const B = 17130143961006095639028375174637457887738477684763049510070882483269120532541n;
const C = 16178127758529881144770525055816296738098640396110582590178342664896566184883n;
const ROOT_1 = 20064754120617214909245894923431923067017856508346016211948512844588714050609n;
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

  it('a revocation decided before a restart is published after it', async () => {
    const pk = generatePrivateKey();
    const acct = privateKeyToAccount(pk);
    const backend = {
      getAddress: async () => acct.address,
      async signDigest(_ref: string, hash: Hex) {
        const s = await sign({ hash, privateKey: pk });
        return { r: s.r, s: s.s, yParity: (s.yParity ?? 0) as 0 | 1 };
      },
    };
    const model = new AttestorRegistryModel();
    model.addAttestor(acct.address, KYC);
    const env = { ATTESTOR_SIGNING_KEY_REF: 'kms://test-only/attestor', ATTESTOR_ADDRESS: acct.address };
    const make = async () =>
      AttestorClient.create(env, {
        backend,
        registryFor: (s) => model.port(s.address),
        outbox: await outbox(acct.address),
        options: { sleep: async () => undefined },
      });

    const first = await make();
    for (const c of [A, B, C]) await first.enqueueCommit(KYC, c);
    await first.flush(KYC);
    expect(model.tree(acct.address, KYC).state.root).toBe(ROOT_1);
    await first.enqueueRevoke(KYC, A);
    // The process stops here, before the next flush.

    const second = await make();
    const r = await second.flush(KYC);
    expect(r.landed.map((l) => l.fn)).toEqual(['revoke']);
    expect(model.tree(acct.address, KYC).state.revoked).toBe(1n);
    expect(await (await outbox(acct.address)).pending(KYC)).toEqual({ adds: [], revokes: [] });
  });
});
