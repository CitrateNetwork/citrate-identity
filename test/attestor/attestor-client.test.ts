/**
 * TOK1B I2-3: attestor client against an in-memory model of AttestorRegistry
 * (test/helpers/attestor-registry-model.ts, the contract's revert rules at chain#521
 * @8b683c96). Roots are checked against Semaphore v4.14.5 vectors (chain#525 fixtures).
 * Synthetic commitments only.
 */
import { describe, expect, it } from 'vitest';
import type { Address, Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount, sign } from 'viem/accounts';
import { AttestorClient, AttestorHalted, MemoryOutbox, type AttestorOutbox } from '../../src/attestor/attestor-client.js';
import { AttestorKeyError, type AttestorSigningBackend } from '../../src/attestor/attestor-signer.js';
import { LeanIMT } from '../../src/attestor/lean-imt.js';
import { SCOPE_KYB_ORG, SCOPE_KYC_INDIVIDUAL as KYC, type Scope } from '../../src/attestor/registry-port.js';
import { AttestorRegistryModel } from '../helpers/attestor-registry-model.js';

const A = 13187176149728769244101763559390332181682905872547719203790072394306152140768n;
const B = 17130143961006095639028375174637457887738477684763049510070882483269120532541n;
const C = 16178127758529881144770525055816296738098640396110582590178342664896566184883n;
const D = 4236291871924217173372793912262218480689354112663396783948138782400101204536n;
const ROOT_1 = 20064754120617214909245894923431923067017856508346016211948512844588714050609n;
const ROOT_2 = 19155252449873221337118398003384294212534788075382672540586768145911196663256n;
const ROOT_3_A_REVOKED = 21735992294126201580220978745664008134645432063375237074325786406860393892089n;

function testBackend(): AttestorSigningBackend & { address: Address } {
  const pk = generatePrivateKey();
  const acct = privateKeyToAccount(pk);
  return {
    address: acct.address,
    getAddress: async () => acct.address,
    async signDigest(_ref: string, hash: Hex) {
      const s = await sign({ hash, privateKey: pk });
      return { r: s.r, s: s.s, yParity: (s.yParity ?? 0) as 0 | 1 };
    },
  };
}

async function setup(opts: { maxBatch?: number; maxAttempts?: number; outbox?: AttestorOutbox; model?: AttestorRegistryModel; backend?: ReturnType<typeof testBackend> } = {}) {
  const backend = opts.backend ?? testBackend();
  const model = opts.model ?? new AttestorRegistryModel();
  if (!model.active.has(backend.address)) model.addAttestor(backend.address, KYC);
  const sleeps: number[] = [];
  const outbox = opts.outbox ?? new MemoryOutbox();
  const client = await AttestorClient.create(
    { ATTESTOR_SIGNING_KEY_REF: 'kms://test-only/attestor', ATTESTOR_ADDRESS: backend.address },
    {
      backend,
      registryFor: (signer) => {
        expect(signer.address).toBe(backend.address);
        return model.port(signer.address);
      },
      outbox,
      options: { maxBatch: opts.maxBatch, maxAttempts: opts.maxAttempts ?? 3, sleep: async (ms) => void sleeps.push(ms) },
    },
  );
  return { client, model, backend, sleeps, outbox };
}

async function enqueueAll(client: AttestorClient, cs: bigint[], scope: Scope = KYC) {
  for (const c of cs) await client.enqueueCommit(scope, c);
}

describe('fail closed with no key provisioned', () => {
  it('cannot be built without a key reference and a backend; nothing is ever sent', async () => {
    const model = new AttestorRegistryModel();
    let built = 0;
    const registryFor = () => {
      built++;
      return model.port('0x0000000000000000000000000000000000000001');
    };
    await expect(AttestorClient.create({}, { registryFor, outbox: new MemoryOutbox() })).rejects.toThrow(AttestorKeyError);
    await expect(
      AttestorClient.create({ ATTESTOR_SIGNING_KEY_REF: 'kms://k', ATTESTOR_ADDRESS: '0x0000000000000000000000000000000000000001' }, { registryFor, outbox: new MemoryOutbox() }),
    ).rejects.toThrow(/no signing backend/);
    expect(built).toBe(0);
    expect(model.sent).toHaveLength(0);
  });

  it('refuses to build without an explicit outbox (no silent in-memory default for revocations)', async () => {
    const backend = testBackend();
    const model = new AttestorRegistryModel();
    await expect(
      AttestorClient.create(
        { ATTESTOR_SIGNING_KEY_REF: 'kms://test-only/attestor', ATTESTOR_ADDRESS: backend.address },
        { backend, registryFor: (s: { address: Address }) => model.port(s.address) } as never,
      ),
    ).rejects.toThrow(/needs an outbox/);
  });
});

describe('batch commits', () => {
  it('posts the Semaphore root of the batch and empties the outbox', async () => {
    const { client, model, backend, outbox } = await setup();
    await enqueueAll(client, [A, B, C]);
    const r = await client.flush(KYC);
    expect(r.landed).toEqual([expect.objectContaining({ fn: 'commit', size: 3, newRoot: ROOT_1, attempts: 1 })]);
    expect(model.tree(backend.address, KYC).state.root).toBe(ROOT_1);
    expect(await outbox.pending(KYC)).toEqual({ adds: [], revokes: [] });
  });

  it('splits by maxBatch, each root posted once, and ends at the same root', async () => {
    const { client, model, backend } = await setup({ maxBatch: 2 });
    await enqueueAll(client, [A, B, C, D]);
    const r = await client.flush(KYC);
    expect(r.landed.map((l) => l.size)).toEqual([2, 2]);
    expect(model.sent.map((c) => c.newRoot)).toEqual([new LeanIMT([A, B]).root, ROOT_2]);
    expect(model.tree(backend.address, KYC).state.root).toBe(ROOT_2);
  });

  it('is idempotent: a duplicate enqueue or a commitment already on chain sends nothing new', async () => {
    const { client, model } = await setup();
    await enqueueAll(client, [A, A, B]);
    await client.flush(KYC);
    expect(model.sent).toHaveLength(1);
    expect(model.sent[0]!.commitments).toEqual([A, B]);
    await client.enqueueCommit(KYC, A);
    const r = await client.flush(KYC);
    expect(r.dropped).toEqual([{ commitment: A, reason: 'already-on-chain' }]);
    expect(model.sent).toHaveLength(1);
  });

  it('keeps scopes apart', async () => {
    const { client, model, backend } = await setup();
    model.addAttestor(backend.address, KYC | SCOPE_KYB_ORG);
    await client.enqueueCommit(SCOPE_KYB_ORG, A);
    await client.enqueueCommit(KYC, B);
    await client.flush(KYC);
    expect(model.tree(backend.address, KYC).state.count).toBe(1n);
    expect(model.tree(backend.address, SCOPE_KYB_ORG).state.count).toBe(0n);
  });
});

describe('revocation by leaf removal', () => {
  it('zeroes the leaf and posts the Semaphore revoked root; revocations go first', async () => {
    const { client, model, backend } = await setup();
    await enqueueAll(client, [A, B, C, D]);
    await client.flush(KYC);
    expect(model.tree(backend.address, KYC).state.root).toBe(ROOT_2);
    await client.enqueueRevoke(KYC, A);
    const e = 99n;
    await client.enqueueCommit(KYC, e);
    const r = await client.flush(KYC);
    expect(r.landed.map((l) => l.fn)).toEqual(['revoke', 'commit']);
    expect(r.landed[0]!.newRoot).toBe(ROOT_3_A_REVOKED);
    const t = model.tree(backend.address, KYC).state;
    expect(t.revoked).toBe(1n);
    expect(t.count).toBe(5n);
  });

  it('drops a revocation of a commitment never added, and cancels add plus revoke before publication', async () => {
    const { client, model } = await setup();
    await client.enqueueRevoke(KYC, A);
    await client.enqueueCommit(KYC, B);
    await client.enqueueRevoke(KYC, B);
    const r = await client.flush(KYC);
    expect(r.dropped).toEqual(
      expect.arrayContaining([
        { commitment: A, reason: 'unknown-commitment' },
        { commitment: B, reason: 'cancelled' },
      ]),
    );
    expect(model.sent).toHaveLength(0);
  });

  it('a repeated revocation is dropped as already revoked', async () => {
    const { client, model } = await setup();
    await enqueueAll(client, [A, B]);
    await client.flush(KYC);
    await client.enqueueRevoke(KYC, A);
    await client.flush(KYC);
    await client.enqueueRevoke(KYC, A);
    const r = await client.flush(KYC);
    expect(r.dropped).toEqual([{ commitment: A, reason: 'already-revoked' }]);
    expect(model.sent).toHaveLength(2);
  });

  it('never posts root 0: revoking the only leaf is blocked until another commitment lands', async () => {
    const { client, model, outbox } = await setup();
    await enqueueAll(client, [A]);
    await client.flush(KYC);
    await client.enqueueRevoke(KYC, A);
    const r1 = await client.flush(KYC);
    expect(r1.blocked).toEqual([{ commitment: A, reason: 'sole-leaf' }]);
    expect(model.sent).toHaveLength(1);
    expect((await outbox.pending(KYC)).revokes).toEqual([A]);
    await client.enqueueCommit(KYC, B);
    const r2 = await client.flush(KYC);
    expect(r2.landed.map((l) => l.fn)).toEqual(['commit', 'revoke']);
    expect((await outbox.pending(KYC)).revokes).toEqual([]);
  });
});

describe('retries and idempotency', () => {
  it('a landed call whose receipt was lost is recognised from the chain log, not resent', async () => {
    const { client, model } = await setup();
    model.faults = ['lands-then-timeout'];
    await enqueueAll(client, [A, B, C]);
    const r = await client.flush(KYC);
    expect(r.landed).toEqual([expect.objectContaining({ attempts: 1, newRoot: ROOT_1 })]);
    expect(model.sent).toHaveLength(1);
  });

  it('a mined call read back from a lagging node is re-read once, not halted or resent', async () => {
    const { client, model } = await setup();
    model.staleReads = 1;
    await enqueueAll(client, [A, B, C]);
    const r = await client.flush(KYC);
    expect(r.landed).toEqual([expect.objectContaining({ attempts: 1, newRoot: ROOT_1 })]);
    expect(model.sent).toHaveLength(1);
  });

  it('a lost call is resent with the same batch and root after a backoff', async () => {
    const { client, model, sleeps } = await setup();
    model.faults = ['lost'];
    await enqueueAll(client, [A, B, C]);
    const r = await client.flush(KYC);
    expect(r.landed).toEqual([expect.objectContaining({ attempts: 2, newRoot: ROOT_1 })]);
    expect(model.sent.map((c) => c.newRoot)).toEqual([ROOT_1, ROOT_1]);
    expect(sleeps).toHaveLength(1);
  });

  it('gives up after maxAttempts with every item still pending, then succeeds on a later flush', async () => {
    const { client, model, outbox } = await setup({ maxAttempts: 2 });
    model.faults = ['lost', 'lost'];
    await enqueueAll(client, [A, B, C]);
    const r = await client.flush(KYC);
    expect(r.gaveUp).toBe(true);
    expect(client.haltReason).toBeUndefined();
    expect((await outbox.pending(KYC)).adds).toHaveLength(3);
    const r2 = await client.flush(KYC);
    expect(r2.landed).toHaveLength(1);
  });

  it('after a crash between send and record, a fresh client rebuilds from the chain and sends nothing', async () => {
    const model = new AttestorRegistryModel();
    const backend = testBackend();
    const outbox = new MemoryOutbox();
    const first = await setup({ model, backend, outbox });
    await enqueueAll(first.client, [A, B, C]);
    // The batch lands, but the process dies before it removes the items from the outbox.
    model.execute(backend.address, { fn: 'commit', scope: KYC, commitments: [A, B, C], newRoot: ROOT_1 });
    const second = await setup({ model, backend, outbox });
    const r = await second.client.flush(KYC);
    expect(r.landed).toHaveLength(0);
    expect(r.dropped.map((d) => d.reason)).toEqual(['already-on-chain', 'already-on-chain', 'already-on-chain']);
    expect(model.sent).toHaveLength(0);
  });

  it('a second writer with the same key moves the tree: the client rebuilds and builds on the new root', async () => {
    const model = new AttestorRegistryModel();
    const backend = testBackend();
    const one = await setup({ model, backend });
    const two = await setup({ model, backend });
    await enqueueAll(one.client, [A, B, C]);
    await one.client.flush(KYC);
    await two.client.enqueueCommit(KYC, D);
    await two.client.flush(KYC);
    await one.client.enqueueCommit(KYC, 5n);
    const r = await one.client.flush(KYC);
    expect(r.landed).toEqual([expect.objectContaining({ newRoot: new LeanIMT([A, B, C, D, 5n]).root })]);
  });
});

describe('frozen, diverged and reused roots halt the client', () => {
  it('a removed attestor is frozen: nothing is sent, pending items are kept, later calls throw', async () => {
    const { client, model, backend, outbox } = await setup();
    await enqueueAll(client, [A]);
    model.removeAttestor(backend.address);
    await expect(client.flush(KYC)).rejects.toThrow(AttestorHalted);
    expect(client.haltReason).toBe('frozen');
    expect(model.sent).toHaveLength(0);
    expect((await outbox.pending(KYC)).adds).toEqual([A]);
    await expect(client.enqueueCommit(KYC, B)).rejects.toThrow(AttestorHalted);
  });

  it('removal between preflight and send halts on the NotActiveAttestor revert', async () => {
    const { client, model, backend } = await setup();
    await enqueueAll(client, [A]);
    model.beforeSubmit = () => model.removeAttestor(backend.address);
    await expect(client.flush(KYC)).rejects.toThrow(/frozen/);
    expect(model.tree(backend.address, KYC).state.count).toBe(0n);
  });

  it('a scope the attestor does not hold is frozen', async () => {
    const { client } = await setup();
    await client.enqueueCommit(SCOPE_KYB_ORG, A);
    await expect(client.flush(SCOPE_KYB_ORG)).rejects.toThrow(/frozen/);
  });

  it('a posted root that does not reproduce from the log halts as diverged', async () => {
    const { client, model, backend } = await setup();
    // The attestor key posts a fabricated root (e.g. one that still includes a revoked leaf).
    model.execute(backend.address, { fn: 'commit', scope: KYC, commitments: [A, B], newRoot: 12345n });
    await client.enqueueCommit(KYC, C);
    await expect(client.flush(KYC)).rejects.toThrow(/diverged/);
    expect(model.sent).toHaveLength(0);
  });

  it('an earlier fabricated root halts as diverged even when the current root is honest', async () => {
    const { client, model, backend } = await setup();
    model.execute(backend.address, { fn: 'commit', scope: KYC, commitments: [A, B, C, D], newRoot: ROOT_2 });
    // A revocation whose posted root still includes A, then an honest root on top.
    model.execute(backend.address, { fn: 'revoke', scope: KYC, commitments: [A], newRoot: 777n });
    const honest = new LeanIMT([A, B, C, D, 5n]);
    honest.zero(0);
    model.execute(backend.address, { fn: 'commit', scope: KYC, commitments: [5n], newRoot: honest.root });
    await expect(client.sync(KYC)).rejects.toThrow(/posted root 777 does not reproduce/);
  });

  it('a next root that was already posted halts before sending', async () => {
    const { client, model, backend } = await setup();
    model.tree(backend.address, KYC).roots.add(ROOT_1);
    await enqueueAll(client, [A, B, C]);
    await expect(client.flush(KYC)).rejects.toThrow(/root-reused/);
    expect(model.sent).toHaveLength(0);
  });
});
