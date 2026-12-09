/**
 * The attestor client against an in-memory model of AttestorRegistry (bytes-digest ABI,
 * test/helpers/attestor-registry-model.ts). Every expected root is a Rust citrate-stark vector
 * (test/helpers/stark-vectors.ts). Synthetic commitments only.
 */
import { describe, expect, it } from 'vitest';
import { getAddress, type Address, type Hex } from 'viem';
import { AttestorClient, AttestorHalted, MemoryOutbox, type AttestorOutbox } from '../../src/attestor/attestor-client.js';
import { SCOPE_KYB_ORG, SCOPE_KYC_INDIVIDUAL as KYC, type Scope } from '../../src/attestor/registry-port.js';
import { ZERO_DIGEST } from '../../src/attestor/stark-tree.js';
import { AttestorRegistryModel } from '../helpers/attestor-registry-model.js';
import { A, B, C, D, E, ROOT_A, ROOT_AB, ROOT_ABC, ROOT_ABC_B_REVOKED, ROOT_ABCDE_A_E_REVOKED } from '../helpers/stark-vectors.js';

const ATT: Address = getAddress('0x00000000000000000000000000000000000a77e5');

function setup(opts: { maxBatch?: number; maxAttempts?: number; outbox?: AttestorOutbox; model?: AttestorRegistryModel; attestor?: Address } = {}) {
  const attestor = opts.attestor ?? ATT;
  const model = opts.model ?? new AttestorRegistryModel();
  if (!model.active.has(attestor)) model.addAttestor(attestor, KYC);
  const sleeps: number[] = [];
  const outbox = opts.outbox ?? new MemoryOutbox();
  const client = AttestorClient.create({
    attestor,
    registry: model.port(attestor),
    outbox,
    options: { maxBatch: opts.maxBatch, maxAttempts: opts.maxAttempts ?? 3, sleep: async (ms) => void sleeps.push(ms) },
  });
  return { client, model, attestor, sleeps, outbox };
}

async function enqueueAll(client: AttestorClient, cs: Hex[], scope: Scope = KYC) {
  for (const c of cs) await client.enqueueCommit(scope, c);
}

describe('construction', () => {
  it('refuses to build without an explicit outbox (no silent in-memory default for revocations)', () => {
    const model = new AttestorRegistryModel();
    expect(() => AttestorClient.create({ attestor: ATT, registry: model.port(ATT) } as never)).toThrow(/needs an outbox/);
  });

  it('bounds the batch so one UserOp stays under the sponsor callData cap', () => {
    const model = new AttestorRegistryModel();
    const mk = (maxBatch: number) => () => AttestorClient.create({ attestor: ATT, registry: model.port(ATT), outbox: new MemoryOutbox(), options: { maxBatch } });
    expect(mk(65)).toThrow(RangeError);
    expect(mk(0)).toThrow(RangeError);
    expect(mk(64)).not.toThrow();
  });

  it('refuses a non-canonical or zero commitment before it reaches the outbox', async () => {
    const { client, outbox } = setup();
    await expect(client.enqueueCommit(KYC, ZERO_DIGEST)).rejects.toThrow();
    await expect(client.enqueueCommit(KYC, `0x7f000001${A.slice(10)}` as Hex)).rejects.toThrow();
    expect(await outbox.pending(KYC)).toEqual({ adds: [], revokes: [] });
  });
});

describe('batch commits', () => {
  it('posts the Rust root of the batch and empties the outbox', async () => {
    const { client, model, attestor, outbox } = setup();
    await enqueueAll(client, [A, B, C]);
    const r = await client.flush(KYC);
    expect(r.landed).toEqual([expect.objectContaining({ fn: 'commit', size: 3, newRoot: ROOT_ABC, attempts: 1 })]);
    expect(model.tree(attestor, KYC).state.root).toBe(ROOT_ABC);
    expect(await outbox.pending(KYC)).toEqual({ adds: [], revokes: [] });
  });

  it('splits by maxBatch, each root posted once, and ends at the same root', async () => {
    const { client, model, attestor } = setup({ maxBatch: 2 });
    await enqueueAll(client, [A, B, C]);
    const r = await client.flush(KYC);
    expect(r.landed.map((l) => l.size)).toEqual([2, 1]);
    expect(model.sent.map((c) => c.newRoot)).toEqual([ROOT_AB, ROOT_ABC]);
    expect(model.tree(attestor, KYC).state.root).toBe(ROOT_ABC);
  });

  it('is idempotent: a duplicate enqueue (any hex case) or a commitment already on chain sends nothing new', async () => {
    const { client, model } = setup();
    await enqueueAll(client, [A, A.toUpperCase().replace('0X', '0x') as Hex, B]);
    await client.flush(KYC);
    expect(model.sent).toHaveLength(1);
    expect(model.sent[0]!.commitments).toEqual([A, B]);
    await client.enqueueCommit(KYC, A);
    const r = await client.flush(KYC);
    expect(r.dropped).toEqual([{ commitment: A, reason: 'already-on-chain' }]);
    expect(model.sent).toHaveLength(1);
  });

  it('keeps scopes apart', async () => {
    const { client, model, attestor } = setup();
    model.addAttestor(attestor, KYC | SCOPE_KYB_ORG);
    await client.enqueueCommit(SCOPE_KYB_ORG, A);
    await client.enqueueCommit(KYC, B);
    await client.flush(KYC);
    expect(model.tree(attestor, KYC).state.count).toBe(1n);
    expect(model.tree(attestor, SCOPE_KYB_ORG).state.count).toBe(0n);
  });
});

describe('revocation by leaf removal', () => {
  it('zeroes the leaf and posts the Rust revoked root; revocations go first', async () => {
    const { client, model, attestor } = setup();
    await enqueueAll(client, [A, B, C]);
    await client.flush(KYC);
    await client.enqueueRevoke(KYC, B);
    await client.enqueueCommit(KYC, D);
    const r = await client.flush(KYC);
    expect(r.landed.map((l) => l.fn)).toEqual(['revoke', 'commit']);
    expect(r.landed[0]!.newRoot).toBe(ROOT_ABC_B_REVOKED);
    const t = model.tree(attestor, KYC).state;
    expect(t.revoked).toBe(1n);
    expect(t.count).toBe(4n);
  });

  it('revoking every live leaf posts the zero digest (the empty tree), then new commits build on the zeroed leaves', async () => {
    const { client, model, attestor } = setup();
    await enqueueAll(client, [A]);
    await client.flush(KYC);
    expect(model.tree(attestor, KYC).state.root).toBe(ROOT_A);
    await client.enqueueRevoke(KYC, A);
    const r1 = await client.flush(KYC);
    expect(r1.landed).toEqual([expect.objectContaining({ fn: 'revoke', newRoot: ZERO_DIGEST })]);
    expect(model.tree(attestor, KYC).state.root).toBe(ZERO_DIGEST);
    // Rust: leaves [0, B, C, D, 0] (A and E revoked).
    await enqueueAll(client, [B, C, D, E]);
    await client.flush(KYC);
    await client.enqueueRevoke(KYC, E);
    const r2 = await client.flush(KYC);
    expect(r2.landed[0]!.newRoot).toBe(ROOT_ABCDE_A_E_REVOKED);
  });

  it('drops a revocation of a commitment never added, and cancels add plus revoke before publication', async () => {
    const { client, model } = setup();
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
    const { client, model } = setup();
    await enqueueAll(client, [A, B]);
    await client.flush(KYC);
    await client.enqueueRevoke(KYC, A);
    await client.flush(KYC);
    await client.enqueueRevoke(KYC, A);
    const r = await client.flush(KYC);
    expect(r.dropped).toEqual([{ commitment: A, reason: 'already-revoked' }]);
    expect(model.sent).toHaveLength(2);
  });
});

describe('status (what a member proves against)', () => {
  it('absent, then live with the path to the current root, then revoked', async () => {
    const { client } = setup();
    expect(await client.status(KYC, A)).toEqual({ state: 'absent' });
    await enqueueAll(client, [A, B, C]);
    await client.flush(KYC);
    const s = await client.status(KYC, B);
    expect(s).toMatchObject({ state: 'live', index: 1, root: ROOT_ABC });
    if (s.state === 'live') expect(s.path.siblings).toHaveLength(20);
    await client.enqueueRevoke(KYC, B);
    await client.flush(KYC);
    expect(await client.status(KYC, B)).toEqual({ state: 'revoked', index: 1 });
    expect(await client.status(KYC, A)).toMatchObject({ state: 'live', root: ROOT_ABC_B_REVOKED });
  });

  it('follows a tree another writer moved', async () => {
    const model = new AttestorRegistryModel();
    const one = setup({ model });
    model.execute(ATT, { fn: 'commit', scope: KYC, commitments: [A, B, C], newRoot: ROOT_ABC });
    expect(await one.client.status(KYC, C)).toMatchObject({ state: 'live', index: 2, root: ROOT_ABC });
  });
});

describe('retries and idempotency', () => {
  it('a landed call whose receipt was lost is recognised from the chain log, not resent', async () => {
    const { client, model } = setup();
    model.faults = ['lands-then-timeout'];
    await enqueueAll(client, [A, B, C]);
    const r = await client.flush(KYC);
    expect(r.landed).toEqual([expect.objectContaining({ attempts: 1, newRoot: ROOT_ABC })]);
    expect(model.sent).toHaveLength(1);
  });

  it('a mined call read back from a lagging node is re-read once, not halted or resent', async () => {
    const { client, model } = setup();
    model.staleReads = 1;
    await enqueueAll(client, [A, B, C]);
    const r = await client.flush(KYC);
    expect(r.landed).toEqual([expect.objectContaining({ attempts: 1, newRoot: ROOT_ABC })]);
    expect(model.sent).toHaveLength(1);
  });

  it('a lost call is resent with the same batch and root after a backoff', async () => {
    const { client, model, sleeps } = setup();
    model.faults = ['lost'];
    await enqueueAll(client, [A, B, C]);
    const r = await client.flush(KYC);
    expect(r.landed).toEqual([expect.objectContaining({ attempts: 2, newRoot: ROOT_ABC })]);
    expect(model.sent.map((c) => c.newRoot)).toEqual([ROOT_ABC, ROOT_ABC]);
    expect(sleeps).toHaveLength(1);
  });

  it('gives up after maxAttempts with every item still pending, then succeeds on a later flush', async () => {
    const { client, model, outbox } = setup({ maxAttempts: 2 });
    model.faults = ['lost', 'lost'];
    await enqueueAll(client, [A, B, C]);
    const r = await client.flush(KYC);
    expect(r.gaveUp).toBe(true);
    expect(client.haltReason).toBeUndefined();
    expect((await outbox.pending(KYC)).adds).toHaveLength(3);
    const r2 = await client.flush(KYC);
    expect(r2.landed).toHaveLength(1);
  });

  it('the node refusing eth_call from the attestor (G-19) gives up at once with the cause, no resend, no halt', async () => {
    const { client, model, outbox, sleeps } = setup({ maxAttempts: 5 });
    model.faults = ['call-from-contract-refused', 'call-from-contract-refused'];
    await enqueueAll(client, [A, B]);
    const r = await client.flush(KYC);
    expect(r).toMatchObject({ gaveUp: true, landed: [], lastUnknown: { code: 'eth_call_from_contract_refused' } });
    expect(model.sent).toHaveLength(1);
    expect(sleeps).toHaveLength(0);
    expect(client.haltReason).toBeUndefined();
    expect((await outbox.pending(KYC)).adds).toHaveLength(2);
  });

  it('a paused registry keeps every item pending without halting; the next flush lands', async () => {
    const { client, model, outbox } = setup();
    model.paused = true;
    await enqueueAll(client, [A, B]);
    const r = await client.flush(KYC);
    expect(r).toMatchObject({ paused: true, gaveUp: false, landed: [] });
    expect(client.haltReason).toBeUndefined();
    expect((await outbox.pending(KYC)).adds).toHaveLength(2);
    model.paused = false;
    expect((await client.flush(KYC)).landed[0]).toMatchObject({ newRoot: ROOT_AB });
  });

  it('after a crash between send and record, a fresh client rebuilds from the chain and sends nothing', async () => {
    const model = new AttestorRegistryModel();
    const outbox = new MemoryOutbox();
    const first = setup({ model, outbox });
    await enqueueAll(first.client, [A, B, C]);
    // The batch lands, but the process dies before it removes the items from the outbox.
    model.execute(ATT, { fn: 'commit', scope: KYC, commitments: [A, B, C], newRoot: ROOT_ABC });
    const second = setup({ model, outbox });
    const r = await second.client.flush(KYC);
    expect(r.landed).toHaveLength(0);
    expect(r.dropped.map((d) => d.reason)).toEqual(['already-on-chain', 'already-on-chain', 'already-on-chain']);
    expect(model.sent).toHaveLength(0);
  });

  it('a second writer with the same account moves the tree: the client rebuilds and builds on the new root', async () => {
    const model = new AttestorRegistryModel();
    const one = setup({ model });
    const two = setup({ model });
    await enqueueAll(one.client, [A, B]);
    await one.client.flush(KYC);
    await two.client.enqueueCommit(KYC, C);
    await two.client.flush(KYC);
    await one.client.enqueueRevoke(KYC, B);
    const r = await one.client.flush(KYC);
    expect(r.landed).toEqual([expect.objectContaining({ fn: 'revoke', newRoot: ROOT_ABC_B_REVOKED })]);
  });
});

describe('frozen, diverged and reused roots halt the client', () => {
  it('a removed attestor is frozen: nothing is sent, pending items are kept, later calls throw', async () => {
    const { client, model, attestor, outbox } = setup();
    await enqueueAll(client, [A]);
    model.removeAttestor(attestor);
    await expect(client.flush(KYC)).rejects.toThrow(AttestorHalted);
    expect(client.haltReason).toBe('frozen');
    expect(model.sent).toHaveLength(0);
    expect((await outbox.pending(KYC)).adds).toEqual([A]);
    await expect(client.enqueueCommit(KYC, B)).rejects.toThrow(AttestorHalted);
  });

  it('a guardian freeze between preflight and send halts on the AttestorFrozen revert', async () => {
    const { client, model, attestor } = setup();
    await enqueueAll(client, [A]);
    model.beforeSubmit = () => model.frozen.add(attestor);
    await expect(client.flush(KYC)).rejects.toThrow(/frozen/);
    expect(model.tree(attestor, KYC).state.count).toBe(0n);
  });

  it('removal between preflight and send halts on the NotActiveAttestor revert', async () => {
    const { client, model, attestor } = setup();
    await enqueueAll(client, [A]);
    model.beforeSubmit = () => model.removeAttestor(attestor);
    await expect(client.flush(KYC)).rejects.toThrow(/frozen/);
  });

  it('a scope the attestor does not hold is frozen', async () => {
    const { client } = setup();
    await client.enqueueCommit(SCOPE_KYB_ORG, A);
    await expect(client.flush(SCOPE_KYB_ORG)).rejects.toThrow(/frozen/);
  });

  it('a posted root that does not reproduce from the log halts as diverged', async () => {
    const { client, model } = setup();
    // The attestor key posts a fabricated root (e.g. one that still includes a revoked leaf).
    model.execute(ATT, { fn: 'commit', scope: KYC, commitments: [A, B], newRoot: ROOT_ABC });
    await client.enqueueCommit(KYC, C);
    await expect(client.flush(KYC)).rejects.toThrow(/diverged/);
    expect(model.sent).toHaveLength(0);
  });

  it('an earlier fabricated root halts as diverged even when the current root is honest', async () => {
    const { client, model } = setup();
    model.execute(ATT, { fn: 'commit', scope: KYC, commitments: [A, B, C], newRoot: ROOT_ABC });
    // A revocation whose posted root still includes B (the pre-revocation root re-labelled).
    model.execute(ATT, { fn: 'revoke', scope: KYC, commitments: [B], newRoot: ROOT_AB });
    await expect(client.sync(KYC)).rejects.toThrow(/does not reproduce/);
  });

  it('a next root that was already posted halts before sending', async () => {
    const { client, model, attestor } = setup();
    model.tree(attestor, KYC).roots.add(ROOT_ABC);
    await enqueueAll(client, [A, B, C]);
    await expect(client.flush(KYC)).rejects.toThrow(/root-reused/);
    expect(model.sent).toHaveLength(0);
  });
});
