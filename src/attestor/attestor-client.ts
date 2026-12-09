/**
 * The attestor client (TOK1B I2-3, B21 STARK model). It publishes the attestor's member
 * commitments to AttestorRegistry in batches, and revokes by zeroing the leaf and posting the
 * new root. Commitments and roots are 48-byte Poseidon2-KoalaBear digests (`stark-tree.ts`, the
 * tree AIR_MEMBERSHIP_V2 proves against through precompile 0x0131).
 *
 * Contract rules it must live with (citrate-chain main, AttestorRegistry.sol):
 *   - each root can be posted ONCE (`RootAlreadyUsed`), so a retry never reposts an old root;
 *   - a removed or guardian-frozen attestor cannot commit (`NotActiveAttestor`,
 *     `AttestorFrozen`): the client halts and keeps every pending item;
 *   - revoking the last live leaf posts the zero digest (the empty tree, never a known root);
 *   - `commit` is the contract's named pause target: while paused, the client keeps its items
 *     and tries again on the next flush (no halt);
 *   - the registry keeps keccak chains over every added and every revoked commitment. After
 *     any send, whatever the transport said, the client reads the chain state and compares it
 *     with the state its batch must produce. Equal means landed (so a lost receipt, a resend or
 *     a crash between send and record is idempotent); unchanged means retry; anything else
 *     means another writer moved the tree, and the client rebuilds its mirror from the chain
 *     log before planning again.
 *
 * The mirror is rebuilt from `CommitmentsAdded` / `CommitmentsRevoked` and every posted root is
 * recomputed. A root that does not reproduce halts the client (`diverged`): that is the
 * off-chain check the registry's trust model relies on (a fabricated root re-including a
 * revoked leaf).
 *
 * The registry port carries the sender (the attestor's hybrid PQAccount, UserOps only;
 * `registry-userop.ts`). {@link AttestorClient.create} refuses to build without a durable outbox.
 *
 * Data: commitments are hiding member commitments (public on chain anyway). This module stores
 * and reports nothing else, and never logs.
 */

import { getAddress, type Address, type Hex } from 'viem';
import { StarkTree, TreeError, canonicalCommitment, isZeroDigest, ZERO_DIGEST, type StarkPath } from './stark-tree.js';
import {
  ZERO_LOG,
  logChain,
  sameTree,
  type AttestorRegistryPort,
  type RegistryCall,
  type RegistryRevert,
  type Scope,
  type TreeEvent,
  type TreeState,
  type UnknownCode,
} from './registry-port.js';

export type HaltReason =
  /** The attestor is removed, frozen or lost the scope. */
  | 'frozen'
  /** The chain log does not reproduce (a posted root or log does not match the mirror). */
  | 'diverged'
  /** The next root was already posted once; the registry would refuse it forever. */
  | 'root-reused'
  /** The registry refused the call for a reason a retry cannot fix. */
  | 'rejected';

export class AttestorHalted extends Error {
  constructor(readonly reason: HaltReason, detail: string) {
    super(`attestor client halted (${reason}): ${detail}`);
    this.name = 'AttestorHalted';
  }
}

/**
 * Durable queue of work not yet on chain. Production uses {@link PgAttestorOutbox}
 * (`outbox-pg.ts`); {@link MemoryOutbox} is for tests and is never a default.
 */
export interface AttestorOutbox {
  pending(scope: Scope): Promise<{ adds: Hex[]; revokes: Hex[] }>;
  add(scope: Scope, fn: RegistryCall['fn'], commitment: Hex): Promise<void>;
  remove(scope: Scope, fn: RegistryCall['fn'], commitments: readonly Hex[]): Promise<void>;
  /** Enqueue time (ms) of the oldest pending item of `fn`, if any (root cadence). */
  oldest(scope: Scope, fn: RegistryCall['fn']): Promise<number | undefined>;
}

export class MemoryOutbox implements AttestorOutbox {
  private readonly q = new Map<string, Map<Hex, number>>();
  constructor(private readonly now: () => number = Date.now) {}
  private set(scope: Scope, fn: RegistryCall['fn']): Map<Hex, number> {
    const k = `${scope}:${fn}`;
    let s = this.q.get(k);
    if (!s) this.q.set(k, (s = new Map()));
    return s;
  }
  async pending(scope: Scope) {
    return { adds: [...this.set(scope, 'commit').keys()], revokes: [...this.set(scope, 'revoke').keys()] };
  }
  async add(scope: Scope, fn: RegistryCall['fn'], c: Hex) {
    const s = this.set(scope, fn);
    if (!s.has(c)) s.set(c, this.now());
  }
  async remove(scope: Scope, fn: RegistryCall['fn'], cs: readonly Hex[]) {
    const s = this.set(scope, fn);
    for (const c of cs) s.delete(c);
  }
  async oldest(scope: Scope, fn: RegistryCall['fn']) {
    const ts = [...this.set(scope, fn).values()];
    return ts.length ? Math.min(...ts) : undefined;
  }
}

export interface LandedBatch {
  fn: RegistryCall['fn'];
  size: number;
  newRoot: Hex;
  txHash?: string;
  attempts: number;
}

export interface FlushReport {
  scope: Scope;
  landed: LandedBatch[];
  /** Dropped as already done on chain, cancelled, or revocations of unknown commitments. */
  dropped: { commitment: Hex; reason: 'already-on-chain' | 'already-revoked' | 'cancelled' | 'unknown-commitment' }[];
  /** Kept pending: the retry budget ran out with the chain unchanged. */
  gaveUp: boolean;
  /** Kept pending: the registry is paused or not sealed yet (no halt; the next flush retries). */
  paused: boolean;
  /** Why the last send of a batch that did not land was inconclusive (set when `gaveUp`). */
  lastUnknown?: { cause: string; code?: UnknownCode };
}

/** Where a commitment stands in the attestor's tree, as the chain says right now. */
export type CommitmentStatus =
  | { state: 'absent' }
  | { state: 'revoked'; index: number }
  | { state: 'live'; index: number; root: Hex; path: StarkPath };

export interface AttestorClientOptions {
  /** Upper bound on commitments per UserOp. */
  maxBatch?: number;
  /** Sends per batch before giving up for this flush (items stay pending). */
  maxAttempts?: number;
  /** Delay before attempt n (n >= 2). */
  backoffMs?: (attempt: number) => number;
  sleep?: (ms: number) => Promise<void>;
}

interface Mirror {
  tree: StarkTree;
  state: TreeState;
}

/** Most commitments one UserOp carries: 64 x 128 bytes of calldata stays far under the sponsor's 16 KiB cap. */
export const MAX_BATCH_CEILING = 64;

const EMPTY: TreeState = { root: ZERO_DIGEST, count: 0n, log: ZERO_LOG, revoked: 0n, revLog: ZERO_LOG };
const RETRYABLE: ReadonlySet<RegistryRevert> = new Set(['AlreadyCommitted', 'AlreadyRevoked', 'RootAlreadyUsed', 'UnknownCommitment']);
const FROZEN: ReadonlySet<RegistryRevert> = new Set(['NotActiveAttestor', 'AttestorFrozen', 'OutOfScope']);
const PAUSED: ReadonlySet<RegistryRevert> = new Set(['ContractPaused', 'NotSealed']);

export class AttestorClient {
  private readonly mirrors = new Map<Scope, Mirror>();
  private halted: AttestorHalted | undefined;
  private lock: Promise<unknown> = Promise.resolve();
  private readonly maxBatch: number;
  private readonly maxAttempts: number;
  private readonly backoffMs: (n: number) => number;
  private readonly sleep: (ms: number) => Promise<void>;

  private constructor(
    readonly attestor: Address,
    private readonly registry: AttestorRegistryPort,
    private readonly outbox: AttestorOutbox,
    opts: AttestorClientOptions,
  ) {
    this.maxBatch = opts.maxBatch ?? 32;
    this.maxAttempts = opts.maxAttempts ?? 5;
    this.backoffMs = opts.backoffMs ?? ((n) => Math.min(60_000, 1_000 * 2 ** (n - 2)));
    this.sleep = opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    if (!Number.isInteger(this.maxBatch) || this.maxBatch < 1 || this.maxBatch > MAX_BATCH_CEILING) {
      throw new RangeError(`maxBatch must be an integer in 1..${MAX_BATCH_CEILING}`);
    }
    if (!Number.isInteger(this.maxAttempts) || this.maxAttempts < 1) throw new RangeError('maxAttempts must be a positive integer');
  }

  /**
   * The only way to build a client. `registry` sends as `attestor` (the governed-in attestor
   * account); `outbox` must be durable in production (pending revocations live there).
   */
  static create(deps: {
    attestor: Address;
    registry: AttestorRegistryPort;
    outbox: AttestorOutbox;
    options?: AttestorClientOptions;
  }): AttestorClient {
    if (!deps.outbox) {
      throw new TypeError('AttestorClient.create needs an outbox (a durable store in production); refusing a silent in-memory default');
    }
    if (!deps.registry) throw new TypeError('AttestorClient.create needs a registry port');
    return new AttestorClient(getAddress(deps.attestor), deps.registry, deps.outbox, deps.options ?? {});
  }

  get haltReason(): HaltReason | undefined {
    return this.halted?.reason;
  }

  /** Queues a commitment for the next batch. Idempotent. */
  async enqueueCommit(scope: Scope, commitment: Hex): Promise<void> {
    this.assertLive();
    await this.outbox.add(scope, 'commit', commitmentOrThrow(commitment));
  }

  /** Queues a revocation (leaf removal). Idempotent. */
  async enqueueRevoke(scope: Scope, commitment: Hex): Promise<void> {
    this.assertLive();
    await this.outbox.add(scope, 'revoke', commitmentOrThrow(commitment));
  }

  /** Rebuilds the mirror from the chain log and checks every posted root. */
  async sync(scope: Scope): Promise<void> {
    await this.serial(async () => {
      this.assertLive();
      await this.rebuild(scope);
    });
  }

  /**
   * Where `commitment` stands in the chain's current tree; for a live leaf, its path against
   * the root the registry holds now (what the member proves against).
   */
  async status(scope: Scope, commitment: Hex): Promise<CommitmentStatus> {
    const c = commitmentOrThrow(commitment);
    return this.serial(async () => {
      this.assertLive();
      await this.ensureMirror(scope);
      const { tree, state } = this.mirrors.get(scope)!;
      const at = tree.indexOf(c);
      if (at < 0) return { state: 'absent' };
      if (tree.isRevoked(at)) return { state: 'revoked', index: at };
      return { state: 'live', index: at, root: state.root, path: tree.path(at) };
    });
  }

  /** Publishes everything pending in `scope`: revocations first, then additions. */
  async flush(scope: Scope): Promise<FlushReport> {
    return this.serial(() => this.flushLocked(scope));
  }

  // ── internals ────────────────────────────────────────────────────────────

  private async flushLocked(scope: Scope): Promise<FlushReport> {
    this.assertLive();
    const report: FlushReport = { scope, landed: [], dropped: [], gaveUp: false, paused: false };
    await this.preflight(scope);
    await this.ensureMirror(scope);

    for (let plan = 0; plan < this.maxAttempts; plan++) {
      const { adds, revokes } = await this.normalise(scope, report);
      if (adds.length === 0 && revokes.length === 0) return report;

      // Revocations first: they count against the revocation time limit (INV-W1 / INV-I7).
      const phases: [RegistryCall['fn'], Hex[]][] = [
        ['revoke', revokes],
        ['commit', adds],
      ];
      let replan = false;
      for (const [fn, items] of phases) {
        for (let i = 0; i < items.length && !replan; i += this.maxBatch) {
          const batch = items.slice(i, i + this.maxBatch);
          const r = await this.sendBatch(scope, fn, batch, report);
          if (r === 'replan') replan = true;
          if (r === 'gave-up' || r === 'paused') {
            report.gaveUp = r === 'gave-up';
            report.paused = r === 'paused';
            return report;
          }
        }
        if (replan) break;
      }
      if (!replan) return report;
    }
    report.gaveUp = true;
    return report;
  }

  /** Drops what the chain already reflects and cancels add + revoke pairs not yet published. */
  private async normalise(scope: Scope, report: FlushReport): Promise<{ adds: Hex[]; revokes: Hex[] }> {
    const { tree } = this.mirrors.get(scope)!;
    const p = await this.outbox.pending(scope);
    const pendingAdds = new Set(p.adds);
    const adds: Hex[] = [];
    const revokes: Hex[] = [];
    const doneAdds: Hex[] = [];
    const doneRevokes: Hex[] = [];

    for (const c of p.revokes) {
      const at = tree.indexOf(c);
      if (at >= 0) {
        if (tree.isRevoked(at)) {
          doneRevokes.push(c);
          report.dropped.push({ commitment: c, reason: 'already-revoked' });
        } else revokes.push(c);
      } else if (pendingAdds.has(c)) {
        // Never published: cancel both sides, nothing goes on chain.
        pendingAdds.delete(c);
        doneAdds.push(c);
        doneRevokes.push(c);
        report.dropped.push({ commitment: c, reason: 'cancelled' });
      } else {
        doneRevokes.push(c);
        report.dropped.push({ commitment: c, reason: 'unknown-commitment' });
      }
    }
    for (const c of p.adds) {
      if (!pendingAdds.has(c)) continue;
      if (tree.indexOf(c) >= 0) {
        doneAdds.push(c);
        report.dropped.push({ commitment: c, reason: 'already-on-chain' });
      } else adds.push(c);
    }
    if (doneAdds.length) await this.outbox.remove(scope, 'commit', doneAdds);
    if (doneRevokes.length) await this.outbox.remove(scope, 'revoke', doneRevokes);
    return { adds, revokes };
  }

  private async sendBatch(
    scope: Scope,
    fn: RegistryCall['fn'],
    batch: Hex[],
    report: FlushReport,
  ): Promise<'landed' | 'replan' | 'gave-up' | 'paused'> {
    const mirror = this.mirrors.get(scope)!;
    for (let attempt = 1; attempt <= this.maxAttempts; attempt++) {
      if (attempt > 1) await this.sleep(this.backoffMs(attempt));
      const pre = mirror.state;
      const mark = mirror.tree.mark();
      const expected = apply(mirror.tree, pre, fn, batch);
      if (!isZeroDigest(expected.root) && (await this.registry.rootKnown(this.attestor, scope, expected.root))) {
        mirror.tree.rollback(mark);
        throw this.halt('root-reused', `root ${expected.root} was already posted`);
      }

      const outcome = await this.registry.submit({ fn, scope, commitments: batch, newRoot: expected.root });
      if (outcome.kind === 'unknown') report.lastUnknown = { cause: outcome.cause, ...(outcome.code ? { code: outcome.code } : {}) };
      let chain = await this.registry.treeState(this.attestor, scope);
      if (outcome.kind === 'mined' && sameTree(chain, pre)) {
        // A mined receipt with an unchanged read: the RPC may serve a lagging node. Re-read once.
        await this.sleep(this.backoffMs(2));
        chain = await this.registry.treeState(this.attestor, scope);
      }

      if (sameTree(chain, expected)) {
        mirror.tree.commit();
        mirror.state = expected;
        await this.outbox.remove(scope, fn, batch);
        report.landed.push({ fn, size: batch.length, newRoot: expected.root, txHash: outcome.txHash, attempts: attempt });
        return 'landed';
      }
      mirror.tree.rollback(mark);

      if (outcome.kind === 'reverted' && FROZEN.has(outcome.error)) {
        throw this.halt('frozen', `registry refused ${fn}: ${outcome.error}`);
      }
      if (!sameTree(chain, pre)) {
        // Someone else moved the tree (or an earlier attempt landed in another form):
        // rebuild from the chain log and plan again from the truth.
        await this.rebuild(scope);
        return 'replan';
      }
      if (outcome.kind === 'reverted' && PAUSED.has(outcome.error)) return 'paused';
      if (outcome.kind === 'mined') throw this.halt('diverged', `${fn} mined but the tree state did not change`);
      if (outcome.kind === 'reverted' && !RETRYABLE.has(outcome.error)) {
        throw this.halt('rejected', `registry refused ${fn}: ${outcome.error}`);
      }
      if (outcome.kind === 'reverted') {
        // A state-dependent revert with the chain unchanged: our view may be stale.
        await this.rebuild(scope);
        return 'replan';
      }
      // 'unknown' with the chain unchanged: safe to resend the same batch and root, unless the
      // cause is one a resend cannot fix (the node refusing the simulation): stop for this flush.
      if (outcome.kind === 'unknown' && outcome.code === 'eth_call_from_contract_refused') return 'gave-up';
    }
    return 'gave-up';
  }

  private async preflight(scope: Scope): Promise<void> {
    const [active, scoped] = await Promise.all([
      this.registry.isActive(this.attestor),
      this.registry.hasScope(this.attestor, scope),
    ]);
    if (!active) throw this.halt('frozen', 'attestor is not active in AttestorRegistry');
    if (!scoped) throw this.halt('frozen', `attestor does not hold scope ${scope} (or is frozen)`);
  }

  private async ensureMirror(scope: Scope): Promise<void> {
    const m = this.mirrors.get(scope);
    if (m && sameTree(await this.registry.treeState(this.attestor, scope), m.state)) return;
    await this.rebuild(scope);
  }

  private async rebuild(scope: Scope): Promise<void> {
    // The log and the state are two reads; a block landing between them is retried once
    // before the mismatch counts as divergence.
    for (let pass = 0; ; pass++) {
      const events = await this.registry.history(this.attestor, scope);
      let tree: StarkTree;
      let state: TreeState;
      try {
        ({ tree, state } = replay(events));
      } catch (err) {
        this.mirrors.delete(scope);
        throw this.halt('diverged', err instanceof Error ? err.message : String(err));
      }
      const chain = await this.registry.treeState(this.attestor, scope);
      if (sameTree(chain, state)) {
        this.mirrors.set(scope, { tree, state });
        return;
      }
      if (pass >= 1) {
        this.mirrors.delete(scope);
        throw this.halt('diverged', 'chain tree state does not match its own event log');
      }
    }
  }

  private halt(reason: HaltReason, detail: string): AttestorHalted {
    this.halted = new AttestorHalted(reason, detail);
    return this.halted;
  }

  private assertLive(): void {
    if (this.halted) throw this.halted;
  }

  private serial<T>(f: () => Promise<T>): Promise<T> {
    const run = this.lock.then(f, f);
    this.lock = run.catch(() => undefined);
    return run;
  }
}

/** Rebuilds the tree from the chain log, recomputing and checking every posted root and log. */
export function replay(events: readonly TreeEvent[]): { tree: StarkTree; state: TreeState } {
  const tree = new StarkTree();
  let state = EMPTY;
  for (const e of events) {
    const cs = e.commitments.map((c) => {
      const k = canonicalCommitment(c);
      if (!k) throw new TreeError('the log holds a non-canonical commitment');
      return k;
    });
    if (e.kind === 'added') {
      if (e.firstIndex !== BigInt(tree.size)) throw new TreeError('added batch index gap');
      state = apply(tree, state, 'commit', cs);
      if (state.log.toLowerCase() !== e.log.toLowerCase()) throw new TreeError('commitment log does not reproduce');
    } else {
      state = apply(tree, state, 'revoke', cs);
      if (state.revLog.toLowerCase() !== e.revLog.toLowerCase()) throw new TreeError('revocation log does not reproduce');
    }
    if (state.root !== e.newRoot.toLowerCase()) throw new TreeError(`posted root ${e.newRoot} does not reproduce`);
    tree.commit();
  }
  return { tree, state };
}

/** Applies a batch to the tree and returns the registry state it must produce. */
function apply(tree: StarkTree, s: TreeState, fn: RegistryCall['fn'], cs: readonly Hex[]): TreeState {
  if (fn === 'commit') {
    tree.insertMany(cs);
    return { ...s, root: tree.registryRoot, count: s.count + BigInt(cs.length), log: logChain(s.log, cs) };
  }
  for (const c of cs) {
    const at = tree.indexOf(c);
    if (at < 0) throw new TreeError('revocation of a commitment not in the tree');
    tree.zero(at);
  }
  return { ...s, root: tree.registryRoot, revoked: s.revoked + BigInt(cs.length), revLog: logChain(s.revLog, cs) };
}

function commitmentOrThrow(c: Hex): Hex {
  const k = canonicalCommitment(c);
  if (!k) throw new TreeError('not a canonical non-zero 48-byte commitment');
  return k;
}
