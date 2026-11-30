/**
 * TOK1B I2-3: the attestor client. It publishes the attestor's identity commitments to
 * AttestorRegistry (citrate-chain#521) in batches, and revokes by zeroing the leaf and
 * posting the new root (Semaphore v4 revocation by leaf removal, owner 2026-11-30 05:20Z Q15).
 *
 * Planset: TOK1B 05 ID-S2 I2-3; 02 section 2.2. Contract rules it must live with:
 *   - each root can be posted ONCE (`RootAlreadyUsed`), so a retry never reposts an old root;
 *   - a removed attestor is FROZEN (`NotActiveAttestor`): the client halts and keeps every
 *     pending item, it never retries into a frozen registry entry;
 *   - the registry keeps keccak chains over every added and every revoked commitment. After
 *     any send, whatever the transport said, the client reads the chain state and compares
 *     it with the state its batch must produce. Equal means landed (so a lost receipt, a
 *     resend or a crash between send and record is idempotent); unchanged means retry;
 *     anything else means another writer moved the tree, and the client rebuilds its mirror
 *     from the chain log before planning again.
 *
 * The mirror is rebuilt from `CommitmentsAdded` / `CommitmentsRevoked` and every posted root
 * is recomputed. A root that does not reproduce halts the client (`diverged`): that is the
 * off-chain check the registry's trust model relies on (fabricated root re-including a
 * revoked leaf).
 *
 * Signing is by key reference only (`attestor-signer.ts`). {@link AttestorClient.create} is
 * the only constructor path: with no key provisioned it throws, so nothing is ever sent.
 *
 * Data: commitments are hiding Semaphore identity commitments (public on chain anyway). This
 * module stores and reports nothing else, and never logs.
 */

import type { Address } from 'viem';
import { LeanIMT, TreeError, requireField } from './lean-imt.js';
import { resolveAttestorSigner, type AttestorSigner, type AttestorSigningBackend } from './attestor-signer.js';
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
} from './registry-port.js';

export type HaltReason =
  /** The attestor is removed or lost the scope: the registry freezes it. */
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
 * Durable queue of work not yet on chain. Production injects a durable store (Postgres,
 * follow-up); {@link MemoryOutbox} is for tests and is never a default.
 */
export interface AttestorOutbox {
  pending(scope: Scope): Promise<{ adds: bigint[]; revokes: bigint[] }>;
  add(scope: Scope, fn: RegistryCall['fn'], commitment: bigint): Promise<void>;
  remove(scope: Scope, fn: RegistryCall['fn'], commitments: readonly bigint[]): Promise<void>;
}

export class MemoryOutbox implements AttestorOutbox {
  private readonly q = new Map<string, Set<bigint>>();
  private set(scope: Scope, fn: RegistryCall['fn']): Set<bigint> {
    const k = `${scope}:${fn}`;
    let s = this.q.get(k);
    if (!s) this.q.set(k, (s = new Set()));
    return s;
  }
  async pending(scope: Scope) {
    return { adds: [...this.set(scope, 'commit')], revokes: [...this.set(scope, 'revoke')] };
  }
  async add(scope: Scope, fn: RegistryCall['fn'], c: bigint) {
    this.set(scope, fn).add(c);
  }
  async remove(scope: Scope, fn: RegistryCall['fn'], cs: readonly bigint[]) {
    const s = this.set(scope, fn);
    for (const c of cs) s.delete(c);
  }
}

export interface LandedBatch {
  fn: RegistryCall['fn'];
  size: number;
  newRoot: bigint;
  txHash?: string;
  attempts: number;
}

export interface FlushReport {
  scope: Scope;
  landed: LandedBatch[];
  /** Dropped as already done on chain, cancelled, or revocations of unknown commitments. */
  dropped: { commitment: bigint; reason: 'already-on-chain' | 'already-revoked' | 'cancelled' | 'unknown-commitment' }[];
  /** Kept pending: revoking the only leaf would post root 0, which the registry refuses. */
  blocked: { commitment: bigint; reason: 'sole-leaf' }[];
  /** Kept pending: the retry budget ran out with the chain unchanged. */
  gaveUp: boolean;
}

export interface AttestorClientOptions {
  /** Upper bound on commitments per transaction. */
  maxBatch?: number;
  /** Sends per batch before giving up for this flush (items stay pending). */
  maxAttempts?: number;
  /** Delay before attempt n (n >= 2). */
  backoffMs?: (attempt: number) => number;
  sleep?: (ms: number) => Promise<void>;
}

interface Mirror {
  tree: LeanIMT;
  state: TreeState;
}

const EMPTY: TreeState = { root: 0n, count: 0n, log: ZERO_LOG, revoked: 0n, revLog: ZERO_LOG };
const RETRYABLE: ReadonlySet<RegistryRevert> = new Set(['AlreadyCommitted', 'AlreadyRevoked', 'RootAlreadyUsed', 'UnknownCommitment']);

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
    this.maxBatch = opts.maxBatch ?? 256;
    this.maxAttempts = opts.maxAttempts ?? 5;
    this.backoffMs = opts.backoffMs ?? ((n) => Math.min(60_000, 1_000 * 2 ** (n - 2)));
    this.sleep = opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    if (!Number.isInteger(this.maxBatch) || this.maxBatch < 1) throw new RangeError('maxBatch must be a positive integer');
    if (!Number.isInteger(this.maxAttempts) || this.maxAttempts < 1) throw new RangeError('maxAttempts must be a positive integer');
  }

  /**
   * The only way to build a client. Resolves the signer by reference (fails closed with no
   * key provisioned) and hands it to `registryFor`, so the registry port can only ever send
   * from the governed-in attestor key.
   */
  static async create(
    env: NodeJS.ProcessEnv,
    deps: {
      backend?: AttestorSigningBackend;
      registryFor: (signer: AttestorSigner) => AttestorRegistryPort;
      /** Required: a durable store in production. Pending revocations live here until they land. */
      outbox: AttestorOutbox;
      options?: AttestorClientOptions;
    },
  ): Promise<AttestorClient> {
    if (!deps.outbox) {
      throw new TypeError('AttestorClient.create needs an outbox (a durable store in production); refusing a silent in-memory default');
    }
    const signer = await resolveAttestorSigner(env, { backend: deps.backend });
    return new AttestorClient(signer.address, deps.registryFor(signer), deps.outbox, deps.options ?? {});
  }

  get haltReason(): HaltReason | undefined {
    return this.halted?.reason;
  }

  /** Queues a commitment for the next batch. Idempotent. */
  async enqueueCommit(scope: Scope, commitment: bigint): Promise<void> {
    this.assertLive();
    fieldOrThrow(commitment);
    await this.outbox.add(scope, 'commit', commitment);
  }

  /** Queues a revocation (leaf removal). Idempotent. */
  async enqueueRevoke(scope: Scope, commitment: bigint): Promise<void> {
    this.assertLive();
    fieldOrThrow(commitment);
    await this.outbox.add(scope, 'revoke', commitment);
  }

  /** Rebuilds the mirror from the chain log and checks every posted root. */
  async sync(scope: Scope): Promise<void> {
    await this.serial(async () => {
      this.assertLive();
      await this.rebuild(scope);
    });
  }

  /** Publishes everything pending in `scope`: revocations first, then additions. */
  async flush(scope: Scope): Promise<FlushReport> {
    return this.serial(() => this.flushLocked(scope));
  }

  // ── internals ────────────────────────────────────────────────────────────

  private async flushLocked(scope: Scope): Promise<FlushReport> {
    this.assertLive();
    const report: FlushReport = { scope, landed: [], dropped: [], blocked: [], gaveUp: false };
    await this.preflight(scope);
    await this.ensureMirror(scope);

    for (let plan = 0; plan < this.maxAttempts; plan++) {
      const { adds, revokes } = await this.normalise(scope, report);
      if (adds.length === 0 && revokes.length === 0) return report;

      const mirror = this.mirrors.get(scope)!;
      // Revocations first (they count against the revocation time limit), unless revoking
      // would empty a one-leaf tree to root 0: then additions go first.
      const revokeFirst = !(mirror.tree.size === 1 && adds.length > 0 && revokes.length > 0);
      const phases: [RegistryCall['fn'], bigint[]][] = revokeFirst
        ? [['revoke', revokes], ['commit', adds]]
        : [['commit', adds], ['revoke', revokes]];

      let replan = false;
      for (const [fn, items] of phases) {
        for (let i = 0; i < items.length && !replan; i += this.maxBatch) {
          const batch = items.slice(i, i + this.maxBatch);
          const r = await this.sendBatch(scope, fn, batch, report);
          if (r === 'replan') replan = true;
          if (r === 'gave-up') {
            report.gaveUp = true;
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

  /** Drops what the chain already reflects; cancels add+revoke pairs; finds sole-leaf blocks. */
  private async normalise(scope: Scope, report: FlushReport): Promise<{ adds: bigint[]; revokes: bigint[] }> {
    const { tree } = this.mirrors.get(scope)!;
    const p = await this.outbox.pending(scope);
    const pendingAdds = new Set(p.adds);
    const adds: bigint[] = [];
    const revokes: bigint[] = [];
    const doneAdds: bigint[] = [];
    const doneRevokes: bigint[] = [];

    for (const c of p.revokes) {
      const at = tree.indexOf(c);
      if (at >= 0) {
        if (tree.leaf(at) === 0n) {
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

    // A one-leaf tree whose leaf is revoked with nothing to add would post root 0.
    if (adds.length === 0 && tree.size === 1 && revokes.length === 1) {
      report.blocked.push({ commitment: revokes[0]!, reason: 'sole-leaf' });
      revokes.length = 0;
    }
    return { adds, revokes };
  }

  private async sendBatch(
    scope: Scope,
    fn: RegistryCall['fn'],
    batch: bigint[],
    report: FlushReport,
  ): Promise<'landed' | 'replan' | 'gave-up'> {
    const mirror = this.mirrors.get(scope)!;
    for (let attempt = 1; attempt <= this.maxAttempts; attempt++) {
      if (attempt > 1) await this.sleep(this.backoffMs(attempt));
      const pre = mirror.state;
      const mark = mirror.tree.mark();
      const expected = apply(mirror.tree, pre, fn, batch);
      if (expected.root === 0n) {
        mirror.tree.rollback(mark);
        throw this.halt('rejected', 'batch would post root 0');
      }
      if (await this.registry.rootKnown(this.attestor, scope, expected.root)) {
        mirror.tree.rollback(mark);
        throw this.halt('root-reused', `root ${expected.root} was already posted`);
      }

      const outcome = await this.registry.submit({ fn, scope, commitments: batch, newRoot: expected.root });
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
        report.landed.push({
          fn,
          size: batch.length,
          newRoot: expected.root,
          txHash: outcome.txHash,
          attempts: attempt,
        });
        return 'landed';
      }
      mirror.tree.rollback(mark);

      if (outcome.kind === 'reverted' && (outcome.error === 'NotActiveAttestor' || outcome.error === 'OutOfScope')) {
        throw this.halt('frozen', `registry refused ${fn}: ${outcome.error}`);
      }
      if (!sameTree(chain, pre)) {
        // Someone else moved the tree (or an earlier attempt landed in another form):
        // rebuild from the chain log and plan again from the truth.
        await this.rebuild(scope);
        return 'replan';
      }
      if (outcome.kind === 'mined') throw this.halt('diverged', `${fn} mined but the tree state did not change`);
      if (outcome.kind === 'reverted' && !RETRYABLE.has(outcome.error)) {
        throw this.halt('rejected', `registry refused ${fn}: ${outcome.error}`);
      }
      if (outcome.kind === 'reverted') {
        // A state-dependent revert with the chain unchanged: our view may be stale.
        await this.rebuild(scope);
        return 'replan';
      }
      // 'unknown' with the chain unchanged: safe to resend the same batch and root.
    }
    return 'gave-up';
  }

  private async preflight(scope: Scope): Promise<void> {
    const [active, scoped] = await Promise.all([
      this.registry.isActive(this.attestor),
      this.registry.hasScope(this.attestor, scope),
    ]);
    if (!active) throw this.halt('frozen', 'attestor is not active in AttestorRegistry');
    if (!scoped) throw this.halt('frozen', `attestor does not hold scope ${scope}`);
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
      let tree: LeanIMT;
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
export function replay(events: readonly TreeEvent[]): { tree: LeanIMT; state: TreeState } {
  const tree = new LeanIMT();
  let state = EMPTY;
  for (const e of events) {
    if (e.kind === 'added') {
      if (e.firstIndex !== BigInt(tree.size)) throw new TreeError('added batch index gap');
      state = apply(tree, state, 'commit', e.commitments);
      if (state.log !== e.log) throw new TreeError('commitment log does not reproduce');
    } else {
      state = apply(tree, state, 'revoke', e.commitments);
      if (state.revLog !== e.revLog) throw new TreeError('revocation log does not reproduce');
    }
    if (state.root !== e.newRoot) throw new TreeError(`posted root ${e.newRoot} does not reproduce`);
    tree.commit();
  }
  return { tree, state };
}

/** Applies a batch to the tree and returns the registry state it must produce. */
function apply(tree: LeanIMT, s: TreeState, fn: RegistryCall['fn'], cs: readonly bigint[]): TreeState {
  if (fn === 'commit') {
    for (const c of cs) tree.insert(c);
    return { ...s, root: tree.root, count: s.count + BigInt(cs.length), log: logChain(s.log, cs) };
  }
  for (const c of cs) {
    const at = tree.indexOf(c);
    if (at < 0) throw new TreeError('revocation of a commitment not in the tree');
    tree.zero(at);
  }
  return { ...s, root: tree.root, revoked: s.revoked + BigInt(cs.length), revLog: logChain(s.revLog, cs) };
}

function fieldOrThrow(c: bigint): void {
  requireField(c);
}
