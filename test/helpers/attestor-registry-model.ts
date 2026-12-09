/**
 * Test-only in-memory model of AttestorRegistry (citrate-chain main, bytes-digest ABI): the same
 * revert rules for commit and revoke (active, frozen, scope, canonical non-zero 48-byte digests,
 * empty batch, duplicates, unknown or already revoked commitments, root posted once, the zero
 * digest exactly when every leaf is revoked, the named pause on commit) and the same keccak log
 * chains. It also injects transport faults so the client's retry and idempotency paths can be
 * driven. Synthetic data only. Not evidence of on-chain behaviour (Rule 1); the anvil suite runs
 * the real contract.
 */
import type { Address, Hex } from 'viem';
import { canonicalCommitment, ZERO_DIGEST } from '../../src/attestor/stark-tree.js';
import {
  ZERO_LOG,
  logStep,
  type AttestorRegistryPort,
  type RegistryCall,
  type RegistryRevert,
  type Scope,
  type SubmitOutcome,
  type TreeEvent,
  type TreeState,
} from '../../src/attestor/registry-port.js';

class Revert extends Error {
  constructor(readonly error: RegistryRevert) {
    super(error);
  }
}

type Fault =
  /** The call lands, but the client sees a timeout. */
  | 'lands-then-timeout'
  /** The call never reaches the chain; the client sees a timeout. */
  | 'lost'
  /** The call lands and the client sees it mined. */
  | 'ok'
  /** The node refuses the pre-send eth_call from the attestor contract (G-19); nothing is sent. */
  | 'call-from-contract-refused';

interface ModelTree {
  state: TreeState;
  leaves: Map<Hex, { revoked: boolean }>;
  roots: Set<Hex>;
  events: TreeEvent[];
}

export class AttestorRegistryModel {
  readonly active = new Map<Address, number>(); // attestor -> scope bitmap
  readonly frozen = new Set<Address>();
  paused = false;
  private readonly trees = new Map<string, ModelTree>();
  readonly sent: RegistryCall[] = [];
  faults: Fault[] = [];
  /** Next N treeState reads after a submit return the state from before it (a lagging node). */
  staleReads = 0;
  private lastPre: TreeState | undefined;
  /** Runs inside submit, before the call executes (e.g. governance removes the attestor). */
  beforeSubmit: (() => void) | undefined;
  private tx = 0;

  addAttestor(a: Address, scopes: number): void {
    this.active.set(a, scopes);
  }
  removeAttestor(a: Address): void {
    this.active.delete(a);
  }

  tree(a: Address, scope: Scope): ModelTree {
    const k = `${a}:${scope}`;
    let t = this.trees.get(k);
    if (!t) {
      t = {
        state: { root: ZERO_DIGEST, count: 0n, log: ZERO_LOG, revoked: 0n, revLog: ZERO_LOG },
        leaves: new Map(),
        roots: new Set(),
        events: [],
      };
      this.trees.set(k, t);
    }
    return t;
  }

  private digest(d: Hex): Hex {
    const c = canonicalCommitment(d);
    if (!c) throw new Revert('InvalidFieldElement');
    return c;
  }

  /** Executes a call exactly as the contract would, as `from`. */
  execute(from: Address, call: RegistryCall): void {
    if (call.fn === 'commit' && this.paused) throw new Revert('ContractPaused');
    const scopes = this.active.get(from);
    if (scopes === undefined) throw new Revert('NotActiveAttestor');
    if (this.frozen.has(from)) throw new Revert('AttestorFrozen');
    if (![1, 2, 4].includes(call.scope)) throw new Revert('InvalidScope');
    if ((scopes & call.scope) === 0) throw new Revert('OutOfScope');
    if (call.commitments.length === 0) throw new Revert('EmptyBatch');
    const t = this.tree(from, call.scope);
    const s = { ...t.state };
    const leaves = new Map(t.leaves);
    if (call.fn === 'commit') {
      let h = s.log;
      for (const raw of call.commitments) {
        const c = this.digest(raw);
        if (leaves.has(c)) throw new Revert('AlreadyCommitted');
        leaves.set(c, { revoked: false });
        h = logStep(h, c);
      }
      s.count += BigInt(call.commitments.length);
      s.log = h;
    } else {
      let h = s.revLog;
      for (const raw of call.commitments) {
        const c = this.digest(raw);
        const l = leaves.get(c);
        if (!l) throw new Revert('UnknownCommitment');
        if (l.revoked) throw new Revert('AlreadyRevoked');
        leaves.set(c, { revoked: true });
        h = logStep(h, c);
      }
      s.revoked += BigInt(call.commitments.length);
      s.revLog = h;
    }
    const newRoot = call.newRoot.toLowerCase() as Hex;
    if (call.fn === 'revoke' && s.count <= s.revoked) {
      if (newRoot !== ZERO_DIGEST) throw new Revert('NonzeroEmptyRoot');
      s.root = ZERO_DIGEST;
    } else {
      const r = this.digest(newRoot);
      if (t.roots.has(r)) throw new Revert('RootAlreadyUsed');
      t.roots.add(r);
      s.root = r;
    }
    t.state = s;
    t.leaves = leaves;
    const cs = call.commitments.map((c) => c.toLowerCase() as Hex);
    t.events.push(
      call.fn === 'commit'
        ? { kind: 'added', firstIndex: s.count - BigInt(cs.length), commitments: cs, newRoot, log: s.log }
        : { kind: 'revoked', commitments: cs, newRoot, revLog: s.revLog },
    );
  }

  /** The port the client sees, sending as `from`. */
  port(from: Address): AttestorRegistryPort {
    return {
      isActive: async (a) => this.active.has(a),
      hasScope: async (a, scope) => !this.frozen.has(a) && ((this.active.get(a) ?? 0) & scope) !== 0,
      treeState: async (a, scope) => {
        if (this.staleReads > 0 && this.lastPre) {
          this.staleReads--;
          return { ...this.lastPre };
        }
        return { ...this.tree(a, scope).state };
      },
      rootKnown: async (a, scope, root) => this.tree(a, scope).roots.has(root.toLowerCase() as Hex),
      history: async (a, scope) => [...this.tree(a, scope).events],
      submit: async (call): Promise<SubmitOutcome> => {
        this.sent.push({ ...call, commitments: [...call.commitments] });
        this.beforeSubmit?.();
        this.lastPre = { ...this.tree(from, call.scope).state };
        const fault = this.faults.shift() ?? 'ok';
        const txHash = `0x${(++this.tx).toString(16).padStart(64, '0')}` as Hex;
        if (fault === 'lost') return { kind: 'unknown', cause: 'timeout' };
        if (fault === 'call-from-contract-refused') {
          return { kind: 'unknown', cause: 'simulation failed: Transaction(RejectCallerWithCode)', code: 'eth_call_from_contract_refused' };
        }
        try {
          this.execute(from, call);
        } catch (e) {
          if (e instanceof Revert) return { kind: 'reverted', error: e.error, txHash };
          throw e;
        }
        if (fault === 'lands-then-timeout') return { kind: 'unknown', txHash, cause: 'receipt timeout' };
        return { kind: 'mined', txHash };
      },
    };
  }
}
