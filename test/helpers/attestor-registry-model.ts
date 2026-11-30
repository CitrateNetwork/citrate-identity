/**
 * Test-only in-memory model of AttestorRegistry (citrate-chain#521 @8b683c96): the same
 * revert rules for commit and revoke (active, scope, field, empty batch, duplicates, unknown
 * or already revoked commitments, root posted once) and the same keccak log chains. It also
 * injects transport faults so the client's retry and idempotency paths can be driven.
 * Synthetic data only. Not evidence of on-chain behaviour (Rule 1); the anvil suite is.
 */
import type { Address, Hex } from 'viem';
import { SNARK_SCALAR_FIELD } from '../../src/attestor/lean-imt.js';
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
  | 'ok';

interface ModelTree {
  state: TreeState;
  leaves: Map<bigint, { revoked: boolean }>;
  roots: Set<bigint>;
  events: TreeEvent[];
}

export class AttestorRegistryModel {
  readonly active = new Map<Address, number>(); // attestor -> scope bitmap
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
        state: { root: 0n, count: 0n, log: ZERO_LOG, revoked: 0n, revLog: ZERO_LOG },
        leaves: new Map(),
        roots: new Set(),
        events: [],
      };
      this.trees.set(k, t);
    }
    return t;
  }

  /** Executes a call exactly as the contract would, as `from`. */
  execute(from: Address, call: RegistryCall): void {
    const scopes = this.active.get(from);
    if (scopes === undefined) throw new Revert('NotActiveAttestor');
    if (![1, 2, 4].includes(call.scope)) throw new Revert('InvalidScope');
    if ((scopes & call.scope) === 0) throw new Revert('OutOfScope');
    if (call.commitments.length === 0) throw new Revert('EmptyBatch');
    const t = this.tree(from, call.scope);
    const s = { ...t.state };
    const leaves = new Map(t.leaves);
    if (call.fn === 'commit') {
      let h = s.log;
      for (const c of call.commitments) {
        if (c === 0n || c >= SNARK_SCALAR_FIELD) throw new Revert('InvalidFieldElement');
        if (leaves.has(c)) throw new Revert('AlreadyCommitted');
        leaves.set(c, { revoked: false });
        h = logStep(h, c);
      }
      s.count += BigInt(call.commitments.length);
      s.log = h;
    } else {
      let h = s.revLog;
      for (const c of call.commitments) {
        const l = leaves.get(c);
        if (!l) throw new Revert('UnknownCommitment');
        if (l.revoked) throw new Revert('AlreadyRevoked');
        leaves.set(c, { revoked: true });
        h = logStep(h, c);
      }
      s.revoked += BigInt(call.commitments.length);
      s.revLog = h;
    }
    if (call.newRoot === 0n || call.newRoot >= SNARK_SCALAR_FIELD) throw new Revert('InvalidFieldElement');
    if (t.roots.has(call.newRoot)) throw new Revert('RootAlreadyUsed');
    t.roots.add(call.newRoot);
    s.root = call.newRoot;
    t.state = s;
    t.leaves = leaves;
    t.events.push(
      call.fn === 'commit'
        ? { kind: 'added', firstIndex: s.count - BigInt(call.commitments.length), commitments: [...call.commitments], newRoot: call.newRoot, log: s.log }
        : { kind: 'revoked', commitments: [...call.commitments], newRoot: call.newRoot, revLog: s.revLog },
    );
  }

  /** The port the client sees, sending as `from`. */
  port(from: Address): AttestorRegistryPort {
    return {
      isActive: async (a) => this.active.has(a),
      hasScope: async (a, scope) => ((this.active.get(a) ?? 0) & scope) !== 0,
      treeState: async (a, scope) => {
        if (this.staleReads > 0 && this.lastPre) {
          this.staleReads--;
          return { ...this.lastPre };
        }
        return { ...this.tree(a, scope).state };
      },
      rootKnown: async (a, scope, root) => this.tree(a, scope).roots.has(root),
      history: async (a, scope) => [...this.tree(a, scope).events],
      submit: async (call): Promise<SubmitOutcome> => {
        this.sent.push({ ...call, commitments: [...call.commitments] });
        this.beforeSubmit?.();
        this.lastPre = { ...this.tree(from, call.scope).state };
        const fault = this.faults.shift() ?? 'ok';
        const txHash = `0x${(++this.tx).toString(16).padStart(64, '0')}` as Hex;
        if (fault === 'lost') return { kind: 'unknown', cause: 'timeout' };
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
