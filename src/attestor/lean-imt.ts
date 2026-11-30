/**
 * TOK1B I2-3: the attestor's off-chain commitment tree, a Lean incremental Merkle tree
 * (LeanIMT) over Poseidon(2) on BN254, bit-compatible with Semaphore v4.14.5
 * (`@semaphore-protocol/group`, `@zk-kit/lean-imt` 2.2.5), which the membership verifier
 * (citrate-chain#525) proves against.
 *
 * LeanIMT rules: leaves are appended left to right; a parent is Poseidon(left, right) when
 * both children exist, and equals the left child when the right one does not exist yet (no
 * zero padding); the root of a one-leaf tree is the leaf. Revocation sets a leaf to 0 (the
 * Semaphore `removeMember` rule) and posts the new root (AttestorRegistry, chain#521).
 *
 * Every mutation can be undone with {@link LeanIMT.rollback} to a {@link LeanIMT.mark}, so
 * the client computes a batch's new root on the live mirror and reverts if the batch does
 * not land, with no O(n) copy.
 */

import { poseidon2 } from 'poseidon-lite';

/** BN254 scalar field order (AttestorRegistry.SNARK_SCALAR_FIELD). */
export const SNARK_SCALAR_FIELD =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export class TreeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TreeError';
  }
}

type Undo = { level: number; index: number; prev: bigint | undefined };

export class LeanIMT {
  /** nodes[level][index]; level 0 holds the leaves. */
  private readonly nodes: bigint[][] = [[]];
  private readonly positions = new Map<bigint, number>();
  private undo: Undo[] = [];

  constructor(leaves: Iterable<bigint> = []) {
    for (const l of leaves) this.insert(l);
    this.undo = [];
  }

  get size(): number {
    return this.nodes[0]!.length;
  }

  get depth(): number {
    return this.nodes.length - 1;
  }

  /** Current root; 0n for an empty tree. */
  get root(): bigint {
    return this.nodes[this.depth]![0] ?? 0n;
  }

  /** Index of the first insertion of `commitment`, or -1. */
  indexOf(commitment: bigint): number {
    return this.positions.get(commitment) ?? -1;
  }

  leaf(index: number): bigint {
    const v = this.nodes[0]![index];
    if (v === undefined) throw new TreeError(`leaf index ${index} out of range`);
    return v;
  }

  /** Appends one commitment. Commitments are unique non-zero field elements. */
  insert(commitment: bigint): void {
    requireField(commitment);
    if (this.positions.has(commitment)) throw new TreeError('commitment already in the tree');
    const index = this.size;
    this.positions.set(commitment, index);
    this.set(0, index, commitment);
    // Grow by one level when the leaf count passes a power of two.
    if (index > 0 && (index & (index - 1)) === 0) {
      this.nodes.push([]);
      this.undo.push({ level: this.nodes.length - 1, index: -1, prev: undefined }); // level marker
    }
    this.recompute(index);
  }

  /** Sets the leaf at `index` to 0 (revocation by leaf removal). */
  zero(index: number): void {
    const v = this.leaf(index);
    if (v === 0n) throw new TreeError(`leaf ${index} is already 0`);
    this.set(0, index, 0n);
    this.recompute(index);
  }

  /** A restore point for {@link rollback}. */
  mark(): number {
    return this.undo.length;
  }

  /** Undoes every mutation made after `m`. */
  rollback(m: number): void {
    while (this.undo.length > m) {
      const u = this.undo.pop()!;
      if (u.index === -1) {
        this.nodes.pop();
        continue;
      }
      const row = this.nodes[u.level]!;
      if (u.prev === undefined) {
        const v = row.pop()!;
        if (u.level === 0 && this.positions.get(v) === row.length) this.positions.delete(v);
      } else {
        row[u.index] = u.prev;
      }
    }
  }

  /** Forgets the undo log (after a batch landed). */
  commit(): void {
    this.undo = [];
  }

  private set(level: number, index: number, value: bigint): void {
    const row = this.nodes[level]!;
    this.undo.push({ level, index, prev: row[index] });
    row[index] = value;
  }

  private recompute(leafIndex: number): void {
    let index = leafIndex;
    let node = this.nodes[0]![index]!;
    for (let level = 0; level < this.depth; level++) {
      const row = this.nodes[level]!;
      if (index & 1) {
        node = poseidon2([row[index - 1]!, node]);
      } else {
        const right = row[index + 1];
        if (right !== undefined) node = poseidon2([node, right]);
      }
      index >>= 1;
      this.set(level + 1, index, node);
    }
  }
}

export function requireField(x: bigint): void {
  if (x <= 0n || x >= SNARK_SCALAR_FIELD) throw new TreeError('not a non-zero BN254 field element');
}
