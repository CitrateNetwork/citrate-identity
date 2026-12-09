/**
 * B21 / owner round 8 item 5: the attestor's member tree in the STARK format, a TypeScript port
 * of citrate-chain `crates/citrate-stark` (member::tree, membership::node_hash / leaf_hash,
 * poseidon2::permute; chain main 9d309e07). Precompile 0x0131 (AIR_MEMBERSHIP_V2) proves
 * membership against the root this tree gives, and Citrate Core's in-app prover rebuilds the
 * same tree from the registry events, so every byte here must equal the Rust reference:
 * test/attestor/stark-tree.test.ts checks it against vectors the Rust code printed
 * (test/fixtures/stark-tree/vectors.json, generator next to it).
 *
 * - Field: KoalaBear, p = 2^31 - 2^24 + 1. Values are canonical numbers in [0, p).
 * - Permutation: Poseidon2, width 24, S-box x^3, 4 + 4 full rounds, 23 partial rounds, the
 *   canonical KoalaBear round constants; external layer = Plonky3 `mds_light_permutation` with
 *   MDSMat4, internal layer = 1 + Diag(V) (KoalaBear width-24 V).
 * - Hash: a capacity-tagged sponge, rate 12 / capacity 12. Initial state zero in the rate and
 *   (DOM, LEN, 0^10) in the capacity; each 12-limb block is added into the rate and the state
 *   permuted; the digest is the rate. H_LEAF(s) is one block, H_NODE(l, r) two.
 * - Tree: binary, depth 20, leaves in registry index order (commit order); a revoked leaf is the
 *   zero digest; an absent subtree is the empty-subtree root zeros[level].
 * - Wire: a digest is 48 bytes, 12 x uint32 big-endian, each limb < p (member::digest_to_bytes).
 *
 * Every mutation can be undone back to a {@link StarkTree.mark}, so the attestor client computes
 * a batch's new root on the live mirror and reverts it if the batch does not land.
 *
 * Data: leaves are hiding member commitments (public on chain once posted). Nothing else.
 */

import type { Hex } from 'viem';

/** The KoalaBear prime (AttestorRegistry.KOALABEAR_P). */
export const KOALABEAR_P = 0x7f000001;
export const WIDTH = 24;
export const RATE = 12;
/** Limbs per digest. */
export const DIGEST = 12;
/** Bytes per digest on the wire (AttestorRegistry.DIGEST_BYTES). */
export const DIGEST_BYTES = 48;
/** Tree depth (membership::DEPTH). */
export const DEPTH = 20;
export const MAX_LEAVES = 2 ** DEPTH;

export const DOM_LEAF = 0x4c454146;
export const DOM_NODE = 0x4e4f4445;
const LEN_LEAF = DIGEST;
const LEN_NODE = 2 * DIGEST;

/** A digest: 12 canonical limbs. */
export type Limbs = readonly number[];

/** The 48 zero bytes: an empty tree (registry root) or a revoked leaf. */
export const ZERO_DIGEST: Hex = `0x${'00'.repeat(DIGEST_BYTES)}`;

export class TreeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TreeError';
  }
}

// ── field ──────────────────────────────────────────────────────────────────────

const P = KOALABEAR_P;

function add(a: number, b: number): number {
  const s = a + b;
  return s >= P ? s - P : s;
}

function sub(a: number, b: number): number {
  return a >= b ? a - b : a - b + P;
}

/** a * b mod p without leaving the 2^53 exact range (a, b < 2^31). */
function mul(a: number, b: number): number {
  const hi = b >>> 16;
  const lo = b & 0xffff;
  const t = ((a * hi) % P) * 65536;
  return (t + a * lo) % P;
}

function cube(x: number): number {
  return mul(mul(x, x), x);
}

function halve(x: number): number {
  return x % 2 === 0 ? x / 2 : (x + P) / 2;
}

/** INV2[k] = 2^-k mod p. */
const INV2: readonly number[] = (() => {
  const out = [1];
  for (let k = 1; k <= 24; k++) out.push(halve(out[k - 1]!));
  return out;
})();

const div2exp = (x: number, k: number): number => mul(x, INV2[k]!);

// ── Poseidon2-24 over KoalaBear ────────────────────────────────────────────────

/* Round constants: third_party/plonky3/koala-bear/src/poseidon2.rs (Grain LFSR, field_type=1,
   alpha=3, n=31, t=24, R_F=8, R_P=23), KOALABEAR_POSEIDON2_RC_24_*. */
const RC_EXTERNAL_INITIAL: readonly (readonly number[])[] = [
  [
    0x1d0939dc, 0x6d050f8d, 0x628058ad, 0x2681385d, 0x3e3c62be, 0x032cfad8, 0x5a91ba3c, 0x015a56e6, 0x696b889c, 0x0dbcd780, 0x5881b5c9,
    0x2a076f2e, 0x55393055, 0x6513a085, 0x547ac78f, 0x4281c5b8, 0x3e7a3f6c, 0x34562c19, 0x2c04e679, 0x0ed78234, 0x5f7a1aa9, 0x0177640e,
    0x0ea4f8d1, 0x15be7692,
  ],
  [
    0x6eafdd62, 0x71a572c6, 0x72416f0a, 0x31ce1ad3, 0x2136a0cf, 0x1507c0eb, 0x1eb6e07a, 0x3a0ccf7b, 0x38e4bf31, 0x44128286, 0x6b05e976,
    0x244a9b92, 0x6e4b32a8, 0x78ee2496, 0x4761115b, 0x3d3a7077, 0x75d3c670, 0x396a2475, 0x26dd00b4, 0x7df50f59, 0x0cb922df, 0x0568b190,
    0x5bd3fcd6, 0x1351f58e,
  ],
  [
    0x52191b5f, 0x119171b8, 0x1e8bb727, 0x27d21f26, 0x36146613, 0x1ee817a2, 0x71abe84e, 0x44b88070, 0x5dc04410, 0x2aeaa2f6, 0x2b7bb311,
    0x6906884d, 0x0522e053, 0x0c45a214, 0x1b016998, 0x479b1052, 0x3acc89be, 0x0776021a, 0x7a34a1f5, 0x70f87911, 0x2caf9d9e, 0x026aff1b,
    0x2c42468e, 0x67726b45,
  ],
  [
    0x09b6f53c, 0x73d76589, 0x5793eeb0, 0x29e720f3, 0x75fc8bdf, 0x4c2fae0e, 0x20b41db3, 0x7e491510, 0x2cadef18, 0x57fc24d6, 0x4d1ade4a,
    0x36bf8e3c, 0x3511b63c, 0x64d8476f, 0x732ba706, 0x46634978, 0x0521c17c, 0x5ee69212, 0x3559cba9, 0x2b33df89, 0x653538d6, 0x5fde8344,
    0x4091605d, 0x2933bdde,
  ],
];

const RC_EXTERNAL_FINAL: readonly (readonly number[])[] = [
  [
    0x7d232359, 0x389d82f9, 0x259b2e6c, 0x45a94def, 0x0d497380, 0x5b049135, 0x3c268399, 0x78feb2f9, 0x300a3eec, 0x505165bb, 0x20300973,
    0x2327c081, 0x1a45a2f4, 0x5b32ea2e, 0x2d5d1a70, 0x053e613e, 0x5433e39f, 0x495529f0, 0x1eaa1aa9, 0x578f572a, 0x698ede71, 0x5a0f9dba,
    0x398a2e96, 0x0c7b2925,
  ],
  [
    0x2e6b9564, 0x026b00de, 0x7644c1e9, 0x5c23d0bd, 0x3470b5ef, 0x6013cf3a, 0x48747288, 0x13b7a543, 0x3eaebd44, 0x0004e60c, 0x1e8363a2,
    0x2343259a, 0x69da0c2a, 0x06e3e4c4, 0x1095018e, 0x0deea348, 0x1f4c5513, 0x4f9a3a98, 0x3179112b, 0x524abb1f, 0x21615ba2, 0x23ab4065,
    0x1202a1d1, 0x21d25b83,
  ],
  [
    0x6ed17c2f, 0x391e6b09, 0x5e4ed894, 0x6a2f58f2, 0x5d980d70, 0x3fa48c5e, 0x1f6366f7, 0x63540f5f, 0x6a8235ed, 0x14c12a78, 0x6edde1c9,
    0x58ce1c22, 0x718588bb, 0x334313ad, 0x7478dbc7, 0x647ad52f, 0x39e82049, 0x6fee146a, 0x082c2f24, 0x1f093015, 0x30173c18, 0x53f70c0d,
    0x6028ab0c, 0x2f47a1ee,
  ],
  [
    0x26a6780e, 0x3540bc83, 0x1812b49f, 0x5149c827, 0x631dd925, 0x001f2dea, 0x7dc05194, 0x3789672e, 0x7cabf72e, 0x242dbe2f, 0x0b07a51d,
    0x38653650, 0x50785c4e, 0x60e8a7e0, 0x07464338, 0x3482d6e1, 0x08a69f1e, 0x3f2aff24, 0x5814c30d, 0x13fecab2, 0x61cb291a, 0x68c8226f,
    0x5c757eea, 0x289b4e1e,
  ],
];

const RC_INTERNAL: readonly number[] = [
  0x1395d4ca, 0x5dbac049, 0x51fc2727, 0x13407399, 0x39ac6953, 0x45e8726c, 0x75a7311c, 0x599f82c9, 0x702cf13b, 0x026b8955, 0x44e09bbc,
  0x2211207f, 0x5128b4e3, 0x591c41af, 0x674f5c68, 0x3981d0d3, 0x2d82f898, 0x707cd267, 0x3b4cca45, 0x2ad0dc3c, 0x0cb79b37, 0x23f2f4e8,
  0x3de4e739,
];

/** Plonky3 MDSMat4 (`apply_mat4`) on x[o..o+4]. */
function mat4(x: number[], o: number): void {
  const x0 = x[o]!;
  const x1 = x[o + 1]!;
  const x2 = x[o + 2]!;
  const x3 = x[o + 3]!;
  const t01 = add(x0, x1);
  const t23 = add(x2, x3);
  const t0123 = add(t01, t23);
  const t01123 = add(t0123, x1);
  const t01233 = add(t0123, x3);
  x[o + 3] = add(t01233, add(x0, x0));
  x[o + 1] = add(t01123, add(x2, x2));
  x[o] = add(t01123, t01);
  x[o + 2] = add(t01233, t23);
}

/** Plonky3 `mds_light_permutation` for width 24. */
function externalLayer(x: number[]): void {
  for (let o = 0; o < WIDTH; o += 4) mat4(x, o);
  const sums = [0, 0, 0, 0];
  for (let i = 0; i < WIDTH; i++) sums[i % 4] = add(sums[i % 4]!, x[i]!);
  for (let i = 0; i < WIDTH; i++) x[i] = add(x[i]!, sums[i % 4]!);
}

/** 1 + Diag(V), V = [-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/2^8, 1/4, 1/8, 1/16, 1/32, 1/64, 1/2^24,
 *  -1/2^8, -1/8, -1/16, -1/32, -1/64, -1/2^7, -1/2^9, -1/2^24] (KoalaBear width 24). */
function internalLayer(x: number[]): void {
  let part = 0;
  for (let i = 1; i < WIDTH; i++) part = add(part, x[i]!);
  const sum = add(part, x[0]!);
  x[0] = sub(part, x[0]!);
  x[1] = add(x[1]!, sum);
  x[2] = add(add(x[2]!, x[2]!), sum);
  x[3] = add(halve(x[3]!), sum);
  x[4] = add(sum, add(add(x[4]!, x[4]!), x[4]!));
  x[5] = add(sum, mul(x[5]!, 4));
  x[6] = sub(sum, halve(x[6]!));
  x[7] = sub(sum, add(add(x[7]!, x[7]!), x[7]!));
  x[8] = sub(sum, mul(x[8]!, 4));
  x[9] = add(div2exp(x[9]!, 8), sum);
  x[10] = add(div2exp(x[10]!, 2), sum);
  x[11] = add(div2exp(x[11]!, 3), sum);
  x[12] = add(div2exp(x[12]!, 4), sum);
  x[13] = add(div2exp(x[13]!, 5), sum);
  x[14] = add(div2exp(x[14]!, 6), sum);
  x[15] = add(div2exp(x[15]!, 24), sum);
  x[16] = sub(sum, div2exp(x[16]!, 8));
  x[17] = sub(sum, div2exp(x[17]!, 3));
  x[18] = sub(sum, div2exp(x[18]!, 4));
  x[19] = sub(sum, div2exp(x[19]!, 5));
  x[20] = sub(sum, div2exp(x[20]!, 6));
  x[21] = sub(sum, div2exp(x[21]!, 7));
  x[22] = sub(sum, div2exp(x[22]!, 9));
  x[23] = sub(sum, div2exp(x[23]!, 24));
}

/** The Poseidon2-24 permutation (citrate-stark `poseidon2::permute`). Inputs must be canonical. */
export function permute(input: readonly number[]): number[] {
  if (input.length !== WIDTH) throw new TreeError('permutation input must have 24 limbs');
  const x = input.map((v) => {
    if (!Number.isInteger(v) || v < 0 || v >= P) throw new TreeError('permutation input limb is not canonical');
    return v;
  });
  externalLayer(x);
  for (const rc of RC_EXTERNAL_INITIAL) {
    for (let j = 0; j < WIDTH; j++) x[j] = cube(add(x[j]!, rc[j]!));
    externalLayer(x);
  }
  for (const rc of RC_INTERNAL) {
    x[0] = cube(add(x[0]!, rc));
    internalLayer(x);
  }
  for (const rc of RC_EXTERNAL_FINAL) {
    for (let j = 0; j < WIDTH; j++) x[j] = cube(add(x[j]!, rc[j]!));
    externalLayer(x);
  }
  return x;
}

// ── sponge ─────────────────────────────────────────────────────────────────────

function iv(dom: number, len: number): number[] {
  const x = new Array<number>(WIDTH).fill(0);
  x[RATE] = dom;
  x[RATE + 1] = len;
  return x;
}

function absorb(state: readonly number[], block: Limbs): number[] {
  const x = state.slice();
  for (let i = 0; i < RATE; i++) x[i] = add(x[i]!, block[i]!);
  return x;
}

/** H_LEAF(s): the leaf a member secret commits to (membership::leaf_hash). */
export function leafHash(s: Limbs): Limbs {
  return permute(absorb(iv(DOM_LEAF, LEN_LEAF), s)).slice(0, DIGEST);
}

/** H_NODE(left, right) (membership::node_hash, member::node). */
export function nodeHash(left: Limbs, right: Limbs): Limbs {
  const a = permute(absorb(iv(DOM_NODE, LEN_NODE), left));
  return permute(absorb(a, right)).slice(0, DIGEST);
}

// ── codecs ─────────────────────────────────────────────────────────────────────

const HEX48 = /^0x[0-9a-fA-F]{96}$/;

/** member::digest_from_bytes over hex: `null` unless 48 bytes with every limb < p. */
export function digestFromHex(h: string): Limbs | null {
  if (typeof h !== 'string' || !HEX48.test(h)) return null;
  const out: number[] = [];
  for (let i = 0; i < DIGEST; i++) {
    const v = Number.parseInt(h.slice(2 + 8 * i, 10 + 8 * i), 16);
    if (v >= P) return null;
    out.push(v);
  }
  return out;
}

/** member::digest_to_bytes as lowercase hex. */
export function digestToHex(d: Limbs): Hex {
  if (d.length !== DIGEST) throw new TreeError('a digest has 12 limbs');
  let s = '0x';
  for (const v of d) {
    if (!Number.isInteger(v) || v < 0 || v >= P) throw new TreeError('digest limb is not canonical');
    s += v.toString(16).padStart(8, '0');
  }
  return s as Hex;
}

/**
 * A member commitment as the registry accepts it (AttestorRegistry._digestParts): 48 bytes,
 * every limb canonical, not the zero digest. Returns the canonical lowercase hex, or null.
 */
export function canonicalCommitment(h: unknown): Hex | null {
  if (typeof h !== 'string') return null;
  const d = digestFromHex(h);
  if (!d || d.every((v) => v === 0)) return null;
  return h.toLowerCase() as Hex;
}

export function isZeroDigest(h: string): boolean {
  return h.toLowerCase() === ZERO_DIGEST;
}

// ── tree ───────────────────────────────────────────────────────────────────────

const ZERO: Limbs = new Array<number>(DIGEST).fill(0);

/** Empty-subtree roots: ZEROS[0] is the empty leaf, ZEROS[DEPTH] the empty root (member::tree::zeros). */
export const ZEROS: readonly Limbs[] = (() => {
  const z: Limbs[] = [ZERO];
  for (let i = 0; i < DEPTH; i++) z.push(nodeHash(z[i]!, z[i]!));
  return z;
})();

type Undo = { level: number; index: number; prev: Limbs | undefined };

export interface StarkPath {
  /** Leaf index; bit i set = the node on level i is a right child. */
  index: number;
  /** Siblings bottom-up, 48-byte hex each. */
  siblings: Hex[];
}

/** The attestor's member tree (member::tree), incremental, with undo. */
export class StarkTree {
  /** nodes[level][index]; level 0 holds the leaves. Absent = the empty subtree ZEROS[level]. */
  private readonly nodes: Limbs[][] = Array.from({ length: DEPTH + 1 }, () => []);
  private readonly positions = new Map<string, number>();
  private undo: Undo[] = [];
  private live = 0;

  constructor(leaves: Iterable<Hex> = []) {
    this.insertMany([...leaves]);
    this.undo = [];
  }

  /** Leaves ever appended (live and revoked). */
  get size(): number {
    return this.nodes[0]!.length;
  }

  /** Leaves that are not revoked. */
  get liveCount(): number {
    return this.live;
  }

  /** The tree root (member::tree::root); the empty-subtree root for a tree with no leaves. */
  get root(): Hex {
    return digestToHex(this.nodes[DEPTH]![0] ?? ZEROS[DEPTH]!);
  }

  /**
   * The root AttestorRegistry holds for this tree: the tree root while any leaf is live, the
   * zero digest once every leaf is revoked (or before the first commit).
   */
  get registryRoot(): Hex {
    return this.live === 0 ? ZERO_DIGEST : this.root;
  }

  /** Index of `commitment`, or -1. */
  indexOf(commitment: Hex): number {
    return this.positions.get(commitment.toLowerCase()) ?? -1;
  }

  /** The leaf at `index` (the zero digest once revoked). */
  leaf(index: number): Hex {
    const v = this.nodes[0]![index];
    if (v === undefined) throw new TreeError(`leaf index ${index} out of range`);
    return digestToHex(v);
  }

  isRevoked(index: number): boolean {
    return isZeroDigest(this.leaf(index));
  }

  /** Appends commitments in order (canonical, non-zero, unique), then recomputes once. */
  insertMany(commitments: readonly Hex[]): void {
    if (commitments.length === 0) return;
    if (this.size + commitments.length > MAX_LEAVES) throw new TreeError('the tree is full (2^20 leaves)');
    const dirty: number[] = [];
    for (const raw of commitments) {
      const c = canonicalCommitment(raw);
      if (!c) throw new TreeError('not a canonical non-zero 48-byte commitment');
      if (this.positions.has(c)) throw new TreeError('commitment already in the tree');
      const index = this.size;
      this.positions.set(c, index);
      this.set(0, index, digestFromHex(c)!);
      this.live++;
      dirty.push(index);
    }
    this.recompute(dirty);
  }

  insert(commitment: Hex): void {
    this.insertMany([commitment]);
  }

  /** Revokes the leaf at `index`: it becomes the zero digest. */
  zero(index: number): void {
    if (this.isRevoked(index)) throw new TreeError(`leaf ${index} is already revoked`);
    this.set(0, index, ZERO);
    this.live--;
    this.recompute([index]);
  }

  /** The path of leaf `index` against {@link root} (member::tree::path). */
  path(index: number): StarkPath {
    if (!Number.isInteger(index) || index < 0 || index >= this.size) throw new TreeError(`leaf index ${index} out of range`);
    const siblings: Hex[] = [];
    for (let d = 0; d < DEPTH; d++) siblings.push(digestToHex(this.nodes[d]![(index >> d) ^ 1] ?? ZEROS[d]!));
    return { index, siblings };
  }

  /** A restore point for {@link rollback}. */
  mark(): number {
    return this.undo.length;
  }

  /** Undoes every mutation made after `m`. */
  rollback(m: number): void {
    while (this.undo.length > m) {
      const u = this.undo.pop()!;
      const row = this.nodes[u.level]!;
      if (u.prev === undefined) {
        const v = row.pop()!;
        if (u.level === 0) {
          const h = digestToHex(v);
          if (this.positions.get(h) === row.length) this.positions.delete(h);
          this.live--;
        }
      } else {
        if (u.level === 0) {
          // Only revocations overwrite a leaf (live -> zero); undoing one makes it live again.
          if (row[u.index]!.every((x) => x === 0) && !u.prev.every((x) => x === 0)) this.live++;
        }
        row[u.index] = u.prev;
      }
    }
  }

  /** Forgets the undo log (after a batch landed). */
  commit(): void {
    this.undo = [];
  }

  private set(level: number, index: number, value: Limbs): void {
    const row = this.nodes[level]!;
    if (index > row.length) throw new TreeError('tree rows grow contiguously');
    this.undo.push({ level, index, prev: row[index] });
    row[index] = value;
  }

  private recompute(leafIndices: readonly number[]): void {
    let dirty = [...new Set(leafIndices)].sort((a, b) => a - b);
    for (let level = 0; level < DEPTH; level++) {
      const row = this.nodes[level]!;
      const z = ZEROS[level]!;
      const parents = [...new Set(dirty.map((i) => i >> 1))];
      for (const j of parents) this.set(level + 1, j, nodeHash(row[2 * j] ?? z, row[2 * j + 1] ?? z));
      dirty = parents;
    }
  }
}

/** The root that `leaf` and `path` give (member::root_from_path). */
export function rootFromPath(leaf: Hex, path: StarkPath): Hex {
  let cur = digestFromHex(leaf);
  if (!cur) throw new TreeError('leaf is not a canonical digest');
  if (path.siblings.length !== DEPTH) throw new TreeError('a path has 20 siblings');
  for (let i = 0; i < DEPTH; i++) {
    const sib = digestFromHex(path.siblings[i]!);
    if (!sib) throw new TreeError('sibling is not a canonical digest');
    cur = (path.index >> i) & 1 ? nodeHash(sib, cur) : nodeHash(cur, sib);
  }
  return digestToHex(cur);
}
