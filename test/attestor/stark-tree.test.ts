/**
 * Differential test: the TypeScript STARK member tree against the Rust reference
 * (citrate-chain crates/citrate-stark at main 9d309e07). Every expected value below was printed
 * by the Rust code (test/fixtures/stark-tree/identity_tree_vectors.rs, run on build host 1);
 * none is computed by the code under test.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { concat, keccak256, toHex, type Hex } from 'viem';

import {
  DEPTH,
  KOALABEAR_P,
  StarkTree,
  TreeError,
  ZERO_DIGEST,
  ZEROS,
  canonicalCommitment,
  digestFromHex,
  digestToHex,
  leafHash,
  nodeHash,
  permute,
  rootFromPath,
} from '../../src/attestor/stark-tree.js';

const HERE = dirname(fileURLToPath(import.meta.url));
interface Vectors {
  p: number;
  depth: number;
  permutation: { in: number[]; out: number[] }[];
  leafHash: { in: Hex; out: Hex }[];
  nodeHash: { left: Hex; right: Hex; out: Hex }[];
  commitments: { seedByte: number; commitment: Hex }[];
  zeros: Hex[];
  trees: { leaves: Hex[]; revoked: number[]; root: Hex; paths: { index: number; siblings: Hex[] }[] }[];
  coreFixture: { leaves: Hex[]; root: Hex; memberIndex: number; siblings: Hex[] };
  history: { fn: 'commit' | 'revoke'; commitments: Hex[]; root: Hex }[];
  digestKeys: { digest: Hex; keccak256: Hex }[];
  large: { count: number; label: string; revokedEvery: number; first: Hex; last: Hex; root: Hex };
}
const V = JSON.parse(readFileSync(join(HERE, '..', 'fixtures', 'stark-tree', 'vectors.json'), 'utf8')) as Vectors;

const limbs = (h: Hex) => {
  const d = digestFromHex(h);
  if (!d) throw new Error('vector is not a canonical digest');
  return d;
};

/** The generator's keccak stream (identity_tree_vectors.rs `Stream`), to rebuild the large tree. */
function* stream(label: string): Generator<number> {
  const prefix = toHex(new TextEncoder().encode(`identity-vectors${label}`));
  for (let ctr = 0; ; ctr++) {
    const h = keccak256(concat([prefix, toHex(ctr, { size: 4 })]));
    for (let i = 0; i < 8; i++) {
      const v = Number.parseInt(h.slice(2 + 8 * i, 10 + 8 * i), 16) & 0x7fffffff;
      if (v < KOALABEAR_P) yield v;
    }
  }
}

describe('STARK member tree: parity with citrate-stark (Rust vectors)', () => {
  it('uses the same field and depth', () => {
    expect(V.p).toBe(KOALABEAR_P);
    expect(V.depth).toBe(DEPTH);
  });

  it('Poseidon2-24 permutation equals poseidon2::permute on every vector', () => {
    expect(V.permutation.length).toBeGreaterThanOrEqual(8);
    for (const v of V.permutation) expect(permute(v.in)).toEqual(v.out);
  });

  it('H_LEAF and H_NODE equal membership::leaf_hash / node_hash', () => {
    for (const v of V.leafHash) expect(digestToHex(leafHash(limbs(v.in)))).toBe(v.out);
    for (const v of V.nodeHash) expect(digestToHex(nodeHash(limbs(v.left), limbs(v.right)))).toBe(v.out);
  });

  it('empty-subtree roots equal member::tree::zeros', () => {
    expect(ZEROS.map(digestToHex)).toEqual(V.zeros);
    expect(new StarkTree().root).toBe(V.zeros[DEPTH]);
  });

  it('roots and paths equal member::tree::root / path, including revoked leaves', () => {
    for (const t of V.trees) {
      const tree = new StarkTree(t.leaves);
      for (const r of t.revoked) tree.zero(r);
      expect(tree.root).toBe(t.root);
      for (const p of t.paths) {
        const mine = tree.path(p.index);
        expect(mine.siblings).toEqual(p.siblings);
        expect(rootFromPath(tree.leaf(p.index), mine)).toBe(t.root);
      }
    }
  });

  it("Core's golden fixture (seeds 0x64..0x67, member 0x0c at index 2) gives the same root and path", () => {
    const c = V.coreFixture;
    const byte = (b: number) => V.commitments.find((x) => x.seedByte === b)!.commitment;
    expect(c.leaves).toEqual([byte(0x64), byte(0x65), byte(0x0c), byte(0x66), byte(0x67)]);
    const tree = new StarkTree(c.leaves);
    expect(tree.root).toBe(c.root);
    expect(tree.path(c.memberIndex).siblings).toEqual(c.siblings);
  });

  it('a registry history (commit / revoke batches) reproduces every posted root, incrementally', () => {
    const tree = new StarkTree();
    for (const step of V.history) {
      if (step.fn === 'commit') tree.insertMany(step.commitments);
      else for (const c of step.commitments) tree.zero(tree.indexOf(c));
      expect(tree.root).toBe(step.root);
      tree.commit();
    }
  });

  it('a 2,000-leaf tree with every 7th leaf revoked equals the Rust root', () => {
    const s = stream(V.large.label);
    const leaves: Hex[] = [];
    for (let i = 0; i < V.large.count; i++) leaves.push(digestToHex(Array.from({ length: 12 }, () => s.next().value as number)));
    expect(leaves[0]).toBe(V.large.first);
    expect(leaves[V.large.count - 1]).toBe(V.large.last);
    const batch = new StarkTree(leaves);
    for (let i = 0; i < V.large.count; i += V.large.revokedEvery) batch.zero(i);
    expect(batch.root).toBe(V.large.root);
  });

  it('the 48-byte wire form is the bytes digest_key hashes', () => {
    for (const k of V.digestKeys) expect(keccak256(digestToHex(limbs(k.digest)))).toBe(k.keccak256);
  });
});

describe('STARK member tree: rules', () => {
  const [a, b, c] = V.trees.at(-1)!.leaves as [Hex, Hex, Hex];

  it('refuses non-canonical, zero, malformed and duplicate commitments', () => {
    expect(canonicalCommitment(a)).toBe(a.toLowerCase());
    expect(canonicalCommitment(a.toUpperCase().replace('0X', '0x'))).toBe(a.toLowerCase());
    expect(canonicalCommitment(ZERO_DIGEST)).toBeNull();
    expect(canonicalCommitment(`0x7f000001${a.slice(10)}`)).toBeNull(); // limb == p
    expect(canonicalCommitment(`0x${a.slice(2, 96)}`)).toBeNull(); // 47 bytes
    expect(canonicalCommitment(`${a}00`)).toBeNull(); // 49 bytes
    expect(canonicalCommitment(12345)).toBeNull();
    expect(canonicalCommitment(`0x${'zz'.repeat(48)}`)).toBeNull();
    const t = new StarkTree([a]);
    expect(() => t.insert(a)).toThrow(TreeError);
    expect(() => t.insert(ZERO_DIGEST)).toThrow(TreeError);
    expect(() => permute(new Array(24).fill(KOALABEAR_P))).toThrow(TreeError);
  });

  it('registry root: the zero digest before any commit and after every leaf is revoked', () => {
    const t = new StarkTree();
    expect(t.registryRoot).toBe(ZERO_DIGEST);
    t.insertMany([a, b]);
    expect(t.registryRoot).toBe(t.root);
    expect(t.liveCount).toBe(2);
    t.zero(0);
    t.zero(1);
    expect(t.liveCount).toBe(0);
    expect(t.registryRoot).toBe(ZERO_DIGEST);
    expect(t.root).not.toBe(ZERO_DIGEST); // the tree itself still has two zero leaves
    expect(() => t.zero(1)).toThrow(TreeError);
    expect(t.indexOf(a)).toBe(0); // a revoked commitment keeps its index
    expect(t.isRevoked(0)).toBe(true);
  });

  it('rollback undoes inserts and revocations exactly (root, size, live count, index)', () => {
    const t = new StarkTree([a]);
    t.commit();
    const before = { root: t.root, size: t.size, live: t.liveCount };
    const m = t.mark();
    t.insertMany([b, c]);
    t.zero(0);
    expect(t.root).not.toBe(before.root);
    t.rollback(m);
    expect({ root: t.root, size: t.size, live: t.liveCount }).toEqual(before);
    expect(t.indexOf(b)).toBe(-1);
    expect(t.isRevoked(0)).toBe(false);
    t.insert(b); // b is insertable again after the rollback
    expect(t.indexOf(b)).toBe(1);
  });

  it('path and leaf refuse out-of-range indices', () => {
    const t = new StarkTree([a]);
    expect(() => t.path(1)).toThrow(TreeError);
    expect(() => t.leaf(-1)).toThrow(TreeError);
  });
});
