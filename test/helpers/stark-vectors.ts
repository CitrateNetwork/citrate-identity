/**
 * TEST ONLY: named commitments and roots from the Rust-generated STARK tree vectors
 * (test/fixtures/stark-tree/vectors.json, citrate-chain crates/citrate-stark @9d309e07). The
 * expected roots are the Rust reference's, never recomputed by the code under test.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Hex } from 'viem';

const HERE = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(HERE, '..', 'fixtures', 'stark-tree', 'vectors.json'), 'utf8')) as {
  trees: { leaves: Hex[]; revoked: number[]; root: Hex }[];
  commitments: { seedByte: number; commitment: Hex }[];
};

function tree(n: number, revoked: number[]): Hex {
  const t = V.trees.find((x) => x.leaves.length === n && JSON.stringify(x.revoked) === JSON.stringify(revoked));
  if (!t) throw new Error(`no Rust vector for a ${n}-leaf tree with ${JSON.stringify(revoked)} revoked`);
  return t.root;
}

const POOL = V.trees.find((x) => x.leaves.length === 33)!.leaves;

/** Synthetic member commitments (the generator's pool, in order). */
export const [A, B, C, D, E] = POOL as [Hex, Hex, Hex, Hex, Hex];
/** Rust roots: [A], [A, B], [A, B, C], [A, 0, C] (B revoked), [0, B, C, D, 0]. */
export const ROOT_A = tree(1, []);
export const ROOT_AB = tree(2, []);
export const ROOT_ABC = tree(3, []);
export const ROOT_ABC_B_REVOKED = tree(3, [1]);
export const ROOT_ABCDE_A_E_REVOKED = tree(5, [0, 4]);
/** Commitments Core derives from 32-byte seeds of one repeated byte. */
export const seedCommitment = (b: number): Hex => V.commitments.find((x) => x.seedByte === b)!.commitment;
