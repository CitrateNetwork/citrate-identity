/**
 * TOK1B I2-5 SPIKE, TEST-ONLY reference prototype. Not imported by src/, not production code,
 * not constant-time, not reviewed for deployment. Decision record: citrate-federation
 * .agentile/adrs/ADR-2026-11-30-tok1b-cross-attestor-dedup-tag.md.
 *
 * Shows that a cross-attestor deduplication tag can be the RFC 9497 OPRF-mode function
 * (2HashDH) for ciphersuite P256-SHA256, evaluated by t of n servers that each hold a Shamir
 * share of the key:
 *   tag(x) = SHA-256(I2OSP(len x, 2) || x || I2OSP(33, 2) || ser(k * H(x)) || "Finalize")
 * where H = HashToGroup with DST "HashToGroup-OPRFV1-\x00-P256-SHA256".
 *   1. the single-key function reproduces the RFC 9497 Appendix A.3.1 vectors;
 *   2. any t shares give the same tag as the whole key, and two attestors with independent
 *      blinds get the same tag for the same person;
 *   3. fewer than t shares give a wrong tag;
 *   4. each share carries a Chaum-Pedersen DLEQ proof against its public share key, so a
 *      server that returns a wrong evaluation is detected and left out;
 *   5. servers see only blinded points, fresh per query;
 *   6. registry quorum intersection: with t > n/2, two concurrent inserts of the same lookup key
 *      through different t-subsets always meet at one server.
 * The DLEQ here is a plain Chaum-Pedersen proof, NOT the RFC 9497 GenerateProof encoding.
 * Synthetic inputs only (the RFC's own inputs and made-up attribute strings).
 */
import { describe, expect, it } from 'vitest';
import { p256, hashToCurve } from '@noble/curves/p256';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';

const Point = p256.ProjectivePoint;
type P = InstanceType<typeof Point>;
const N = p256.CURVE.n;
const CONTEXT = concatBytes(utf8ToBytes('OPRFV1-'), new Uint8Array([0]), utf8ToBytes('-P256-SHA256'));
const H2G_DST = concatBytes(utf8ToBytes('HashToGroup-'), CONTEXT);

const mod = (a: bigint) => ((a % N) + N) % N;
function inv(a: bigint): bigint {
  // Fermat inverse modulo the prime group order.
  let r = 1n, b = mod(a), e = N - 2n;
  while (e > 0n) {
    if (e & 1n) r = mod(r * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return r;
}
const i2osp2 = (n: number) => new Uint8Array([(n >> 8) & 0xff, n & 0xff]);
const ser = (p: P) => p.toRawBytes(true);
const scalarFromHex = (h: string) => BigInt('0x' + h);
let seed = 1n;
/** Deterministic test scalars (never use outside tests). */
const testScalar = () => mod(BigInt('0x' + bytesToHex(sha256(utf8ToBytes(`tok1b-i2-5-scalar-${seed++}`)))));

function hashToGroup(x: Uint8Array): P {
  const h = hashToCurve(x, { DST: H2G_DST }) as unknown as { toAffine(): { x: bigint; y: bigint } };
  const a = h.toAffine();
  return Point.fromAffine(a);
}
function finalize(x: Uint8Array, unblinded: P): string {
  const e = ser(unblinded);
  return bytesToHex(sha256(concatBytes(i2osp2(x.length), x, i2osp2(e.length), e, utf8ToBytes('Finalize'))));
}

// ── client (the attestor) ──────────────────────────────────────────────────
function blind(x: Uint8Array, r = testScalar()) {
  return { r, blinded: hashToGroup(x).multiply(r) };
}
function unblindFinalize(x: Uint8Array, r: bigint, evaluated: P): string {
  return finalize(x, evaluated.multiply(inv(r)));
}

// ── threshold key (dealer only for the prototype; production uses a DKG) ───
function share(k: bigint, t: number, n: number) {
  const coeffs = [k, ...Array.from({ length: t - 1 }, testScalar)];
  return Array.from({ length: n }, (_, j) => {
    const id = BigInt(j + 1);
    let y = 0n;
    for (let d = coeffs.length - 1; d >= 0; d--) y = mod(y * id + coeffs[d]!);
    return { id, k: y, K: Point.BASE.multiply(y) };
  });
}
function lagrangeAtZero(ids: bigint[], i: bigint): bigint {
  let num = 1n, den = 1n;
  for (const j of ids) if (j !== i) {
    num = mod(num * j);
    den = mod(den * (j - i));
  }
  return mod(num * inv(den));
}

// ── server evaluation with a Chaum-Pedersen DLEQ proof ─────────────────────
function challenge(...ps: P[]): bigint {
  return mod(BigInt('0x' + bytesToHex(sha256(concatBytes(utf8ToBytes('tok1b-i2-5-dleq'), ...ps.map(ser))))));
}
function evaluateShare(s: { id: bigint; k: bigint; K: P }, B: P) {
  const Z = B.multiply(s.k);
  const w = testScalar();
  const c = challenge(Point.BASE, s.K, B, Z, Point.BASE.multiply(w), B.multiply(w));
  return { id: s.id, Z, c, z: mod(w - c * s.k) };
}
function verifyShare(K: P, B: P, e: { Z: P; c: bigint; z: bigint }): boolean {
  const t1 = Point.BASE.multiply(e.z).add(K.multiply(e.c));
  const t2 = B.multiply(e.z).add(e.Z.multiply(e.c));
  return challenge(Point.BASE, K, B, e.Z, t1, t2) === e.c;
}
function combine(evals: { id: bigint; Z: P }[]): P {
  const ids = evals.map((e) => e.id);
  return evals.map((e) => e.Z.multiply(lagrangeAtZero(ids, e.id))).reduce((a, b) => a.add(b));
}

// ── RFC 9497 Appendix A.3.1 (P256-SHA256, OPRF mode) ───────────────────────
const SKSM = scalarFromHex('159749d750713afe245d2d39ccfaae8381c53ce92d098a9375ee70739c7ac0bf');
const RFC_BLIND = scalarFromHex('3338fa65ec36e0290022b48eb562889d89dbfa691d1cde91517fa222ed7ad364');
const VECTORS = [
  {
    input: '00',
    blinded: '03723a1e5c09b8b9c18d1dcbca29e8007e95f14f4732d9346d490ffc195110368d',
    evaluated: '030de02ffec47a1fd53efcdd1c6faf5bdc270912b8749e783c7ca75bb412958832',
    output: 'a0b34de5fa4c5b6da07e72af73cc507cceeb48981b97b7285fc375345fe495dd',
  },
  {
    input: '5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a',
    blinded: '03cc1df781f1c2240a64d1c297b3f3d16262ef5d4cf102734882675c26231b0838',
    evaluated: '03a0395fe3828f2476ffcd1f4fe540e5a8489322d398be3c4e5a869db7fcb7c52c',
    output: 'c748ca6dd327f0ce85f4ae3a8cd6d4d5390bbb804c9e12dcf94f853fece3dcce',
  },
];

const tagInput = (type: string, value: string) => utf8ToBytes(`citrate-dedup/v1|${type}|${value}`);

describe('TOK1B I2-5 spike: threshold 2HashDH dedup tag (test-only prototype)', () => {
  it('the single-key function reproduces RFC 9497 A.3.1 (P256-SHA256 OPRF mode)', () => {
    for (const v of VECTORS) {
      const x = hexToBytes(v.input);
      const { blinded } = blind(x, RFC_BLIND);
      expect(bytesToHex(ser(blinded))).toBe(v.blinded);
      const evaluated = blinded.multiply(SKSM);
      expect(bytesToHex(ser(evaluated))).toBe(v.evaluated);
      expect(unblindFinalize(x, RFC_BLIND, evaluated)).toBe(v.output);
    }
  });

  it('any t of n shares give the whole-key tag; two attestors get the same tag', () => {
    const shares = share(SKSM, 3, 5);
    const x = tagInput('name_dob', 'ada lovelace|151210');
    const whole = finalize(x, hashToGroup(x).multiply(SKSM));
    for (const subset of [[0, 1, 2], [2, 3, 4], [0, 2, 4], [1, 3, 4]]) {
      const q = blind(x); // a fresh blind per query, per attestor
      const evals = subset.map((i) => evaluateShare(shares[i]!, q.blinded));
      expect(unblindFinalize(x, q.r, combine(evals))).toBe(whole);
    }
    const other = tagInput('name_dob', 'ada lovelace|151211');
    const q = blind(other);
    expect(unblindFinalize(other, q.r, combine([0, 1, 2].map((i) => evaluateShare(shares[i]!, q.blinded))))).not.toBe(whole);
  });

  it('fewer than t shares give a wrong tag', () => {
    const shares = share(SKSM, 3, 5);
    const x = tagInput('national_id', 'XX|123456789');
    const whole = finalize(x, hashToGroup(x).multiply(SKSM));
    const q = blind(x);
    expect(unblindFinalize(x, q.r, combine([0, 1].map((i) => evaluateShare(shares[i]!, q.blinded))))).not.toBe(whole);
  });

  it('a wrong share evaluation fails its DLEQ proof and is left out', () => {
    const shares = share(SKSM, 3, 5);
    const x = tagInput('document', 'XX|P1234567');
    const whole = finalize(x, hashToGroup(x).multiply(SKSM));
    const q = blind(x);
    const evals = shares.map((s) => evaluateShare(s, q.blinded));
    const bad = { ...evals[1]!, Z: evals[1]!.Z.add(Point.BASE) }; // server 2 lies
    const answered = [evals[0]!, bad, evals[2]!, evals[3]!, evals[4]!];
    const ok = answered.filter((e, i) => verifyShare(shares[i]!.K, q.blinded, e));
    expect(ok.map((e) => e.id)).toEqual([1n, 3n, 4n, 5n]);
    expect(unblindFinalize(x, q.r, combine(ok.slice(0, 3)))).toBe(whole);
    // Combining the lying share without checking gives a wrong tag (a false negative).
    expect(unblindFinalize(x, q.r, combine([evals[0]!, bad, evals[2]!]))).not.toBe(whole);
  });

  it('servers see only fresh blinded points', () => {
    const x = tagInput('name_dob', 'ada lovelace|151210');
    const a = blind(x).blinded;
    const b = blind(x).blinded;
    expect(a.equals(b)).toBe(false);
    expect(a.equals(hashToGroup(x))).toBe(false);
  });

  it('registry quorum: with t > n/2 two concurrent inserts through different t-subsets meet', () => {
    const n = 5, t = 3;
    const subsets: number[][] = [];
    for (let m = 0; m < 1 << n; m++) {
      const s = [...Array(n).keys()].filter((i) => m & (1 << i));
      if (s.length === t) subsets.push(s);
    }
    for (const a of subsets) for (const b of subsets) expect(a.some((i) => b.includes(i))).toBe(true);
    // With t = n/2 (n = 4, t = 2) disjoint quorums exist, so a race could insert twice.
    expect([0, 1].some((i) => [2, 3].includes(i))).toBe(false);
  });
});
