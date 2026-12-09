//! Generator of test/fixtures/stark-tree/vectors.json (citrate-identity, lane IDENTITY-STARK).
//!
//! The reference is citrate-chain `crates/citrate-stark` (AIR_MEMBERSHIP_V2, B21), the code that
//! precompile 0x0131 verifies against and Citrate Core's in-app prover links. This file is NOT
//! part of citrate-chain; it is kept here so anyone can regenerate and diff the vectors:
//!
//! ```text
//! git -C citrate-chain archive <rev> | tar -x -C chain
//! cp identity_tree_vectors.rs chain/crates/citrate-stark/examples/
//! cargo run --release -p citrate-stark --example identity_tree_vectors > vectors.json
//! ```
//!
//! Every input is printed next to its output, so the TypeScript port never re-derives an input
//! (the pseudo-random limbs come from a keccak stream here and are written out literally).

use citrate_stark::member::{self, Limbs, Secret, digest_key, digest_to_bytes, node, tree};
use citrate_stark::membership::{self, DEPTH, DIGEST};
use citrate_stark::poseidon2::{self, F, WIDTH};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use tiny_keccak::{Hasher, Keccak};

const P: u32 = 0x7f00_0001;

/// Deterministic limbs in [0, p): keccak256("identity-vectors" || label || ctr), rejection sampled.
struct Stream {
    label: Vec<u8>,
    ctr: u32,
    buf: Vec<u32>,
}

impl Stream {
    fn new(label: &str) -> Self {
        Stream { label: label.as_bytes().to_vec(), ctr: 0, buf: Vec::new() }
    }
    fn limb(&mut self) -> u32 {
        loop {
            if let Some(v) = self.buf.pop() {
                if v < P {
                    return v;
                }
                continue;
            }
            let mut h = Keccak::v256();
            h.update(b"identity-vectors");
            h.update(&self.label);
            h.update(&self.ctr.to_be_bytes());
            self.ctr += 1;
            let mut out = [0u8; 32];
            h.finalize(&mut out);
            self.buf = out
                .chunks_exact(4)
                .rev()
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]) & 0x7fff_ffff)
                .collect();
        }
    }
    fn digest(&mut self) -> Limbs {
        core::array::from_fn(|_| self.limb())
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::from("\"0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s.push('"');
    s
}

fn d(x: &Limbs) -> String {
    hex(&digest_to_bytes(x))
}

fn nums(x: &[u32]) -> String {
    let v: Vec<String> = x.iter().map(|n| n.to_string()).collect();
    format!("[{}]", v.join(","))
}

fn list(xs: &[Limbs]) -> String {
    let v: Vec<String> = xs.iter().map(d).collect();
    format!("[{}]", v.join(","))
}

fn to_f(x: &[u32; WIDTH]) -> [F; WIDTH] {
    core::array::from_fn(|i| F::from_u32(x[i]))
}

fn commitment(seed_byte: u8) -> Limbs {
    Secret::from_seed(&[seed_byte; 32]).commitment()
}

/// Root of the tree whose leaves are `leaves` with `revoked` indices set to the zero digest.
fn root_with(leaves: &[Limbs], revoked: &[usize]) -> Limbs {
    let mut l = leaves.to_vec();
    for &i in revoked {
        l[i] = [0u32; DIGEST];
    }
    tree::root(&l).expect("in range")
}

fn main() {
    let mut out: Vec<String> = Vec::new();
    out.push(format!(
        "\"source\":\"citrate-chain crates/citrate-stark (member.rs, membership.rs, poseidon2.rs) via identity_tree_vectors.rs\",\"p\":{P},\"depth\":{DEPTH}"
    ));

    // 1. The Poseidon2-24 permutation.
    let mut s = Stream::new("perm");
    let mut perms: Vec<[u32; WIDTH]> = vec![
        [0; WIDTH],
        core::array::from_fn(|i| i as u32),
        [P - 1; WIDTH],
    ];
    for _ in 0..5 {
        perms.push(core::array::from_fn(|_| s.limb()));
    }
    let pv: Vec<String> = perms
        .iter()
        .map(|x| {
            let y: [u32; WIDTH] = poseidon2::permute(to_f(x)).map(|v| v.as_canonical_u32());
            format!("{{\"in\":{},\"out\":{}}}", nums(x), nums(&y))
        })
        .collect();
    out.push(format!("\"permutation\":[{}]", pv.join(",")));

    // 2. Leaf and node hashes.
    let mut s = Stream::new("hash");
    let mut lv = Vec::new();
    let mut nv = Vec::new();
    for _ in 0..4 {
        let x = s.digest();
        let y: Limbs = membership::leaf_hash(&x.map(F::from_u32)).map(|v| v.as_canonical_u32());
        lv.push(format!("{{\"in\":{},\"out\":{}}}", d(&x), d(&y)));
        let (a, b) = (s.digest(), s.digest());
        nv.push(format!("{{\"left\":{},\"right\":{},\"out\":{}}}", d(&a), d(&b), d(&node(&a, &b))));
    }
    let z = [0u32; DIGEST];
    nv.push(format!("{{\"left\":{},\"right\":{},\"out\":{}}}", d(&z), d(&z), d(&node(&z, &z))));
    out.push(format!("\"leafHash\":[{}]", lv.join(",")));
    out.push(format!("\"nodeHash\":[{}]", nv.join(",")));

    // 3. Member commitments from seeds (Core makes these in the app; identity only receives them).
    let cv: Vec<String> = [0x00u8, 0x01, 0x0c, 0x64, 0x65, 0x66, 0x67, 0xff]
        .iter()
        .map(|&b| format!("{{\"seedByte\":{b},\"commitment\":{}}}", d(&commitment(b))))
        .collect();
    out.push(format!("\"commitments\":[{}]", cv.join(",")));

    // 4. Empty-subtree roots.
    out.push(format!("\"zeros\":{}", list(&tree::zeros())));

    // 5. Trees: roots and paths for several sizes, with and without revoked leaves.
    let mut s = Stream::new("tree");
    let pool: Vec<Limbs> = (0..40).map(|_| s.digest()).collect();
    let mut tv = Vec::new();
    for (n, revoked) in [
        (1usize, vec![]),
        (2, vec![]),
        (3, vec![]),
        (3, vec![1usize]),
        (5, vec![0, 4]),
        (8, vec![]),
        (17, vec![16]),
        (33, vec![0, 1, 2, 31]),
    ] {
        let leaves = &pool[..n];
        let root = root_with(leaves, &revoked);
        let mut eff = leaves.to_vec();
        for &i in &revoked {
            eff[i] = z;
        }
        let paths: Vec<String> = [0usize, n / 2, n - 1]
            .iter()
            .map(|&i| {
                let p = tree::path(&eff, i).expect("index");
                assert_eq!(member::root_from_path(&eff[i], &p), root);
                format!("{{\"index\":{i},\"siblings\":{}}}", list(&p.siblings))
            })
            .collect();
        let rv: Vec<String> = revoked.iter().map(|r| r.to_string()).collect();
        tv.push(format!(
            "{{\"leaves\":{},\"revoked\":[{}],\"root\":{},\"paths\":[{}]}}",
            list(leaves),
            rv.join(","),
            d(&root),
            paths.join(",")
        ));
    }
    out.push(format!("\"trees\":[{}]", tv.join(",")));

    // 6. Core's golden fixture: seeds 0x64..0x67 with the member 0x0c at index 2.
    let core: Vec<Limbs> = [0x64u8, 0x65, 0x0c, 0x66, 0x67].iter().map(|&b| commitment(b)).collect();
    let cp = tree::path(&core, 2).expect("index");
    out.push(format!(
        "\"coreFixture\":{{\"seedBytes\":[100,101,12,102,103],\"leaves\":{},\"root\":{},\"memberIndex\":2,\"siblings\":{}}}",
        list(&core),
        d(&tree::root(&core).expect("root")),
        list(&cp.siblings)
    ));

    // 7. A registry history: the root after each commit / revoke batch, in order (what the
    //    attestor posts), plus the digest keys (keccak256 of the 48 bytes).
    let mut s = Stream::new("history");
    let mut leaves: Vec<Limbs> = Vec::new();
    let mut steps = Vec::new();
    for (kind, arg) in [("commit", 3usize), ("commit", 5), ("revoke", 1), ("commit", 1), ("revoke", 6), ("commit", 64)] {
        let mut items = Vec::new();
        if kind == "commit" {
            for _ in 0..arg {
                let c = s.digest();
                leaves.push(c);
                items.push(c);
            }
        } else {
            items.push(leaves[arg]);
            leaves[arg] = z;
        }
        let root = tree::root(&leaves).expect("root");
        steps.push(format!("{{\"fn\":\"{kind}\",\"commitments\":{},\"root\":{}}}", list(&items), d(&root)));
    }
    out.push(format!("\"history\":[{}]", steps.join(",")));
    let kv: Vec<String> = pool[..3]
        .iter()
        .map(|x| format!("{{\"digest\":{},\"keccak256\":{}}}", d(x), hex(&digest_key(x))))
        .collect();
    out.push(format!("\"digestKeys\":[{}]", kv.join(",")));

    // 8. A large tree (2,000 leaves, every 7th revoked) for the incremental-update path.
    let mut s = Stream::new("large");
    let mut big: Vec<Limbs> = (0..2000).map(|_| s.digest()).collect();
    let first = big[0];
    let last = big[1999];
    for i in (0..2000).step_by(7) {
        big[i] = z;
    }
    out.push(format!(
        "\"large\":{{\"count\":2000,\"label\":\"large\",\"revokedEvery\":7,\"first\":{},\"last\":{},\"root\":{}}}",
        d(&first),
        d(&last),
        d(&tree::root(&big).expect("root"))
    ));

    println!("{{{}}}", out.join(",\n"));
}
