/**
 * Owner round 8 item 5 (B21), end to end on a throwaway local anvil (127.0.0.1, chain id 40204)
 * with the REAL contracts (test/fixtures/sbt/contracts.json; AttestorRegistry and PQAccount are
 * byte-identical to citrate-chain main): ERC-4337 v0.7 EntryPoint, PQAccount + factory,
 * AttestorRegistry, CitrateMembershipVerifierV2, MemberSBTv2 in MODE_STARK (1),
 * Tok1bVerifyingPaymaster.
 *
 * What runs for real: the KYC gate, the commitment store and outbox (pg-mem), the attestor
 * client, the STARK tree, the registry adapter (eth_call simulation, reads, event replay), the
 * UserOp build, hash and hybrid signature, the attestor PQAccount's validateUserOp, the
 * paymaster's validation and AttestorRegistry.commit / revoke from the PQAccount.
 *
 * The roots the registry ends up holding are checked against the Rust citrate-stark vectors:
 * Core's golden fixture (seeds 0x64, 0x65, 0x0c, 0x66, 0x67, member at index 2) is exactly the
 * tree five registrations produce, so Core proves against the root identity posts.
 *
 * TEST-ONLY stand-ins (Rule 1): the ML-DSA oracle at 0x0123, the test bundler and sponsor
 * (`test/helpers/aa-anvil.ts`), a never-paused EmergencyPause, and the KYC case store double.
 * Needs `anvil` on PATH.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { newDb } from 'pg-mem';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { getAddress, keccak256, parseAbi, toHex, type Hex } from 'viem';

import { AttestorClient } from '../../src/attestor/attestor-client.js';
import { PgAttestorOutbox } from '../../src/attestor/outbox-pg.js';
import { SCOPE_KYC_INDIVIDUAL as KYC } from '../../src/attestor/registry-port.js';
import { REGISTRY_NONCE_KEY, userOpAttestorRegistry } from '../../src/attestor/registry-userop.js';
import { PgStarkCommitmentStore } from '../../src/attestor/stark-commitment-store.js';
import { StarkMembershipService } from '../../src/attestor/stark-membership.js';
import { StarkTree, rootFromPath } from '../../src/attestor/stark-tree.js';
import type { KycCase } from '../../src/kyc-cases-pg.js';
import { DedupIndex } from '../../src/kyc-dedup.js';
import { createAccountData, predictPqAccount } from '../../src/pq-account/account.js';
import { MODE_HYBRID, type PqConfigV2 } from '../../src/pq-recovery/config-v2.js';
import { checkAttestorAccount } from '../../src/sbt/attestor-key.js';
import { MODE_STARK, viemSbtChain } from '../../src/sbt/chain.js';
import { HAVE_ANVIL, startAnvil, type AnvilAA } from '../helpers/aa-anvil.js';
import { attestorKey } from '../sbt/doubles.js';

if (!HAVE_ANVIL) console.warn('stark-attestor-anvil: SKIPPED (anvil not on PATH)');

const HERE = dirname(fileURLToPath(import.meta.url));
const V = JSON.parse(readFileSync(join(HERE, '..', 'fixtures', 'stark-tree', 'vectors.json'), 'utf8')) as {
  commitments: { seedByte: number; commitment: Hex }[];
  coreFixture: { seedBytes: number[]; leaves: Hex[]; root: Hex; memberIndex: number; siblings: Hex[] };
};
/** Synthetic commitments from the Rust vector pool (distinct from Core's seed commitments). */
const POOL = (JSON.parse(readFileSync(join(HERE, '..', 'fixtures', 'stark-tree', 'vectors.json'), 'utf8')) as { trees: { leaves: Hex[] }[] }).trees.find(
  (t) => t.leaves.length === 33,
)!.leaves;
const CHAIN_ID = 40204;
const GOV = getAddress('0x000000000000000000000000000000000000060f');
const REG_ABI = parseAbi([
  'function bindGovernor(address)',
  'function bindSunset(address)',
  'function bindMinter(address)',
  'function bindPause(address)',
  'function seal()',
  'function commitmentRoot(address, uint8) view returns (bytes)',
  'function commitmentCount(address, uint8) view returns (uint256)',
  'function revocationCount(address, uint8) view returns (uint256)',
  'function rootStatus(address, uint8, bytes) view returns (bool known, uint64 supersededAt)',
]);
const SBT_ABI = parseAbi(['function bindGovernor(address)', 'function seal()']);
const FACTORY_ABI = parseAbi([
  'function createAccount((bytes32[] signers, address[] signerCosigners, uint8 threshold, uint8 mode, bytes32[] guardians, address[] guardianCosigners, uint8 guardianThreshold, uint32 recoveryDelay) cfg, bytes32 userSalt) returns (address)',
]);

describe.skipIf(!HAVE_ANVIL)('STARK attestor against the real contracts (anvil)', () => {
  let a: AnvilAA;
  beforeAll(async () => {
    a = await startAnvil(CHAIN_ID);
  }, 60_000);
  afterAll(() => a?.kill());

  it("posts Core's golden tree root from the role:InitialAttestor PQAccount, then a revocation; the chain log replays", async () => {
    // ── block-0-like setup (deployer = ceremony key, test keys only) ──
    const ep = await a.deploy('EntryPoint');
    const impl = await a.deploy('PQAccount', ['constructor(address)'], [ep]);
    const factory = await a.deploy('PQAccountFactory', ['constructor(address)'], [impl]);
    const key = attestorKey();
    const g = [keccak256('0x6701'), keccak256('0x6702')].sort();
    const cfg: PqConfigV2 = {
      signers: [keccak256(toHex(key.mldsaPublicKey))],
      signerCosigners: [key.cosigner],
      threshold: 1,
      mode: MODE_HYBRID,
      guardians: g as Hex[],
      guardianCosigners: [getAddress('0x6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a01'), getAddress('0x6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a02')],
      guardianThreshold: 2,
      recoveryDelay: 14 * 86_400,
    };
    const salt = keccak256(toHex('role:InitialAttestor'));
    const attestor = predictPqAccount(factory, impl, cfg, salt);
    await a.write(factory, FACTORY_ABI, 'createAccount', [cfg, salt]);
    const reg = await a.deploy(
      'AttestorRegistry',
      ['constructor(address, (address guardian, uint64 mintEpochSeconds, uint32 maxMintCap, uint16 maxGovCapBps), (address attestor, uint8 scopes, uint32 mintCap, uint16 govCapBps)[])'],
      [a.deployer, { guardian: getAddress('0x0000000000000000000000000000000000006a7d'), mintEpochSeconds: 3600n, maxMintCap: 500, maxGovCapBps: 3300 }, [{ attestor, scopes: 1, mintCap: 100, govCapBps: 3300 }]],
    );
    const ver = await a.deploy('CitrateMembershipVerifierV2', ['constructor(address, uint64)'], [reg, 3600n]);
    const sbt = await a.deploy('MemberSBTv2', ['constructor(address, address, address, uint64, address, uint8)'], [
      reg,
      ver,
      a.deployer,
      BigInt(30 * 86_400),
      getAddress('0x00000000000000000000000000000000000051a5'),
      MODE_STARK,
    ]);
    await a.write(reg, REG_ABI, 'bindGovernor', [GOV]);
    await a.write(reg, REG_ABI, 'bindSunset', [getAddress('0x0000000000000000000000000000000000005005')]);
    await a.write(reg, REG_ABI, 'bindMinter', [sbt]);
    // EmergencyPause stand-in: AttestorRegistry.commit asks isPaused(this); this code answers
    // false (32 zero bytes) to every call. Pause behaviour itself is covered by the model tests.
    const pause = getAddress('0x000000000000000000000000000000000000ba05');
    await a.pub.request({ method: 'anvil_setCode' as never, params: [pause, '0x60206000f3'] as never });
    await a.write(reg, REG_ABI, 'bindPause', [pause]);
    await a.write(reg, REG_ABI, 'seal');
    await a.write(sbt, SBT_ABI, 'bindGovernor', [GOV]);
    await a.write(sbt, SBT_ABI, 'seal');
    const { transport, paymaster, sent, gasUsed } = await a.bundler(ep, { callGasLimit: 2_500_000n });

    // What the service checks at boot.
    const chain = viemSbtChain(a.pub, { sbt, entryPoint: ep });
    expect(await chain.membershipMode()).toBe(MODE_STARK);
    expect(await chain.attestorHasScope(attestor)).toBe(true);
    expect(checkAttestorAccount(await chain.attestorAccount(attestor), key, 0)).toEqual([]);

    // ── identity side ──
    const pool = new (newDb().adapters.createPg().Pool)();
    const outbox = new PgAttestorOutbox(pool, attestor);
    await outbox.ensureSchema();
    const store = new PgStarkCommitmentStore(pool);
    await store.ensureSchema();
    const index = new DedupIndex(pool);
    await index.ensureSchema();
    const port = userOpAttestorRegistry(
      { chainId: CHAIN_ID, entryPoint: ep, attestor, attestorFactoryData: createAccountData(cfg, salt), paymaster, signerIndex: 0, registry: reg, fromBlock: 0n, receiptPollMs: 50 },
      { client: a.pub, transport, key },
    );
    const client = AttestorClient.create({ attestor, registry: port, outbox, options: { maxBatch: 5 } });
    const cases = new Map<string, KycCase>();
    const svc = new StarkMembershipService({
      config: { batch: 5, flushMs: 600_000, rotateMinMs: 30 * 86_400_000 },
      client,
      outbox,
      store,
      cases: { getLatestCaseForUser: async (s) => cases.get(s), getAdultCheck: async () => 'adult' },
      dedup: {
        async caseBinding(caseId) {
          const personId = await index.personForCase(caseId);
          const p = personId ? await index.getPerson(personId) : null;
          return personId && p ? { personId, status: p.status } : null;
        },
      },
      audit: { record: async () => undefined },
      paid: { check: async () => 'paid' },
    });

    // Five KYC-verified members register the commitments Core derives from their seeds.
    const persons: string[] = [];
    for (const b of V.coreFixture.seedBytes) {
      const sub = `member-${b}`;
      const personId = await index.createPerson(undefined, Date.now());
      await index.linkCase(`case-${b}`, personId, Date.now());
      persons.push(personId);
      cases.set(sub, { caseId: `case-${b}`, externalUserId: sub, status: 'verified', wrappedDek: 'x', legalHold: false, expiresAt: Date.now() + 86_400_000, createdAt: 1, updatedAt: 1 });
      const c = V.commitments.find((x) => x.seedByte === b)!.commitment;
      expect((await svc.register(sub, c, false)).status).toBe('queued');
    }
    expect(sent).toHaveLength(0);

    // One root post: a sponsored UserOp from the attestor PQAccount.
    const r1 = await svc.tick();
    expect(r1?.landed).toEqual([expect.objectContaining({ fn: 'commit', size: 5, newRoot: V.coreFixture.root, attempts: 1 })]);
    expect(sent).toHaveLength(1);
    expect(await a.pub.readContract({ address: reg, abi: REG_ABI, functionName: 'commitmentRoot', args: [attestor, KYC] })).toBe(V.coreFixture.root);
    expect(await a.pub.readContract({ address: reg, abi: REG_ABI, functionName: 'rootStatus', args: [attestor, KYC, V.coreFixture.root] })).toEqual([true, 0n]);

    // The member at index 2 (seed 0x0c) gets Core's golden path to the on-chain root.
    const member = await svc.status('member-12');
    expect(member).toMatchObject({ status: 'committed', attestor, scope: 1, leafIndex: V.coreFixture.memberIndex, root: V.coreFixture.root });
    expect(member!.siblings).toEqual(V.coreFixture.siblings);

    // A deterministic revert is named by simulation and never sent as a UserOp.
    const dup = await port.submit({ fn: 'commit', scope: KYC, commitments: [V.coreFixture.leaves[0]!], newRoot: V.coreFixture.root });
    expect(dup).toEqual({ kind: 'reverted', error: 'AlreadyCommitted' });
    expect(sent).toHaveLength(1);

    // The dedup person behind seed 0x66 is revoked: its leaf is zeroed at the next tick.
    await index.markRevoked(persons[3]!, Date.now());
    const r2 = await svc.tick();
    const expected = new StarkTree(V.coreFixture.leaves);
    expected.zero(3);
    expect(r2?.landed).toEqual([expect.objectContaining({ fn: 'revoke', size: 1, newRoot: expected.root })]);
    expect(await a.pub.readContract({ address: reg, abi: REG_ABI, functionName: 'revocationCount', args: [attestor, KYC] })).toBe(1n);
    const [, supersededAt] = (await a.pub.readContract({ address: reg, abi: REG_ABI, functionName: 'rootStatus', args: [attestor, KYC, V.coreFixture.root] })) as [boolean, bigint];
    expect(supersededAt).toBeGreaterThan(0n);
    expect(await svc.status('member-102')).toMatchObject({ status: 'revoked' });
    const after = await svc.status('member-12');
    expect(rootFromPath(V.coreFixture.leaves[2]!, { index: after!.pathIndex!, siblings: after!.siblings! })).toBe(expected.root);

    // A fresh client rebuilds the tree from the chain's own events and agrees.
    const fresh = AttestorClient.create({ attestor, registry: port, outbox, options: {} });
    await fresh.sync(KYC);
    expect(await fresh.status(KYC, V.coreFixture.leaves[0]!)).toMatchObject({ state: 'live', root: expected.root });

    // A full default batch (32 commitments) is one UserOp under the sponsor's callData cap.
    for (const c of POOL.slice(0, 32)) await fresh.enqueueCommit(KYC, c);
    const r3 = await fresh.flush(KYC);
    expect(r3.landed).toEqual([expect.objectContaining({ fn: 'commit', size: 32, attempts: 1 })]);
    expect(await a.pub.readContract({ address: reg, abi: REG_ABI, functionName: 'commitmentCount', args: [attestor, KYC] })).toBe(37n);

    // Every root post went on the one registry nonce lane; record gas for the sponsor profile.
    const EP_NONCE = parseAbi(['function getNonce(address, uint192) view returns (uint256)']);
    expect(await a.pub.readContract({ address: ep, abi: EP_NONCE, functionName: 'getNonce', args: [attestor, REGISTRY_NONCE_KEY] })).toBe((REGISTRY_NONCE_KEY << 64n) + 3n);
    const used = sent.map((h) => gasUsed.get(h));
    expect(used).toHaveLength(3);
    expect(used.every((g) => typeof g === 'bigint' && g > 0n)).toBe(true);
    // eslint-disable-next-line no-console
    console.log(`[stark-attestor-anvil] actualGasUsed commit(5)=${used[0]} revoke(1)=${used[1]} commit(32)=${used[2]} (anvil, 0x0123 oracle)`);
  }, 180_000);
});
