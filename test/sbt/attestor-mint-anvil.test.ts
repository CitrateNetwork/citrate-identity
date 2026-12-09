/**
 * Owner round 7 item 5, end to end on a throwaway local anvil (127.0.0.1, chain id 40204) with
 * the REAL contracts (test/fixtures/sbt/contracts.json, citrate-chain#566 @00aaad9b, provenance
 * inside): ERC-4337 v0.7 EntryPoint, PQAccount + PQAccountFactory, AttestorRegistry,
 * CitrateMembershipVerifierV2, MemberSBTv2 in MODE_ATTESTOR, Tok1bVerifyingPaymaster.
 *
 * What runs for real: the service's eligibility, store, chain reads, UserOp build, hash and
 * hybrid signature; the attestor PQAccount's validateUserOp (ML-DSA through 0x0123 AND the
 * co-signer's EIP-191 check); the paymaster's validation; MemberSBTv2.mintByAttestor and the
 * registry's consumeMint.
 *
 * TEST-ONLY stand-ins (Rule 1: fixtures, not evidence of a deployed chain):
 *  - anvil has no ML-DSA precompile, so 0x0123 is a BINDING ORACLE: it returns 1 only for an
 *    input (pk || sig || ctx_len || ctx || msg) that this test registered AFTER Node's FIPS 204
 *    ML-DSA-65 verified that exact signature. Without registration the account rejects (shown).
 *    The precompile-present run is the #639 rehearsal devnet (pending).
 *  - the "bundler" is the test calling EntryPoint.handleOps from an anvil key, and the sponsor
 *    signs like citrate-bundler#16 (whose own devnet test covers its policy checks).
 *
 * Needs `anvil` on PATH; skipped (and says why) without it. Keys are generated per run.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { createServer } from 'node:net';
import { generateKeyPairSync, sign as nodeSign, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { newDb } from 'pg-mem';
import {
  concat,
  createPublicClient,
  decodeAbiParameters,
  createWalletClient,
  encodeDeployData,
  getAddress,
  hexToBytes,
  http,
  keccak256,
  pad,
  parseAbi,
  toHex,
  type Address,
  type Hex,
  type PublicClient,
} from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

import type { KycCase } from '../../src/kyc-cases-pg.js';
import { SIGNATURE_PARAMS, createAccountData, predictPqAccount } from '../../src/pq-account/account.js';
import { InMemoryPqAccountBindingStore } from '../../src/pq-account/service.js';
import { MODE_HYBRID, type PqConfigV2 } from '../../src/pq-recovery/config-v2.js';
import { verifyMldsa65 } from '../../src/pq-recovery/crypto.js';
import { AttestorMintService } from '../../src/sbt/attestor-mint.js';
import { checkAttestorAccount } from '../../src/sbt/attestor-key.js';
import { viemSbtChain, type SponsorFields, type UserOpTransport } from '../../src/sbt/chain.js';
import { PgMintStore } from '../../src/sbt/mint-store-pg.js';
import { attestorNullifier, sbtPersonTag } from '../../src/sbt/person-tag.js';
import { CTX_USEROP, initCode, paymasterAndData, userOpHash, type UserOp } from '../../src/sbt/userop.js';
import { attestorKey } from './doubles.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = JSON.parse(readFileSync(join(HERE, '..', 'fixtures', 'sbt', 'contracts.json'), 'utf8')) as {
  contracts: Record<string, { bytecode: Hex }>;
};
const VECTORS = JSON.parse(readFileSync(join(HERE, '..', 'fixtures', 'sbt', 'person-tag-vectors.json'), 'utf8')) as {
  vectors: { personTag: Hex; attestorNullifier: Hex }[];
};
const HAVE_ANVIL = spawnSync('anvil', ['--version']).status === 0;
if (!HAVE_ANVIL) console.warn('attestor-mint-anvil: SKIPPED (anvil not on PATH)');

const CHAIN_ID = 40204;
// A per-run key, funded with anvil_setBalance (throwaway local chain only).
const DEPLOYER = privateKeyToAccount(generatePrivateKey());
const ORACLE = getAddress('0x0000000000000000000000000000000000000123');
// keccak256(calldata) -> SLOAD -> return 32 bytes: returns 1 only for registered inputs.
const ORACLE_CODE = '0x365f5f37365f20545f5260205ff3' as Hex;
const SPONSOR_CTX = 'citrate-paymaster/v1';

const PACKED = '(address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature)';
const EP_ABI = parseAbi([
  `function handleOps(${PACKED}[] ops, address beneficiary)`,
  `function getUserOpHash(${PACKED} op) view returns (bytes32)`,
  'function depositTo(address account) payable',
  'event UserOperationEvent(bytes32 indexed userOpHash, address indexed sender, address indexed paymaster, uint256 nonce, bool success, uint256 actualGasCost, uint256 actualGasUsed)',
  'event UserOperationRevertReason(bytes32 indexed userOpHash, address indexed sender, uint256 nonce, bytes revertReason)',
]);
const PM_ABI = parseAbi([`function sponsorDigest(${PACKED} op) view returns (bytes32)`, 'function deposit() payable']);
const SBT_ABI = parseAbi([
  'function bindGovernor(address)',
  'function seal()',
  'function ownerOf(uint256) view returns (address)',
  'function attestorNullifier(bytes32) pure returns (bytes)',
  'function tokenOfNullifier(bytes) view returns (uint256)',
]);
const REG_ABI = parseAbi([
  'function bindGovernor(address)',
  'function bindSunset(address)',
  'function bindMinter(address)',
  'function bindPause(address)',
  'function seal()',
  'function isNullifierUsed(uint8, bytes) view returns (bool)',
]);
const FACTORY_ABI = parseAbi([
  'function createAccount((bytes32[] signers, address[] signerCosigners, uint8 threshold, uint8 mode, bytes32[] guardians, address[] guardianCosigners, uint8 guardianThreshold, uint32 recoveryDelay) cfg, bytes32 userSalt) returns (address)',
]);

function packed(op: UserOp) {
  const g = (hi: bigint, lo: bigint) => pad(toHex((hi << 128n) | lo), { size: 32 });
  return {
    sender: op.sender,
    nonce: op.nonce,
    initCode: initCode(op),
    callData: op.callData,
    accountGasLimits: g(op.verificationGasLimit, op.callGasLimit),
    preVerificationGas: op.preVerificationGas,
    gasFees: g(op.maxPriorityFeePerGas, op.maxFeePerGas),
    paymasterAndData: paymasterAndData(op),
    signature: op.signature,
  };
}

function fromRpc(o: Record<string, unknown>): UserOp {
  const b = (k: string) => BigInt(o[k] as string);
  return {
    sender: o.sender as Address,
    nonce: b('nonce'),
    callData: o.callData as Hex,
    callGasLimit: b('callGasLimit'),
    verificationGasLimit: b('verificationGasLimit'),
    preVerificationGas: b('preVerificationGas'),
    maxFeePerGas: b('maxFeePerGas'),
    maxPriorityFeePerGas: b('maxPriorityFeePerGas'),
    paymaster: o.paymaster as Address,
    paymasterVerificationGasLimit: b('paymasterVerificationGasLimit'),
    paymasterPostOpGasLimit: b('paymasterPostOpGasLimit'),
    paymasterData: o.paymasterData as Hex,
    signature: o.signature as Hex,
  };
}

async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
  const port = (s.address() as { port: number }).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

describe.skipIf(!HAVE_ANVIL)('attestor-path MemberSBT mint against the real contracts (anvil)', () => {
  let anvil: ChildProcess;
  let rpc: string;
  let pub: PublicClient;
  let wallet: ReturnType<typeof createWalletClient>;
  const addr: Record<string, Address> = {};

  const deploy = async (name: string, abi: string[] = [], args: unknown[] = []): Promise<Address> => {
    const data = abi.length
      ? encodeDeployData({ abi: parseAbi(abi as [string]), bytecode: FIX.contracts[name]!.bytecode, args } as never)
      : FIX.contracts[name]!.bytecode;
    const hash = await wallet.sendTransaction({ account: DEPLOYER, chain: null, data, gas: 16_000_000n } as never);
    const r = await pub.waitForTransactionReceipt({ hash });
    if (!r.contractAddress || r.status !== 'success') throw new Error(`deploy ${name} failed`);
    return getAddress(r.contractAddress);
  };
  const write = async (to: Address, abi: readonly unknown[], functionName: string, args: unknown[] = [], value = 0n) => {
    const hash = await wallet.writeContract({ account: DEPLOYER, chain: null, address: to, abi, functionName, args, value, gas: 8_000_000n } as never);
    const r = await pub.waitForTransactionReceipt({ hash });
    if (r.status !== 'success') throw new Error(`${functionName} reverted`);
    return r;
  };
  const registerOracle = async (pk: Hex, sig: Hex, ctx: string, msg: Hex) => {
    // Bind: register only what Node's FIPS 204 ML-DSA-65 verifies.
    expect(verifyMldsa65(hexToBytes(pk), hexToBytes(msg), hexToBytes(sig), ctx)).toBe(true);
    const c = toHex(new TextEncoder().encode(ctx));
    const input = concat([pk, sig, toHex((c.length - 2) / 2, { size: 1 }), c, msg]);
    await pub.request({ method: 'anvil_setStorageAt' as never, params: [ORACLE, keccak256(input), pad('0x01', { size: 32 })] as never });
  };

  beforeAll(async () => {
    const port = await freePort();
    rpc = `http://127.0.0.1:${port}`;
    anvil = spawn('anvil', ['--host', '127.0.0.1', '--port', String(port), '--chain-id', String(CHAIN_ID), '--silent', '--code-size-limit', '50000'], { stdio: 'ignore' });
    pub = createPublicClient({ transport: http(rpc), pollingInterval: 100 }) as PublicClient;
    wallet = createWalletClient({ transport: http(rpc) });
    for (let i = 0; i < 100; i++) {
      try {
        await pub.getChainId();
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    await pub.request({ method: 'anvil_setCode' as never, params: [ORACLE, ORACLE_CODE] as never });
    await pub.request({ method: 'anvil_setBalance' as never, params: [DEPLOYER.address, toHex(10n ** 24n)] as never });
  }, 60_000);

  afterAll(() => {
    anvil?.kill('SIGKILL');
  });

  it('a KYC-verified member gets one MemberSBT from the attestor PQAccount, sponsored; never a second', async () => {
    // ── block-0-like setup (deployer = ceremony key, test keys only) ──
    addr.ep = await deploy('EntryPoint');
    addr.impl = await deploy('PQAccount', ['constructor(address)'], [addr.ep]);
    addr.factory = await deploy('PQAccountFactory', ['constructor(address)'], [addr.impl]);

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
    const attestor = predictPqAccount(addr.factory, addr.impl, cfg, salt);
    await write(addr.factory, FACTORY_ABI, 'createAccount', [cfg, salt]);
    expect(await pub.getCode({ address: attestor })).not.toBe('0x');

    addr.reg = await deploy(
      'AttestorRegistry',
      ['constructor(address, (address guardian, uint64 mintEpochSeconds, uint32 maxMintCap, uint16 maxGovCapBps), (address attestor, uint8 scopes, uint32 mintCap, uint16 govCapBps)[])'],
      [DEPLOYER.address, { guardian: getAddress('0x0000000000000000000000000000000000006a7d'), mintEpochSeconds: 3600n, maxMintCap: 500, maxGovCapBps: 3300 }, [{ attestor, scopes: 1, mintCap: 100, govCapBps: 3300 }]],
    );
    addr.ver = await deploy('CitrateMembershipVerifierV2', ['constructor(address, uint64)'], [addr.reg, 3600n]);
    addr.sbt = await deploy('MemberSBTv2', ['constructor(address, address, address, uint64, address, uint8)'], [
      addr.reg,
      addr.ver,
      DEPLOYER.address,
      BigInt(30 * 86_400),
      getAddress('0x00000000000000000000000000000000000051a5'),
      2,
    ]);
    await write(addr.reg, REG_ABI, 'bindGovernor', [getAddress('0x000000000000000000000000000000000000060f')]);
    await write(addr.reg, REG_ABI, 'bindSunset', [getAddress('0x0000000000000000000000000000000000005005')]);
    await write(addr.reg, REG_ABI, 'bindMinter', [addr.sbt]);
    await write(addr.reg, REG_ABI, 'bindPause', [getAddress('0x000000000000000000000000000000000000ba05')]);
    await write(addr.reg, REG_ABI, 'seal');
    await write(addr.sbt, SBT_ABI, 'bindGovernor', [getAddress('0x000000000000000000000000000000000000060f')]);
    await write(addr.sbt, SBT_ABI, 'seal');

    // The sponsor (citrate-bundler#16 role): a test ML-DSA-65 key; the paymaster pins its hash.
    const gen = generateKeyPairSync as unknown as (t: string) => { publicKey: KeyObject; privateKey: KeyObject };
    const sp = gen('ml-dsa-65');
    const spPk = toHex(Buffer.from((sp.publicKey.export({ format: 'jwk' }) as { pub: string }).pub, 'base64url'));
    addr.pm = await deploy('Tok1bVerifyingPaymaster', ['constructor(address, address, address, bytes32, uint256)'], [
      addr.ep,
      getAddress('0x0000000000000000000000000000000000000a11'),
      getAddress('0x000000000000000000000000000000000000060f'),
      keccak256(spPk),
      10n ** 19n,
    ]);
    await write(addr.pm, PM_ABI, 'deposit', [], 10n ** 20n);

    // The real chain reader sees what the service checks at boot.
    const chain = viemSbtChain(pub, { sbt: addr.sbt, entryPoint: addr.ep });
    expect(await chain.membershipMode()).toBe(2);
    expect(await chain.isSealed()).toBe(true);
    expect(await chain.attestorHasScope(attestor)).toBe(true);
    expect(checkAttestorAccount(await chain.attestorAccount(attestor), key, 0)).toEqual([]);

    // Shared vectors: the contract's nullifier equals ours.
    for (const v of VECTORS.vectors) {
      expect(await pub.readContract({ address: addr.sbt, abi: SBT_ABI, functionName: 'attestorNullifier', args: [v.personTag] })).toBe(v.attestorNullifier);
    }

    // ── the test bundler + sponsor ──
    const window = () => {
      const t = BigInt(Math.floor(Date.now() / 1000));
      return concat([pad(toHex(t + 600n), { size: 6 }), pad(toHex(t - 60n), { size: 6 })]);
    };
    const sponsorSign = async (o: Record<string, unknown>): Promise<SponsorFields> => {
      const op = fromRpc({ ...o, paymaster: addr.pm, paymasterVerificationGasLimit: '0x30d40', paymasterPostOpGasLimit: '0x0', paymasterData: window() });
      const head = paymasterAndData(op).slice(0, 2 + 64 * 2);
      const digest = (await pub.readContract({
        address: addr.pm,
        abi: PM_ABI,
        functionName: 'sponsorDigest',
        args: [{ ...packed(op), paymasterAndData: head as Hex }],
      })) as Hex;
      const sig = toHex(nodeSign(null, hexToBytes(digest), { key: sp.privateKey, context: Buffer.from(SPONSOR_CTX) } as never));
      await registerOracle(spPk, sig, SPONSOR_CTX, digest);
      return { paymaster: addr.pm, paymasterData: concat([window(), spPk, sig]), paymasterVerificationGasLimit: 200_000n, paymasterPostOpGasLimit: 0n };
    };
    const sent: Hex[] = [];
    let rejectedUnregistered = false;
    const transport: UserOpTransport = {
      sponsorStub: async () => ({ paymaster: addr.pm, paymasterData: concat([window(), spPk, toHex(new Uint8Array(3309))]), paymasterVerificationGasLimit: 200_000n, paymasterPostOpGasLimit: 0n }),
      sponsorSign: async (o) => sponsorSign(o),
      estimate: async () => ({ callGasLimit: 1_500_000n, verificationGasLimit: 600_000n, preVerificationGas: 80_000n }),
      async send(o) {
        const op = fromRpc(o);
        const h = (await pub.readContract({ address: addr.ep, abi: EP_ABI, functionName: 'getUserOpHash', args: [packed(op)] })) as Hex;
        const [pq] = decodeAbiParameters(SIGNATURE_PARAMS, op.signature);
        if (!rejectedUnregistered) {
          // The account consults 0x0123: before the oracle knows this signature, it fails (AA24).
          await expect(write(addr.ep, EP_ABI, 'handleOps', [[packed(op)], DEPLOYER.address])).rejects.toThrow();
          rejectedUnregistered = true;
        }
        await registerOracle(pq[0]!.pk, pq[0]!.sig, CTX_USEROP, h);
        await write(addr.ep, EP_ABI, 'handleOps', [[packed(op)], DEPLOYER.address]);
        sent.push(h);
        return h;
      },
      async receipt(h) {
        const logs = await pub.getContractEvents({ address: addr.ep, abi: EP_ABI, eventName: 'UserOperationEvent', args: { userOpHash: h }, fromBlock: 0n });
        const l = logs[0] as unknown as { args: { success: boolean }; transactionHash: Hex } | undefined;
        return l ? { success: l.args.success, txHash: l.transactionHash } : null;
      },
    };

    // ── identity side: a verified, adult, deduplicated member with a PQAccount ──
    const dedupKey = Buffer.alloc(32, 0x42);
    const tag = sbtPersonTag(dedupKey, 'Zofia Testowa-Kowal', '1991-04-17') as Hex;
    const member = predictPqAccount(addr.factory, addr.impl, { ...cfg, signers: [keccak256('0x0b0b')], signerCosigners: [getAddress('0x000000000000000000000000000000000000b0b0')] }, keccak256('0x01'));
    const accounts = new InMemoryPqAccountBindingStore();
    await accounts.putIfAbsent({ sub: 'zofia', account: member, configHash: keccak256('0x01'), chainId: CHAIN_ID, factory: addr.factory, userSalt: keccak256('0x01'), config: '0x', createdAt: 1 });
    const kyc: KycCase = { caseId: 'c1', externalUserId: 'zofia', status: 'verified', wrappedDek: 'x', legalHold: false, expiresAt: Date.now() + 86_400_000, createdAt: 1, updatedAt: 1 };
    const store = new PgMintStore(new (newDb().adapters.createPg().Pool)());
    await store.ensureSchema();
    const audit: unknown[] = [];
    const svc = new AttestorMintService({
      config: {
        chainId: CHAIN_ID,
        entryPoint: addr.ep,
        sbt: addr.sbt,
        attestor,
        attestorFactoryData: createAccountData(cfg, salt),
        paymaster: addr.pm,
        signerIndex: 0,
        maxMintsPerHour: 10,
      },
      cases: { getLatestCaseForUser: async (s) => (s === 'zofia' ? kyc : undefined), getAdultCheck: async () => 'adult' },
      dedup: { caseBinding: async () => ({ personId: 'p1', status: 'live' }), sbtPersonTag: async () => tag },
      accounts,
      store,
      chain,
      transport,
      key,
      audit: { record: async (e) => void audit.push(e) },
    });

    const first = await svc.request('zofia');
    expect(first.status).toBe('submitted');
    expect(sent).toEqual([first.userOpHash]); // the local hash equals EntryPoint.getUserOpHash
    const reverts = await pub.getContractEvents({ address: addr.ep, abi: EP_ABI, eventName: 'UserOperationRevertReason', fromBlock: 0n });
    expect(reverts.map((r) => (r as unknown as { args: { revertReason: Hex } }).args.revertReason)).toEqual([]);
    // The worker settles it from the receipt.
    await store.update('p1', { nextAttemptAt: 0 }, Date.now());
    await svc.processDue();
    const done = await svc.status('zofia');
    expect(done?.status).toBe('minted');
    expect(done?.tokenId).toBe('1');
    expect(await pub.readContract({ address: addr.sbt, abi: SBT_ABI, functionName: 'ownerOf', args: [1n] })).toBe(member);
    const n = attestorNullifier(tag);
    expect(await pub.readContract({ address: addr.sbt, abi: SBT_ABI, functionName: 'tokenOfNullifier', args: [n] })).toBe(1n);
    expect(await pub.readContract({ address: addr.reg, abi: REG_ABI, functionName: 'isNullifierUsed', args: [1, n] })).toBe(true);

    // Idempotent: asking again never sends a second UserOp.
    expect((await svc.request('zofia')).status).toBe('minted');
    expect(sent).toHaveLength(1);

    // The same person through another account: the chain already holds the tag's token.
    const store2 = new PgMintStore(new (newDb().adapters.createPg().Pool)());
    await store2.ensureSchema();
    const other = getAddress('0x000000000000000000000000000000000000c0c0');
    const accounts2 = new InMemoryPqAccountBindingStore();
    await accounts2.putIfAbsent({ sub: 'zofia', account: other, configHash: keccak256('0x01'), chainId: CHAIN_ID, factory: addr.factory, userSalt: keccak256('0x02'), config: '0x', createdAt: 1 });
    const svc2 = new AttestorMintService({
      config: { chainId: CHAIN_ID, entryPoint: addr.ep, sbt: addr.sbt, attestor, attestorFactoryData: createAccountData(cfg, salt), paymaster: addr.pm, signerIndex: 0, maxMintsPerHour: 10 },
      cases: { getLatestCaseForUser: async () => kyc, getAdultCheck: async () => 'adult' },
      dedup: { caseBinding: async () => ({ personId: 'p1', status: 'live' }), sbtPersonTag: async () => tag },
      accounts: accounts2,
      store: store2,
      chain,
      transport,
      key,
      audit: { record: async () => undefined },
    });
    expect(await svc2.request('zofia')).toMatchObject({ status: 'refused', reason: 'person_has_token_elsewhere' });
    expect(sent).toHaveLength(1);
  }, 120_000);
});
