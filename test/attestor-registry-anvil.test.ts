/**
 * TOK1B I2-3: the attestor client against the REAL AttestorRegistry on a throwaway local
 * anvil (chain id 31337, 127.0.0.1 only). Bytecode: test/fixtures/attestor-registry/
 * AttestorRegistry.json (citrate-chain#521 @8b683c96, provenance inside). Governance and
 * attestor keys are generated per run; the attestor key sits behind the same signing-backend
 * seam the KMS backend will fill (by reference, never in the client). Synthetic commitments.
 *
 * Needs `anvil` (Foundry) on PATH; without it the suite is skipped and says why.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { createServer } from 'node:net';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createPublicClient,
  createWalletClient,
  encodeAbiParameters,
  http,
  parseAbi,
  type Address,
  type Hex,
} from 'viem';
import { foundry } from 'viem/chains';
import { generatePrivateKey, privateKeyToAccount, sign } from 'viem/accounts';
import { AttestorClient, AttestorHalted, MemoryOutbox } from '../src/attestor/attestor-client.js';
import type { AttestorSigningBackend } from '../src/attestor/attestor-signer.js';
import { SCOPE_KYC_INDIVIDUAL as KYC } from '../src/attestor/registry-port.js';
import { AttestorConfigError, viemAttestorRegistry } from '../src/attestor/registry-viem.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIXTURE = JSON.parse(readFileSync(join(HERE, 'fixtures', 'attestor-registry', 'AttestorRegistry.json'), 'utf8')) as {
  bytecode: Hex;
};
const HAVE_ANVIL = spawnSync('anvil', ['--version']).status === 0;
if (!HAVE_ANVIL) console.warn('attestor-registry-anvil: SKIPPED (anvil not on PATH)');

const A = 13187176149728769244101763559390332181682905872547719203790072394306152140768n;
const B = 17130143961006095639028375174637457887738477684763049510070882483269120532541n;
const C = 16178127758529881144770525055816296738098640396110582590178342664896566184883n;
const D = 4236291871924217173372793912262218480689354112663396783948138782400101204536n;
const ROOT_1 = 20064754120617214909245894923431923067017856508346016211948512844588714050609n;
const ROOT_3_A_REVOKED = 21735992294126201580220978745664008134645432063375237074325786406860393892089n;

const GOV_ABI = parseAbi([
  'function addAttestor(address attestor, uint8 scopes, uint32 cap, uint16 govCap)',
  'function removeAttestor(address attestor)',
  'function commitmentRoot(address attestor, uint8 scope) view returns (uint256)',
  'function revocationCount(address attestor, uint8 scope) view returns (uint256)',
]);

async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
  const port = (s.address() as { port: number }).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

describe.skipIf(!HAVE_ANVIL)('attestor client on anvil against AttestorRegistry (chain#521)', () => {
  let anvil: ChildProcess;
  let rpcUrl: string;
  let registry: Address;
  const govKey = generatePrivateKey();
  const gov = privateKeyToAccount(govKey);
  const attKey = generatePrivateKey();
  const att = privateKeyToAccount(attKey);
  const backend: AttestorSigningBackend = {
    getAddress: async () => att.address,
    async signDigest(_ref, hash) {
      const s = await sign({ hash, privateKey: attKey });
      return { r: s.r, s: s.s, yParity: (s.yParity ?? 0) as 0 | 1 };
    },
  };
  const env = { ATTESTOR_SIGNING_KEY_REF: 'kms://test-only/attestor', ATTESTOR_ADDRESS: att.address };
  let pub: ReturnType<typeof createPublicClient>;
  let govWallet: ReturnType<typeof createWalletClient>;

  const client = (chainId = 31337) =>
    AttestorClient.create(env, {
      backend,
      registryFor: (signer) =>
        viemAttestorRegistry({ rpcUrl, chainId, registry, fromBlock: 0n, logSpan: 5n, receiptTimeoutMs: 20_000 }, signer),
      outbox: new MemoryOutbox(),
      options: { sleep: async () => undefined },
    });

  beforeAll(async () => {
    const port = await freePort();
    rpcUrl = `http://127.0.0.1:${port}`;
    anvil = spawn('anvil', ['--host', '127.0.0.1', '--port', String(port), '--chain-id', '31337', '--silent'], { stdio: 'ignore' });
    pub = createPublicClient({ chain: foundry, transport: http(rpcUrl) });
    for (let i = 0; i < 100; i++) {
      try {
        await pub.getBlockNumber();
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    // Fund both keys from anvil's default account via the test-only anvil_setBalance.
    for (const a of [gov.address, att.address]) {
      await pub.request({ method: 'anvil_setBalance' as never, params: [a, '0x56BC75E2D63100000'] as never });
    }
    govWallet = createWalletClient({ chain: foundry, transport: http(rpcUrl), account: gov });
    const ctor = encodeAbiParameters(
      [{ type: 'address' }, { type: 'uint64' }, { type: 'uint32' }, { type: 'uint16' }],
      [gov.address, 3600n, 500, 3300],
    );
    const hash = await govWallet.sendTransaction({ data: (FIXTURE.bytecode + ctor.slice(2)) as Hex, chain: foundry, account: gov });
    const rc = await pub.waitForTransactionReceipt({ hash });
    registry = rc.contractAddress!;
    const add = await govWallet.writeContract({
      address: registry,
      abi: GOV_ABI,
      functionName: 'addAttestor',
      args: [att.address, KYC, 500, 0],
      chain: foundry,
      account: gov,
    });
    await pub.waitForTransactionReceipt({ hash: add });
  }, 30_000);

  afterAll(() => {
    anvil?.kill('SIGTERM');
  });

  it('commits a batch whose on-chain root is the Semaphore root', async () => {
    const c = await client();
    for (const x of [A, B, C]) await c.enqueueCommit(KYC, x);
    const r = await c.flush(KYC);
    expect(r.landed).toEqual([expect.objectContaining({ fn: 'commit', size: 3, newRoot: ROOT_1 })]);
    expect(await pub.readContract({ address: registry, abi: GOV_ABI, functionName: 'commitmentRoot', args: [att.address, KYC] })).toBe(ROOT_1);
  }, 30_000);

  it('a fresh client rebuilds from chain events, then revokes by leaf removal', async () => {
    const c = await client();
    await c.enqueueCommit(KYC, D);
    await c.enqueueCommit(KYC, A); // already on chain: dropped, not resent
    await c.enqueueRevoke(KYC, A);
    let r = await c.flush(KYC);
    expect(r.dropped).toEqual([{ commitment: A, reason: 'already-on-chain' }]);
    // Revocations go first: A is revoked in the 3-leaf tree, then D is added.
    expect(r.landed.map((l) => l.fn)).toEqual(['revoke', 'commit']);
    expect(await pub.readContract({ address: registry, abi: GOV_ABI, functionName: 'commitmentRoot', args: [att.address, KYC] })).toBe(
      ROOT_3_A_REVOKED,
    );
    expect(await pub.readContract({ address: registry, abi: GOV_ABI, functionName: 'revocationCount', args: [att.address, KYC] })).toBe(1n);
    r = await c.flush(KYC);
    expect(r.landed).toHaveLength(0);
  }, 30_000);

  it('refuses to send on a chain id other than the configured one', async () => {
    const c = await client(40204);
    await c.enqueueCommit(KYC, 5n);
    await expect(c.flush(KYC)).rejects.toThrow(AttestorConfigError);
  }, 30_000);

  it('a removed attestor is frozen and sends nothing', async () => {
    const rm = await govWallet.writeContract({
      address: registry,
      abi: GOV_ABI,
      functionName: 'removeAttestor',
      args: [att.address],
      chain: foundry,
      account: gov,
    });
    await pub.waitForTransactionReceipt({ hash: rm });
    const before = await pub.getTransactionCount({ address: att.address });
    const c = await client();
    await c.enqueueCommit(KYC, 6n);
    await expect(c.flush(KYC)).rejects.toThrow(AttestorHalted);
    expect(c.haltReason).toBe('frozen');
    expect(await pub.getTransactionCount({ address: att.address })).toBe(before);
  }, 30_000);
});
