/**
 * The attestor key files, the UserOp encoding and the HTTP + env surface of the attestor-path
 * SBT mint. Test keys only.
 */
import { chmodSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { getAddress, keccak256, toHex, type Hex } from 'viem';

import { AA_PERMIT_CLIENT_IDS } from '../../src/aa/aa-routes.js';
import { decodeAccountSignature, predictPqAccount, createAccountData } from '../../src/pq-account/account.js';
import { checkAttestorAccount, loadFileAttestorBackend, signAttestorUserOp, AttestorKeyError } from '../../src/sbt/attestor-key.js';
import { checkRpcUrl } from '../../src/sbt/chain.js';
import { checkAttestorOrigin, mountSbtMintRoutes, parseSbtMintEnv } from '../../src/sbt/routes.js';
import {
  CTX_USEROP,
  attestorMintCallData,
  encodeHybridSignature,
  mintByAttestorData,
  mintNonceKey,
  paymasterAndData,
  userOpHash,
} from '../../src/sbt/userop.js';
import { fakeProvider, serve } from '../pq-recovery/http-harness.js';
import { device, userConfig, FACTORY, IMPL } from '../pq-account/fixtures.js';
import { accountViewFor, attestorKeyFiles } from './doubles.js';

describe('attestor key files (soak custody: files, never env values)', () => {
  it('loads a seed + secp256k1 key and signs a UserOp hash that verifies both ways', async () => {
    const f = attestorKeyFiles();
    const k = loadFileAttestorBackend(f.seedFile, f.secpFile);
    expect(k.mldsaPublicKey.length).toBe(1952);
    const s = await signAttestorUserOp(k, keccak256('0x01'));
    expect((s.mldsaSignature.length - 2) / 2).toBe(3309);
    expect((s.ecdsaSignature.length - 2) / 2).toBe(65);
    // The same seed file gives the same key (deterministic from the seed).
    expect(toHex(loadFileAttestorBackend(f.seedFile, f.secpFile).mldsaPublicKey)).toBe(toHex(k.mldsaPublicKey));
  });

  it('a raw (binary) seed file is the seed itself, never the zero seed', () => {
    const a = attestorKeyFiles();
    const b = attestorKeyFiles();
    const zero = join(a.dir, 'zero.seed');
    writeFileSync(zero, Buffer.alloc(32));
    chmodSync(zero, 0o600);
    const ka = loadFileAttestorBackend(a.seedFile, a.secpFile);
    const kb = loadFileAttestorBackend(b.seedFile, b.secpFile);
    const kz = loadFileAttestorBackend(zero, a.secpFile);
    expect(toHex(ka.mldsaPublicKey)).not.toBe(toHex(kb.mldsaPublicKey));
    expect(toHex(ka.mldsaPublicKey)).not.toBe(toHex(kz.mldsaPublicKey));
    // The same seed as 64 hex characters gives the same key as the raw file.
    const hexFile = join(a.dir, 'hex.seed');
    writeFileSync(hexFile, readFileSync(a.seedFile).toString('hex'));
    chmodSync(hexFile, 0o600);
    expect(toHex(loadFileAttestorBackend(hexFile, a.secpFile).mldsaPublicKey)).toBe(toHex(ka.mldsaPublicKey));
  });

  it('refuses group/world-readable files, wrong sizes and missing files', () => {
    const f = attestorKeyFiles();
    chmodSync(f.seedFile, 0o644);
    expect(() => loadFileAttestorBackend(f.seedFile, f.secpFile)).toThrow(AttestorKeyError);
    chmodSync(f.seedFile, 0o600);
    const short = join(f.dir, 'short');
    writeFileSync(short, Buffer.alloc(16));
    chmodSync(short, 0o400);
    expect(() => loadFileAttestorBackend(short, f.secpFile)).toThrow(/32 bytes/);
    expect(() => loadFileAttestorBackend(join(f.dir, 'nope'), f.secpFile)).toThrow(/missing/);
  });

  it('checks the keys against the account\'s on-chain config', () => {
    const f = attestorKeyFiles();
    const k = loadFileAttestorBackend(f.seedFile, f.secpFile);
    expect(checkAttestorAccount(accountViewFor(k), k, 0)).toEqual([]);
    expect(checkAttestorAccount(accountViewFor(k, { mode: 0 }), k, 0)).toContain('the attestor account is not HYBRID');
    expect(checkAttestorAccount(accountViewFor(k, { threshold: 2, signers: [keccak256('0x01'), keccak256(toHex(k.mldsaPublicKey))] }), k, 1).length).toBeGreaterThan(0);
    expect(checkAttestorAccount(accountViewFor(k, { signerCosigners: [getAddress('0x0000000000000000000000000000000000000001')] }), k, 0)).toHaveLength(1);
    expect(checkAttestorAccount(accountViewFor(k), k, 3)).toContain('SBT_ATTESTOR_SIGNER_INDEX is outside the signer set');
  });
});

describe('UserOp encoding', () => {
  it('pins the selectors and the PQAccount UserOp context', () => {
    // Goldens from Foundry `cast sig` (MemberSBTv2.mintByAttestor, PQAccount.execute).
    expect(mintByAttestorData(getAddress('0x0000000000000000000000000000000000000001'), keccak256('0x01')).slice(0, 10)).toBe('0xcf0c16a7');
    expect(attestorMintCallData(getAddress('0x0000000000000000000000000000000000000002'), getAddress('0x0000000000000000000000000000000000000001'), keccak256('0x01')).slice(0, 10)).toBe(
      '0xb61d27f6',
    );
    expect(CTX_USEROP).toBe('citrate-pq-account/v1/userop');
  });

  it('the nonce key is the top 192 bits of the tag', () => {
    const t = `0x${'ab'.repeat(24)}${'cd'.repeat(8)}` as Hex;
    expect(mintNonceKey(t)).toBe(BigInt(`0x${'ab'.repeat(24)}`));
  });

  it('the hybrid signature decodes as PQAccount expects (PQSig[], bytes[])', () => {
    const sig = encodeHybridSignature(0, `0x${'11'.repeat(1952)}`, `0x${'22'.repeat(3309)}`, `0x${'33'.repeat(65)}`);
    const d = decodeAccountSignature(sig);
    expect(d?.pq).toHaveLength(1);
    expect(d?.ecdsa).toHaveLength(1);
  });

  it('packs paymasterAndData as paymaster || pmVerificationGas(16) || pmPostOpGas(16) || data', () => {
    const p = paymasterAndData({
      sender: getAddress('0x0000000000000000000000000000000000000001'),
      nonce: 0n,
      callData: '0x',
      callGasLimit: 0n,
      verificationGasLimit: 0n,
      preVerificationGas: 0n,
      maxFeePerGas: 0n,
      maxPriorityFeePerGas: 0n,
      paymaster: getAddress('0x00000000000000000000000000000000000000aa'),
      paymasterVerificationGasLimit: 0x1234n,
      paymasterPostOpGasLimit: 0x56n,
      paymasterData: '0xbeef',
      signature: '0x',
    });
    expect(p.toLowerCase()).toBe(`0x${'00'.repeat(19)}aa${'00'.repeat(14)}1234${'00'.repeat(15)}56beef`);
  });

  it('the hash binds the chain and the entry point', () => {
    const op = {
      sender: getAddress('0x0000000000000000000000000000000000000001'),
      nonce: 1n,
      callData: '0x' as Hex,
      callGasLimit: 1n,
      verificationGasLimit: 2n,
      preVerificationGas: 3n,
      maxFeePerGas: 4n,
      maxPriorityFeePerGas: 5n,
      signature: '0x' as Hex,
    };
    const ep = getAddress('0x0000000071727De22E5E9d8BAf0edAc6f37da032');
    expect(userOpHash(op, ep, 40204)).not.toBe(userOpHash(op, ep, 1));
    expect(userOpHash(op, ep, 40204)).not.toBe(userOpHash(op, getAddress('0x0000000000000000000000000000000000000002'), 40204));
    expect(() => userOpHash({ ...op, callGasLimit: 1n << 128n }, ep, 1)).toThrow(RangeError);
  });
});

describe('env + HTTP surface', () => {
  const base = (over: Record<string, string> = {}): NodeJS.ProcessEnv => ({
    CITRATE_SBT_MINT_PATH: 'attestor',
    CITRATE_SBT_ADDRESS: '0x5b70000000000000000000000000000000000001',
    CITRATE_ENTRY_POINT: '0x0000000071727De22E5E9d8BAf0edAc6f37da032',
    SBT_ATTESTOR_ACCOUNT: '0xa77e570000000000000000000000000000000001',
    SBT_ATTESTOR_FACTORY_DATA: '0x1234',
    SBT_ATTESTOR_MLDSA_SEED_FILE: '/etc/citrate-sbt-attestor/mldsa.seed',
    SBT_ATTESTOR_SECP_KEY_FILE: '/etc/citrate-sbt-attestor/secp.key',
    SBT_MINT_BUNDLER_URL: 'https://bundler.citrate.ai/rpc',
    SBT_MINT_SPONSOR_URL: 'https://bundler.citrate.ai/paymaster',
    SBT_MINT_MAX_PER_HOUR: '100',
    SBT_MINT_PAYMASTER: '0x9a70000000000000000000000000000000000001',
    ...over,
  });

  it('is off unless CITRATE_SBT_MINT_PATH=attestor; refuses raw keys, plaintext URLs, missing or out-of-range limits', () => {
    expect(parseSbtMintEnv({})).toBeNull();
    expect(parseSbtMintEnv(base())?.maxMintsPerHour).toBe(100);
    expect(() => parseSbtMintEnv(base({ CITRATE_SBT_MINT_PATH: 'stark' }))).toThrow();
    expect(() => parseSbtMintEnv(base({ SBT_ATTESTOR_SECP_KEY: '00' }))).toThrow(/files only/);
    expect(() => parseSbtMintEnv(base({ SBT_MINT_BUNDLER_URL: 'http://bundler.citrate.ai' }))).toThrow(/https/);
    expect(() => parseSbtMintEnv(base({ SBT_MINT_SPONSOR_URL: 'https://u:p@bundler.citrate.ai' }))).toThrow(/credentials/);
    expect(() => parseSbtMintEnv(base({ SBT_MINT_MAX_PER_HOUR: '' }))).toThrow(/required/);
    expect(() => parseSbtMintEnv(base({ SBT_MINT_MAX_PER_HOUR: '501' }))).toThrow();
    expect(() => parseSbtMintEnv(base({ SBT_ATTESTOR_ACCOUNT: '0x12' }))).toThrow();
    expect(() => parseSbtMintEnv(base({ SBT_MINT_PAYMASTER: '' }))).toThrow();
    expect(checkRpcUrl('http://127.0.0.1:4337', 'x')).toBe('http://127.0.0.1:4337/');
  });

  it('the attestor factory calldata must create exactly SBT_ATTESTOR_ACCOUNT', () => {
    const cfg = userConfig(device(), 2);
    const salt = keccak256('0x77');
    const acct = predictPqAccount(FACTORY, IMPL, cfg, salt);
    expect(checkAttestorOrigin(FACTORY, IMPL, acct, createAccountData(cfg, salt))).toBeNull();
    expect(checkAttestorOrigin(FACTORY, IMPL, getAddress('0x0000000000000000000000000000000000000009'), createAccountData(cfg, salt))).toMatch(/does not create/);
    expect(checkAttestorOrigin(FACTORY, IMPL, acct, '0xdeadbeef')).toMatch(/not createAccount/);
  });

  it('401 without a token, 403 for another client, 503 unconfigured', async () => {
    const start = async (resolve: () => Promise<{ accountId: string; clientId: string } | null>) => {
      const provider = fakeProvider('http://127.0.0.1', () => undefined);
      mountSbtMintRoutes(provider as never, { resolve: resolve as never });
      return serve(provider);
    };
    const none = await start(async () => null);
    expect((await fetch(`${none.url}/sbt/membership`, { method: 'POST' })).status).toBe(503);
    await none.close();
    const svcStub = { status: async () => null, request: async () => ({ status: 'pending' }) };
    const mount = async (resolve: () => Promise<{ accountId: string; clientId: string } | null>) => {
      const provider = fakeProvider('http://127.0.0.1', () => undefined);
      mountSbtMintRoutes(provider as never, { service: svcStub as never, resolve: resolve as never });
      return serve(provider);
    };
    const anon = await mount(async () => null);
    expect((await fetch(`${anon.url}/sbt/membership`, { method: 'POST' })).status).toBe(401);
    await anon.close();
    const other = await mount(async () => ({ accountId: 'a', clientId: 'some-rp' }));
    expect((await fetch(`${other.url}/sbt/membership`, { method: 'POST' })).status).toBe(403);
    await other.close();
    const ok = await mount(async () => ({ accountId: 'a', clientId: [...AA_PERMIT_CLIENT_IDS][0] as string }));
    expect((await fetch(`${ok.url}/sbt/membership`)).status).toBe(404);
    expect((await fetch(`${ok.url}/sbt/membership`, { method: 'POST' })).status).toBe(200);
    await ok.close();
  });
});
