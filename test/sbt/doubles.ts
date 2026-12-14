/**
 * TEST ONLY: doubles for the attestor-path SBT mint (Rule 1: fixtures, never evidence of a
 * deployed chain). The chain double models the MemberSBTv2/AttestorRegistry rules the service
 * relies on; the real contracts run in attestor-mint-anvil.test.ts. Keys are generated per run.
 */
import { generateKeyPairSync, randomBytes, type KeyObject } from 'node:crypto';
import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { getAddress, keccak256, toHex, type Address, type Hex } from 'viem';
import { generatePrivateKey } from 'viem/accounts';

import { loadFileAttestorBackend, type AttestorKeyBackend } from '../../src/sbt/attestor-key.js';
import type { AttestorAccountView } from '../../src/sbt/attestor-key.js';
import { MODE_ATTESTOR, RpcError, type GasEstimate, type SbtChain, type SponsorFields, type UserOpReceipt, type UserOpTransport } from '../../src/sbt/chain.js';

export const SBT = getAddress('0x5b70000000000000000000000000000000000001');
export const ENTRY_POINT = getAddress('0x0000000071727De22E5E9d8BAf0edAc6f37da032');
export const ATTESTOR = getAddress('0xa77e570000000000000000000000000000000001');
export const PAYMASTER = getAddress('0x9a70000000000000000000000000000000000001');
export const CHAIN_ID = 40204;

/** A 32-byte ML-DSA-65 seed and a secp256k1 key in 0600 files (test keys only). */
export function attestorKeyFiles(): { dir: string; seedFile: string; secpFile: string } {
  const dir = mkdtempSync(join(tmpdir(), 'sbt-attestor-'));
  const seedFile = join(dir, 'mldsa.seed');
  const secpFile = join(dir, 'secp.key');
  writeFileSync(seedFile, randomBytes(32));
  writeFileSync(secpFile, generatePrivateKey().slice(2));
  chmodSync(seedFile, 0o600);
  chmodSync(secpFile, 0o600);
  return { dir, seedFile, secpFile };
}

export function attestorKey(): AttestorKeyBackend {
  const f = attestorKeyFiles();
  return loadFileAttestorBackend(f.seedFile, f.secpFile);
}

export function accountViewFor(key: AttestorKeyBackend, over: Partial<AttestorAccountView> = {}): AttestorAccountView {
  return {
    signers: [keccak256(toHex(key.mldsaPublicKey))],
    signerCosigners: [key.cosigner],
    threshold: 1,
    mode: 1,
    ...over,
  };
}

/** A fresh ML-DSA-65 key pair (for the device of a member account in fixtures). */
export function mldsaPair(): { publicKey: KeyObject; privateKey: KeyObject } {
  const gen = generateKeyPairSync as unknown as (t: string) => { publicKey: KeyObject; privateKey: KeyObject };
  return gen('ml-dsa-65');
}

/** Models the token/nullifier state of MemberSBTv2 in MODE_ATTESTOR. */
export class FakeSbtChain implements SbtChain {
  mode = MODE_ATTESTOR;
  sealed = true;
  scope = true;
  tokens = new Map<string, bigint>(); // nullifier -> token
  owners = new Map<bigint, Address>();
  nonces = new Map<string, bigint>();
  minted = new Map<Hex, bigint>(); // txHash -> token id
  view: AttestorAccountView;
  calls: string[] = [];
  constructor(key: AttestorKeyBackend) {
    this.view = accountViewFor(key);
  }
  async membershipMode() {
    return this.mode;
  }
  async isSealed() {
    return this.sealed;
  }
  async attestorHasScope() {
    return this.scope;
  }
  async tokenOfNullifier(n: Hex) {
    return this.tokens.get(n.toLowerCase()) ?? 0n;
  }
  async ownerOf(id: bigint) {
    const o = this.owners.get(id);
    if (!o) throw new Error('ERC721NonexistentToken');
    return o;
  }
  async balanceOf(a: Address) {
    return [...this.owners.values()].filter((o) => o.toLowerCase() === a.toLowerCase()).length > 0 ? 1n : 0n;
  }
  async getNonce(sender: Address, key: bigint) {
    this.calls.push(`getNonce:${key}`);
    return (key << 64n) | (this.nonces.get(`${sender}:${key}`) ?? 0n);
  }
  async fees() {
    return { maxFeePerGas: 2_000_000_000n, maxPriorityFeePerGas: 1_000_000_000n };
  }
  async attestorAccount() {
    return this.view;
  }
  async mintedTokenIn(tx: Hex) {
    return this.minted.get(tx) ?? null;
  }
  /** Lands a mint the way the contract would. */
  land(nullifier: Hex, to: Address, tx: Hex): bigint {
    const id = BigInt(this.owners.size + 1);
    this.tokens.set(nullifier.toLowerCase(), id);
    this.owners.set(id, getAddress(to));
    this.minted.set(tx, id);
    return id;
  }
}

/** Records every bundler/sponsor call; answers like the bundler and citrate-bundler#16. */
export class RecordingTransport implements UserOpTransport {
  stubs: { op: Record<string, unknown>; ctx: unknown }[] = [];
  signs: { op: Record<string, unknown>; ctx: unknown }[] = [];
  estimates: Record<string, unknown>[] = [];
  sent: Record<string, unknown>[] = [];
  receipts = new Map<string, UserOpReceipt>();
  /** What the bundler answers to a receipt read of one hash, or of every hash, instead of a receipt or null. */
  receiptErrors = new Map<string, Error>();
  receiptError: Error | undefined;
  /** Every hash a receipt was asked for, in order. */
  receiptReads: Hex[] = [];
  failSend: Error | undefined;
  wrongHash = false;
  paymaster: Address = PAYMASTER;
  pmVerificationGas = 150_000n;
  pmPostOpGas = 0n;
  /** 8 bytes, 4 of them zero (the real sponsor's stub is hex, mostly zero). */
  stubData = '0x00ff00ff00ff00ff' as Hex;
  constructor(private readonly hashOf: (op: Record<string, unknown>) => Hex) {}
  async sponsorStub(op: Record<string, unknown>, ctx: unknown): Promise<SponsorFields> {
    this.stubs.push({ op, ctx });
    return { paymaster: this.paymaster, paymasterData: this.stubData, paymasterVerificationGasLimit: this.pmVerificationGas, paymasterPostOpGasLimit: this.pmPostOpGas };
  }
  async sponsorSign(op: Record<string, unknown>, ctx: unknown): Promise<SponsorFields> {
    this.signs.push({ op, ctx });
    return { paymaster: this.paymaster, paymasterData: `0x${'ab'.repeat(40)}` as Hex, paymasterVerificationGasLimit: this.pmVerificationGas, paymasterPostOpGasLimit: this.pmPostOpGas };
  }
  async estimate(op: Record<string, unknown>): Promise<GasEstimate> {
    this.estimates.push(op);
    return { callGasLimit: 200_000n, verificationGasLimit: 400_000n, preVerificationGas: 60_000n };
  }
  async send(op: Record<string, unknown>): Promise<Hex> {
    if (this.failSend) throw this.failSend;
    this.sent.push(op);
    return this.wrongHash ? (`0x${'00'.repeat(32)}` as Hex) : this.hashOf(op);
  }
  async receipt(h: Hex): Promise<UserOpReceipt | null> {
    this.receiptReads.push(h);
    const e = this.receiptErrors.get(h.toLowerCase()) ?? this.receiptError;
    if (e) throw e;
    return this.receipts.get(h.toLowerCase()) ?? null;
  }
}

/**
 * The JSON-RPC error a bundler answers to a receipt read when it has no receipt to give, as the
 * identity JSON-RPC client raises it (the method name, then the bundler's message; the bundler's
 * `data` kept). `word` is the first word of the bundler's message.
 */
export function bundlerNoReceipt(word: string, text = 'the node said no'): RpcError {
  const known = word !== 'op_unknown';
  return new RpcError(-32004, `eth_getUserOperationReceipt: ${word}: ${text}`, {
    userOpHash: `0x${'11'.repeat(32)}`,
    reason: known ? text : word,
    dropped: word === 'op_dropped',
    failures: word === 'bundle_refused' ? 1 : 0,
    known,
  });
}
