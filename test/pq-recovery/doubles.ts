/**
 * TEST DOUBLES ONLY (Rule 1: never imported by src/). They stand in for AWS KMS
 * and for the PQAccount contract so the service's ordering and refusals can be
 * exercised without a cloud account or a chain.
 *
 * The ML-DSA double cannot sign an externally supplied mu (node:crypto signs a
 * message, not mu), so it keeps the digests a test expects to be signed and
 * signs the one whose mu matches, with the FIPS 204 context. Whether mu itself
 * is right is proven separately by the OpenSSL known-answer vector
 * (crypto.test.ts), not by this double.
 */
import { generateKeyPairSync, sign as nodeSign, type KeyObject } from 'node:crypto';
import { bytesToHex, hexToBytes, keccak256, concat, type Address, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount, sign as viemSign } from 'viem/accounts';
import { serializeSignature } from 'viem';

import { computeMu, RECOVERY_CTX } from '../../src/pq-recovery/crypto.js';
import type { HybridGuardianBackend, HybridGuardianKeyPair } from '../../src/pq-recovery/signer.js';
import type { PqAccountReader } from '../../src/pq-recovery/chain.js';
import { localConfigHash, localRecoveryDigest, MODE_HYBRID, type PqConfigV2 } from '../../src/pq-recovery/config-v2.js';
import type { RecoveryNotice, RecoveryNotifier } from '../../src/pq-recovery/notify.js';

/** ML-DSA-65 key pair from Node (>= 24); @types/node 22 does not list the key type yet. */
export function mldsaKeyPair(): { publicKey: KeyObject; privateKey: KeyObject } {
  return (generateKeyPairSync as unknown as (t: string) => { publicKey: KeyObject; privateKey: KeyObject })('ml-dsa-65');
}

export class TestHybridBackend implements HybridGuardianBackend {
  readonly kind = 'test-double';
  private n = 0;
  private readonly mldsa = new Map<string, { pk: Uint8Array; sk: KeyObject }>();
  private readonly secp = new Map<string, Hex>();
  /** Digests this double will agree to sign (see the module note). */
  readonly digests: Uint8Array[] = [];
  readonly deleted: string[] = [];
  badMldsa = false;
  badSecp = false;

  constructor(private readonly events: string[] = []) {}

  async createKeyPair(account: Address): Promise<HybridGuardianKeyPair> {
    this.n += 1;
    const { publicKey, privateKey } = mldsaKeyPair();
    const pub = (publicKey.export({ format: 'jwk' }) as { pub: string }).pub;
    const pk = new Uint8Array(Buffer.from(pub, 'base64url'));
    const mldsaKeyRef = `test://mldsa/${account.toLowerCase()}/${this.n}`;
    const secpKeyRef = `test://secp/${account.toLowerCase()}/${this.n}`;
    this.mldsa.set(mldsaKeyRef, { pk, sk: privateKey });
    const priv = generatePrivateKey();
    this.secp.set(secpKeyRef, priv);
    this.events.push('backend.create');
    return { mldsaKeyRef, secpKeyRef, mldsaPublicKey: pk, secpAddress: privateKeyToAccount(priv).address };
  }

  async signMldsaExternalMu(keyRef: string, mu: Uint8Array): Promise<Uint8Array> {
    this.events.push('backend.sign.mldsa');
    const k = this.mldsa.get(keyRef);
    if (!k) throw new Error('unknown key');
    if (mu.length !== 64) throw new Error('mu must be 64 bytes');
    const d = this.digests.find((x) => Buffer.from(computeMu(k.pk, x, RECOVERY_CTX)).equals(Buffer.from(mu)));
    if (!d) throw new Error('test double: no expected digest matches this mu');
    const sig = new Uint8Array(nodeSign(null, d, { key: k.sk, context: Buffer.from(RECOVERY_CTX) } as never));
    if (this.badMldsa) sig[10] = sig[10]! ^ 0xff;
    return sig;
  }

  async signSecpDigest(keyRef: string, digest32: Uint8Array): Promise<Uint8Array> {
    this.events.push('backend.sign.secp');
    const priv = this.secp.get(keyRef);
    if (!priv) throw new Error('unknown key');
    const sig = await viemSign({ hash: bytesToHex(digest32), privateKey: this.badSecp ? generatePrivateKey() : priv });
    return hexToBytes(serializeSignature(sig));
  }

  async scheduleKeyDeletion(keyRef: string): Promise<void> {
    this.deleted.push(keyRef);
  }

  /** Every key reference this double created (for the no-secrets-in-logs check, the refs are fine). */
  publicKeys(): Uint8Array[] {
    return [...this.mldsa.values()].map((v) => v.pk);
  }
}

/**
 * A configurable stand-in for the PQAccount view functions (eth_call). configHash and
 * recoveryDigest follow PQAccount.sol (the golden vectors pin the same formulas), so
 * an honest RPC agrees with the service's local computation; `tamper*` make it lie.
 */
export class FakePqAccount implements PqAccountReader {
  guardianThresholdValue = 2;
  recoveryDelayValue = 1_209_600;
  pendingRecoveryHashValue: Hex = `0x${'00'.repeat(32)}`;
  guardianList: Hex[] = [];
  validSignature = true;
  nonce = 7n;
  /** The chain the account lives on (block.chainid). */
  chainId = 40204;
  /** RPC returns the digest of this config instead (an RPC that lies about the digest). */
  tamperDigestFor: PqConfigV2 | undefined;
  /** RPC returns a different configHash. */
  tamperConfigHash = false;
  readonly calls: string[] = [];

  constructor(private readonly events: string[] = []) {}

  async configNonce(): Promise<bigint> {
    this.calls.push('configNonce');
    return this.nonce;
  }

  async guardianThreshold(): Promise<number> {
    this.calls.push('guardianThreshold');
    return this.guardianThresholdValue;
  }
  async recoveryDelay(): Promise<number> {
    this.calls.push('recoveryDelay');
    return this.recoveryDelayValue;
  }
  async pendingRecoveryHash(): Promise<Hex> {
    this.calls.push('pendingRecoveryHash');
    return this.pendingRecoveryHashValue;
  }
  async guardians(): Promise<Hex[]> {
    this.calls.push('guardians');
    return this.guardianList;
  }
  async configHash(_account: Address, cfg: PqConfigV2): Promise<Hex> {
    this.calls.push('configHash');
    const h = localConfigHash(cfg);
    return this.tamperConfigHash ? keccak256(concat([h, '0x01'])) : h;
  }
  async recoveryDigest(account: Address, newConfigHash: Hex): Promise<Hex> {
    this.calls.push('recoveryDigest');
    this.events.push('chain.recoveryDigest');
    const h = this.tamperDigestFor ? localConfigHash(this.tamperDigestFor) : newConfigHash;
    return localRecoveryDigest(account, this.chainId, this.nonce, h);
  }
  async isValidSignature(_account: Address, _hash: Hex, _signature: Hex): Promise<boolean> {
    this.calls.push('isValidSignature');
    return this.validSignature;
  }
}

export class CapturingNotifier implements RecoveryNotifier {
  readonly sent: { to: string[]; notice: RecoveryNotice }[] = [];
  fail = false;
  constructor(private readonly events: string[] = []) {}
  async notify(to: string[], notice: RecoveryNotice): Promise<number> {
    this.events.push(`notify.${notice.kind}`);
    if (this.fail) return 0;
    this.sent.push({ to, notice });
    return to.length;
  }
}

export const h = (s: string) => keccak256(new TextEncoder().encode(s));
const sorted = (xs: Hex[]) => [...xs].sort();

export function hybridConfig(over: Partial<PqConfigV2> = {}): PqConfigV2 {
  return {
    signers: sorted([h('s1'), h('s2'), h('s3')]),
    signerCosigners: [
      '0x00000000000000000000000000000000000000a1',
      '0x00000000000000000000000000000000000000a2',
      '0x00000000000000000000000000000000000000a3',
    ],
    threshold: 2,
    mode: MODE_HYBRID,
    guardians: sorted([h('g1'), h('g2'), h('g3')]),
    guardianCosigners: [
      '0x00000000000000000000000000000000000000b1',
      '0x00000000000000000000000000000000000000b2',
      '0x00000000000000000000000000000000000000b3',
    ],
    guardianThreshold: 2,
    recoveryDelay: 1_209_600,
    ...over,
  };
}

