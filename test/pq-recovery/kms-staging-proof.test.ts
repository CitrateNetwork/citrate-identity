/**
 * The KMS staging proof the lead runs on the identity host after the env deploy
 * (AWS_KMS_RECOVERY_SETUP.md "Staging proof"): CreateKey for both specs under a
 * disposable test address, GetPublicKey, Sign with both schemes, LOCAL verification of
 * both signatures, ScheduleKeyDeletion at 7 days, then the CloudTrail events to check.
 * Here the backend is a local double with real ML-DSA-65 / secp256k1 keys; the proof
 * logic and its output are what is under test. It must print no secret.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sign as nodeSign } from 'node:crypto';
import { bytesToHex, hexToBytes, type Address, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount, sign as viemSign } from 'viem/accounts';

import { computeMu } from '../../src/pq-recovery/crypto.js';
import type { HybridGuardianKeyPair } from '../../src/pq-recovery/signer.js';
import {
  STAGING_DELETION_WINDOW_DAYS,
  STAGING_PROOF_CTX,
  runKmsStagingProof,
  type StagingProofBackend,
} from '../../src/pq-recovery/kms-staging-proof.js';
import { mldsaKeyPair } from './doubles.js';

const ARN_ML = 'arn:aws:kms:us-east-1:269230170155:key/1234abcd-12ab-34cd-56ef-1234567890ab';
const ARN_EC = 'arn:aws:kms:us-east-1:269230170155:key/abcd1234-12ab-34cd-56ef-1234567890ab';
/** A token-shaped test value, assembled at run time so no JWT literal sits in the source. */
const FAKE_TOKEN = ['eyJhbGciOiJSUzI1NiJ9', 'eyJzdWIiOiJzdmM6cHEtcmVjb3ZlcnkifQ', 'c2lnbmF0dXJlLW5vdC1yZWFs'].join('.');
const SESSION_SECRET = 'test-only-session-token-value-xyz';

class LocalKmsDouble implements StagingProofBackend {
  readonly kind = 'local-double';
  readonly calls: string[] = [];
  readonly deleted: { ref: string; days: number | undefined }[] = [];
  digest: Uint8Array | undefined;
  badMldsa = false;
  badSecp = false;
  failCreate = false;
  private readonly ml = mldsaKeyPair();
  private readonly secp: Hex = generatePrivateKey();
  pk = new Uint8Array(Buffer.from((this.ml.publicKey.export({ format: 'jwk' }) as { pub: string }).pub, 'base64url'));
  lastSigs: string[] = [];

  async createKeyPair(account: Address): Promise<HybridGuardianKeyPair> {
    this.calls.push(`CreateKey:${account}`);
    if (this.failCreate) throw new Error('KMS CreateKey failed: AccessDeniedException (HTTP 400)');
    return { mldsaKeyRef: `kms://${ARN_ML}`, secpKeyRef: `kms://${ARN_EC}`, mldsaPublicKey: this.pk, secpAddress: privateKeyToAccount(this.secp).address };
  }

  async signMldsaExternalMu(_ref: string, mu: Uint8Array): Promise<Uint8Array> {
    this.calls.push('Sign:ML_DSA_SHAKE_256');
    expect(Buffer.from(mu).equals(Buffer.from(computeMu(this.pk, this.digest!, STAGING_PROOF_CTX)))).toBe(true);
    const sig = new Uint8Array(nodeSign(null, this.digest!, { key: this.ml.privateKey, context: Buffer.from(STAGING_PROOF_CTX) } as never));
    if (this.badMldsa) sig[5] = sig[5]! ^ 0xff;
    this.lastSigs.push(Buffer.from(sig).toString('hex').slice(0, 64));
    return sig;
  }

  async signSecpDigest(_ref: string, digest32: Uint8Array): Promise<Uint8Array> {
    this.calls.push('Sign:ECDSA_SHA_256');
    const s = await viemSign({ hash: bytesToHex(digest32), privateKey: this.badSecp ? generatePrivateKey() : this.secp });
    const out = new Uint8Array(65);
    out.set(hexToBytes(s.r), 0);
    out.set(hexToBytes(s.s), 32);
    out[64] = 27 + (s.yParity ?? 0);
    this.lastSigs.push(Buffer.from(out).toString('hex').slice(0, 64));
    return out;
  }

  async scheduleKeyDeletion(ref: string, days?: number): Promise<void> {
    this.calls.push('ScheduleKeyDeletion');
    this.deleted.push({ ref, days });
  }
}

let dir: string;
let env: Record<string, string>;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'pqr-proof-'));
  const tokenFile = join(dir, 'web-identity-token');
  writeFileSync(tokenFile, FAKE_TOKEN, { mode: 0o600 });
  chmodSync(tokenFile, 0o600);
  env = {
    AWS_REGION: 'us-east-1',
    AWS_ROLE_ARN: 'arn:aws:iam::269230170155:role/CitratePqRecoveryService',
    AWS_WEB_IDENTITY_TOKEN_FILE: tokenFile,
    AWS_SESSION_TOKEN: SESSION_SECRET,
  };
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

/** Deterministic randomness: the proof draws the disposable label then the digest. */
function rng(backend: LocalKmsDouble) {
  let n = 0;
  return (len: number) => {
    n += 1;
    const b = new Uint8Array(len).fill(n);
    if (len === 32) backend.digest = b;
    return b;
  };
}

describe('runKmsStagingProof', () => {
  it('creates, signs with both schemes, verifies both locally, deletes at 7 days, then lists the CloudTrail events', async () => {
    const be = new LocalKmsDouble();
    const lines: string[] = [];
    const r = await runKmsStagingProof({ backend: be, env, log: (l) => lines.push(l), randomBytes: rng(be) });
    expect(r.ok).toBe(true);
    expect(r.steps.every((s) => s.ok)).toBe(true);
    expect(r.steps.map((s) => s.name)).toEqual([
      'token-file',
      'create-keys',
      'sign-mldsa',
      'verify-mldsa',
      'sign-ecdsa',
      'verify-ecdsa',
      'schedule-deletion',
    ]);
    expect(STAGING_DELETION_WINDOW_DAYS).toBe(7);
    expect(be.deleted).toEqual([
      { ref: `kms://${ARN_ML}`, days: 7 },
      { ref: `kms://${ARN_EC}`, days: 7 },
    ]);
    // the disposable label is a fresh address, not a member account
    expect(be.calls[0]).toMatch(/^CreateKey:0x[0-9a-fA-F]{40}$/);
    const out = lines.join('\n');
    expect(out).toContain(ARN_ML);
    expect(out).toContain(ARN_EC);
    expect(out).toContain('pq-recovery-audit');
    for (const ev of ['AssumeRoleWithWebIdentity', 'CreateKey', 'GetPublicKey', 'Sign', 'ScheduleKeyDeletion']) expect(out).toContain(ev);
    expect(out).toContain('ML_DSA_SHAKE_256');
    expect(out).toContain('EXTERNAL_MU');
    expect(out).toContain('ECDSA_SHA_256');
    expect(out).toContain('svc:pq-recovery');
    expect(out).toMatch(/RESULT: PASS/);
  });

  it('a signature that does not verify locally fails the proof, and both keys are still scheduled for deletion', async () => {
    for (const bad of ['badMldsa', 'badSecp'] as const) {
      const be = new LocalKmsDouble();
      be[bad] = true;
      const lines: string[] = [];
      const r = await runKmsStagingProof({ backend: be, env, log: (l) => lines.push(l), randomBytes: rng(be) });
      expect(r.ok).toBe(false);
      expect(r.steps.find((s) => s.name === (bad === 'badMldsa' ? 'verify-mldsa' : 'verify-ecdsa'))!.ok).toBe(false);
      expect(be.deleted.map((d) => d.days)).toEqual([7, 7]);
      expect(lines.join('\n')).toMatch(/RESULT: FAIL/);
    }
  });

  it('a CreateKey refusal fails the proof without further calls', async () => {
    const be = new LocalKmsDouble();
    be.failCreate = true;
    const lines: string[] = [];
    const r = await runKmsStagingProof({ backend: be, env, log: (l) => lines.push(l), randomBytes: rng(be) });
    expect(r.ok).toBe(false);
    expect(be.calls).toHaveLength(1);
    expect(lines.join('\n')).toContain('AccessDeniedException');
  });

  it('refuses to start when the token file is missing or not 0600, before any KMS call', async () => {
    const be = new LocalKmsDouble();
    chmodSync(env.AWS_WEB_IDENTITY_TOKEN_FILE!, 0o644);
    const r1 = await runKmsStagingProof({ backend: be, env, log: () => {}, randomBytes: rng(be) });
    expect(r1.ok).toBe(false);
    const r2 = await runKmsStagingProof({ backend: be, env: { ...env, AWS_WEB_IDENTITY_TOKEN_FILE: join(dir, 'missing') }, log: () => {}, randomBytes: rng(be) });
    expect(r2.ok).toBe(false);
    expect(be.calls).toHaveLength(0);
  });

  it('prints no secret: no token, token signature, session credential or raw signature bytes', async () => {
    const be = new LocalKmsDouble();
    const lines: string[] = [];
    await runKmsStagingProof({ backend: be, env, log: (l) => lines.push(l), randomBytes: rng(be) });
    const out = lines.join('\n');
    expect(out).not.toContain(FAKE_TOKEN);
    for (const part of FAKE_TOKEN.split('.')) expect(out).not.toContain(part);
    expect(out).not.toContain(SESSION_SECRET);
    for (const s of be.lastSigs) expect(out).not.toContain(s);
  });
});

describe('TLS key-exchange report', () => {
  it('reports the negotiated group for the KMS and STS endpoints and flags a non-hybrid one as the PQ gap', async () => {
    const be = new LocalKmsDouble();
    const lines: string[] = [];
    const probed: string[] = [];
    const r = await runKmsStagingProof({
      backend: be,
      env,
      log: (l) => lines.push(l),
      randomBytes: rng(be),
      tlsProbe: async (host) => {
        probed.push(host);
        return host.startsWith('kms.') ? 'X25519MLKEM768' : 'X25519';
      },
    });
    expect(r.ok).toBe(true); // informational: never fails the proof
    expect(probed).toEqual(['kms.us-east-1.amazonaws.com', 'sts.us-east-1.amazonaws.com']);
    const out = lines.join('\n');
    expect(out).toContain('kms.us-east-1.amazonaws.com: X25519MLKEM768 (hybrid PQ)');
    expect(out).toMatch(/sts\.us-east-1\.amazonaws\.com: X25519 -> PQ GAP/);
  });

  it('without a probe (tests, dry runs) no TLS connection is attempted', async () => {
    const be = new LocalKmsDouble();
    const lines: string[] = [];
    await runKmsStagingProof({ backend: be, env, log: (l) => lines.push(l), randomBytes: rng(be) });
    expect(lines.join('\n')).not.toContain('TLS key exchange');
  });
});
