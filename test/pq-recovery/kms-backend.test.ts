/**
 * The AWS KMS adapter (ADR_PQ_ACCOUNTS 13.2 custody): JSON API over HTTPS with
 * SigV4, key specs ML_DSA_65 and ECC_SECG_P256K1, ML-DSA signing with
 * MessageType=EXTERNAL_MU. `fetch` is replaced by a recorder here; no request
 * leaves the process.
 */
import { describe, it, expect } from 'vitest';
import { createPublicKey, createPrivateKey } from 'node:crypto';
import { bytesToHex, hexToBytes, keccak256, recoverAddress, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAccount, sign as viemSign } from 'viem/accounts';

import {
  loadKmsGuardianBackend,
  sigv4Authorization,
  KmsUnavailableError,
} from '../../src/pq-recovery/kms-backend.js';
import { AwsCredentialError } from '../../src/pq-recovery/aws-credentials.js';
import { mldsaKeyPair } from './doubles.js';

const ARN_ML = 'arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab';
const ARN_EC = 'arn:aws:kms:us-east-1:111122223333:key/abcd1234-12ab-34cd-56ef-1234567890ab';
/** Static keys: present only to prove they are refused. */
const CREDS = {
  AWS_ACCESS_KEY_ID: 'AKIDEXAMPLE',
  AWS_SECRET_ACCESS_KEY: 'test-only-not-a-real-secret',
};
const ENV = { PQ_RECOVERY_KMS_REGION: 'us-east-1' };
/** Temporary role credentials, as the role chain (aws-credentials.ts) returns them. */
const ROLE = async () => ({
  accessKeyId: 'ASIAROLEEXAMPLE',
  secretAccessKey: 'test-only-not-a-real-secret',
  sessionToken: 'test-session-token',
  expiresAt: Date.now() + 3600_000,
});
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

function derInt(x: bigint): Buffer {
  let b = Buffer.from(x.toString(16).padStart(64, '0'), 'hex');
  while (b.length > 1 && b[0] === 0) b = b.subarray(1);
  if (b[0]! & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  return Buffer.concat([Buffer.from([0x02, b.length]), b]);
}
function derSig(r: bigint, s: bigint): Buffer {
  const body = Buffer.concat([derInt(r), derInt(s)]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}
function secpSpki(priv: Hex): Buffer {
  const pub = hexToBytes(privateKeyToAccount(priv).publicKey);
  const key = createPrivateKey({
    key: {
      kty: 'EC',
      crv: 'secp256k1',
      d: Buffer.from(hexToBytes(priv)).toString('base64url'),
      x: Buffer.from(pub.subarray(1, 33)).toString('base64url'),
      y: Buffer.from(pub.subarray(33, 65)).toString('base64url'),
    },
    format: 'jwk',
  });
  return createPublicKey(key).export({ format: 'der', type: 'spki' }) as Buffer;
}

interface Call {
  target: string;
  body: Record<string, unknown>;
  headers: Record<string, string>;
  url: string;
}

function recorder(handler: (target: string, body: Record<string, unknown>) => unknown) {
  const calls: Call[] = [];
  const fetchImpl = (async (url: string, init: { headers: Record<string, string>; body: string }) => {
    const target = init.headers['x-amz-target']!;
    const body = JSON.parse(init.body) as Record<string, unknown>;
    calls.push({ target, body, headers: init.headers, url });
    const out = handler(target, body);
    if (out instanceof Response) return out;
    return new Response(JSON.stringify(out), { status: 200, headers: { 'content-type': 'application/x-amz-json-1.1' } });
  }) as unknown as typeof fetch;
  return { calls, fetchImpl };
}

describe('SigV4 (KMS JSON protocol)', () => {
  it('matches botocore for a KMS Sign request (vector generated with awscli 2.34.23 botocore SigV4Auth)', () => {
    const body =
      '{"KeyId":"arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab","Message":"AAEC","MessageType":"EXTERNAL_MU","SigningAlgorithm":"ML_DSA_SHAKE_256"}';
    const out = sigv4Authorization({
      method: 'POST',
      host: 'kms.us-east-1.amazonaws.com',
      path: '/',
      headers: { 'content-type': 'application/x-amz-json-1.1', 'x-amz-target': 'TrentService.Sign' },
      body,
      region: 'us-east-1',
      service: 'kms',
      accessKeyId: 'AKIDEXAMPLE',
      secretAccessKey: 'test-only-not-a-real-secret',
      sessionToken: 'test-session-token',
      amzDate: '20261208T120000Z',
    });
    expect(out.authorization).toBe(
      'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261208/us-east-1/kms/aws4_request, ' +
        'SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, ' +
        'Signature=da0c422df20325f964f7137fb6f652b49f843089210658b1e60f9f45261b5ff2',
    );
  });
});

describe('loadKmsGuardianBackend: fail closed', () => {
  it('is undefined (service unconfigured) without PQ_RECOVERY_KMS_REGION', () => {
    expect(loadKmsGuardianBackend({})).toBeUndefined();
    expect(loadKmsGuardianBackend({ ...CREDS })).toBeUndefined();
  });

  it('refuses static AWS access keys at load (IAM role only)', () => {
    expect(() => loadKmsGuardianBackend({ ...ENV, ...CREDS })).toThrow(/IAM role/);
    expect(() => loadKmsGuardianBackend({ ...ENV, AWS_ACCESS_KEY_ID: 'AKIDEXAMPLE' })).toThrow(/IAM role/);
    expect(() => loadKmsGuardianBackend({ ...ENV, AWS_SECRET_ACCESS_KEY: 'x' })).toThrow(/IAM role/);
  });

  it('refuses a malformed region or a non-https endpoint at load', () => {
    expect(() => loadKmsGuardianBackend({ PQ_RECOVERY_KMS_REGION: 'us east' })).toThrow();
    expect(() =>
      loadKmsGuardianBackend({ PQ_RECOVERY_KMS_REGION: 'us-east-1', PQ_RECOVERY_KMS_ENDPOINT: 'http://kms.local' }),
    ).toThrow();
  });

  it('without credentials every call refuses before any request is sent', async () => {
    const { calls, fetchImpl } = recorder(() => ({}));
    const none = async () => {
      throw new AwsCredentialError('no role');
    };
    const b = loadKmsGuardianBackend({ PQ_RECOVERY_KMS_REGION: 'us-east-1' }, { fetch: fetchImpl, credentials: none })!;
    await expect(b.createKeyPair('0x1111111111111111111111111111111111111111')).rejects.toBeInstanceOf(KmsUnavailableError);
    await expect(b.signMldsaExternalMu(`kms://${ARN_ML}`, new Uint8Array(64))).rejects.toBeInstanceOf(KmsUnavailableError);
    expect(calls).toHaveLength(0);
  });

  it('refuses a key reference that is not kms://<key ARN>', async () => {
    const { calls, fetchImpl } = recorder(() => ({}));
    const b = loadKmsGuardianBackend(ENV, { fetch: fetchImpl, credentials: ROLE })!;
    await expect(b.signMldsaExternalMu('op://vault/item/field', new Uint8Array(64))).rejects.toThrow();
    await expect(b.signSecpDigest('kms://not-an-arn', new Uint8Array(32))).rejects.toThrow();
    expect(calls).toHaveLength(0);
  });
});

describe('AwsKmsGuardianBackend requests', () => {
  it('createKeyPair makes one ML_DSA_65 and one ECC_SECG_P256K1 SIGN_VERIFY key tagged with the account', async () => {
    const ml = mldsaKeyPair();
    const mlSpki = ml.publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
    const priv = generatePrivateKey();
    const { calls, fetchImpl } = recorder((target, body) => {
      if (target === 'TrentService.CreateKey') {
        return { KeyMetadata: { Arn: body.KeySpec === 'ML_DSA_65' ? ARN_ML : ARN_EC } };
      }
      if (target === 'TrentService.GetPublicKey') {
        return { PublicKey: (body.KeyId === ARN_ML ? mlSpki : secpSpki(priv)).toString('base64') };
      }
      throw new Error(`unexpected ${target}`);
    });
    const b = loadKmsGuardianBackend(ENV, { fetch: fetchImpl, credentials: ROLE })!;
    const acct = '0x1111111111111111111111111111111111111111';
    const pair = await b.createKeyPair(acct);

    const creates = calls.filter((c) => c.target === 'TrentService.CreateKey');
    expect(creates.map((c) => c.body.KeySpec).sort()).toEqual(['ECC_SECG_P256K1', 'ML_DSA_65']);
    for (const c of creates) {
      expect(c.body.KeyUsage).toBe('SIGN_VERIFY');
      expect(JSON.stringify(c.body.Tags)).toContain(acct);
      // The owner's IAM policy (pq-recovery-kms) allows CreateKey, and every later use of the key,
      // only with the tag purpose=citrate-pq-recovery (AWS_KMS_RECOVERY_SETUP step 4).
      expect(c.body.Tags).toContainEqual({ TagKey: 'purpose', TagValue: 'citrate-pq-recovery' });
      // ... and only single-region keys from AWS_KMS key material.
      expect(c.body.MultiRegion).toBe(false);
      expect(c.body.Origin).toBe('AWS_KMS');
      expect(c.url).toBe('https://kms.us-east-1.amazonaws.com/');
      expect(c.headers.authorization).toMatch(/^AWS4-HMAC-SHA256 Credential=ASIAROLEEXAMPLE\//);
    }
    expect(pair.mldsaKeyRef).toBe(`kms://${ARN_ML}`);
    expect(pair.secpKeyRef).toBe(`kms://${ARN_EC}`);
    expect(pair.mldsaPublicKey.length).toBe(1952);
    expect(Buffer.from(pair.mldsaPublicKey).equals(mlSpki.subarray(mlSpki.length - 1952))).toBe(true);
    expect(pair.secpAddress).toBe(privateKeyToAccount(priv).address);
  });

  it('signs ML-DSA with MessageType EXTERNAL_MU over the given 64-byte mu', async () => {
    const sig = new Uint8Array(3309).fill(7);
    const { calls, fetchImpl } = recorder(() => ({ Signature: Buffer.from(sig).toString('base64') }));
    const b = loadKmsGuardianBackend(ENV, { fetch: fetchImpl, credentials: ROLE })!;
    const mu = new Uint8Array(64).fill(3);
    const out = await b.signMldsaExternalMu(`kms://${ARN_ML}`, mu);
    expect(Buffer.from(out).equals(Buffer.from(sig))).toBe(true);
    expect(calls[0]!.target).toBe('TrentService.Sign');
    expect(calls[0]!.body).toEqual({
      KeyId: ARN_ML,
      Message: Buffer.from(mu).toString('base64'),
      MessageType: 'EXTERNAL_MU',
      SigningAlgorithm: 'ML_DSA_SHAKE_256',
    });
  });

  it('converts a high-s DER ECDSA signature to low-s r||s||v that recovers to the key address', async () => {
    const priv = generatePrivateKey();
    const digest = keccak256(new TextEncoder().encode('eip191 hash'));
    const good = await viemSign({ hash: digest, privateKey: priv });
    const r = BigInt(good.r);
    const highS = N - BigInt(good.s);
    const { calls, fetchImpl } = recorder((target) => {
      if (target === 'TrentService.GetPublicKey') return { PublicKey: secpSpki(priv).toString('base64') };
      return { Signature: derSig(r, highS).toString('base64') };
    });
    const b = loadKmsGuardianBackend(ENV, { fetch: fetchImpl, credentials: ROLE })!;
    const out = await b.signSecpDigest(`kms://${ARN_EC}`, hexToBytes(digest));
    expect(out.length).toBe(65);
    expect(BigInt(bytesToHex(out.subarray(32, 64)))).toBeLessThanOrEqual(N / 2n);
    expect([27, 28]).toContain(out[64]);
    expect(await recoverAddress({ hash: digest, signature: bytesToHex(out) })).toBe(privateKeyToAccount(priv).address);
    const sign = calls.find((c) => c.target === 'TrentService.Sign')!;
    expect(sign.body).toEqual({
      KeyId: ARN_EC,
      Message: Buffer.from(hexToBytes(digest)).toString('base64'),
      MessageType: 'DIGEST',
      SigningAlgorithm: 'ECDSA_SHA_256',
    });
  });

  it('schedules deletion with the 30-day KMS waiting period', async () => {
    const { calls, fetchImpl } = recorder(() => ({}));
    const b = loadKmsGuardianBackend(ENV, { fetch: fetchImpl, credentials: ROLE })!;
    await b.scheduleKeyDeletion(`kms://${ARN_ML}`);
    expect(calls[0]!.target).toBe('TrentService.ScheduleKeyDeletion');
    expect(calls[0]!.body).toEqual({ KeyId: ARN_ML, PendingWindowInDays: 30 });
  });

  it('a KMS error surfaces only its error type, never the request', async () => {
    const { fetchImpl } = recorder(
      () => new Response(JSON.stringify({ __type: 'AccessDeniedException', message: 'nope' }), { status: 400 }),
    );
    const b = loadKmsGuardianBackend(ENV, { fetch: fetchImpl, credentials: ROLE })!;
    const mu = new Uint8Array(64).fill(9);
    const err = await b.signMldsaExternalMu(`kms://${ARN_ML}`, mu).catch((e: Error) => e);
    expect(String((err as Error).message)).toContain('AccessDeniedException');
    expect(String((err as Error).message)).not.toContain(Buffer.from(mu).toString('base64'));
  });
});

describe('createKeyPair cleanup', () => {
  it('schedules deletion of BOTH keys when reading a public key fails after they were created', async () => {
    const { calls, fetchImpl } = recorder((target, body) => {
      if (target === 'TrentService.CreateKey') return { KeyMetadata: { Arn: body.KeySpec === 'ML_DSA_65' ? ARN_ML : ARN_EC } };
      if (target === 'TrentService.GetPublicKey') return new Response('{"__type":"KMSInternalException"}', { status: 500 });
      if (target === 'TrentService.ScheduleKeyDeletion') return {};
      throw new Error(`unexpected ${target}`);
    });
    const b = loadKmsGuardianBackend(ENV, { fetch: fetchImpl, credentials: ROLE })!;
    await expect(b.createKeyPair('0x1111111111111111111111111111111111111111')).rejects.toThrow();
    const deleted = calls.filter((c) => c.target === 'TrentService.ScheduleKeyDeletion').map((c) => c.body.KeyId);
    expect(deleted.sort()).toEqual([ARN_EC, ARN_ML].sort());
  });
});
