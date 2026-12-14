/**
 * AWS KMS backend for the hybrid recovery guardian (ADR_PQ_ACCOUNTS 13.2 custody).
 *
 * Per opted-in account: one ML_DSA_65 key and one ECC_SECG_P256K1 key, both
 * SIGN_VERIFY and non-exportable, tagged with the account address. ML-DSA signs
 * with MessageType=EXTERNAL_MU (the service computes mu, crypto.ts); secp256k1
 * signs a 32-byte DIGEST with ECDSA_SHA_256 and the DER result is normalised to
 * low-s r||s||v here.
 *
 * Transport: the KMS JSON API (`TrentService.*`) over HTTPS with SigV4, written
 * against node:crypto so the identity authority takes no new dependency (the AWS
 * SDK would add a large transitive tree to a service that needs five calls). The
 * signer is checked against botocore's SigV4 in test/pq-recovery/kms-backend.test.ts.
 *
 * ENV (fail closed):
 *   PQ_RECOVERY_KMS_REGION     e.g. us-east-1. Unset: AWS_REGION is used when the standard
 *                              web-identity env (AWS_ROLE_ARN + AWS_WEB_IDENTITY_TOKEN_FILE)
 *                              is set; otherwise no backend and the service refuses. Both
 *                              set and different: refuses to load.
 *   PQ_RECOVERY_KMS_ENDPOINT   optional https:// override (VPC endpoint).
 *   Credentials: an IAM ROLE only (aws-credentials.ts: web identity, task role or
 *                              EC2 instance profile), temporary and cached until near
 *                              expiry, never logged. Static AWS_ACCESS_KEY_ID /
 *                              AWS_SECRET_ACCESS_KEY make the backend refuse to load.
 *                              No role reachable: every call refuses before a KMS
 *                              request is made.
 * Errors carry only the KMS error type and HTTP status, never a request body.
 *
 * Owner policy pq-recovery-kms (AWS_KMS_RECOVERY_SETUP.md): CreateKey is allowed only with
 * the request tag purpose=citrate-pq-recovery, KeyUsage SIGN_VERIFY, origin AWS_KMS, not
 * multi-Region; GetPublicKey / DescribeKey / ListResourceTags / Sign / ScheduleKeyDeletion
 * only on keys carrying that tag; Sign only ML_DSA_SHAKE_256 + EXTERNAL_MU or
 * ECDSA_SHA_256 + DIGEST; ScheduleKeyDeletion only with a window of 7 days or more.
 */
import { createHash, createHmac, createPublicKey } from 'node:crypto';
import { bytesToHex, getAddress, keccak256, recoverAddress, type Address, type Hex } from 'viem';

import { pqFetch } from '../pq-tls.js';
import { AwsCredentialError, RoleCredentialChain, refuseStaticKeys, type AwsCredentials } from './aws-credentials.js';
import type { HybridGuardianBackend, HybridGuardianKeyPair } from './signer.js';
import { MLDSA65_PUBLIC_KEY_BYTES } from './crypto.js';

export class KmsUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KmsUnavailableError';
  }
}

export class KmsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'KmsError';
  }
}

const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const REGION_RE = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
const ARN_RE = /^arn:aws[a-z-]*:kms:([a-z0-9-]+):\d{12}:key\/(mrk-[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;
/** KMS minimum is 7, maximum 30; ADR 13.2 uses the 30-day wait. */
export const KMS_DELETION_WINDOW_DAYS = 30;
export const KMS_MIN_DELETION_WINDOW_DAYS = 7;
/** The tag the owner policy requires on CreateKey and on every key the role may use. */
export const KMS_PURPOSE_TAG = { TagKey: 'purpose', TagValue: 'citrate-pq-recovery' } as const;

// ── SigV4 ────────────────────────────────────────────────────────────

export interface SigV4Input {
  method: string;
  host: string;
  path: string;
  /** Headers to sign besides host / x-amz-date / x-amz-security-token (lowercase names). */
  headers: Record<string, string>;
  body: string;
  region: string;
  service: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  /** yyyymmddThhmmssZ */
  amzDate: string;
}

const sha256hex = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');
const hmac = (k: Buffer | string, s: string) => createHmac('sha256', k).update(s, 'utf8').digest();

/** SigV4 (AWS4-HMAC-SHA256) for a request with an empty query string. */
export function sigv4Authorization(i: SigV4Input): { authorization: string; headers: Record<string, string> } {
  const date = i.amzDate.slice(0, 8);
  const all: Record<string, string> = { ...i.headers, host: i.host, 'x-amz-date': i.amzDate };
  if (i.sessionToken) all['x-amz-security-token'] = i.sessionToken;
  const names = Object.keys(all)
    .map((n) => n.toLowerCase())
    .sort();
  const lower: Record<string, string> = {};
  for (const [k, v] of Object.entries(all)) lower[k.toLowerCase()] = v.trim().replace(/\s+/g, ' ');
  const signedHeaders = names.join(';');
  const canonical = [
    i.method,
    i.path,
    '',
    names.map((n) => `${n}:${lower[n]}\n`).join(''),
    signedHeaders,
    sha256hex(i.body),
  ].join('\n');
  const scope = `${date}/${i.region}/${i.service}/aws4_request`;
  const toSign = ['AWS4-HMAC-SHA256', i.amzDate, scope, sha256hex(canonical)].join('\n');
  const kDate = hmac(`AWS4${i.secretAccessKey}`, date);
  const kSigning = hmac(hmac(hmac(kDate, i.region), i.service), 'aws4_request');
  const signature = createHmac('sha256', kSigning).update(toSign, 'utf8').digest('hex');
  const send = { ...lower };
  delete send.host; // fetch sets Host from the URL
  return {
    authorization: `AWS4-HMAC-SHA256 Credential=${i.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
    headers: send,
  };
}

function amzDate(d: Date): string {
  return d.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
}

// ── DER / SPKI helpers ───────────────────────────────────────────────

function readDerInt(b: Buffer, off: number): { v: bigint; next: number } {
  if (b[off] !== 0x02) throw new KmsError('KMS signature is not DER');
  const len = b[off + 1]!;
  if (len === 0 || len > 33 || off + 2 + len > b.length) throw new KmsError('KMS signature is not DER');
  return { v: BigInt(`0x${b.subarray(off + 2, off + 2 + len).toString('hex')}`), next: off + 2 + len };
}

/** ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } (short-form lengths only: secp256k1 fits). */
export function parseDerEcdsa(der: Buffer): { r: bigint; s: bigint } {
  if (der[0] !== 0x30 || der[1]! + 2 !== der.length) throw new KmsError('KMS signature is not DER');
  const r = readDerInt(der, 2);
  const s = readDerInt(der, r.next);
  if (s.next !== der.length) throw new KmsError('KMS signature is not DER');
  return { r: r.v, s: s.v };
}

function mldsaRawFromSpki(der: Buffer): Uint8Array {
  const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== ('ml-dsa-65' as string)) throw new KmsError('KMS public key is not ML-DSA-65');
  const pub = (key.export({ format: 'jwk' }) as { pub?: string }).pub;
  const raw = pub ? new Uint8Array(Buffer.from(pub, 'base64url')) : new Uint8Array();
  if (raw.length !== MLDSA65_PUBLIC_KEY_BYTES) throw new KmsError('KMS ML-DSA-65 public key is not 1952 bytes');
  return raw;
}

function secpAddressFromSpki(der: Buffer): Address {
  const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
  const jwk = key.export({ format: 'jwk' }) as { crv?: string; x?: string; y?: string };
  if (key.asymmetricKeyType !== 'ec' || jwk.crv !== 'secp256k1' || !jwk.x || !jwk.y) {
    throw new KmsError('KMS public key is not secp256k1');
  }
  const x = Buffer.from(jwk.x, 'base64url');
  const y = Buffer.from(jwk.y, 'base64url');
  if (x.length !== 32 || y.length !== 32) throw new KmsError('KMS public key is not secp256k1');
  // Ethereum address: last 20 bytes of keccak256(x || y).
  return getAddress(`0x${keccak256(Buffer.concat([x, y])).slice(-40)}`);
}

// ── backend ──────────────────────────────────────────────────────────

export interface KmsBackendOptions {
  fetch?: typeof fetch;
  now?: () => Date;
  /** Role credentials; default: {@link RoleCredentialChain} over the same env and fetch. */
  credentials?: () => Promise<AwsCredentials>;
}

export class AwsKmsGuardianBackend implements HybridGuardianBackend {
  readonly kind = 'aws-kms';
  private readonly addresses = new Map<string, Address>();
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => Date;
  private readonly credentials: () => Promise<AwsCredentials>;

  constructor(
    private readonly region: string,
    private readonly endpoint: URL,
    env: Record<string, string | undefined>,
    opts: KmsBackendOptions = {},
  ) {
    refuseStaticKeys(env);
    // KMS is https only (loadKmsGuardianBackend): the hybrid TLS group is required (pq-tls.ts).
    this.fetchImpl = opts.fetch ?? pqFetch;
    this.now = opts.now ?? (() => new Date());
    if (opts.credentials) {
      this.credentials = opts.credentials;
    } else {
      const chain = new RoleCredentialChain(env, region, { fetch: this.fetchImpl });
      this.credentials = () => chain.get();
    }
  }

  async createKeyPair(account: Address): Promise<HybridGuardianKeyPair> {
    const tags = [{ ...KMS_PURPOSE_TAG }, { TagKey: 'citrate:pq-account', TagValue: account.toLowerCase() }];
    const ml = await this.createKey('ML_DSA_65', `Citrate PQ recovery guardian ML-DSA-65 for ${account.toLowerCase()}`, tags);
    let ec: string;
    try {
      ec = await this.createKey('ECC_SECG_P256K1', `Citrate PQ recovery guardian secp256k1 for ${account.toLowerCase()}`, tags);
    } catch (err) {
      await this.scheduleKeyDeletion(`kms://${ml}`).catch(() => undefined);
      throw err;
    }
    try {
      const mlPub = await this.call<{ PublicKey: string }>('GetPublicKey', { KeyId: ml });
      const mldsaPublicKey = mldsaRawFromSpki(Buffer.from(mlPub.PublicKey, 'base64'));
      const secpAddress = await this.addressOf(ec);
      return { mldsaKeyRef: `kms://${ml}`, secpKeyRef: `kms://${ec}`, mldsaPublicKey, secpAddress };
    } catch (err) {
      // Both keys exist but the pair is unusable: never leave them behind.
      await this.scheduleKeyDeletion(`kms://${ml}`).catch(() => undefined);
      await this.scheduleKeyDeletion(`kms://${ec}`).catch(() => undefined);
      throw err;
    }
  }

  async signMldsaExternalMu(keyRef: string, mu: Uint8Array): Promise<Uint8Array> {
    const arn = this.arnOf(keyRef);
    if (mu.length !== 64) throw new KmsError('mu must be 64 bytes');
    const out = await this.call<{ Signature: string }>('Sign', {
      KeyId: arn,
      Message: Buffer.from(mu).toString('base64'),
      MessageType: 'EXTERNAL_MU',
      SigningAlgorithm: 'ML_DSA_SHAKE_256',
    });
    return new Uint8Array(Buffer.from(out.Signature, 'base64'));
  }

  async signSecpDigest(keyRef: string, digest32: Uint8Array): Promise<Uint8Array> {
    const arn = this.arnOf(keyRef);
    if (digest32.length !== 32) throw new KmsError('digest must be 32 bytes');
    const expected = await this.addressOf(arn);
    const out = await this.call<{ Signature: string }>('Sign', {
      KeyId: arn,
      Message: Buffer.from(digest32).toString('base64'),
      MessageType: 'DIGEST',
      SigningAlgorithm: 'ECDSA_SHA_256',
    });
    const { r, s: rawS } = parseDerEcdsa(Buffer.from(out.Signature, 'base64'));
    const s = rawS > SECP256K1_N / 2n ? SECP256K1_N - rawS : rawS; // EIP-2 low-s
    const rHex = `0x${r.toString(16).padStart(64, '0')}` as Hex;
    const sHex = `0x${s.toString(16).padStart(64, '0')}` as Hex;
    for (const yParity of [0, 1] as const) {
      const who = await recoverAddress({ hash: bytesToHex(digest32), signature: { r: rHex, s: sHex, yParity } }).catch(
        () => undefined,
      );
      if (who && getAddress(who) === expected) {
        const sig = new Uint8Array(65);
        sig.set(Buffer.from(rHex.slice(2), 'hex'), 0);
        sig.set(Buffer.from(sHex.slice(2), 'hex'), 32);
        sig[64] = 27 + yParity;
        return sig;
      }
    }
    throw new KmsError('KMS secp256k1 signature does not recover to the key address');
  }

  /** KMS waiting period: 30 days by default (ADR 13.2); 7 to 30 accepted (the staging proof uses 7). */
  async scheduleKeyDeletion(keyRef: string, windowDays: number = KMS_DELETION_WINDOW_DAYS): Promise<void> {
    if (!Number.isInteger(windowDays) || windowDays < KMS_MIN_DELETION_WINDOW_DAYS || windowDays > KMS_DELETION_WINDOW_DAYS) {
      throw new KmsError('the KMS deletion window must be a whole number of days from 7 to 30');
    }
    await this.call('ScheduleKeyDeletion', { KeyId: this.arnOf(keyRef), PendingWindowInDays: windowDays });
  }

  private arnOf(keyRef: string): string {
    const arn = keyRef.startsWith('kms://') ? keyRef.slice('kms://'.length) : keyRef;
    const m = ARN_RE.exec(arn);
    if (!m) throw new KmsError('key reference is not kms://<KMS key ARN>');
    if (m[1] !== this.region) throw new KmsError('key reference is in another region than PQ_RECOVERY_KMS_REGION');
    return arn;
  }

  private async addressOf(keyRefOrArn: string): Promise<Address> {
    const arn = this.arnOf(keyRefOrArn);
    const cached = this.addresses.get(arn);
    if (cached) return cached;
    const pub = await this.call<{ PublicKey: string }>('GetPublicKey', { KeyId: arn });
    const addr = secpAddressFromSpki(Buffer.from(pub.PublicKey, 'base64'));
    this.addresses.set(arn, addr);
    return addr;
  }

  private async createKey(spec: 'ML_DSA_65' | 'ECC_SECG_P256K1', description: string, tags: unknown[]): Promise<string> {
    const out = await this.call<{ KeyMetadata?: { Arn?: string } }>('CreateKey', {
      KeySpec: spec,
      KeyUsage: 'SIGN_VERIFY',
      Origin: 'AWS_KMS',
      MultiRegion: false,
      Description: description,
      Tags: tags,
    });
    const arn = out.KeyMetadata?.Arn;
    if (!arn || !ARN_RE.test(arn)) throw new KmsError('KMS CreateKey returned no key ARN');
    return arn;
  }

  private async call<T>(op: string, body: Record<string, unknown>): Promise<T> {
    let creds: AwsCredentials;
    try {
      creds = await this.credentials();
    } catch (err) {
      const why = err instanceof AwsCredentialError ? `: ${err.message}` : '';
      throw new KmsUnavailableError(`no IAM role credentials for the recovery KMS; refusing (fail closed)${why}`);
    }
    const { accessKeyId, secretAccessKey, sessionToken } = creds;
    const payload = JSON.stringify(body);
    const signed = sigv4Authorization({
      method: 'POST',
      host: this.endpoint.host,
      path: this.endpoint.pathname,
      headers: { 'content-type': 'application/x-amz-json-1.1', 'x-amz-target': `TrentService.${op}` },
      body: payload,
      region: this.region,
      service: 'kms',
      accessKeyId,
      secretAccessKey,
      sessionToken,
      amzDate: amzDate(this.now()),
    });
    const res = await this.fetchImpl(this.endpoint.toString(), {
      method: 'POST',
      headers: { ...signed.headers, authorization: signed.authorization },
      body: payload,
      signal: AbortSignal.timeout(10_000),
    });
    const text = await res.text();
    if (!res.ok) {
      let type = 'UnknownError';
      try {
        const t = (JSON.parse(text) as { __type?: unknown }).__type;
        if (typeof t === 'string' && /^[\w.#:]+$/.test(t)) type = t.split('#').pop()!;
      } catch {
        /* keep UnknownError */
      }
      throw new KmsError(`KMS ${op} failed: ${type} (HTTP ${res.status})`);
    }
    return (text ? JSON.parse(text) : {}) as T;
  }
}

/**
 * The configured KMS backend, or undefined when no region is configured: neither
 * PQ_RECOVERY_KMS_REGION nor AWS_REGION with the web-identity role env (the service then
 * refuses every opt-in and co-sign). Throws on a malformed
 * region or endpoint so a typo fails at boot, not at the first recovery.
 */
export function loadKmsGuardianBackend(
  env: Record<string, string | undefined>,
  opts: KmsBackendOptions = {},
): AwsKmsGuardianBackend | undefined {
  const explicit = env.PQ_RECOVERY_KMS_REGION?.trim();
  const sdkRegion = env.AWS_REGION?.trim();
  const webIdentity = Boolean(env.AWS_ROLE_ARN?.trim() && env.AWS_WEB_IDENTITY_TOKEN_FILE?.trim());
  if (explicit && sdkRegion && explicit !== sdkRegion) {
    throw new KmsError('PQ_RECOVERY_KMS_REGION and AWS_REGION name different regions');
  }
  const region = explicit || (webIdentity ? sdkRegion : undefined);
  if (!region) return undefined;
  if (!REGION_RE.test(region)) throw new KmsError('PQ_RECOVERY_KMS_REGION is not an AWS region name');
  const raw = env.PQ_RECOVERY_KMS_ENDPOINT?.trim() || `https://kms.${region}.amazonaws.com/`;
  let endpoint: URL;
  try {
    endpoint = new URL(raw);
  } catch {
    throw new KmsError('PQ_RECOVERY_KMS_ENDPOINT is not a URL');
  }
  if (endpoint.protocol !== 'https:' || endpoint.search || endpoint.username || endpoint.password) {
    throw new KmsError('PQ_RECOVERY_KMS_ENDPOINT must be a plain https:// URL');
  }
  return new AwsKmsGuardianBackend(region, endpoint, env, opts);
}
