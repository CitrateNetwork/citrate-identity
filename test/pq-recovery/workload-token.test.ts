/**
 * The recovery service's AWS workload token (AWS_KMS_RECOVERY_SETUP "Lead / lane work" item 1).
 * identity has no client_credentials grant, so the identity host signs a short-lived JWT itself
 * with its current JWKS key (`keys[0]`), for STS AssumeRoleWithWebIdentity:
 *   iss = the authority (https://auth.citrate.ai in production), sub = svc:pq-recovery,
 *   aud = sts.amazonaws.com, exp = iat + 1 h, RS256, kid = the signing key's kid.
 * It is written to a 0600 file on a tmpfs, atomically, and refreshed every 30 minutes.
 * The token is never logged. Everything here is local: no request leaves the process.
 */
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { decodeProtectedHeader, exportJWK, generateKeyPair, importJWK, jwtVerify, type JWK } from 'jose';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import { RoleCredentialChain } from '../../src/pq-recovery/aws-credentials.js';
import {
  TMPFS_MAGIC,
  WORKLOAD_AUD,
  WORKLOAD_REFRESH_MS,
  WORKLOAD_SUB,
  WORKLOAD_TTL_SECONDS,
  WorkloadTokenError,
  mintWorkloadToken,
  startWorkloadTokenRefresher,
  workloadTokenConfigFromEnv,
  writeWorkloadTokenFile,
} from '../../src/pq-recovery/workload-token.js';

const ISS = 'https://auth.citrate.ai';
const ROLE = 'arn:aws:iam::269230170155:role/CitratePqRecoveryService';
const onTmpfs = () => ({ type: TMPFS_MAGIC });
const onExt4 = () => ({ type: 0xef53 });

let signingJwk: JWK;
let publicJwk: JWK;

beforeAll(async () => {
  const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true, modulusLength: 3072 });
  signingJwk = { ...(await exportJWK(privateKey)), kid: 'citrate-test-signer', alg: 'RS256', use: 'sig' };
  publicJwk = { ...(await exportJWK(publicKey)), kid: 'citrate-test-signer', alg: 'RS256' };
});

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'pq-wl-'));
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  rmSync(dir, { recursive: true, force: true });
});

describe('mintWorkloadToken', () => {
  it('is an RS256 JWT from the current JWKS key with exactly the STS claims, valid 1 h', async () => {
    const now = 1_765_300_000;
    const token = await mintWorkloadToken({ issuer: ISS, signingJwk, nowSeconds: now });
    const header = decodeProtectedHeader(token);
    expect(header).toMatchObject({ alg: 'RS256', kid: 'citrate-test-signer', typ: 'JWT' });
    const { payload } = await jwtVerify(token, await importJWK(publicJwk, 'RS256'), {
      issuer: ISS,
      audience: 'sts.amazonaws.com',
      subject: 'svc:pq-recovery',
      currentDate: new Date((now + 60) * 1000),
    });
    expect(WORKLOAD_SUB).toBe('svc:pq-recovery');
    expect(WORKLOAD_AUD).toBe('sts.amazonaws.com');
    expect(WORKLOAD_TTL_SECONDS).toBe(3600);
    expect(payload.iat).toBe(now);
    expect(payload.exp).toBe(now + 3600);
    expect(typeof payload.jti).toBe('string');
    expect(Object.keys(payload).sort()).toEqual(['aud', 'exp', 'iat', 'iss', 'jti', 'nbf', 'sub']);
  });

  it('refuses an issuer that is not an https origin, and a key that cannot sign RS256', async () => {
    for (const bad of ['http://auth.citrate.ai', 'https://auth.citrate.ai/', 'auth.citrate.ai', 'https://auth.citrate.ai/x']) {
      await expect(mintWorkloadToken({ issuer: bad, signingJwk })).rejects.toBeInstanceOf(WorkloadTokenError);
    }
    await expect(mintWorkloadToken({ issuer: ISS, signingJwk: publicJwk })).rejects.toBeInstanceOf(WorkloadTokenError);
    await expect(mintWorkloadToken({ issuer: ISS, signingJwk: { ...signingJwk, kid: undefined } })).rejects.toBeInstanceOf(
      WorkloadTokenError,
    );
  });
});

describe('writeWorkloadTokenFile', () => {
  it('writes the token atomically as a 0600 file and leaves no temp file behind', async () => {
    const path = join(dir, 'pq-recovery.jwt');
    await writeWorkloadTokenFile(path, 'a.b.c', { statfs: onTmpfs });
    expect(readFileSync(path, 'utf8')).toBe('a.b.c');
    expect(statSync(path).mode & 0o777).toBe(0o600);
    await writeWorkloadTokenFile(path, 'd.e.f', { statfs: onTmpfs });
    expect(readFileSync(path, 'utf8')).toBe('d.e.f');
    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(readdirSync(dir)).toEqual(['pq-recovery.jwt']);
  });

  it('refuses a directory that is not on a tmpfs (the token must not reach a disk)', async () => {
    await expect(writeWorkloadTokenFile(join(dir, 't.jwt'), 'a.b.c', { statfs: onExt4 })).rejects.toThrow(/tmpfs/);
    expect(readdirSync(dir)).toEqual([]);
  });

  it('refuses a group- or world-writable directory, and a relative path', async () => {
    const { chmodSync } = await import('node:fs');
    chmodSync(dir, 0o777);
    await expect(writeWorkloadTokenFile(join(dir, 't.jwt'), 'a.b.c', { statfs: onTmpfs })).rejects.toThrow(/writable/);
    chmodSync(dir, 0o700);
    await expect(writeWorkloadTokenFile('relative/t.jwt', 'a.b.c', { statfs: onTmpfs })).rejects.toThrow(/absolute/);
  });

  it('replaces a symlink at the target instead of writing through it', async () => {
    const elsewhere = join(dir, 'elsewhere.txt');
    writeFileSync(elsewhere, 'untouched');
    const path = join(dir, 't.jwt');
    symlinkSync(elsewhere, path);
    await writeWorkloadTokenFile(path, 'a.b.c', { statfs: onTmpfs });
    expect(readFileSync(elsewhere, 'utf8')).toBe('untouched');
    expect(readFileSync(path, 'utf8')).toBe('a.b.c');
  });
});

describe('startWorkloadTokenRefresher', () => {
  it('writes a fresh token at start and every 30 minutes, signed by the key current at that time', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-09T18:00:00Z'));
    const path = join(dir, 'pq-recovery.jwt');
    let jwk = signingJwk;
    const r = await startWorkloadTokenRefresher({ path, issuer: ISS, signingJwk: () => jwk, statfs: onTmpfs });
    const first = readFileSync(path, 'utf8');
    expect(WORKLOAD_REFRESH_MS).toBe(30 * 60 * 1000);

    const { privateKey } = await generateKeyPair('RS256', { extractable: true, modulusLength: 3072 });
    jwk = { ...(await exportJWK(privateKey)), kid: 'citrate-rotated', alg: 'RS256' };
    await vi.advanceTimersByTimeAsync(WORKLOAD_REFRESH_MS);
    await r.whenIdle();
    const second = readFileSync(path, 'utf8');
    expect(second).not.toBe(first);
    expect(decodeProtectedHeader(second).kid).toBe('citrate-rotated');
    r.stop();
    await vi.advanceTimersByTimeAsync(WORKLOAD_REFRESH_MS * 2);
    await r.whenIdle();
    expect(readFileSync(path, 'utf8')).toBe(second);
  });

  it('a failed refresh keeps the previous file, reports without the token, and the next tick retries', async () => {
    vi.useFakeTimers();
    const path = join(dir, 'pq-recovery.jwt');
    let fail = false;
    const statfs = () => {
      if (fail) throw new Error('statfs failed');
      return { type: TMPFS_MAGIC };
    };
    const errors: string[] = [];
    const r = await startWorkloadTokenRefresher({ path, issuer: ISS, signingJwk: () => signingJwk, statfs, onError: (m) => errors.push(m) });
    const first = readFileSync(path, 'utf8');
    fail = true;
    await vi.advanceTimersByTimeAsync(WORKLOAD_REFRESH_MS);
    await r.whenIdle();
    expect(readFileSync(path, 'utf8')).toBe(first);
    expect(errors).toHaveLength(1);
    expect(errors[0]).not.toContain(first.split('.')[1]!);
    fail = false;
    await vi.advanceTimersByTimeAsync(WORKLOAD_REFRESH_MS);
    await r.whenIdle();
    expect(readFileSync(path, 'utf8')).not.toBe(first);
    r.stop();
  });

  it('never logs the token (console and stdout/stderr), on success or failure', async () => {
    vi.useFakeTimers();
    const seen: string[] = [];
    const grab = (...a: unknown[]) => {
      seen.push(a.map(String).join(' '));
    };
    for (const m of ['log', 'info', 'warn', 'error', 'debug', 'trace'] as const) vi.spyOn(console, m).mockImplementation(grab);
    vi.spyOn(process.stdout, 'write').mockImplementation(((c: unknown) => (grab(c), true)) as never);
    vi.spyOn(process.stderr, 'write').mockImplementation(((c: unknown) => (grab(c), true)) as never);
    const path = join(dir, 'pq-recovery.jwt');
    let fail = false;
    const r = await startWorkloadTokenRefresher({
      path,
      issuer: ISS,
      signingJwk: () => signingJwk,
      statfs: () => {
        if (fail) throw new Error('boom');
        return { type: TMPFS_MAGIC };
      },
    });
    const token = readFileSync(path, 'utf8');
    fail = true;
    await vi.advanceTimersByTimeAsync(WORKLOAD_REFRESH_MS);
    await r.whenIdle();
    r.stop();
    vi.restoreAllMocks();
    const all = seen.join('\n');
    for (const part of token.split('.')) expect(all).not.toContain(part);
    expect(all).toMatch(/workload token refresh failed/);
  });
});

describe('workloadTokenConfigFromEnv', () => {
  const base = {
    PQ_RECOVERY_WORKLOAD_TOKEN: 'self-signed',
    AWS_WEB_IDENTITY_TOKEN_FILE: '/run/citrate/pq-recovery.jwt',
    AWS_ROLE_ARN: ROLE,
  };

  it('is off unless PQ_RECOVERY_WORKLOAD_TOKEN=self-signed (an external token file is never overwritten)', () => {
    expect(workloadTokenConfigFromEnv({})).toBeUndefined();
    expect(workloadTokenConfigFromEnv({ ...base, PQ_RECOVERY_WORKLOAD_TOKEN: undefined })).toBeUndefined();
    expect(workloadTokenConfigFromEnv({ ...base, PQ_RECOVERY_WORKLOAD_TOKEN: 'yes' })).toBeUndefined();
    expect(workloadTokenConfigFromEnv(base)).toEqual({ path: '/run/citrate/pq-recovery.jwt' });
  });

  it('fails closed when self-signed is asked for without a token file path or a role ARN', () => {
    expect(() => workloadTokenConfigFromEnv({ ...base, AWS_WEB_IDENTITY_TOKEN_FILE: '' })).toThrow(WorkloadTokenError);
    expect(() => workloadTokenConfigFromEnv({ ...base, AWS_ROLE_ARN: undefined })).toThrow(WorkloadTokenError);
    expect(() => workloadTokenConfigFromEnv({ ...base, AWS_WEB_IDENTITY_TOKEN_FILE: 'relative.jwt' })).toThrow(WorkloadTokenError);
  });
});

describe('the role credential chain takes the self-signed token to STS', () => {
  it('reads the file the refresher wrote and sends it as WebIdentityToken for the role', async () => {
    const path = join(dir, 'pq-recovery.jwt');
    const r = await startWorkloadTokenRefresher({ path, issuer: ISS, signingJwk: () => signingJwk, statfs: onTmpfs });
    r.stop();
    const token = readFileSync(path, 'utf8');
    let body = '';
    const f = (async (_url: string, init: RequestInit = {}) => {
      body = String(init.body);
      return new Response(
        '<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>' +
          '<AccessKeyId>ASIATEST</AccessKeyId><SecretAccessKey>test-only</SecretAccessKey>' +
          '<SessionToken>test-session</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>' +
          '</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>',
      );
    }) as unknown as typeof fetch;
    const chain = new RoleCredentialChain({ AWS_WEB_IDENTITY_TOKEN_FILE: path, AWS_ROLE_ARN: ROLE }, 'us-east-1', { fetch: f });
    await chain.get();
    const q = new URLSearchParams(body);
    expect(q.get('Action')).toBe('AssumeRoleWithWebIdentity');
    expect(q.get('RoleArn')).toBe(ROLE);
    expect(q.get('WebIdentityToken')).toBe(token);
  });
});
