/**
 * The self-issued workload token the recovery service exchanges at AWS STS
 * (AssumeRoleWithWebIdentity). auth.citrate.ai is the OIDC provider AWS trusts, so the
 * authority signs its own short-lived JWT with the active `/jwks` key:
 *   iss = the issuer, sub = svc:pq-recovery, aud = sts.amazonaws.com, exp = iat + 1 h,
 *   RS256 with the kid of the active signer.
 * It lands in a 0600 file on tmpfs (atomic rename), refreshes every 30 min and is
 * never logged.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { exportJWK, generateKeyPair, importJWK, jwtVerify, decodeProtectedHeader, type JWK } from 'jose';

import {
  STS_AUDIENCE,
  WORKLOAD_REFRESH_MS,
  WORKLOAD_SUB,
  WORKLOAD_TTL_SECONDS,
  WorkloadTokenError,
  WorkloadTokenWriter,
  loadWorkloadTokenWriterFromEnv,
  mintWorkloadToken,
  writeTokenFileAtomic,
} from '../../src/pq-recovery/workload-token.js';

const ISSUER = 'https://auth.citrate.ai';
const TMPFS_MAGIC = 0x01021994;
const EXT4_MAGIC = 0xef53;
/** The writer requires tmpfs; tests pretend the temp dir is one unless a case says otherwise. */
const onTmpfs = () => ({ type: TMPFS_MAGIC });

let signingJwk: JWK;
let publicJwk: JWK;
let dir: string;

beforeEach(async () => {
  const { privateKey, publicKey } = await generateKeyPair('RS256', { modulusLength: 3072, extractable: true });
  signingJwk = { ...(await exportJWK(privateKey)), kid: 'kid-active-1', alg: 'RS256', use: 'sig' };
  publicJwk = { ...(await exportJWK(publicKey)), kid: 'kid-active-1' };
  dir = mkdtempSync(join(tmpdir(), 'pqr-token-'));
  chmodSync(dir, 0o700);
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  rmSync(dir, { recursive: true, force: true });
});

async function verify(token: string, currentDate?: Date) {
  return jwtVerify(token, await importJWK(publicJwk, 'RS256'), {
    issuer: ISSUER,
    audience: STS_AUDIENCE,
    algorithms: ['RS256'],
    ...(currentDate ? { currentDate } : {}),
  });
}

describe('mintWorkloadToken', () => {
  it('carries exactly the claims the AWS role trust checks, signed RS256 under the active kid', async () => {
    const now = 1_765_000_000;
    const token = await mintWorkloadToken({ signingJwk, issuer: ISSUER, nowSeconds: now });
    const header = decodeProtectedHeader(token);
    expect(header).toEqual({ alg: 'RS256', kid: 'kid-active-1', typ: 'JWT' });
    const { payload } = await jwtVerify(token, await importJWK(publicJwk, 'RS256'), {
      issuer: ISSUER,
      audience: STS_AUDIENCE,
      algorithms: ['RS256'],
      currentDate: new Date(now * 1000),
    });
    expect(payload.iss).toBe('https://auth.citrate.ai');
    expect(payload.sub).toBe('svc:pq-recovery');
    expect(WORKLOAD_SUB).toBe('svc:pq-recovery');
    expect(payload.aud).toBe('sts.amazonaws.com');
    expect(payload.iat).toBe(now);
    expect(payload.nbf).toBe(now);
    expect(payload.exp).toBe(now + 3600);
    expect(WORKLOAD_TTL_SECONDS).toBe(3600);
    expect(typeof payload.jti).toBe('string');
    expect(String(payload.jti).length).toBeGreaterThanOrEqual(32);
  });

  it('uses a fresh jti per token', async () => {
    const a = await verify(await mintWorkloadToken({ signingJwk, issuer: ISSUER }));
    const b = await verify(await mintWorkloadToken({ signingJwk, issuer: ISSUER }));
    expect(a.payload.jti).not.toBe(b.payload.jti);
  });

  it('refuses a key that is not a private RSA signing key with a kid', async () => {
    await expect(mintWorkloadToken({ signingJwk: publicJwk, issuer: ISSUER })).rejects.toBeInstanceOf(WorkloadTokenError);
    const { kid: _kid, ...noKid } = signingJwk;
    await expect(mintWorkloadToken({ signingJwk: noKid, issuer: ISSUER })).rejects.toBeInstanceOf(WorkloadTokenError);
    const ec = await generateKeyPair('ES256', { extractable: true });
    const ecJwk = { ...(await exportJWK(ec.privateKey)), kid: 'ec' };
    await expect(mintWorkloadToken({ signingJwk: ecJwk, issuer: ISSUER })).rejects.toBeInstanceOf(WorkloadTokenError);
  });

  it('refuses a non-https issuer or one with a path, query or trailing slash (AWS matches the provider URL exactly)', async () => {
    for (const issuer of ['http://auth.citrate.ai', 'https://auth.citrate.ai/', 'https://auth.citrate.ai/x', 'https://auth.citrate.ai?a=1', 'nope']) {
      await expect(mintWorkloadToken({ signingJwk, issuer })).rejects.toBeInstanceOf(WorkloadTokenError);
    }
  });
});

describe('writeTokenFileAtomic', () => {
  it('writes the token as a 0600 regular file and leaves no temp file behind', () => {
    const path = join(dir, 'web-identity-token');
    writeTokenFileAtomic(path, 'header.payload.sig', { statfs: onTmpfs });
    const st = lstatSync(path);
    expect(st.isFile()).toBe(true);
    expect(st.mode & 0o777).toBe(0o600);
    expect(readFileSync(path, 'utf8')).toBe('header.payload.sig');
    expect(readdirSync(dir)).toEqual(['web-identity-token']);
  });

  it('replaces an existing token by rename: the inode changes and a reader never sees a partial file', () => {
    const path = join(dir, 'web-identity-token');
    writeTokenFileAtomic(path, 'old.token.value', { statfs: onTmpfs });
    const before = lstatSync(path).ino;
    writeTokenFileAtomic(path, 'new.token.value', { statfs: onTmpfs });
    expect(lstatSync(path).ino).not.toBe(before);
    expect(readFileSync(path, 'utf8')).toBe('new.token.value');
    expect(lstatSync(path).mode & 0o777).toBe(0o600);
    expect(readdirSync(dir)).toEqual(['web-identity-token']);
  });

  it('tightens a pre-existing looser file by replacing it', () => {
    const path = join(dir, 'web-identity-token');
    writeFileSync(path, 'stale', { mode: 0o644 });
    chmodSync(path, 0o644);
    writeTokenFileAtomic(path, 'fresh.token.value', { statfs: onTmpfs });
    expect(lstatSync(path).mode & 0o777).toBe(0o600);
  });

  it('refuses a directory that is not tmpfs (the token must never reach a disk)', () => {
    const path = join(dir, 'web-identity-token');
    expect(() => writeTokenFileAtomic(path, 'a.b.c', { statfs: () => ({ type: EXT4_MAGIC }) })).toThrow(WorkloadTokenError);
    expect(existsSync(path)).toBe(false);
  });

  it('refuses a group- or world-writable directory and a relative path', () => {
    chmodSync(dir, 0o777);
    expect(() => writeTokenFileAtomic(join(dir, 't'), 'a.b.c', { statfs: onTmpfs })).toThrow(WorkloadTokenError);
    chmodSync(dir, 0o700);
    expect(() => writeTokenFileAtomic('relative/token', 'a.b.c', { statfs: onTmpfs })).toThrow(WorkloadTokenError);
  });

  it('cleans up its temp file when the rename fails', () => {
    // A non-empty directory at the target path: rename(file -> dir) fails.
    const target = join(dir, 'occupied');
    mkdirSync(target);
    writeFileSync(join(target, 'keep'), 'x');
    expect(() => writeTokenFileAtomic(target, 'a.b.c', { statfs: onTmpfs })).toThrow();
    expect(readdirSync(dir).filter((n) => n.endsWith('.tmp'))).toEqual([]);
  });
});

describe('WorkloadTokenWriter', () => {
  it('writes once at start, then refreshes every 30 minutes with a new token', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'Date'] });
    vi.setSystemTime(new Date('2026-12-09T18:00:00Z'));
    const path = join(dir, 'web-identity-token');
    const w = new WorkloadTokenWriter({ path, issuer: ISSUER, signingJwk, statfs: onTmpfs, log: () => {} });
    await w.start();
    const first = readFileSync(path, 'utf8');
    expect((await verify(first, new Date('2026-12-09T18:00:00Z'))).payload.sub).toBe(WORKLOAD_SUB);
    expect(WORKLOAD_REFRESH_MS).toBe(30 * 60 * 1000);

    // advancing the fake timers moves the fake clock to 18:30 too
    await vi.advanceTimersByTimeAsync(WORKLOAD_REFRESH_MS);
    await w.idle();
    const second = readFileSync(path, 'utf8');
    expect(second).not.toBe(first);
    const p2 = (await jwtVerify(second, await importJWK(publicJwk, 'RS256'), {
      issuer: ISSUER,
      audience: STS_AUDIENCE,
      currentDate: new Date('2026-12-09T18:30:00Z'),
    })).payload;
    expect(p2.iat).toBe(Date.parse('2026-12-09T18:30:00Z') / 1000);
    expect(lstatSync(path).mode & 0o777).toBe(0o600);
    w.stop();
  });

  it('start() fails closed when the first write fails', async () => {
    const w = new WorkloadTokenWriter({
      path: join(dir, 't'),
      issuer: ISSUER,
      signingJwk,
      statfs: () => ({ type: EXT4_MAGIC }),
      log: () => {},
    });
    await expect(w.start()).rejects.toBeInstanceOf(WorkloadTokenError);
    w.stop();
  });

  it('a failed refresh keeps the previous (still valid) token and logs only a reason, never a token', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const path = join(dir, 'web-identity-token');
    const lines: string[] = [];
    let fail = false;
    const w = new WorkloadTokenWriter({
      path,
      issuer: ISSUER,
      signingJwk,
      statfs: () => {
        if (fail) return { type: EXT4_MAGIC };
        return { type: TMPFS_MAGIC };
      },
      log: (l) => lines.push(l),
    });
    await w.start();
    const first = readFileSync(path, 'utf8');
    fail = true;
    await vi.advanceTimersByTimeAsync(WORKLOAD_REFRESH_MS);
    await w.idle();
    expect(readFileSync(path, 'utf8')).toBe(first);
    expect(lines.some((l) => l.includes('refresh failed'))).toBe(true);
    for (const l of lines) {
      expect(l).not.toContain(first);
      expect(l).not.toMatch(/eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+/);
    }
    w.stop();
  });

  it('never writes the token to stdout, stderr or the console across start, refresh and failure', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const seen: string[] = [];
    const grab = (...a: unknown[]) => {
      seen.push(a.map(String).join(' '));
      return true;
    };
    for (const m of ['log', 'info', 'warn', 'error', 'debug'] as const) vi.spyOn(console, m).mockImplementation(grab);
    vi.spyOn(process.stdout, 'write').mockImplementation(grab as never);
    vi.spyOn(process.stderr, 'write').mockImplementation(grab as never);
    const path = join(dir, 'web-identity-token');
    let fail = false;
    const w = new WorkloadTokenWriter({
      path,
      issuer: ISSUER,
      signingJwk,
      statfs: () => ({ type: fail ? EXT4_MAGIC : TMPFS_MAGIC }),
    });
    await w.start();
    const tokens = [readFileSync(path, 'utf8')];
    await vi.advanceTimersByTimeAsync(WORKLOAD_REFRESH_MS);
    await w.idle();
    tokens.push(readFileSync(path, 'utf8'));
    fail = true;
    await vi.advanceTimersByTimeAsync(WORKLOAD_REFRESH_MS);
    await w.idle();
    w.stop();
    vi.restoreAllMocks();
    const all = seen.join('\n');
    for (const t of tokens) {
      expect(all).not.toContain(t);
      expect(all).not.toContain(t.split('.')[2]!);
    }
    expect(all).not.toMatch(/eyJ[\w-]+\.eyJ/);
    // the private key never shows either
    expect(all).not.toContain(String(signingJwk.d));
  });
});

describe('loadWorkloadTokenWriterFromEnv', () => {
  const base = {
    PQ_RECOVERY_WORKLOAD_TOKEN: 'self',
    AWS_ROLE_ARN: 'arn:aws:iam::269230170155:role/CitratePqRecoveryService',
    AWS_REGION: 'us-east-1',
  };

  it('is off unless PQ_RECOVERY_WORKLOAD_TOKEN=self', () => {
    expect(loadWorkloadTokenWriterFromEnv({}, { issuer: ISSUER, signingJwk })).toBeUndefined();
    expect(
      loadWorkloadTokenWriterFromEnv({ AWS_WEB_IDENTITY_TOKEN_FILE: join(dir, 't') }, { issuer: ISSUER, signingJwk }),
    ).toBeUndefined();
  });

  it('builds a writer for AWS_WEB_IDENTITY_TOKEN_FILE when self-issued mode is on', () => {
    const w = loadWorkloadTokenWriterFromEnv(
      { ...base, AWS_WEB_IDENTITY_TOKEN_FILE: join(dir, 'web-identity-token') },
      { issuer: ISSUER, signingJwk },
    );
    expect(w).toBeInstanceOf(WorkloadTokenWriter);
    expect(w!.path).toBe(join(dir, 'web-identity-token'));
  });

  it('refuses an unknown mode, a missing or relative token path, or a missing role', () => {
    const opts = { issuer: ISSUER, signingJwk };
    expect(() => loadWorkloadTokenWriterFromEnv({ ...base, PQ_RECOVERY_WORKLOAD_TOKEN: 'yes', AWS_WEB_IDENTITY_TOKEN_FILE: join(dir, 't') }, opts)).toThrow(WorkloadTokenError);
    expect(() => loadWorkloadTokenWriterFromEnv({ ...base }, opts)).toThrow(WorkloadTokenError);
    expect(() => loadWorkloadTokenWriterFromEnv({ ...base, AWS_WEB_IDENTITY_TOKEN_FILE: 'rel/t' }, opts)).toThrow(WorkloadTokenError);
    const { AWS_ROLE_ARN: _r, ...noRole } = base;
    expect(() => loadWorkloadTokenWriterFromEnv({ ...noRole, AWS_WEB_IDENTITY_TOKEN_FILE: join(dir, 't') }, opts)).toThrow(WorkloadTokenError);
  });
});

describe('startWorkloadToken (routes.ts) on a real tmpfs', () => {
  const shm = existsSync('/dev/shm') && process.platform === 'linux';

  it('is off when PQ_RECOVERY_WORKLOAD_TOKEN is unset, and refuses self mode without a signer', async () => {
    const { startWorkloadToken } = await import('../../src/pq-recovery/routes.js');
    expect(await startWorkloadToken({}, { issuer: ISSUER, signingJwk })).toBeUndefined();
    await expect(
      startWorkloadToken({ PQ_RECOVERY_WORKLOAD_TOKEN: 'self', AWS_WEB_IDENTITY_TOKEN_FILE: '/dev/shm/x', AWS_ROLE_ARN: 'arn:aws:iam::269230170155:role/CitratePqRecoveryService' }, undefined),
    ).rejects.toBeInstanceOf(WorkloadTokenError);
  });

  it.skipIf(!shm)('writes a verifiable 0600 token into a tmpfs directory with the real statfs check', async () => {
    const { startWorkloadToken } = await import('../../src/pq-recovery/routes.js');
    const d = mkdtempSync('/dev/shm/pqr-token-');
    try {
      chmodSync(d, 0o700);
      const path = join(d, 'web-identity-token');
      vi.spyOn(console, 'error').mockImplementation(() => {});
      const w = await startWorkloadToken(
        {
          PQ_RECOVERY_WORKLOAD_TOKEN: 'self',
          AWS_WEB_IDENTITY_TOKEN_FILE: path,
          AWS_ROLE_ARN: 'arn:aws:iam::269230170155:role/CitratePqRecoveryService',
          AWS_REGION: 'us-east-1',
        },
        { issuer: ISSUER, signingJwk },
      );
      w!.stop();
      expect(lstatSync(path).mode & 0o777).toBe(0o600);
      const { payload, protectedHeader } = await verify(readFileSync(path, 'utf8'));
      expect(protectedHeader.kid).toBe('kid-active-1');
      expect(payload.sub).toBe(WORKLOAD_SUB);
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  });

  it.skipIf(!shm)('the real statfs check refuses a disk-backed directory', () => {
    // the repo checkout is on a disk, never tmpfs
    const d = mkdtempSync(join(process.cwd(), '.pqr-disk-'));
    try {
      chmodSync(d, 0o700);
      expect(() => writeTokenFileAtomic(join(d, 't'), 'a.b.c')).toThrow(/not tmpfs/);
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  });
});
