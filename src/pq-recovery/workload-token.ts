/**
 * The recovery service's AWS workload token (AWS_KMS_RECOVERY_SETUP, "Lead / lane work" item 1).
 *
 * The recovery KMS role (`CitratePqRecoveryService`) trusts auth.citrate.ai as an OIDC provider
 * and accepts AssumeRoleWithWebIdentity only for `sub = svc:pq-recovery`, `aud = sts.amazonaws.com`.
 * identity has no client_credentials grant, so the identity host signs that token itself, with
 * the same RS256 key it publishes at `/jwks` (the active `keys[0]`; AWS fetches the JWKS
 * dynamically, so a key rotation needs no change in AWS while the old key stays published).
 *
 *   iss = the authority origin (https://auth.citrate.ai), sub = svc:pq-recovery,
 *   aud = sts.amazonaws.com, iat/nbf = now, exp = now + 1 h, jti = random, kid = keys[0].kid.
 *
 * The token goes to AWS_WEB_IDENTITY_TOKEN_FILE, which RoleCredentialChain (aws-credentials.ts)
 * reads and exchanges at STS. The file is written atomically (a temp file in the same directory,
 * then rename), mode 0600, only on a tmpfs (never a disk) in a directory nobody else can write,
 * and refreshed every 30 minutes, so a token on disk is at most 1 h valid and never older than
 * 30 min. A failed refresh keeps the previous file (still valid for at least 30 min) and the next
 * tick retries. The token is never logged: errors carry only a reason.
 *
 * ENV (read by server.ts):
 *   PQ_RECOVERY_WORKLOAD_TOKEN=self-signed   turn this on (anything else: off, so an external
 *                                            token file, e.g. from a platform, is never overwritten)
 *   AWS_WEB_IDENTITY_TOKEN_FILE              absolute path on a tmpfs, e.g. /run/citrate/pq-recovery.jwt
 *   AWS_ROLE_ARN                             the role the token is for (required with self-signed)
 */
import { randomUUID } from 'node:crypto';
import { constants as fsc } from 'node:fs';
import { open, rename, rm, stat, statfs as fsStatfs } from 'node:fs/promises';
import { dirname, isAbsolute, join } from 'node:path';

import { importJWK, SignJWT, type JWK } from 'jose';

export const WORKLOAD_SUB = 'svc:pq-recovery';
export const WORKLOAD_AUD = 'sts.amazonaws.com';
export const WORKLOAD_TTL_SECONDS = 3600;
export const WORKLOAD_REFRESH_MS = 30 * 60 * 1000;
/** statfs(2) f_type of a tmpfs (linux/magic.h TMPFS_MAGIC). */
export const TMPFS_MAGIC = 0x01021994;

export class WorkloadTokenError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WorkloadTokenError';
  }
}

export interface StatfsLike {
  type: number | bigint;
}
export type StatfsFn = (dir: string) => StatfsLike | Promise<StatfsLike>;

const defaultStatfs: StatfsFn = (dir) => fsStatfs(dir);

/** Sign one workload token with `signingJwk` (an RS256 private JWK with a kid). */
export async function mintWorkloadToken(opts: { issuer: string; signingJwk: JWK; nowSeconds?: number }): Promise<string> {
  const { issuer, signingJwk } = opts;
  let origin: string;
  try {
    const u = new URL(issuer);
    origin = u.origin;
    if (u.protocol !== 'https:' || issuer !== origin) throw new Error('not an origin');
  } catch {
    throw new WorkloadTokenError('the workload token issuer must be an https origin with no path, e.g. https://auth.citrate.ai');
  }
  if (!signingJwk.kid) throw new WorkloadTokenError('the signing JWK has no kid');
  if (signingJwk.kty !== 'RSA' || !signingJwk.d) throw new WorkloadTokenError('the signing JWK is not an RSA private key');
  let key: Awaited<ReturnType<typeof importJWK>>;
  try {
    key = await importJWK(signingJwk, 'RS256');
  } catch {
    throw new WorkloadTokenError('the signing JWK cannot sign RS256');
  }
  const now = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  return new SignJWT({})
    .setProtectedHeader({ alg: 'RS256', kid: signingJwk.kid, typ: 'JWT' })
    .setIssuer(origin)
    .setSubject(WORKLOAD_SUB)
    .setAudience(WORKLOAD_AUD)
    .setIssuedAt(now)
    .setNotBefore(now)
    .setExpirationTime(now + WORKLOAD_TTL_SECONDS)
    .setJti(randomUUID())
    .sign(key);
}

/**
 * Write `token` to `path`: absolute, in a directory on a tmpfs that no group or other user can
 * write, as a fresh 0600 file renamed over the target (a symlink there is replaced, never
 * followed). Throws WorkloadTokenError with a reason only.
 */
export async function writeWorkloadTokenFile(path: string, token: string, opts: { statfs?: StatfsFn } = {}): Promise<void> {
  if (!isAbsolute(path)) throw new WorkloadTokenError('the workload token path must be absolute');
  const dir = dirname(path);
  let fsType: number;
  try {
    fsType = Number((await (opts.statfs ?? defaultStatfs)(dir)).type);
  } catch {
    throw new WorkloadTokenError('cannot read the file system type of the workload token directory');
  }
  if (fsType !== TMPFS_MAGIC) throw new WorkloadTokenError('the workload token directory is not on a tmpfs');
  const d = await stat(dir).catch(() => undefined);
  if (!d?.isDirectory()) throw new WorkloadTokenError('the workload token directory does not exist');
  if ((d.mode & 0o022) !== 0) throw new WorkloadTokenError('the workload token directory is group- or world-writable');

  const tmp = join(dir, `.pq-recovery-token.${randomUUID()}.tmp`);
  const fh = await open(tmp, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW ?? 0), 0o600).catch(() => {
    throw new WorkloadTokenError('cannot create the workload token temp file');
  });
  try {
    await fh.chmod(0o600);
    await fh.writeFile(token, 'utf8');
    await fh.sync();
  } catch {
    await fh.close().catch(() => undefined);
    await rm(tmp, { force: true }).catch(() => undefined);
    throw new WorkloadTokenError('cannot write the workload token temp file');
  }
  await fh.close();
  try {
    await rename(tmp, path);
  } catch {
    await rm(tmp, { force: true }).catch(() => undefined);
    throw new WorkloadTokenError('cannot move the workload token into place');
  }
}

export interface WorkloadTokenRefresher {
  stop(): void;
  /** Resolves when no refresh is in flight (for an orderly shutdown and for tests). */
  whenIdle(): Promise<void>;
}

/**
 * Mint and write a token now (throws if that first write fails), then again every 30 minutes
 * with the signing key current at that time. A later failure keeps the previous file and is
 * reported through `onError` (default: one console.error line) with a reason only.
 */
export async function startWorkloadTokenRefresher(opts: {
  path: string;
  issuer: string;
  signingJwk: () => JWK;
  statfs?: StatfsFn;
  intervalMs?: number;
  onError?: (message: string) => void;
}): Promise<WorkloadTokenRefresher> {
  const onError = opts.onError ?? ((m: string) => console.error(m));
  const refresh = async () => {
    const token = await mintWorkloadToken({ issuer: opts.issuer, signingJwk: opts.signingJwk() });
    await writeWorkloadTokenFile(opts.path, token, { statfs: opts.statfs });
  };
  await refresh();
  let inflight: Promise<void> | undefined;
  const timer = setInterval(() => {
    if (inflight) return;
    inflight = refresh()
      .catch((err: unknown) => {
        const why = err instanceof WorkloadTokenError ? err.message : 'unexpected error';
        onError(`[pq-recovery] workload token refresh failed (${why}); the previous token stays until the next try`);
      })
      .finally(() => {
        inflight = undefined;
      });
  }, opts.intervalMs ?? WORKLOAD_REFRESH_MS);
  timer.unref?.();
  return {
    stop: () => clearInterval(timer),
    whenIdle: async () => {
      while (inflight) await inflight;
    },
  };
}

/** The self-signed workload token settings, or undefined when it is not turned on. */
export function workloadTokenConfigFromEnv(env: Record<string, string | undefined>): { path: string } | undefined {
  if (env.PQ_RECOVERY_WORKLOAD_TOKEN?.trim() !== 'self-signed') return undefined;
  const path = env.AWS_WEB_IDENTITY_TOKEN_FILE?.trim();
  if (!path) throw new WorkloadTokenError('PQ_RECOVERY_WORKLOAD_TOKEN=self-signed needs AWS_WEB_IDENTITY_TOKEN_FILE');
  if (!isAbsolute(path)) throw new WorkloadTokenError('AWS_WEB_IDENTITY_TOKEN_FILE must be an absolute path');
  if (!env.AWS_ROLE_ARN?.trim()) throw new WorkloadTokenError('PQ_RECOVERY_WORKLOAD_TOKEN=self-signed needs AWS_ROLE_ARN');
  return { path };
}
