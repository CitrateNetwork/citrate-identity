/**
 * Workload identity for the recovery KMS (AWS_KMS_RECOVERY_SETUP.md, identity #83).
 *
 * The recovery service reaches AWS KMS only through the role CitratePqRecoveryService,
 * which trusts auth.citrate.ai as an OIDC provider (sub svc:pq-recovery, aud
 * sts.amazonaws.com). This authority has no client_credentials grant, so it signs its own
 * short-lived workload JWT with the ACTIVE `/jwks` signing key and hands it to STS
 * AssumeRoleWithWebIdentity through the standard AWS_WEB_IDENTITY_TOKEN_FILE
 * (aws-credentials.ts reads that file on each credential refresh).
 *
 *   header  { alg: RS256, kid: <active /jwks kid>, typ: JWT }
 *   claims  iss = the issuer (https origin, exactly what the IAM provider URL names),
 *           sub = svc:pq-recovery, aud = sts.amazonaws.com, iat = nbf = now,
 *           exp = now + 1 h, jti = random UUID
 *
 * RS256 is in the set AWS STS accepts for OIDC web identity (RS256/384/512, ES256/384/512)
 * and is the key `/jwks` already publishes, so AWS verifies it by fetching
 * https://auth.citrate.ai/jwks; a signing-key rotation needs no change in AWS as long as
 * the retiring key stays published until in-flight tokens expire (1 h).
 *
 * The file: written atomically (0600 temp file in the same directory, fsync, rename) on
 * tmpfs only (statfs), in a directory owned by this process and writable by nobody else.
 * Refreshed every 30 min, so the file always holds a token with at least 30 min left.
 * The token is never logged: log lines carry only a reason and the path.
 *
 * ENV (off unless asked for):
 *   PQ_RECOVERY_WORKLOAD_TOKEN=self   turn on the self-issued token (any other value refuses)
 *   AWS_WEB_IDENTITY_TOKEN_FILE       absolute path on tmpfs, e.g. /run/citrate-aws/web-identity-token
 *   AWS_ROLE_ARN                      the role STS assumes (the credential chain reads it)
 */
import {
  closeSync,
  constants as fsConstants,
  fsyncSync,
  fchmodSync,
  lstatSync,
  openSync,
  renameSync,
  statfsSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { randomUUID } from 'node:crypto';
import { basename, dirname, isAbsolute, join } from 'node:path';
import { SignJWT, importJWK, type JWK } from 'jose';

export const WORKLOAD_SUB = 'svc:pq-recovery';
export const STS_AUDIENCE = 'sts.amazonaws.com';
export const WORKLOAD_TTL_SECONDS = 60 * 60;
export const WORKLOAD_REFRESH_MS = 30 * 60 * 1000;

/** statfs f_type values of memory-backed filesystems (linux/magic.h). */
const TMPFS_MAGIC = 0x01021994;
const RAMFS_MAGIC = 0x858458f6;
const ROLE_ARN_RE = /^arn:aws[a-z-]*:iam::\d{12}:role\/[\w+=,.@\/-]{1,512}$/;

export class WorkloadTokenError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WorkloadTokenError';
  }
}

export interface MintOptions {
  signingJwk: JWK;
  issuer: string;
  /** epoch seconds; default now */
  nowSeconds?: number;
}

function assertIssuer(issuer: string): void {
  let u: URL;
  try {
    u = new URL(issuer);
  } catch {
    throw new WorkloadTokenError('the issuer is not a URL');
  }
  // AWS compares iss with the IAM provider URL (https://auth.citrate.ai) exactly.
  if (u.protocol !== 'https:' || issuer !== u.origin) {
    throw new WorkloadTokenError('the issuer must be a bare https origin (no path, query or trailing slash)');
  }
}

/** Signs the workload JWT with the active RS256 `/jwks` key. */
export async function mintWorkloadToken(opts: MintOptions): Promise<string> {
  assertIssuer(opts.issuer);
  const jwk = opts.signingJwk;
  if (jwk.kty !== 'RSA' || typeof jwk.d !== 'string' || !jwk.d) {
    throw new WorkloadTokenError('the signing key must be the private RSA key from the active JWKS entry');
  }
  if (typeof jwk.kid !== 'string' || !jwk.kid) throw new WorkloadTokenError('the signing key has no kid');
  const key = await importJWK(jwk, 'RS256');
  const now = opts.nowSeconds ?? Math.floor(Date.now() / 1000);
  return new SignJWT({})
    .setProtectedHeader({ alg: 'RS256', kid: jwk.kid, typ: 'JWT' })
    .setIssuer(opts.issuer)
    .setSubject(WORKLOAD_SUB)
    .setAudience(STS_AUDIENCE)
    .setIssuedAt(now)
    .setNotBefore(now)
    .setExpirationTime(now + WORKLOAD_TTL_SECONDS)
    .setJti(randomUUID())
    .sign(key);
}

export interface FileOptions {
  /** statfs of the target directory; injectable for tests. */
  statfs?: (path: string) => { type: number };
}

/**
 * Writes `token` to `path` atomically: a 0600 temp file (O_EXCL, O_NOFOLLOW) in the same
 * directory, fsync, then rename over the target. A reader sees the old token or the new
 * one, never a partial file. Refuses a path that is not on tmpfs/ramfs, and a directory
 * another user could write to or that this process does not own.
 */
export function writeTokenFileAtomic(path: string, token: string, opts: FileOptions = {}): void {
  if (!isAbsolute(path)) throw new WorkloadTokenError('the token file path must be absolute');
  const dir = dirname(path);
  let st;
  try {
    st = lstatSync(dir);
  } catch {
    throw new WorkloadTokenError(`the token directory ${dir} does not exist`);
  }
  if (!st.isDirectory()) throw new WorkloadTokenError(`the token directory ${dir} is not a directory`);
  if (st.mode & 0o022) throw new WorkloadTokenError(`the token directory ${dir} is writable by group or others`);
  const uid = typeof process.getuid === 'function' ? process.getuid() : undefined;
  if (uid !== undefined && st.uid !== uid) throw new WorkloadTokenError(`the token directory ${dir} is not owned by this process`);
  const fsType = (opts.statfs ?? statfsSync)(dir).type;
  if (fsType !== TMPFS_MAGIC && fsType !== RAMFS_MAGIC) {
    throw new WorkloadTokenError(`the token directory ${dir} is not tmpfs; the token must never reach a disk`);
  }

  const tmp = join(dir, `.${basename(path)}.${randomUUID()}.tmp`);
  let fd: number | undefined;
  try {
    fd = openSync(
      tmp,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_NOFOLLOW,
      0o600,
    );
    fchmodSync(fd, 0o600); // independent of the umask
    const buf = Buffer.from(token, 'utf8');
    let off = 0;
    while (off < buf.length) off += writeSync(fd, buf, off, buf.length - off);
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    renameSync(tmp, path);
  } catch (err) {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        /* already closed */
      }
    }
    try {
      unlinkSync(tmp);
    } catch {
      /* not created */
    }
    if (err instanceof WorkloadTokenError) throw err;
    const code = (err as NodeJS.ErrnoException)?.code ?? 'unknown';
    throw new WorkloadTokenError(`writing the token file failed (${code})`);
  }
}

export interface WriterOptions extends FileOptions {
  path: string;
  issuer: string;
  signingJwk: JWK;
  refreshMs?: number;
  /** One line per event; never receives a token. Default: console.error. */
  log?: (line: string) => void;
}

/** Keeps a fresh workload token in the file; see the module note. */
export class WorkloadTokenWriter {
  readonly path: string;
  private timer: ReturnType<typeof setInterval> | undefined;
  private inflight: Promise<void> = Promise.resolve();
  private readonly log: (line: string) => void;

  constructor(private readonly opts: WriterOptions) {
    this.path = opts.path;
    // eslint-disable-next-line no-console
    this.log = opts.log ?? ((l) => console.error(l));
  }

  /** Writes the first token (throws on failure: fail closed), then refreshes every 30 min. */
  async start(): Promise<void> {
    await this.writeOnce();
    this.log(`[pq-recovery] workload token written to ${this.path} (sub ${WORKLOAD_SUB}, aud ${STS_AUDIENCE}, 1 h, refresh 30 min)`);
    this.timer = setInterval(() => {
      this.inflight = this.writeOnce().catch((err: unknown) => {
        const reason = err instanceof WorkloadTokenError ? err.message : err instanceof Error ? err.name : 'unknown error';
        this.log(`[pq-recovery] workload token refresh failed (${reason}); the previous token stays until it expires`);
      });
    }, this.opts.refreshMs ?? WORKLOAD_REFRESH_MS);
    this.timer.unref?.();
  }

  /** Resolves when the current refresh (if any) has finished. */
  idle(): Promise<void> {
    return this.inflight;
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = undefined;
  }

  private async writeOnce(): Promise<void> {
    const token = await mintWorkloadToken({ signingJwk: this.opts.signingJwk, issuer: this.opts.issuer });
    writeTokenFileAtomic(this.path, token, this.opts.statfs ? { statfs: this.opts.statfs } : {});
  }
}

/**
 * The writer the env asks for, or undefined when PQ_RECOVERY_WORKLOAD_TOKEN is unset
 * (credentials then come from whatever the role chain finds). Throws on a half
 * configuration so it fails at boot, not at the first recovery.
 */
export function loadWorkloadTokenWriterFromEnv(
  env: Record<string, string | undefined>,
  opts: { issuer: string; signingJwk: JWK; log?: (line: string) => void } & FileOptions,
): WorkloadTokenWriter | undefined {
  const mode = env.PQ_RECOVERY_WORKLOAD_TOKEN?.trim();
  if (!mode) return undefined;
  if (mode !== 'self') throw new WorkloadTokenError('PQ_RECOVERY_WORKLOAD_TOKEN must be "self" or unset');
  const path = env.AWS_WEB_IDENTITY_TOKEN_FILE?.trim();
  if (!path || !isAbsolute(path)) {
    throw new WorkloadTokenError('PQ_RECOVERY_WORKLOAD_TOKEN=self needs an absolute AWS_WEB_IDENTITY_TOKEN_FILE on tmpfs');
  }
  const role = env.AWS_ROLE_ARN?.trim();
  if (!role || !ROLE_ARN_RE.test(role)) {
    throw new WorkloadTokenError('PQ_RECOVERY_WORKLOAD_TOKEN=self needs AWS_ROLE_ARN (an IAM role ARN)');
  }
  assertIssuer(opts.issuer);
  return new WorkloadTokenWriter({
    path,
    issuer: opts.issuer,
    signingJwk: opts.signingJwk,
    ...(opts.log ? { log: opts.log } : {}),
    ...(opts.statfs ? { statfs: opts.statfs } : {}),
  });
}
