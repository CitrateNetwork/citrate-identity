/**
 * Role credentials for the recovery KMS backend (kms-backend.ts). The guardian keys
 * are only ever used under an IAM ROLE: long-lived static access keys are refused.
 *
 * Sources, first configured wins (the same order the AWS SDK default chain uses for
 * these three):
 *   1. Web identity (EKS IRSA / any OIDC federation): AWS_WEB_IDENTITY_TOKEN_FILE +
 *      AWS_ROLE_ARN, exchanged at STS AssumeRoleWithWebIdentity (an unsigned call).
 *   2. Container credentials (ECS task role): AWS_CONTAINER_CREDENTIALS_RELATIVE_URI,
 *      or AWS_CONTAINER_CREDENTIALS_FULL_URI (+ AWS_CONTAINER_AUTHORIZATION_TOKEN[_FILE]).
 *   3. EC2 instance profile through IMDSv2 (session token required, hop limit 1).
 * Every source returns TEMPORARY credentials with an expiry; they are cached until
 * five minutes before it and never logged. AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY
 * in the environment make the backend refuse to load (fail closed): a leaked static
 * key would outlive any rotation, a role credential expires within hours.
 *
 * Transport: the STS call goes over TLS 1.3 offering only the hybrid X25519MLKEM768 group
 * (pq-tls.ts); an endpoint without it is refused, there is no classical fallback.
 *
 * No IAM, key policy or account setup happens here; that is an owner step.
 */
import { readFile } from 'node:fs/promises';

import { pqFetch } from '../pq-tls.js';

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken: string;
  /** epoch ms */
  expiresAt: number;
}

export class AwsCredentialError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AwsCredentialError';
  }
}

export interface CredentialSourceOptions {
  fetch?: typeof fetch;
  now?: () => number;
  readFile?: (path: string) => Promise<string>;
}

const REFRESH_BEFORE_MS = 5 * 60 * 1000;
const ECS_HOST = 'http://169.254.170.2';
const IMDS = 'http://169.254.169.254';
const ROLE_ARN_RE = /^arn:aws[a-z-]*:iam::\d{12}:role\/[\w+=,.@\/-]{1,512}$/;

/** Throws when static keys are present; the recovery backend runs only under a role. */
export function refuseStaticKeys(env: Record<string, string | undefined>): void {
  if (env.AWS_ACCESS_KEY_ID?.trim() || env.AWS_SECRET_ACCESS_KEY?.trim()) {
    throw new AwsCredentialError(
      'static AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY are refused for the recovery KMS; run under an IAM role (instance profile, task role or web identity)',
    );
  }
}

export class RoleCredentialChain {
  private cached: AwsCredentials | undefined;
  private inflight: Promise<AwsCredentials> | undefined;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => number;
  private readonly read: (path: string) => Promise<string>;

  constructor(
    private readonly env: Record<string, string | undefined>,
    private readonly region: string,
    opts: CredentialSourceOptions = {},
  ) {
    refuseStaticKeys(env);
    // STS (https) must negotiate the hybrid TLS group; the instance and container metadata
    // endpoints are link-local plain http by AWS design and pass through (pq-tls.ts).
    this.fetchImpl = opts.fetch ?? pqFetch;
    this.now = opts.now ?? (() => Date.now());
    this.read = opts.readFile ?? ((p) => readFile(p, 'utf8'));
  }

  async get(): Promise<AwsCredentials> {
    if (this.cached && this.cached.expiresAt - REFRESH_BEFORE_MS > this.now()) return this.cached;
    this.inflight ??= this.resolve().finally(() => {
      this.inflight = undefined;
    });
    const c = await this.inflight;
    if (c.expiresAt - REFRESH_BEFORE_MS <= this.now()) throw new AwsCredentialError('role credentials are already expired');
    this.cached = c;
    return c;
  }

  private async resolve(): Promise<AwsCredentials> {
    const env = this.env;
    if (env.AWS_WEB_IDENTITY_TOKEN_FILE?.trim() && env.AWS_ROLE_ARN?.trim()) return this.webIdentity();
    if (env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI?.trim() || env.AWS_CONTAINER_CREDENTIALS_FULL_URI?.trim()) return this.container();
    return this.imds();
  }

  private async webIdentity(): Promise<AwsCredentials> {
    const roleArn = this.env.AWS_ROLE_ARN!.trim();
    if (!ROLE_ARN_RE.test(roleArn)) throw new AwsCredentialError('AWS_ROLE_ARN is not an IAM role ARN');
    const token = (await this.read(this.env.AWS_WEB_IDENTITY_TOKEN_FILE!.trim())).trim();
    if (!token) throw new AwsCredentialError('the web identity token file is empty');
    const session = (this.env.AWS_ROLE_SESSION_NAME?.trim() || 'citrate-pq-recovery').replace(/[^\w+=,.@-]/g, '').slice(0, 64);
    const q = new URLSearchParams({
      Action: 'AssumeRoleWithWebIdentity',
      Version: '2011-06-15',
      RoleArn: roleArn,
      RoleSessionName: session || 'citrate-pq-recovery',
      WebIdentityToken: token,
    });
    const res = await this.fetchImpl(`https://sts.${this.region}.amazonaws.com/`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/xml' },
      body: q.toString(),
      signal: AbortSignal.timeout(5_000),
    });
    const text = await res.text();
    if (!res.ok) throw new AwsCredentialError(`STS AssumeRoleWithWebIdentity failed (HTTP ${res.status})`);
    const tag = (name: string) => new RegExp(`<${name}>([^<]+)</${name}>`).exec(text)?.[1];
    return this.check({
      accessKeyId: tag('AccessKeyId'),
      secretAccessKey: tag('SecretAccessKey'),
      sessionToken: tag('SessionToken'),
      expiration: tag('Expiration'),
    });
  }

  private async container(): Promise<AwsCredentials> {
    const rel = this.env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI?.trim();
    let url: string;
    if (rel) {
      if (!rel.startsWith('/')) throw new AwsCredentialError('AWS_CONTAINER_CREDENTIALS_RELATIVE_URI must be a path');
      url = `${ECS_HOST}${rel}`;
    } else {
      const full = new URL(this.env.AWS_CONTAINER_CREDENTIALS_FULL_URI!.trim());
      const local = ['169.254.170.2', '169.254.170.23', '[fd00:ec2::23]', 'localhost', '127.0.0.1', '[::1]'];
      if (full.protocol !== 'https:' && !local.includes(full.hostname)) {
        throw new AwsCredentialError('AWS_CONTAINER_CREDENTIALS_FULL_URI must be https or a link-local/loopback endpoint');
      }
      url = full.toString();
    }
    const headers: Record<string, string> = { accept: 'application/json' };
    const tokenFile = this.env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE?.trim();
    const token = tokenFile ? (await this.read(tokenFile)).trim() : this.env.AWS_CONTAINER_AUTHORIZATION_TOKEN?.trim();
    if (token) headers.authorization = token;
    const res = await this.fetchImpl(url, { headers, signal: AbortSignal.timeout(5_000) });
    if (!res.ok) throw new AwsCredentialError(`container credentials endpoint failed (HTTP ${res.status})`);
    const j = (await res.json()) as Record<string, unknown>;
    return this.check({ accessKeyId: j.AccessKeyId, secretAccessKey: j.SecretAccessKey, sessionToken: j.Token, expiration: j.Expiration });
  }

  private async imds(): Promise<AwsCredentials> {
    const t = await this.fetchImpl(`${IMDS}/latest/api/token`, {
      method: 'PUT',
      headers: { 'x-aws-ec2-metadata-token-ttl-seconds': '300' },
      signal: AbortSignal.timeout(2_000),
    }).catch(() => undefined);
    if (!t || !t.ok) throw new AwsCredentialError('no IAM role credentials: not on EC2 (IMDSv2) and no task role or web identity configured');
    const token = (await t.text()).trim();
    const h = { 'x-aws-ec2-metadata-token': token };
    const base = `${IMDS}/latest/meta-data/iam/security-credentials/`;
    const r = await this.fetchImpl(base, { headers: h, signal: AbortSignal.timeout(2_000) });
    if (!r.ok) throw new AwsCredentialError('the instance has no IAM role attached');
    const role = (await r.text()).split('\n')[0]!.trim();
    if (!/^[\w+=,.@-]{1,128}$/.test(role)) throw new AwsCredentialError('IMDS returned no role name');
    const c = await this.fetchImpl(`${base}${role}`, { headers: h, signal: AbortSignal.timeout(2_000) });
    if (!c.ok) throw new AwsCredentialError(`IMDS role credentials failed (HTTP ${c.status})`);
    const j = (await c.json()) as Record<string, unknown>;
    return this.check({ accessKeyId: j.AccessKeyId, secretAccessKey: j.SecretAccessKey, sessionToken: j.Token, expiration: j.Expiration });
  }

  /** Only complete TEMPORARY credentials (with a session token and an expiry) are accepted. */
  private check(r: { accessKeyId: unknown; secretAccessKey: unknown; sessionToken: unknown; expiration: unknown }): AwsCredentials {
    const ok = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length < 4096;
    if (!ok(r.accessKeyId) || !ok(r.secretAccessKey) || !ok(r.sessionToken) || !ok(r.expiration)) {
      throw new AwsCredentialError('role credentials are incomplete (temporary credentials with a session token are required)');
    }
    const expiresAt = Date.parse(r.expiration);
    if (!Number.isFinite(expiresAt)) throw new AwsCredentialError('role credentials carry no valid expiry');
    return { accessKeyId: r.accessKeyId, secretAccessKey: r.secretAccessKey, sessionToken: r.sessionToken, expiresAt };
  }
}
