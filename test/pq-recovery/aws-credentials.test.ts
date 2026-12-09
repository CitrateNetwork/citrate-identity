/**
 * Role credentials for the recovery KMS (aws-credentials.ts): web identity, task
 * role, EC2 instance profile (IMDSv2); static keys refused; only temporary
 * credentials with a session token and expiry are accepted; cached until near expiry.
 * `fetch` is a recorder; no request leaves the process.
 */
import { describe, it, expect } from 'vitest';

import { AwsCredentialError, RoleCredentialChain } from '../../src/pq-recovery/aws-credentials.js';

const NOW = Date.parse('2026-12-08T12:00:00Z');
const EXP = '2026-12-08T18:00:00Z';
const TEMP = { AccessKeyId: 'ASIATEMP', SecretAccessKey: 'test-only-secret', Token: 'test-session', Expiration: EXP };

function rec(handler: (url: string, init: RequestInit) => Response | undefined) {
  const calls: { url: string; method: string; headers: Record<string, string>; body?: string }[] = [];
  const f = (async (url: string, init: RequestInit = {}) => {
    calls.push({ url, method: init.method ?? 'GET', headers: (init.headers ?? {}) as Record<string, string>, body: init.body as string });
    const r = handler(url, init);
    if (!r) throw new Error('unreachable');
    return r;
  }) as unknown as typeof fetch;
  return { calls, f };
}
const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status });

describe('RoleCredentialChain', () => {
  it('refuses static access keys', () => {
    expect(() => new RoleCredentialChain({ AWS_ACCESS_KEY_ID: 'AKID', AWS_SECRET_ACCESS_KEY: 's' }, 'us-east-1')).toThrow(AwsCredentialError);
  });

  it('EC2 instance profile through IMDSv2 (token first, then role, then credentials)', async () => {
    const { calls, f } = rec((url, init) => {
      if (url.endsWith('/latest/api/token') && init.method === 'PUT') return new Response('imds-token');
      if (url.endsWith('/security-credentials/')) return new Response('citrate-recovery-role\n');
      if (url.endsWith('/security-credentials/citrate-recovery-role')) return json(TEMP);
      return undefined;
    });
    const chain = new RoleCredentialChain({}, 'us-east-1', { fetch: f, now: () => NOW });
    const c = await chain.get();
    expect(c).toEqual({ accessKeyId: 'ASIATEMP', secretAccessKey: 'test-only-secret', sessionToken: 'test-session', expiresAt: Date.parse(EXP) });
    expect(calls[0]!.headers['x-aws-ec2-metadata-token-ttl-seconds']).toBe('300');
    expect(calls[1]!.headers['x-aws-ec2-metadata-token']).toBe('imds-token');
    // Cached until five minutes before expiry.
    await chain.get();
    expect(calls).toHaveLength(3);
  });

  it('refreshes near expiry', async () => {
    let n = 0;
    const { f } = rec((url) => {
      if (url.endsWith('/latest/api/token')) return new Response('t');
      if (url.endsWith('/security-credentials/')) return new Response('r');
      n += 1;
      return json({ ...TEMP, AccessKeyId: `ASIA${n}`, Expiration: new Date(Date.parse(EXP) + (n - 1) * 6 * 3600_000).toISOString() });
    });
    let now = NOW;
    const chain = new RoleCredentialChain({}, 'us-east-1', { fetch: f, now: () => now });
    expect((await chain.get()).accessKeyId).toBe('ASIA1');
    now = Date.parse(EXP) - 4 * 60 * 1000;
    expect((await chain.get()).accessKeyId).toBe('ASIA2');
  });

  it('ECS task role via the relative URI, with no IMDS call', async () => {
    const { calls, f } = rec((url) => (url === 'http://169.254.170.2/v2/credentials/abc' ? json(TEMP) : undefined));
    const chain = new RoleCredentialChain({ AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: '/v2/credentials/abc' }, 'us-east-1', { fetch: f, now: () => NOW });
    expect((await chain.get()).sessionToken).toBe('test-session');
    expect(calls.map((c) => c.url)).toEqual(['http://169.254.170.2/v2/credentials/abc']);
  });

  it('refuses a plain-http full container URI that is not link-local or loopback', async () => {
    const { f } = rec(() => json(TEMP));
    const chain = new RoleCredentialChain({ AWS_CONTAINER_CREDENTIALS_FULL_URI: 'http://evil.example/creds' }, 'us-east-1', { fetch: f });
    await expect(chain.get()).rejects.toThrow(AwsCredentialError);
  });

  it('web identity: AssumeRoleWithWebIdentity at the regional STS endpoint', async () => {
    const xml = `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
      <AccessKeyId>ASIAWEB</AccessKeyId><SecretAccessKey>test-only-secret</SecretAccessKey>
      <SessionToken>test-web-session</SessionToken><Expiration>${EXP}</Expiration>
      </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`;
    const { calls, f } = rec((url) => (url === 'https://sts.us-east-1.amazonaws.com/' ? new Response(xml) : undefined));
    const chain = new RoleCredentialChain(
      { AWS_WEB_IDENTITY_TOKEN_FILE: '/var/run/token', AWS_ROLE_ARN: 'arn:aws:iam::111122223333:role/citrate-pq-recovery' },
      'us-east-1',
      { fetch: f, now: () => NOW, readFile: async () => 'oidc-jwt\n' },
    );
    const c = await chain.get();
    expect(c.accessKeyId).toBe('ASIAWEB');
    const body = new URLSearchParams(calls[0]!.body);
    expect(body.get('Action')).toBe('AssumeRoleWithWebIdentity');
    expect(body.get('WebIdentityToken')).toBe('oidc-jwt');
    expect(body.get('RoleArn')).toBe('arn:aws:iam::111122223333:role/citrate-pq-recovery');
  });

  it.each([
    ['no session token (long-lived key)', { ...TEMP, Token: undefined }],
    ['no expiry', { ...TEMP, Expiration: undefined }],
    ['an expired credential', { ...TEMP, Expiration: '2026-12-08T12:01:00Z' }],
  ])('refuses %s', async (_n, body) => {
    const { f } = rec((url) => (url.endsWith('/api/token') ? new Response('t') : url.endsWith('/security-credentials/') ? new Response('r') : json(body)));
    const chain = new RoleCredentialChain({}, 'us-east-1', { fetch: f, now: () => NOW });
    await expect(chain.get()).rejects.toThrow(AwsCredentialError);
  });

  it('off AWS with no role configured: refuses with a clear error', async () => {
    const { f } = rec(() => undefined);
    const chain = new RoleCredentialChain({}, 'us-east-1', { fetch: f });
    await expect(chain.get()).rejects.toThrow(/no IAM role credentials/);
  });
});
