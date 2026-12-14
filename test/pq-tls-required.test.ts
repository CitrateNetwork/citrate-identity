/**
 * The server's outbound calls to the chain RPC, the bundler and sponsor JSON-RPC, and AWS
 * STS / KMS require the hybrid X25519MLKEM768 TLS group and fail closed (identity#91,
 * federation#848 item 2).
 *
 * Red first: at the parent commit this file fails (no transport could require a group).
 * Green: each public entry point below completes on the hybrid-only endpoint and refuses the
 * classical-only one before any request is sent.
 *
 * No mocks of our logic: real local TLS 1.3 servers (test/pq-tls-harness.ts), and the real
 * default transports (no injected fetch).
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { verifyAaStackOnChain } from '../src/aa/verify-stack.js';
import { RoleCredentialChain } from '../src/pq-recovery/aws-credentials.js';
import { loadKmsGuardianBackend } from '../src/pq-recovery/kms-backend.js';
import { jsonRpc } from '../src/sbt/chain.js';
import { createCitratePublicClient } from '../src/siwe.js';
import { makeTestCert, negotiatedGroup, startTlsEndpoint, trustForProcess, type TlsEndpoint } from './pq-tls-harness.js';

const here = dirname(fileURLToPath(import.meta.url));
const SRC = join(here, '..', 'src');
const HYBRID = 'X25519MLKEM768';
const ROLE = async () => ({
  accessKeyId: 'ASIAROLEEXAMPLE',
  secretAccessKey: 'test-only-not-a-real-secret',
  sessionToken: 'test-session-token',
  expiresAt: Date.now() + 3600_000,
});
const ACCOUNT = '0x5ce327300221659b66323dc344c2275a7da756ff' as const;
const CONTAINER_CREDS = {
  AccessKeyId: 'ASIAROLEEXAMPLE',
  SecretAccessKey: 'test-only-not-a-real-secret',
  Token: 'test-session-token',
  Expiration: new Date(Date.now() + 3600_000).toISOString(),
};

let hybrid: TlsEndpoint;
let classical: TlsEndpoint;
let creds: { hybrid: TlsEndpoint; classical: TlsEndpoint };
let pem: { cert: string; key: string };

beforeAll(async () => {
  pem = makeTestCert();
  trustForProcess(pem.cert);
  hybrid = await startTlsEndpoint(pem, { ecdhCurve: HYBRID, minVersion: 'TLSv1.3' });
  classical = await startTlsEndpoint(pem, { ecdhCurve: 'X25519', minVersion: 'TLSv1.3' });
  creds = {
    hybrid: await startTlsEndpoint(pem, { ecdhCurve: HYBRID, minVersion: 'TLSv1.3' }, () => ({ json: CONTAINER_CREDS })),
    classical: await startTlsEndpoint(pem, { ecdhCurve: 'X25519', minVersion: 'TLSv1.3' }, () => ({ json: CONTAINER_CREDS })),
  };
});

afterAll(async () => {
  await Promise.all([hybrid, classical, creds?.hybrid, creds?.classical].map((s) => s?.close()));
});

describe('outbound transports: the hybrid X25519MLKEM768 TLS group is required', () => {
  it('fixtures: one endpoint negotiates only the hybrid group, the other only a classical one', async () => {
    expect(await negotiatedGroup(hybrid.url, pem.cert)).toBe(HYBRID);
    expect(await negotiatedGroup(creds.hybrid.url, pem.cert)).toBe(HYBRID);
    expect(await negotiatedGroup(classical.url, pem.cert)).toBe('X25519');
    expect(await negotiatedGroup(creds.classical.url, pem.cert)).toBe('X25519');
  });

  it('chain RPC client: answers over the hybrid group, refuses a classical-only endpoint', async () => {
    const h = hybrid.requests();
    expect(await createCitratePublicClient(hybrid.url).getChainId()).toBe(40204);
    expect(hybrid.requests()).toBe(h + 1);

    const before = classical.requests();
    await expect(createCitratePublicClient(classical.url, { timeoutMs: 5_000 }).getChainId()).rejects.toThrow();
    expect(classical.requests()).toBe(before);
  });

  it('the AA stack check reports the RPC as unreachable instead of reading through a classical-only endpoint', async () => {
    const before = classical.requests();
    const problems = await verifyAaStackOnChain({
      factory: ACCOUNT,
      walletImpl: ACCOUNT,
      rpcUrl: classical.url,
      chainId: 40204n,
    });
    expect(problems.length).toBeGreaterThan(0);
    expect(classical.requests()).toBe(before);
  });

  it('bundler and sponsor JSON-RPC: same rule', async () => {
    const h = hybrid.requests();
    expect(await jsonRpc(hybrid.url)('eth_chainId', [])).toBe('0x9d0c');
    expect(hybrid.requests()).toBe(h + 1);

    const before = classical.requests();
    await expect(jsonRpc(classical.url, { timeoutMs: 5_000 })('eth_chainId', [])).rejects.toThrow();
    expect(classical.requests()).toBe(before);
  });

  it('AWS KMS: the signed request is sent only over the hybrid group', async () => {
    const env = (endpoint: string) => ({ PQ_RECOVERY_KMS_REGION: 'us-east-1', PQ_RECOVERY_KMS_ENDPOINT: `${endpoint}/` });
    const h = hybrid.requests();
    // The test endpoint is not KMS, so the call itself fails after the request was delivered.
    await loadKmsGuardianBackend(env(hybrid.url), { credentials: ROLE })!.createKeyPair(ACCOUNT).catch(() => undefined);
    expect(hybrid.requests()).toBe(h + 1);

    const before = classical.requests();
    await expect(loadKmsGuardianBackend(env(classical.url), { credentials: ROLE })!.createKeyPair(ACCOUNT)).rejects.toThrow();
    expect(classical.requests()).toBe(before);
  });

  it('AWS role credentials over https: same rule', async () => {
    const chain = (url: string) => new RoleCredentialChain({ AWS_CONTAINER_CREDENTIALS_FULL_URI: `${url}/creds` }, 'us-east-1');
    const got = await chain(creds.hybrid.url).get();
    expect(got.accessKeyId).toBe('ASIAROLEEXAMPLE');
    expect(creds.hybrid.requests()).toBe(1);

    await expect(chain(creds.classical.url).get()).rejects.toThrow();
    expect(creds.classical.requests()).toBe(0);
  });
});

describe('tripwires: no outbound chain or AWS call bypasses the hybrid-required transport', () => {
  const files: string[] = [];
  const walk = (d: string) => {
    for (const f of readdirSync(d)) {
      const p = join(d, f);
      if (statSync(p).isDirectory()) walk(p);
      else if (f.endsWith('.ts')) files.push(p);
    }
  };
  walk(SRC);
  const read = (p: string) => readFileSync(p, 'utf8');
  const rel = (p: string) => relative(SRC, p).split('\\').join('/');

  it('only pq-tls.ts builds a viem http transport', () => {
    const users = files.filter((p) => /(^|[^A-Za-z0-9_.])http\(/.test(read(p))).map(rel).sort();
    expect(users).toEqual(['pq-tls.ts']);
  });

  it('the chain, bundler and AWS modules default to pqFetch, never to the global fetch', () => {
    for (const f of ['pq-recovery/aws-credentials.ts', 'pq-recovery/kms-backend.ts', 'sbt/chain.ts']) {
      const s = read(join(SRC, f));
      expect(s, f).toContain('?? pqFetch');
      expect(s, f).not.toMatch(/\?\?\s*fetch\b/);
    }
    for (const f of ['siwe.ts', 'aa/aa-routes.ts', 'aa/register-wallet.ts', 'aa/verify-stack.ts']) {
      expect(read(join(SRC, f)), f).toContain('pqHttp(');
    }
  });
});
