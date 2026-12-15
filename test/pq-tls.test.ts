/**
 * src/pq-tls.ts: the fetch-compatible hybrid-required transport and the read-only probe
 * (src/pq-tls-probe.ts). Real local TLS servers; no network beyond 127.0.0.1.
 */
import { createServer as createHttpServer } from 'node:http';
import { type AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createPublicClient } from 'viem';

import { createPqFetch, HYBRID_PQ_GROUP, isLocalPlaintextHost, pqFetch, pqHttp, PqTlsError } from '../src/pq-tls.js';
import { endpointsFromEnv, parseTarget, probeHybridOnly, runProbe } from '../src/pq-tls-probe.js';
import { makeTestCert, negotiatedGroup, startTlsEndpoint, type TlsEndpoint } from './pq-tls-harness.js';

let pem: { cert: string; key: string };
let hybrid: TlsEndpoint;
let classical: TlsEndpoint;
let tls12: TlsEndpoint;
let echo: TlsEndpoint;

beforeAll(async () => {
  pem = makeTestCert();
  hybrid = await startTlsEndpoint(pem, { ecdhCurve: HYBRID_PQ_GROUP, minVersion: 'TLSv1.3' });
  classical = await startTlsEndpoint(pem, { ecdhCurve: 'X25519:P-256:P-384', minVersion: 'TLSv1.3' });
  tls12 = await startTlsEndpoint(pem, { maxVersion: 'TLSv1.2' });
  echo = await startTlsEndpoint(pem, { ecdhCurve: HYBRID_PQ_GROUP, minVersion: 'TLSv1.3' }, (b, path) => ({
    status: path === '/missing' ? 404 : 200,
    json: { path, body: b },
  }));
});

afterAll(async () => {
  await Promise.all([hybrid, classical, tls12, echo].map((s) => s?.close()));
});

describe('pqFetch', () => {
  it('completes only when the server offers X25519MLKEM768 on TLS 1.3', async () => {
    const f = createPqFetch({ ca: pem.cert });
    const r = await f(hybrid.url, { method: 'POST', body: JSON.stringify({ id: 7 }), headers: { 'content-type': 'application/json' } });
    expect(r.ok).toBe(true);
    expect(await r.json()).toEqual({ jsonrpc: '2.0', id: 7, result: '0x9d0c' });
    expect(hybrid.requests()).toBe(1);
    expect(await negotiatedGroup(hybrid.url, pem.cert)).toBe(HYBRID_PQ_GROUP);
    expect(await negotiatedGroup(classical.url, pem.cert)).toBe('X25519');

    await expect(f(classical.url, { method: 'POST', body: '{}' })).rejects.toBeInstanceOf(PqTlsError);
    await expect(f(tls12.url, { method: 'POST', body: '{}' })).rejects.toBeInstanceOf(PqTlsError);
    expect(classical.requests()).toBe(0);
    expect(tls12.requests()).toBe(0);
  });

  it('behaves like fetch for what the callers use: status, headers, text, bodies, Request input, abort', async () => {
    const f = createPqFetch({ ca: pem.cert });
    const miss = await f(`${echo.url}/missing`);
    expect(miss.status).toBe(404);
    expect(miss.ok).toBe(false);
    expect(miss.headers.get('content-type')).toBe('application/json');

    const form = await f(`${echo.url}/form`, { method: 'POST', body: new URLSearchParams({ a: '1', b: 'x y' }) });
    expect(((await form.json()) as { body: string }).body).toBe('a=1&b=x+y');
    const bytes = await f(`${echo.url}/bytes`, { method: 'POST', body: new TextEncoder().encode('raw') });
    expect(JSON.parse(await bytes.text())).toEqual({ path: '/bytes', body: 'raw' });
    const viaRequest = await f(new Request(`${echo.url}/req`, { method: 'POST', body: 'from-request' }));
    expect(((await viaRequest.json()) as { body: string }).body).toBe('from-request');

    await expect(f(`${echo.url}/x`, { signal: AbortSignal.abort() })).rejects.toThrow();
    // A server that accepts the request and never answers: the caller's deadline ends the call.
    const hole = await startTlsEndpoint(pem, { ecdhCurve: HYBRID_PQ_GROUP, minVersion: 'TLSv1.3' }, () => null);
    try {
      const t0 = Date.now();
      await expect(f(hole.url, { method: 'POST', body: '{}', signal: AbortSignal.timeout(300) })).rejects.toThrow();
      expect(Date.now() - t0).toBeLessThan(5_000);
    } finally {
      await hole.close();
    }
  });

  it('plain http: a loopback or private address passes through, any other host is refused before a socket opens', async () => {
    const local = createHttpServer((_q, res) => res.end('local-ok'));
    await new Promise<void>((r) => local.listen(0, '127.0.0.1', r));
    try {
      const r = await pqFetch(`http://127.0.0.1:${(local.address() as AddressInfo).port}/`);
      expect(await r.text()).toBe('local-ok');
    } finally {
      await new Promise<void>((r) => local.close(() => r()));
    }
    let called = 0;
    const f = createPqFetch({ plaintextFetch: (async () => { called += 1; return new Response('x'); }) as typeof fetch });
    await expect(f('http://rpc.citrate.ai/')).rejects.toBeInstanceOf(PqTlsError);
    await expect(f('http://sts.us-east-1.amazonaws.com/')).rejects.toBeInstanceOf(PqTlsError);
    await expect(f('ftp://127.0.0.1/')).rejects.toBeInstanceOf(PqTlsError);
    expect(called).toBe(0);
    await f('http://169.254.169.254/latest/api/token');
    expect(called).toBe(1);

    for (const h of ['localhost', '127.0.0.1', '10.1.2.3', '172.16.0.9', '192.168.1.1', '169.254.170.2', '[::1]', '[fd00:ec2::23]']) {
      expect(isLocalPlaintextHost(h), h).toBe(true);
    }
    for (const h of ['rpc.citrate.ai', '8.8.8.8', '172.32.0.1', '169.253.1.1', '[2001:db8::1]', 'localhost.example.com']) {
      expect(isLocalPlaintextHost(h), h).toBe(false);
    }
  });

  it('pqHttp is a viem transport over the same policy', async () => {
    const f = createPqFetch({ ca: pem.cert });
    expect(await createPublicClient({ transport: pqHttp(hybrid.url, { fetchFn: f }) }).getChainId()).toBe(40204);
    const before = classical.requests();
    await expect(createPublicClient({ transport: pqHttp(classical.url, { fetchFn: f, timeoutMs: 5_000 }) }).getChainId()).rejects.toThrow();
    expect(classical.requests()).toBe(before);
  });
});

describe('pq-tls-probe', () => {
  it('reports PASS only for an endpoint that negotiates the hybrid group when it is the only one offered', async () => {
    const port = (u: string) => Number(new URL(u).port);
    // The per-run test certificate is trusted by name; certificate checks stay on.
    const ok = await probeHybridOnly('localhost', port(hybrid.url), 5_000, { ca: pem.cert });
    expect(ok).toMatchObject({ ok: true, group: HYBRID_PQ_GROUP, protocol: 'TLSv1.3' });
    const no = await probeHybridOnly('localhost', port(classical.url), 5_000, { ca: pem.cert });
    expect(no.ok).toBe(false);
    expect((await probeHybridOnly('localhost', port(tls12.url), 5_000, { ca: pem.cert })).ok).toBe(false);
  });

  it('names the endpoints the service would call from the environment (hosts only)', () => {
    expect(
      endpointsFromEnv({
        AWS_REGION: 'us-east-1',
        CITRATE_RPC_URL: 'https://rpc.citrate.ai',
        CITRATE_PQ_ACCOUNT_RPC_URL: 'https://rpc.citrate.ai/',
        SBT_MINT_BUNDLER_URL: 'https://bundler.citrate.ai',
        PQ_RECOVERY_RPC_URL: 'http://127.0.0.1:8545',
      }),
    ).toEqual([
      { host: 'sts.us-east-1.amazonaws.com', port: 443 },
      { host: 'kms.us-east-1.amazonaws.com', port: 443 },
      { host: 'rpc.citrate.ai', port: 443 },
      { host: 'bundler.citrate.ai', port: 443 },
    ]);
    expect(endpointsFromEnv({})).toEqual([]);
    // Compose passes an unset name as the empty string: the fallback region still applies.
    expect(endpointsFromEnv({ PQ_RECOVERY_KMS_REGION: '', AWS_REGION: 'us-east-2' })).toEqual([
      { host: 'sts.us-east-2.amazonaws.com', port: 443 },
      { host: 'kms.us-east-2.amazonaws.com', port: 443 },
    ]);
    expect(parseTarget('kms.us-east-1.amazonaws.com')).toEqual({ host: 'kms.us-east-1.amazonaws.com', port: 443 });
    expect(parseTarget('localhost:8443')).toEqual({ host: 'localhost', port: 8443 });
    expect(parseTarget('https://x/')).toBeUndefined();
  });

  it('exits 0 only when every endpoint passes, 1 when one is refused, 2 on nothing to probe', async () => {
    const port = (u: string) => String(new URL(u).port);
    const lines: string[] = [];
    const probe = (h: string, p: number) => probeHybridOnly(h, p, 5_000, { ca: pem.cert });
    expect(await runProbe([`localhost:${port(hybrid.url)}`], {}, (l) => lines.push(l), probe)).toBe(0);
    expect(await runProbe([`localhost:${port(hybrid.url)}`, `localhost:${port(classical.url)}`], {}, (l) => lines.push(l), probe)).toBe(1);
    expect(await runProbe([], {}, (l) => lines.push(l), probe)).toBe(2);
    expect(await runProbe(['not a host'], {}, (l) => lines.push(l), probe)).toBe(2);
    expect(lines.some((l) => l.startsWith('PASS    localhost:'))).toBe(true);
    expect(lines.some((l) => l.startsWith('REFUSED localhost:'))).toBe(true);
    expect(lines.filter((l) => l.startsWith('RESULT: FAIL')).length).toBe(1);
  });
});
