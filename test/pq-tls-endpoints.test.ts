/**
 * The hybrid-required transport and its deploy probe agree on every configured endpoint:
 * what the transport would refuse, the probe reports as refused and the start-up check
 * refuses by name; no call can stay pending for ever; no chain or bundler hop in src/ or in
 * the treasury signer falls back to the platform default transport.
 *
 * Red first: at the parent commit the probe answers PASS for a setting the transport
 * refuses, there is no start-up check, a call with no signal has no bound, and the
 * creation-proof wrapper and the treasury signer use the default transport.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import * as pqTls from '../src/pq-tls.js';
import * as probeMod from '../src/pq-tls-probe.js';
import { makeTestCert, startTlsEndpoint, type TlsEndpoint } from './pq-tls-harness.js';

const { createPqFetch, HYBRID_PQ_GROUP, PqTlsError, pqHttp } = pqTls;
const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SRC = join(ROOT, 'src');

/** Members added by this change, read loosely so the file loads (and fails by assertion) before them. */
const tlsApi = pqTls as unknown as {
  assertPqEndpointSettings?: (env: Record<string, string | undefined>) => void;
  checkPqEndpointUrl?: (url: string, what: string) => string;
  DEFAULT_DEADLINE_MS?: number;
};
const probeApi = probeMod as unknown as {
  planFromEnv?: (env: Record<string, string | undefined>) => {
    targets: { host: string; port: number }[];
    plain: { setting: string; host: string }[];
    refused: { setting: string; reason: string }[];
  };
};

let pem: { cert: string; key: string };
let hybrid: TlsEndpoint;
let classical: TlsEndpoint;
let silent: TlsEndpoint;

beforeAll(async () => {
  pem = makeTestCert();
  hybrid = await startTlsEndpoint(pem, { ecdhCurve: HYBRID_PQ_GROUP, minVersion: 'TLSv1.3' });
  classical = await startTlsEndpoint(pem, { ecdhCurve: 'X25519:P-256:P-384', minVersion: 'TLSv1.3' });
  silent = await startTlsEndpoint(pem, { ecdhCurve: HYBRID_PQ_GROUP, minVersion: 'TLSv1.3' }, () => null);
});

afterAll(async () => {
  await Promise.all([hybrid.close(), classical.close(), silent.close()]);
});

const okProbe = async (host: string, port: number) => ({ host, port, ok: true, group: HYBRID_PQ_GROUP, protocol: 'TLSv1.3' });

describe('the probe reports every configured endpoint the way the transport will treat it', () => {
  const env = {
    AWS_REGION: 'us-east-1',
    CITRATE_RPC_URL: 'https://rpc.citrate.ai',
    SBT_MINT_BUNDLER_URL: 'http://bundler.internal:4337',
    SBT_MINT_SPONSOR_URL: 'http://100.64.1.2:8080',
    PQ_RECOVERY_RPC_URL: 'http://127.0.0.1:8545',
    CITRATE_AA_RPC_URL: 'ftp://rpc.citrate.ai',
    CITRATE_PQ_ACCOUNT_RPC_URL: 'not a url',
  };

  it('a plain-http URL to a non-local host, another scheme and a non-URL are REFUSED by setting name; exit 1', async () => {
    const lines: string[] = [];
    const code = await probeMod.runProbe([], env, (l) => lines.push(l), okProbe);
    expect(code).toBe(1);
    const refused = lines.filter((l) => l.startsWith('REFUSED'));
    for (const name of ['SBT_MINT_BUNDLER_URL', 'SBT_MINT_SPONSOR_URL', 'CITRATE_AA_RPC_URL', 'CITRATE_PQ_ACCOUNT_RPC_URL']) {
      expect(refused.some((l) => l.includes(name)), name).toBe(true);
    }
    expect(lines.some((l) => l.startsWith('PLAIN') && l.includes('PQ_RECOVERY_RPC_URL') && l.includes('127.0.0.1'))).toBe(true);
    expect(lines.at(-1)).toMatch(/^RESULT: FAIL \(4 of 8 /);
  });

  it('what the probe refuses is exactly what the transport refuses', async () => {
    const plan = probeApi.planFromEnv?.(env);
    expect(plan?.refused.map((r) => r.setting).sort()).toEqual(
      ['CITRATE_AA_RPC_URL', 'CITRATE_PQ_ACCOUNT_RPC_URL', 'SBT_MINT_BUNDLER_URL', 'SBT_MINT_SPONSOR_URL'].sort(),
    );
    const f = createPqFetch({ ca: pem.cert });
    await expect(f(env.SBT_MINT_BUNDLER_URL, { method: 'POST', body: '{}' })).rejects.toBeInstanceOf(PqTlsError);
    await expect(f(env.SBT_MINT_SPONSOR_URL, { method: 'POST', body: '{}' })).rejects.toBeInstanceOf(PqTlsError);
    await expect(f(env.CITRATE_AA_RPC_URL)).rejects.toBeInstanceOf(PqTlsError);
  });

  it('only https and local plain http: exit 0, and a refused handshake is still exit 1', async () => {
    const good = { CITRATE_RPC_URL: 'https://rpc.citrate.ai', PQ_RECOVERY_RPC_URL: 'http://127.0.0.1:8545' };
    const lines: string[] = [];
    expect(await probeMod.runProbe([], good, (l) => lines.push(l), okProbe)).toBe(0);
    expect(lines.at(-1)).toMatch(/^RESULT: PASS \(2 of 2 /);
    const noProbe = async (host: string, port: number) => ({ host, port, ok: false, error: 'ERR_SSL' });
    expect(await probeMod.runProbe([], good, () => undefined, noProbe)).toBe(1);
  });

  it('a plain-http-only environment is checked, not reported as nothing to do', async () => {
    const lines: string[] = [];
    expect(await probeMod.runProbe([], { SBT_MINT_BUNDLER_URL: 'http://bundler.internal:4337' }, (l) => lines.push(l), okProbe)).toBe(1);
    expect(lines.some((l) => l.startsWith('REFUSED') && l.includes('SBT_MINT_BUNDLER_URL'))).toBe(true);
  });

  it('no output line carries a path, a query or a credential of a setting', async () => {
    const lines: string[] = [];
    await probeMod.runProbe(
      [],
      { CITRATE_RPC_URL: 'http://user:hunter2@node.internal:8545/secret-path?key=abc', SBT_MINT_SPONSOR_URL: 'https://u:pw@sponsor.example/p?k=v' },
      (l) => lines.push(l),
      okProbe,
    );
    const all = lines.join('\n');
    for (const leak of ['hunter2', 'secret-path', 'key=abc', 'pw@', 'k=v']) expect(all).not.toContain(leak);
  });
});

describe('start-up: a setting the transport would refuse stops the boot, by name', () => {
  it('refuses plain http to a compose name or a 100.64/10 address; accepts https and local plain http', () => {
    const check = tlsApi.assertPqEndpointSettings;
    expect(typeof check).toBe('function');
    expect(() => check!({ CITRATE_RPC_URL: 'http://node:8545' })).toThrow(/CITRATE_RPC_URL.*plain http/);
    expect(() => check!({ CITRATE_PQ_ACCOUNT_RPC_URL: 'http://100.64.1.2:8545' })).toThrow(/CITRATE_PQ_ACCOUNT_RPC_URL/);
    expect(() => check!({ SBT_MINT_BUNDLER_URL: 'http://bundler.internal:4337', SBT_MINT_SPONSOR_URL: 'ws://x' })).toThrow(
      /SBT_MINT_BUNDLER_URL.*SBT_MINT_SPONSOR_URL/,
    );
    expect(() => check!({ PQ_RECOVERY_RPC_URL: 'nonsense' })).toThrow(/PQ_RECOVERY_RPC_URL is not a URL/);
    expect(() =>
      check!({
        CITRATE_RPC_URL: 'https://rpc.citrate.ai',
        PQ_RECOVERY_RPC_URL: 'http://127.0.0.1:8545',
        CITRATE_AA_RPC_URL: '',
        SBT_MINT_BUNDLER_URL: 'http://10.0.0.5:4337',
      }),
    ).not.toThrow();
  });

  it('main() runs the check, and a chain client is refused when it is built, not at the first call', () => {
    expect(readFileSync(join(SRC, 'server.ts'), 'utf8')).toMatch(/assertPqEndpointSettings\(process\.env\)/);
    expect(() => pqHttp('http://node:8545')).toThrow(PqTlsError);
    expect(() => pqHttp('http://127.0.0.1:8545')).not.toThrow();
    expect(() => pqHttp('https://rpc.citrate.ai')).not.toThrow();
  });
});

describe('no call stays pending for ever', () => {
  const outcome = async (p: Promise<unknown>, withinMs: number): Promise<string> => {
    let t: NodeJS.Timeout | undefined;
    const late = new Promise<string>((r) => {
      t = setTimeout(() => r('never settled'), withinMs);
    });
    const out = await Promise.race([p.then(() => 'resolved', (e: unknown) => `rejected ${(e as Error).name}: ${(e as Error).message}`), late]);
    if (t) clearTimeout(t);
    return out;
  };

  it('with no signal, a silent endpoint is given up at the default bound (30 s by default)', async () => {
    expect(tlsApi.DEFAULT_DEADLINE_MS).toBe(30_000);
    const f = createPqFetch({ ca: pem.cert, deadlineMs: 400 } as Parameters<typeof createPqFetch>[0]);
    const out = await outcome(f(silent.url, { method: 'POST', body: '{}' }), 2_500);
    expect(out).toMatch(/^rejected PqTlsError: .*timed out/);
  });

  it("a caller's shorter signal still ends the call first", async () => {
    const f = createPqFetch({ ca: pem.cert, deadlineMs: 5_000 } as Parameters<typeof createPqFetch>[0]);
    const out = await outcome(f(silent.url, { method: 'POST', body: '{}', signal: AbortSignal.timeout(300) }), 2_500);
    expect(out).toMatch(/^rejected /);
    expect(out).not.toMatch(/timed out after 5000/);
  });
});

describe('tripwires: no chain, bundler or sponsor hop falls back to the default transport', () => {
  const walk = (d: string, ext: RegExp, out: string[] = []): string[] => {
    for (const f of readdirSync(d)) {
      if (f === 'node_modules') continue;
      const p = join(d, f);
      if (statSync(p).isDirectory()) walk(p, ext, out);
      else if (ext.test(f)) out.push(p);
    }
    return out;
  };
  const read = (p: string) => readFileSync(p, 'utf8');

  it('the modules that reach the chain, the bundler or the sponsor never default to the global fetch', () => {
    const dirs = ['sbt', 'faucet', 'attestor', 'pq-account', 'pq-recovery', 'aa'];
    const files = [...dirs.flatMap((d) => walk(join(SRC, d), /\.ts$/)), join(SRC, 'siwe.ts')];
    expect(files.length).toBeGreaterThan(20);
    const bad = files
      .filter((p) => /\?\?\s*fetch\b/.test(read(p)) || /=\s*fetch\s*[,)]/.test(read(p)))
      .map((p) => relative(SRC, p).split('\\').join('/'));
    expect(bad).toEqual([]);
  });

  it('the creation-proof wrapper sends through the hybrid-required transport by default', async () => {
    const { withCreationProof } = await import('../src/sbt/sponsored-op.js');
    const f = withCreationProof('0x01');
    // The process-wide transport does not trust the test certificate, so nothing is served either
    // way; what differs is who refuses: the transport (PqTlsError) or the platform fetch (TypeError).
    await expect(f(classical.url, { method: 'POST', body: '{}', signal: AbortSignal.timeout(3_000) })).rejects.toBeInstanceOf(PqTlsError);
    await expect(f('http://bundler.internal:4337', { method: 'POST', body: '{}' })).rejects.toBeInstanceOf(PqTlsError);
    expect(classical.requests()).toBe(0);
  });

  it('services/ builds a viem http transport only with the hybrid-required fetch, on Node 24', () => {
    const svc = join(ROOT, 'services');
    const files = walk(svc, /\.(mjs|js|ts)$/);
    expect(files.map((p) => relative(svc, p).split('\\').join('/'))).toContain('treasury-signer/server.mjs');
    for (const p of files) {
      const s = read(p);
      const all = s.match(/(^|[^A-Za-z0-9_.])http\(/g)?.length ?? 0;
      const pinned = s.match(/(^|[^A-Za-z0-9_.])http\([^()]*,\s*\{\s*fetchFn:\s*pqFetch\s*\}\)/g)?.length ?? 0;
      expect(pinned, p).toBe(all);
    }
    const signer = read(join(svc, 'treasury-signer', 'server.mjs'));
    expect(signer).toMatch(/checkPqEndpointUrl\(need\("CITRATE_RPC_URL"\), "CITRATE_RPC_URL"\)/);
    expect(read(join(svc, 'treasury-signer', 'Dockerfile'))).toMatch(/^FROM node:24-alpine/m);
    expect(read(join(svc, 'treasury-signer', 'Dockerfile'))).toMatch(/COPY server\.mjs pq-tls\.mjs/);
  });
});

describe("the treasury signer's transport (pq-tls.mjs) holds the same rule", () => {
  type SignerTls = {
    createPqFetch: (o?: { ca?: string; deadlineMs?: number }) => typeof fetch;
    checkPqEndpointUrl: (url: string, what: string) => string;
    isLocalPlaintextHost: (h: string) => boolean;
    DEFAULT_DEADLINE_MS: number;
    HYBRID_PQ_GROUP: string;
  };
  const load = async (): Promise<SignerTls> =>
    (await import(pathToFileURL(join(ROOT, 'services', 'treasury-signer', 'pq-tls.mjs')).href)) as SignerTls;

  it('answers over the hybrid group, refuses a classical-only endpoint with no request served', async () => {
    const m = await load();
    const f = m.createPqFetch({ ca: pem.cert });
    const before = classical.requests();
    const r = await f(hybrid.url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"id":7}' });
    expect(((await r.json()) as { result: string }).result).toBe('0x9d0c');
    await expect(f(classical.url, { method: 'POST', body: '{}' })).rejects.toMatchObject({ name: 'PqTlsError' });
    expect(classical.requests()).toBe(before);
  });

  it('refuses plain http to a non-local host, bounds a silent endpoint, and agrees with src/pq-tls.ts host by host', async () => {
    const m = await load();
    const f = m.createPqFetch({ ca: pem.cert, deadlineMs: 400 });
    await expect(f('http://node.internal:8545', { method: 'POST', body: '{}' })).rejects.toMatchObject({ name: 'PqTlsError' });
    await expect(f(silent.url, { method: 'POST', body: '{}' })).rejects.toThrow(/timed out/);
    expect(m.DEFAULT_DEADLINE_MS).toBe(tlsApi.DEFAULT_DEADLINE_MS);
    expect(m.HYBRID_PQ_GROUP).toBe(HYBRID_PQ_GROUP);
    for (const h of ['localhost', '127.0.0.1', '10.1.2.3', '172.16.0.1', '172.32.0.1', '192.168.1.1', '169.254.169.254', '100.64.1.2', '8.8.8.8', 'node', 'rpc.citrate.ai', '[::1]', 'fd00::1', 'fe80::1', '2001:db8::1']) {
      expect(m.isLocalPlaintextHost(h), h).toBe(pqTls.isLocalPlaintextHost(h));
    }
    for (const u of ['https://rpc.citrate.ai', 'http://127.0.0.1:8545', 'http://node:8545', 'http://100.64.1.2:8545', 'ws://x', 'nope']) {
      const a = (() => { try { m.checkPqEndpointUrl(u, 'X'); return 'ok'; } catch (e) { return (e as Error).message; } })();
      const b = (() => { try { tlsApi.checkPqEndpointUrl!(u, 'X'); return 'ok'; } catch (e) { return (e as Error).message; } })();
      expect(a, u).toBe(b);
    }
  });
});

describe('review follow-up: a caller who asks for longer is given it; the scheme is judged as parsed', () => {
  const read = (...parts: string[]) => readFileSync(join(ROOT, ...parts), 'utf8');

  it("the chain client's whole-call bound is never shorter than the caller's timeout", () => {
    const d = (pqTls as unknown as { pqHttpDeadlineMs: (t?: number, base?: number) => number }).pqHttpDeadlineMs;
    expect(d(undefined)).toBe(pqTls.DEFAULT_DEADLINE_MS);
    expect(d(5_000)).toBe(pqTls.DEFAULT_DEADLINE_MS);
    expect(d(pqTls.DEFAULT_DEADLINE_MS)).toBe(pqTls.DEFAULT_DEADLINE_MS);
    expect(d(60_000)).toBe(60_000);
    expect(d(Number.NaN)).toBe(pqTls.DEFAULT_DEADLINE_MS);
    expect(d(-1)).toBe(pqTls.DEFAULT_DEADLINE_MS);
    // The attestor's boot client asks for 60 s and builds its client through pqHttp.
    expect(read('src', 'attestor', 'stark-routes.ts')).toContain('export const BOOT_RPC_TIMEOUT_MS = 60_000;');
  });

  it('a chain client built with a longer timeout is not cut off at the shorter default bound', async () => {
    // A 400 ms default bound and an endpoint that answers after 900 ms.
    const { createServer } = await import('node:https');
    const srv = createServer({ cert: pem.cert, key: pem.key, ecdhCurve: 'X25519MLKEM768', minVersion: 'TLSv1.3' }, (req, res) => {
      req.resume();
      req.on('end', () =>
        setTimeout(() => {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end('{"jsonrpc":"2.0","id":1,"result":"0x9d0c"}');
        }, 900),
      );
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    const url = `https://localhost:${(srv.address() as { port: number }).port}`;
    type Opts = { timeoutMs?: number; ca?: string; baseDeadlineMs?: number };
    const pqHttp = pqTls.pqHttp as unknown as (u: string, o: Opts) => ReturnType<typeof pqTls.pqHttp>;
    const call = (o: Opts) =>
      pqHttp(url, o)({ retryCount: 0 }).request({ method: 'eth_chainId' }) as Promise<unknown>;
    try {
      // The caller asked for 3 s: the answer at 900 ms arrives.
      await expect(call({ timeoutMs: 3_000, ca: pem.cert, baseDeadlineMs: 400 })).resolves.toBe('0x9d0c');
      // No longer timeout asked for: the default bound still ends the call.
      await expect(call({ ca: pem.cert, baseDeadlineMs: 400 })).rejects.toThrow();
    } finally {
      srv.closeAllConnections?.();
      await new Promise<void>((r) => srv.close(() => r()));
    }
  });

  it('the signer picks the transport for its status hop from the parsed scheme, whatever its case', async () => {
    const mod = (await import(pathToFileURL(join(ROOT, 'services', 'treasury-signer', 'pq-tls.mjs')).href)) as {
      pqFetch: typeof fetch;
      fetchFor: (url: string) => typeof fetch;
    };
    for (const u of ['https://id.example', 'HTTPS://id.example', 'Https://id.example/base', ' https://id.example']) {
      expect(mod.fetchFor(u), u).toBe(mod.pqFetch);
    }
    for (const u of ['http://127.0.0.1:8080', 'HTTP://identity:8080', 'http://identity:8080/x']) {
      expect(mod.fetchFor(u), u).toBe(globalThis.fetch);
    }
    expect(() => mod.fetchFor('not a url')).toThrow();
    expect(() => mod.fetchFor('ftp://id.example')).toThrow();
    // An upper-case scheme to a classical-only endpoint is refused, and nothing is served.
    const before = classical.requests();
    const upper = classical.url.replace(/^https:/, 'HTTPS:');
    await expect(mod.fetchFor(upper)(upper, { signal: AbortSignal.timeout(3_000) })).rejects.toMatchObject({ name: 'PqTlsError' });
    expect(classical.requests()).toBe(before);
    const signer = read('services', 'treasury-signer', 'server.mjs');
    expect(signer).toContain('const statusFetch = fetchFor(KYC_STATUS.base);');
    expect(signer).not.toMatch(/startsWith\("https:?"\)/);
  });

  it('pq-tls.mjs names the test file that holds it to src/pq-tls.ts', () => {
    const named = /test\/[a-z0-9-]+\.test\.ts/.exec(read('services', 'treasury-signer', 'pq-tls.mjs'))?.[0];
    expect(named).toBe('test/pq-tls-endpoints.test.ts');
  });
});
