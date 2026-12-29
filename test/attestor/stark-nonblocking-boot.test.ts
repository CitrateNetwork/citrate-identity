// The STARK attestor boot must never hold the server (identity live 2026-12-13: #101 awaited a
// 131-page registry history read before listen; the container went unhealthy and OIDC answered
// 503 for minutes). The server listens and serves OIDC while the boot is slow or hangs; only the
// attestor's own routes answer 503 until it is up, and the boot is capped.
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { STARK_COMMITMENT_PATH, mountStarkMembershipFromEnv, type StarkBoot, type StarkBootContext } from '../../src/attestor/stark-routes.js';
import { StarkAttestorMonitor } from '../../src/attestor/stark-health.js';
import { createProvider } from '../../src/server.js';
import { fakeProvider, serve } from '../pq-recovery/http-harness.js';

const STARK_ENV: Record<string, string> = {
  CITRATE_MEMBERSHIP_ATTESTOR: 'stark',
  ATTESTOR_REGISTRY_FROM_BLOCK: '0',
  CITRATE_SBT_ADDRESS: '0xb35848ea81b1070849641d382b6052b486c7ad3c',
  CITRATE_ENTRY_POINT: '0x0000000071727De22E5E9d8BAf0edAc6f37da032',
  SBT_ATTESTOR_ACCOUNT: '0xc0969503a43d6369eab40c955ced6c5dd737834f',
  SBT_ATTESTOR_FACTORY_DATA: '0x1234',
  SBT_ATTESTOR_MLDSA_SEED_FILE: '/etc/citrate-sbt-attestor/mldsa.seed',
  SBT_ATTESTOR_SECP_KEY_FILE: '/etc/citrate-sbt-attestor/secp.key',
  SBT_MINT_BUNDLER_URL: 'https://bundler.citrate.ai/rpc',
  SBT_MINT_SPONSOR_URL: 'https://bundler.citrate.ai/paymaster',
  SBT_MINT_PAYMASTER: '0x9a70000000000000000000000000000000000001',
};
const quiet = { log: () => undefined, error: () => undefined };
const post = (url: string) =>
  fetch(`${url}${STARK_COMMITMENT_PATH}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });

describe('identity server with a hanging STARK attestor boot', () => {
  let server: Server;
  let baseUrl: string;
  let bootCalls = 0;
  const saved: Record<string, string | undefined> = {};

  beforeAll(async () => {
    for (const [k, v] of Object.entries(STARK_ENV)) {
      saved[k] = process.env[k];
      process.env[k] = v;
    }
    const probe = createServer();
    await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
    const { port } = probe.address() as AddressInfo;
    probe.close();
    baseUrl = `http://127.0.0.1:${port}`;
    // The registry history read never returns (a stuck RPC, or 131 pages at 10 s each).
    const hang: StarkBoot = () => {
      bootCalls++;
      return new Promise(() => undefined);
    };
    const provider = await createProvider(baseUrl, { googleEnabled: false, starkBoot: hang });
    server = createServer(provider.callback());
    await new Promise<void>((r) => server.listen(port, '127.0.0.1', r));
  }, 30_000);

  afterAll(async () => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await new Promise<void>((r) => server.close(() => r()));
  });

  it('serves OIDC discovery and JWKS while the attestor boot is still running', async () => {
    expect(bootCalls).toBe(1);
    const disc = await fetch(`${baseUrl}/.well-known/openid-configuration`);
    expect(disc.status).toBe(200);
    expect(((await disc.json()) as { issuer: string }).issuer).toBe(baseUrl);
    const jwks = await fetch(`${baseUrl}/jwks`);
    expect(jwks.status).toBe(200);
  });

  it('answers 503 stark_attestor_starting on the attestor route only', async () => {
    const r = await post(baseUrl);
    expect(r.status).toBe(503);
    expect(await r.json()).toEqual({ error: 'stark_attestor_starting' });
  });
});

describe('background boot: cap, outcome and routes', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('a boot past STARK_ATTESTOR_SYNC_MAX_SEC is aborted, reported disabled, and the route says unconfigured', async () => {
    vi.useFakeTimers();
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    const monitor = new StarkAttestorMonitor(async () => undefined);
    let ctx: StarkBootContext | undefined;
    const errors: string[] = [];
    const { state, ready } = await mountStarkMembershipFromEnv(provider as never, { ...STARK_ENV, STARK_ATTESTOR_SYNC_MAX_SEC: '60' }, {
      monitor,
      boot: (_m, _env, c) => {
        ctx = c;
        return new Promise(() => undefined);
      },
      log: { log: () => undefined, error: (s: string) => errors.push(s) },
    });
    expect(state.starting).toBe(true);
    expect(monitor.snapshot()).toMatchObject({ state: 'degraded', reason: 'starting' });
    await vi.advanceTimersByTimeAsync(59_000);
    expect(state.starting).toBe(true);
    expect(ctx?.signal.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(2_000);
    expect(await ready).toBeUndefined();
    expect(ctx?.signal.aborted).toBe(true);
    expect(state).toEqual({ starting: false, enabled: true });
    expect(monitor.snapshot()).toMatchObject({ state: 'disabled', reason: 'boot_refused' });
    expect(errors).toEqual(['[stark-attestor] disabled: boot exceeded STARK_ATTESTOR_SYNC_MAX_SEC (60 s)']);
    vi.useRealTimers();
    const http = await serve(provider);
    try {
      const r = await post(http.url);
      expect(r.status).toBe(503);
      expect(await r.json()).toEqual({ error: 'stark_attestor_unconfigured' });
    } finally {
      await http.close();
    }
  });

  it('a boot that finishes hands the service to the routes and logs history progress', async () => {
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    const lines: string[] = [];
    const svc = { status: async () => null };
    const { state, ready } = await mountStarkMembershipFromEnv(provider as never, STARK_ENV, {
      monitor: new StarkAttestorMonitor(async () => undefined),
      boot: async (_m, _env, c) => {
        c.onHistoryProgress(999n, 129_866n);
        c.onHistoryProgress(129_866n, 129_866n);
        return svc as never;
      },
      log: { log: (s: string) => lines.push(s), error: (s: string) => lines.push(s) },
    });
    expect(await ready).toBe(svc);
    expect(state).toEqual({ starting: false, enabled: true, service: svc });
    expect(lines.some((l) => l.startsWith('[stark-attestor] registry history: block 999 of 129866'))).toBe(true);
    expect(lines.some((l) => l.startsWith('[stark-attestor] registry history: block 129866 of 129866'))).toBe(true);
    expect(lines.at(-1)).toMatch(/^\[stark-attestor\] up after \d+ s$/);
  });

  it('a boot that throws disables the attestor and never rejects', async () => {
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    const monitor = new StarkAttestorMonitor(async () => undefined);
    const { state, ready } = await mountStarkMembershipFromEnv(provider as never, STARK_ENV, {
      monitor,
      boot: async () => {
        throw new Error('Request exceeds defined limit.');
      },
      log: quiet,
    });
    expect(await ready).toBeUndefined();
    expect(state).toEqual({ starting: false, enabled: true });
    expect(monitor.snapshot()).toMatchObject({ state: 'disabled', reason: 'boot_refused' });
  });

  it('off (no CITRATE_MEMBERSHIP_ATTESTOR) never boots and the route says unconfigured', async () => {
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    let booted = false;
    const { state, ready } = await mountStarkMembershipFromEnv(provider as never, {}, {
      monitor: new StarkAttestorMonitor(async () => undefined),
      boot: async () => {
        booted = true;
        return {} as never;
      },
      log: quiet,
    });
    expect(await ready).toBeUndefined();
    expect(booted).toBe(false);
    expect(state).toEqual({ starting: false });
  });

  it('retries with backoff after a transient boot_refused and recovers when boot succeeds (#138)', async () => {
    vi.useFakeTimers();
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    const monitor = new StarkAttestorMonitor(async () => undefined);
    const svc = { status: async () => null };
    let attempts = 0;
    const { state, ready } = await mountStarkMembershipFromEnv(provider as never, STARK_ENV, {
      monitor,
      bootRetryBaseMs: 1_000,
      bootRetryMaxMs: 4_000,
      boot: async () => {
        attempts++;
        if (attempts < 3) throw new Error('504 Gateway Timeout');
        return svc as never;
      },
      log: quiet,
    });
    expect(await ready).toBeUndefined();
    expect(attempts).toBe(1);
    expect(state.service).toBeUndefined();
    expect(monitor.snapshot()).toMatchObject({ state: 'disabled', reason: 'boot_refused' });

    // First retry after 1 s still fails; schedules 2 s backoff.
    await vi.advanceTimersByTimeAsync(1_000);
    expect(attempts).toBe(2);
    expect(state.service).toBeUndefined();

    // Second retry after 2 s succeeds and mounts the service.
    await vi.advanceTimersByTimeAsync(2_000);
    expect(attempts).toBe(3);
    expect(state.service).toBe(svc);
    expect(state.starting).toBe(false);
  });

  it('does not auto-retry when boot fails with AttestorHalted (#138)', async () => {
    vi.useFakeTimers();
    const { AttestorHalted } = await import('../../src/attestor/attestor-client.js');
    const provider = fakeProvider('http://127.0.0.1', () => undefined);
    const monitor = new StarkAttestorMonitor(async () => undefined);
    let attempts = 0;
    const { state, ready } = await mountStarkMembershipFromEnv(provider as never, STARK_ENV, {
      monitor,
      bootRetryBaseMs: 500,
      boot: async () => {
        attempts++;
        throw new AttestorHalted('diverged', 'root mismatch');
      },
      log: quiet,
    });
    expect(await ready).toBeUndefined();
    expect(attempts).toBe(1);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(attempts).toBe(1);
    expect(state.service).toBeUndefined();
    expect(monitor.snapshot()).toMatchObject({ state: 'disabled', reason: 'halted_at_boot: diverged' });
  });
});
