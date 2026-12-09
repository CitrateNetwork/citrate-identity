/**
 * HTTP surface of the PQ recovery service (routes.ts), served on a real node:http
 * server through the test harness: status codes, fail-closed 503, session and
 * same-origin checks, the session-bound CSRF token, refusal mapping with
 * retry-after, the step-up round trip, and the boot-time env rules.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { hexToBytes, type Hex } from 'viem';

import { accountActionToken } from '../../src/account-csrf.js';
import { InMemoryWebAuthnCredentialStore } from '../../src/auth/stores.js';
import { buildRegistrationOptions, verifyRegistration, type RelyingPartyConfig } from '../../src/auth/webauthn.js';
import { encodeConfigV2, localConfigHash, localRecoveryDigest } from '../../src/pq-recovery/config-v2.js';
import { mountPqRecoveryRoutes, parsePqRecoveryEnv } from '../../src/pq-recovery/routes.js';
import { KYC_TIER_RECOVERY, PqRecoveryService } from '../../src/pq-recovery/service.js';
import { PasskeyStepUp } from '../../src/pq-recovery/step-up.js';
import { PgPqRecoveryStore, PQ_RECOVERY_TABLES } from '../../src/pq-recovery/store-pg.js';
import { testPg, type TestPg } from '../helpers/pg.js';
import { SoftAuthenticator } from '../helpers/soft-authenticator.js';
import { CapturingNotifier, FakePqAccount, TestHybridBackend, h, hybridConfig } from './doubles.js';
import { fakeProvider, serve } from './http-harness.js';

const ISSUER = 'https://auth.test';
const RP: RelyingPartyConfig = { rpId: 'auth.test', rpName: 'Citrate', expectedOrigin: ISSUER };
const ACCOUNT = '0x2222222222222222222222222222222222222222';

let pg: TestPg;
let srv: { url: string; close(): Promise<void> };
let chain: FakePqAccount;
let backend: TestHybridBackend;
let authn: SoftAuthenticator;

async function start(opts: { service?: boolean } = {}) {
  pg = testPg();
  await pg.reset([...PQ_RECOVERY_TABLES]);
  const store = new PgPqRecoveryStore(pg.pool);
  await store.ensureSchema();
  chain = new FakePqAccount();
  backend = new TestHybridBackend();
  authn = new SoftAuthenticator();
  const creds = new InMemoryWebAuthnCredentialStore();
  const reg = await buildRegistrationOptions({ rp: RP, userId: 'user-1', userName: 'u1' });
  const v = await verifyRegistration({ rp: RP, expectedChallenge: reg.challenge, response: authn.create(reg, ISSUER) });
  await creds.insertCredential({ userId: 'user-1', credentialId: v.credentialId, publicKeyCose: v.publicKeyCose, signCount: v.signCount });
  const service = new PqRecoveryService({
    store,
    reader: chain,
    backend,
    kyc: async () => ({
      tier: KYC_TIER_RECOVERY,
      record: { name: true, address: true, government_id: true, liveness: true, vendorRefHash: h('v') },
    }),
    stepUp: new PasskeyStepUp({ rp: RP, credentials: () => creds, store }),
    ownerContacts: async () => ['owner@example.com'],
    notifier: new CapturingNotifier(),
    chainId: 40204,
    minKycLevel: KYC_TIER_RECOVERY,
  });
  const provider = fakeProvider(ISSUER, (req) => {
    const sub = req.headers['x-test-sub'];
    return typeof sub === 'string' ? { jti: `jti-${sub}`, accountId: sub } : undefined;
  });
  mountPqRecoveryRoutes(provider as never, opts.service === false ? {} : { service });
  srv = await serve(provider);
}

function post(path: string, body: Record<string, unknown>, opts: { sub?: string; csrf?: string | null; origin?: string } = {}) {
  const sub = opts.sub ?? 'user-1';
  const csrf = opts.csrf === null ? undefined : (opts.csrf ?? accountActionToken(`jti-${sub}`));
  return fetch(`${srv.url}${path}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-test-sub': sub,
      ...(opts.origin ? { origin: opts.origin } : { 'sec-fetch-site': 'same-origin' }),
    },
    body: JSON.stringify({ ...body, ...(csrf ? { csrf } : {}) }),
  });
}

afterEach(async () => {
  await srv?.close();
  await pg?.close();
});

describe('fail closed and authorisation', () => {
  it('503 service_unconfigured on every route when no service could be built', async () => {
    await start({ service: false });
    for (const p of ['/pq-recovery/challenge', '/pq-recovery/opt-in', '/pq-recovery/step-up', '/pq-recovery/opt-out', '/pq-recovery/recover']) {
      const r = await post(p, { account: ACCOUNT });
      expect(r.status).toBe(503);
      expect(await r.json()).toEqual({ error: 'service_unconfigured' });
    }
    expect((await fetch(`${srv.url}/pq-recovery/status?account=${ACCOUNT}`)).status).toBe(503);
  });

  describe('with a service', () => {
    beforeEach(async () => {
      await start();
    });

    it('401 without a session', async () => {
      const r = await fetch(`${srv.url}/pq-recovery/challenge`, { method: 'POST', body: '{}' });
      expect(r.status).toBe(401);
    });

    it('403 on a cross-site POST', async () => {
      const r = await post('/pq-recovery/challenge', { account: ACCOUNT }, { origin: 'https://evil.example' });
      expect(r.status).toBe(403);
      expect(((await r.json()) as { reason: string }).reason).toBe('cross_site_forbidden');
    });

    it('403 without the session-bound CSRF token, or with another session token', async () => {
      expect((await post('/pq-recovery/challenge', { account: ACCOUNT }, { csrf: null })).status).toBe(403);
      expect((await post('/pq-recovery/challenge', { account: ACCOUNT }, { csrf: accountActionToken('jti-other') })).status).toBe(403);
    });

    it('400 on a non-JSON body', async () => {
      const r = await fetch(`${srv.url}/pq-recovery/challenge`, {
        method: 'POST',
        headers: { 'x-test-sub': 'user-1', 'sec-fetch-site': 'same-origin' },
        body: 'not json',
      });
      expect(r.status).toBe(400);
    });

    it('unrelated paths fall through', async () => {
      expect((await fetch(`${srv.url}/other`)).status).toBe(404);
    });
  });
});

describe('opt-in, step-up and recover over HTTP', () => {
  beforeEach(async () => {
    await start();
  });

  async function optIn() {
    const ch = (await (await post('/pq-recovery/challenge', { account: ACCOUNT })).json()) as { challenge: string };
    const r = await post('/pq-recovery/opt-in', { account: ACCOUNT, challenge: ch.challenge, signature: '0x12' });
    expect(r.status).toBe(200);
    const body = (await r.json()) as { guardianKeyHash: Hex };
    chain.guardianList = [body.guardianKeyHash, h('g-other-1'), h('g-other-2')].sort() as Hex[];
    return body;
  }

  it('the full round trip returns both signature halves; the status route reflects the enrollment', async () => {
    const enrolled = await optIn();
    const st = (await (await fetch(`${srv.url}/pq-recovery/status?account=${ACCOUNT}`, { headers: { 'x-test-sub': 'user-1' } })).json()) as unknown;
    expect(st).toMatchObject({ optedIn: true, guardianKeyHash: enrolled.guardianKeyHash });

    const cfg = hybridConfig();
    const newConfig = encodeConfigV2(cfg);
    backend.digests.push(hexToBytes(localRecoveryDigest(ACCOUNT, 40204, chain.nonce, localConfigHash(cfg))));
    const su = await post('/pq-recovery/step-up', { account: ACCOUNT, action: 'recover', newConfig });
    expect(su.status).toBe(200);
    const { options } = (await su.json()) as { options: never };
    const assertion = authn.get(options, ISSUER);
    const r = await post('/pq-recovery/recover', { account: ACCOUNT, newConfig, assertion });
    expect(r.status).toBe(200);
    const out = (await r.json()) as { mldsaSignature: Hex; ecdsaSignature: Hex };
    expect(hexToBytes(out.mldsaSignature).length).toBe(3309);
    expect(hexToBytes(out.ecdsaSignature).length).toBe(65);
  });

  it('maps refusals to their HTTP status and code (step-up missing: 401)', async () => {
    await optIn();
    const r = await post('/pq-recovery/recover', { account: ACCOUNT, newConfig: encodeConfigV2(hybridConfig()) });
    expect(r.status).toBe(401);
    expect(await r.json()).toEqual({ error: 'step_up_required' });
  });

  it('a backoff refusal carries retry-after', async () => {
    await optIn();
    const cfg = encodeConfigV2(hybridConfig());
    expect((await post('/pq-recovery/recover', { account: ACCOUNT, newConfig: cfg }, { sub: 'user-2' })).status).toBe(403);
    const r = await post('/pq-recovery/recover', { account: ACCOUNT, newConfig: cfg }, { sub: 'user-2' });
    expect(r.status).toBe(429);
    expect(r.headers.get('retry-after')).toBe('1');
  });

  it('step-up for an unknown action is a 400', async () => {
    await optIn();
    expect((await post('/pq-recovery/step-up', { account: ACCOUNT, action: 'drain' })).status).toBe(400);
  });

  it('opt-out with the opt-out step-up', async () => {
    await optIn();
    const { options } = (await (await post('/pq-recovery/step-up', { account: ACCOUNT, action: 'opt-out' })).json()) as { options: never };
    const r = await post('/pq-recovery/opt-out', { account: ACCOUNT, assertion: authn.get(options, ISSUER) });
    expect(r.status).toBe(200);
    expect(((await r.json()) as { status: string }).status).toBe('pending_removal');
  });
});

describe('boot-time env rules', () => {
  it('requires a pinned PQ_RECOVERY_CHAIN_ID', () => {
    expect(() => parsePqRecoveryEnv({})).toThrow(/PQ_RECOVERY_CHAIN_ID/);
    expect(() => parsePqRecoveryEnv({ PQ_RECOVERY_CHAIN_ID: '0' })).toThrow();
    expect(() => parsePqRecoveryEnv({ PQ_RECOVERY_CHAIN_ID: '0x9d0c' })).toThrow();
    expect(parsePqRecoveryEnv({ PQ_RECOVERY_CHAIN_ID: '40204' })).toEqual({ chainId: 40204, minKycLevel: KYC_TIER_RECOVERY });
  });

  it('never lets the KYC minimum go below the recovery tier', () => {
    expect(() => parsePqRecoveryEnv({ PQ_RECOVERY_CHAIN_ID: '40204', PQ_RECOVERY_MIN_KYC_LEVEL: '1' })).toThrow();
    expect(() => parsePqRecoveryEnv({ PQ_RECOVERY_CHAIN_ID: '40204', PQ_RECOVERY_MIN_KYC_LEVEL: 'x' })).toThrow();
  });
});
