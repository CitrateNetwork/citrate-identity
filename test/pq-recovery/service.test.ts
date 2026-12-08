/**
 * The opt-in Citrate PQ recovery service (ADR_PQ_ACCOUNTS 13.2): opt-in, opt-out,
 * status and the recovery co-sign, against the Postgres store (pg-mem, or a real
 * server via IDENTITY_TEST_PG_URL) with test doubles for KMS, the account
 * contract and the mailer (test/pq-recovery/doubles.ts).
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { bytesToHex, hexToBytes, keccak256, type Hex } from 'viem';

import { PqRecoveryService, PqRecoveryRefusal, type RequesterSession } from '../../src/pq-recovery/service.js';
import { PgPqRecoveryStore, PQ_RECOVERY_TABLES } from '../../src/pq-recovery/store-pg.js';
import { encodeConfigV2, type PqConfigV2 } from '../../src/pq-recovery/config-v2.js';
import { computeMu, RECOVERY_CTX } from '../../src/pq-recovery/crypto.js';
import { testPg, type TestPg } from '../helpers/pg.js';
import { TestHybridBackend, FakePqAccount, CapturingNotifier, hybridConfig, h } from './doubles.js';

const ACCOUNT = '0x2222222222222222222222222222222222222222' as const;
const T0 = 1_800_000_000_000;
const DAY = 86_400_000;

interface Ctx {
  pg: TestPg;
  store: PgPqRecoveryStore;
  events: string[];
  backend: TestHybridBackend;
  chain: FakePqAccount;
  notifier: CapturingNotifier;
  svc: PqRecoveryService;
  session: RequesterSession;
  setKyc(n: number): void;
  setNow(ms: number): void;
  now(): number;
}

async function setup(opts: { backend?: boolean } = {}): Promise<Ctx> {
  const pg = testPg();
  await pg.reset([...PQ_RECOVERY_TABLES]);
  const store = new PgPqRecoveryStore(pg.pool);
  await store.ensureSchema();
  const events: string[] = [];
  const backend = new TestHybridBackend(events);
  const chain = new FakePqAccount(events);
  const notifier = new CapturingNotifier(events);
  let kyc = 1;
  let now = T0;
  const svc = new PqRecoveryService({
    store,
    reader: chain,
    backend: opts.backend === false ? undefined : backend,
    kycLevel: async () => kyc,
    ownerContacts: async () => ['owner@example.com'],
    notifier,
    chainId: 40204,
    minKycLevel: 1,
    now: () => now,
  });
  const ctx: Ctx = {
    pg,
    store,
    events,
    backend,
    chain,
    notifier,
    svc,
    session: { sub: 'user-1', sessionId: 'sess-1', loginTs: Math.floor(T0 / 1000) - 10, ip: '203.0.113.5' },
    setKyc: (n) => (kyc = n),
    setNow: (ms) => {
      now = ms;
      ctx.session = { ...ctx.session, loginTs: Math.floor(ms / 1000) - 10 };
    },
    now: () => now,
  };
  return ctx;
}

async function optIn(c: Ctx, contacts?: string[]) {
  const { challenge } = await c.svc.issueChallenge(c.session, ACCOUNT);
  const r = await c.svc.optIn(c.session, { account: ACCOUNT, challenge, signature: '0x1234', ...(contacts ? { contacts } : {}) });
  // The wallet then adds the Citrate guardian through `rotate`; the account now lists it.
  c.chain.guardianList = [r.guardianKeyHash, h('g-other-1'), h('g-other-2')].sort() as Hex[];
  return r;
}

/** The recovery config the user asks for, and the digest the account would return for it. */
async function request(c: Ctx, over: Partial<PqConfigV2> = {}) {
  const cfg = hybridConfig(over);
  const digest = await c.chain.recoveryDigest(ACCOUNT, await c.chain.configHash(ACCOUNT, cfg));
  c.backend.digests.push(hexToBytes(digest));
  c.events.length = 0;
  return { cfg, digest, newConfig: encodeConfigV2(cfg) };
}

async function refusal(p: Promise<unknown>): Promise<PqRecoveryRefusal> {
  const e = await p.then(
    () => undefined,
    (err: unknown) => err,
  );
  expect(e).toBeInstanceOf(PqRecoveryRefusal);
  return e as PqRecoveryRefusal;
}

let c: Ctx;
beforeEach(async () => {
  c = await setup();
});
afterEach(async () => {
  vi.restoreAllMocks();
  await c.pg.close();
});

describe('never default-on', () => {
  it('an account that never opted in has no enrollment and no keys', async () => {
    expect(await c.svc.status(c.session, ACCOUNT)).toEqual({ account: ACCOUNT.toLowerCase(), optedIn: false });
    expect(c.events).not.toContain('backend.create');
  });

  it('issuing a challenge creates no keys and no enrollment', async () => {
    await c.svc.issueChallenge(c.session, ACCOUNT);
    expect(c.events).not.toContain('backend.create');
    expect((await c.svc.status(c.session, ACCOUNT)).optedIn).toBe(false);
  });

  it('a co-sign request for an account that never opted in is refused and signs nothing', async () => {
    const { newConfig } = await request(c);
    const e = await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig }));
    expect(e.code).toBe('not_opted_in');
    expect(c.events.filter((x) => x.startsWith('backend.sign'))).toEqual([]);
  });
});

describe('opt-in', () => {
  it('binds the account through ERC-1271, records the KYC level and returns the guardian key hash and address', async () => {
    const r = await optIn(c);
    expect(c.chain.calls).toContain('isValidSignature');
    const pk = c.backend.publicKeys()[0]!;
    expect(r.guardianKeyHash).toBe(keccak256(pk));
    expect(r.guardianCosigner).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(r.kycLevel).toBe(1);
    const st = await c.svc.status(c.session, ACCOUNT);
    expect(st).toMatchObject({ optedIn: true, status: 'active', guardianKeyHash: r.guardianKeyHash, kycLevel: 1 });
  });

  it('refuses when the account does not sign the challenge (ERC-1271 says no), creating no keys', async () => {
    c.chain.validSignature = false;
    const { challenge } = await c.svc.issueChallenge(c.session, ACCOUNT);
    const e = await refusal(c.svc.optIn(c.session, { account: ACCOUNT, challenge, signature: '0x1234' }));
    expect(e.code).toBe('bad_signature');
    expect(c.events).not.toContain('backend.create');
  });

  it('a challenge is single-use and bound to the session subject and account', async () => {
    const { challenge } = await c.svc.issueChallenge(c.session, ACCOUNT);
    const other = { ...c.session, sub: 'user-2', sessionId: 'sess-2', ip: '198.51.100.9' };
    expect((await refusal(c.svc.optIn(other, { account: ACCOUNT, challenge, signature: '0x12' }))).code).toBe('bad_challenge');
    await c.svc.optIn(c.session, { account: ACCOUNT, challenge, signature: '0x12' });
    c.setNow(T0 + 60_000);
    expect((await refusal(c.svc.optIn(c.session, { account: ACCOUNT, challenge, signature: '0x12' }))).code).toBe('bad_challenge');
  });

  it('refuses below the required KYC level, creating no keys', async () => {
    c.setKyc(0);
    const { challenge } = await c.svc.issueChallenge(c.session, ACCOUNT);
    const e = await refusal(c.svc.optIn(c.session, { account: ACCOUNT, challenge, signature: '0x1234' }));
    expect(e.code).toBe('kyc_insufficient');
    expect(c.events).not.toContain('backend.create');
  });

  it('refuses a second opt-in for the same account', async () => {
    await optIn(c);
    const { challenge } = await c.svc.issueChallenge(c.session, ACCOUNT);
    expect((await refusal(c.svc.optIn(c.session, { account: ACCOUNT, challenge, signature: '0x12' }))).code).toBe('already_opted_in');
  });
});

describe('opt-out (guardian rotation)', () => {
  it('marks pending removal and deletes keys only once the on-chain guardians no longer hold the hash', async () => {
    const r = await optIn(c);
    const out = await c.svc.optOut(c.session, { account: ACCOUNT });
    expect(out.status).toBe('pending_removal');
    expect(c.backend.deleted).toEqual([]);

    // Still on-chain: status re-checks, nothing deleted.
    expect((await c.svc.status(c.session, ACCOUNT)).status).toBe('pending_removal');
    expect(c.backend.deleted).toEqual([]);

    // The wallet's `rotate` removed the Citrate guardian.
    c.chain.guardianList = c.chain.guardianList.filter((g) => g !== r.guardianKeyHash);
    expect((await c.svc.status(c.session, ACCOUNT)).status).toBe('deletion_scheduled');
    expect(c.backend.deleted.sort()).toEqual([expect.stringContaining('mldsa'), expect.stringContaining('secp')].sort());
  });

  it('a co-sign after opt-out is refused', async () => {
    await optIn(c);
    await c.svc.optOut(c.session, { account: ACCOUNT });
    const { newConfig } = await request(c);
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig }))).code).toBe('not_opted_in');
  });

  it('only the bound identity can opt out', async () => {
    await optIn(c);
    const other = { ...c.session, sub: 'user-2', sessionId: 'sess-2', ip: '198.51.100.9' };
    expect((await refusal(c.svc.optOut(other, { account: ACCOUNT }))).code).toBe('not_bound');
  });
});

describe('recovery co-sign', () => {
  it('signs both halves, notifies before signing and after, and never submits', async () => {
    const r = await optIn(c, ['backup@example.com']);
    const { newConfig, digest } = await request(c);
    const out = await c.svc.coSign(c.session, { account: ACCOUNT, newConfig });

    expect(out.digest).toBe(digest);
    expect(out.guardianKeyHash).toBe(r.guardianKeyHash);
    expect(out.guardianIndex).toBe(c.chain.guardianList.indexOf(r.guardianKeyHash));
    expect(hexToBytes(out.mldsaSignature).length).toBe(3309);
    expect(hexToBytes(out.ecdsaSignature).length).toBe(65);

    const firstSign = c.events.findIndex((x) => x.startsWith('backend.sign'));
    const requested = c.events.indexOf('notify.requested');
    const signed = c.events.indexOf('notify.signed');
    expect(requested).toBeGreaterThanOrEqual(0);
    expect(requested).toBeLessThan(firstSign);
    expect(signed).toBeGreaterThan(firstSign);
    expect(c.notifier.sent[0]!.to.sort()).toEqual(['backup@example.com', 'owner@example.com']);
  });

  it('writes a tamper-evident audit record with key refs and signature hashes, never the signatures', async () => {
    await optIn(c);
    const { newConfig } = await request(c);
    const out = await c.svc.coSign(c.session, { account: ACCOUNT, newConfig });
    const rows = await c.store.listAudit(ACCOUNT);
    const signed = rows.find((x) => x.action === 'recovery.signed')!;
    expect(signed).toBeDefined();
    const blob = JSON.stringify(rows);
    expect(blob).not.toContain(out.mldsaSignature.slice(2));
    expect(blob).not.toContain(out.ecdsaSignature.slice(2));
    expect(signed.detail).toMatchObject({
      mldsaSignatureHash: keccak256(out.mldsaSignature),
      ecdsaSignatureHash: keccak256(out.ecdsaSignature),
    });
    expect(JSON.stringify(signed.detail)).toContain('test://mldsa/');
    expect((await c.store.verifyAuditChain()).ok).toBe(true);
  });

  it('refuses when the notification cannot be delivered, and signs nothing', async () => {
    await optIn(c);
    c.notifier.fail = true;
    const { newConfig } = await request(c);
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig }))).code).toBe('notification_failed');
    expect(c.events.filter((x) => x.startsWith('backend.sign'))).toEqual([]);
  });

  it('refuses when the signing backend is not configured', async () => {
    await optIn(c);
    const bare = new PqRecoveryService({
      store: c.store,
      reader: c.chain,
      backend: undefined,
      kycLevel: async () => 1,
      ownerContacts: async () => ['owner@example.com'],
      notifier: c.notifier,
      chainId: 40204,
      minKycLevel: 1,
      now: c.now,
    });
    const { newConfig } = await request(c);
    expect((await refusal(bare.coSign(c.session, { account: ACCOUNT, newConfig }))).code).toBe('service_unconfigured');
    const { challenge } = await bare.issueChallenge(c.session, '0x3333333333333333333333333333333333333333');
    expect(
      (await refusal(bare.optIn(c.session, { account: '0x3333333333333333333333333333333333333333', challenge, signature: '0x12' }))).code,
    ).toBe('service_unconfigured');
  });
});

describe('recovery co-sign preconditions (each refuses, none signs)', () => {
  const cases: [string, (c: Ctx) => void, Partial<PqConfigV2>?][] = [
    ['not_bound', (c) => (c.session = { ...c.session, sub: 'user-2' })],
    ['kyc_insufficient', (c) => c.setKyc(0)],
    ['step_up_required', (c) => (c.session = { ...c.session, loginTs: Math.floor(c.now() / 1000) - 3600 })],
    ['step_up_required', (c) => (c.session = { ...c.session, loginTs: undefined })],
    ['onchain_guardian_threshold', (c) => (c.chain.guardianThresholdValue = 1)],
    ['onchain_recovery_delay', (c) => (c.chain.recoveryDelayValue = 1_209_599)],
    ['onchain_recovery_pending', (c) => (c.chain.pendingRecoveryHashValue = h('pending'))],
    ['guardian_not_installed', (c) => (c.chain.guardianList = [h('x'), h('y'), h('z')].sort() as Hex[])],
    ['new_config_not_hybrid', () => undefined, { mode: 0, signerCosigners: [] }],
    ['new_config_guardian_threshold', () => undefined, { guardianThreshold: 1 }],
    ['new_config_recovery_delay', () => undefined, { recoveryDelay: 86_400 }],
  ];
  it.each(cases)('%s', async (code, arrange, over) => {
    await optIn(c);
    const { newConfig } = await request(c, over ?? {});
    arrange(c);
    const e = await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig }));
    expect(e.code).toBe(code);
    expect(c.events.filter((x) => x.startsWith('backend.sign'))).toEqual([]);
  });

  it('checks run in order: identity, KYC, step-up, then limits', async () => {
    await optIn(c);
    const { newConfig } = await request(c);
    const stale = Math.floor(c.now() / 1000) - 3600;
    c.setKyc(0);
    expect((await refusal(c.svc.coSign({ ...c.session, sub: 'user-2', sessionId: 's-a', ip: '192.0.2.1' }, { account: ACCOUNT, newConfig }))).code).toBe('not_bound');
    expect((await refusal(c.svc.coSign({ ...c.session, loginTs: stale, sessionId: 's-b', ip: '192.0.2.2' }, { account: ACCOUNT, newConfig }))).code).toBe('kyc_insufficient');
    c.setKyc(1);
    expect((await refusal(c.svc.coSign({ ...c.session, loginTs: stale, sessionId: 's-c', ip: '192.0.2.3' }, { account: ACCOUNT, newConfig }))).code).toBe('step_up_required');
  });

  it('a malformed new config is refused', async () => {
    await optIn(c);
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig: '0xdeadbeef' }))).code).toBe('bad_config');
  });
});

describe('rate limits', () => {
  it('one open request per account', async () => {
    await optIn(c);
    const { newConfig } = await request(c);
    await c.svc.coSign(c.session, { account: ACCOUNT, newConfig });
    c.setNow(T0 + DAY);
    const second = await request(c, { guardianThreshold: 3 });
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig: second.newConfig }))).code).toBe('request_open');
  });

  it('three requests per account per 30 days', async () => {
    await optIn(c);
    c.chain.pendingRecoveryHashValue = h('pending'); // each request is refused on-chain and closes
    for (let i = 0; i < 3; i++) {
      c.setNow(T0 + i * DAY);
      const { newConfig } = await request(c);
      expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig }))).code).toBe('onchain_recovery_pending');
    }
    c.chain.pendingRecoveryHashValue = `0x${'00'.repeat(32)}`;
    c.setNow(T0 + 3 * DAY);
    let req = await request(c);
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig: req.newConfig }))).code).toBe('rate_limited');
    c.setNow(T0 + 31 * DAY);
    req = await request(c);
    await expect(c.svc.coSign(c.session, { account: ACCOUNT, newConfig: req.newConfig })).resolves.toBeDefined();
  });

  it('per IP and per session exponential backoff after identity failures', async () => {
    await optIn(c);
    const { newConfig } = await request(c);
    const attacker = { ...c.session, sub: 'user-2', sessionId: 'sess-x' };
    expect((await refusal(c.svc.coSign(attacker, { account: ACCOUNT, newConfig }))).code).toBe('not_bound');
    // Same IP, even with the right identity and another session: wait first.
    const e1 = await refusal(c.svc.coSign({ ...c.session, sessionId: 'sess-y' }, { account: ACCOUNT, newConfig }));
    expect(e1.code).toBe('backoff');
    expect(e1.retryAfterMs).toBe(1000);
    c.setNow(T0 + 1000);
    expect((await refusal(c.svc.coSign({ ...attacker, loginTs: c.session.loginTs }, { account: ACCOUNT, newConfig }))).code).toBe('not_bound');
    const e2 = await refusal(c.svc.coSign({ ...attacker, ip: '198.51.100.77' }, { account: ACCOUNT, newConfig }));
    expect(e2.code).toBe('backoff'); // same session from another IP
    expect(e2.retryAfterMs).toBe(2000);
    c.setNow(T0 + 3000);
    await expect(c.svc.coSign({ ...c.session, sessionId: 'sess-z' }, { account: ACCOUNT, newConfig })).resolves.toBeDefined();
  });
});

describe('no key material, mu or signatures in logs', () => {
  it('captured console output holds none of them across opt-in, co-sign and refusals', async () => {
    const lines: string[] = [];
    for (const m of ['log', 'info', 'warn', 'error', 'debug'] as const) {
      vi.spyOn(console, m).mockImplementation((...a: unknown[]) => {
        lines.push(a.map((x) => (typeof x === 'string' ? x : JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v)))).join(' '));
      });
    }
    await optIn(c);
    const { newConfig, digest } = await request(c);
    const out = await c.svc.coSign(c.session, { account: ACCOUNT, newConfig });
    c.notifier.fail = true;
    await c.svc.coSign(c.session, { account: ACCOUNT, newConfig }).catch(() => undefined);
    const pk = c.backend.publicKeys()[0]!;
    const mu = computeMu(pk, hexToBytes(digest), RECOVERY_CTX);
    const all = lines.join('\n').toLowerCase();
    for (const secretish of [bytesToHex(pk), bytesToHex(mu), out.mldsaSignature, out.ecdsaSignature]) {
      expect(all).not.toContain(secretish.slice(2, 66).toLowerCase());
    }
  });
});
