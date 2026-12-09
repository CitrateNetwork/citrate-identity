/**
 * The opt-in Citrate PQ recovery service (ADR_PQ_ACCOUNTS 13.2): opt-in, opt-out,
 * status and the recovery co-sign, against the Postgres store (pg-mem, or a real
 * server via IDENTITY_TEST_PG_URL) with test doubles for KMS, the account
 * contract and the mailer (test/pq-recovery/doubles.ts).
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { bytesToHex, hexToBytes, keccak256, type Hex } from 'viem';

import {
  KYC_TIER_NONE,
  KYC_TIER_RECOVERY,
  KYC_TIER_VERIFIED,
  MAX_ENROLLMENTS_PER_SUB,
  CHALLENGES_PER_HOUR,
  OPEN_LEASE_MS,
  kycEvidenceFromStore,
  PqRecoveryService,
  PqRecoveryRefusal,
  type KycEvidence,
  type RequesterSession,
} from '../../src/pq-recovery/service.js';
import { PgPqRecoveryStore, PQ_RECOVERY_TABLES } from '../../src/pq-recovery/store-pg.js';
import { encodeConfigV2, localConfigHash, localRecoveryDigest, type PqConfigV2 } from '../../src/pq-recovery/config-v2.js';
import { computeMu, RECOVERY_CTX } from '../../src/pq-recovery/crypto.js';
import { PasskeyStepUp, stepUpBinding, type StepUpAction } from '../../src/pq-recovery/step-up.js';
import { InMemoryWebAuthnCredentialStore } from '../../src/auth/stores.js';
import { buildRegistrationOptions, verifyRegistration, type RelyingPartyConfig } from '../../src/auth/webauthn.js';
import { InMemoryKycStore, type KycClaim } from '../../src/kyc.js';
import { testPg, type TestPg } from '../helpers/pg.js';
import { SoftAuthenticator } from '../helpers/soft-authenticator.js';
import { TestHybridBackend, FakePqAccount, CapturingNotifier, hybridConfig, h } from './doubles.js';

const ACCOUNT = '0x2222222222222222222222222222222222222222' as const;
const T0 = 1_800_000_000_000;
const DAY = 86_400_000;
const ORIGIN = 'https://auth.test';
const RP: RelyingPartyConfig = { rpId: 'auth.test', rpName: 'Citrate', expectedOrigin: ORIGIN };
const ALL4 = { name: true, address: true, government_id: true, liveness: true };

function evidence(tier: number): KycEvidence {
  const checks = tier >= KYC_TIER_RECOVERY ? ALL4 : { ...ALL4, liveness: false };
  return { tier, record: { ...(tier === KYC_TIER_NONE ? { name: false, address: false, government_id: false, liveness: false } : checks), vendorRefHash: tier === KYC_TIER_NONE ? null : h('vendor') } };
}

interface Ctx {
  pg: TestPg;
  store: PgPqRecoveryStore;
  events: string[];
  backend: TestHybridBackend;
  chain: FakePqAccount;
  notifier: CapturingNotifier;
  svc: PqRecoveryService;
  session: RequesterSession;
  creds: InMemoryWebAuthnCredentialStore;
  authenticator: SoftAuthenticator;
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
  let kyc = KYC_TIER_RECOVERY;
  let now = T0;
  const creds = new InMemoryWebAuthnCredentialStore();
  const authenticator = new SoftAuthenticator();
  for (const userId of ['user-1', 'user-2']) {
    const reg = await buildRegistrationOptions({ rp: RP, userId, userName: userId });
    const v = await verifyRegistration({ rp: RP, expectedChallenge: reg.challenge, response: authenticator.create(reg, ORIGIN) });
    await creds.insertCredential({ userId, credentialId: v.credentialId, publicKeyCose: v.publicKeyCose, signCount: v.signCount });
  }
  const svc = new PqRecoveryService({
    store,
    reader: chain,
    backend: opts.backend === false ? undefined : backend,
    kyc: async () => evidence(kyc),
    stepUp: new PasskeyStepUp({ rp: RP, credentials: () => creds, store }),
    ownerContacts: async () => ['owner@example.com'],
    notifier,
    chainId: 40204,
    minKycLevel: KYC_TIER_RECOVERY,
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
    creds,
    authenticator,
    session: { sub: 'user-1', sessionId: 'sess-1', ip: '203.0.113.5' },
    setKyc: (n) => (kyc = n),
    setNow: (ms) => {
      now = ms;
    },
    now: () => now,
  };
  return ctx;
}

/** A user-verified passkey assertion for this action (the bound user's own authenticator). */
async function stepUp(c: Ctx, action: StepUpAction, newConfig?: string, session: RequesterSession = c.session) {
  const { options } = await c.svc.stepUpOptions(session, { account: ACCOUNT, action, ...(newConfig ? { newConfig } : {}) });
  const userHandle = Buffer.from(session.sub, 'utf8').toString('base64url');
  return c.authenticator.get(options as never, ORIGIN, (cred) => cred.userHandle.toString('base64url') === userHandle);
}

async function optIn(c: Ctx, contacts?: string[]) {
  const { challenge } = await c.svc.issueChallenge(c.session, ACCOUNT);
  const r = await c.svc.optIn(c.session, { account: ACCOUNT, challenge, signature: '0x1234', ...(contacts ? { contacts } : {}) });
  // The wallet then adds the Citrate guardian through `rotate`; the account now lists it.
  c.chain.guardianList = [r.guardianKeyHash, h('g-other-1'), h('g-other-2')].sort() as Hex[];
  return r;
}

/** The recovery config the user asks for, its digest, and a passkey step-up bound to it. */
async function request(c: Ctx, over: Partial<PqConfigV2> = {}) {
  const cfg = hybridConfig(over);
  const digest = localRecoveryDigest(ACCOUNT, 40204, c.chain.nonce, localConfigHash(cfg));
  c.backend.digests.push(hexToBytes(digest));
  const newConfig = encodeConfigV2(cfg);
  const enrolled = (await c.store.getEnrollment(ACCOUNT.toLowerCase()))?.status === 'active';
  const assertion = enrolled ? await stepUp(c, 'recover', newConfig) : undefined;
  c.events.length = 0;
  return { cfg, digest, newConfig, assertion };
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
    const { newConfig, assertion } = await request(c);
    const e = await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion }));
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
    expect(r.kycLevel).toBe(KYC_TIER_RECOVERY);
    const st = await c.svc.status(c.session, ACCOUNT);
    expect(st).toMatchObject({ optedIn: true, status: 'active', guardianKeyHash: r.guardianKeyHash, kycLevel: KYC_TIER_RECOVERY });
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
    const out = await c.svc.optOut(c.session, { account: ACCOUNT, assertion: await stepUp(c, 'opt-out') });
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
    await c.svc.optOut(c.session, { account: ACCOUNT, assertion: await stepUp(c, 'opt-out') });
    const { newConfig, assertion } = await request(c);
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion }))).code).toBe('not_opted_in');
  });

  it('only the bound identity can opt out', async () => {
    await optIn(c);
    const other = { ...c.session, sub: 'user-2', sessionId: 'sess-2', ip: '198.51.100.9' };
    expect((await refusal(c.svc.optOut(other, { account: ACCOUNT }))).code).toBe('not_bound');
  });

  it('needs a fresh passkey step-up for opt-out; none, or one made for a recovery, is refused', async () => {
    await optIn(c);
    expect((await refusal(c.svc.optOut(c.session, { account: ACCOUNT }))).code).toBe('step_up_required');
    c.setNow(T0 + 2000);
    const { assertion } = await request(c);
    expect((await refusal(c.svc.optOut({ ...c.session, sessionId: 's2', ip: '192.0.2.50' }, { account: ACCOUNT, assertion }))).code).toBe(
      'step_up_required',
    );
    expect((await c.svc.status(c.session, ACCOUNT)).status).toBe('active');
  });
});

describe('recovery co-sign', () => {
  it('signs both halves, notifies before signing and after, and never submits', async () => {
    const r = await optIn(c, ['backup@example.com']);
    const { newConfig, digest, assertion } = await request(c);
    const out = await c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion });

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
    const { newConfig, assertion } = await request(c);
    const out = await c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion });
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
    const { newConfig, assertion } = await request(c);
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion }))).code).toBe('notification_failed');
    expect(c.events.filter((x) => x.startsWith('backend.sign'))).toEqual([]);
  });

  it('refuses when the signing backend is not configured', async () => {
    await optIn(c);
    const bare = new PqRecoveryService({
      store: c.store,
      reader: c.chain,
      backend: undefined,
      kyc: async () => evidence(KYC_TIER_RECOVERY),
      stepUp: new PasskeyStepUp({ rp: RP, credentials: () => c.creds, store: c.store }),
      ownerContacts: async () => ['owner@example.com'],
      notifier: c.notifier,
      chainId: 40204,
      minKycLevel: KYC_TIER_RECOVERY,
      now: c.now,
    });
    const { newConfig, assertion } = await request(c);
    expect((await refusal(bare.coSign(c.session, { account: ACCOUNT, newConfig, assertion }))).code).toBe('service_unconfigured');
    const { challenge } = await bare.issueChallenge(c.session, '0x3333333333333333333333333333333333333333');
    expect(
      (await refusal(bare.optIn(c.session, { account: '0x3333333333333333333333333333333333333333', challenge, signature: '0x12' }))).code,
    ).toBe('service_unconfigured');
  });
});

describe('recovery co-sign preconditions (each refuses, none signs)', () => {
  const cases: [string, (c: Ctx) => void, Partial<PqConfigV2>?][] = [
    ['not_bound', (c) => (c.session = { ...c.session, sub: 'user-2' })],
    ['kyc_insufficient', (c) => c.setKyc(KYC_TIER_VERIFIED)],
    ['kyc_insufficient', (c) => c.setKyc(KYC_TIER_NONE)],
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
    const { newConfig, assertion } = await request(c, over ?? {});
    arrange(c);
    const e = await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion }));
    expect(e.code).toBe(code);
    expect(c.events.filter((x) => x.startsWith('backend.sign'))).toEqual([]);
  });

  it('checks run in order: identity, KYC, step-up, then limits', async () => {
    await optIn(c);
    const { newConfig, assertion } = await request(c);
    c.setKyc(KYC_TIER_NONE);
    expect((await refusal(c.svc.coSign({ ...c.session, sub: 'user-2', sessionId: 's-a', ip: '192.0.2.1' }, { account: ACCOUNT, newConfig, assertion }))).code).toBe('not_bound');
    expect((await refusal(c.svc.coSign({ ...c.session, sessionId: 's-b', ip: '192.0.2.2' }, { account: ACCOUNT, newConfig }))).code).toBe('kyc_insufficient');
    c.setKyc(KYC_TIER_RECOVERY);
    expect((await refusal(c.svc.coSign({ ...c.session, sessionId: 's-c', ip: '192.0.2.3' }, { account: ACCOUNT, newConfig }))).code).toBe('step_up_required');
  });

  it('a malformed new config is refused', async () => {
    await optIn(c);
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig: '0xdeadbeef' }))).code).toBe('bad_config');
  });
});

describe('rate limits', () => {
  it('one open request per account', async () => {
    await optIn(c);
    const { newConfig, assertion } = await request(c);
    await c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion });
    c.setNow(T0 + DAY);
    const second = await request(c, { guardianThreshold: 3 });
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig: second.newConfig, assertion: second.assertion }))).code).toBe('request_open');
  });

  it('three requests per account per 30 days', async () => {
    await optIn(c);
    c.chain.pendingRecoveryHashValue = h('pending'); // each request is refused on-chain and closes
    for (let i = 0; i < 3; i++) {
      c.setNow(T0 + i * DAY);
      const { newConfig, assertion } = await request(c);
      expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion }))).code).toBe('onchain_recovery_pending');
    }
    c.chain.pendingRecoveryHashValue = `0x${'00'.repeat(32)}`;
    c.setNow(T0 + 3 * DAY);
    let req = await request(c);
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig: req.newConfig, assertion: req.assertion }))).code).toBe('rate_limited');
    c.setNow(T0 + 31 * DAY);
    req = await request(c);
    await expect(c.svc.coSign(c.session, { account: ACCOUNT, newConfig: req.newConfig, assertion: req.assertion })).resolves.toBeDefined();
  });

  it('per IP and per session exponential backoff after identity failures', async () => {
    await optIn(c);
    const { newConfig, assertion } = await request(c);
    const attacker = { ...c.session, sub: 'user-2', sessionId: 'sess-x' };
    expect((await refusal(c.svc.coSign(attacker, { account: ACCOUNT, newConfig, assertion }))).code).toBe('not_bound');
    // Same IP, even with the right identity and another session: wait first.
    const e1 = await refusal(c.svc.coSign({ ...c.session, sessionId: 'sess-y' }, { account: ACCOUNT, newConfig, assertion }));
    expect(e1.code).toBe('backoff');
    expect(e1.retryAfterMs).toBe(1000);
    c.setNow(T0 + 1000);
    expect((await refusal(c.svc.coSign(attacker, { account: ACCOUNT, newConfig, assertion }))).code).toBe('not_bound');
    const e2 = await refusal(c.svc.coSign({ ...attacker, ip: '198.51.100.77' }, { account: ACCOUNT, newConfig, assertion }));
    expect(e2.code).toBe('backoff'); // same session from another IP
    expect(e2.retryAfterMs).toBe(2000);
    c.setNow(T0 + 3000);
    await expect(c.svc.coSign({ ...c.session, sessionId: 'sess-z' }, { account: ACCOUNT, newConfig, assertion })).resolves.toBeDefined();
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
    const { newConfig, digest, assertion } = await request(c);
    const out = await c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion });
    c.notifier.fail = true;
    await c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion }).catch(() => undefined);
    const pk = c.backend.publicKeys()[0]!;
    const mu = computeMu(pk, hexToBytes(digest), RECOVERY_CTX);
    const all = lines.join('\n').toLowerCase();
    for (const secretish of [bytesToHex(pk), bytesToHex(mu), out.mldsaSignature, out.ecdsaSignature]) {
      expect(all).not.toContain(secretish.slice(2, 66).toLowerCase());
    }
  });
});

// ── REVIEWER-C 2026-12-08 hardening ─────────────────────────────────

describe('KYC tier for opt-in (owner decision: name + address + government ID + liveness)', () => {
  const T = new Date(T0);
  const claim = (over: Partial<KycClaim> = {}): KycClaim => ({
    status: 'verified',
    vendor_ref: 'inhouse:case-123',
    verified_at: new Date(T0 - DAY).toISOString(),
    expires_at: new Date(T0 + 300 * DAY).toISOString(),
    checks: { ...ALL4 },
    ...over,
  });

  it.each([
    ['all four checks', claim(), KYC_TIER_RECOVERY],
    ['verified without liveness', claim({ checks: { ...ALL4, liveness: false } }), KYC_TIER_VERIFIED],
    ['verified without address', claim({ checks: { ...ALL4, address: false } }), KYC_TIER_VERIFIED],
    ['verified without government ID', claim({ checks: { ...ALL4, government_id: false } }), KYC_TIER_VERIFIED],
    ['verified without name', claim({ checks: { ...ALL4, name: false } }), KYC_TIER_VERIFIED],
    ['verified with no checks reported', claim({ checks: undefined }), KYC_TIER_VERIFIED],
    ['expired', claim({ expires_at: new Date(T0 - 1).toISOString() }), KYC_TIER_NONE],
    ['revoked', claim({ status: 'revoked' }), KYC_TIER_NONE],
    ['pending', claim({ status: 'pending' }), KYC_TIER_NONE],
  ] as const)('%s', async (_name, cl, tier) => {
    const store = new InMemoryKycStore();
    store.set('user-1', cl);
    const ev = await kycEvidenceFromStore(store, 'user-1', T);
    expect(ev.tier).toBe(tier);
    // Evidence is four booleans and a hash; the vendor reference itself never appears.
    expect(JSON.stringify(ev)).not.toContain('case-123');
  });

  async function svcWithKycStore(kyc: InMemoryKycStore) {
    return new PqRecoveryService({
      store: c.store,
      reader: c.chain,
      backend: c.backend,
      kyc: (sub) => kycEvidenceFromStore(kyc, sub, new Date(c.now())),
      stepUp: new PasskeyStepUp({ rp: RP, credentials: () => c.creds, store: c.store }),
      ownerContacts: async () => ['owner@example.com'],
      notifier: c.notifier,
      chainId: 40204,
      minKycLevel: KYC_TIER_RECOVERY,
      now: c.now,
    });
  }

  it.each([
    ['liveness', { ...ALL4, liveness: false }],
    ['address', { ...ALL4, address: false }],
  ])('opt-in is refused for a verified claim without %s, and no key is created', async (_n, checks) => {
    const kyc = new InMemoryKycStore();
    kyc.set('user-1', claim({ checks }));
    const svc = await svcWithKycStore(kyc);
    const { challenge } = await svc.issueChallenge(c.session, ACCOUNT);
    expect((await refusal(svc.optIn(c.session, { account: ACCOUNT, challenge, signature: '0x12' }))).code).toBe('kyc_insufficient');
    expect(c.events).not.toContain('backend.create');
  });

  it('opt-in with all four checks records the tier and the non-PII evidence on the enrollment and in the audit', async () => {
    const kyc = new InMemoryKycStore();
    kyc.set('user-1', claim());
    const svc = await svcWithKycStore(kyc);
    const { challenge } = await svc.issueChallenge(c.session, ACCOUNT);
    const r = await svc.optIn(c.session, { account: ACCOUNT, challenge, signature: '0x12' });
    expect(r.kycLevel).toBe(KYC_TIER_RECOVERY);
    const e = await c.store.getEnrollment(ACCOUNT.toLowerCase());
    expect(e?.kycEvidence).toMatchObject({ ...ALL4, vendorRefHash: keccak256(new TextEncoder().encode('inhouse:case-123')) });
    const audit = (await c.store.listAudit(ACCOUNT.toLowerCase())).find((x) => x.action === 'opt_in')!;
    expect(audit.detail).toMatchObject({ kycLevel: KYC_TIER_RECOVERY, kycEvidence: { ...ALL4 } });
    expect(JSON.stringify(audit)).not.toContain('case-123');
  });

  it('the service cannot be built with a minimum below the recovery tier', () => {
    for (const min of [0, 1, 1.5]) {
      expect(
        () =>
          new PqRecoveryService({
            store: c.store,
            reader: c.chain,
            backend: c.backend,
            kyc: async () => evidence(KYC_TIER_RECOVERY),
            stepUp: new PasskeyStepUp({ rp: RP, credentials: () => c.creds, store: c.store }),
            ownerContacts: async () => [],
            notifier: c.notifier,
            chainId: 40204,
            minKycLevel: min,
          }),
      ).toThrow();
    }
  });
});

describe('the signed digest is computed locally and cross-checked against the account', () => {
  it('signs exactly the locally computed digest (pinned chain id, on-chain configNonce)', async () => {
    await optIn(c);
    c.chain.nonce = 11n;
    const { cfg, newConfig, assertion } = await request(c);
    const out = await c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion });
    expect(out.newConfigHash).toBe(localConfigHash(cfg));
    expect(out.digest).toBe(localRecoveryDigest(ACCOUNT, 40204, 11n, localConfigHash(cfg)));
    expect(c.chain.calls).toContain('configNonce');
  });

  it.each([
    ['an RPC that returns the digest of another config', (c: Ctx) => (c.chain.tamperDigestFor = hybridConfig({ guardianThreshold: 3 }))],
    ['an RPC that returns another configHash', (c: Ctx) => (c.chain.tamperConfigHash = true)],
    ['an RPC serving another chain', (c: Ctx) => (c.chain.chainId = 1)],
  ])('refuses %s (chain_mismatch), signs nothing and audits it', async (_n, arrange) => {
    await optIn(c);
    const { newConfig, assertion } = await request(c);
    arrange(c);
    const e = await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion }));
    expect(e.code).toBe('chain_mismatch');
    expect(e.status).toBe(502);
    expect(c.events.filter((x) => x.startsWith('backend.sign'))).toEqual([]);
    const rows = await c.store.listAudit(ACCOUNT.toLowerCase());
    expect(rows.some((r) => r.action === 'recovery.refused' && (r.detail as { reason?: string }).reason === 'chain_mismatch')).toBe(true);
  });

  it.each([
    ['two guardians sharing a classical key', { guardianCosigners: ['0x00000000000000000000000000000000000000b1', '0x00000000000000000000000000000000000000b1', '0x00000000000000000000000000000000000000b3'] }],
    ['a classical key in both sets', { guardianCosigners: ['0x00000000000000000000000000000000000000a1', '0x00000000000000000000000000000000000000b2', '0x00000000000000000000000000000000000000b3'] }],
  ] as const)('never co-signs a config the account would refuse: %s', async (_n, over) => {
    await optIn(c);
    const { newConfig, assertion } = await request(c, over as unknown as Partial<PqConfigV2>);
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion }))).code).toBe('bad_config');
    expect(c.events.filter((x) => x.startsWith('backend.sign'))).toEqual([]);
  });
});

describe('per-identity limits (each enrollment costs two KMS keys)', () => {
  it(`caps live enrollments per identity at ${MAX_ENROLLMENTS_PER_SUB}, before any key is created`, async () => {
    const accounts = Array.from({ length: MAX_ENROLLMENTS_PER_SUB + 1 }, (_, i) => `0x${(i + 1).toString(16).padStart(40, '0')}`);
    for (const a of accounts.slice(0, MAX_ENROLLMENTS_PER_SUB)) {
      const { challenge } = await c.svc.issueChallenge(c.session, a);
      await c.svc.optIn(c.session, { account: a, challenge, signature: '0x12' });
    }
    const creates = c.events.filter((x) => x === 'backend.create').length;
    const last = accounts[MAX_ENROLLMENTS_PER_SUB]!;
    const { challenge } = await c.svc.issueChallenge(c.session, last);
    const e = await refusal(c.svc.optIn(c.session, { account: last, challenge, signature: '0x12' }));
    expect(e.code).toBe('enrollment_cap');
    expect(c.events.filter((x) => x === 'backend.create').length).toBe(creates);
    // Another identity is not affected.
    const other = { sub: 'user-2', sessionId: 'sess-2', ip: '198.51.100.9' };
    const ch2 = await c.svc.issueChallenge(other, last);
    await expect(c.svc.optIn(other, { account: last, challenge: ch2.challenge, signature: '0x12' })).resolves.toBeDefined();
  });

  it(`limits opt-in challenges to ${CHALLENGES_PER_HOUR} per identity per hour`, async () => {
    for (let i = 0; i < CHALLENGES_PER_HOUR; i++) await c.svc.issueChallenge(c.session, ACCOUNT);
    expect((await refusal(c.svc.issueChallenge(c.session, ACCOUNT))).code).toBe('rate_limited');
    expect(c.events).not.toContain('backend.create');
    c.setNow(T0 + 60 * 60 * 1000 + 1);
    await expect(c.svc.issueChallenge(c.session, ACCOUNT)).resolves.toBeDefined();
  });
});

describe('open-request slot: a crashed request does not hold it for 14 days', () => {
  it('an unfinished request frees the slot after the in-flight lease', async () => {
    await optIn(c);
    // A request took the slot and the process died before finishing or releasing it.
    expect(await c.store.tryOpenRequest(ACCOUNT.toLowerCase(), 'crashed', T0, T0 - OPEN_LEASE_MS, T0 - 14 * DAY)).toBe(true);
    c.setNow(T0 + 60_000);
    let req = await request(c);
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig: req.newConfig, assertion: req.assertion }))).code).toBe(
      'request_open',
    );
    c.setNow(T0 + OPEN_LEASE_MS + 1);
    req = await request(c);
    await expect(c.svc.coSign(c.session, { account: ACCOUNT, newConfig: req.newConfig, assertion: req.assertion })).resolves.toBeDefined();
  });

  it('a signed request still holds the slot for the 14-day timelock', async () => {
    await optIn(c);
    let req = await request(c);
    await c.svc.coSign(c.session, { account: ACCOUNT, newConfig: req.newConfig, assertion: req.assertion });
    c.setNow(T0 + 13 * DAY);
    req = await request(c, { guardianThreshold: 3 });
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig: req.newConfig, assertion: req.assertion }))).code).toBe(
      'request_open',
    );
  });
});

describe('passkey step-up bound to the request', () => {
  it('an assertion made for another proposed config is refused and nothing is signed', async () => {
    await optIn(c);
    const a = await request(c);
    const b = await request(c, { guardianThreshold: 3 });
    const e = await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig: b.newConfig, assertion: a.assertion }));
    expect(e.code).toBe('step_up_required');
    expect(c.events.filter((x) => x.startsWith('backend.sign'))).toEqual([]);
  });

  it('an assertion is single-use', async () => {
    await optIn(c);
    c.chain.pendingRecoveryHashValue = h('pending'); // refused on-chain after the step-up
    const { newConfig, assertion } = await request(c);
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion }))).code).toBe('onchain_recovery_pending');
    c.chain.pendingRecoveryHashValue = `0x${'00'.repeat(32)}`;
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion }))).code).toBe('step_up_required');
  });

  it("another user's passkey does not count, even over the right challenge", async () => {
    await optIn(c);
    const cfg = hybridConfig();
    const newConfig = encodeConfigV2(cfg);
    const { options } = await c.svc.stepUpOptions(c.session, { account: ACCOUNT, action: 'recover', newConfig });
    const u2 = Buffer.from('user-2', 'utf8').toString('base64url');
    const forged = c.authenticator.get({ ...(options as object), allowCredentials: [] } as never, ORIGIN, (cr) => cr.userHandle.toString('base64url') === u2);
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion: forged }))).code).toBe('step_up_required');
  });

  it('an expired step-up challenge is refused', async () => {
    await optIn(c);
    const { newConfig, assertion } = await request(c);
    c.setNow(T0 + 5 * 60 * 1000 + 1);
    expect((await refusal(c.svc.coSign(c.session, { account: ACCOUNT, newConfig, assertion }))).code).toBe('step_up_required');
  });

  it('a subject without a passkey gets step_up_unavailable, never a weaker fallback', async () => {
    const u3 = { sub: 'user-3', sessionId: 'sess-3', ip: '198.51.100.30' };
    const acct = '0x4444444444444444444444444444444444444444';
    const { challenge } = await c.svc.issueChallenge(u3, acct);
    await c.svc.optIn(u3, { account: acct, challenge, signature: '0x12' });
    const e = await refusal(c.svc.stepUpOptions(u3, { account: acct, action: 'opt-out' }));
    expect(e.code).toBe('step_up_unavailable');
  });
});

describe('stepUpBinding cannot be made unbound', () => {
  it('a recover binding needs a config hash; an opt-out binding takes none', () => {
    expect(() => stepUpBinding('recover', ACCOUNT, 40204)).toThrow();
    expect(() => stepUpBinding('opt-out', ACCOUNT, 40204, h('cfg'))).toThrow();
    expect(stepUpBinding('recover', ACCOUNT, 40204, h('a'))).not.toBe(stepUpBinding('recover', ACCOUNT, 40204, h('b')));
    expect(stepUpBinding('recover', ACCOUNT, 40204, h('a'))).not.toBe(stepUpBinding('recover', ACCOUNT, 1, h('a')));
  });
});

describe('audit chain under concurrent appends', () => {
  it('concurrent appends never fork the chain', async () => {
    await Promise.all(Array.from({ length: 12 }, (_, i) => c.store.appendAudit({ actor: 't', action: `a${i}`, account: 'x' }, T0)));
    const v = await c.store.verifyAuditChain();
    expect(v).toMatchObject({ ok: true, count: 12 });
  });
});
