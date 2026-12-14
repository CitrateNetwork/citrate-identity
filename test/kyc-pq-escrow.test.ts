import { describe, expect, it } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';

import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { unwrapDek } from '../src/kyc-crypto.js';
import {
  KycPqEscrow,
  PgPqEscrowStore,
  generateRecoveryKeypair,
  recipientFingerprint,
} from '../src/kyc-pq-escrow.js';
import { InhouseKycProvider } from '../src/kyc-providers/inhouse.js';

/**
 * L9-WP17: every new KYC case DEK gets a post-quantum escrow copy sealed to the owner's offline
 * recovery key, behind KYC_PQ_ESCROW=1. The server can seal, never open.
 */
async function setup(withEscrow: boolean) {
  const db = newDb();
  const pg = db.adapters.createPg();
  const store = new KycCaseStore(new pg.Pool());
  await store.ensureSchema();
  const escrowStore = new PgPqEscrowStore(new pg.Pool());
  await escrowStore.ensureSchema();
  const recovery = generateRecoveryKeypair();
  const master = randomBytes(32);
  const provider = new InhouseKycProvider({
    mode: 'sandbox',
    store,
    masterKey: master,
    sessionSecret: 's',
    webhookSecret: 'wh',
    captureBaseUrl: 'https://x/verify',
    ...(withEscrow ? { pqEscrow: new KycPqEscrow(recovery.publicKey, escrowStore) } : {}),
  });
  return { store, escrowStore, recovery, master, provider };
}

describe('KYC post-quantum escrow (L9-WP17)', () => {
  it('a new case gets an escrow copy that only the recovery seed opens, to the same DEK', async () => {
    const { store, escrowStore, recovery, master, provider } = await setup(true);
    const { applicantId } = await provider.createApplicant({ externalUserId: 'u1', levelHint: 'basic' });
    const e = await escrowStore.get(applicantId);
    expect(e).toBeDefined();
    expect(e!.recipientFp).toBe(recipientFingerprint(recovery.publicKey));
    expect(Buffer.from(e!.sealedB64, 'base64').subarray(0, 4).toString()).toBe('CPE1');
    const c = await store.getCase(applicantId);
    const dek = unwrapDek(c!.wrappedDek, master);
    expect(KycPqEscrow.openWithRecoverySeed(recovery.seed, applicantId, e!.sealedB64).equals(dek)).toBe(true);
  });

  it('a copy does not open with another seed or for another case', async () => {
    const { escrowStore, recovery, provider } = await setup(true);
    const { applicantId } = await provider.createApplicant({ externalUserId: 'u2', levelHint: 'basic' });
    const e = (await escrowStore.get(applicantId))!;
    expect(() => KycPqEscrow.openWithRecoverySeed(generateRecoveryKeypair().seed, applicantId, e.sealedB64)).toThrow();
    expect(() => KycPqEscrow.openWithRecoverySeed(recovery.seed, 'kyc_other', e.sealedB64)).toThrow();
  });

  it('with the flag off nothing is escrowed and cases work as before', async () => {
    const { escrowStore, provider } = await setup(false);
    const { applicantId } = await provider.createApplicant({ externalUserId: 'u3', levelHint: 'basic' });
    expect(await escrowStore.get(applicantId)).toBeUndefined();
  });

  it('a failed escrow write fails the call (fail closed)', async () => {
    const { store, recovery, master } = await setup(false);
    const failing = { put: async () => { throw new Error('db down'); }, get: async () => undefined };
    const provider = new InhouseKycProvider({
      mode: 'sandbox', store, masterKey: master, sessionSecret: 's', webhookSecret: 'wh',
      captureBaseUrl: 'https://x/verify', pqEscrow: new KycPqEscrow(recovery.publicKey, failing),
    });
    await expect(provider.createApplicant({ externalUserId: 'u4', levelHint: 'basic' })).rejects.toThrow('db down');
  });

  it('review: a failed escrow rolls the new case back, so no case exists without an escrow copy', async () => {
    const { store, recovery, master } = await setup(false);
    const failing = { put: async () => { throw new Error('db down'); }, get: async () => undefined };
    const provider = new InhouseKycProvider({
      mode: 'sandbox', store, masterKey: master, sessionSecret: 's', webhookSecret: 'wh',
      captureBaseUrl: 'https://x/verify', pqEscrow: new KycPqEscrow(recovery.publicKey, failing),
    });
    await expect(provider.createApplicant({ externalUserId: 'u5', levelHint: 'basic' })).rejects.toThrow('db down');
    expect(await store.getLatestCaseForUser('u5')).toBeUndefined();
  });

  it('review: an in-flight case without an escrow copy is backfilled when it is reused', async () => {
    const { store, escrowStore, recovery, master } = await setup(false);
    // A case made while escrow was off (or before this change): no copy.
    const plain = new InhouseKycProvider({
      mode: 'sandbox', store, masterKey: master, sessionSecret: 's', webhookSecret: 'wh', captureBaseUrl: 'https://x/verify',
    });
    const { applicantId } = await plain.createApplicant({ externalUserId: 'u6', levelHint: 'basic' });
    expect(await escrowStore.get(applicantId)).toBeUndefined();
    const withEscrow = new InhouseKycProvider({
      mode: 'sandbox', store, masterKey: master, sessionSecret: 's', webhookSecret: 'wh',
      captureBaseUrl: 'https://x/verify', pqEscrow: new KycPqEscrow(recovery.publicKey, escrowStore),
    });
    const again = await withEscrow.createApplicant({ externalUserId: 'u6', levelHint: 'basic' });
    expect(again.applicantId).toBe(applicantId);
    const e = await escrowStore.get(applicantId);
    expect(e).toBeDefined();
    const dek = unwrapDek((await store.getCase(applicantId))!.wrappedDek, master);
    expect(KycPqEscrow.openWithRecoverySeed(recovery.seed, applicantId, e!.sealedB64).equals(dek)).toBe(true);
    // Reusing it again writes nothing new (idempotent).
    await withEscrow.createApplicant({ externalUserId: 'u6', levelHint: 'basic' });
    expect((await escrowStore.get(applicantId))!.sealedB64).toBe(e!.sealedB64);
  });

  it('fromEnv: off by default; on requires a valid recovery public key', () => {
    const s = { put: async () => {}, get: async () => undefined };
    expect(KycPqEscrow.fromEnv({}, s)).toBeUndefined();
    expect(KycPqEscrow.fromEnv({ KYC_PQ_ESCROW: '0' }, s)).toBeUndefined();
    expect(() => KycPqEscrow.fromEnv({ KYC_PQ_ESCROW: '1' }, s)).toThrow(/KYC_PQ_RECOVERY_PUBKEY/);
    expect(() => KycPqEscrow.fromEnv({ KYC_PQ_ESCROW: '1', KYC_PQ_RECOVERY_PUBKEY: randomBytes(64).toString('base64') }, s)).toThrow();
    const pk = generateRecoveryKeypair().publicKey.toString('base64');
    expect(KycPqEscrow.fromEnv({ KYC_PQ_ESCROW: '1', KYC_PQ_RECOVERY_PUBKEY: pk }, s)).toBeInstanceOf(KycPqEscrow);
  });
});
