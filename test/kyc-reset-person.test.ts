import { recordEngineDecision } from './helpers/kyc-engine-decided.js';
import { describe, expect, it, beforeEach } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import { getAddress, keccak256, toHex, type Address } from 'viem';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, openBytes, sealBytes, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import {
  adjudicateCase,
  confirmMoveRevoke,
  resetVerification,
  RESET_RATE_LIMIT,
  type AdjudicationOnePerson,
  type ResetLookup,
} from '../src/admin-kyc-actions.js';
import { DedupGate, DedupIndex, type DedupKeySource } from '../src/kyc-dedup.js';
import { declaredDobReaderOf, documentReaderOf, type DocumentReading } from '../src/kyc-person-link.js';
import { checkKycPerson } from '../src/sbt/eligibility.js';
import { InMemoryRateLimiter } from '../src/auth/rate-limit.js';
import { PgStarkCommitmentStore } from '../src/attestor/stark-commitment-store.js';
import { AttestorClient } from '../src/attestor/attestor-client.js';
import { PgAttestorOutbox } from '../src/attestor/outbox-pg.js';
import { SCOPE_KYC_INDIVIDUAL as KYC_SCOPE } from '../src/attestor/registry-port.js';
import { StarkMembershipService } from '../src/attestor/stark-membership.js';
import { renderAdminKycUI } from '../src/admin-kyc-ui.js';
import { resetRefusalStatus } from '../src/admin-kyc-routes.js';
import { AttestorRegistryModel } from './helpers/attestor-registry-model.js';
import { A, B } from './helpers/stark-vectors.js';

/**
 * KYC-RESET-065: super-admin "Reset verification". A member is flushed out of the KYC system by
 * an identifier (email, identity sub, linked wallet, or case id) and can verify again from
 * scratch: their verified standing ends, their cases are marked revoked (kept), the one-person
 * record that would refuse the same document again is released, the STARK member registration is
 * handed off with the old leaf's revoke HELD for the same super-admin confirm as a move, and
 * paid membership and any token mint are reported, not changed. Synthetic identities only.
 */
const KEY = randomBytes(32);
const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };
const ADA: DocumentReading = { name: 'Testa Personne', dob: '1988-08-08', docNumber: 'TT0000001', issuingCountry: 'FRA' };
const SUPER = 'super-admin-1';
const REASON = 'member asked to start over (support ticket)';
const WALLET = getAddress('0x00000000000000000000000000000000000c0de1');

describe('super-admin reset of a verification (KYC-RESET-065)', () => {
  const master = randomBytes(32);
  let pool: InstanceType<ReturnType<ReturnType<typeof newDb>['adapters']['createPg']>['Pool']>;
  let store: KycCaseStore;
  let audit: KycAuditLog;
  let index: DedupIndex;
  let gate: DedupGate;
  const analyzerReads = new Map<string, { authentic: boolean; extracted?: DocumentReading }>();
  const analyzer = {
    async analyze({ docImage }: { docImage: Buffer }) {
      return analyzerReads.get(docImage.toString('utf8')) ?? { authentic: false };
    },
  };
  const getDek = async (id: string) => {
    const c = await store.getCase(id);
    return c ? unwrapDek(c.wrappedDek, master) : null;
  };
  // The identity lookups (TEST ONLY doubles of the user store and wallet registry).
  const emails = new Map<string, string>();
  const owners = new Map<string, string>();
  const users = new Set<string>();
  let lookupDown = false;
  const lookup: ResetLookup = {
    async subByEmail(email) {
      if (lookupDown) throw new Error('down');
      return emails.get(email.trim().toLowerCase()) ?? null;
    },
    async ownerOfWallet(address) {
      if (lookupDown) throw new Error('down');
      return owners.get(address.toLowerCase()) ?? null;
    },
  };

  beforeEach(async () => {
    const pg = newDb().adapters.createPg();
    pool = new pg.Pool();
    store = new KycCaseStore(pool);
    audit = new KycAuditLog(pool);
    index = new DedupIndex(pool);
    await store.ensureSchema();
    await audit.ensureSchema();
    await index.ensureSchema();
    gate = new DedupGate({ index, keySource });
    analyzerReads.clear();
    emails.clear();
    owners.clear();
    users.clear();
    lookupDown = false;
  });

  const onePerson = (): AdjudicationOnePerson => ({
    gate,
    required: true,
    readDocument: documentReaderOf({ store, getDek, analyzer, openBytes }),
    declaredDob: declaredDobReaderOf({ store, getDek }),
  });

  async function pendingCase(sub: string, reads: DocumentReading) {
    const dek = newDek();
    const c = await store.createCase(sub, wrapDek(dek, master));
    await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name: 'typed', dob: '1970-01-01' }), dek));
    await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from(c.caseId), dek) });
    await store.addEvidence({ caseId: c.caseId, kind: 'other', tier: 3, ciphertext: 'consent' });
    await store.setDecision(c.caseId, { decision: 'needs-review', screeningResult: 'clear', retentionUntil: Date.now() + 864e5 });
    await recordEngineDecision(store, c.caseId);
    await store.setAdultCheck(c.caseId, 'adult', Date.now());
    analyzerReads.set(c.caseId, { authentic: true, extracted: reads });
    return c.caseId;
  }
  const approve = (caseId: string) =>
    adjudicateCase(store, audit, { actor: 'admin-x', caseId, decision: 'verified', reason: 'ok', webhookSecret: 'wh', onePerson: onePerson() });
  /** A verified member, bound to their person. */
  async function verified(sub = 'sub-member', reads = ADA) {
    users.add(sub);
    const id = await pendingCase(sub, reads);
    expect((await approve(id)).ok).toBe(true);
    return id;
  }

  type ResetOpts = Partial<Parameters<typeof resetVerification>[2]>;
  const reset = (identifier: string, extra: ResetOpts = {}) =>
    resetVerification(store, audit, {
      actor: SUPER,
      superAdmins: [SUPER],
      identifier,
      reason: REASON,
      webhookSecret: 'wh',
      gate,
      lookup,
      ...extra,
    });
  const memberGate = (sub: string) => checkKycPerson({ cases: store, dedup: gate }, sub, Date.now());
  const rows = async (action: string) => (await audit.list({ limit: 1000 })).filter((e) => e.action === action);
  const count = async (table: string) => Number((await pool.query(`SELECT count(*)::int AS n FROM ${table}`)).rows[0].n);

  it('by identity sub: the standing ends, the cases are revoked (kept), the person record is released, and the same document verifies again', async () => {
    const id = await verified();
    const personId = (await gate.caseBinding(id))!.personId;
    expect((await memberGate('sub-member')).ok).toBe(true);
    // Before the reset the same document on a new case is refused as a duplicate.
    const blocked = await pendingCase('sub-member-2', ADA);
    expect(await approve(blocked)).toMatchObject({ ok: false, error: 'one_person_check_refused:duplicate-person' });

    const r = await reset('sub-member');
    expect(r).toMatchObject({ ok: true, sub: 'sub-member', matchedBy: 'sub', casesReset: [id] });
    expect(await memberGate('sub-member')).toEqual({ ok: false, code: 'kyc_not_verified' });
    const c = (await store.getCase(id))!;
    expect(c.status).toBe('revoked');
    expect(c.tombstonedAt).toBeUndefined();
    // The one-person record is gone: no person, tag, issuer or link is left for it.
    expect(await gate.caseBinding(id)).toBeNull();
    expect(await index.getPerson(personId)).toBeNull();
    for (const t of ['kyc_dedup_persons', 'kyc_dedup_tags', 'kyc_dedup_case_links']) expect(await count(t), t).toBe(0);

    // The member signs in again and verifies from scratch: a new case passes the one-person check.
    const again = await pendingCase('sub-member', ADA);
    expect(await approve(again)).toMatchObject({ ok: true });
    expect((await memberGate('sub-member')).ok).toBe(true);
    expect(await count('kyc_dedup_persons')).toBe(1);
    // A decision notice for the entitlement path: the reset case is no longer verified.
    expect(r.ok && 'signedWebhooks' in r && r.signedWebhooks.map((w) => JSON.parse(w.body.toString()).kind)).toEqual(['rejected']);
  });

  it('resolves each identifier type to the one account: email, linked wallet, case id', async () => {
    const id = await verified('sub-a');
    emails.set('member@example.test', 'sub-a');
    owners.set(WALLET.toLowerCase(), 'sub-a');
    for (const [identifier, matchedBy] of [
      ['Member@Example.test', 'email'],
      [WALLET, 'wallet'],
      [id, 'case_id'],
      ['sub-a', 'sub'],
    ] as const) {
      expect(await reset(identifier, { preview: true }), identifier).toMatchObject({ ok: true, preview: true, sub: 'sub-a', matchedBy });
    }
    // The email never appears in the result or the audit log.
    expect((await reset('member@example.test')).ok).toBe(true);
    expect(JSON.stringify(await audit.list({ limit: 1000 }))).not.toContain('example.test');
  });

  it('refuses an identifier that leads to more than one account, and one that leads to none', async () => {
    await verified('sub-a');
    // A wallet address that is a subject with its own KYC record AND linked to another account.
    await verified(WALLET.toLowerCase(), { ...ADA, name: 'Other Sample', dob: '1990-01-02', docNumber: 'TT0000002' });
    owners.set(WALLET.toLowerCase(), 'sub-a');
    expect(await reset(WALLET)).toEqual({ ok: false, error: 'identifier_ambiguous' });
    expect(await reset('nobody@example.test')).toEqual({ ok: false, error: 'identifier_not_found' });
    expect(await reset('case_missing')).toEqual({ ok: false, error: 'identifier_not_found' });
    expect(await reset('sub-without-kyc')).toEqual({ ok: false, error: 'identifier_not_found' });
    lookupDown = true;
    expect(await reset('member@example.test')).toEqual({ ok: false, error: 'identity_lookup_unavailable' });
    expect((await memberGate('sub-a')).ok).toBe(true);
  });

  it('refuses while any case of the account is on legal hold; nothing changes', async () => {
    const id = await verified();
    await store.setLegalHold(id, true);
    expect(await reset('sub-member')).toEqual({ ok: false, error: 'legal_hold' });
    expect((await memberGate('sub-member')).ok).toBe(true);
    expect((await store.getCase(id))?.status).toBe('verified');
    expect(await gate.caseBinding(id)).not.toBeNull();
  });

  it('refuses when the same person is verified on another account (a reset never leaves two verified accounts for one person)', async () => {
    const id = await verified('sub-a');
    const personId = (await gate.caseBinding(id))!.personId;
    // Another account's verified case bound to the same person (as a move leaves it, by hand here).
    const other = await pendingCase('sub-b', ADA);
    await store.setDecision(other, { decision: 'verified', screeningResult: 'clear', verifiedAt: Date.now(), expiresAt: Date.now() + 864e5, retentionUntil: Date.now() + 864e5 });
    await index.linkCase(other, personId, Date.now());
    expect(await reset('sub-a')).toEqual({ ok: false, error: 'person_verified_on_other_account' });
    expect((await memberGate('sub-a')).ok).toBe(true);
  });

  it('only a super admin, with a reason; rate limited; a preview writes nothing', async () => {
    await verified();
    expect(await reset('sub-member', { actor: 'admin-x' })).toEqual({ ok: false, error: 'super_admin_required' });
    expect(await reset('sub-member', { superAdmins: [] })).toEqual({ ok: false, error: 'super_admin_required' });
    expect(await reset('sub-member', { reason: 'short' })).toEqual({ ok: false, error: 'reason_required' });
    const before = (await audit.list({ limit: 1000 })).length;
    const p = await reset('sub-member', { preview: true, reason: '' });
    expect(p).toMatchObject({ ok: true, preview: true, sub: 'sub-member', matchedBy: 'sub', verified: true, cases: [{ status: 'verified', legalHold: false }] });
    expect((await audit.list({ limit: 1000 })).length).toBe(before);
    expect((await memberGate('sub-member')).ok).toBe(true);
    const limiter = new InMemoryRateLimiter();
    for (let i = 0; i < RESET_RATE_LIMIT; i++) expect(await reset('sub-member', { limiter, reason: 'short' })).toEqual({ ok: false, error: 'reason_required' });
    expect(await reset('sub-member', { limiter })).toEqual({ ok: false, error: 'rate_limited' });
    expect((await memberGate('sub-member')).ok).toBe(true);
  });

  it('a super admin cannot reset their own account (by subject or a recorded link) unless KYC_SUPER_ADMIN_SELF_MOVE is on', async () => {
    const id = await verified('sub-member');
    // By subject.
    expect(await reset('sub-member', { actor: 'sub-member', superAdmins: ['sub-member'] })).toEqual({ ok: false, error: 'self_reset_refused' });
    // By a recorded link: the super admin and the member share a wallet.
    const linked = {
      walletsOf: async (sub: string) => (sub === 'sub-member' || sub === SUPER ? [WALLET] : []),
      ownerOf: async () => null,
    };
    expect(await reset('sub-member', { linkage: linked })).toEqual({ ok: false, error: 'self_reset_refused' });
    // A link source that cannot be read refuses (fail closed).
    const down = { walletsOf: async () => { throw new Error('down'); }, ownerOf: async () => null };
    expect(await reset('sub-member', { linkage: down })).toEqual({ ok: false, error: 'self_reset_check_unavailable' });
    // Newest first.
    expect((await audit.list({ caseId: id, limit: 1000 })).filter((e) => e.action === 'kyc.person.reset.refused').map((e) => e.detail?.['error'])).toEqual([
      'self_reset_check_unavailable',
      'self_reset_refused',
      'self_reset_refused',
    ]);
    expect((await memberGate('sub-member')).ok).toBe(true);
    // The same flag as the move (Rule 9) allows it, and the row says so.
    expect(await reset('sub-member', { actor: 'sub-member', superAdmins: ['sub-member'], allowSelfReset: true })).toMatchObject({ ok: true });
    expect((await rows('kyc.person.reset'))[0]!.detail).toMatchObject({ selfReset: true });
    expect(resetRefusalStatus('self_reset_refused')).toBe(403);
    expect(resetRefusalStatus('self_reset_check_unavailable')).toBe(503);
    expect(renderAdminKycUI('tok', { superAdmin: true })).toContain('self_reset_refused');
  });

  it('is idempotent: a second reset of the same account changes nothing and says so', async () => {
    await verified();
    expect((await reset('sub-member')).ok).toBe(true);
    const n = (await audit.list({ limit: 1000 })).length;
    expect(await reset('sub-member')).toMatchObject({ ok: true, alreadyReset: true, sub: 'sub-member' });
    expect((await audit.list({ limit: 1000 })).length).toBe(n);
  });

  it('writes one kyc.person.reset row with hashed refs and no PII, and the chain verifies', async () => {
    const id = await verified();
    const personId = (await gate.caseBinding(id))!.personId;
    expect((await reset('sub-member')).ok).toBe(true);
    const [row, ...more] = await rows('kyc.person.reset');
    expect(more).toEqual([]);
    expect(row!.actor).toBe(SUPER);
    expect(row!.caseId).toBe(id);
    expect(row!.detail).toMatchObject({ sub: 'sub-member', matchedBy: 'sub', caseIds: [id], reason: REASON, personRefs: [keccak256(toHex(personId))] });
    const text = JSON.stringify(await audit.list({ limit: 1000 }));
    expect(text).not.toContain('Testa');
    expect(text).not.toContain(personId);
    expect((await audit.verifyChain()).ok).toBe(true);
  });

  it('reports (does not change) paid membership and the token mint', async () => {
    await verified();
    const paid = { check: async () => 'paid' as const };
    const r = await reset('sub-member', { paid });
    expect(r).toMatchObject({ ok: true, paidMembership: 'paid', accountMember: { tokenMint: 'unknown' }, followUp: expect.arrayContaining(['paid_membership_kept']) });
  });

  describe('the STARK member registration: handed off, the old leaf revoke held until the super-admin confirm', () => {
    const ATT: Address = getAddress('0x00000000000000000000000000000000000a77e5');
    async function attestor() {
      const model = new AttestorRegistryModel();
      model.addAttestor(ATT, KYC_SCOPE);
      const outbox = new PgAttestorOutbox(pool as never, ATT);
      await outbox.ensureSchema();
      const stark = new PgStarkCommitmentStore(pool);
      await stark.ensureSchema();
      const client = AttestorClient.create({ attestor: ATT, registry: model.port(ATT), outbox, options: { maxAttempts: 2, sleep: async () => undefined } });
      const svc = new StarkMembershipService({
        paid: { check: async () => 'paid' },
        config: { batch: 1, flushMs: 1, rotateMinMs: 0 },
        client,
        outbox,
        store: stark,
        cases: store,
        dedup: gate,
        audit,
      });
      return { svc, model, outbox, stark };
    }

    it('the registration row leaves, the old leaf stays live until confirm, the confirm sends once, and the member registers again after re-verifying', async () => {
      const a = await attestor();
      const id = await verified();
      await a.svc.register('sub-member', A, false);
      await a.svc.tick();
      const tree = () => a.model.tree(ATT, KYC_SCOPE);

      const r = await reset('sub-member');
      expect(r).toMatchObject({ ok: true, registrationHandover: { handedOver: true, pendingRevokes: 1 }, followUp: expect.arrayContaining(['old_leaf_revoke_pending_confirm']) });
      expect(await a.stark.getBySub('sub-member')).toBeNull();
      await a.svc.tick();
      expect(tree().leaves.get(A.toLowerCase() as never)).toEqual({ revoked: false });
      expect((await a.outbox.pending(KYC_SCOPE)).revokes).toEqual([]);

      // The same confirm as a move (Rule 9), keyed by the reset's case.
      const c1 = await confirmMoveRevoke(store, audit, { actor: SUPER, superAdmins: [SUPER], toCaseId: id, attestor: a.svc });
      expect(c1).toMatchObject({ ok: true, alreadyConfirmed: false, revokes: [{ outcome: 'queued' }] });
      await a.svc.tick();
      expect(tree().leaves.get(A.toLowerCase() as never)).toEqual({ revoked: true });
      const c2 = await confirmMoveRevoke(store, audit, { actor: SUPER, superAdmins: [SUPER], toCaseId: id, attestor: a.svc });
      expect(c2).toMatchObject({ ok: true, alreadyConfirmed: true });
      await a.svc.tick();
      expect(tree().state.revoked).toBe(1n);

      // Re-verification, then a fresh registration for the same account.
      const again = await pendingCase('sub-member', ADA);
      expect((await approve(again)).ok).toBe(true);
      await a.svc.register('sub-member', B, false);
      await a.svc.tick();
      expect(tree().leaves.get(B.toLowerCase() as never)).toEqual({ revoked: false });
      expect((await audit.verifyChain()).ok).toBe(true);
    });
  });

  it('status codes and the console: search box, preview before the confirm, the script parses', () => {
    expect(resetRefusalStatus('identifier_not_found')).toBe(404);
    expect(resetRefusalStatus('identifier_ambiguous')).toBe(409);
    expect(resetRefusalStatus('legal_hold')).toBe(409);
    expect(resetRefusalStatus('super_admin_required')).toBe(403);
    expect(resetRefusalStatus('rate_limited')).toBe(429);
    expect(resetRefusalStatus('identity_lookup_unavailable')).toBe(503);
    expect(renderAdminKycUI('tok')).not.toContain('id="reset-identifier"');
    const html = renderAdminKycUI('tok', { superAdmin: true });
    expect(html).toContain('id="reset-identifier"');
    expect(html).toContain('/admin/kyc/reset-person');
    expect(html).toContain('identifier_ambiguous');
    const script = html.slice(html.indexOf('<script>') + '<script>'.length, html.indexOf('</script>'));
    expect(() => new Function(script)).not.toThrow();
  });
});
