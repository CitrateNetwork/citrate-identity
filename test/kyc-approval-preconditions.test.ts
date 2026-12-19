import { beforeEach, describe, expect, it } from 'vitest';
import { newDb } from 'pg-mem';
import { randomBytes } from 'node:crypto';
import { KycCaseStore, captureEvidenceIds, type FaceMatch } from '../src/kyc-cases-pg.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, openBytes, sealBytes, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import { adjudicateCase, bindVerifiedCaseToPerson, type AdjudicationOnePerson } from '../src/admin-kyc-actions.js';
import { DedupGate, DedupIndex, type DedupKeySource } from '../src/kyc-dedup.js';
import { declaredDobReaderOf, documentReaderOf, isRecognisedNonProduction, reviewerReadingMode, type DocumentReading } from '../src/kyc-person-link.js';
import { InhouseKycProvider } from '../src/kyc-providers/inhouse.js';
import { reviewerReadingEnabled } from '../src/admin-kyc-routes.js';
import { VerificationEngine } from '../src/kyc-engine.js';
import { backfillApply, backfillDryRun } from '../src/kyc-person-backfill.js';
import { verifyAuditChainReadOnly } from '../src/kyc-audit-verify.js';
import { renderAdminKycUI } from '../src/admin-kyc-ui.js';
import { sameMember, subjectLinkageOf, type SubjectLinkage } from '../src/kyc-subject-link.js';
import { InMemoryWalletRegistry } from '../src/identity-registry.js';

/**
 * Hardening of the hand-approval path (synthetic identities only):
 *   - an approval is an approval of the engine's decision on what is stored now;
 *   - the own-case rule follows the links the service records between subjects;
 *   - the reviewer-reading switch is accepted only in a named non-production environment;
 *   - the decision webhook never rewrites a decided case;
 *   - the backfill operator is a known admin, never the case's member, and reports cases that
 *     were approved by their own member instead of binding them.
 */
const KEY = randomBytes(32);
const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };

describe('hand approval preconditions', () => {
  const master = randomBytes(32);
  let pool: InstanceType<ReturnType<ReturnType<typeof newDb>['adapters']['createPg']>['Pool']>;
  let store: KycCaseStore;
  let audit: KycAuditLog;
  let index: DedupIndex;
  let gate: DedupGate;
  const reads = new Map<string, DocumentReading>();
  const analyzer = {
    async analyze({ docImage }: { docImage: Buffer }) {
      const extracted = reads.get(docImage.toString('utf8'));
      return extracted ? { authentic: true, extracted } : { authentic: false };
    },
  };
  const getDek = async (id: string) => {
    const c = await store.getCase(id);
    return c ? unwrapDek(c.wrappedDek, master) : null;
  };
  const onePerson = (): AdjudicationOnePerson => ({
    gate,
    required: true,
    readDocument: documentReaderOf({ store, getDek, analyzer, openBytes }),
    declaredDob: declaredDobReaderOf({ store, getDek }),
  });
  const approve = (caseId: string, actor = 'admin-1', linkage?: SubjectLinkage) =>
    adjudicateCase(store, audit, { actor, caseId, decision: 'verified', reason: 'manual review', webhookSecret: 'wh', onePerson: onePerson(), ...(linkage ? { linkage } : {}) });
  const count = async (table: string) => Number((await pool.query(`SELECT count(*)::int AS n FROM ${table}`)).rows[0].n);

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
    reads.clear();
  });

  let n = 0;
  /**
   * A case in a chosen state. `engine` says whether the engine decided it and recorded what it
   * decided on (the default: yes, with a passing face match and a clear screening).
   */
  async function mk(
    sub: string,
    o: {
      decision?: 'needs-review' | 'rejected' | 'verified' | 'none';
      engine?: false | { faceMatch?: FaceMatch; screening?: string };
      reading?: DocumentReading;
      verifiedAt?: number;
      expiresAt?: number;
    } = {},
  ) {
    const dek = newDek();
    const c = await store.createCase(sub, wrapDek(dek, master));
    await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name: 'x', dob: '1970-01-01' }), dek));
    const doc = await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from(c.caseId), dek) });
    await store.addEvidence({ caseId: c.caseId, kind: 'liveness', tier: 2, ciphertext: sealBytes(Buffer.from('face'), dek) });
    n++;
    reads.set(c.caseId, o.reading ?? { name: `Sample Human${n}`, dob: '1988-08-08', docNumber: `ZZ${n}00000`, issuingCountry: 'FRA' });
    const d = o.decision ?? 'needs-review';
    const engine = o.engine === false ? undefined : { faceMatch: 'pass' as FaceMatch, screening: 'clear', ...(o.engine ?? {}) };
    const now = Date.now();
    if (d === 'verified') {
      const t = o.verifiedAt ?? now - 864e5;
      await store.setDecision(c.caseId, { decision: 'verified', screeningResult: engine?.screening, verifiedAt: t, expiresAt: o.expiresAt ?? t + 365 * 864e5, retentionUntil: t + 365 * 864e5 });
    } else if (d !== 'none') {
      await store.setDecision(c.caseId, { decision: d, screeningResult: engine?.screening, retentionUntil: now + 864e5 });
    } else {
      await store.setStatus(c.caseId, 'pending');
    }
    if (engine && d !== 'none') {
      await store.setAdultCheck(c.caseId, 'adult', now);
      await store.destroyBiometricsForCase(c.caseId, now);
      await store.setDecisionEvidence(c.caseId, { evidenceIds: captureEvidenceIds(await store.listEvidence(c.caseId)), documentId: doc.evidenceId, faceMatch: engine.faceMatch }, now);
    }
    return { caseId: c.caseId, dek, documentId: doc.evidenceId };
  }
  const statusOf = async (id: string) => (await store.getCase(id))?.status;

  describe('an approval needs the engine decision on what is stored now', () => {
    it('approves a case the engine sent to review, with a passing face match, unchanged since', async () => {
      const c = await mk('sub-ok');
      const r = await approve(c.caseId);
      expect(r.ok).toBe(true);
      expect(await statusOf(c.caseId)).toBe('verified');
      expect((await gate.caseBinding(c.caseId))?.status).toBe('live');
    });

    it('refuses a rejected case and leaves it rejected', async () => {
      const c = await mk('sub-rej', { decision: 'rejected' });
      expect(await approve(c.caseId)).toEqual({ ok: false, error: 'case_rejected' });
      expect(await statusOf(c.caseId)).toBe('rejected');
      expect(await count('kyc_dedup_persons')).toBe(0);
    });

    it('refuses a case the engine never decided', async () => {
      const never = await mk('sub-never', { decision: 'none', engine: false });
      expect(await approve(never.caseId)).toEqual({ ok: false, error: 'engine_decision_required' });
      // A decision with no record of what it was made on is not an engine decision on record.
      const noRecord = await mk('sub-norecord', { engine: false });
      expect(await approve(noRecord.caseId)).toEqual({ ok: false, error: 'engine_decision_required' });
      for (const id of [never.caseId, noRecord.caseId]) expect(await statusOf(id)).toBe('pending');
      expect(await count('kyc_dedup_persons')).toBe(0);
    });

    it('refuses a screening hit', async () => {
      const c = await mk('sub-hit', { engine: { screening: 'hit' } });
      expect(await approve(c.caseId)).toEqual({ ok: false, error: 'screening_hit_not_approvable' });
      expect(await statusOf(c.caseId)).toBe('pending');
    });

    it('still lets a reviewer confirm a weak screening match', async () => {
      const c = await mk('sub-weak', { engine: { screening: 'review' } });
      expect((await approve(c.caseId)).ok).toBe(true);
    });

    it('refuses when the engine face match did not pass or did not run', async () => {
      for (const faceMatch of ['fail', 'none'] as const) {
        const c = await mk(`sub-face-${faceMatch}`, { engine: { faceMatch } });
        expect(await approve(c.caseId)).toEqual({ ok: false, error: 'face_match_required' });
        expect(await statusOf(c.caseId)).toBe('pending');
      }
      expect(await count('kyc_dedup_persons')).toBe(0);
    });

    it('refuses, with its own reason, when the face match could not run because the service was unavailable', async () => {
      const c = await mk('sub-face-unavailable', { engine: { faceMatch: 'unavailable' } });
      expect((await store.getDecisionEvidence(c.caseId))?.faceMatch).toBe('unavailable');
      expect(await approve(c.caseId)).toEqual({ ok: false, error: 'face_match_unavailable' });
      expect(await statusOf(c.caseId)).toBe('pending');
      expect(await count('kyc_dedup_persons')).toBe(0);
    });

    it('reads an unknown stored face match value as not run', async () => {
      const c = await mk('sub-face-odd', { engine: { faceMatch: 'pass' } });
      await pool.query(`UPDATE kyc_decision_evidence SET face_match = 'maybe' WHERE case_id = '${c.caseId}'`);
      expect((await store.getDecisionEvidence(c.caseId))?.faceMatch).toBe('none');
      expect(await approve(c.caseId)).toEqual({ ok: false, error: 'face_match_required' });
    });

    it('refuses when the stored document is not the one the engine decided on', async () => {
      const other: DocumentReading = { name: 'Another Sample', dob: '1975-05-05', docNumber: 'VV1234567', issuingCountry: 'FRA' };
      const c = await mk('sub-changed');
      await pool.query(`UPDATE kyc_evidence SET ciphertext = NULL, destroyed_at = $2 WHERE case_id = $1 AND kind = 'document'`, [c.caseId, Date.now()]);
      await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from('second-document'), c.dek) });
      reads.set('second-document', other);

      expect(await approve(c.caseId)).toEqual({ ok: false, error: 'evidence_changed_since_decision' });
      expect(await statusOf(c.caseId)).toBe('pending');
      expect(await count('kyc_dedup_persons')).toBe(0);
      // The holder of the second document is not affected by the refused approval.
      const holder = await mk('sub-holder', { reading: other });
      expect((await approve(holder.caseId)).ok).toBe(true);
    });

    it('refuses when any capture evidence was added after the decision', async () => {
      const c = await mk('sub-added');
      await store.addEvidence({ caseId: c.caseId, kind: 'selfie', tier: 2, ciphertext: sealBytes(Buffer.from('later'), c.dek) });
      expect(await approve(c.caseId)).toEqual({ ok: false, error: 'evidence_changed_since_decision' });
    });

    it('records each refusal in the audit log, with the code only', async () => {
      const c = await mk('sub-audit', { engine: { faceMatch: 'fail' } });
      await approve(c.caseId);
      const rows = (await audit.list({ caseId: c.caseId })).filter((r) => r.action === 'case.adjudicate.refused');
      expect(rows).toHaveLength(1);
      expect(rows[0].detail).toEqual({ decision: 'verified', error: 'face_match_required' });
    });

    it('an already verified case is bound only with the engine results on record, like the backfill', async () => {
      const never = await mk('sub-v-never', { decision: 'verified', engine: false });
      expect(await approve(never.caseId)).toEqual({ ok: false, error: 'engine_never_ran' });
      expect(await count('kyc_dedup_persons')).toBe(0);
    });

    it('an already verified case whose capture evidence is newer than its decision is not bound', async () => {
      const c = await mk('sub-v-changed', { decision: 'verified' });
      await store.clearDecisionEvidence(c.caseId); // verified before decisions recorded their evidence
      await new Promise((r) => setTimeout(r, 5));
      await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from(c.caseId), c.dek) });
      expect(await approve(c.caseId)).toEqual({ ok: false, error: 'evidence_changed_since_decision' });
      const b = await bindVerifiedCaseToPerson(store, audit, { actor: 'admin-operator', caseId: c.caseId, onePerson: onePerson() });
      expect(b).toEqual({ ok: false, error: 'evidence_changed_since_decision' });
      expect(await count('kyc_dedup_persons')).toBe(0);
    });

    it('the engine records what it decided on, and that record admits the approval', async () => {
      const dek = newDek();
      const c = await store.createCase('sub-engine', wrapDek(dek, master));
      await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name: 'Sample Engine', dob: '1988-08-08' }), dek));
      const doc = await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from(c.caseId), dek) });
      await store.addEvidence({ caseId: c.caseId, kind: 'liveness', tier: 2, ciphertext: sealBytes(Buffer.from('face'), dek) });
      reads.set(c.caseId, { name: 'Sample Engine', dob: '1988-08-08', docNumber: 'EE0000001', issuingCountry: 'FRA' });
      const engine = new VerificationEngine({
        store,
        getDek,
        // A weak screening match: the engine sends the case to review.
        screener: { screen: () => ({ result: 'review', hits: [], reviewReason: 'weak match' }) } as never,
        webhookSecret: 'wh',
        document: analyzer,
        liveness: { analyze: async () => ({ pass: true, confidence: 0.99 }) },
        dedup: gate,
      });
      const r = await engine.runCase(c.caseId);
      expect(r?.decision).toBe('needs-review');
      expect(r?.recorded).toBe(true);
      const rec = await store.getDecisionEvidence(c.caseId);
      expect(rec?.documentId).toBe(doc.evidenceId);
      expect(rec?.faceMatch).toBe('pass');
      expect(rec?.evidenceIds).toEqual(captureEvidenceIds(await store.listEvidence(c.caseId)));
      expect((await approve(c.caseId)).ok).toBe(true);
    });

    it('the engine records an unavailable face-match service as unavailable, not as a failed match', async () => {
      const dek = newDek();
      const c = await store.createCase('sub-engine-down', wrapDek(dek, master));
      await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name: 'Sample Down', dob: '1988-08-08' }), dek));
      await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from(c.caseId), dek) });
      await store.addEvidence({ caseId: c.caseId, kind: 'liveness', tier: 2, ciphertext: sealBytes(Buffer.from('face'), dek) });
      reads.set(c.caseId, { name: 'Sample Down', dob: '1988-08-08', docNumber: 'DD0000001', issuingCountry: 'FRA' });
      const engine = new VerificationEngine({
        store,
        getDek,
        screener: { screen: () => ({ result: 'clear', hits: [] }) } as never,
        webhookSecret: 'wh',
        document: analyzer,
        liveness: {
          analyze: async () => ({ pass: false, confidence: 0, requiresReview: true, unavailable: true, reason: 'liveness backend unavailable: fetch failed' }),
        },
        dedup: gate,
      });
      const r = await engine.runCase(c.caseId);
      expect(r?.decision).toBe('needs-review');
      expect(r?.recorded).toBe(true);
      expect((await store.getDecisionEvidence(c.caseId))?.faceMatch).toBe('unavailable');
      expect(await approve(c.caseId)).toEqual({ ok: false, error: 'face_match_unavailable' });
      expect(await statusOf(c.caseId)).toBe('pending');
    });
  });

  describe('the engine writes only what is still true under the case lock', () => {
    function engineWith(onAnalyze: () => Promise<void>) {
      return new VerificationEngine({
        store,
        getDek,
        screener: { screen: () => ({ result: 'clear', hits: [] }) } as never,
        webhookSecret: 'wh',
        document: {
          async analyze(input: { docImage: Buffer }) {
            await onAnalyze();
            return analyzer.analyze(input);
          },
        },
        liveness: { analyze: async () => ({ pass: true, confidence: 0.99 }) },
        dedup: gate,
      });
    }
    async function captured(sub: string) {
      const dek = newDek();
      const c = await store.createCase(sub, wrapDek(dek, master));
      await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ name: 'Sample Run', dob: '1988-08-08' }), dek));
      await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from(c.caseId), dek) });
      await store.addEvidence({ caseId: c.caseId, kind: 'liveness', tier: 2, ciphertext: sealBytes(Buffer.from('face'), dek) });
      await store.setStatus(c.caseId, 'pending');
      n++;
      reads.set(c.caseId, { name: 'Sample Run', dob: '1988-08-08', docNumber: `RR${n}00000`, issuingCountry: 'FRA' });
      return { caseId: c.caseId, dek };
    }

    it('a decision recorded while the analyzers ran is not overwritten', async () => {
      const c = await captured('sub-race-decided');
      const engine = engineWith(async () => {
        await store.setDecision(c.caseId, { decision: 'rejected', retentionUntil: Date.now() + 864e5 });
      });
      const r = await engine.runCase(c.caseId);
      expect(r?.recorded).toBe(false);
      const after = await store.getCase(c.caseId);
      expect(after?.status).toBe('rejected');
      expect(after?.decision).toBe('rejected');
      expect(await count('kyc_dedup_persons')).toBe(0);
      expect(await store.getDecisionEvidence(c.caseId)).toBeNull();
    });

    it('a capture that changed while the analyzers ran is not decided by that run', async () => {
      const c = await captured('sub-race-evidence');
      const engine = engineWith(async () => {
        await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from('newer'), c.dek) });
      });
      const r = await engine.runCase(c.caseId);
      expect(r?.recorded).toBe(false);
      const after = await store.getCase(c.caseId);
      expect(after?.status).toBe('pending');
      expect(after?.decision).toBeUndefined();
      expect(await store.getAdultCheck(c.caseId)).toBeNull();
      // The face capture of the newer attempt is still there for the run that follows.
      expect((await store.listEvidence(c.caseId)).some((e) => e.kind === 'liveness' && e.ciphertext)).toBe(true);
    });

    it('a run on a case that already holds a final decision writes nothing', async () => {
      const v = await mk('sub-final', { decision: 'verified' });
      const before = await store.getCase(v.caseId);
      const r = await engineWith(async () => undefined).runCase(v.caseId);
      expect(r?.recorded).toBe(false);
      expect(await store.getCase(v.caseId)).toEqual(before);
    });
  });

  describe('the decision webhook never rewrites a decided case', () => {
    const provider = () => new InhouseKycProvider({ mode: 'sandbox', store, masterKey: master, sessionSecret: 's', webhookSecret: 'wh', captureBaseUrl: 'https://auth.test/verify' } as never);

    it('a redelivered verified event leaves verifiedAt and expiresAt exactly as stored, for any stored expiry', async () => {
      const t = Date.now() - 3_600_000;
      for (const days of [1, 30, 365, 400]) {
        const v = await mk(`sub-exp-${days}`, { decision: 'verified', verifiedAt: t, expiresAt: t + days * 864e5 });
        const before = await store.getCase(v.caseId);
        const r = await approve(v.caseId);
        expect(r.ok).toBe(true);
        if (!r.ok) continue;
        const p = provider();
        expect(p.verifyWebhook(r.signedWebhook.headers, r.signedWebhook.body)).toBe(true);
        for (let i = 0; i < 3; i++) await p.parseWebhookEvent(r.signedWebhook.body);
        // An event with another time changes nothing either.
        await p.parseWebhookEvent(p.buildSignedWebhook({ caseId: v.caseId, kind: 'verified', occurredAt: Date.now() }).body);
        const after = await store.getCase(v.caseId);
        expect(after?.verifiedAt).toBe(before?.verifiedAt);
        expect(after?.expiresAt).toBe(before?.expiresAt);
        expect(after?.decisionAt).toBe(before?.decisionAt);
      }
    });

    it('a late event never replaces the stored decision, and reports the stored one', async () => {
      const p = provider();
      const rej = await mk('sub-late-v', { decision: 'rejected' });
      const e1 = await p.parseWebhookEvent(p.buildSignedWebhook({ caseId: rej.caseId, kind: 'verified', occurredAt: Date.now() }).body);
      expect(e1.kind).toBe('rejected');
      expect(await statusOf(rej.caseId)).toBe('rejected');

      const ver = await mk('sub-late-r', { decision: 'verified' });
      const before = await store.getCase(ver.caseId);
      for (const kind of ['rejected', 'pending', 'reset'] as const) {
        const e = await p.parseWebhookEvent(p.buildSignedWebhook({ caseId: ver.caseId, kind, occurredAt: Date.now() }).body);
        expect(e.kind).toBe('verified');
        expect(e.occurredAt).toBe(before?.verifiedAt);
      }
      expect(await store.getCase(ver.caseId)).toEqual(before);
    });

    it('a case still waiting takes its state from the event, as before', async () => {
      const p = provider();
      const c = await mk('sub-waiting', { decision: 'none', engine: false });
      const e = await p.parseWebhookEvent(p.buildSignedWebhook({ caseId: c.caseId, kind: 'verified', occurredAt: 1_800_000_000_000 }).body);
      expect(e.kind).toBe('verified');
      expect((await store.getCase(c.caseId))?.verifiedAt).toBe(1_800_000_000_000);
    });
  });

  describe('the own-case rule follows recorded links between subjects', () => {
    const ACCOUNT = '7f0c2f6e-1111-4222-8333-444455556666';
    const WALLET = '0xAbCd000000000000000000000000000000000002';
    const OTHER_WALLET = '0xAbCd000000000000000000000000000000000003';

    it('refuses an admin signed in as a wallet linked to the account the case belongs to, and the reverse', async () => {
      const registry = new InMemoryWalletRegistry();
      await registry.link(ACCOUNT, WALLET);
      const linkage = subjectLinkageOf({ registry });

      const mine = await mk(ACCOUNT);
      expect(await approve(mine.caseId, WALLET.toLowerCase(), linkage)).toEqual({ ok: false, error: 'self_adjudication_refused' });
      const walletCase = await mk(WALLET);
      expect(await approve(walletCase.caseId, ACCOUNT, linkage)).toEqual({ ok: false, error: 'self_adjudication_refused' });
      // Rejecting one's own case is refused too.
      const rej = await adjudicateCase(store, audit, { actor: WALLET, caseId: mine.caseId, decision: 'rejected', reason: 'r', webhookSecret: 'wh', onePerson: { required: false }, linkage });
      expect(rej).toEqual({ ok: false, error: 'self_adjudication_refused' });
      for (const id of [mine.caseId, walletCase.caseId]) expect(await statusOf(id)).toBe('pending');
    });

    it('follows the bound wallet of the user store and two wallets of one account', async () => {
      const registry = new InMemoryWalletRegistry();
      await registry.link(ACCOUNT, WALLET);
      await registry.link(ACCOUNT, OTHER_WALLET);
      expect(await sameMember(WALLET, OTHER_WALLET, subjectLinkageOf({ registry }))).toBe('same');
      const users = { findById: async (id: string) => (id === 'acct-2' ? { primaryWallet: OTHER_WALLET.toLowerCase() } : undefined) };
      expect(await sameMember('acct-2', OTHER_WALLET, subjectLinkageOf({ registry: new InMemoryWalletRegistry(), users }))).toBe('same');
    });

    it('an admin with no recorded link to the member decides the case', async () => {
      const registry = new InMemoryWalletRegistry();
      await registry.link('someone-else', WALLET);
      const c = await mk(ACCOUNT);
      expect((await approve(c.caseId, 'admin-1', subjectLinkageOf({ registry }))).ok).toBe(true);
    });

    it('refuses when the links cannot be read', async () => {
      const broken: SubjectLinkage = {
        walletsOf: async () => {
          throw new Error('registry down');
        },
        ownerOf: async () => null,
      };
      const c = await mk(ACCOUNT);
      expect(await approve(c.caseId, 'admin-1', broken)).toEqual({ ok: false, error: 'self_adjudication_check_unavailable' });
      expect(await statusOf(c.caseId)).toBe('pending');
    });

    it('says what it cannot know: two subjects with no recorded link are different', async () => {
      expect(await sameMember('acct-a', 'acct-b', subjectLinkageOf({ registry: new InMemoryWalletRegistry() }))).toBe('different');
    });
  });

  describe('the reviewer-reading switch needs a named non-production environment', () => {
    const on = { KYC_REVIEWER_READING: 'on' };
    it('is accepted only for NODE_ENV test or development', () => {
      for (const NODE_ENV of ['test', 'development', ' Test ', 'DEVELOPMENT']) {
        expect(reviewerReadingMode({ ...on, NODE_ENV })).toBe('on');
        expect(reviewerReadingEnabled({ ...on, NODE_ENV })).toBe(true);
      }
      expect(reviewerReadingMode({ ...on, NODE_ENV: 'test', CITRATE_ENV: 'development' })).toBe('on');
    });

    it('is refused when the environment is unset, empty, unknown or production in any spelling', () => {
      const refused: NodeJS.ProcessEnv[] = [
        {},
        { NODE_ENV: '' },
        { NODE_ENV: 'production' },
        { NODE_ENV: 'Production' },
        { NODE_ENV: 'production ' },
        { NODE_ENV: 'prod' },
        { NODE_ENV: 'staging' },
        { NODE_ENV: 'qa' },
        { CITRATE_ENV: 'production' },
        { NODE_ENV: 'development', CITRATE_ENV: 'production' },
        { NODE_ENV: 'test', CITRATE_ENV: 'Production ' },
        { NODE_ENV: 'test', CITRATE_ENV: 'staging' },
      ];
      for (const env of refused) {
        expect(isRecognisedNonProduction(env)).toBe(false);
        expect(() => reviewerReadingMode({ ...on, ...env })).toThrow(/refused in production/);
        expect(reviewerReadingEnabled({ ...on, ...env })).toBe(false);
        // Without the opt-in it is simply off everywhere.
        expect(reviewerReadingMode(env)).toBe('off');
      }
    });
  });

  describe('the backfill operator', () => {
    const base = () => ({
      pool,
      store,
      audit,
      gate,
      readDocument: documentReaderOf({ store, getDek, analyzer, openBytes }),
      adminSubs: ['admin-1', 'admin-2'],
    });

    it('must be one of the admin subjects', async () => {
      await mk('sub-b1', { decision: 'verified' });
      await expect(backfillApply({ ...base(), operator: 'somebody', expect: 1 })).rejects.toThrow(/not one of the admin subjects/);
      expect(await count('kyc_dedup_persons')).toBe(0);
    });

    it('never binds a case of the operator, by subject or by a recorded link', async () => {
      const registry = new InMemoryWalletRegistry();
      await registry.link('admin-2', '0xabcd000000000000000000000000000000000009');
      const own = await mk('admin-2', { decision: 'verified' });
      const linked = await mk('0xabcd000000000000000000000000000000000009', { decision: 'verified' });
      const other = await mk('sub-b2', { decision: 'verified' });
      const linkage = subjectLinkageOf({ registry });

      const r1 = await backfillApply({ ...base(), operator: 'admin-2', expect: 3, linkage });
      expect(r1.result.refused).toEqual({ operator_is_case_owner: 2 });
      expect(r1.result.bound).toEqual({ 'new-person': 1 });
      expect((await gate.caseBinding(other.caseId))?.status).toBe('live');
      for (const c of [own, linked]) expect(await gate.caseBinding(c.caseId)).toBeFalsy();

      // Another admin binds them.
      const r2 = await backfillApply({ ...base(), operator: 'admin-1', expect: 2, linkage });
      expect(r2.result.refused).toEqual({});
      expect(r2.result.bound).toEqual({ 'new-person': 2 });
    });

    it('reports a case approved by its own member and leaves it exactly as it is', async () => {
      const self = await mk('sub-self', { decision: 'verified' });
      await audit.record({ actor: 'sub-self', action: 'case.adjudicate', caseId: self.caseId, detail: { decision: 'verified', reason: 'approved by admin' } });
      const fine = await mk('sub-fine', { decision: 'verified' });
      await audit.record({ actor: 'admin-2', action: 'case.adjudicate', caseId: fine.caseId, detail: { decision: 'verified', reason: 'approved by admin' } });
      const before = await store.getCase(self.caseId);

      expect((await backfillDryRun(pool)).candidates_self_approved).toBe(1);
      const r = await backfillApply({ ...base(), operator: 'admin-1', expect: 2 });
      expect(r.result.refused['self_approved_not_bound']).toBe(1);
      expect(r.result.bound['new-person']).toBe(1);
      expect(await gate.caseBinding(self.caseId)).toBeFalsy();
      expect(await store.getCase(self.caseId)).toEqual(before);
      expect((await audit.list({ caseId: self.caseId })).some((e) => e.action === 'case.person.backfill')).toBe(false);
    });

    it('reports the audit chain before and after the run', async () => {
      await mk('sub-chain', { decision: 'verified' });
      const r = await backfillApply({ ...base(), operator: 'admin-1', expect: 1 });
      expect(r.chain.before).toEqual({ ok: true, count: 0, breaks: 0 });
      expect(r.chain.after).toEqual({ ok: true, count: 1, breaks: 0 });
    });
  });

  describe('the chain verification command', () => {
    it('is read-only and reports ok, the count and the number of breaks', async () => {
      for (let i = 0; i < 5; i++) await audit.record({ actor: 'a', action: 'case.view', caseId: `c${i}` });
      expect(await verifyAuditChainReadOnly(pool)).toEqual({ ok: true, count: 5, breaks: 0 });
      const rows = await count('kyc_audit');
      await pool.query(`UPDATE kyc_audit SET actor = 'changed' WHERE action = 'case.view' AND case_id = 'c2'`);
      const v = await verifyAuditChainReadOnly(pool);
      expect(v.ok).toBe(false);
      expect(v.breaks).toBe(1);
      expect(v.brokenAt).toBeDefined();
      expect(await count('kyc_audit')).toBe(rows);
    });

    it('two appends started together in one process both chain', async () => {
      await audit.record({ actor: 'a', action: 'seed' });
      await Promise.all([audit.record({ actor: 'a', action: 'y1' }), audit.record({ actor: 'b', action: 'y2' }), audit.record({ actor: 'c', action: 'y3' })]);
      expect(await audit.verifyChain()).toEqual({ ok: true, count: 4, breaks: 0 });
    });

    it('a row is always later than the one before it, whatever time the caller gives', async () => {
      const t = Date.now();
      const a = await audit.record({ actor: 'a', action: 'one' }, t);
      const b = await audit.record({ actor: 'a', action: 'two' }, t - 5_000);
      const c = await audit.record({ actor: 'a', action: 'three' }, t - 5_000);
      expect(b.at).toBeGreaterThan(a.at);
      expect(c.at).toBeGreaterThan(b.at);
      expect((await audit.verifyChain()).ok).toBe(true);
    });

    it('refuses to append when the append lock row is missing', async () => {
      await pool.query('DELETE FROM kyc_audit_lock');
      await expect(audit.record({ actor: 'a', action: 'x' })).rejects.toThrow(/append lock/);
      expect(await count('kyc_audit')).toBe(0);
    });
  });

  describe('console copy', () => {
    it('does not promise a contest route, and explains the new refusals', () => {
      const html = renderAdminKycUI('token');
      expect(html).not.toMatch(/can contest/i);
      expect(html).toContain('contact support');
      for (const code of ['case_rejected', 'engine_decision_required', 'evidence_changed_since_decision', 'face_match_required', 'face_match_unavailable', 'screening_hit_not_approvable', 'case_busy_try_again', 'self_adjudication_check_unavailable']) {
        expect(html).toContain(code);
      }
    });
  });
});
