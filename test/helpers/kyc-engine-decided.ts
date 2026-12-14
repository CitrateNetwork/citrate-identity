import { captureEvidenceIds, type FaceMatch, type KycCaseStore } from '../../src/kyc-cases-pg.js';

/**
 * Test fixture: record, for a case a test put into a decided state by hand, what the
 * verification engine records when it decides (kyc-engine.ts): the capture evidence the decision
 * was made on, the document row it read, and its face-match result. A hand approval is accepted
 * only for a case that carries this record (admin-kyc-actions.ts).
 */
export async function recordEngineDecision(
  store: KycCaseStore,
  caseId: string,
  opts: { faceMatch?: FaceMatch } = {},
): Promise<void> {
  const evidence = await store.listEvidence(caseId);
  const document = evidence.find((e) => e.kind === 'document' && e.ciphertext);
  await store.setDecisionEvidence(
    caseId,
    { evidenceIds: captureEvidenceIds(evidence), documentId: document?.evidenceId, faceMatch: opts.faceMatch ?? 'pass' },
    Date.now(),
  );
}
