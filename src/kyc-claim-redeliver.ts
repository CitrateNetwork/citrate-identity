/**
 * Re-deliver verified KYC decisions whose claim was never written (lane TIER-064).
 *
 * Until kyc-decision-delivery.ts, every engine and admin decision was sent to the service's PUBLIC
 * URL, which the production container cannot reach, and the failure was swallowed. The decision
 * is on the case; the claim (`kyc_claims`), the baseline entitlement and the approval email never
 * happened. This repairs that once, at boot, through the same signed `/kyc/webhook` path a fresh
 * decision takes, so nothing here writes a claim or an entitlement directly.
 *
 * Which members: each member's latest decided case is `verified`, not tombstoned, not expired, and
 * the member has NO claim row at all. A member with any claim row (verified, revoked, pending) is
 * left alone: a revocation is never undone here. A UUID subject whose account no longer exists is
 * skipped. The webhook's provider step reads the case under its lock and reports the STORED state
 * and time (inhouse.ts parseWebhookEvent), so a re-delivery never re-dates or changes a case.
 *
 * Idempotent: once the claim exists the member is skipped on the next boot. Opt out with
 * `KYC_REDELIVER_ON_BOOT=off`.
 */

import { createHmac } from 'node:crypto';

import type { KycCase } from './kyc-cases-pg.js';
import type { DeliveryResult, SignedDecision } from './kyc-decision-delivery.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface RedeliverDeps {
  cases: { listCurrentVerifiedCases(now: number): Promise<KycCase[]> };
  claims: { get(subject: string): unknown };
  /** Whether a UUID subject still has an account. */
  userExists(sub: string): Promise<boolean>;
  webhookSecret: string;
  deliver(signed: SignedDecision): Promise<DeliveryResult>;
  now?: () => number;
}

export interface RedeliverSummary {
  candidates: number;
  delivered: number;
  failed: number;
  skippedHasClaim: number;
  skippedNoAccount: number;
}

/** The signed body a fresh adjudication sends (admin-kyc-actions.ts adjudicateCase), for a stored case. */
export function signedVerifiedDecision(c: KycCase, webhookSecret: string): SignedDecision {
  const body = Buffer.from(
    JSON.stringify({
      caseId: c.caseId,
      externalUserId: c.externalUserId,
      kind: 'verified',
      occurredAt: c.verifiedAt ?? c.decisionAt ?? c.updatedAt,
      screeningResult: c.screeningResult,
    }),
    'utf8',
  );
  const sig = createHmac('sha256', webhookSecret).update(body).digest('hex');
  return { body, headers: { 'x-citrate-kyc-sig': sig } };
}

export async function redeliverMissingVerifiedClaims(deps: RedeliverDeps): Promise<RedeliverSummary> {
  if (!deps.webhookSecret) throw new Error('webhook secret unset');
  const now = (deps.now ?? Date.now)();
  const cases = await deps.cases.listCurrentVerifiedCases(now);
  const sum: RedeliverSummary = { candidates: cases.length, delivered: 0, failed: 0, skippedHasClaim: 0, skippedNoAccount: 0 };
  for (const c of cases) {
    if ((await deps.claims.get(c.externalUserId)) !== undefined) {
      sum.skippedHasClaim++;
      continue;
    }
    if (UUID_RE.test(c.externalUserId) && !(await deps.userExists(c.externalUserId))) {
      sum.skippedNoAccount++;
      continue;
    }
    const r = await deps.deliver(signedVerifiedDecision(c, deps.webhookSecret));
    if (r.ok) sum.delivered++;
    else sum.failed++;
  }
  return sum;
}
