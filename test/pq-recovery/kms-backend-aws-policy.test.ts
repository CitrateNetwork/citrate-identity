/**
 * The KMS backend against the owner's AWS setup (HANDOFF_0.6.0/AWS_KMS_RECOVERY_SETUP.md,
 * policy pq-recovery-kms): every request must fall inside what the role may do.
 *   - CreateKey: SIGN_VERIFY, origin AWS_KMS, single-region, spec ML_DSA_65 or
 *     ECC_SECG_P256K1, with the request tag purpose=citrate-pq-recovery (else denied);
 *   - ScheduleKeyDeletion: a pending window of at least 7 days;
 *   - credentials and region from the standard web-identity env
 *     (AWS_REGION, AWS_ROLE_ARN, AWS_WEB_IDENTITY_TOKEN_FILE).
 * `fetch` is a recorder; no request leaves the process.
 */
import { describe, expect, it } from 'vitest';

import { KMS_PURPOSE_TAG, KmsError, loadKmsGuardianBackend } from '../../src/pq-recovery/kms-backend.js';

const ARN_ML = 'arn:aws:kms:us-east-1:269230170155:key/1234abcd-12ab-34cd-56ef-1234567890ab';
const ARN_EC = 'arn:aws:kms:us-east-1:269230170155:key/abcd1234-12ab-34cd-56ef-1234567890ab';
const ROLE = async () => ({
  accessKeyId: 'ASIAROLEEXAMPLE',
  secretAccessKey: 'test-only-not-a-real-secret',
  sessionToken: 'test-session-token',
  expiresAt: Date.now() + 3600_000,
});
const WEB_IDENTITY = {
  AWS_REGION: 'us-east-1',
  AWS_ROLE_ARN: 'arn:aws:iam::269230170155:role/CitratePqRecoveryService',
  AWS_WEB_IDENTITY_TOKEN_FILE: '/run/citrate-aws/web-identity-token',
};

function recorder(handler: (target: string, body: Record<string, unknown>) => unknown) {
  const calls: { target: string; body: Record<string, unknown>; url: string }[] = [];
  const fetchImpl = (async (url: string, init: { headers: Record<string, string>; body: string }) => {
    const target = init.headers['x-amz-target']!;
    const body = JSON.parse(init.body) as Record<string, unknown>;
    calls.push({ target, body, url: String(url) });
    return new Response(JSON.stringify(handler(target, body)), { status: 200 });
  }) as unknown as typeof fetch;
  return { calls, fetchImpl };
}

describe('CreateKey matches the pq-recovery-kms policy', () => {
  it('tags purpose=citrate-pq-recovery and pins origin AWS_KMS, single region, SIGN_VERIFY', async () => {
    expect(KMS_PURPOSE_TAG).toEqual({ TagKey: 'purpose', TagValue: 'citrate-pq-recovery' });
    const { calls, fetchImpl } = recorder((target, body) => {
      if (target === 'TrentService.CreateKey') return { KeyMetadata: { Arn: body.KeySpec === 'ML_DSA_65' ? ARN_ML : ARN_EC } };
      throw new Error('stop after create');
    });
    const b = loadKmsGuardianBackend(WEB_IDENTITY, { fetch: fetchImpl, credentials: ROLE })!;
    await b.createKeyPair('0x1111111111111111111111111111111111111111').catch(() => undefined);
    const creates = calls.filter((c) => c.target === 'TrentService.CreateKey');
    expect(creates).toHaveLength(2);
    for (const c of creates) {
      expect(['ML_DSA_65', 'ECC_SECG_P256K1']).toContain(c.body.KeySpec);
      expect(c.body.KeyUsage).toBe('SIGN_VERIFY');
      expect(c.body.Origin).toBe('AWS_KMS');
      expect(c.body.MultiRegion).toBe(false);
      const tags = c.body.Tags as { TagKey: string; TagValue: string }[];
      expect(tags).toContainEqual({ TagKey: 'purpose', TagValue: 'citrate-pq-recovery' });
      // no second, conflicting purpose tag
      expect(tags.filter((t) => t.TagKey === 'purpose')).toHaveLength(1);
      expect(tags.map((t) => t.TagKey)).not.toContain('citrate:purpose');
    }
  });
});

describe('ScheduleKeyDeletion window', () => {
  it('defaults to 30 days and accepts any window from 7 to 30 days', async () => {
    const { calls, fetchImpl } = recorder(() => ({}));
    const b = loadKmsGuardianBackend(WEB_IDENTITY, { fetch: fetchImpl, credentials: ROLE })!;
    await b.scheduleKeyDeletion(`kms://${ARN_ML}`);
    await b.scheduleKeyDeletion(`kms://${ARN_ML}`, 7);
    await b.scheduleKeyDeletion(`kms://${ARN_ML}`, 30);
    expect(calls.map((c) => c.body.PendingWindowInDays)).toEqual([30, 7, 30]);
  });

  it('refuses a window under 7 or over 30 days, or a fraction, before any request', async () => {
    const { calls, fetchImpl } = recorder(() => ({}));
    const b = loadKmsGuardianBackend(WEB_IDENTITY, { fetch: fetchImpl, credentials: ROLE })!;
    for (const d of [0, 6, 31, 7.5, Number.NaN]) {
      await expect(b.scheduleKeyDeletion(`kms://${ARN_ML}`, d)).rejects.toBeInstanceOf(KmsError);
    }
    expect(calls).toHaveLength(0);
  });
});

describe('region from the standard web-identity env', () => {
  it('uses AWS_REGION when the web-identity role env is set and PQ_RECOVERY_KMS_REGION is not', async () => {
    const { calls, fetchImpl } = recorder(() => ({}));
    const b = loadKmsGuardianBackend(WEB_IDENTITY, { fetch: fetchImpl, credentials: ROLE });
    expect(b).toBeDefined();
    await b!.scheduleKeyDeletion(`kms://${ARN_ML}`);
    expect(calls[0]!.url).toBe('https://kms.us-east-1.amazonaws.com/');
  });

  it('AWS_REGION alone (no role / token file) does not turn the backend on', () => {
    expect(loadKmsGuardianBackend({ AWS_REGION: 'us-east-1' })).toBeUndefined();
    expect(loadKmsGuardianBackend({ AWS_REGION: 'us-east-1', AWS_ROLE_ARN: WEB_IDENTITY.AWS_ROLE_ARN })).toBeUndefined();
  });

  it('refuses PQ_RECOVERY_KMS_REGION and AWS_REGION that disagree', () => {
    expect(() => loadKmsGuardianBackend({ ...WEB_IDENTITY, PQ_RECOVERY_KMS_REGION: 'eu-west-1' })).toThrow(KmsError);
    expect(loadKmsGuardianBackend({ ...WEB_IDENTITY, PQ_RECOVERY_KMS_REGION: 'us-east-1' })).toBeDefined();
  });
});
