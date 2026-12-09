/**
 * The staging proof for the recovery KMS (AWS_KMS_RECOVERY_SETUP item 3), run by the owner (or
 * the lead, owner-delegated) on the identity host before any live opt-in:
 *   CreateKey (ML-DSA-65 + secp256k1) for a disposable test account, GetPublicKey, Sign with both
 *   schemes, verify both signatures locally, ScheduleKeyDeletion for both keys (always, even when
 *   a step fails), then check that CloudTrail shows every call.
 * Here the backend is the in-process test double; no request leaves the process.
 */
import { keccak256, toBytes } from 'viem';
import { describe, expect, it } from 'vitest';

import {
  StagingProofError,
  checkCloudTrail,
  cloudTrailCommands,
  disposableTestAccount,
  runStagingProof,
  stagingDigest,
  type CloudTrailEvent,
} from '../../src/pq-recovery/staging-proof.js';
import { TestHybridBackend } from './doubles.js';

const ARN_ML = 'arn:aws:kms:us-east-1:269230170155:key/11111111-2222-3333-4444-555555555555';
const ARN_EC = 'arn:aws:kms:us-east-1:269230170155:key/66666666-7777-8888-9999-aaaaaaaaaaaa';

function backendFor(digest: `0x${string}`) {
  const b = new TestHybridBackend();
  b.digests.push(toBytes(digest));
  return b;
}

describe('runStagingProof', () => {
  it('creates a pair for a disposable account, signs with both schemes, verifies both, and schedules both deletions', async () => {
    const account = disposableTestAccount();
    expect(account).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(disposableTestAccount()).not.toBe(account);
    const digest = stagingDigest('2026-12-09T20:00:00Z', '0011');
    expect(digest).toBe(keccak256(toBytes('citrate pq-recovery staging proof|2026-12-09T20:00:00Z|0011')));
    const b = backendFor(digest);
    const rec = await runStagingProof(b, { account, digest });
    expect(rec.verified).toEqual({ mldsa65: true, secp256k1: true });
    expect(rec.account).toBe(account);
    expect(rec.mldsaSignatureBytes).toBe(3309);
    expect(rec.ecdsaSignature).toMatch(/^0x[0-9a-f]{130}$/);
    expect(b.deleted.sort()).toEqual([rec.mldsaKeyRef, rec.secpKeyRef].sort());
    expect(rec.deletionScheduled.sort()).toEqual([rec.mldsaKeyRef, rec.secpKeyRef].sort());
    expect(JSON.stringify(rec)).not.toMatch(/privateKey|"d":/);
  });

  for (const bad of ['badMldsa', 'badSecp'] as const) {
    it(`a signature that does not verify (${bad}) fails the proof, and both keys are still scheduled for deletion`, async () => {
      const digest = stagingDigest('2026-12-09T20:00:00Z', 'ff');
      const b = backendFor(digest);
      b[bad] = true;
      const err = await runStagingProof(b, { account: disposableTestAccount(), digest }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(StagingProofError);
      expect((err as StagingProofError).deletionScheduled).toHaveLength(2);
      expect(b.deleted).toHaveLength(2);
    });
  }
});

describe('CloudTrail check', () => {
  const rec = {
    mldsaKeyRef: `kms://${ARN_ML}`,
    secpKeyRef: `kms://${ARN_EC}`,
    startedAt: '2026-12-09T20:00:00Z',
    finishedAt: '2026-12-09T20:01:00Z',
  };
  const ev = (EventName: string, EventSource: string, about: string): CloudTrailEvent => ({
    EventName,
    EventSource,
    CloudTrailEvent: JSON.stringify({ requestParameters: { keyId: about }, responseElements: { keyMetadata: { arn: about } } }),
  });
  const all: CloudTrailEvent[] = [
    ev('AssumeRoleWithWebIdentity', 'sts.amazonaws.com', 'arn:aws:iam::269230170155:role/CitratePqRecoveryService'),
    ...[ARN_ML, ARN_EC].flatMap((a) =>
      ['CreateKey', 'GetPublicKey', 'Sign', 'ScheduleKeyDeletion'].map((n) => ev(n, 'kms.amazonaws.com', a)),
    ),
  ];

  it('passes when every call of both keys and the STS exchange are in the trail', () => {
    expect(checkCloudTrail(rec, all)).toEqual({ ok: true, missing: [] });
  });

  it('names each missing call', () => {
    const without = all.filter((e) => !(e.EventName === 'Sign' && String(e.CloudTrailEvent).includes(ARN_EC)));
    expect(checkCloudTrail(rec, without)).toEqual({ ok: false, missing: [`Sign ${ARN_EC}`] });
    expect(checkCloudTrail(rec, all.slice(1)).missing).toEqual(['AssumeRoleWithWebIdentity sts.amazonaws.com']);
  });

  it('prints read-only lookup-events commands for the owner (the service role has no CloudTrail access)', () => {
    const cmds = cloudTrailCommands(rec, 'us-east-1');
    expect(cmds).toHaveLength(2);
    expect(cmds[0]).toContain('aws cloudtrail lookup-events --region us-east-1');
    expect(cmds[0]).toContain('AttributeKey=EventSource,AttributeValue=kms.amazonaws.com');
    expect(cmds[1]).toContain('AttributeKey=EventSource,AttributeValue=sts.amazonaws.com');
    for (const c of cmds) {
      expect(c).toContain('--start-time 2026-12-09T19:55:00Z');
      // Only lookup-events: no mutating AWS subcommand (delete-*, put-*, update-*, create-*, stop-*).
      expect(c).not.toMatch(/\s(delete|put|update|create|stop)-[a-z]/);
    }
  });
});
