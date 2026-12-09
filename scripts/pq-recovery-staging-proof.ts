/**
 * Staging proof for the recovery KMS (AWS_KMS_RECOVERY_SETUP item 3). Run ON THE IDENTITY HOST,
 * after the env deploy (item 2), before any live opt-in. It creates two real KMS keys for a
 * disposable test account, signs once with each, verifies both locally and schedules both keys
 * for deletion (30-day window; about $2 of key-months at most). Then the owner checks CloudTrail.
 *
 *   npx tsx scripts/pq-recovery-staging-proof.ts run --out /run/citrate/pq-staging-proof.json \
 *       --i-understand-this-creates-two-kms-keys
 *   # owner, with an account-admin profile (the service role cannot read CloudTrail):
 *   aws cloudtrail lookup-events ... > kms.json ; aws cloudtrail lookup-events ... > sts.json
 *   npx tsx scripts/pq-recovery-staging-proof.ts check-cloudtrail \
 *       --record /run/citrate/pq-staging-proof.json kms.json sts.json
 *
 * Needs the same env as the service: PQ_RECOVERY_KMS_REGION, AWS_ROLE_ARN,
 * AWS_WEB_IDENTITY_TOKEN_FILE (the self-signed token, PQ_RECOVERY_WORKLOAD_TOKEN=self-signed in
 * the running identity). Static AWS keys are refused. Prints no secret.
 */
import { readFileSync, writeFileSync } from 'node:fs';

import { loadKmsGuardianBackend } from '../src/pq-recovery/kms-backend.js';
import {
  StagingProofError,
  checkCloudTrail,
  cloudTrailCommands,
  disposableTestAccount,
  runStagingProof,
  stagingDigest,
  type CloudTrailEvent,
  type StagingProofRecord,
} from '../src/pq-recovery/staging-proof.js';

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : undefined;
}

async function run(): Promise<number> {
  if (!process.argv.includes('--i-understand-this-creates-two-kms-keys')) {
    console.error('refusing: pass --i-understand-this-creates-two-kms-keys (two real KMS keys, scheduled for deletion)');
    return 2;
  }
  const out = arg('--out');
  if (!out) {
    console.error('refusing: --out <file> is required (the proof record)');
    return 2;
  }
  for (const k of ['PQ_RECOVERY_KMS_REGION', 'AWS_ROLE_ARN', 'AWS_WEB_IDENTITY_TOKEN_FILE']) {
    if (!process.env[k]?.trim()) {
      console.error(`refusing: ${k} is not set (run with the identity host's service env)`);
      return 2;
    }
  }
  const backend = loadKmsGuardianBackend(process.env);
  if (!backend) {
    console.error('refusing: no KMS backend (PQ_RECOVERY_KMS_REGION)');
    return 2;
  }
  const account = disposableTestAccount();
  const digest = stagingDigest(new Date().toISOString());
  let rec: StagingProofRecord;
  try {
    rec = await runStagingProof(backend, { account, digest });
  } catch (err) {
    if (err instanceof StagingProofError) {
      console.error(`${err.message}; deletion scheduled for: ${err.deletionScheduled.join(', ') || 'none'}`);
      console.error('FAIL. Any key not listed above must be scheduled for deletion by the owner (KMS console).');
    } else {
      console.error(`FAIL before any key existed: ${err instanceof Error ? err.message : 'unexpected error'}`);
    }
    return 1;
  }
  writeFileSync(out, `${JSON.stringify(rec, null, 2)}\n`, { mode: 0o600 });
  console.log(`PASS: both signatures verified locally; both keys scheduled for deletion. Record: ${out}`);
  console.log(`  ML-DSA-65 key: ${rec.mldsaKeyRef}`);
  console.log(`  secp256k1 key: ${rec.secpKeyRef} (address ${rec.secpAddress})`);
  console.log('Owner, with an account-admin profile, save these two outputs (CloudTrail can lag ~15 min):');
  const region = process.env.PQ_RECOVERY_KMS_REGION!.trim();
  const [kms, sts] = cloudTrailCommands(rec, region);
  console.log(`  ${kms} > kms.json`);
  console.log(`  ${sts} > sts.json`);
  console.log(`then: npx tsx scripts/pq-recovery-staging-proof.ts check-cloudtrail --record ${out} kms.json sts.json`);
  return 0;
}

function checkTrail(): number {
  const recPath = arg('--record');
  if (!recPath) {
    console.error('usage: check-cloudtrail --record <proof.json> <lookup-events.json>...');
    return 2;
  }
  const rec = JSON.parse(readFileSync(recPath, 'utf8')) as StagingProofRecord;
  const files = process.argv.slice(process.argv.indexOf(recPath) + 1);
  if (files.length === 0) {
    console.error('give at least one saved lookup-events output');
    return 2;
  }
  const events: CloudTrailEvent[] = files.flatMap((f) => (JSON.parse(readFileSync(f, 'utf8')) as { Events?: CloudTrailEvent[] }).Events ?? []);
  const r = checkCloudTrail(rec, events);
  if (r.ok) {
    console.log('PASS: CloudTrail shows every call (STS AssumeRoleWithWebIdentity; per key CreateKey, GetPublicKey, Sign, ScheduleKeyDeletion)');
    return 0;
  }
  console.log(`FAIL: not in CloudTrail yet: ${r.missing.join('; ')} (wait ~15 min and save the outputs again)`);
  return 1;
}

const cmd = process.argv[2];
const code = cmd === 'run' ? await run() : cmd === 'check-cloudtrail' ? checkTrail() : (console.error('usage: run | check-cloudtrail'), 2);
process.exit(code);
