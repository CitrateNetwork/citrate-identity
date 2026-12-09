/**
 * KMS staging proof for the opt-in PQ recovery service (AWS_KMS_RECOVERY_SETUP.md
 * "Staging proof"). The lead runs it ON THE IDENTITY HOST after the env deploy, inside the
 * running identity container so it uses the same env, the same role and the workload
 * token the server keeps fresh:
 *
 *   docker compose exec identity node dist/pq-recovery/kms-staging-proof.js
 *
 * Under a DISPOSABLE test label (a random address no one holds a key for) it:
 *   1. checks the web-identity token file is present and 0600 (never reads it out);
 *   2. CreateKey ML_DSA_65 + ECC_SECG_P256K1 (tag purpose=citrate-pq-recovery), GetPublicKey;
 *   3. Sign ML_DSA_SHAKE_256 / EXTERNAL_MU over mu of a random digest under a staging-only
 *      FIPS 204 context (never the PQAccount recovery context, so the signature can never
 *      authorise a recovery), and verifies it LOCALLY with node:crypto ML-DSA-65;
 *   4. Sign ECDSA_SHA_256 / DIGEST over the same digest and verifies it LOCALLY by
 *      recovering the secp256k1 address of the KMS public key;
 *   5. ScheduleKeyDeletion for both keys with the 7-day minimum window (always, even
 *      after a failed step);
 *   6. prints the CloudTrail events (trail pq-recovery-audit) to check for each call;
 *   7. reports the TLS key-exchange group a plain handshake to the KMS and STS endpoints
 *      negotiates (informational: X25519MLKEM768 = hybrid PQ in transit, anything else is
 *      the recorded PQ-transit gap). No request is sent on that connection.
 *
 * It prints key ARNs, public-key fingerprints and PASS/FAIL only: never the token, never
 * role credentials, never signature bytes. Exit 0 = PASS, 1 = FAIL, 2 = not configured.
 */
import { createHash, randomBytes as nodeRandomBytes } from 'node:crypto';
import { lstatSync } from 'node:fs';
import { connect as tlsConnect } from 'node:tls';
import { pathToFileURL } from 'node:url';
import { bytesToHex, getAddress, recoverAddress, type Address } from 'viem';

import { computeMu, mldsaSupported, RECOVERY_CTX, verifyMldsa65, MLDSA65_SIGNATURE_BYTES } from './crypto.js';
import { loadKmsGuardianBackend } from './kms-backend.js';
import type { HybridGuardianBackend, HybridGuardianKeyPair } from './signer.js';
import { STS_AUDIENCE, WORKLOAD_SUB } from './workload-token.js';

/** FIPS 204 context for the proof only; differs from RECOVERY_CTX on purpose. */
export const STAGING_PROOF_CTX = 'citrate-pq-recovery/v1/staging-proof';
export const STAGING_DELETION_WINDOW_DAYS = 7;
export const CLOUDTRAIL_TRAIL = 'pq-recovery-audit';

export type StagingProofBackend = HybridGuardianBackend & {
  scheduleKeyDeletion(keyRef: string, windowDays?: number): Promise<void>;
};

export interface StagingProofOptions {
  backend: StagingProofBackend;
  env: Record<string, string | undefined>;
  log: (line: string) => void;
  randomBytes?: (n: number) => Uint8Array;
  now?: () => Date;
  /** Negotiated TLS group for a host (handshake only). Omitted: the TLS report is skipped. */
  tlsProbe?: (host: string) => Promise<string | undefined>;
}

export const HYBRID_PQ_GROUP = 'X25519MLKEM768';

/** TLS 1.3 handshake only (no request), returns the negotiated key-exchange group. */
export function probeTlsGroup(host: string, timeoutMs = 5_000): Promise<string | undefined> {
  return new Promise((resolve) => {
    const s = tlsConnect({ host, port: 443, servername: host, minVersion: 'TLSv1.3' }, () => {
      const info = s.getEphemeralKeyInfo() as { name?: string } | null;
      s.end();
      resolve(info?.name);
    });
    s.setTimeout(timeoutMs, () => {
      s.destroy();
      resolve(undefined);
    });
    s.on('error', () => resolve(undefined));
  });
}

export interface StagingProofStep {
  name: string;
  ok: boolean;
}

export interface StagingProofResult {
  ok: boolean;
  steps: StagingProofStep[];
  label?: Address;
  keyArns: string[];
}

const fp = (b: Uint8Array) => createHash('sha256').update(b).digest('hex').slice(0, 16);
const arnOf = (ref: string) => (ref.startsWith('kms://') ? ref.slice('kms://'.length) : ref);
/** Backend errors carry only an error type and HTTP status (kms-backend.ts); cap length anyway. */
const why = (err: unknown) => (err instanceof Error ? `${err.name}: ${err.message}` : 'unknown error').slice(0, 240);

export async function runKmsStagingProof(opts: StagingProofOptions): Promise<StagingProofResult> {
  const { backend, env, log } = opts;
  const rand = opts.randomBytes ?? ((n: number) => new Uint8Array(nodeRandomBytes(n)));
  const now = opts.now ?? (() => new Date());
  const steps: StagingProofStep[] = [];
  const step = (name: string, ok: boolean, detail: string) => {
    steps.push({ name, ok });
    log(`  [${ok ? 'PASS' : 'FAIL'}] ${name}: ${detail}`);
  };
  const finish = (r: Omit<StagingProofResult, 'ok' | 'steps'>): StagingProofResult => {
    const ok = steps.length > 0 && steps.every((s) => s.ok);
    log(`RESULT: ${ok ? 'PASS' : 'FAIL'}`);
    return { ok, steps, ...r };
  };

  const started = now();
  log('Citrate PQ recovery KMS staging proof');
  log(`  region ${env.PQ_RECOVERY_KMS_REGION?.trim() || env.AWS_REGION?.trim() || '(unset)'}; role ${env.AWS_ROLE_ARN?.trim() || '(unset)'}`);

  // 1. token file (presence and mode only; the contents are a credential)
  const tokenFile = env.AWS_WEB_IDENTITY_TOKEN_FILE?.trim();
  try {
    if (!tokenFile) throw new Error('AWS_WEB_IDENTITY_TOKEN_FILE is unset');
    const st = lstatSync(tokenFile);
    if (!st.isFile()) throw new Error('not a regular file');
    const mode = st.mode & 0o777;
    if (mode !== 0o600) throw new Error(`mode 0${mode.toString(8)}, expected 0600`);
    const age = Math.round((now().getTime() - st.mtimeMs) / 1000);
    step('token-file', true, `${tokenFile} present, mode 0600, written ${age}s ago`);
  } catch (err) {
    step('token-file', false, `${tokenFile ?? '(unset)'}: ${err instanceof Error ? err.message : 'unreadable'}`);
    return finish({ keyArns: [] });
  }

  // 2. keys under a disposable label
  const label = getAddress(bytesToHex(rand(20)));
  log(`  disposable test label (no member account): ${label}`);
  let pair: HybridGuardianKeyPair;
  try {
    pair = await backend.createKeyPair(label);
  } catch (err) {
    step('create-keys', false, why(err));
    return finish({ label, keyArns: [] });
  }
  const keyArns = [arnOf(pair.mldsaKeyRef), arnOf(pair.secpKeyRef)];
  step(
    'create-keys',
    true,
    `ML_DSA_65 ${keyArns[0]} (pk ${pair.mldsaPublicKey.length} B, sha256 ${fp(pair.mldsaPublicKey)}); ` +
      `ECC_SECG_P256K1 ${keyArns[1]} (address ${pair.secpAddress})`,
  );

  try {
    const digest = rand(32);
    // 3. ML-DSA-65, external mu
    let mlSig: Uint8Array | undefined;
    try {
      mlSig = await backend.signMldsaExternalMu(pair.mldsaKeyRef, computeMu(pair.mldsaPublicKey, digest, STAGING_PROOF_CTX));
      step('sign-mldsa', mlSig.length === MLDSA65_SIGNATURE_BYTES, `ML_DSA_SHAKE_256 / EXTERNAL_MU, ${mlSig.length} B`);
    } catch (err) {
      step('sign-mldsa', false, why(err));
    }
    const mlOk = mlSig !== undefined && verifyMldsa65(pair.mldsaPublicKey, digest, mlSig, STAGING_PROOF_CTX);
    const mlBound = mlSig !== undefined && !verifyMldsa65(pair.mldsaPublicKey, digest, mlSig, RECOVERY_CTX);
    step(
      'verify-mldsa',
      mlOk && mlBound,
      `local node:crypto ML-DSA-65 verify under the staging context: ${mlOk ? 'valid' : 'INVALID'}; ` +
        `not valid under the recovery context: ${mlBound ? 'yes' : 'NO'}`,
    );

    // 4. secp256k1, digest
    let ecSig: Uint8Array | undefined;
    try {
      ecSig = await backend.signSecpDigest(pair.secpKeyRef, digest);
      step('sign-ecdsa', ecSig.length === 65, `ECDSA_SHA_256 / DIGEST, ${ecSig.length} B (r||s||v, low-s)`);
    } catch (err) {
      step('sign-ecdsa', false, why(err));
    }
    let recovered: Address | undefined;
    if (ecSig) {
      recovered = await recoverAddress({ hash: bytesToHex(digest), signature: bytesToHex(ecSig) }).catch(() => undefined);
    }
    const ecOk = recovered !== undefined && getAddress(recovered) === getAddress(pair.secpAddress);
    step('verify-ecdsa', ecOk, `local secp256k1 recovery ${ecOk ? 'matches' : 'DOES NOT match'} the KMS public key address`);
  } finally {
    // 5. always clean up
    const failed: string[] = [];
    for (const ref of [pair.mldsaKeyRef, pair.secpKeyRef]) {
      try {
        await backend.scheduleKeyDeletion(ref, STAGING_DELETION_WINDOW_DAYS);
      } catch (err) {
        failed.push(`${arnOf(ref)} (${why(err)})`);
      }
    }
    const when = new Date(now().getTime() + STAGING_DELETION_WINDOW_DAYS * 86_400_000).toISOString().slice(0, 10);
    step(
      'schedule-deletion',
      failed.length === 0,
      failed.length === 0
        ? `both keys pending deletion, ${STAGING_DELETION_WINDOW_DAYS}-day window (about ${when})`
        : `FAILED for ${failed.join('; ')}: schedule these by hand from the console`,
    );
  }

  // 6. what to check in CloudTrail
  const region = env.PQ_RECOVERY_KMS_REGION?.trim() || env.AWS_REGION?.trim() || 'us-east-1';
  const start = started.toISOString().replace(/\.\d{3}Z$/, 'Z');
  const end = now().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const [mlArn, ecArn] = keyArns;
  const lines = [
    `CloudTrail check: trail ${CLOUDTRAIL_TRAIL}, ${region}, ${start} .. ${end} (events can take ~15 min to appear).`,
    `Every event below must show userIdentity = an assumed-role session of CitratePqRecoveryService.`,
    `  1. sts AssumeRoleWithWebIdentity: identity provider auth.citrate.ai, subject ${WORKLOAD_SUB}, audience ${STS_AUDIENCE}`,
    `  2. kms CreateKey x2: keySpec ML_DSA_65 and ECC_SECG_P256K1, keyUsage SIGN_VERIFY, tag purpose=citrate-pq-recovery`,
    `       -> ${mlArn}`,
    `       -> ${ecArn}`,
    `  3. kms GetPublicKey: at least once for each key`,
    `  4. kms Sign: ${mlArn} signingAlgorithm ML_DSA_SHAKE_256, messageType EXTERNAL_MU`,
    `  5. kms Sign: ${ecArn} signingAlgorithm ECDSA_SHA_256, messageType DIGEST`,
    `  6. kms ScheduleKeyDeletion x2: pendingWindowInDays ${STAGING_DELETION_WINDOW_DAYS}, both keys`,
    `  And NO other kms event from the role in the window (no PutKeyPolicy, CreateGrant, DisableKey, UntagResource).`,
    `Lookup, as an admin principal (the service role has no CloudTrail access):`,
    `  aws cloudtrail lookup-events --region ${region} --start-time ${start} --lookup-attributes AttributeKey=ResourceName,AttributeValue=${mlArn}`,
    `  aws cloudtrail lookup-events --region ${region} --start-time ${start} --lookup-attributes AttributeKey=ResourceName,AttributeValue=${ecArn}`,
    `  aws cloudtrail lookup-events --region ${region} --start-time ${start} --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRoleWithWebIdentity`,
    `  and the validated copy in the ${CLOUDTRAIL_TRAIL} S3 bucket (aws cloudtrail validate-logs --trail-arn <trail ARN> --start-time ${start}).`,
  ];
  for (const l of lines) log(l);

  if (opts.tlsProbe) {
    log('TLS key exchange to the AWS endpoints (informational, handshake only):');
    for (const host of [`kms.${region}.amazonaws.com`, `sts.${region}.amazonaws.com`]) {
      const group = await opts.tlsProbe(host).catch(() => undefined);
      log(
        group === HYBRID_PQ_GROUP
          ? `  ${host}: ${group} (hybrid PQ)`
          : `  ${host}: ${group ?? 'no answer'} -> PQ GAP: not hybrid; record it (AWS_KMS_RECOVERY_SETUP.md item 4)`,
      );
    }
  }
  return finish({ label, keyArns });
}

async function main(): Promise<void> {
  if (!mldsaSupported()) {
    console.error('[staging-proof] this Node build has no ML-DSA-65 (needs Node >= 24.7); cannot verify locally');
    process.exit(2);
  }
  const backend = loadKmsGuardianBackend(process.env);
  if (!backend) {
    console.error('[staging-proof] no KMS region: set AWS_REGION with AWS_ROLE_ARN + AWS_WEB_IDENTITY_TOKEN_FILE (or PQ_RECOVERY_KMS_REGION)');
    process.exit(2);
  }
  // eslint-disable-next-line no-console
  const r = await runKmsStagingProof({ backend, env: process.env, log: (l) => console.log(l), tlsProbe: (h) => probeTlsGroup(h) });
  process.exit(r.ok ? 0 : 1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err: unknown) => {
    console.error(`[staging-proof] aborted: ${why(err)}`);
    process.exit(1);
  });
}
