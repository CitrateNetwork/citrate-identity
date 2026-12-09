/**
 * Staging proof for the recovery KMS (AWS_KMS_RECOVERY_SETUP item 3). Run on the identity host
 * (scripts/pq-recovery-staging-proof.ts) after the env deploy and before any live opt-in:
 *
 *   1. CreateKey ML_DSA_65 + ECC_SECG_P256K1 for a DISPOSABLE test account (random address, its
 *      key thrown away), plus GetPublicKey for both;
 *   2. Sign one digest with both schemes (ML_DSA_SHAKE_256 / EXTERNAL_MU and ECDSA_SHA_256 /
 *      DIGEST) through the production signer, which refuses unless both verify locally, then
 *      verify both again here independently;
 *   3. ScheduleKeyDeletion for both keys, ALWAYS (also when a step fails);
 *   4. CloudTrail: the service role has no CloudTrail permission, so this prints read-only
 *      `aws cloudtrail lookup-events` commands for the owner and checks their saved output.
 *
 * The record holds key ARNs, public-key and signature digests and timestamps; never a secret.
 */
import { createHash, randomBytes } from 'node:crypto';

import { bytesToHex, getAddress, hexToBytes, keccak256, recoverAddress, toBytes, type Address, type Hex } from 'viem';
import { generatePrivateKey, privateKeyToAddress } from 'viem/accounts';

import { RECOVERY_CTX, eip191Digest, verifyMldsa65 } from './crypto.js';
import { HybridGuardianSigner, type HybridGuardianBackend } from './signer.js';

export class StagingProofError extends Error {
  constructor(
    message: string,
    readonly deletionScheduled: string[],
  ) {
    super(message);
    this.name = 'StagingProofError';
  }
}

export interface StagingProofRecord {
  kind: string;
  account: Address;
  digest: Hex;
  mldsaKeyRef: string;
  secpKeyRef: string;
  secpAddress: Address;
  mldsaPublicKeySha256: string;
  mldsaSignatureBytes: number;
  mldsaSignatureSha256: string;
  ecdsaSignature: Hex;
  verified: { mldsa65: boolean; secp256k1: boolean };
  deletionScheduled: string[];
  startedAt: string;
  finishedAt: string;
}

/** A fresh random address whose private key is discarded at once: no one can ever use it. */
export function disposableTestAccount(): Address {
  return privateKeyToAddress(generatePrivateKey());
}

/** The digest the proof signs: keccak256 of a labelled, timestamped, random string. */
export function stagingDigest(isoTime: string, nonceHex: string = randomBytes(16).toString('hex')): Hex {
  return keccak256(toBytes(`citrate pq-recovery staging proof|${isoTime}|${nonceHex}`));
}

const sha256 = (b: Uint8Array) => createHash('sha256').update(b).digest('hex');

export async function runStagingProof(
  backend: HybridGuardianBackend,
  opts: { account: Address; digest: Hex; now?: () => Date },
): Promise<StagingProofRecord> {
  const now = opts.now ?? (() => new Date());
  const startedAt = now().toISOString();
  const pair = await backend.createKeyPair(opts.account);
  const deletionScheduled: string[] = [];
  const cleanup = async () => {
    for (const ref of [pair.mldsaKeyRef, pair.secpKeyRef]) {
      try {
        await backend.scheduleKeyDeletion(ref);
        deletionScheduled.push(ref);
      } catch {
        /* reported through deletionScheduled: a ref missing from it was not scheduled */
      }
    }
  };
  let ml: Uint8Array;
  let ec: Hex;
  try {
    const sig = await new HybridGuardianSigner(backend).signRecovery(pair, opts.digest);
    ml = hexToBytes(sig.mldsaSignature);
    ec = sig.ecdsaSignature;
    // Independent re-check of both halves (the signer already refused anything that fails).
    const d = hexToBytes(opts.digest);
    if (!verifyMldsa65(pair.mldsaPublicKey, d, ml, RECOVERY_CTX)) throw new Error('ML-DSA-65 signature does not verify');
    const who = await recoverAddress({ hash: bytesToHex(eip191Digest(d)), signature: ec });
    if (getAddress(who) !== getAddress(pair.secpAddress)) throw new Error('secp256k1 signature does not recover to the key address');
  } catch (err) {
    await cleanup();
    const why = err instanceof Error ? err.message : 'unexpected error';
    throw new StagingProofError(`staging proof failed: ${why}`, deletionScheduled);
  }
  await cleanup();
  if (deletionScheduled.length !== 2) {
    throw new StagingProofError('staging proof: a key could not be scheduled for deletion', deletionScheduled);
  }
  return {
    kind: backend.kind,
    account: opts.account,
    digest: opts.digest,
    mldsaKeyRef: pair.mldsaKeyRef,
    secpKeyRef: pair.secpKeyRef,
    secpAddress: pair.secpAddress,
    mldsaPublicKeySha256: sha256(pair.mldsaPublicKey),
    mldsaSignatureBytes: ml.length,
    mldsaSignatureSha256: sha256(ml),
    ecdsaSignature: ec,
    verified: { mldsa65: true, secp256k1: true },
    deletionScheduled,
    startedAt,
    finishedAt: now().toISOString(),
  };
}

// ── CloudTrail ───────────────────────────────────────────────────────

export interface CloudTrailEvent {
  EventName?: string;
  EventSource?: string;
  /** The raw event JSON, as `aws cloudtrail lookup-events` returns it. */
  CloudTrailEvent?: string;
}

type ProofTimes = Pick<StagingProofRecord, 'mldsaKeyRef' | 'secpKeyRef' | 'startedAt' | 'finishedAt'>;

const arnOf = (ref: string) => (ref.startsWith('kms://') ? ref.slice('kms://'.length) : ref);
const shift = (iso: string, minutes: number) =>
  new Date(Date.parse(iso) + minutes * 60_000).toISOString().replace(/\.\d{3}Z$/, 'Z');

/** Read-only lookup-events commands (owner credentials) covering the proof window. */
export function cloudTrailCommands(rec: ProofTimes, region: string): string[] {
  const window = `--start-time ${shift(rec.startedAt, -5)} --end-time ${shift(rec.finishedAt, 15)}`;
  return ['kms.amazonaws.com', 'sts.amazonaws.com'].map(
    (src) =>
      `aws cloudtrail lookup-events --region ${region} --lookup-attributes AttributeKey=EventSource,AttributeValue=${src} ${window} --max-results 50 --output json`,
  );
}

/** Every expected call, matched by name and by the key ARN anywhere in the event. */
export function checkCloudTrail(rec: ProofTimes, events: CloudTrailEvent[]): { ok: boolean; missing: string[] } {
  const missing: string[] = [];
  const has = (name: string, source: string, needle?: string) =>
    events.some((e) => e.EventName === name && e.EventSource === source && (!needle || String(e.CloudTrailEvent ?? '').includes(needle)));
  if (!has('AssumeRoleWithWebIdentity', 'sts.amazonaws.com')) missing.push('AssumeRoleWithWebIdentity sts.amazonaws.com');
  for (const arn of [arnOf(rec.mldsaKeyRef), arnOf(rec.secpKeyRef)]) {
    for (const name of ['CreateKey', 'GetPublicKey', 'Sign', 'ScheduleKeyDeletion']) {
      if (!has(name, 'kms.amazonaws.com', arn)) missing.push(`${name} ${arn}`);
    }
  }
  return { ok: missing.length === 0, missing };
}
