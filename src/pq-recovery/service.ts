/**
 * The opt-in Citrate PQ recovery guardian service (ADR_PQ_ACCOUNTS 13.2).
 *
 * Opt-in only, never default-on: no keys exist for an account until its bound
 * identity opts in with the account's own ERC-1271 signature. The service holds
 * ONE hybrid guardian (ML-DSA-65 + secp256k1) of the account and can never recover
 * it alone: the contract requires guardianThreshold >= 2 and a recovery delay of at
 * least 14 days that the current keys can cancel, and this service re-checks both
 * on-chain and in the proposed config before it signs. It only ever returns the
 * signature pair; it never submits a recovery.
 *
 * Opt-in needs the owner's KYC tier (2026-12-08): name + address + government ID +
 * liveness, all reported complete on a live verified claim (KYC_TIER_RECOVERY). No
 * setting can lower it. One identity can hold at most MAX_ENROLLMENTS_PER_SUB live
 * enrollments (each costs two KMS keys) and request at most CHALLENGES_PER_HOUR
 * opt-in challenges.
 *
 * Co-sign preconditions, in order:
 *   0. a signing backend is configured; the requester's IP and session are not in backoff
 *   1. the session subject is the identity bound at opt-in (and the enrollment is active)
 *   2. live KYC tier >= the tier recorded at opt-in and >= the configured minimum
 *   3. a fresh step-up: a user-verified passkey assertion bound to (sub, 'recover',
 *      account, chain id, locally computed new config hash) (step-up.ts)
 *   4. limits: 3 requests per account per 30 days, 1 open request per account (an
 *      in-flight lease of OPEN_LEASE_MS, then a 14-day hold once signed)
 *   5. the request is announced to the account's contacts (refused if none delivered)
 *   6. on-chain (eth_call): guardianThreshold() >= 2, recoveryDelay() >= 14 days,
 *      pendingRecoveryHash() == 0, the Citrate guardian is installed; the new config
 *      is HYBRID with guardianThreshold >= 2, the 14-day delay and distinct classical keys
 *   7. the digest is computed HERE: configHash(newCfg) and recoveryDigest with the
 *      pinned chain id and the on-chain configNonce; the account's own configHash and
 *      recoveryDigest (eth_call) must equal them or the request is refused
 *      (chain_mismatch) and nothing is signed. Then sign both halves, verify locally,
 *      audit, announce again.
 *
 * Nothing here logs key material, mu or signatures; the audit keeps key references
 * and signature hashes.
 */
import { randomBytes, randomUUID } from 'node:crypto';
import { bytesToHex, encodeAbiParameters, getAddress, hexToBytes, isAddress, isHex, keccak256, type Address, type Hex } from 'viem';

import { effectiveVerified, hasAllKycChecks, type KycClaim } from '../kyc.js';
import type { PqAccountReader } from './chain.js';
import { checkRecoveryConfig, decodeConfigV2, localConfigHash, localRecoveryDigest, type PqConfigV2 } from './config-v2.js';
import { guardianKeyHash, MIN_RECOVERY_DELAY_SEC, MLDSA65_PUBLIC_KEY_BYTES } from './crypto.js';
import type { RecoveryNotice, RecoveryNotifier } from './notify.js';
import { GuardianSignerError, HybridGuardianSigner, type HybridGuardianBackend } from './signer.js';
import { stepUpBinding, type StepUpAction, type StepUpVerifier } from './step-up.js';
import type { Enrollment, KycEvidenceRecord, PgPqRecoveryStore } from './store-pg.js';

export const CHALLENGE_TTL_MS = 10 * 60 * 1000;
export const REQUEST_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;
export const REQUESTS_PER_WINDOW = 3;
/** A signed request stays "open" for the account timelock, so one recovery is in flight at a time. */
export const OPEN_REQUEST_TTL_MS = MIN_RECOVERY_DELAY_SEC * 1000;
/** An unfinished (crashed) request frees the slot after this, not after the 14-day hold. */
export const OPEN_LEASE_MS = 15 * 60 * 1000;
/** Live enrollments one identity may hold (each one is two KMS keys). */
export const MAX_ENROLLMENTS_PER_SUB = 3;
/** Opt-in challenges one identity may request per hour. */
export const CHALLENGES_PER_HOUR = 10;
const HOUR_MS = 60 * 60 * 1000;

/** KYC tiers (owner decision 2026-12-08). Only KYC_TIER_RECOVERY may opt in. */
export const KYC_TIER_NONE = 0;
/** A live verified claim without proof of all four checks. */
export const KYC_TIER_VERIFIED = 1;
/** A live verified claim whose vendor reports name + address + government ID + liveness. */
export const KYC_TIER_RECOVERY = 2;
export const BACKOFF_BASE_MS = 1000;
export const BACKOFF_MAX_MS = 60 * 60 * 1000;
/** Failures from one IP or session that trigger a lockout alert to the account's contacts. */
export const LOCKOUT_ALERT_AT = 5;
const MAX_CONTACTS = 5;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const ZERO32 = `0x${'00'.repeat(32)}`;

export type RefusalCode =
  | 'service_unconfigured'
  | 'invalid_request'
  | 'backoff'
  | 'not_opted_in'
  | 'not_bound'
  | 'kyc_insufficient'
  | 'step_up_required'
  | 'bad_challenge'
  | 'bad_signature'
  | 'already_opted_in'
  | 'rate_limited'
  | 'request_open'
  | 'notification_failed'
  | 'chain_unavailable'
  | 'chain_mismatch'
  | 'enrollment_cap'
  | 'step_up_unavailable'
  | 'onchain_guardian_threshold'
  | 'onchain_recovery_delay'
  | 'onchain_recovery_pending'
  | 'guardian_not_installed'
  | 'bad_config'
  | 'new_config_not_hybrid'
  | 'new_config_guardian_threshold'
  | 'new_config_recovery_delay'
  | 'signer_failed';

const HTTP: Record<RefusalCode, number> = {
  service_unconfigured: 503,
  invalid_request: 400,
  backoff: 429,
  not_opted_in: 404,
  not_bound: 403,
  kyc_insufficient: 403,
  step_up_required: 401,
  bad_challenge: 400,
  bad_signature: 403,
  already_opted_in: 409,
  rate_limited: 429,
  request_open: 429,
  notification_failed: 503,
  chain_unavailable: 503,
  chain_mismatch: 502,
  enrollment_cap: 409,
  step_up_unavailable: 403,
  onchain_guardian_threshold: 409,
  onchain_recovery_delay: 409,
  onchain_recovery_pending: 409,
  guardian_not_installed: 409,
  bad_config: 400,
  new_config_not_hybrid: 400,
  new_config_guardian_threshold: 400,
  new_config_recovery_delay: 400,
  signer_failed: 502,
};

/** Refusals that count toward the per-IP / per-session backoff (identity probing). */
const BACKOFF_CODES = new Set<RefusalCode>([
  'not_opted_in',
  'not_bound',
  'kyc_insufficient',
  'step_up_required',
  'bad_challenge',
  'bad_signature',
]);

export class PqRecoveryRefusal extends Error {
  readonly status: number;
  constructor(
    readonly code: RefusalCode,
    readonly retryAfterMs?: number,
  ) {
    super(code);
    this.name = 'PqRecoveryRefusal';
    this.status = HTTP[code];
  }
}

export interface RequesterSession {
  sub: string;
  sessionId: string;
  ip: string;
}

/** A subject's live KYC tier and its non-PII evidence. */
export interface KycEvidence {
  tier: number;
  record: KycEvidenceRecord;
}

export interface PqRecoveryDeps {
  store: PgPqRecoveryStore;
  /** eth_call reader on the configured Citrate RPC (chain.ts). */
  reader: PqAccountReader;
  /** KMS/HSM backend; undefined = unconfigured, every opt-in and co-sign refuses. */
  backend: HybridGuardianBackend | undefined;
  /** Live KYC tier and evidence for a subject (see {@link kycEvidenceFromStore}). */
  kyc: (sub: string) => Promise<KycEvidence>;
  /** Passkey step-up (step-up.ts). */
  stepUp: StepUpVerifier;
  /** The owner's own verified contact addresses (user store). */
  ownerContacts: (sub: string) => Promise<string[]>;
  notifier: RecoveryNotifier;
  /** The pinned chain id (PQ_RECOVERY_CHAIN_ID), never read from the RPC per request. */
  chainId: number;
  /** KYC tier required at opt-in; never below KYC_TIER_RECOVERY. */
  minKycLevel: number;
  now?: () => number;
}

const NO_EVIDENCE: KycEvidenceRecord = { name: false, address: false, government_id: false, liveness: false, vendorRefHash: null };

/**
 * KYC tier from the live claim store (keyed by the subject id, as the vendor webhook
 * writes it): KYC_TIER_RECOVERY when the claim is verified, unexpired and reports all
 * four checks; KYC_TIER_VERIFIED when verified without that proof; else KYC_TIER_NONE.
 * The evidence keeps the four booleans and a hash of the vendor reference, never PII.
 */
export async function kycEvidenceFromStore(
  store: { get(sub: string): unknown },
  sub: string,
  now: Date = new Date(),
): Promise<KycEvidence> {
  const claim = (await store.get(sub)) as KycClaim | undefined;
  if (!claim || !effectiveVerified(claim, now)) return { tier: KYC_TIER_NONE, record: NO_EVIDENCE };
  const c = claim.checks;
  const record: KycEvidenceRecord = {
    name: c?.name === true,
    address: c?.address === true,
    government_id: c?.government_id === true,
    liveness: c?.liveness === true,
    vendorRefHash: keccak256(new TextEncoder().encode(claim.vendor_ref)),
  };
  return { tier: hasAllKycChecks(c) ? KYC_TIER_RECOVERY : KYC_TIER_VERIFIED, record };
}

export interface StatusView {
  account: string;
  optedIn: boolean;
  status?: Enrollment['status'];
  guardianKeyHash?: string;
  guardianCosigner?: string;
  kycLevel?: number;
  optedInAt?: number;
}

export class PqRecoveryService {
  private readonly signer: HybridGuardianSigner | undefined;
  private readonly now: () => number;

  constructor(private readonly deps: PqRecoveryDeps) {
    if (!Number.isInteger(deps.minKycLevel) || deps.minKycLevel < KYC_TIER_RECOVERY) {
      throw new Error('minKycLevel must be >= KYC_TIER_RECOVERY (name + address + government ID + liveness)');
    }
    if (!Number.isSafeInteger(deps.chainId) || deps.chainId <= 0) throw new Error('chainId must be pinned to a positive integer');
    this.signer = deps.backend ? new HybridGuardianSigner(deps.backend) : undefined;
    this.now = deps.now ?? (() => Date.now());
  }

  get configured(): boolean {
    return this.signer !== undefined;
  }

  // ── opt-in ───────────────────────────────────────────────────────

  /** A single-use challenge the account signs (ERC-1271) to bind it to this identity. */
  async issueChallenge(s: RequesterSession, account: string): Promise<{ challenge: Hex; expiresAt: number }> {
    const acct = normAccount(account);
    await this.checkBackoff(s);
    const now = this.now();
    if ((await this.deps.store.countChallengesSince(s.sub, now - HOUR_MS)) >= CHALLENGES_PER_HOUR) {
      await this.audit(s, 'opt_in.refused', acct, { reason: 'rate_limited' });
      throw new PqRecoveryRefusal('rate_limited');
    }
    const challenge = keccak256(
      encodeAbiParameters(
        [{ type: 'string' }, { type: 'string' }, { type: 'address' }, { type: 'uint256' }, { type: 'bytes32' }],
        ['citrate-identity/pq-recovery/opt-in/v1', s.sub, getAddress(acct), BigInt(this.deps.chainId), bytesToHex(randomBytes(32))],
      ),
    );
    const expiresAt = now + CHALLENGE_TTL_MS;
    await this.deps.store.putChallenge({ challenge, sub: s.sub, account: acct, issuedAt: now, expiresAt });
    return { challenge, expiresAt };
  }

  async optIn(
    s: RequesterSession,
    req: { account: string; challenge: string; signature: string; contacts?: unknown },
  ): Promise<{ account: string; guardianKeyHash: Hex; guardianCosigner: Address; mldsaPublicKey: Hex; kycLevel: number }> {
    const acct = normAccount(req.account);
    const backend = this.deps.backend;
    if (!backend) throw new PqRecoveryRefusal('service_unconfigured');
    await this.checkBackoff(s);
    const contacts = normContacts(req.contacts);
    if (!isHex(req.challenge) || !isHex(req.signature)) throw new PqRecoveryRefusal('invalid_request');
    const now = this.now();

    if (!(await this.deps.store.takeChallenge(req.challenge, s.sub, acct, now))) await this.fail(s, 'bad_challenge', acct);
    // DATA SOURCE: PQAccount.isValidSignature(challenge, signature) by eth_call on the configured RPC.
    let ok = false;
    try {
      ok = await this.deps.reader.isValidSignature(acct as Address, req.challenge as Hex, req.signature as Hex);
    } catch {
      ok = false;
    }
    if (!ok) await this.fail(s, 'bad_signature', acct);
    const kyc = await this.deps.kyc(s.sub);
    if (kyc.tier < this.deps.minKycLevel) await this.fail(s, 'kyc_insufficient', acct);
    const level = kyc.tier;

    const existing = await this.deps.store.getEnrollment(acct);
    if (existing && existing.status !== 'deletion_scheduled') throw new PqRecoveryRefusal('already_opted_in');
    // Each enrollment costs two KMS keys: cap them per identity BEFORE any key exists.
    if ((await this.deps.store.countLiveEnrollmentsForSub(s.sub)) >= MAX_ENROLLMENTS_PER_SUB) {
      await this.audit(s, 'opt_in.refused', acct, { reason: 'enrollment_cap' });
      throw new PqRecoveryRefusal('enrollment_cap');
    }
    if (existing) await this.deps.store.deleteRetiredEnrollment(acct);

    let pair;
    try {
      pair = await backend.createKeyPair(acct as Address);
    } catch (err) {
      logBackendFailure('createKeyPair', err);
      throw new PqRecoveryRefusal('signer_failed');
    }
    if (pair.mldsaPublicKey.length !== MLDSA65_PUBLIC_KEY_BYTES) throw new PqRecoveryRefusal('signer_failed');
    const hash = guardianKeyHash(pair.mldsaPublicKey);
    const enrollment: Enrollment = {
      account: acct,
      sub: s.sub,
      chainId: this.deps.chainId,
      kycLevel: level,
      kycEvidence: kyc.record,
      backend: backend.kind,
      mldsaKeyRef: pair.mldsaKeyRef,
      secpKeyRef: pair.secpKeyRef,
      mldsaPublicKey: bytesToHex(pair.mldsaPublicKey),
      guardianKeyHash: hash,
      secpAddress: getAddress(pair.secpAddress),
      contacts,
      status: 'active',
      optedInAt: now,
    };
    await this.deps.store.insertEnrollment(enrollment);
    await this.deps.store.appendAudit(
      {
        actor: s.sub,
        action: 'opt_in',
        account: acct,
        detail: {
          chainId: this.deps.chainId,
          kycLevel: level,
          kycEvidence: kyc.record,
          backend: backend.kind,
          mldsaKeyRef: pair.mldsaKeyRef,
          secpKeyRef: pair.secpKeyRef,
          guardianKeyHash: hash,
          guardianCosigner: enrollment.secpAddress,
          contactCount: contacts.length,
        },
      },
      now,
    );
    await this.clearBackoff(s);
    await this.announce(enrollment, { kind: 'opted_in', account: acct, at: now });
    return {
      account: acct,
      guardianKeyHash: hash,
      guardianCosigner: enrollment.secpAddress as Address,
      mldsaPublicKey: enrollment.mldsaPublicKey as Hex,
      kycLevel: level,
    };
  }

  // ── opt-out (guardian rotation) ──────────────────────────────────

  async optOut(
    s: RequesterSession,
    req: { account: string; assertion?: unknown },
  ): Promise<{ account: string; status: Enrollment['status'] }> {
    const acct = normAccount(req.account);
    await this.checkBackoff(s);
    const e = await this.deps.store.getEnrollment(acct);
    if (!e || e.status === 'deletion_scheduled') return this.fail(s, 'not_opted_in', acct);
    if (e.sub !== s.sub) return this.fail(s, 'not_bound', acct);
    if (e.status === 'active') {
      const binding = stepUpBinding('opt-out', acct as Address, this.deps.chainId);
      if (!(await this.deps.stepUp.verify(s.sub, binding, req.assertion, this.now()))) {
        return this.fail(s, 'step_up_required', acct, e);
      }
    }
    const now = this.now();
    if (e.status === 'active') {
      await this.deps.store.markPendingRemoval(acct, now);
      await this.deps.store.appendAudit({ actor: s.sub, action: 'opt_out', account: acct }, now);
      await this.announce(e, { kind: 'opted_out', account: acct, at: now });
    }
    return { account: acct, status: await this.reconcileOptOut(acct) };
  }

  /**
   * Keys are scheduled for deletion only after the account's on-chain guardians no
   * longer contain the Citrate guardian hash (the wallet's `rotate` removed it).
   * DATA SOURCE: PQAccount.guardians() by eth_call.
   */
  async reconcileOptOut(account: string): Promise<Enrollment['status']> {
    const e = await this.deps.store.getEnrollment(account);
    if (!e) return 'deletion_scheduled';
    if (e.status !== 'pending_removal' || !this.deps.backend) return e.status;
    let onChain: string[];
    try {
      onChain = (await this.deps.reader.guardians(account as Address)).map((g) => g.toLowerCase());
    } catch {
      return e.status;
    }
    if (onChain.includes(e.guardianKeyHash.toLowerCase())) return e.status;
    const now = this.now();
    try {
      await this.deps.backend.scheduleKeyDeletion(e.mldsaKeyRef);
      await this.deps.backend.scheduleKeyDeletion(e.secpKeyRef);
    } catch (err) {
      logBackendFailure('scheduleKeyDeletion', err);
      return e.status;
    }
    await this.deps.store.markDeletionScheduled(account, now);
    await this.deps.store.appendAudit(
      { actor: 'system', action: 'keys_deletion_scheduled', account, detail: { mldsaKeyRef: e.mldsaKeyRef, secpKeyRef: e.secpKeyRef } },
      now,
    );
    return 'deletion_scheduled';
  }

  async status(s: RequesterSession, account: string): Promise<StatusView> {
    const acct = normAccount(account);
    const e = await this.deps.store.getEnrollment(acct);
    // Another subject learns nothing about the account's enrollment.
    if (!e || e.sub !== s.sub) return { account: acct, optedIn: false };
    const status = e.status === 'pending_removal' ? await this.reconcileOptOut(acct) : e.status;
    return {
      account: acct,
      optedIn: status === 'active',
      status,
      guardianKeyHash: e.guardianKeyHash,
      guardianCosigner: e.secpAddress,
      kycLevel: e.kycLevel,
      optedInAt: e.optedInAt,
    };
  }

  // ── step-up ──────────────────────────────────────────────────────

  /**
   * WebAuthn request options for a step-up bound to this action, account and (for
   * 'recover') the locally computed hash of the proposed config. Only the bound
   * identity of an enrolled account gets options.
   */
  async stepUpOptions(
    s: RequesterSession,
    req: { account: string; action: string; newConfig?: string },
  ): Promise<{ options: unknown }> {
    const acct = normAccount(req.account);
    if (req.action !== 'recover' && req.action !== 'opt-out') throw new PqRecoveryRefusal('invalid_request');
    const action: StepUpAction = req.action;
    await this.checkBackoff(s);
    const e = await this.deps.store.getEnrollment(acct);
    if (!e || e.status === 'deletion_scheduled') return this.fail(s, 'not_opted_in', acct);
    if (e.sub !== s.sub) return this.fail(s, 'not_bound', acct, e);
    let configHash: Hex | undefined;
    if (action === 'recover') {
      try {
        configHash = localConfigHash(decodeConfigV2(String(req.newConfig ?? '') as Hex));
      } catch {
        throw new PqRecoveryRefusal('bad_config');
      }
    }
    const binding = stepUpBinding(action, acct as Address, this.deps.chainId, configHash);
    const options = await this.deps.stepUp.options(s.sub, binding, this.now());
    if (!options) throw new PqRecoveryRefusal('step_up_unavailable');
    return { options };
  }

  // ── recovery co-sign ─────────────────────────────────────────────

  async coSign(
    s: RequesterSession,
    req: { account: string; newConfig: string; assertion?: unknown },
  ): Promise<{
    requestId: string;
    account: string;
    newConfigHash: Hex;
    digest: Hex;
    guardianIndex: number;
    guardianKeyHash: string;
    mldsaPublicKey: Hex;
    mldsaSignature: Hex;
    ecdsaSignature: Hex;
  }> {
    const acct = normAccount(req.account);
    const signer = this.signer;
    if (!signer) throw new PqRecoveryRefusal('service_unconfigured');
    await this.checkBackoff(s);

    // 1-3: identity, KYC, step-up.
    const e = await this.deps.store.getEnrollment(acct);
    if (!e || e.status !== 'active') return this.fail(s, 'not_opted_in', acct);
    if (e.sub !== s.sub) return this.fail(s, 'not_bound', acct, e);
    const liveTier = (await this.deps.kyc(s.sub)).tier;
    if (liveTier < e.kycLevel || liveTier < this.deps.minKycLevel) return this.fail(s, 'kyc_insufficient', acct, e);

    let cfg: PqConfigV2;
    try {
      cfg = decodeConfigV2(req.newConfig as Hex);
    } catch {
      throw new PqRecoveryRefusal('bad_config');
    }
    // The hash the service names, notifies and signs over: computed here from the
    // decoded config, never taken from the RPC.
    const newConfigHash = localConfigHash(cfg);

    // 3: step-up bound to this exact request.
    const binding = stepUpBinding('recover', acct as Address, this.deps.chainId, newConfigHash);
    if (!(await this.deps.stepUp.verify(s.sub, binding, req.assertion, this.now()))) {
      return this.fail(s, 'step_up_required', acct, e);
    }

    // 4: limits.
    const now = this.now();
    if ((await this.deps.store.countRequestsSince(acct, now - REQUEST_WINDOW_MS)) >= REQUESTS_PER_WINDOW) {
      await this.audit(s, 'recovery.refused', acct, { reason: 'rate_limited' });
      throw new PqRecoveryRefusal('rate_limited');
    }
    const requestId = randomUUID();
    if (!(await this.deps.store.tryOpenRequest(acct, requestId, now, now - OPEN_LEASE_MS, now - OPEN_REQUEST_TTL_MS))) {
      await this.audit(s, 'recovery.refused', acct, { reason: 'request_open' });
      throw new PqRecoveryRefusal('request_open');
    }
    await this.deps.store.insertRequest({ requestId, account: acct, sub: s.sub, createdAt: now });
    const checks = ['identity_bound', 'kyc_level', 'step_up', 'rate_limits'];

    try {
      if (e.chainId !== this.deps.chainId) throw new PqRecoveryRefusal('chain_mismatch');

      // 5: notify BEFORE anything is signed.
      const delivered = await this.announce(e, { kind: 'requested', account: acct, at: now, requestId, newConfigHash });
      if (delivered === 0) throw new PqRecoveryRefusal('notification_failed');
      checks.push('notified');

      // 6: on-chain state (eth_call on the configured RPC) and the proposed config.
      if ((await this.chain(() => this.deps.reader.guardianThreshold(acct as Address))) < 2) {
        throw new PqRecoveryRefusal('onchain_guardian_threshold');
      }
      if ((await this.chain(() => this.deps.reader.recoveryDelay(acct as Address))) < MIN_RECOVERY_DELAY_SEC) {
        throw new PqRecoveryRefusal('onchain_recovery_delay');
      }
      const pending = await this.chain(() => this.deps.reader.pendingRecoveryHash(acct as Address));
      if (pending.toLowerCase() !== ZERO32) throw new PqRecoveryRefusal('onchain_recovery_pending');
      const guardians = (await this.chain(() => this.deps.reader.guardians(acct as Address))).map((g) => g.toLowerCase());
      const guardianIndex = guardians.indexOf(e.guardianKeyHash.toLowerCase());
      if (guardianIndex < 0) throw new PqRecoveryRefusal('guardian_not_installed');
      const policy = checkRecoveryConfig(cfg);
      if (policy) throw new PqRecoveryRefusal(policy);
      checks.push('onchain_guardian_threshold', 'onchain_recovery_delay', 'no_pending_recovery', 'guardian_installed', 'new_config_hybrid');

      // 7: the digest, computed here (pinned chain id, on-chain configNonce), and
      // cross-checked against the account's own view functions before anything is signed.
      // DATA SOURCE: PQAccount.configNonce / configHash / recoveryDigest by eth_call.
      const nonce = await this.chain(() => this.deps.reader.configNonce(acct as Address));
      const digest = localRecoveryDigest(acct as Address, this.deps.chainId, nonce, newConfigHash);
      const rpcConfigHash = await this.chain(() => this.deps.reader.configHash(acct as Address, cfg));
      const rpcDigest = await this.chain(() => this.deps.reader.recoveryDigest(acct as Address, newConfigHash));
      if (!sameWord(rpcConfigHash, newConfigHash) || !sameWord(rpcDigest, digest)) {
        throw new PqRecoveryRefusal('chain_mismatch');
      }
      checks.push('digest_cross_checked');
      if (!(await this.deps.store.renewLease(acct, requestId, this.now()))) throw new PqRecoveryRefusal('request_open');
      let sig;
      try {
        sig = await signer.signRecovery(
          {
            mldsaKeyRef: e.mldsaKeyRef,
            secpKeyRef: e.secpKeyRef,
            mldsaPublicKey: hexToBytes(e.mldsaPublicKey as Hex),
            secpAddress: e.secpAddress as Address,
          },
          digest,
        );
      } catch (err) {
        logBackendFailure('sign', err);
        throw new PqRecoveryRefusal('signer_failed');
      }
      const signedAt = this.now();
      await this.deps.store.holdSignedRequest(acct, requestId, signedAt);
      await this.deps.store.finishRequest(requestId, 'signed', signedAt);
      await this.audit(s, 'recovery.signed', acct, {
        requestId,
        newConfigHash,
        digest,
        guardianIndex,
        checks,
        backend: e.backend,
        mldsaKeyRef: e.mldsaKeyRef,
        secpKeyRef: e.secpKeyRef,
        mldsaSignatureHash: keccak256(sig.mldsaSignature),
        ecdsaSignatureHash: keccak256(sig.ecdsaSignature),
        requestedAt: now,
        signedAt,
      });
      await this.clearBackoff(s);
      await this.announce(e, { kind: 'signed', account: acct, at: signedAt, requestId, newConfigHash });
      return {
        requestId,
        account: acct,
        newConfigHash,
        digest,
        guardianIndex,
        guardianKeyHash: e.guardianKeyHash,
        mldsaPublicKey: e.mldsaPublicKey as Hex,
        ...sig,
      };
    } catch (err) {
      // Nothing has left the process unless the return below ran, so any failure frees the slot.
      const code = err instanceof PqRecoveryRefusal ? err.code : 'chain_unavailable';
      await this.deps.store.releaseRequest(acct, requestId);
      await this.deps.store.finishRequest(requestId, 'refused', this.now());
      await this.audit(s, 'recovery.refused', acct, { requestId, reason: code, checks });
      throw err instanceof PqRecoveryRefusal ? err : new PqRecoveryRefusal('chain_unavailable');
    }
  }

  // ── helpers ──────────────────────────────────────────────────────

  private async chain<T>(f: () => Promise<T>): Promise<T> {
    try {
      return await f();
    } catch {
      throw new PqRecoveryRefusal('chain_unavailable');
    }
  }

  private async announce(e: Enrollment, notice: RecoveryNotice): Promise<number> {
    let owner: string[] = [];
    try {
      owner = await this.deps.ownerContacts(e.sub);
    } catch {
      owner = [];
    }
    const to = [...new Set([...owner, ...e.contacts].map((x) => x.trim().toLowerCase()).filter((x) => EMAIL_RE.test(x)))];
    if (to.length === 0) return 0;
    try {
      return await this.deps.notifier.notify(to, notice);
    } catch {
      return 0;
    }
  }

  private async audit(s: RequesterSession, action: string, account: string, detail: Record<string, unknown>): Promise<void> {
    await this.deps.store.appendAudit({ actor: s.sub, action, account, detail }, this.now());
  }

  private keys(s: RequesterSession): string[] {
    return [`ip:${s.ip}`, `session:${s.sessionId}`];
  }

  private async checkBackoff(s: RequesterSession): Promise<void> {
    const now = this.now();
    let wait = 0;
    for (const k of this.keys(s)) {
      const b = await this.deps.store.getBackoff(k);
      if (b && b.nextAllowedAt > now) wait = Math.max(wait, b.nextAllowedAt - now);
    }
    if (wait > 0) throw new PqRecoveryRefusal('backoff', wait);
  }

  private async clearBackoff(s: RequesterSession): Promise<void> {
    for (const k of this.keys(s)) await this.deps.store.clearBackoff(k);
  }

  /** Records the refusal (audit + backoff for identity failures, lockout alert) and throws. */
  private async fail(s: RequesterSession, code: RefusalCode, account: string, e?: Enrollment): Promise<never> {
    const now = this.now();
    let worst = 0;
    if (BACKOFF_CODES.has(code)) {
      for (const k of this.keys(s)) {
        const failures = ((await this.deps.store.getBackoff(k))?.failures ?? 0) + 1;
        const delay = Math.min(BACKOFF_BASE_MS * 2 ** (failures - 1), BACKOFF_MAX_MS);
        await this.deps.store.setBackoff(k, failures, now + delay);
        worst = Math.max(worst, failures);
      }
    }
    await this.audit(s, 'refused', account, { reason: code });
    if (e && worst === LOCKOUT_ALERT_AT) {
      await this.audit(s, 'lockout', account, { failures: worst });
      await this.announce(e, { kind: 'lockout', account, at: now });
    }
    throw new PqRecoveryRefusal(code);
  }
}

/** Equality of two 32-byte words given as hex (case-insensitive); false for anything malformed. */
function sameWord(a: unknown, b: unknown): boolean {
  if (typeof a !== 'string' || typeof b !== 'string' || !isHex(a, { strict: true }) || !isHex(b, { strict: true })) return false;
  return a.length === 66 && a.toLowerCase() === b.toLowerCase();
}

function normAccount(a: string): string {
  if (typeof a !== 'string' || !isAddress(a)) throw new PqRecoveryRefusal('invalid_request');
  return a.toLowerCase();
}

function normContacts(raw: unknown): string[] {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw) || raw.length > MAX_CONTACTS) throw new PqRecoveryRefusal('invalid_request');
  const out: string[] = [];
  for (const c of raw) {
    if (typeof c !== 'string' || !EMAIL_RE.test(c.trim()) || c.length > 254) throw new PqRecoveryRefusal('invalid_request');
    out.push(c.trim().toLowerCase());
  }
  return [...new Set(out)];
}

/** Logs which backend call failed and its error class only (KmsError messages carry the KMS error type, never data). */
function logBackendFailure(op: string, err: unknown): void {
  const name = err instanceof Error ? err.name : 'Error';
  const msg = err instanceof GuardianSignerError || (err instanceof Error && err.name === 'KmsError') ? `: ${err.message}` : '';
  // eslint-disable-next-line no-console
  console.error(`[pq-recovery] backend ${op} failed (${name}${msg})`);
}
