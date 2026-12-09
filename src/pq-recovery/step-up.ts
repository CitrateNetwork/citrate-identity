/**
 * Step-up for the PQ recovery service (ADR_PQ_ACCOUNTS 13.2): a fresh, user-verified
 * WebAuthn assertion from one of the subject's own passkeys, bound to the exact
 * action. Replaces "signed in within the last 5 minutes" for co-sign and opt-out.
 *
 * Binding: the WebAuthn challenge is random and single-use, and the server stores it
 * with (sub, binding), where binding = keccak256(abi.encode(STEP_UP_TAG, action,
 * account, chainId, newConfigHash)). An assertion made for one account, one action
 * or one proposed config cannot be replayed for another. Only a credential whose
 * owner is `sub` counts, and user verification (biometric / PIN) is required
 * (webauthn.ts verifyAuthentication).
 *
 * DATA SOURCES (Rule 7): the passkey credential store (webauthn_credentials, via
 * auth/stores.ts getWebAuthnStore) and the pq_recovery_stepup table (store-pg.ts).
 */
import { randomBytes } from 'node:crypto';
import type { AuthenticationResponseJSON, PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/server';
import { encodeAbiParameters, getAddress, keccak256, type Address, type Hex } from 'viem';

import type { WebAuthnCredentialStore } from '../auth/stores.js';
import { buildAuthenticationOptions, verifyAuthentication, type RelyingPartyConfig } from '../auth/webauthn.js';
import type { PgPqRecoveryStore } from './store-pg.js';

export const STEP_UP_TTL_MS = 5 * 60 * 1000;
export type StepUpAction = 'recover' | 'opt-out';
const ZERO32 = `0x${'00'.repeat(32)}` as Hex;

/** What the step-up is for; `newConfigHash` is the locally computed hash for 'recover', zero otherwise. */
export function stepUpBinding(action: StepUpAction, account: Address, chainId: number, newConfigHash: Hex = ZERO32): Hex {
  // A recover step-up is always bound to one proposed config; never a blanket one.
  if (action === 'recover' && BigInt(newConfigHash) === 0n) throw new Error('a recover step-up must name the proposed config hash');
  if (action === 'opt-out' && BigInt(newConfigHash) !== 0n) throw new Error('an opt-out step-up names no config');
  return keccak256(
    encodeAbiParameters(
      [{ type: 'string' }, { type: 'string' }, { type: 'address' }, { type: 'uint256' }, { type: 'bytes32' }],
      ['citrate-identity/pq-recovery/step-up/v1', action, getAddress(account), BigInt(chainId), newConfigHash],
    ),
  );
}

export interface StepUpVerifier {
  /** WebAuthn request options for the subject's passkeys, or undefined when it has none. */
  options(sub: string, binding: Hex, now: number): Promise<PublicKeyCredentialRequestOptionsJSON | undefined>;
  /** True only for a fresh, user-verified assertion by the subject's passkey over a challenge issued for `binding`. */
  verify(sub: string, binding: Hex, assertion: unknown, now: number): Promise<boolean>;
}

export class PasskeyStepUp implements StepUpVerifier {
  constructor(
    private readonly deps: {
      rp: RelyingPartyConfig;
      credentials: () => WebAuthnCredentialStore;
      store: PgPqRecoveryStore;
    },
  ) {}

  async options(sub: string, binding: Hex, now: number): Promise<PublicKeyCredentialRequestOptionsJSON | undefined> {
    let creds: { credentialId: Buffer }[];
    try {
      creds = await this.deps.credentials().listByUserId(sub);
    } catch {
      creds = []; // e.g. a wallet-only subject (non-UUID id): no passkeys
    }
    if (creds.length === 0) return undefined;
    const opts = await buildAuthenticationOptions({ rp: this.deps.rp, allowCredentialIds: creds.map((c) => c.credentialId) });
    // buildAuthenticationOptions already draws a random challenge; mix in more so the
    // stored key never depends on one library default.
    const challenge = Buffer.concat([Buffer.from(opts.challenge, 'base64url'), randomBytes(16)]).toString('base64url');
    await this.deps.store.putStepUp({ challenge, sub, binding, expiresAt: now + STEP_UP_TTL_MS });
    return { ...opts, challenge };
  }

  async verify(sub: string, binding: Hex, assertion: unknown, now: number): Promise<boolean> {
    const response = parseAssertion(assertion);
    if (!response) return false;
    let challenge: string;
    try {
      const cd = JSON.parse(Buffer.from(response.response.clientDataJSON, 'base64url').toString('utf8')) as { challenge?: unknown };
      if (typeof cd.challenge !== 'string' || cd.challenge.length === 0 || cd.challenge.length > 256) return false;
      challenge = cd.challenge;
    } catch {
      return false;
    }
    // Single use: consumed before the signature check, so a failed attempt burns it too.
    if (!(await this.deps.store.takeStepUp(challenge, sub, binding, now))) return false;
    const store = this.deps.credentials();
    const cred = await store.findByCredentialId(Buffer.from(response.id, 'base64url')).catch(() => undefined);
    if (!cred || cred.userId !== sub) return false;
    try {
      const v = await verifyAuthentication({
        rp: this.deps.rp,
        expectedChallenge: challenge,
        response,
        storedCredential: { credentialId: cred.credentialId, publicKeyCose: cred.publicKeyCose, signCount: cred.signCount },
      });
      await store.recordAssertion(cred.credentialId, v.newSignCount);
      return true;
    } catch {
      return false;
    }
  }
}

function parseAssertion(a: unknown): AuthenticationResponseJSON | undefined {
  if (!a || typeof a !== 'object') return undefined;
  const r = a as Partial<AuthenticationResponseJSON>;
  if (typeof r.id !== 'string' || r.id.length === 0 || r.id.length > 1024) return undefined;
  const resp = r.response as Partial<AuthenticationResponseJSON['response']> | undefined;
  if (!resp || typeof resp.clientDataJSON !== 'string' || typeof resp.authenticatorData !== 'string' || typeof resp.signature !== 'string') {
    return undefined;
  }
  return a as AuthenticationResponseJSON;
}
