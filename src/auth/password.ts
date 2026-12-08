/**
 * Argon2id password hashing for email + password sign-up (WP-6 of EW-S1).
 *
 * AUTH-HARDEN (owner decision 2026-12-08 round 3 item 6): every password- or PIN-derived key
 * in the federation uses Argon2id with at least 64 MiB and t=3, so this moved up from the
 * OWASP 2024 minimum (19 MiB, t=2):
 *
 *   memory cost: 64 MiB (65536 KiB)
 *   time cost:   3 iterations
 *   parallelism: 1
 *   hash length: 32 bytes (default)
 *
 * Hashes made under the old parameters still verify; a successful sign-in re-hashes the
 * password under these ({@link needsRehash}).
 */

import { Algorithm, hash, verify } from '@node-rs/argon2';

/** Errors from password hashing. */
export class PasswordError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PasswordError';
  }
}

/** The federation floor (AUTH-HARDEN): Argon2id, 64 MiB, t=3. */
export const ARGON2_OPTIONS = {
  algorithm: Algorithm.Argon2id,
  memoryCost: 65536, // 64 MiB
  timeCost: 3,
  parallelism: 1,
} as const;

const MIN_PASSWORD_LENGTH = 8;
const MAX_PASSWORD_LENGTH = 1024;

/**
 * Hash a password with Argon2id. Throws `PasswordError` if the
 * candidate is outside the length bounds (a defence-in-depth check on
 * top of the UI validation).
 */
export async function hashPassword(plaintext: string): Promise<string> {
  assertPasswordBounds(plaintext);
  return hash(plaintext, ARGON2_OPTIONS);
}

/**
 * The cheap length checks {@link hashPassword} applies, on their own: callers validate a
 * request BEFORE any rate-limit or backoff check without paying for an Argon2id hash.
 */
export function assertPasswordBounds(plaintext: string): void {
  if (typeof plaintext !== 'string') {
    throw new PasswordError('password must be a string');
  }
  if (plaintext.length < MIN_PASSWORD_LENGTH) {
    throw new PasswordError(`password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  }
  if (plaintext.length > MAX_PASSWORD_LENGTH) {
    throw new PasswordError(`password must be at most ${MAX_PASSWORD_LENGTH} characters`);
  }
}

/**
 * Verify a password against a stored Argon2id digest. Constant-time
 * inside @node-rs/argon2; returns false on any error rather than
 * throwing, so a malformed stored hash is treated as "wrong password"
 * to a caller that doesn't want to distinguish.
 */
export async function verifyPassword(plaintext: string, storedHash: string): Promise<boolean> {
  if (typeof plaintext !== 'string' || typeof storedHash !== 'string' || storedHash.length === 0) {
    return false;
  }
  try {
    return await verify(storedHash, plaintext);
  } catch {
    return false;
  }
}

/**
 * True when a stored digest is weaker than {@link ARGON2_OPTIONS} (not Argon2id, or less
 * memory, fewer iterations): the caller re-hashes the password after a successful check.
 */
export function needsRehash(storedHash: string): boolean {
  const m = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$/.exec(storedHash);
  if (!m) return true;
  return Number(m[1]) < ARGON2_OPTIONS.memoryCost || Number(m[2]) < ARGON2_OPTIONS.timeCost;
}
