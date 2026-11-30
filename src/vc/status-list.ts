/**
 * TOK1B I1-4: IETF Token Status List (draft-ietf-oauth-status-list), 1 bit per credential.
 *
 * Bit i lives in byte i >> 3 at position i & 7 (least significant bit first); the byte array
 * is DEFLATE-compressed in the ZLIB format and base64url-encoded into `status_list.lst`, and
 * the list is published as a signed `statuslist+jwt` (fed ADR-2026-07-11 section 5).
 * Revocation is one way: a bit never returns to 0 (renewal issues a new credential).
 * Indexes are assigned at random among unused ones (the draft's privacy considerations), so
 * an index in a presentation does not reveal issuance order.
 *
 * In-memory here; persistence and the `/credentials/status/<id>` endpoint come with the
 * issuance endpoints once the production signing key exists (I1-3).
 */

import { randomInt } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import { SignJWT, type KeyLike } from 'jose';

export class StatusList {
  private readonly bytes: Uint8Array;
  private readonly used: Uint8Array;
  private count = 0;

  constructor(readonly capacity: number) {
    if (!Number.isInteger(capacity) || capacity <= 0) throw new Error('status list capacity must be a positive integer');
    this.bytes = new Uint8Array(Math.ceil(capacity / 8));
    this.used = new Uint8Array(capacity);
  }

  /** Reserve a random unused index for a new credential. */
  allocate(): number {
    if (this.count >= this.capacity) throw new Error('status list is full');
    // Rejection sampling; when the list is nearly full, fall back to a scan from a random start.
    for (let tries = 0; tries < 64; tries++) {
      const i = randomInt(this.capacity);
      if (!this.used[i]) return this.take(i);
    }
    const start = randomInt(this.capacity);
    for (let k = 0; k < this.capacity; k++) {
      const i = (start + k) % this.capacity;
      if (!this.used[i]) return this.take(i);
    }
    throw new Error('status list is full');
  }

  private take(i: number): number {
    this.used[i] = 1;
    this.count++;
    return i;
  }

  private check(idx: number): void {
    if (!Number.isInteger(idx) || idx < 0 || idx >= this.capacity || !this.used[idx]) {
      throw new Error(`status index ${idx} out of range or not allocated`);
    }
  }

  get(idx: number): 0 | 1 {
    this.check(idx);
    return ((this.bytes[idx >> 3] >> (idx & 7)) & 1) as 0 | 1;
  }

  /** Mark a credential revoked. Idempotent; never reversible. */
  revoke(idx: number): void {
    this.check(idx);
    this.bytes[idx >> 3] |= 1 << (idx & 7);
  }

  /** `status_list.lst`: zlib-deflated bytes, base64url. */
  encoded(): string {
    return deflateSync(Buffer.from(this.bytes)).toString('base64url');
  }

  async toToken(opts: { sub: string; kid: string; privateKey: KeyLike; now: number; ttlSeconds: number }): Promise<string> {
    const iat = Math.floor(opts.now / 1000);
    return new SignJWT({ ttl: opts.ttlSeconds, status_list: { bits: 1, lst: this.encoded() } })
      .setProtectedHeader({ alg: 'ES256', typ: 'statuslist+jwt', kid: opts.kid })
      .setSubject(opts.sub)
      .setIssuedAt(iat)
      .setExpirationTime(iat + opts.ttlSeconds)
      .sign(opts.privateKey);
  }
}
