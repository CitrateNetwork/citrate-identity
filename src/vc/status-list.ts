/**
 * TOK1B I1-4: IETF Token Status List (draft-ietf-oauth-status-list), 1 bit per credential.
 *
 * Bit i lives in byte i >> 3 at position i & 7 (least significant bit first); the byte array
 * is DEFLATE-compressed in the ZLIB format and base64url-encoded into `status_list.lst`, and
 * the list is published as a signed `statuslist+jwt` (fed ADR-2026-07-11 section 5).
 * Revocation is one way: a bit never returns to 0 (renewal issues a new credential).
 *
 * In-memory here; persistence and the `/credentials/status/<id>` endpoint come with the
 * issuance endpoints once the production signing key exists (I1-3).
 */

import { deflateSync } from 'node:zlib';
import { SignJWT, type KeyLike } from 'jose';

export class StatusList {
  private readonly bytes: Uint8Array;
  private next = 0;

  constructor(readonly capacity: number) {
    if (!Number.isInteger(capacity) || capacity <= 0) throw new Error('status list capacity must be a positive integer');
    this.bytes = new Uint8Array(Math.ceil(capacity / 8));
  }

  /** Reserve the next index for a new credential. */
  allocate(): number {
    if (this.next >= this.capacity) throw new Error('status list is full');
    return this.next++;
  }

  private check(idx: number): void {
    if (!Number.isInteger(idx) || idx < 0 || idx >= this.next) throw new Error(`status index ${idx} out of range`);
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
