/**
 * TOK1B I1-4: SD-JWT VC export of the KYC attestation.
 *
 * Format (posted as the X5 interface line in codex/LOG.md, lead: no objection): fed
 * ADR-2026-07-11-openid4vci-sdjwt-issuer section 2.2 `CitrateKYCAttestation`, format
 * `dc+sd-jwt`, ES256 issuer signature, holder binding `cnf.jwk` (P-256 public key), and
 * `status.status_list` (IETF token status list). Every claim is selectively disclosable:
 * `verified`, `verified_at`, `expires_at`, `level`, plus the TOK1B booleans `adult` (X-1)
 * and `unique_person` (only when the case is bound to a deduplicated person, I1-2).
 *
 * Never in a credential: name, date of birth, document number, nationality, address,
 * images, email (ADR-2026-07-11 section 2.2; INV-I1 spirit).
 *
 * The issuer key is passed in by the caller. The production key lives in KMS or an HSM
 * (I1-3, owner infra); this module never loads, stores or logs key material.
 *
 * Privacy: `_sd` is padded with decoy digests to a fixed length (SD-JWT section 4.2.5), so
 * its length does not reveal which claims exist; disclosed dates are calendar dates; the
 * status index is random (`status-list.ts`).
 *
 * FOR THE ENDPOINT PR (OpenID4VCI, not built yet): this library binds whatever public JWK
 * the caller passes. The endpoint MUST verify the proof-of-possession JWT for that key, tie
 * it to the authenticated subject, and cap live credentials per person (revoke the prior one
 * on reissue). Otherwise one verified person could mint any number of `unique_person`
 * credentials bound to other people's keys.
 */

import { createHash, randomBytes } from 'node:crypto';
import { SignJWT, importJWK, jwtVerify, type JWK, type KeyLike } from 'jose';
import type { StatusList } from './status-list.js';

export const KYC_ATTESTATION_VCT = 'https://citrate.ai/credentials/kyc-attestation/v1';
/** A credential lives at most this long, and never past the KYC record. */
export const MAX_VC_TTL_MS = 30 * 864e5;
/** Fixed `_sd` length: real digests plus decoys. Must be at least the number of claims. */
export const SD_DIGEST_COUNT = 8;

export class VcIssueError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VcIssueError';
  }
}

export interface KycAttestationFacts {
  status: 'verified' | 'pending' | 'revoked';
  verifiedAt: number;
  expiresAt: number;
  /** TOK1B X-1 result from the engine. */
  adult: 'adult' | 'minor' | 'unknown';
  /** TOK1B I1-2: the case is bound to a deduplicated person record. */
  personBound: boolean;
}

function disclosure(name: string, value: unknown): { encoded: string; digest: string } {
  const salt = randomBytes(16).toString('base64url');
  const encoded = Buffer.from(JSON.stringify([salt, name, value]), 'utf8').toString('base64url');
  return { encoded, digest: createHash('sha256').update(encoded, 'ascii').digest('base64url') };
}

function assertHolderJwk(jwk: JWK): JWK {
  if ('d' in jwk) throw new VcIssueError('holder key must be a public key (private member present)');
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) {
    throw new VcIssueError('holder key must be a P-256 public JWK (HAIP)');
  }
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

/** Calendar date only: a full timestamp would match the KYC case's log and DB times. */
const isoDate = (ms: number) => new Date(ms).toISOString().slice(0, 10);

function decoyDigest(): string {
  return createHash('sha256').update(randomBytes(32)).digest('base64url');
}

export async function issueKycAttestation(input: {
  facts: KycAttestationFacts;
  holderJwk: JWK;
  issuer: { iss: string; kid: string; privateKey: KeyLike };
  status: { list: StatusList; uri: string };
  now: number;
  /**
   * `sbt`: the credential backs the membership token path, so the case MUST be bound to a
   * deduplicated person (I1-2); a manually approved case without that link is refused.
   * `kyc`: a plain KYC attestation; `unique_person` is disclosed only if bound.
   * Required, so an SBT-path caller cannot skip the person check by omission.
   */
  purpose: 'kyc' | 'sbt';
}): Promise<{ sdJwt: string; statusIdx: number }> {
  const { facts, now } = input;
  if (input.purpose === 'sbt' && !facts.personBound) {
    throw new VcIssueError('SBT-path credential requires a deduplicated person record (TOK1B I1-2)');
  }
  if (facts.status !== 'verified') throw new VcIssueError('KYC record is not verified');
  if (facts.expiresAt <= now) throw new VcIssueError('KYC record has expired');
  if (facts.adult !== 'adult') throw new VcIssueError('adult check has not passed (TOK1B X-1)');
  const cnf = { jwk: assertHolderJwk(input.holderJwk) };
  try {
    await importJWK(cnf.jwk, 'ES256'); // rejects a point that is not on P-256
  } catch {
    throw new VcIssueError('holder key is not a valid P-256 public key');
  }

  const claims: [string, unknown][] = [
    ['verified', true],
    ['verified_at', isoDate(facts.verifiedAt)],
    ['expires_at', isoDate(facts.expiresAt)],
    ['level', 'T1'],
    ['adult', true],
  ];
  if (facts.personBound) claims.push(['unique_person', true]);
  const ds = claims.map(([n, v]) => disclosure(n, v));
  // Pad with decoys to a fixed length, then sort, so neither length nor position reveals
  // which claims exist or which digest is which.
  const sd = ds.map((d) => d.digest);
  while (sd.length < SD_DIGEST_COUNT) sd.push(decoyDigest());
  sd.sort();

  const statusIdx = input.status.list.allocate();
  const iat = Math.floor(now / 1000);
  const exp = Math.floor(Math.min(facts.expiresAt, now + MAX_VC_TTL_MS) / 1000);
  const jwt = await new SignJWT({
    vct: KYC_ATTESTATION_VCT,
    _sd: sd,
    _sd_alg: 'sha-256',
    cnf,
    status: { status_list: { idx: statusIdx, uri: input.status.uri } },
  })
    .setProtectedHeader({ alg: 'ES256', typ: 'dc+sd-jwt', kid: input.issuer.kid })
    .setIssuer(input.issuer.iss)
    .setIssuedAt(iat)
    .setExpirationTime(exp)
    .sign(input.issuer.privateKey);

  return { sdJwt: `${jwt}~${ds.map((d) => d.encoded).join('~')}~`, statusIdx };
}

/**
 * Verify an issued SD-JWT (issuer signature, and every disclosure against `_sd`) and return
 * the disclosed claims. For tests and for the issuer's own self-check; presentation (key
 * binding JWT) is the holder's side (citrate-core CORE-S8).
 */
export async function verifyIssuedSdJwt(
  sdJwt: string,
  issuerKey: KeyLike,
  /** The time (epoch ms) `exp`/`nbf` are checked at; defaults to the wall clock. */
  nowMs?: number,
): Promise<{ payload: Record<string, unknown>; claims: Record<string, unknown> }> {
  const [jwt, ...rest] = sdJwt.split('~');
  const { payload } = await jwtVerify(jwt, issuerKey, {
    typ: 'dc+sd-jwt',
    algorithms: ['ES256'],
    ...(nowMs === undefined ? {} : { currentDate: new Date(nowMs) }),
  });
  if (payload._sd_alg !== 'sha-256') throw new VcIssueError('unsupported _sd_alg');
  const sd = new Set((payload._sd as string[] | undefined) ?? []);
  const claims: Record<string, unknown> = {};
  const seen = new Set<string>();
  for (const d of rest.filter(Boolean)) {
    const digest = createHash('sha256').update(d, 'ascii').digest('base64url');
    if (seen.has(digest)) throw new VcIssueError('repeated disclosure');
    seen.add(digest);
    if (!sd.has(digest)) throw new VcIssueError('disclosure does not match any _sd digest');
    const [, name, value] = JSON.parse(Buffer.from(d, 'base64url').toString('utf8')) as [string, string, unknown];
    claims[name] = value;
  }
  return { payload: payload as Record<string, unknown>, claims };
}
