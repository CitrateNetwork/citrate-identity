/**
 * @citrate/oidc-client/dual-jws: the verifier every Citrate app and service uses for tokens
 * from auth.citrate.ai (AUTH-HARDEN, owner decision 2026-12-08 round 3 item 5).
 *
 * A Citrate token is ONE JWS in JSON General Serialization (RFC 7515 section 7.2.1) with
 * exactly two signatures over the same payload:
 *
 *   signatures[0]: alg "RS256", an RSA key of at least 3072 bits (what standard OIDC clients
 *                  verify; the compact form `protected.payload.signature` of this entry IS the
 *                  ordinary `id_token`);
 *   signatures[1]: alg "ML-DSA-65" (FIPS 204, pure, empty context), a key published in the
 *                  same JWKS as `{"kty":"AKP","alg":"ML-DSA-65","pub":...}`.
 *
 * NON-STANDARD: the "AKP" key type and the "ML-DSA-65" JOSE alg follow the IETF draft
 * draft-ietf-cose-dilithium (JOSE/COSE ML-DSA), not a published RFC. Only Citrate verifiers
 * read them; external OIDC clients skip the AKP key and keep verifying RS256.
 *
 * Our verifiers REQUIRE BOTH signatures (no "either" path): a token that a quantum attacker
 * could re-sign under RSA alone never passes here. Transport: next to a compact `id_token`
 * the ML-DSA entry travels as a detached string `<protected>.<signature>` (token response
 * field `citrate_pq_sig`, header `X-Citrate-PQ-Sig`, loopback query `assertion_pq`);
 * {@link joinDual} rebuilds the general JWS from the two parts.
 *
 * Runtime: Node 24.7 or later (node:crypto with OpenSSL 3.5 ML-DSA). Edge runtimes without
 * ML-DSA must forward to a Node verifier; there is no classical-only fallback.
 */
import {
  createPublicKey,
  verify as nodeVerify,
  type JsonWebKey as NodeJwk,
  type KeyObject,
} from 'node:crypto';

export const CLASSICAL_ALG = 'RS256';
export const PQ_ALG = 'ML-DSA-65';
export const PQ_KTY = 'AKP';
/** The smallest RSA modulus a Citrate verifier accepts (owner: RSA-3072). */
export const RSA_MIN_BITS = 3072;
/** ML-DSA-65 sizes (FIPS 204). */
export const MLDSA65_PUBLIC_KEY_LEN = 1952;
export const MLDSA65_SIGNATURE_LEN = 3309;
/** Header members a Citrate token never carries (key injection, unencoded payload, crit). */
const FORBIDDEN_HEADER_MEMBERS = ['jwk', 'jku', 'x5u', 'x5c', 'crit', 'b64', 'zip'] as const;
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

/** One entry of a general JWS. */
export interface JwsSignatureEntry {
  protected: string;
  signature: string;
}

/** The canonical Citrate token: JWS JSON General Serialization, two signatures. */
export interface DualJws {
  payload: string;
  signatures: [JwsSignatureEntry, JwsSignatureEntry];
}

/** A published JWK, as `/jwks` serves it (RSA or AKP members). */
export interface PublicJwk {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  n?: string;
  e?: string;
  pub?: string;
  [k: string]: unknown;
}

export interface VerifiedDualJws {
  /** The decoded JSON payload (claims). */
  claims: Record<string, unknown>;
  rsaKid: string;
  pqKid: string;
  typ: string | undefined;
}

export interface VerifyDualOptions {
  /** When set, both protected headers must carry exactly this `typ`. */
  typ?: string;
}

export class DualJwsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DualJwsError';
  }
}

function fail(message: string): never {
  throw new DualJwsError(message);
}

function b64urlBytes(s: string, what: string): Buffer {
  if (typeof s !== 'string' || !B64URL_RE.test(s)) fail(`${what} is not base64url`);
  const buf = Buffer.from(s, 'base64url');
  // Canonical encoding only: re-encoding must give the same text.
  if (buf.toString('base64url') !== s) fail(`${what} is not canonical base64url`);
  return buf;
}

function parseHeader(prot: string, what: string): Record<string, unknown> {
  let header: unknown;
  try {
    header = JSON.parse(b64urlBytes(prot, what).toString('utf8'));
  } catch (e) {
    if (e instanceof DualJwsError) throw e;
    fail(`${what} is not JSON`);
  }
  if (!header || typeof header !== 'object' || Array.isArray(header)) fail(`${what} is not an object`);
  const h = header as Record<string, unknown>;
  for (const m of FORBIDDEN_HEADER_MEMBERS) {
    if (m in h) fail(`${what} carries the forbidden member "${m}"`);
  }
  if (typeof h.kid !== 'string' || h.kid.length === 0) fail(`${what} names no key`);
  return h;
}

/** Bit length of a big-endian unsigned integer. */
function bitLength(bytes: Buffer): number {
  let i = 0;
  while (i < bytes.length && bytes[i] === 0) i++;
  if (i === bytes.length) return 0;
  return (bytes.length - i - 1) * 8 + (32 - Math.clz32(bytes[i]!));
}

function onlyKey(jwks: readonly PublicJwk[], kid: string, kty: string, alg: string): PublicJwk {
  const found = jwks.filter((k) => k && k.kid === kid);
  if (found.length !== 1) fail(`the token names no single published key "${kid}"`);
  const k = found[0]!;
  if (k.kty !== kty) fail(`key "${kid}" is not ${kty}`);
  if (k.alg !== undefined && k.alg !== alg) fail(`key "${kid}" is not an ${alg} key`);
  if (k.use !== undefined && k.use !== 'sig') fail(`key "${kid}" is not a signing key`);
  if ('d' in k || 'priv' in k) fail(`key "${kid}" is published with private members`);
  return k;
}

function rsaKey(jwk: PublicJwk): KeyObject {
  if (typeof jwk.n !== 'string' || typeof jwk.e !== 'string') fail('the RSA key is incomplete');
  const bits = bitLength(b64urlBytes(jwk.n, 'the RSA modulus'));
  if (bits < RSA_MIN_BITS) fail(`the RSA key has ${bits} bits; at least ${RSA_MIN_BITS} are required`);
  try {
    return createPublicKey({ key: { kty: 'RSA', n: jwk.n, e: jwk.e } as NodeJwk, format: 'jwk' });
  } catch {
    fail('the RSA key is malformed');
  }
}

function pqKey(jwk: PublicJwk): KeyObject {
  if (jwk.alg !== PQ_ALG) fail(`the PQ key must say alg "${PQ_ALG}"`);
  if (typeof jwk.pub !== 'string') fail('the PQ key is incomplete');
  if (b64urlBytes(jwk.pub, 'the PQ public key').length !== MLDSA65_PUBLIC_KEY_LEN) {
    fail('the PQ public key has the wrong length');
  }
  let key: KeyObject;
  try {
    key = createPublicKey({
      key: { kty: PQ_KTY, alg: PQ_ALG, pub: jwk.pub } as unknown as NodeJwk,
      format: 'jwk',
    });
  } catch {
    fail('the PQ key is malformed, or this runtime has no ML-DSA-65 (Node 24.7+ is required)');
  }
  if ((key.asymmetricKeyType as string | undefined) !== 'ml-dsa-65') fail('the PQ key is not ML-DSA-65');
  return key;
}

/**
 * Rebuild the general JWS from a compact RS256 token and its detached ML-DSA entry
 * (`<protected>.<signature>`).
 */
export function joinDual(compact: string, pqDetached: string): DualJws {
  const c = typeof compact === 'string' ? compact.split('.') : [];
  if (c.length !== 3) fail('the token is not a compact JWS');
  const p = typeof pqDetached === 'string' ? pqDetached.split('.') : [];
  if (p.length !== 2) fail('the PQ signature is not "<protected>.<signature>"');
  return {
    payload: c[1]!,
    signatures: [
      { protected: c[0]!, signature: c[2]! },
      { protected: p[0]!, signature: p[1]! },
    ],
  };
}

/**
 * Verify a Citrate dual-signed token against the authority's published JWKS. Both the RS256
 * (>= 3072-bit) and the ML-DSA-65 signature must verify over the same payload, under keys the
 * JWKS names by `kid`; anything else throws {@link DualJwsError}. Claims (iss, aud, exp, ...)
 * are NOT checked here: the caller checks them on the returned claims, as before.
 */
export function verifyDualJws(
  token: unknown,
  jwks: { keys: readonly PublicJwk[] } | readonly PublicJwk[],
  opts: VerifyDualOptions = {},
): VerifiedDualJws {
  const keys = Array.isArray(jwks) ? jwks : (jwks as { keys?: unknown }).keys;
  if (!Array.isArray(keys)) fail('the key set is unreadable');
  if (!token || typeof token !== 'object' || Array.isArray(token)) fail('the token is not a general JWS');
  const t = token as Record<string, unknown>;
  for (const m of Object.keys(t)) {
    if (m !== 'payload' && m !== 'signatures') fail(`the token carries the unexpected member "${m}"`);
  }
  if (typeof t.payload !== 'string') fail('the token has no payload');
  const sigs = t.signatures;
  if (!Array.isArray(sigs) || sigs.length !== 2) fail('the token must carry exactly two signatures');
  const entries = sigs.map((s, i) => {
    if (!s || typeof s !== 'object' || Array.isArray(s)) fail(`signature ${i} is not an object`);
    const e = s as Record<string, unknown>;
    for (const m of Object.keys(e)) {
      // An unprotected `header` could carry a kid the signature does not cover.
      if (m !== 'protected' && m !== 'signature') fail(`signature ${i} carries the unexpected member "${m}"`);
    }
    if (typeof e.protected !== 'string' || typeof e.signature !== 'string') fail(`signature ${i} is incomplete`);
    return { protected: e.protected, signature: e.signature };
  });
  const payloadBytes = b64urlBytes(t.payload, 'the payload');
  const hRsa = parseHeader(entries[0]!.protected, 'the RS256 header');
  const hPq = parseHeader(entries[1]!.protected, 'the ML-DSA header');
  if (hRsa.alg !== CLASSICAL_ALG) fail(`signature 0 must be ${CLASSICAL_ALG}`);
  if (hPq.alg !== PQ_ALG) fail(`signature 1 must be ${PQ_ALG}`);
  if (hRsa.typ !== hPq.typ) fail('the two signatures disagree on typ');
  if (opts.typ !== undefined && hRsa.typ !== opts.typ) fail('the token has the wrong typ');

  const kRsa = rsaKey(onlyKey(keys as PublicJwk[], hRsa.kid as string, 'RSA', CLASSICAL_ALG));
  const kPq = pqKey(onlyKey(keys as PublicJwk[], hPq.kid as string, PQ_KTY, PQ_ALG));

  const rsaInput = Buffer.from(`${entries[0]!.protected}.${t.payload}`, 'ascii');
  const pqInput = Buffer.from(`${entries[1]!.protected}.${t.payload}`, 'ascii');
  const rsaSig = b64urlBytes(entries[0]!.signature, 'the RS256 signature');
  const pqSig = b64urlBytes(entries[1]!.signature, 'the ML-DSA signature');
  if (pqSig.length !== MLDSA65_SIGNATURE_LEN) fail('the ML-DSA signature has the wrong length');

  // Evaluate both before deciding, so the time taken does not say which half failed.
  let rsaOk = false;
  try {
    rsaOk = nodeVerify('RSA-SHA256', rsaInput, kRsa, rsaSig);
  } catch {
    rsaOk = false;
  }
  let pqOk = false;
  try {
    pqOk = nodeVerify(null, pqInput, kPq, pqSig);
  } catch {
    pqOk = false;
  }
  if (!(rsaOk && pqOk)) fail('the token does not verify under both signatures');

  let claims: unknown;
  try {
    claims = JSON.parse(payloadBytes.toString('utf8'));
  } catch {
    fail('the payload is not JSON');
  }
  if (!claims || typeof claims !== 'object' || Array.isArray(claims)) fail('the payload is not a claims object');
  return {
    claims: claims as Record<string, unknown>,
    rsaKid: hRsa.kid as string,
    pqKid: hPq.kid as string,
    typ: typeof hRsa.typ === 'string' ? hRsa.typ : undefined,
  };
}
