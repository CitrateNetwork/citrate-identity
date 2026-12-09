/**
 * AUTH-HARDEN (owner decision 2026-12-08 round 3 item 5): every token this authority signs is
 * dual-signed. One JWS in JSON General Serialization carries two signatures over the same
 * payload: RS256 under the RSA-3072 key in `.keys/jwks.json` (what standard OIDC clients
 * verify; the compact form of that entry is the ordinary `id_token`) and ML-DSA-65 (FIPS 204,
 * pure, empty context) under the key in `.keys/jwks-pq.json`. Citrate's own apps and services
 * REQUIRE both (`@citrate/oidc-client/dual-jws`).
 *
 * Data sources (Rule 7): the two key files on the authority host (mode 0600, generated here on
 * first boot, rotated by `npm run rotate-key`); the ML-DSA-65 primitive is node:crypto
 * (OpenSSL 3.5, Node 24.7+). The authority refuses to boot without ML-DSA-65: there is no
 * classical-only mode.
 *
 * NON-STANDARD: the published PQ key is `{"kty":"AKP","alg":"ML-DSA-65","pub":...}` per the
 * IETF draft draft-ietf-cose-dilithium; see docs/DUAL_SIGNED_TOKENS.md.
 */
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import {
  createPrivateKey,
  generateKeyPairSync,
  randomUUID,
  sign as nodeSign,
  type JsonWebKey as NodeJwk,
  type KeyObject,
} from 'node:crypto';
import { dirname, resolve } from 'node:path';
import type { JWK } from 'jose';

export const PQ_ALG = 'ML-DSA-65';
export const PQ_KTY = 'AKP';
/** The token response member and loopback query parameter carrying the detached PQ entry. */
export const PQ_SIG_MEMBER = 'citrate_pq_sig';
/** Discovery metadata advertising the dual signature (non-standard, Citrate RPs read it). */
export const DUAL_JWS_DISCOVERY = {
  citrate_dual_jws: {
    format: 'jws-json-general',
    signatures: ['RS256', PQ_ALG],
    detached_member: PQ_SIG_MEMBER,
    pq_key_type: PQ_KTY,
    standard: 'non-standard (draft-ietf-cose-dilithium)',
  },
} as const;

const PQ_FILE_MODE = 0o600;
/** Active PQ signer plus one retiring verify-only key: the same overlap window as RSA. */
const MAX_PUBLISHED_PQ_JWKS = 2;

export interface PqJwks {
  keys: JWK[];
}

/** One signature entry of a general JWS. */
export interface JwsEntry {
  protected: string;
  signature: string;
}

export interface DualJws {
  payload: string;
  signatures: [JwsEntry, JwsEntry];
}

function defaultPqJwksPath(): string {
  return process.env.PQ_JWKS_PATH
    ? resolve(process.env.PQ_JWKS_PATH)
    : resolve(process.cwd(), '.keys/jwks-pq.json');
}

/** Refuse to run on a runtime without ML-DSA-65 (fail closed, no classical-only mode). */
export function assertMlDsaAvailable(): void {
  try {
    generateKeyPairSync('ml-dsa-65' as never);
  } catch {
    throw new Error(
      'this runtime has no ML-DSA-65 (node:crypto, OpenSSL 3.5); Node 24.7 or later is required ' +
        'because every token must carry its ML-DSA-65 signature',
    );
  }
}

function assertMode(path: string): void {
  if (process.platform === 'win32') return;
  if ((statSync(path).mode & 0o777) === PQ_FILE_MODE) return;
  chmodSync(path, PQ_FILE_MODE);
  if ((statSync(path).mode & 0o777) !== PQ_FILE_MODE) {
    throw new Error(`PQ JWKS file ${path} could not be restricted to 0600`);
  }
}

function persist(jwks: PqJwks, path: string): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  writeFileSync(path, JSON.stringify(jwks, null, 2), { encoding: 'utf8', mode: PQ_FILE_MODE });
  assertMode(path);
}

/** A fresh ML-DSA-65 signing JWK (`priv` is the 32-byte FIPS 204 seed). */
export function generatePqSigningJwk(): JWK {
  assertMlDsaAvailable();
  const { privateKey } = generateKeyPairSync('ml-dsa-65' as never) as unknown as {
    privateKey: KeyObject;
  };
  const jwk = privateKey.export({ format: 'jwk' }) as unknown as JWK & { priv?: string; pub?: string };
  if (jwk.kty !== PQ_KTY || jwk.alg !== PQ_ALG || !jwk.priv || !jwk.pub) {
    throw new Error('the runtime exported an unexpected ML-DSA-65 JWK');
  }
  return { ...jwk, use: 'sig', kid: `citrate-pq-${Date.now()}-${randomUUID().slice(0, 8)}` };
}

function validPqJwk(k: unknown): k is JWK {
  const j = k as Record<string, unknown> | null;
  return (
    !!j &&
    j.kty === PQ_KTY &&
    j.alg === PQ_ALG &&
    typeof j.kid === 'string' &&
    typeof j.priv === 'string' &&
    typeof j.pub === 'string'
  );
}

/**
 * Load the ML-DSA-65 JWKS, or generate and persist one. `keys[0]` signs; a second key is
 * published-but-retiring. A malformed file refuses to boot (never silently replaced, since
 * that would orphan tokens signed under it without an overlap window).
 */
export function loadOrCreatePqJwks(path: string = defaultPqJwksPath()): PqJwks {
  assertMlDsaAvailable();
  if (existsSync(path)) {
    assertMode(path);
    const parsed = JSON.parse(readFileSync(path, 'utf8')) as PqJwks;
    if (!Array.isArray(parsed.keys) || parsed.keys.length === 0 || !parsed.keys.every(validPqJwk)) {
      throw new Error(`PQ JWKS file ${path} is malformed; refusing to boot`);
    }
    return parsed;
  }
  const jwks: PqJwks = { keys: [generatePqSigningJwk()] };
  persist(jwks, path);
  return jwks;
}

/** Rotate the ML-DSA-65 signer with the same two-key overlap as {@link rotateJwks}. */
export function rotatePqJwks(path: string = defaultPqJwksPath()): PqJwks {
  const current = loadOrCreatePqJwks(path);
  const next: PqJwks = {
    keys: [generatePqSigningJwk(), ...current.keys].slice(0, MAX_PUBLISHED_PQ_JWKS),
  };
  persist(next, path);
  return next;
}

/** The public projection `/jwks` serves (no `priv`). */
export function publicPqJwk(jwk: JWK): JWK {
  const { kty, alg, kid, use } = jwk;
  const pub = (jwk as { pub?: string }).pub;
  return { kty, alg, kid, use, pub } as JWK;
}

function pqPrivateKey(jwk: JWK): KeyObject {
  if (!validPqJwk(jwk)) throw new Error('not an ML-DSA-65 signing JWK');
  return createPrivateKey({ key: jwk as unknown as NodeJwk, format: 'jwk' });
}

function headerOf(compactProtected: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(compactProtected, 'base64url').toString('utf8')) as Record<
    string,
    unknown
  >;
}

/**
 * The detached ML-DSA-65 entry (`<protected>.<signature>`) over the payload of a compact RS256
 * token. The PQ header copies the token's `typ` so both entries agree; the signing input is
 * `ASCII(protected || "." || payload)` exactly as RFC 7515 defines it for the general form.
 */
export function pqCosignCompact(compact: string, pqJwk: JWK): string {
  const parts = compact.split('.');
  if (parts.length !== 3) throw new Error('not a compact JWS');
  const [prot, payload] = parts as [string, string, string];
  const classical = headerOf(prot);
  if (classical.alg !== 'RS256') throw new Error('the classical signature must be RS256');
  const header: Record<string, unknown> = { alg: PQ_ALG, kid: pqJwk.kid };
  if (classical.typ !== undefined) header.typ = classical.typ;
  const pqProt = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
  const sig = nodeSign(null, Buffer.from(`${pqProt}.${payload}`, 'ascii'), pqPrivateKey(pqJwk));
  return `${pqProt}.${sig.toString('base64url')}`;
}

/** The canonical general-serialization token for a compact RS256 token plus its PQ entry. */
export function toGeneral(compact: string, pqDetached: string): DualJws {
  const [c0, c1, c2] = compact.split('.') as [string, string, string];
  const [p0, p1] = pqDetached.split('.') as [string, string];
  return {
    payload: c1,
    signatures: [
      { protected: c0, signature: c2 },
      { protected: p0, signature: p1 },
    ],
  };
}

interface KoaLikeCtx {
  method: string;
  path: string;
  status: number;
  body: unknown;
}

/**
 * Wire the dual signature into the provider:
 *  - GET `/jwks` also publishes the ML-DSA-65 public key(s) (AKP JWKs, no private members);
 *  - every `/token` response carrying an `id_token` (code, refresh and device grants) gains
 *    `citrate_pq_sig`, the detached ML-DSA-65 entry over that id_token's payload.
 * External clients ignore both additions and keep verifying RS256.
 */
export function mountDualJws(
  provider: { use: (mw: (ctx: KoaLikeCtx, next: () => Promise<void>) => Promise<void>) => void },
  pq: PqJwks,
  paths: { jwks?: string; token?: string } = {},
): void {
  const jwksPath = paths.jwks ?? '/jwks';
  const tokenPath = paths.token ?? '/token';
  const published = pq.keys.map(publicPqJwk);
  const signer = pq.keys[0]!;
  provider.use(async (ctx, next) => {
    await next();
    if (ctx.status !== 200 || !ctx.body || typeof ctx.body !== 'object') return;
    const body = ctx.body as Record<string, unknown>;
    if (ctx.method === 'GET' && ctx.path === jwksPath && Array.isArray(body.keys)) {
      ctx.body = { ...body, keys: [...(body.keys as unknown[]), ...published] };
      return;
    }
    if (ctx.method === 'POST' && ctx.path === tokenPath && typeof body.id_token === 'string') {
      ctx.body = { ...body, [PQ_SIG_MEMBER]: pqCosignCompact(body.id_token, signer) };
    }
  });
}
