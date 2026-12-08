/**
 * AUTH-HARDEN (owner decision 2026-12-08 round 3 item 5): dual-signed identity tokens.
 *
 * Every token the authority signs is one JWS in JSON General Serialization with two
 * signatures over the same payload: RS256 under an RSA-3072 key and ML-DSA-65 (FIPS 204).
 * Standard OIDC clients keep verifying RS256; Citrate verifiers
 * (`@citrate/oidc-client/dual-jws`) require both.
 */
import { chmodSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createLocalJWKSet,
  exportJWK,
  generateKeyPair,
  importJWK,
  jwtVerify,
  SignJWT,
  type JSONWebKeySet,
  type JWK,
} from 'jose';
import { privateKeyToAccount } from 'viem/accounts';
import { type Hex } from 'viem';
import { loadOrCreateJwks, rotateJwks, rsaModulusBits, RSA_SIGNING_BITS } from '../src/config.js';
import {
  loadOrCreatePqJwks,
  pqCosignCompact,
  publicPqJwk,
  rotatePqJwks,
  toGeneral,
  PQ_SIG_MEMBER,
} from '../src/dual-jws.js';
import {
  DualJwsError,
  joinDual,
  verifyDualJws,
  type PublicJwk,
} from '../packages/oidc-client/src/dual-jws.js';
import {
  CookieJar,
  exchange,
  follow,
  signInOnPage,
  startAuth,
  startAuthority,
  type Client,
  type TestAuthority,
} from './helpers/browser.js';

const isPosix = process.platform !== 'win32';
const tmp = (name: string) => join(mkdtempSync(join(tmpdir(), 'citrate-dual-')), name);
const mode = (p: string) => statSync(p).mode & 0o777;

/** Public projection of a private RSA JWK. */
function pubRsa(k: JWK): PublicJwk {
  return { kty: 'RSA', kid: k.kid, alg: 'RS256', use: 'sig', n: k.n, e: k.e };
}

async function rsaJwk(bits: number, kid: string): Promise<JWK> {
  const { privateKey } = await generateKeyPair('RS256', { extractable: true, modulusLength: bits });
  return { ...(await exportJWK(privateKey)), kid, alg: 'RS256', use: 'sig' };
}

async function compact(rsa: JWK, claims: Record<string, unknown> = { sub: '0xabc' }, typ = 'JWT'): Promise<string> {
  return new SignJWT(claims)
    .setProtectedHeader({ alg: 'RS256', kid: rsa.kid, typ })
    .sign(await importJWK(rsa, 'RS256'));
}

const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');

describe('RSA-3072 signing key', () => {
  it('generates the active RS256 key at 3072 bits', async () => {
    const path = tmp('jwks.json');
    const jwks = await loadOrCreateJwks(path);
    expect(RSA_SIGNING_BITS).toBe(3072);
    expect(rsaModulusBits(jwks.keys[0]!)).toBe(3072);
    expect(rsaModulusBits((await rotateJwks(path)).keys[0]!)).toBe(3072);
  });

  it('rotates a 2048-bit active key out on load and keeps it published as retiring', async () => {
    const path = tmp('jwks.json');
    const old = await rsaJwk(2048, 'old-2048');
    writeFileSync(path, JSON.stringify({ keys: [old] }), { mode: 0o600 });
    const jwks = await loadOrCreateJwks(path);
    expect(jwks.keys).toHaveLength(2);
    expect(rsaModulusBits(jwks.keys[0]!)).toBe(3072);
    expect(jwks.keys[1]!.kid).toBe('old-2048');
    // Persisted, so the next boot does not rotate again.
    const again = await loadOrCreateJwks(path);
    expect(again.keys[0]!.kid).toBe(jwks.keys[0]!.kid);
  });
});

describe('ML-DSA-65 key file', () => {
  it.skipIf(!isPosix)('creates an AKP ML-DSA-65 key at mode 0600 and repairs a loose mode', () => {
    const path = tmp('jwks-pq.json');
    const jwks = loadOrCreatePqJwks(path);
    expect(mode(path)).toBe(0o600);
    const k = jwks.keys[0] as JWK & { pub: string; priv: string };
    expect(k.kty).toBe('AKP');
    expect(k.alg).toBe('ML-DSA-65');
    expect(Buffer.from(k.pub, 'base64url')).toHaveLength(1952);
    expect(Buffer.from(k.priv, 'base64url')).toHaveLength(32);
    chmodSync(path, 0o644);
    loadOrCreatePqJwks(path);
    expect(mode(path)).toBe(0o600);
  });

  it('rotation keeps a two-key overlap window', () => {
    const path = tmp('jwks-pq.json');
    const first = loadOrCreatePqJwks(path).keys[0]!.kid;
    const r1 = rotatePqJwks(path);
    expect(r1.keys.map((k) => k.kid)).toEqual([r1.keys[0]!.kid, first]);
    const r2 = rotatePqJwks(path);
    expect(r2.keys).toHaveLength(2);
    expect(r2.keys.map((k) => k.kid)).not.toContain(first);
  });

  it('refuses to boot on a malformed PQ key file instead of replacing it', () => {
    const path = tmp('jwks-pq.json');
    writeFileSync(path, JSON.stringify({ keys: [{ kty: 'RSA', kid: 'x' }] }), { mode: 0o600 });
    expect(() => loadOrCreatePqJwks(path)).toThrow(/malformed/);
    expect(JSON.parse(readFileSync(path, 'utf8')).keys[0].kty).toBe('RSA');
  });

  it('publishes no private member', () => {
    const k = loadOrCreatePqJwks(tmp('jwks-pq.json')).keys[0]!;
    expect(Object.keys(publicPqJwk(k)).sort()).toEqual(['alg', 'kid', 'kty', 'pub', 'use']);
  });
});

describe('verifyDualJws requires both signatures', () => {
  let rsa: JWK;
  let pq: JWK;
  let jwks: PublicJwk[];
  let token: string;
  let pqSig: string;

  beforeAll(async () => {
    rsa = await rsaJwk(3072, 'rsa-a');
    pq = loadOrCreatePqJwks(tmp('jwks-pq.json')).keys[0]!;
    jwks = [pubRsa(rsa), publicPqJwk(pq) as PublicJwk];
    token = await compact(rsa, { sub: '0xabc', aud: 'citrate-explorer' });
    pqSig = pqCosignCompact(token, pq);
  });

  it('accepts the dual token and returns its claims', () => {
    const v = verifyDualJws(joinDual(token, pqSig), { keys: jwks }, { typ: 'JWT' });
    expect(v.claims.sub).toBe('0xabc');
    expect(v.rsaKid).toBe('rsa-a');
    expect(v.pqKid).toBe(pq.kid);
    expect(toGeneral(token, pqSig)).toEqual(joinDual(token, pqSig));
  });

  it('still verifies as a plain RS256 token for external clients (jose, JWKS with the AKP key)', async () => {
    const { payload } = await jwtVerify(token, createLocalJWKSet({ keys: jwks } as JSONWebKeySet), {
      algorithms: ['RS256'],
    });
    expect(payload.sub).toBe('0xabc');
  });

  it('refuses an RS256-only token (one signature)', () => {
    const [p, pl, s] = token.split('.');
    expect(() =>
      verifyDualJws({ payload: pl, signatures: [{ protected: p, signature: s }] }, jwks),
    ).toThrow(DualJwsError);
  });

  it('refuses a payload changed after signing', async () => {
    const other = await compact(rsa, { sub: '0xevil', aud: 'citrate-explorer' });
    const g = joinDual(token, pqSig);
    expect(() => verifyDualJws({ ...g, payload: other.split('.')[1]! }, jwks)).toThrow(DualJwsError);
  });

  it('refuses an ML-DSA half from a key the JWKS does not publish under that kid', () => {
    const rogue = { ...loadOrCreatePqJwks(tmp('jwks-pq.json')).keys[0]!, kid: pq.kid };
    expect(() => verifyDualJws(joinDual(token, pqCosignCompact(token, rogue)), jwks)).toThrow(
      /both signatures/,
    );
  });

  it('refuses an ML-DSA half lifted from another token', async () => {
    const other = await compact(rsa, { sub: '0xother' });
    expect(() => verifyDualJws(joinDual(token, pqCosignCompact(other, pq)), jwks)).toThrow(DualJwsError);
  });

  it('refuses a bad RSA signature even when the ML-DSA half is valid', () => {
    const g = joinDual(token, pqSig);
    const bad = Buffer.from(g.signatures[0].signature, 'base64url');
    bad[10] ^= 1;
    g.signatures[0].signature = bad.toString('base64url');
    expect(() => verifyDualJws(g, jwks)).toThrow(/both signatures/);
  });

  it('refuses a truncated RSA signature with a DualJwsError, never a raw crypto error', () => {
    const g = joinDual(token, pqSig);
    g.signatures[0].signature = g.signatures[0].signature.slice(0, 40);
    expect(() => verifyDualJws(g, jwks)).toThrow(DualJwsError);
  });

  it('refuses the signatures in the wrong order', () => {
    const g = joinDual(token, pqSig);
    expect(() => verifyDualJws({ ...g, signatures: [g.signatures[1], g.signatures[0]] }, jwks)).toThrow(
      /must be RS256/,
    );
  });

  it('refuses an RSA key under 3072 bits', async () => {
    const weak = await rsaJwk(2048, 'rsa-weak');
    const t = await compact(weak);
    expect(() => verifyDualJws(joinDual(t, pqCosignCompact(t, pq)), [pubRsa(weak), jwks[1]!])).toThrow(
      /3072/,
    );
  });

  it('refuses unprotected headers, key injection and unknown members', () => {
    const g = joinDual(token, pqSig);
    expect(() =>
      verifyDualJws({ ...g, signatures: [{ ...g.signatures[0], header: { kid: 'x' } }, g.signatures[1]] }, jwks),
    ).toThrow(/unexpected member/);
    expect(() => verifyDualJws({ ...g, extra: 1 }, jwks)).toThrow(/unexpected member/);
    const injected = b64({ alg: 'ML-DSA-65', kid: pq.kid, typ: 'JWT', jwk: publicPqJwk(pq) });
    expect(() =>
      verifyDualJws({ ...g, signatures: [g.signatures[0], { ...g.signatures[1], protected: injected }] }, jwks),
    ).toThrow(/forbidden member "jwk"/);
  });

  it('refuses a typ mismatch and the wrong expected typ', () => {
    expect(() => verifyDualJws(joinDual(token, pqSig), jwks, { typ: 'citrate-social-assertion+jwt' })).toThrow(
      /wrong typ/,
    );
    // typ is compared before any signature is checked, so a filler signature suffices.
    const swapped = b64({ alg: 'ML-DSA-65', kid: pq.kid, typ: 'other' });
    const filler = Buffer.alloc(3309).toString('base64url');
    expect(() => verifyDualJws(joinDual(token, `${swapped}.${filler}`), jwks)).toThrow(/disagree on typ/);
  });

  it('refuses a JWKS that publishes the kid twice', () => {
    expect(() => verifyDualJws(joinDual(token, pqSig), [...jwks, jwks[1]!])).toThrow(/no single published key/);
  });
});

describe('the running authority', () => {
  let auth: TestAuthority;
  const member = privateKeyToAccount(`0x${'e3'.repeat(32)}` as Hex);

  beforeAll(async () => {
    auth = await startAuthority({ googleEnabled: false });
  });
  afterAll(async () => {
    await auth.close();
  });

  it('publishes the RSA-3072 key and the ML-DSA-65 key in /jwks, without private members', async () => {
    const jwks = (await (await fetch(`${auth.baseUrl}/jwks`)).json()) as { keys: PublicJwk[] };
    const rsa = jwks.keys.filter((k) => k.kty === 'RSA');
    const akp = jwks.keys.filter((k) => k.kty === 'AKP');
    expect(rsa.length).toBeGreaterThan(0);
    expect(rsaModulusBits(rsa[0] as JWK)).toBeGreaterThanOrEqual(3072);
    expect(akp.length).toBeGreaterThan(0);
    expect(akp[0]!.alg).toBe('ML-DSA-65');
    for (const k of jwks.keys) {
      for (const m of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'priv']) expect(k, m).not.toHaveProperty(m);
    }
  });

  it('advertises the dual signature in discovery', async () => {
    const d = (await (await fetch(`${auth.baseUrl}/.well-known/openid-configuration`)).json()) as Record<
      string,
      { signatures?: string[] }
    >;
    expect(d.citrate_dual_jws?.signatures).toEqual(['RS256', 'ML-DSA-65']);
  });

  it('every code-flow and refresh id_token carries an ML-DSA-65 half that verifies', async () => {
    const client: Client = {
      clientId: 'citrate-explorer',
      redirectUri: `${auth.baseUrl.replace('127.0.0.1', 'localhost')}/auth/callback`,
      scope: 'openid wallet offline_access',
    };
    const jwks = (await (await fetch(`${auth.baseUrl}/jwks`)).json()) as { keys: PublicJwk[] };
    // The explorer's first registered redirect URI (the harness follows the real flow).
    const { buildConfiguration } = await import('../src/config.js');
    const reg = ((await buildConfiguration()).clients ?? []).find(
      (c) => (c as { client_id: string }).client_id === 'citrate-explorer',
    ) as { redirect_uris: string[] };
    client.redirectUri = reg.redirect_uris[0]!;
    const jar = new CookieJar();
    const { location, codeVerifier } = await startAuth(auth, jar, client, { prompt: 'consent' });
    await follow(auth, jar, client, location);
    const done = await follow(auth, jar, client, await signInOnPage(auth, jar, member));
    const tokens = (await exchange(auth, client, done.code!, codeVerifier)) as unknown as Record<string, string>;
    expect(typeof tokens[PQ_SIG_MEMBER]).toBe('string');
    const v = verifyDualJws(joinDual(tokens.id_token!, tokens[PQ_SIG_MEMBER]!), jwks);
    expect(v.claims.sub).toBe(member.address);
    expect(v.claims.aud).toBe('citrate-explorer');

    const r = await fetch(`${auth.baseUrl}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: tokens.refresh_token!,
        client_id: client.clientId,
      }),
    });
    expect(r.status).toBe(200);
    const refreshed = (await r.json()) as Record<string, string>;
    const v2 = verifyDualJws(joinDual(refreshed.id_token!, refreshed[PQ_SIG_MEMBER]!), jwks);
    expect(v2.claims.sub).toBe(member.address);
  });
});
