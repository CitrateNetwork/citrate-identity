import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { inflateSync } from 'node:zlib';
import { decodeProtectedHeader, exportJWK, generateKeyPair, jwtVerify } from 'jose';
import {
  KYC_ATTESTATION_VCT,
  SD_DIGEST_COUNT,
  VcIssueError,
  issueKycAttestation,
  verifyIssuedSdJwt,
} from '../src/vc/sd-jwt-vc.js';
import { StatusList } from '../src/vc/status-list.js';

/**
 * TOK1B I1-4: SD-JWT VC export with a token status list. Format: fed
 * ADR-2026-07-11-openid4vci-sdjwt-issuer section 2.2 (CitrateKYCAttestation) plus the TOK1B
 * selectively disclosable booleans `adult` (X-1) and `unique_person` (I1-2), posted as an
 * interface line in codex/LOG.md. Ephemeral test keys only; no production key here.
 */
const ISS = 'https://auth.citrate.ai';
const NOW = Date.UTC(2026, 10, 30, 12);
const DAY = 864e5;

async function keys() {
  const issuer = await generateKeyPair('ES256');
  const holder = await generateKeyPair('ES256');
  return { issuer, holderJwk: await exportJWK(holder.publicKey), holderPrivJwk: await exportJWK(holder.privateKey) };
}

function facts(over: Partial<Parameters<typeof issueKycAttestation>[0]['facts']> = {}) {
  return {
    status: 'verified' as const,
    verifiedAt: NOW - 10 * DAY,
    expiresAt: NOW + 300 * DAY,
    adult: 'adult' as const,
    personBound: true,
    ...over,
  };
}

describe('issueKycAttestation', () => {
  it('issues a dc+sd-jwt signed ES256 with holder binding and a status reference', async () => {
    const k = await keys();
    const list = new StatusList(1024);
    const { sdJwt, statusIdx } = await issueKycAttestation({
      facts: facts(),
      holderJwk: k.holderJwk,
      issuer: { iss: ISS, kid: 'citrate-vc-test', privateKey: k.issuer.privateKey },
      status: { list, uri: `${ISS}/credentials/status/1` },
      now: NOW,
      purpose: 'kyc',
    });
    expect(sdJwt.endsWith('~')).toBe(true);
    const [jwt] = sdJwt.split('~');
    expect(decodeProtectedHeader(jwt)).toMatchObject({ alg: 'ES256', typ: 'dc+sd-jwt', kid: 'citrate-vc-test' });
    const { payload } = await jwtVerify(jwt, k.issuer.publicKey, { typ: 'dc+sd-jwt', currentDate: new Date(NOW) });
    expect(payload).toMatchObject({
      iss: ISS,
      vct: KYC_ATTESTATION_VCT,
      _sd_alg: 'sha-256',
      cnf: { jwk: k.holderJwk },
      status: { status_list: { idx: statusIdx, uri: `${ISS}/credentials/status/1` } },
    });
    expect(payload.exp).toBe(Math.floor((NOW + 30 * DAY) / 1000)); // MAX_VC_TTL_MS cap
    // Every claim is selectively disclosable: none appears in the clear.
    for (const c of ['verified', 'verified_at', 'expires_at', 'level', 'adult', 'unique_person']) {
      expect(payload).not.toHaveProperty(c);
    }
  });

  it('disclosures hash into _sd and carry exactly the agreed claims, no PII', async () => {
    const k = await keys();
    const { sdJwt } = await issueKycAttestation({
      facts: facts(),
      holderJwk: k.holderJwk,
      issuer: { iss: ISS, kid: 'k', privateKey: k.issuer.privateKey },
      status: { list: new StatusList(16), uri: `${ISS}/credentials/status/1` },
      now: NOW,
      purpose: 'kyc',
    });
    const [jwt, ...rest] = sdJwt.split('~');
    const disclosures = rest.filter(Boolean);
    const payload = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8'));
    const digests = disclosures.map((d) => createHash('sha256').update(d, 'ascii').digest('base64url'));
    // Every disclosure is in _sd; the rest are decoys (fixed length, SD-JWT section 4.2.5).
    for (const d of digests) expect(payload._sd).toContain(d);
    expect(payload._sd).toHaveLength(SD_DIGEST_COUNT);
    const decoded = disclosures.map((d) => JSON.parse(Buffer.from(d, 'base64url').toString('utf8')) as [string, string, unknown]);
    const claims = Object.fromEntries(decoded.map(([, name, value]) => [name, value]));
    expect(Object.keys(claims).sort()).toEqual(['adult', 'expires_at', 'level', 'unique_person', 'verified', 'verified_at']);
    expect(claims).toMatchObject({ verified: true, adult: true, unique_person: true, level: 'T1' });
    // Salts: 128-bit, distinct.
    const salts = decoded.map(([s]) => s);
    expect(new Set(salts).size).toBe(salts.length);
    for (const s of salts) expect(Buffer.from(s, 'base64url').length).toBeGreaterThanOrEqual(16);

    // Check decoded keys and values only — random base64url _sd digests and JWK coordinates
    // can legitimately contain short ASCII sequences such as "dob" by chance (#136).
    const payloadWithoutRandom = {
      ...payload,
      _sd: undefined,
      cnf: payload.cnf
        ? {
            ...payload.cnf,
            jwk: payload.cnf.jwk ? { ...payload.cnf.jwk, x: undefined, y: undefined } : undefined,
          }
        : undefined,
    };
    const tokens: string[] = [];
    const collect = (v: unknown): void => {
      if (typeof v === 'string') {
        tokens.push(v.toLowerCase());
      } else if (Array.isArray(v)) {
        for (const item of v) collect(item);
      } else if (v && typeof v === 'object') {
        for (const [key, val] of Object.entries(v)) {
          if (val === undefined) continue;
          tokens.push(key.toLowerCase());
          collect(val);
        }
      }
    };
    collect(payloadWithoutRandom);
    for (const [, name, value] of decoded) {
      tokens.push(name.toLowerCase());
      collect(value);
    }
    for (const pii of ['name', 'birth', 'dob', 'document', 'nationality', 'email', 'address']) {
      for (const t of tokens) expect(t).not.toContain(pii);
    }
  });

  it('the holder library view verifies and recovers the claims', async () => {
    const k = await keys();
    const { sdJwt } = await issueKycAttestation({
      facts: facts(),
      holderJwk: k.holderJwk,
      issuer: { iss: ISS, kid: 'k', privateKey: k.issuer.privateKey },
      status: { list: new StatusList(16), uri: `${ISS}/s/1` },
      now: NOW,
      purpose: 'kyc',
    });
    const v = await verifyIssuedSdJwt(sdJwt, k.issuer.publicKey, NOW);
    expect(v.claims).toMatchObject({ verified: true, adult: true, unique_person: true });
    // A tampered disclosure is rejected.
    const parts = sdJwt.split('~');
    const forged = Buffer.from(JSON.stringify(['c2FsdHNhbHRzYWx0c2FsdA', 'adult', false])).toString('base64url');
    await expect(verifyIssuedSdJwt([parts[0], forged, ''].join('~'), k.issuer.publicKey, NOW)).rejects.toThrow(/disclosure/);
  });

  it('exp never outlives the KYC record', async () => {
    const k = await keys();
    const short = NOW + 5 * DAY;
    const { sdJwt } = await issueKycAttestation({
      facts: facts({ expiresAt: short }),
      holderJwk: k.holderJwk,
      issuer: { iss: ISS, kid: 'k', privateKey: k.issuer.privateKey },
      status: { list: new StatusList(16), uri: `${ISS}/s/1` },
      now: NOW,
      purpose: 'kyc',
    });
    const { payload } = await jwtVerify(sdJwt.split('~')[0], k.issuer.publicKey, { currentDate: new Date(NOW) });
    expect(payload.exp).toBe(Math.floor(short / 1000));
  });

  it('RED: refuses to issue for a non-adult, an unverified or an expired record', async () => {
    const k = await keys();
    const base = {
      holderJwk: k.holderJwk,
      issuer: { iss: ISS, kid: 'k', privateKey: k.issuer.privateKey },
      status: { list: new StatusList(16), uri: `${ISS}/s/1` },
      now: NOW,
      purpose: 'kyc' as const,
    };
    await expect(issueKycAttestation({ ...base, facts: facts({ adult: 'unknown' }) })).rejects.toThrow(VcIssueError);
    await expect(issueKycAttestation({ ...base, facts: facts({ adult: 'minor' }) })).rejects.toThrow(/adult/);
    await expect(issueKycAttestation({ ...base, facts: facts({ status: 'pending' }) })).rejects.toThrow(/verified/);
    await expect(issueKycAttestation({ ...base, facts: facts({ expiresAt: NOW - 1 }) })).rejects.toThrow(/expired/);
  });

  it('unique_person is disclosed only when the case is bound to a deduplicated person', async () => {
    const k = await keys();
    const { sdJwt } = await issueKycAttestation({
      facts: facts({ personBound: false }),
      holderJwk: k.holderJwk,
      issuer: { iss: ISS, kid: 'k', privateKey: k.issuer.privateKey },
      status: { list: new StatusList(16), uri: `${ISS}/s/1` },
      now: NOW,
      purpose: 'kyc',
    });
    const v = await verifyIssuedSdJwt(sdJwt, k.issuer.publicKey, NOW);
    expect(v.claims).not.toHaveProperty('unique_person');
  });

  it('RED (review TOK-REV-3 5): the SBT-path credential requires a deduplicated person link', async () => {
    const k = await keys();
    const base = {
      holderJwk: k.holderJwk,
      issuer: { iss: ISS, kid: 'k', privateKey: k.issuer.privateKey },
      status: { list: new StatusList(16), uri: `${ISS}/s/1` },
      now: NOW,
      purpose: 'kyc' as const,
    };
    // A manual approval leaves no case-person link: never an SBT-path credential.
    await expect(issueKycAttestation({ ...base, facts: facts({ personBound: false }), purpose: 'sbt' })).rejects.toThrow(/deduplicated person/);
    const ok = await issueKycAttestation({ ...base, facts: facts({ personBound: true }), purpose: 'sbt' });
    expect((await verifyIssuedSdJwt(ok.sdJwt, k.issuer.publicKey, NOW)).claims.unique_person).toBe(true);
  });

  it('RED (TOK-REV-3 1): _sd has a fixed length, so it does not reveal which claims exist', async () => {
    const k = await keys();
    const base = {
      holderJwk: k.holderJwk,
      issuer: { iss: ISS, kid: 'k', privateKey: k.issuer.privateKey },
      status: { list: new StatusList(1 << 12), uri: `${ISS}/s/1` },
      now: NOW,
      purpose: 'kyc' as const,
    };
    const sdLen = async (personBound: boolean) => {
      const { sdJwt } = await issueKycAttestation({ ...base, facts: facts({ personBound }) });
      return (JSON.parse(Buffer.from(sdJwt.split('~')[0].split('.')[1], 'base64url').toString('utf8'))._sd as string[]).length;
    };
    expect(await sdLen(true)).toBe(await sdLen(false));
  });

  it('TOK-REV-3 4: disclosed dates are calendar dates, not timestamps', async () => {
    const k = await keys();
    const { sdJwt } = await issueKycAttestation({
      facts: facts(),
      holderJwk: k.holderJwk,
      issuer: { iss: ISS, kid: 'k', privateKey: k.issuer.privateKey },
      status: { list: new StatusList(16), uri: `${ISS}/s/1` },
      now: NOW,
      purpose: 'kyc',
    });
    const { claims } = await verifyIssuedSdJwt(sdJwt, k.issuer.publicKey, NOW);
    expect(claims.verified_at).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(claims.expires_at).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });

  it('RED (TOK-REV-3 5): the self-check rejects a repeated disclosure', async () => {
    const k = await keys();
    const { sdJwt } = await issueKycAttestation({
      facts: facts(),
      holderJwk: k.holderJwk,
      issuer: { iss: ISS, kid: 'k', privateKey: k.issuer.privateKey },
      status: { list: new StatusList(16), uri: `${ISS}/s/1` },
      now: NOW,
      purpose: 'kyc',
    });
    const [jwt, first] = sdJwt.split('~');
    await expect(verifyIssuedSdJwt(`${jwt}~${first}~${first}~`, k.issuer.publicKey, NOW)).rejects.toThrow(/repeated/);
  });

  it('refuses a holder key that is not a P-256 public key', async () => {
    const k = await keys();
    const ed = await exportJWK((await generateKeyPair('EdDSA')).publicKey);
    const base = {
      facts: facts(),
      issuer: { iss: ISS, kid: 'k', privateKey: k.issuer.privateKey },
      status: { list: new StatusList(16), uri: `${ISS}/s/1` },
      now: NOW,
      purpose: 'kyc' as const,
    };
    await expect(issueKycAttestation({ ...base, holderJwk: k.holderPrivJwk })).rejects.toThrow(/private/);
    await expect(issueKycAttestation({ ...base, holderJwk: ed })).rejects.toThrow(/P-256/);
    const offCurve = { ...k.holderJwk, y: Buffer.alloc(32, 1).toString('base64url') };
    await expect(issueKycAttestation({ ...base, holderJwk: offCurve })).rejects.toThrow(/valid P-256/);
  });
});

describe('StatusList (IETF token status list, 1 bit)', () => {
  it('allocates distinct indexes and revokes one way', () => {
    const list = new StatusList(16);
    const a = list.allocate();
    const b = list.allocate();
    expect(a).not.toBe(b);
    expect(list.get(a)).toBe(0);
    list.revoke(a);
    expect(list.get(a)).toBe(1);
    expect(list.get(b)).toBe(0);
    expect(() => list.allocate(), 'full list').not.toThrow();
  });

  it('refuses allocation past capacity and out-of-range revocation', () => {
    const list = new StatusList(2);
    list.allocate();
    list.allocate();
    expect(() => list.allocate()).toThrow(/full/);
    expect(() => list.revoke(5)).toThrow(/range/);
  });

  it('RED (TOK-REV-3 2): indexes are random, not issuance order', () => {
    const list = new StatusList(1 << 16);
    const got = Array.from({ length: 10 }, () => list.allocate());
    const consecutive = got.every((v, i) => i === 0 || v === got[i - 1] + 1);
    expect(consecutive).toBe(false);
    expect(new Set(got).size).toBe(10);
  });

  it('encodes LSB-first, zlib-compressed, and signs as a statuslist+jwt', async () => {
    const { privateKey, publicKey } = await generateKeyPair('ES256');
    const list = new StatusList(16);
    const all = Array.from({ length: 16 }, () => list.allocate()); // fill: every index allocated
    expect([...all].sort((a, b) => a - b)).toEqual([...Array(16).keys()]);
    list.revoke(1);
    list.revoke(9);
    const token = await list.toToken({ sub: `${ISS}/s/1`, kid: 'k', privateKey, now: NOW, ttlSeconds: 3600 });
    const { payload, protectedHeader } = await jwtVerify(token, publicKey, { typ: 'statuslist+jwt', currentDate: new Date(NOW) });
    expect(protectedHeader.alg).toBe('ES256');
    expect(payload).toMatchObject({ sub: `${ISS}/s/1`, ttl: 3600, status_list: { bits: 1 } });
    const bytes = inflateSync(Buffer.from((payload.status_list as { lst: string }).lst, 'base64url'));
    expect(bytes[0]).toBe(0b00000010); // index 1
    expect(bytes[1]).toBe(0b00000010); // index 9
  });
});

describe('test clock (2026-12-08: fixtures dated 2026-11-30 expired against the wall clock)', () => {
  it('every token check in this file verifies at the fixture time, not the wall clock', () => {
    const src = readFileSync(fileURLToPath(import.meta.url), 'utf8');
    const calls = src.split('\n').filter((l) => /\b(jwtVerify|verifyIssuedSdJwt)\(/.test(l) && !/^\s*(\/\/|\*|const src|const calls|.*\.test\(l\))/.test(l));
    expect(calls.length).toBeGreaterThan(5);
    for (const l of calls) expect(l, l).toMatch(/currentDate: new Date\(NOW\)|, NOW( \+ \d+ \* DAY)?\)/);
  });

  it('verifyIssuedSdJwt checks exp against the time it is given', async () => {
    const k = await keys();
    const { sdJwt } = await issueKycAttestation({
      facts: facts(),
      holderJwk: k.holderJwk,
      issuer: { iss: ISS, kid: 'k', privateKey: k.issuer.privateKey },
      status: { list: new StatusList(16), uri: `${ISS}/s/1` },
      now: NOW,
      purpose: 'kyc',
    });
    await expect(verifyIssuedSdJwt(sdJwt, k.issuer.publicKey, NOW)).resolves.toBeTruthy();
    await expect(verifyIssuedSdJwt(sdJwt, k.issuer.publicKey, NOW + 31 * DAY)).rejects.toThrow(/exp/);
  });
});
