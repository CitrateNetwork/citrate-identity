import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { newDb } from 'pg-mem';
import { HttpDocumentAnalyzer, aamvaReading } from '../src/kyc-inference-client.js';
import { checkDigit } from '../src/kyc-mrz.js';
import { KycCaseStore } from '../src/kyc-cases-pg.js';
import { KycAuditLog } from '../src/kyc-audit-pg.js';
import { newDek, openBytes, sealBytes, sealField, unwrapDek, wrapDek } from '../src/kyc-crypto.js';
import { loadSanctionsList } from '../src/kyc-screening.js';
import { VerificationEngine, type LivenessAnalyzer } from '../src/kyc-engine.js';
import { DedupGate, DedupIndex, type DedupKeySource } from '../src/kyc-dedup.js';
import { dedupAttributesOf, documentReaderOf } from '../src/kyc-person-link.js';
import type { KycPolicy } from '../src/kyc-policy.js';

/**
 * US / Canadian licences: no MRZ, an AAMVA PDF417 barcode on the back. The inference service
 * decodes and parses the barcode (services/kyc-inference/aamva_barcode.py, tested there with
 * generated barcodes); here the identity side is tested against a fixture inference server
 * that answers with parsed barcode fields: the request carries the back image, the client
 * maps the fields to a reading, and the engine uses it for the adult check, the expired-
 * document flag and the one-person check (licence number + issuing state).
 * Synthetic identities only.
 */

type Barcode = Record<string, unknown> | null;

/** What the fixture service "reads" off each back image (keyed by the image bytes). */
const backs = new Map<string, Barcode>();
let lastBody: { image?: string; back?: string } = {};
let mrzLines: string[] | undefined;
let server: Server;
let baseUrl: string;

beforeAll(async () => {
  server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      lastBody = JSON.parse(body) as typeof lastBody;
      const key = lastBody.back ? Buffer.from(lastBody.back, 'base64').toString('utf8') : '';
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          mrz: mrzLines,
          barcode: mrzLines ? null : (backs.get(key) ?? null),
          portraitPresent: true,
          tamperScore: 0.05,
          ocrConfidence: 0,
        }),
      );
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(async () => {
  await new Promise<void>((res, rej) => server.close((e) => (e ? rej(e) : res())));
});
beforeEach(() => {
  backs.clear();
  lastBody = {};
  mrzLines = undefined;
});

const LICENCE = {
  format: 'AAMVA',
  version: 10,
  country: 'USA',
  jurisdiction: 'CA',
  familyName: 'SAMPLE',
  givenNames: 'ALEX JORDAN',
  dob: '1990-07-04',
  expiry: '2099-07-04',
  documentNumber: 'T0000001',
};

const analyzer = () => new HttpDocumentAnalyzer({ baseUrl });

describe('HttpDocumentAnalyzer: licence barcode', () => {
  it('sends the back image and maps the barcode to a reading', async () => {
    backs.set('BACK-1', LICENCE);
    const r = await analyzer().analyze({ docImage: Buffer.from('FRONT'), backImage: Buffer.from('BACK-1') });
    expect(Buffer.from(lastBody.back!, 'base64').toString()).toBe('BACK-1');
    expect(r.authentic).toBe(true);
    expect(r.requiresReview).toBe(false);
    expect(r.extracted).toEqual({ name: 'ALEX JORDAN SAMPLE', dob: '1990-07-04', docNumber: 'T0000001', issuingCountry: 'CA' });
    expect(r.signals).toMatchObject({ mrzValid: false, barcodeRead: true, expired: false });
  });

  it('no back image: the request has no back field and nothing is read', async () => {
    const r = await analyzer().analyze({ docImage: Buffer.from('FRONT') });
    expect('back' in lastBody).toBe(false);
    expect(r.extracted).toBeUndefined();
    expect(r.signals?.barcodeRead).toBe(false);
  });

  it('an expired licence is not authentic and raises the expired signal; reasons carry no field value', async () => {
    backs.set('OLD', { ...LICENCE, expiry: '2001-01-31' });
    const r = await analyzer().analyze({ docImage: Buffer.from('FRONT'), backImage: Buffer.from('OLD') });
    expect(r.authentic).toBe(false);
    expect(r.requiresReview).toBe(true);
    expect(r.signals?.expired).toBe(true);
    expect(r.reason).toMatch(/document expired \(licence barcode\)/);
    expect(r.reason).not.toMatch(/SAMPLE|ALEX|1990|T0000001|2001/);
  });

  it('a valid MRZ is preferred over the barcode', async () => {
    const docNum = 'X1234567<';
    const body = docNum + checkDigit(docNum) + 'GBR' + '900101' + checkDigit('900101') + 'F' + '301231' + checkDigit('301231') + '<'.repeat(14) + checkDigit('<'.repeat(14));
    mrzLines = ['P<GBRSMITH<<JANE<<<<<<<<<<<<<<<<<<<<<<<<<<<<', body + checkDigit(body.slice(0, 10) + body.slice(13, 20) + body.slice(21, 43))];
    backs.set('BACK-1', LICENCE);
    const r = await analyzer().analyze({ docImage: Buffer.from('FRONT'), backImage: Buffer.from('BACK-1') });
    expect(r.extracted?.docNumber).toBe('X1234567');
    expect(r.signals).toMatchObject({ mrzValid: true, barcodeRead: false });
  });

  it('a barcode without a date of birth gives no reading', async () => {
    backs.set('NODOB', { ...LICENCE, dob: null });
    const r = await analyzer().analyze({ docImage: Buffer.from('FRONT'), backImage: Buffer.from('NODOB') });
    expect(r.extracted).toBeUndefined();
    expect(r.signals?.barcodeRead).toBe(false);
    expect(r.reason).toMatch(/licence barcode read without a usable name and date of birth/);
  });
});

describe('aamvaReading', () => {
  const NOW = Date.UTC(2026, 11, 19, 12);
  it('rejects malformed dates and names', () => {
    expect(aamvaReading({ ...LICENCE, dob: '07/04/1990' }, NOW)).toBeNull();
    expect(aamvaReading({ ...LICENCE, dob: '1990-02-30' }, NOW)).toBeNull();
    expect(aamvaReading({ ...LICENCE, familyName: ' ', givenNames: null }, NOW)).toBeNull();
    expect(aamvaReading(null, NOW)).toBeNull();
  });
  it('binds the licence number only with a two-letter issuing jurisdiction', () => {
    expect(aamvaReading({ ...LICENCE, jurisdiction: 'California' }, NOW)?.reading.docNumber).toBeUndefined();
    expect(aamvaReading({ ...LICENCE, jurisdiction: null }, NOW)?.reading.issuingCountry).toBeUndefined();
    const r = aamvaReading(LICENCE, NOW)!.reading;
    expect(dedupAttributesOf(r)[0]?.document).toEqual({ country: 'CA', number: 'T0000001' });
  });
  it('a licence is valid through its expiry date (UTC-12), expired after', () => {
    const exp = { ...LICENCE, expiry: '2026-12-19' };
    expect(aamvaReading(exp, Date.UTC(2026, 11, 20, 11, 59))?.expired).toBe(false);
    expect(aamvaReading(exp, Date.UTC(2026, 11, 20, 12, 0))?.expired).toBe(true);
    expect(aamvaReading({ ...LICENCE, expiry: 'bad' }, NOW)?.expired).toBe(false);
  });
});

describe('engine with the licence barcode', () => {
  const KEY = randomBytes(32);
  const keySource: DedupKeySource = { keyRef: 'op://test-vault/dedup/key', getKey: async () => KEY };
  const FACE_PASS: LivenessAnalyzer = {
    async analyze() {
      return { pass: true, confidence: 0.9, compared: true, matchScore: 0.8, padScore: 0.4 };
    },
  };
  const LENIENT: KycPolicy = { name: 'lenient', allowNoFaceMatch: false };
  const master = randomBytes(32);
  let store: KycCaseStore;
  let audit: KycAuditLog;
  let index: DedupIndex;

  beforeEach(async () => {
    const pool = new (newDb().adapters.createPg().Pool)();
    store = new KycCaseStore(pool);
    await store.ensureSchema();
    audit = new KycAuditLog(pool);
    await audit.ensureSchema();
    index = new DedupIndex(pool);
    await index.ensureSchema();
  });

  async function captured(declared: { name: string; dob: string }, back?: string) {
    const dek = newDek();
    const c = await store.createCase(`sub-${randomBytes(4).toString('hex')}`, wrapDek(dek, master));
    await store.setIdentityCiphertext(c.caseId, sealField(JSON.stringify({ nationality: 'United States', ...declared }), dek));
    await store.addEvidence({ caseId: c.caseId, kind: 'document', tier: 3, ciphertext: sealBytes(Buffer.from('FRONT'), dek) });
    if (back) await store.addEvidence({ caseId: c.caseId, kind: 'document-back', tier: 3, ciphertext: sealBytes(Buffer.from(back), dek) });
    await store.addEvidence({ caseId: c.caseId, kind: 'liveness', tier: 2, ciphertext: sealBytes(Buffer.from('FACE'), dek), destroyAfter: Date.now() + 864e5 });
    return c.caseId;
  }

  const getDek = async (id: string) => {
    const c = await store.getCase(id);
    return c ? unwrapDek(c.wrappedDek, master) : null;
  };
  const engine = (policy?: KycPolicy) =>
    new VerificationEngine({
      store,
      getDek,
      screener: loadSanctionsList([], 'test'),
      webhookSecret: 'wh',
      liveness: FACE_PASS,
      document: analyzer(),
      dedup: new DedupGate({ index, keySource }),
      ...(policy ? { policy } : {}),
      audit,
    });

  const DECLARED = { name: 'Alex Jordan Sample', dob: '1990-07-04' };

  it('strict: a licence read from its barcode verifies (adult from the barcode date of birth)', async () => {
    backs.set('BACK-1', LICENCE);
    const id = await captured(DECLARED, 'BACK-1');
    const res = (await engine().runCase(id))!;
    expect(res.decision).toBe('verified');
    expect(res.adult).toBe('adult');
    expect(res.assurance).toBe('standard');
    expect(res.dedup?.outcome).toBe('new-person');
  });

  it('strict: the same licence without a back photo is held (no date of birth read)', async () => {
    const id = await captured(DECLARED);
    const res = (await engine().runCase(id))!;
    expect(res.decision).toBe('needs-review');
    expect(res.adult).toBe('unknown');
  });

  it('lenient: the barcode reading is used (standard assurance, not self-attested) and audited as such', async () => {
    backs.set('BACK-1', LICENCE);
    const id = await captured(DECLARED, 'BACK-1');
    const res = (await engine(LENIENT).runCase(id))!;
    expect(res.decision).toBe('verified');
    expect(res.assurance).toBe('standard');
    const row = (await audit.list({ caseId: id })).find((r) => r.action === 'case.auto_decision');
    expect((row?.detail as { flags: Record<string, unknown> }).flags).toMatchObject({ readingSource: 'document', barcodeRead: true, mrzValid: false });
    expect(JSON.stringify(row?.detail)).not.toMatch(/SAMPLE|T0000001|1990/);
  });

  it('lenient: an expired licence (barcode expiry) holds the case', async () => {
    backs.set('OLD', { ...LICENCE, expiry: '2001-01-31' });
    const res = (await engine(LENIENT).runCase(await captured(DECLARED, 'OLD')))!;
    expect(res.decision).toBe('needs-review');
    expect(res.holds).toContain('document_expired');
  });

  it('lenient: a barcode date of birth under 18 holds the case even when the member typed an adult date', async () => {
    const y = new Date().getUTCFullYear() - 10;
    backs.set('KID', { ...LICENCE, dob: `${y}-01-01` });
    const res = (await engine(LENIENT).runCase(await captured(DECLARED, 'KID')))!;
    expect(res.decision).toBe('needs-review');
    expect(res.holds).toContain('under_18');
  });

  it('one person: a second case with the same licence number and state is refused, even under another name', async () => {
    backs.set('BACK-1', LICENCE);
    backs.set('BACK-2', { ...LICENCE, familyName: 'OTHER', givenNames: 'CASEY', dob: '1985-03-15' });
    const first = (await engine().runCase(await captured(DECLARED, 'BACK-1')))!;
    expect(first.decision).toBe('verified');
    const second = (await engine().runCase(await captured({ name: 'Casey Other', dob: '1985-03-15' }, 'BACK-2')))!;
    expect(second.decision).toBe('needs-review');
    expect(second.dedup?.outcome).toBe('refused');
  });

  it('the same licence number in another state is a different document', async () => {
    backs.set('BACK-1', LICENCE);
    backs.set('BACK-NV', { ...LICENCE, jurisdiction: 'NV', familyName: 'OTHER', givenNames: 'CASEY', dob: '1985-03-15' });
    expect((await engine().runCase(await captured(DECLARED, 'BACK-1')))!.decision).toBe('verified');
    const other = (await engine().runCase(await captured({ name: 'Casey Other', dob: '1985-03-15' }, 'BACK-NV')))!;
    expect(other.decision).toBe('verified');
  });

  it('admin re-read (documentReaderOf) sends the stored back image too', async () => {
    backs.set('BACK-1', LICENCE);
    const id = await captured(DECLARED, 'BACK-1');
    const read = documentReaderOf({ store, getDek, analyzer: analyzer(), openBytes });
    expect(await read(id)).toEqual({ name: 'ALEX JORDAN SAMPLE', dob: '1990-07-04', docNumber: 'T0000001', issuingCountry: 'CA' });
    expect(Buffer.from(lastBody.back!, 'base64').toString()).toBe('BACK-1');
  });
});
