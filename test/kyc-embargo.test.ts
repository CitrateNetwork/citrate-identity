import { describe, expect, it } from 'vitest';
import { ALPHA3_OF, DEFAULT_EMBARGO_LIST, embargoStatus, normaliseCountry } from '../src/kyc-embargo.js';
import { loadSanctionsList } from '../src/kyc-screening.js';
import { COUNTRIES } from '../src/verify-geo.js';

/** TOK1B X-2: the embargo list is dated, sourced, and matches every form a country arrives in. */
describe('normaliseCountry', () => {
  it('reads alpha-2 (capture form), alpha-3 (MRZ) and names, including official long forms', () => {
    for (const s of ['IR', 'ir', 'IRN', 'Iran', 'Iran, Islamic Republic of']) expect(normaliseCountry(s)).toBe('IR');
    for (const s of ['KP', 'PRK', 'North Korea', 'DPRK', "Korea, Democratic People's Republic of"]) expect(normaliseCountry(s)).toBe('KP');
    for (const s of ['CU', 'CUB', 'Cuba']) expect(normaliseCountry(s)).toBe('CU');
    for (const s of ['SY', 'SYR', 'Syria', 'Syrian Arab Republic']) expect(normaliseCountry(s)).toBe('SY');
    expect(normaliseCountry('KR')).toBe('KR');
    expect(normaliseCountry('Korea, Republic of')).toBe('KR');
    expect(normaliseCountry('United Kingdom')).toBe('GB');
    expect(normaliseCountry('')).toBeNull();
    expect(normaliseCountry('Atlantis')).toBeNull();
  });

  it('every capture-form country code round-trips', () => {
    for (const [code, name] of COUNTRIES) {
      expect(normaliseCountry(code)).toBe(code);
      expect(normaliseCountry(name)).toBe(code);
    }
  });
});

describe('DEFAULT_EMBARGO_LIST', () => {
  it('is versioned, dated and sourced', () => {
    expect(DEFAULT_EMBARGO_LIST.version).toMatch(/^embargo-\d{4}-\d{2}-\d{2}$/);
    expect(DEFAULT_EMBARGO_LIST.asOf).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(DEFAULT_EMBARGO_LIST.source.length).toBeGreaterThan(20);
  });

  it('RED X-2: Syria is no longer listed as a comprehensive embargo (stale), but stays an export-control review', () => {
    expect(DEFAULT_EMBARGO_LIST.comprehensive.has('SY')).toBe(false);
    expect(DEFAULT_EMBARGO_LIST.exportControlReview.has('SY')).toBe(true);
    expect([...DEFAULT_EMBARGO_LIST.comprehensive].sort()).toEqual(['CU', 'IR', 'KP']);
  });
});

describe('embargoStatus', () => {
  it('classifies by any of the inputs', () => {
    expect(embargoStatus(['GB', 'IRN'])).toEqual({ list: 'comprehensive', country: 'IR' });
    expect(embargoStatus(['SY'])).toEqual({ list: 'export-control', country: 'SY' });
    expect(embargoStatus(['Ukraine (Crimea)'])).toEqual({ list: 'region', country: 'UA' });
    expect(embargoStatus(['FR', undefined])).toBeNull();
  });
});

describe('SanctionsScreener embargo routing (TOK1B X-2)', () => {
  const screener = loadSanctionsList([], 'test');

  it('RED X-2: a capture-form alpha-2 code for an embargoed country routes to review', () => {
    for (const code of ['IR', 'KP', 'CU']) {
      const r = screener.screen({ name: 'Testa Example', nationality: code });
      expect(r.result).toBe('review');
      expect(r.reviewReason).toMatch(/embargoed/i);
    }
  });

  it('RED X-2: the document (MRZ alpha-3) nationality is screened too', () => {
    const r = screener.screen({ name: 'Testa Example', nationality: 'GB', documentNationality: 'PRK' });
    expect(r.result).toBe('review');
    expect(r.embargo).toEqual({ list: 'comprehensive', country: 'KP' });
  });

  it('Syria: review as an export-controlled destination, not as an embargo', () => {
    const r = screener.screen({ name: 'Testa Example', nationality: 'SY' });
    expect(r.result).toBe('review');
    expect(r.reviewReason).toMatch(/export-controlled/i);
    expect(r.reviewReason).not.toMatch(/embargoed/i);
  });

  it('a clean nationality stays clear and the result names the embargo list version', () => {
    const r = screener.screen({ name: 'Testa Example', nationality: 'FR', documentNationality: 'FRA' });
    expect(r.result).toBe('clear');
    expect(r.embargoListVersion).toBe(DEFAULT_EMBARGO_LIST.version);
  });

  it('no substring false positives', () => {
    // "Niger" must not match "Nigeria" style substrings of a listed name, and vice versa.
    expect(screener.screen({ name: 'Testa Example', nationality: 'Nigeria' }).result).toBe('clear');
    // Not matched to Cuba by substring; as unrecognised free text it is held (fail closed).
    const r = screener.screen({ name: 'Testa Example', nationality: 'Cubano Islands' });
    expect(r.embargo).toEqual({ list: 'unrecognised', country: null });
  });
});

describe('review TOK-REV-2 on #68', () => {
  const screener = loadSanctionsList([], 'test');

  it('RED: demonyms and short forms of listed countries classify', () => {
    for (const [s, c] of [['Iranian', 'IR'], ['Persia', 'IR'], ['Cuban', 'CU'], ['Republic of Cuba', 'CU'], ['North Korean', 'KP'], ['Korea, North', 'KP'], ['Syrian', 'SY']] as const) {
      expect(normaliseCountry(s)).toBe(c);
    }
  });

  it('RED: region forms classify', () => {
    for (const s of ['DNR', 'LNR', 'DPR', 'LPR', 'Krym', 'Simferopol', "so-called Donetsk People's Republic"]) {
      expect(embargoStatus([s])?.list).toBe('region');
    }
  });

  it('RED: a non-empty nationality that does not normalise is held for review (fail closed)', () => {
    const r = screener.screen({ name: 'Testa Example', nationality: 'Atlantean' });
    expect(r.result).toBe('review');
    expect(r.reviewReason).toMatch(/not recognised/);
    expect(r.embargo?.list).toBe('unrecognised');
  });

  it('every capture-form country has an alpha-3 code, all distinct, so MRZ nationalities are recognised', () => {
    const seen = new Set<string>();
    for (const [code] of COUNTRIES) {
      const a3 = ALPHA3_OF[code];
      expect(a3, code).toMatch(/^[A-Z]{3}$/);
      expect(seen.has(a3)).toBe(false);
      seen.add(a3);
      expect(normaliseCountry(a3)).toBe(code);
    }
    // A clean MRZ nationality stays clear.
    expect(screener.screen({ name: 'Testa Example', nationality: 'FR', documentNationality: 'ESP' }).result).toBe('clear');
    expect(normaliseCountry('D')).toBe('DE'); // ICAO Germany
  });

  it('the source line records the open counsel question on Russia and Belarus', () => {
    expect(DEFAULT_EMBARGO_LIST.source).toMatch(/Russia and Belarus/);
  });
});
