/**
 * TOK1B X-2: the embargo list, dated and sourced, and country normalisation.
 *
 * The previous list in `kyc-screening.ts` was an undated set of lowercase names matched as
 * substrings. Two problems: (1) it listed Syria as a comprehensively embargoed jurisdiction,
 * which is stale; (2) a nationality arrives as an ISO alpha-2 code from the capture form
 * (`verify-geo.ts` option values) or an alpha-3 code from the MRZ, and neither matched a
 * name. This module normalises every form to alpha-2 and classifies it against a list that
 * carries its version, as-of date and sources, so a stale list is visible in every result.
 *
 * Outcomes stay the same in kind: any listed country routes the case to human review,
 * never to an automatic grant or refusal. The exact list is confirmed by export-control
 * counsel (planset O4); this file is the single place it changes.
 */

import { COUNTRIES } from './verify-geo.js';

export interface EmbargoList {
  version: string;
  /** Date the list was last checked against its sources. */
  asOf: string;
  source: string;
  /** Comprehensive sanctions programs: review as an embargoed jurisdiction. */
  comprehensive: ReadonlySet<string>;
  /** Not embargoed, but export controls still apply to the hardware and grants (paper D.5). */
  exportControlReview: ReadonlySet<string>;
  /** Covered regions inside a country (matched in free text), with the country they belong to. */
  regions: ReadonlyArray<[term: string, country: string]>;
}

export const DEFAULT_EMBARGO_LIST: EmbargoList = {
  version: 'embargo-2026-11-30',
  asOf: '2026-11-30',
  source:
    'OFAC comprehensive country programs (31 CFR chapter V: Cuba, Iran, North Korea, and the ' +
    'covered regions of Ukraine); the Syria sanctions program was revoked by Executive Order ' +
    'of 30 June 2025 (Providing for the Revocation of Syria Sanctions), so Syria is not a comprehensive embargo; EAR country controls ' +
    '(15 CFR part 746) still apply to Syria. Counsel confirms (planset O4).',
  comprehensive: new Set(['CU', 'IR', 'KP']),
  exportControlReview: new Set(['SY']),
  regions: [
    ['crimea', 'UA'],
    ['sevastopol', 'UA'],
    ['donetsk', 'UA'],
    ['luhansk', 'UA'],
    ['lugansk', 'UA'],
  ],
};

function key(s: string): string {
  return s
    .normalize('NFKD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

/** Alpha-3 (ICAO / ISO 3166-1) for the listed countries and common MRZ forms. */
const ALPHA3: Record<string, string> = {
  CUB: 'CU', IRN: 'IR', PRK: 'KP', SYR: 'SY', UKR: 'UA', RUS: 'RU', BLR: 'BY',
  KOR: 'KR', GBR: 'GB', USA: 'US', FRA: 'FR', DEU: 'DE', D: 'DE',
};

/** Official long forms and common aliases (keys are normalised with `key`). */
const ALIASES: Record<string, string> = {
  'iran islamic republic of': 'IR',
  'islamic republic of iran': 'IR',
  dprk: 'KP',
  'korea democratic people s republic of': 'KP',
  "democratic people s republic of korea": 'KP',
  'korea dpr': 'KP',
  'korea republic of': 'KR',
  'republic of korea': 'KR',
  'syrian arab republic': 'SY',
  'russian federation': 'RU',
  'united kingdom of great britain and northern ireland': 'GB',
  'united states of america': 'US',
};

const BY_NAME = new Map<string, string>();
const CODES = new Set<string>();
for (const [code, name] of COUNTRIES) {
  BY_NAME.set(key(name), code);
  CODES.add(code);
}
for (const [alias, code] of Object.entries(ALIASES)) BY_NAME.set(key(alias), code);

/** Normalise a country (alpha-2, alpha-3, name or alias) to ISO alpha-2; null if unknown. */
export function normaliseCountry(input: string | undefined): string | null {
  if (!input) return null;
  const raw = input.trim();
  if (!raw) return null;
  const upper = raw.toUpperCase();
  if (/^[A-Z]{2}$/.test(upper) && CODES.has(upper)) return upper;
  if (/^[A-Z]{1,3}$/.test(upper) && ALPHA3[upper]) return ALPHA3[upper];
  return BY_NAME.get(key(raw)) ?? null;
}

export interface EmbargoStatus {
  list: 'comprehensive' | 'export-control' | 'region';
  country: string;
}

/** The strongest listing among the inputs (comprehensive, then region, then export control). */
export function embargoStatus(
  inputs: ReadonlyArray<string | undefined>,
  list: EmbargoList = DEFAULT_EMBARGO_LIST,
): EmbargoStatus | null {
  let exportControl: EmbargoStatus | null = null;
  let region: EmbargoStatus | null = null;
  for (const input of inputs) {
    if (!input) continue;
    const c = normaliseCountry(input);
    if (c && list.comprehensive.has(c)) return { list: 'comprehensive', country: c };
    const k = key(input);
    const r = list.regions.find(([term]) => k.split(' ').includes(term));
    if (r && !region) region = { list: 'region', country: r[1] };
    if (c && list.exportControlReview.has(c) && !exportControl) exportControl = { list: 'export-control', country: c };
  }
  return region ?? exportControl;
}
