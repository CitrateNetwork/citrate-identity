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
    '(15 CFR part 746) still apply to Syria. Open counsel question (O4): whether Russia and Belarus, ' +
    'under broader EAR part 746 controls, join the export-control review list. Counsel confirms (planset O4).',
  comprehensive: new Set(['CU', 'IR', 'KP']),
  exportControlReview: new Set(['SY']),
  regions: [
    ['crimea', 'UA'],
    ['krym', 'UA'],
    ['sevastopol', 'UA'],
    ['simferopol', 'UA'],
    ['donetsk', 'UA'],
    ['luhansk', 'UA'],
    ['lugansk', 'UA'],
    ['dnr', 'UA'],
    ['lnr', 'UA'],
    ['dpr', 'UA'],
    ['lpr', 'UA'],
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

/**
 * ISO 3166-1 alpha-3 for every capture-form country (`verify-geo.ts`), so an MRZ nationality
 * is always recognised; completeness and uniqueness are pinned by test.
 */
export const ALPHA3_OF: Readonly<Record<string, string>> = Object.freeze(
  Object.fromEntries(
    ('US:USA AF:AFG AL:ALB DZ:DZA AD:AND AO:AGO AG:ATG AR:ARG AM:ARM AU:AUS AT:AUT AZ:AZE BS:BHS BH:BHR ' +
      'BD:BGD BB:BRB BY:BLR BE:BEL BZ:BLZ BJ:BEN BT:BTN BO:BOL BA:BIH BW:BWA BR:BRA BN:BRN BG:BGR BF:BFA ' +
      'BI:BDI CV:CPV KH:KHM CM:CMR CA:CAN CF:CAF TD:TCD CL:CHL CN:CHN CO:COL KM:COM CG:COG CD:COD CR:CRI ' +
      'CI:CIV HR:HRV CU:CUB CY:CYP CZ:CZE DK:DNK DJ:DJI DM:DMA DO:DOM EC:ECU EG:EGY SV:SLV GQ:GNQ ER:ERI ' +
      'EE:EST SZ:SWZ ET:ETH FJ:FJI FI:FIN FR:FRA GA:GAB GM:GMB GE:GEO DE:DEU GH:GHA GR:GRC GD:GRD GT:GTM ' +
      'GN:GIN GW:GNB GY:GUY HT:HTI HN:HND HU:HUN IS:ISL IN:IND ID:IDN IR:IRN IQ:IRQ IE:IRL IL:ISR IT:ITA ' +
      'JM:JAM JP:JPN JO:JOR KZ:KAZ KE:KEN KI:KIR KP:PRK KR:KOR KW:KWT KG:KGZ LA:LAO LV:LVA LB:LBN LS:LSO ' +
      'LR:LBR LY:LBY LI:LIE LT:LTU LU:LUX MG:MDG MW:MWI MY:MYS MV:MDV ML:MLI MT:MLT MH:MHL MR:MRT MU:MUS ' +
      'MX:MEX FM:FSM MD:MDA MC:MCO MN:MNG ME:MNE MA:MAR MZ:MOZ MM:MMR NA:NAM NR:NRU NP:NPL NL:NLD NZ:NZL ' +
      'NI:NIC NE:NER NG:NGA MK:MKD NO:NOR OM:OMN PK:PAK PW:PLW PS:PSE PA:PAN PG:PNG PY:PRY PE:PER PH:PHL ' +
      'PL:POL PT:PRT QA:QAT RO:ROU RU:RUS RW:RWA KN:KNA LC:LCA VC:VCT WS:WSM SM:SMR ST:STP SA:SAU SN:SEN ' +
      'RS:SRB SC:SYC SL:SLE SG:SGP SK:SVK SI:SVN SB:SLB SO:SOM ZA:ZAF SS:SSD ES:ESP LK:LKA SD:SDN SR:SUR ' +
      'SE:SWE CH:CHE SY:SYR TW:TWN TJ:TJK TZ:TZA TH:THA TL:TLS TG:TGO TO:TON TT:TTO TN:TUN TR:TUR TM:TKM ' +
      'TV:TUV UG:UGA UA:UKR AE:ARE GB:GBR UY:URY UZ:UZB VU:VUT VA:VAT VE:VEN VN:VNM YE:YEM ZM:ZMB ZW:ZWE')
      .split(' ')
      .map((pair) => pair.split(':') as [string, string]),
  ),
);

/** Alpha-3 (and ICAO MRZ specials) to alpha-2. Anything else is unrecognised (fail closed). */
const ALPHA3: Record<string, string> = {
  ...Object.fromEntries(Object.entries(ALPHA3_OF).map(([a2, a3]) => [a3, a2])),
  D: 'DE', // ICAO: Germany
};

/** Official long forms and common aliases (keys are normalised with `key`). */
const ALIASES: Record<string, string> = {
  iranian: 'IR',
  persia: 'IR',
  cuban: 'CU',
  'republic of cuba': 'CU',
  'north korean': 'KP',
  'korea north': 'KP',
  syrian: 'SY',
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
  list: 'comprehensive' | 'export-control' | 'region' | 'unrecognised';
  /** ISO alpha-2, or null when the input did not normalise. */
  country: string | null;
}

/**
 * The strongest listing among the inputs: comprehensive, then region, then export control,
 * then unrecognised (a non-empty input that did not normalise: fail closed to review).
 * Region terms match as whole words or phrases (padded match), so a multi-word term works.
 */
export function embargoStatus(
  inputs: ReadonlyArray<string | undefined>,
  list: EmbargoList = DEFAULT_EMBARGO_LIST,
): EmbargoStatus | null {
  let exportControl: EmbargoStatus | null = null;
  let region: EmbargoStatus | null = null;
  let unrecognised: EmbargoStatus | null = null;
  for (const input of inputs) {
    if (!input || !input.trim()) continue;
    const c = normaliseCountry(input);
    if (c && list.comprehensive.has(c)) return { list: 'comprehensive', country: c };
    const padded = ` ${key(input)} `;
    const r = list.regions.find(([term]) => padded.includes(` ${key(term)} `));
    if (r && !region) region = { list: 'region', country: r[1] };
    if (c && list.exportControlReview.has(c) && !exportControl) exportControl = { list: 'export-control', country: c };
    if (!c && !r && !unrecognised) unrecognised = { list: 'unrecognised', country: null };
  }
  return region ?? exportControl ?? unrecognised;
}
