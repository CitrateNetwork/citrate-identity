/**
 * Tripwire: every setting the service reads reaches the identity container.
 *
 * The identity service in docker-compose.yml has an explicit `environment:`
 * map and no env_file, so a variable that is only in the droplet .env never
 * reaches the process. identity #59 added the Asana and HubSpot rows and their
 * template lines but not the passthrough, which would have left both rows at
 * 503 not_configured after an injection; later settings (the membership status
 * secrets, the bundler key admin list, the attestor and PQ account settings)
 * had the same gap. This test fails when:
 *   - a relay provider row or a 1Password template line has no passthrough;
 *   - src/ reads a setting that is neither in the compose `environment:` map nor
 *     on NOT_PASSED below (with the reason it is deliberately left out);
 *   - a NOT_PASSED entry is stale (src/ no longer reads it, or compose passes it);
 *   - a setting src/ reads as `X ?? fallback` is passed as `${X:-}`, which would
 *     hand the code an empty string instead of its fallback.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { RELAY_PROVIDERS } from '../src/oauth-relay/providers.js';

const ROOT = join(__dirname, '..');
const compose = readFileSync(join(ROOT, 'docker-compose.yml'), 'utf8');
const template = readFileSync(join(ROOT, 'deploy/oauth-relay.env.tpl'), 'utf8');

/** The identity service's block of docker-compose.yml (up to the next service). */
const identityBlock = (() => {
  const start = compose.indexOf('\n  identity:\n');
  const end = compose.indexOf('\n  postgres:\n');
  if (start < 0 || end < start) throw new Error('docker-compose.yml: identity service block not found');
  return compose.slice(start, end);
})();

function passedThrough(name: string): boolean {
  const line = new RegExp(`^\\s+${name}:\\s*\\$\\{${name}:-\\}\\s*$`, 'm');
  return line.test(compose);
}

/** The value of NAME in the identity `environment:` map, or undefined when it is not there. */
function composeValue(name: string): string | undefined {
  const m = new RegExp(`^ {6}${name}:[ \\t]*(.*)$`, 'm').exec(identityBlock);
  return m ? m[1]!.trim() : undefined;
}

/**
 * Settings src/ reads that are deliberately NOT passed to the container. Every
 * entry says why. To start using one of these in production, move it into the
 * compose `environment:` map and delete it here.
 */
const NOT_PASSED: Record<string, string> = {
  // Baked into the image: the compose build arg GIT_SHA becomes the Dockerfile's ENV GIT_SHA.
  GIT_SHA: 'image ENV from the compose build arg',
  // A raw dedup key is refused at boot; the key is taken by reference only (KYC_DEDUP_KEY_REF).
  KYC_DEDUP_KEY: 'raw key refused; reference only',
  // Static AWS keys make the PQ recovery KMS backend refuse to load; it uses the web-identity
  // role (AWS_ROLE_ARN + AWS_WEB_IDENTITY_TOKEN_FILE), which compose passes.
  AWS_ACCESS_KEY_ID: 'static AWS keys are refused; web identity only',
  AWS_SECRET_ACCESS_KEY: 'static AWS keys are refused; web identity only',
  // Container-credential sources of ECS and similar hosts; this deploy is a plain VPS.
  AWS_CONTAINER_CREDENTIALS_FULL_URI: 'ECS credential source; not this host',
  AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: 'ECS credential source; not this host',
  AWS_CONTAINER_AUTHORIZATION_TOKEN: 'ECS credential source; not this host',
  AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE: 'ECS credential source; not this host',
  // Optional; the default session name is used.
  AWS_ROLE_SESSION_NAME: 'default session name',
  // Compose fixes NODE_ENV=production, which every production check also accepts.
  CITRATE_ENV: 'NODE_ENV=production is set in compose',
  // Unsafe offline bypass of the on-chain AA stack check; never in production.
  CITRATE_AA_SKIP_ONCHAIN_VERIFY: 'unsafe bypass, never in production',
  // Classical Kernel wallet stack only (retired at the 0.6.0 cutover); its defaults
  // (chain 40204, CITRATE_RPC_URL) apply while it is still mounted.
  CITRATE_AA_CHAIN_ID: 'classical Kernel stack; default applies',
  CITRATE_AA_RPC_URL: 'classical Kernel stack; falls back to CITRATE_RPC_URL',
  // Commit-id conventions of other platforms; this image bakes GIT_SHA at build time.
  SOURCE_COMMIT: 'other platform build env; the image bakes GIT_SHA',
  VERCEL_GIT_COMMIT_SHA: 'other platform build env; the image bakes GIT_SHA',
  // Legacy aliases of MAIL_FROM and SMTP_PASSWORD, which compose passes.
  EMAIL_FROM: 'legacy alias of MAIL_FROM',
  SMTP_PASS: 'legacy alias of SMTP_PASSWORD',
  // The default (/app/.keys/jwks.json) is the identity_keys volume compose mounts.
  JWKS_PATH: 'default path is the mounted identity_keys volume',
  // The default is the floor; an empty value would be read as 0 and refused.
  PQ_RECOVERY_MIN_KYC_LEVEL: 'default is the floor; empty would refuse',
  // Automatic rejection stays off in production by decision; turning it on is a compose change.
  KYC_AUTO_REJECT_ENABLE: 'off in production by decision',
  // Tests and local development only: turns the one-person gate off. Production refuses it at
  // boot of the gate, and compose must never pass it, so the production container never has it.
  KYC_DEDUP_GATE: 'non-production opt-out; refused in production, never passed',
  // The opt-in for a reviewer-entered document reading. Production refuses it, and compose must
  // never pass it, so the production container never has it.
  KYC_REVIEWER_READING: 'non-production opt-in; refused in production, never passed',
};

/**
 * Settings read as `X ?? fallback` that compose may pass without a non-empty default,
 * with the reason the empty string is safe there.
 */
const EMPTY_DEFAULT_OK: Record<string, string> = {
  // Production refuses to boot when either is unset or empty (assertProductionConfig).
  COOKIE_KEYS: 'required; production refuses empty',
  ISSUER_URL: 'required; production refuses empty',
  // The fallback is the legacy alias SMTP_PASS, which is not passed.
  SMTP_PASSWORD: 'fallback is an alias that is not passed',
  // SMTP is unused on the droplet (egress blocked; KYC mail goes through KYC_EMAIL_RELAY_URL).
  MAIL_FROM: 'SMTP sender only; set it in .env when SMTP is used',
  // Read with a fallback only by the classical Kernel /aa/* mount.
  CITRATE_RPC_URL: 'fallback used only by the classical Kernel mount',
};

function tsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...tsFiles(p));
    else if (e.isFile() && e.name.endsWith('.ts') && !e.name.endsWith('.d.ts')) out.push(p);
  }
  return out;
}

const SOURCES = tsFiles(join(ROOT, 'src')).map((p) => readFileSync(p, 'utf8'));

/** The ways src/ reads a named setting. */
const READ_PATTERNS = [
  /(?:process\.env|\benv)\??\.([A-Z][A-Z0-9_]+)\b/g, //              env.X, process.env.X, env?.X
  /(?:process\.env|\benv)\[\s*['"`]([A-Z][A-Z0-9_]+)['"`]\s*\]/g, //  env['X']
  /\(\s*(?:process\.)?env\s*,\s*['"]([A-Z][A-Z0-9_]+)['"]/g, //       helper(env, 'X', ...)
  /\benvFlag\(\s*['"]([A-Z][A-Z0-9_]+)['"]/g, //                      envFlag('X')
];

function namesReadBySrc(): Set<string> {
  const names = new Set<string>();
  for (const text of SOURCES) {
    for (const re of READ_PATTERNS) for (const m of text.matchAll(re)) names.add(m[1]!);
  }
  return names;
}

/** Names read as `X ?? <something other than an empty string>`. */
function namesWithNullishFallback(): Set<string> {
  const re = /(?:process\.env|\benv)\.([A-Z][A-Z0-9_]+)\s*\?\?\s*(?=\S)(?!''|""|``)/g;
  const names = new Set<string>();
  for (const text of SOURCES) for (const m of text.matchAll(re)) names.add(m[1]!);
  return names;
}

describe('relay credentials are passed through docker-compose.yml', () => {
  it('has a passthrough for each relay provider row', () => {
    const missing: string[] = [];
    for (const p of RELAY_PROVIDERS.values()) {
      for (const suffix of ['CLIENT_ID', 'CLIENT_SECRET']) {
        const name = `${p.envPrefix}_${suffix}`;
        if (!passedThrough(name)) missing.push(name);
      }
    }
    expect(missing).toEqual([]);
  });

  it('has a passthrough for each active line of the 1Password template', () => {
    const names = [...template.matchAll(/^([A-Z][A-Z0-9_]*)=/gm)].map((m) => m[1]!);
    expect(names.length).toBeGreaterThan(0);
    expect(names.filter((n) => !passedThrough(n))).toEqual([]);
  });
});

describe('every setting src/ reads reaches the container or is excluded on purpose', () => {
  const read = namesReadBySrc();

  it('finds the settings src/ reads (the scan works)', () => {
    for (const n of ['ISSUER_URL', 'KYC_DEDUP_KEY_REF', 'SBT_ATTESTOR_ACCOUNT', 'STARK_ATTESTOR_BATCH', 'COOKIE_KEYS']) {
      expect(read.has(n), n).toBe(true);
    }
  });

  it('passes each one through compose or lists it in NOT_PASSED', () => {
    const missing = [...read].filter((n) => composeValue(n) === undefined && !(n in NOT_PASSED)).sort();
    expect(missing).toEqual([]);
  });

  it('keeps NOT_PASSED current (each entry is still read and still not passed)', () => {
    const stale = Object.keys(NOT_PASSED).filter((n) => !read.has(n) || composeValue(n) !== undefined);
    expect(stale).toEqual([]);
  });

  it('gives a setting read as `X ?? fallback` its fallback, not an empty string', () => {
    const bad: string[] = [];
    for (const n of namesWithNullishFallback()) {
      const v = composeValue(n);
      if (v === undefined || n in EMPTY_DEFAULT_OK) continue;
      const own = new RegExp(`\\$\\{${n}(?::?-([^}]*))?\\}`).exec(v);
      // A fixed value (no ${X}) is fine; ${X} or ${X:-} with nothing after it is not.
      if (own && !(own[1] ?? '').trim()) bad.push(`${n}: ${v}`);
    }
    expect(bad).toEqual([]);
  });

  it('keeps EMPTY_DEFAULT_OK current', () => {
    const fallbacks = namesWithNullishFallback();
    const stale = Object.keys(EMPTY_DEFAULT_OK).filter((n) => !fallbacks.has(n) || composeValue(n) === undefined);
    expect(stale).toEqual([]);
  });
});

describe('the key folder', () => {
  it('never passes the non-production opt-out of the one-person gate', () => {
    expect(composeValue('KYC_DEDUP_GATE')).toBeUndefined();
    expect(compose).not.toMatch(/KYC_DEDUP_GATE/);
  });

  it('never passes the non-production opt-in for a reviewer-entered document reading', () => {
    expect(composeValue('KYC_REVIEWER_READING')).toBeUndefined();
    expect(compose).not.toMatch(/KYC_REVIEWER_READING/);
    expect(namesReadBySrc().has('KYC_REVIEWER_READING')).toBe(true);
  });

  it('is mounted read-only at /etc/citrate-identity', () => {
    expect(identityBlock).toMatch(/^\s+- \/opt\/citrate-identity\/keys:\/etc\/citrate-identity:ro\s*$/m);
  });
});
