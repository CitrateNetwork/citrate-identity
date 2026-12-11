/**
 * Lead decision 2026-12-09T12:39:58Z (1): KYC_DEDUP_KEY_REF is a 0400 key FILE on the identity
 * host (same custody as the paymaster sponsor seed, CUT-247), generated at the soak key sitting.
 * The one-person gate starts only with a readable, private, 32-byte key; it never logs the key.
 * Keys here are random per run (test keys only).
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { newDb } from 'pg-mem';

import { DedupGate, DedupKeyError, resolveDedupKeySource } from '../src/kyc-dedup.js';
import { FileSecretResolver, dedupGateFromEnv, dedupGateMode, getDedupGate } from '../src/kyc-dedup-key-file.js';

function keyFile(bytes: Buffer | string, mode = 0o400): string {
  const dir = mkdtempSync(join(tmpdir(), 'dedup-key-'));
  const p = join(dir, 'dedup.key');
  writeFileSync(p, bytes);
  chmodSync(p, mode);
  return p;
}
const pool = () => new (newDb().adapters.createPg().Pool)();

afterEach(() => vi.restoreAllMocks());

describe('file:// key reference (0400 key file)', () => {
  it('accepts a file:// reference and resolves 32 raw bytes or 64 hex characters', async () => {
    const key = randomBytes(32);
    const raw = keyFile(key);
    const hex = keyFile(key.toString('hex') + '\n');
    const r = new FileSecretResolver();
    expect(Buffer.compare(await r.resolve(`file://${raw}`), key)).toBe(0);
    expect(Buffer.compare(await r.resolve(`file://${hex}`), key)).toBe(0);
    const src = resolveDedupKeySource({ KYC_DEDUP_KEY_REF: `file://${raw}` }, { resolver: r });
    expect(src.keyRef).toBe(`file://${raw}`);
    expect((await src.getKey()).length).toBe(32);
  });

  it('refuses a missing file, a wrong size, a readable-by-others or writable file, and a relative path', async () => {
    const r = new FileSecretResolver();
    await expect(r.resolve('file:///nonexistent/dedup.key')).rejects.toThrow(DedupKeyError);
    await expect(r.resolve(`file://${keyFile(randomBytes(16))}`)).rejects.toThrow(/32 bytes/);
    await expect(r.resolve(`file://${keyFile(randomBytes(33))}`)).rejects.toThrow(/32 bytes/);
    await expect(r.resolve(`file://${keyFile(randomBytes(32), 0o644)}`)).rejects.toThrow(/0400/);
    await expect(r.resolve(`file://${keyFile(randomBytes(32), 0o600)}`)).rejects.toThrow(/0400/);
    await expect(r.resolve('file://relative/dedup.key')).rejects.toThrow(DedupKeyError);
    await expect(r.resolve('op://v/i/f')).rejects.toThrow(DedupKeyError);
    expect(() => resolveDedupKeySource({ KYC_DEDUP_KEY_REF: 'file://relative' }, { resolver: r })).toThrow(DedupKeyError);
  });

  it('never puts key bytes in an error or a log line', async () => {
    const key = randomBytes(32);
    const spies = [vi.spyOn(console, 'log'), vi.spyOn(console, 'error'), vi.spyOn(console, 'warn')];
    const bad = keyFile(key, 0o644);
    let msg = '';
    try {
      await new FileSecretResolver().resolve(`file://${bad}`);
    } catch (e) {
      msg = (e as Error).message;
    }
    const out = msg + spies.map((s) => JSON.stringify(s.mock.calls)).join('');
    expect(out).not.toContain(key.toString('hex'));
    expect(out).not.toContain(key.toString('base64'));
  });
});

describe('dedupGateFromEnv: the gate the verification engine gets', () => {
  it('is off (undefined) only on the explicit opt-out KYC_DEDUP_GATE=off outside production', async () => {
    expect(await dedupGateFromEnv({ KYC_DEDUP_GATE: 'off' }, { pool: pool() })).toBeUndefined();
    expect(await dedupGateFromEnv({ NODE_ENV: 'test', KYC_DEDUP_GATE: 'OFF' }, { pool: pool() })).toBeUndefined();
  });

  it('refuses when KYC_DEDUP_KEY_REF is unset or empty and there is no opt-out (never silently off)', async () => {
    for (const env of [{}, { NODE_ENV: 'development' }, { KYC_DEDUP_KEY_REF: '' }, { KYC_DEDUP_KEY_REF: '  ' }]) {
      await expect(dedupGateFromEnv(env, { pool: pool() })).rejects.toThrow(/KYC_DEDUP_KEY_REF is unset/);
    }
  });

  it('refuses in production with no reference, and refuses the opt-out there', async () => {
    for (const prod of [{ NODE_ENV: 'production' }, { CITRATE_ENV: 'production' }]) {
      await expect(dedupGateFromEnv({ ...prod }, { pool: pool() })).rejects.toThrow(/required in production/);
      await expect(dedupGateFromEnv({ ...prod, KYC_DEDUP_KEY_REF: '' }, { pool: pool() })).rejects.toThrow(/required in production/);
      await expect(dedupGateFromEnv({ ...prod, KYC_DEDUP_GATE: 'off' }, { pool: pool() })).rejects.toThrow(/refused in production/);
      await expect(
        dedupGateFromEnv({ ...prod, KYC_DEDUP_GATE: 'off', KYC_DEDUP_KEY_REF: `file://${keyFile(randomBytes(32))}` }, { pool: pool() }),
      ).rejects.toThrow(/refused in production/);
    }
  });

  it('starts in production with a good key file', async () => {
    const g = await dedupGateFromEnv(
      { NODE_ENV: 'production', KYC_DEDUP_KEY_REF: `file://${keyFile(randomBytes(32))}` },
      { pool: pool() },
    );
    expect(g).toBeInstanceOf(DedupGate);
  });

  it('accepts only "off" as the opt-out value', () => {
    expect(() => dedupGateMode({ KYC_DEDUP_GATE: 'no' })).toThrow(DedupKeyError);
    expect(() => dedupGateMode({ KYC_DEDUP_GATE: '0' })).toThrow(DedupKeyError);
    expect(dedupGateMode({ KYC_DEDUP_GATE: '' , KYC_DEDUP_KEY_REF: 'file:///x' })).toBe('required');
  });

  it('starts with a good key file and checks the key before returning', async () => {
    const g = await dedupGateFromEnv({ KYC_DEDUP_KEY_REF: `file://${keyFile(randomBytes(32))}` }, { pool: pool() });
    expect(g).toBeInstanceOf(DedupGate);
    const v = await (g as DedupGate).check({ documents: [{ name: 'Zofia Testowa-Kowal', dob: '1991-04-17' }] });
    expect(v.outcome).toBe('new-person');
  });

  it('refuses to start on a missing file, a wrong size, an open mode, a raw key or an op:// reference', async () => {
    for (const env of [
      { KYC_DEDUP_KEY_REF: 'file:///nonexistent/dedup.key' },
      { KYC_DEDUP_KEY_REF: `file://${keyFile(randomBytes(31))}` },
      { KYC_DEDUP_KEY_REF: `file://${keyFile(randomBytes(32), 0o640)}` },
      { KYC_DEDUP_KEY: 'c2VjcmV0', KYC_DEDUP_KEY_REF: `file://${keyFile(randomBytes(32))}` },
      { KYC_DEDUP_KEY_REF: 'op://vault/item/field' },
    ]) {
      await expect(dedupGateFromEnv(env, { pool: pool() })).rejects.toThrow(DedupKeyError);
    }
  });
});

describe('getDedupGate: the process-wide gate the /verify/complete path awaits', () => {
  it('rejects in production with no reference, so the gated case is not run', async () => {
    await expect(getDedupGate({ NODE_ENV: 'production', DATABASE_URL: 'postgres://unused/db' })).rejects.toThrow(
      /required in production/,
    );
  });
});
