/**
 * Dependency floor tripwire over the committed package-lock.json.
 *
 * `npm audit --audit-level=high --omit=dev` is a required CI step. ws 8.0.0 - 8.22.2
 * (GHSA-37g9-w4hg-h9qr, high: memory exhaustion via unbounded automatic pong replies) reaches
 * the server through ethers 6 and viem, which pin older ws 8.x. The `overrides` entry in
 * package.json lifts every copy; this test fails if a lock regeneration ever drops it.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(__dirname, '..');
const lock = JSON.parse(readFileSync(join(ROOT, 'package-lock.json'), 'utf8')) as {
  packages: Record<string, { version?: string }>;
};
const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as {
  overrides?: Record<string, string>;
};

function parse(v: string): [number, number, number] {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(v);
  if (!m) throw new Error(`unparsable version ${v}`);
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

function atLeast(v: string, floor: string): boolean {
  const a = parse(v);
  const b = parse(floor);
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] > b[i];
  }
  return true;
}

function copies(name: string): Array<[string, string]> {
  return Object.entries(lock.packages)
    .filter(([path]) => path === `node_modules/${name}` || path.endsWith(`/node_modules/${name}`))
    .map(([path, meta]) => [path, meta.version ?? '']);
}

describe('dependency floors (npm audit --audit-level=high)', () => {
  it('every ws 8.x copy in the lock is >= 8.23.0 (GHSA-37g9-w4hg-h9qr)', () => {
    const ws = copies('ws');
    expect(ws.length).toBeGreaterThan(0);
    for (const [path, version] of ws) {
      if (parse(version)[0] !== 8) continue;
      expect(atLeast(version, '8.23.0'), `${path}@${version}`).toBe(true);
    }
  });

  it('package.json keeps the ws override that produces that floor', () => {
    expect(pkg.overrides?.ws).toBe('>=8.23.0 <9.0.0');
  });
});
