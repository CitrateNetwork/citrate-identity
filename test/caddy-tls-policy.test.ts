/**
 * L9-WP08 (federation crypto profile P-TLS): the compose ingress serves TLS 1.3 only with
 * the hybrid post-quantum group X25519MLKEM768 offered first, on every site it fronts.
 *
 * Static tripwire over the committed Caddyfile and docker-compose.yml:
 * - the `(pq_tls)` snippet sets `protocols tls1.3` and `curves x25519mlkem768 x25519`;
 * - every site block imports it (a new site without it would fall back to Caddy's defaults,
 *   which still accept TLS 1.2);
 * - the Caddy image is pinned by digest at 2.10 or newer (the first with x25519mlkem768).
 * The handshake itself is probed with OpenSSL 3.5+ (see the PR record and the comms
 * deploy/tests/tls_probe.sh).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = join(__dirname, '..');
const caddyfile = readFileSync(join(ROOT, 'Caddyfile'), 'utf8');
const compose = readFileSync(join(ROOT, 'docker-compose.yml'), 'utf8');

/** Comment-free lines, so a commented-out directive never counts. */
const lines = caddyfile
  .split('\n')
  .map((l) => l.replace(/#.*$/, '').trimEnd())
  .filter((l) => l.trim() !== '');

/** Top-level blocks: the header line and the body lines up to the matching `}`. */
function topLevelBlocks(): { header: string; body: string[] }[] {
  const out: { header: string; body: string[] }[] = [];
  let depth = 0;
  let cur: { header: string; body: string[] } | null = null;
  for (const l of lines) {
    const opens = (l.match(/\{/g) ?? []).length - (l.match(/\{\$[A-Z_]+\}/g) ?? []).length;
    const closes = (l.match(/\}/g) ?? []).length - (l.match(/\{\$[A-Z_]+\}/g) ?? []).length;
    if (depth === 0 && opens > 0) {
      cur = { header: l.replace(/\{\s*$/, '').trim(), body: [] };
    } else if (cur) {
      cur.body.push(l.trim());
    }
    depth += opens - closes;
    if (depth === 0 && cur) {
      out.push(cur);
      cur = null;
    }
  }
  return out;
}

const blocks = topLevelBlocks();
const snippet = blocks.find((b) => b.header === '(pq_tls)');
const sites = blocks.filter((b) => b.header !== '' && !b.header.startsWith('('));

describe('Caddy TLS policy (P-TLS)', () => {
  it('the pq_tls snippet is TLS 1.3 only with x25519mlkem768 first', () => {
    expect(snippet).toBeDefined();
    const body = snippet!.body;
    expect(body).toContain('protocols tls1.3');
    const curves = body.find((l) => l.startsWith('curves '));
    expect(curves?.split(/\s+/).slice(1)).toEqual(['x25519mlkem768', 'x25519']);
  });

  it('every site block imports pq_tls', () => {
    expect(sites.map((s) => s.header)).toEqual(['{$ISSUER_HOST}', 'connect.citrate.ai']);
    for (const s of sites) {
      expect(s.body, s.header).toContain('import pq_tls');
    }
  });

  it('no site overrides the snippet with its own tls block', () => {
    for (const s of sites) {
      expect(s.body.filter((l) => /^tls\b/.test(l)), s.header).toEqual([]);
    }
  });

  it('the compose Caddy image is pinned by digest at 2.10 or newer', () => {
    const m = compose.match(/^\s+image:\s*caddy:(\d+)\.(\d+)\.(\d+)-alpine@sha256:([0-9a-f]{64})\s*$/m);
    expect(m, 'caddy image pinned as caddy:<x.y.z>-alpine@sha256:<digest>').not.toBeNull();
    const [major, minor] = [Number(m![1]), Number(m![2])];
    expect(major > 2 || (major === 2 && minor >= 10)).toBe(true);
    expect(compose).not.toMatch(/image:\s*caddy:2-alpine\s*$/m);
  });
});
