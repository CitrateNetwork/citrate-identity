/**
 * Tripwire: every relay credential reaches the identity container.
 *
 * The identity service in docker-compose.yml has an explicit `environment:`
 * map and no env_file, so a variable that is only in the droplet .env never
 * reaches the process. identity #59 added the Asana and HubSpot rows and their
 * template lines but not the passthrough, which would have left both rows at
 * 503 not_configured after an injection. This test fails when a provider row
 * or a template line has no matching passthrough.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { RELAY_PROVIDERS } from '../src/oauth-relay/providers.js';

const ROOT = join(__dirname, '..');
const compose = readFileSync(join(ROOT, 'docker-compose.yml'), 'utf8');
const template = readFileSync(join(ROOT, 'deploy/oauth-relay.env.tpl'), 'utf8');

function passedThrough(name: string): boolean {
  const line = new RegExp(`^\\s+${name}:\\s*\\$\\{${name}:-\\}\\s*$`, 'm');
  return line.test(compose);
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
