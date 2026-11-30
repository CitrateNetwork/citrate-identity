import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { RELAY_PROVIDERS } from '../src/oauth-relay/providers.js';

const doc = readFileSync(join(__dirname, '../docs/OAUTH_RELAY.md'), 'utf8');
const remoteScript = doc.match(/ssh <deploy-host> '\n([\s\S]*?)\n[ \t]*'\n[ \t]*```/)?.[1];
if (!remoteScript) throw new Error('Relay checklist SSH block missing');

const prefixes = [...RELAY_PROVIDERS.values()].map((provider) => provider.envPrefix);
prefixes.push('LINKEDIN');
const assignments = prefixes.flatMap((prefix) =>
  ['ID', 'SECRET'].map((suffix) => `${prefix}_CLIENT_${suffix}=fixture_${prefix}_${suffix}`),
);
const marker = '__RELAY_INJECT_COMPLETE__';
const preserved = 'CITRATE_AA_GITHUB_CLIENT_ID=fixture_login\nUNRELATED=keep_me\n';
const original = `${preserved}export ASANA_CLIENT_ID =old\n  HUBSPOT_CLIENT_SECRET =old\n`;

function exercise(input: string[], verify: (dir: string, status: number | null) => void): void {
  const dir = mkdtempSync(join(tmpdir(), 'relay-checklist-'));
  try {
    writeFileSync(join(dir, '.env'), original, { mode: 0o600 });
    const script = remoteScript!.replace('cd <deploy-dir>', 'cd "$1"');
    const result = spawnSync('sh', ['-c', script, 'checklist', dir], {
      input: [...input, ''].join('\n'),
      encoding: 'utf8',
      timeout: 5_000,
    });
    if (result.error) throw result.error;
    expect(result.stdout + result.stderr).not.toContain('fixture_');
    verify(dir, result.status);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe('relay deployment checklist', () => {
  it('tracks the relay and LinkedIn credential prefixes', () => {
    const documented = remoteScript.match(/prefixes="([^"]+)"/)?.[1].split(' ');
    expect(documented?.sort()).toEqual([...prefixes].sort());
  });

  it.each([
    ['no completion marker', assignments],
    ['empty input', []],
    ['truncated input', [...assignments.slice(1), marker]],
    ['duplicate assignment', [...assignments, assignments[0]!, marker]],
    ['blank value', ['GITHUB_CLIENT_ID=  ', ...assignments.filter((line) => !line.startsWith('GITHUB_CLIENT_ID=')), marker]],
    ['unresolved reference', [...assignments.map((line) => line.startsWith('GITHUB_CLIENT_ID=') ? 'GITHUB_CLIENT_ID={{ op://fixture }}' : line), marker]],
    ['unknown key', [...assignments, 'GOOGLE_CLIENT_ID=fixture_extra', marker]],
    ['trailing input', [...assignments, marker, '# trailing']],
  ] as const)('rejects %s without changing the environment', (_label, input) => {
    exercise([...input], (dir, status) => {
      expect(status).toBe(1);
      expect(readdirSync(dir)).toEqual(['.env']);
      expect(readFileSync(join(dir, '.env'), 'utf8')).toBe(original);
    });
  });

  it('replaces old relay entries and keeps a protected, byte-identical backup', () => {
    exercise(['# template comment', ...assignments, marker], (dir, status) => {
      expect(status).toBe(0);
      const files = readdirSync(dir);
      const backup = files.find((file) => file.startsWith('.env.relay-backup.'));
      expect(backup).toBeDefined();
      expect(files.sort()).toEqual(['.env', backup!]);
      for (const file of files) expect(statSync(join(dir, file)).mode & 0o777).toBe(0o600);
      expect(readFileSync(join(dir, '.env'), 'utf8')).toBe(assignments.join('\n') + '\n' + preserved);
      expect(readFileSync(join(dir, backup!), 'utf8')).toBe(original);
    });
  });
});
