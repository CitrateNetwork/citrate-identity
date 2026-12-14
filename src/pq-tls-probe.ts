/**
 * Read-only probe: does each endpoint complete a TLS 1.3 handshake when the client offers ONLY
 * the hybrid post-quantum group X25519MLKEM768 (the policy of pq-tls.ts)? Handshake only: no
 * HTTP request is sent, no credential or token is read or used, nothing is written.
 *
 * Run it where the service runs, before a deploy that carries pq-tls.ts and after any change
 * of region, RPC, bundler or KMS endpoint:
 *
 *   docker compose exec identity node dist/pq-tls-probe.js            # endpoints from the env
 *   node dist/pq-tls-probe.js host[:port] ...                         # explicit endpoints
 *
 * With no arguments it probes what the service calls through pq-tls.ts: sts.<region> and
 * kms.<region>.amazonaws.com (region from PQ_RECOVERY_KMS_REGION or AWS_REGION) and the host of
 * every https URL in {@link ENDPOINT_ENV}. It prints host, port, protocol and group only.
 * Exit 0: every endpoint negotiated X25519MLKEM768. 1: at least one refused. 2: usage.
 */
import { connect, type ConnectionOptions } from 'node:tls';
import { pathToFileURL } from 'node:url';

import { HYBRID_PQ_GROUP } from './pq-tls.js';

/** Environment variables that name an endpoint the service calls through pq-tls.ts. */
export const ENDPOINT_ENV = [
  'PQ_RECOVERY_KMS_ENDPOINT',
  'CITRATE_RPC_URL',
  'CITRATE_PQ_ACCOUNT_RPC_URL',
  'CITRATE_AA_RPC_URL',
  'PQ_RECOVERY_RPC_URL',
  'SBT_MINT_BUNDLER_URL',
  'SBT_MINT_SPONSOR_URL',
] as const;

export interface ProbeTarget {
  host: string;
  port: number;
}

export interface ProbeResult extends ProbeTarget {
  ok: boolean;
  group?: string;
  protocol?: string;
  error?: string;
}

/** One handshake offering only the hybrid group. */
export function probeHybridOnly(host: string, port = 443, timeoutMs = 8_000, tlsOptions: ConnectionOptions = {}): Promise<ProbeResult> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (r: Omit<ProbeResult, 'host' | 'port'>) => {
      if (done) return;
      done = true;
      resolve({ host, port, ...r });
    };
    const s = connect({ ...tlsOptions, host, port, servername: host, minVersion: 'TLSv1.3', ecdhCurve: HYBRID_PQ_GROUP }, () => {
      const group = (s.getEphemeralKeyInfo() as { name?: string } | null)?.name;
      const protocol = s.getProtocol() ?? undefined;
      s.end();
      finish({ ok: group === HYBRID_PQ_GROUP && protocol === 'TLSv1.3', ...(group ? { group } : {}), ...(protocol ? { protocol } : {}) });
    });
    s.setTimeout(timeoutMs, () => {
      s.destroy();
      finish({ ok: false, error: 'timeout' });
    });
    s.on('error', (e: NodeJS.ErrnoException) => finish({ ok: false, error: String(e.code ?? e.message).slice(0, 120) }));
  });
}

/** Endpoints named by the environment (host and port only; no other part of a value is kept). */
export function endpointsFromEnv(env: Record<string, string | undefined>): ProbeTarget[] {
  const out: ProbeTarget[] = [];
  const add = (host: string, port = 443) => {
    if (host && !out.some((e) => e.host === host && e.port === port)) out.push({ host, port });
  };
  // `||`: docker-compose passes an unset name as the empty string, which must not hide the fallback.
  const region = (env.PQ_RECOVERY_KMS_REGION || env.AWS_REGION || '').trim();
  if (/^[a-z]{2}(-[a-z]+)+-\d$/.test(region)) {
    add(`sts.${region}.amazonaws.com`);
    add(`kms.${region}.amazonaws.com`);
  }
  for (const k of ENDPOINT_ENV) {
    const raw = (env[k] ?? '').trim();
    if (!raw) continue;
    try {
      const u = new URL(raw);
      if (u.protocol === 'https:') add(u.hostname, u.port ? Number(u.port) : 443);
    } catch {
      /* a malformed URL is the service's own boot error, not the probe's */
    }
  }
  return out;
}

export function parseTarget(a: string): ProbeTarget | undefined {
  const m = /^([A-Za-z0-9.-]{1,253})(?::(\d{1,5}))?$/.exec(a);
  return m ? { host: m[1]!, port: m[2] ? Number(m[2]) : 443 } : undefined;
}

export async function runProbe(
  argv: string[],
  env: Record<string, string | undefined>,
  log: (line: string) => void,
  probe: (host: string, port: number) => Promise<ProbeResult> = probeHybridOnly,
): Promise<number> {
  const parsed = argv.length > 0 ? argv.map(parseTarget) : endpointsFromEnv(env);
  if (parsed.length === 0 || parsed.some((t) => !t)) {
    log('usage: node dist/pq-tls-probe.js [host[:port] ...]  (no arguments: endpoints from the environment)');
    return 2;
  }
  const targets = parsed as ProbeTarget[];
  let bad = 0;
  for (const t of targets) {
    const r = await probe(t.host, t.port);
    if (!r.ok) bad += 1;
    const detail = r.ok ? `${r.protocol} ${r.group}` : (r.error ?? `${r.protocol ?? '?'} ${r.group ?? '?'}`);
    log(`${r.ok ? 'PASS   ' : 'REFUSED'} ${t.host}:${t.port} ${detail}`);
  }
  log(`RESULT: ${bad === 0 ? 'PASS' : 'FAIL'} (${targets.length - bad} of ${targets.length} endpoints negotiate ${HYBRID_PQ_GROUP} when it is the only group offered)`);
  return bad === 0 ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  // eslint-disable-next-line no-console
  runProbe(process.argv.slice(2), process.env, (l) => console.log(l)).then((code) => process.exit(code));
}
