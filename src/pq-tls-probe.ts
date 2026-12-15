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
 * With no arguments it checks what the service calls through pq-tls.ts: sts.<region> and
 * kms.<region>.amazonaws.com (region from PQ_RECOVERY_KMS_REGION or AWS_REGION) and every URL in
 * {@link ENDPOINT_ENV}. An https URL gets the handshake. A plain-http URL to a loopback,
 * link-local or private address is listed as PLAIN (the transport allows it). Any other value
 * (plain http to another host, another scheme, not a URL) is listed as REFUSED by setting name,
 * because the transport refuses it. It prints setting names, hosts, ports, protocol and group
 * only. Exit 0: every endpoint will be accepted by the transport. 1: at least one will be
 * refused. 2: usage, or nothing to check.
 */
import { connect, type ConnectionOptions } from 'node:tls';
import { pathToFileURL } from 'node:url';

import { HYBRID_PQ_GROUP, PQ_ENDPOINT_SETTINGS, checkPqEndpointUrl, isLocalPlaintextHost } from './pq-tls.js';

/** Environment variables that name an endpoint the service calls through pq-tls.ts. */
export const ENDPOINT_ENV = PQ_ENDPOINT_SETTINGS;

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

/** What the environment asks the transport to reach. */
export interface ProbePlan {
  /** https endpoints: each gets the handshake. */
  targets: ProbeTarget[];
  /** Plain-http endpoints on a local address: allowed by the transport, nothing to negotiate. */
  plain: { setting: string; host: string }[];
  /** Values the transport refuses whatever the far end offers. */
  refused: { setting: string; reason: string }[];
}

/** The plan for an environment (setting names, hosts and ports only; no other part of a value is kept). */
export function planFromEnv(env: Record<string, string | undefined>): ProbePlan {
  const plan: ProbePlan = { targets: [], plain: [], refused: [] };
  const add = (host: string, port = 443) => {
    if (host && !plan.targets.some((e) => e.host === host && e.port === port)) plan.targets.push({ host, port });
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
      checkPqEndpointUrl(raw, k);
    } catch (e) {
      // The message names the setting and, at most, the host: never a path, query or credential.
      plan.refused.push({ setting: k, reason: (e as Error).message });
      continue;
    }
    const u = new URL(raw);
    if (u.protocol === 'https:') add(u.hostname, u.port ? Number(u.port) : 443);
    else if (isLocalPlaintextHost(u.hostname)) plan.plain.push({ setting: k, host: u.hostname });
  }
  return plan;
}

/** The https endpoints of {@link planFromEnv}. */
export function endpointsFromEnv(env: Record<string, string | undefined>): ProbeTarget[] {
  return planFromEnv(env).targets;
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
  const usage = 'usage: node dist/pq-tls-probe.js [host[:port] ...]  (no arguments: endpoints from the environment)';
  let targets: ProbeTarget[];
  let plan: ProbePlan = { targets: [], plain: [], refused: [] };
  if (argv.length > 0) {
    const parsed = argv.map(parseTarget);
    if (parsed.some((t) => !t)) {
      log(usage);
      return 2;
    }
    targets = parsed as ProbeTarget[];
  } else {
    plan = planFromEnv(env);
    targets = plan.targets;
  }
  const total = targets.length + plan.plain.length + plan.refused.length;
  if (total === 0) {
    log(usage);
    return 2;
  }
  let bad = plan.refused.length;
  for (const t of targets) {
    const r = await probe(t.host, t.port);
    if (!r.ok) bad += 1;
    const detail = r.ok ? `${r.protocol} ${r.group}` : (r.error ?? `${r.protocol ?? '?'} ${r.group ?? '?'}`);
    log(`${r.ok ? 'PASS   ' : 'REFUSED'} ${t.host}:${t.port} ${detail}`);
  }
  for (const p of plan.plain) log(`PLAIN   ${p.setting} ${p.host} (plain http to a local address: allowed, nothing to negotiate)`);
  for (const r of plan.refused) log(`REFUSED ${r.reason}`);
  log(
    `RESULT: ${bad === 0 ? 'PASS' : 'FAIL'} (${total - bad} of ${total} endpoints will be accepted by the transport: ` +
      `${HYBRID_PQ_GROUP} negotiated when it is the only group offered, or plain http to a local address)`,
  );
  return bad === 0 ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  // eslint-disable-next-line no-console
  runProbe(process.argv.slice(2), process.env, (l) => console.log(l)).then((code) => process.exit(code));
}
