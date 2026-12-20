/**
 * Outbound HTTPS with the hybrid post-quantum key exchange REQUIRED.
 *
 * `pqFetch` is a fetch-compatible function for the server's own outbound calls to endpoints
 * that must not fall back to a classical key exchange: the Citrate chain RPC, the bundler and
 * sponsor JSON-RPC, and AWS STS / KMS for the recovery guardian keys.
 *
 *   - https: node:https with TLS 1.3 only, offering ONLY the X25519MLKEM768 group. A server
 *     that does not offer it fails the handshake and the call rejects with PqTlsError (fail
 *     closed: there is no classical retry and no setting that enables one).
 *   - http: only to a loopback, link-local or private address (a local devnet node, the AWS
 *     instance and container metadata endpoints, which are link-local by design). Plain http
 *     to any other host is refused before a socket is opened.
 *
 * Needs Node 24.7 or later (OpenSSL 3.5) for the group; package.json `engines` already
 * requires it. pq-tls-probe.ts checks an endpoint with a handshake only.
 */
import { Agent as HttpsAgent, request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import { http, type HttpTransport } from 'viem';

export const HYBRID_PQ_GROUP = 'X25519MLKEM768';

/** Upper bound on one response body (an eth_getLogs page is the largest we expect). */
const MAX_RESPONSE_BYTES = 32 * 1024 * 1024;

export class PqTlsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PqTlsError';
  }
}

/** Loopback, link-local or private (RFC 1918, IPv6 unique-local) address, or `localhost`. */
export function isLocalPlaintextHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase();
  if (h === 'localhost' || h === '::1') return true;
  if (isIP(h) === 4) {
    const [a, b] = h.split('.').map(Number) as [number, number];
    return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
  }
  if (isIP(h) === 6) return /^f[cd][0-9a-f]{2}:/.test(h) || /^fe[89ab][0-9a-f]:/.test(h);
  return false;
}

export interface PqFetchOptions {
  /** Extra CA (PEM) for a test or devnet TLS endpoint. */
  ca?: string;
  /** Plain-http sender for local addresses; default: the global fetch. */
  plaintextFetch?: typeof fetch;
  /**
   * Whole-call bound applied to every call, with or without a caller signal (default
   * {@link DEFAULT_DEADLINE_MS}). A caller's own, shorter signal still ends the call first.
   */
  deadlineMs?: number;
}

/**
 * The settings that name an endpoint this service reaches through this transport: the chain RPC
 * (four names), the bundler and sponsor JSON-RPC, and a KMS endpoint override.
 */
export const PQ_ENDPOINT_SETTINGS = [
  'PQ_RECOVERY_KMS_ENDPOINT',
  'CITRATE_RPC_URL',
  'CITRATE_PQ_ACCOUNT_RPC_URL',
  'CITRATE_AA_RPC_URL',
  'PQ_RECOVERY_RPC_URL',
  'SBT_MINT_BUNDLER_URL',
  'SBT_MINT_SPONSOR_URL',
  'CORE_MEMBERSHIP_PAID_STATUS_URL',
] as const;

/** Default whole-call bound of {@link pqFetch}: no call can stay pending for ever. */
export const DEFAULT_DEADLINE_MS = 30_000;

/**
 * The scheme rule of the transport, as a check a service can run at start-up: https, or plain
 * http to a loopback, link-local or private address. Returns the URL; throws PqTlsError naming
 * the setting otherwise, so a value the transport would refuse at the first call is refused at
 * boot instead.
 */
export function checkPqEndpointUrl(url: string, what: string): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new PqTlsError(`${what} is not a URL`);
  }
  if (u.protocol === 'https:') return url;
  if (u.protocol === 'http:' && isLocalPlaintextHost(u.hostname)) return url;
  if (u.protocol === 'http:') {
    throw new PqTlsError(
      `${what} is plain http to ${u.hostname}, which is not a loopback, link-local or private address: use https (the endpoint must offer ${HYBRID_PQ_GROUP})`,
    );
  }
  throw new PqTlsError(`${what} must be an https URL (got ${u.protocol})`);
}

/**
 * Start-up check: every set {@link PQ_ENDPOINT_SETTINGS} value passes {@link checkPqEndpointUrl}.
 * Throws one PqTlsError that names each setting the transport would refuse, so the service does
 * not boot with an endpoint it can never reach.
 */
export function assertPqEndpointSettings(env: Record<string, string | undefined>): void {
  const problems: string[] = [];
  for (const name of PQ_ENDPOINT_SETTINGS) {
    const raw = (env[name] ?? '').trim();
    if (!raw) continue;
    try {
      checkPqEndpointUrl(raw, name);
    } catch (e) {
      problems.push((e as Error).message);
    }
  }
  if (problems.length > 0) throw new PqTlsError(`refusing to start: ${problems.join('; ')}`);
}

type FetchInput = Parameters<typeof fetch>[0];
type FetchInit = NonNullable<Parameters<typeof fetch>[1]>;

async function bodyBytes(body: FetchInit['body']): Promise<Buffer | undefined> {
  if (body === undefined || body === null) return undefined;
  if (typeof body === 'string') return Buffer.from(body, 'utf8');
  if (body instanceof URLSearchParams) return Buffer.from(body.toString(), 'utf8');
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  throw new PqTlsError('unsupported request body type (string, bytes or URLSearchParams only)');
}

/** A fetch-compatible function under the policy in the file header. */
export function createPqFetch(opts: PqFetchOptions = {}): typeof fetch {
  const agent = new HttpsAgent({
    keepAlive: true,
    minVersion: 'TLSv1.3',
    ecdhCurve: HYBRID_PQ_GROUP,
    ...(opts.ca ? { ca: opts.ca } : {}),
  });
  const deadlineMs = opts.deadlineMs ?? DEFAULT_DEADLINE_MS;

  return async (input: FetchInput, init: FetchInit = {}): Promise<Response> => {
    const fromRequest = typeof input === 'object' && !(input instanceof URL) ? (input as Request) : undefined;
    const url = new URL(fromRequest ? fromRequest.url : String(input));
    if (url.protocol === 'http:') {
      if (!isLocalPlaintextHost(url.hostname)) {
        throw new PqTlsError(`plain http to ${url.hostname} is refused (https with ${HYBRID_PQ_GROUP} is required)`);
      }
      const bound = AbortSignal.timeout(deadlineMs);
      const callerSignal = init.signal ?? fromRequest?.signal ?? undefined;
      return (opts.plaintextFetch ?? fetch)(input, { ...init, signal: callerSignal ? AbortSignal.any([callerSignal, bound]) : bound });
    }
    if (url.protocol !== 'https:') throw new PqTlsError(`unsupported protocol ${url.protocol}`);

    const method = (init.method ?? fromRequest?.method ?? 'GET').toUpperCase();
    const headers: Record<string, string> = {};
    new Headers(init.headers ?? fromRequest?.headers).forEach((v, k) => {
      headers[k] = v;
    });
    const body =
      init.body !== undefined && init.body !== null
        ? await bodyBytes(init.body)
        : fromRequest && method !== 'GET' && method !== 'HEAD'
          ? Buffer.from(await fromRequest.arrayBuffer())
          : undefined;
    if (body) headers['content-length'] = String(body.length);
    const signal = init.signal ?? fromRequest?.signal ?? undefined;

    return new Promise<Response>((resolve, reject) => {
      if (signal?.aborted) {
        reject(signal.reason instanceof Error ? signal.reason : new PqTlsError('aborted'));
        return;
      }
      // Every way out goes through `done` or `fail`: each settles the promise itself, once,
      // and releases the timer, the abort listener and the socket.
      let settled = false;
      const release = (): boolean => {
        if (settled) return false;
        settled = true;
        clearTimeout(deadline);
        signal?.removeEventListener('abort', onAbort);
        return true;
      };
      const done = (r: Response): void => {
        if (release()) resolve(r);
      };
      const fail = (e: unknown): void => {
        if (!release()) return;
        reject(e);
        req.destroy();
      };
      const refused = (e: Error): PqTlsError =>
        new PqTlsError(
          `request to ${url.hostname} failed (TLS 1.3 with ${HYBRID_PQ_GROUP} is required): ${String((e as NodeJS.ErrnoException).code ?? e.message).slice(0, 120)}`,
        );
      const req = httpsRequest(url, { method, headers, agent }, (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (c: Buffer) => {
          size += c.length;
          if (size > MAX_RESPONSE_BYTES) {
            fail(new PqTlsError('response too large'));
            return;
          }
          chunks.push(c);
        });
        res.on('aborted', () => fail(new PqTlsError(`the connection to ${url.hostname} closed mid-response`)));
        res.on('error', (e) => fail(refused(e)));
        res.on('close', () => fail(new PqTlsError(`the connection to ${url.hostname} closed mid-response`)));
        res.on('end', () => {
          if (!res.complete) {
            fail(new PqTlsError(`the connection to ${url.hostname} closed mid-response`));
            return;
          }
          const status = res.statusCode ?? 0;
          const h = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (v === undefined) continue;
            for (const one of Array.isArray(v) ? v : [v]) h.append(k, one);
          }
          const nullBody = status === 204 || status === 205 || status === 304;
          try {
            done(new Response(nullBody ? null : Buffer.concat(chunks), { status, statusText: res.statusMessage ?? '', headers: h }));
          } catch {
            fail(new PqTlsError(`unusable HTTP status ${status} from ${url.hostname}`));
          }
        });
      });
      const onAbort = () => fail(signal?.reason instanceof Error ? signal.reason : new PqTlsError('aborted'));
      const deadline = setTimeout(() => fail(new PqTlsError(`request to ${url.hostname} timed out after ${deadlineMs} ms`)), deadlineMs);
      signal?.addEventListener('abort', onAbort, { once: true });
      req.on('error', (e) => fail(e instanceof PqTlsError ? e : refused(e)));
      req.end(body);
    });
  };
}

/** The process-wide instance (one keep-alive pool). */
export const pqFetch: typeof fetch = createPqFetch();

/**
 * The whole-call bound for a chain client: never shorter than the timeout its caller asked for
 * (the attestor's boot client asks for 60 s), and never shorter than the default bound.
 */
export function pqHttpDeadlineMs(timeoutMs?: number, baseMs: number = DEFAULT_DEADLINE_MS): number {
  return typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > baseMs ? timeoutMs : baseMs;
}

/**
 * viem `http` transport over the hybrid-required fetch: the one transport factory for the chain
 * RPC. A URL the transport would refuse (plain http to a non-local host) throws here, when the
 * client is built, not at the first call. `timeoutMs` is the caller's own timeout (viem ends the
 * call there); the transport's whole-call bound is at least as long ({@link pqHttpDeadlineMs}).
 * `ca` is an extra CA for a devnet or test endpoint; `baseDeadlineMs` replaces the default bound
 * (tests).
 */
export function pqHttp(
  rpcUrl: string,
  opts: { timeoutMs?: number; fetchFn?: typeof fetch; ca?: string; baseDeadlineMs?: number } = {},
): HttpTransport {
  checkPqEndpointUrl(rpcUrl, 'the chain RPC URL');
  const deadlineMs = pqHttpDeadlineMs(opts.timeoutMs, opts.baseDeadlineMs);
  const plain = opts.ca === undefined && deadlineMs === DEFAULT_DEADLINE_MS;
  const fetchFn = opts.fetchFn ?? (plain ? pqFetch : createPqFetch({ deadlineMs, ...(opts.ca ? { ca: opts.ca } : {}) }));
  return http(rpcUrl, { fetchFn, ...(opts.timeoutMs ? { timeout: opts.timeoutMs } : {}) });
}
