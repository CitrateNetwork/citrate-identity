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

  return async (input: FetchInput, init: FetchInit = {}): Promise<Response> => {
    const fromRequest = typeof input === 'object' && !(input instanceof URL) ? (input as Request) : undefined;
    const url = new URL(fromRequest ? fromRequest.url : String(input));
    if (url.protocol === 'http:') {
      if (!isLocalPlaintextHost(url.hostname)) {
        throw new PqTlsError(`plain http to ${url.hostname} is refused (https with ${HYBRID_PQ_GROUP} is required)`);
      }
      return (opts.plaintextFetch ?? fetch)(input, init);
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
      const req = httpsRequest(url, { method, headers, agent }, (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (c: Buffer) => {
          size += c.length;
          if (size > MAX_RESPONSE_BYTES) {
            req.destroy(new PqTlsError('response too large'));
            return;
          }
          chunks.push(c);
        });
        res.on('error', (e) => finish(() => reject(e)));
        res.on('end', () => {
          const status = res.statusCode ?? 0;
          const h = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (v === undefined) continue;
            for (const one of Array.isArray(v) ? v : [v]) h.append(k, one);
          }
          const nullBody = status === 204 || status === 205 || status === 304;
          finish(() => {
            try {
              resolve(new Response(nullBody ? null : Buffer.concat(chunks), { status, statusText: res.statusMessage ?? '', headers: h }));
            } catch {
              reject(new PqTlsError(`unusable HTTP status ${status} from ${url.hostname}`));
            }
          });
        });
      });
      const onAbort = () => req.destroy(signal?.reason instanceof Error ? signal.reason : new PqTlsError('aborted'));
      const finish = (fn: () => void) => {
        signal?.removeEventListener('abort', onAbort);
        fn();
      };
      signal?.addEventListener('abort', onAbort, { once: true });
      req.on('error', (e) =>
        finish(() =>
          reject(
            e instanceof PqTlsError || e === signal?.reason
              ? e
              : new PqTlsError(`request to ${url.hostname} failed (TLS 1.3 with ${HYBRID_PQ_GROUP} is required): ${String((e as NodeJS.ErrnoException).code ?? e.message).slice(0, 120)}`),
          ),
        ),
      );
      req.end(body);
    });
  };
}

/** The process-wide instance (one keep-alive pool). */
export const pqFetch: typeof fetch = createPqFetch();

/** viem `http` transport over {@link pqFetch}: the one transport factory for the chain RPC. */
export function pqHttp(rpcUrl: string, opts: { timeoutMs?: number; fetchFn?: typeof fetch } = {}): HttpTransport {
  return http(rpcUrl, { fetchFn: opts.fetchFn ?? pqFetch, ...(opts.timeoutMs ? { timeout: opts.timeoutMs } : {}) });
}
