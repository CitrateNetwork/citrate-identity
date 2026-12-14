// Outbound HTTPS with the hybrid post-quantum key exchange REQUIRED, for the treasury signer.
//
// The same policy as the identity service's src/pq-tls.ts (this service ships as its own image
// and cannot import it; test/pq-tls-endpoints.test.ts holds the two to the same behaviour):
//   - https: node:https, TLS 1.3 only, offering ONLY the X25519MLKEM768 group. An endpoint that
//     does not offer it fails the handshake; the call rejects, with no classical retry and no
//     setting that enables one.
//   - http: only to a loopback, link-local or private address. Any other host is refused before
//     a socket is opened.
//   - every call settles once, inside a whole-call deadline, whatever the far end does.
// Needs Node 24.7 or later (OpenSSL 3.5) for the group.
import { Agent as HttpsAgent, request as httpsRequest } from "node:https";
import { isIP } from "node:net";

export const HYBRID_PQ_GROUP = "X25519MLKEM768";
export const DEFAULT_DEADLINE_MS = 30_000;
const MAX_RESPONSE_BYTES = 32 * 1024 * 1024;

export class PqTlsError extends Error {
  constructor(message) {
    super(message);
    this.name = "PqTlsError";
  }
}

export function isLocalPlaintextHost(host) {
  const h = host.replace(/^\[|\]$/g, "").toLowerCase();
  if (h === "localhost" || h === "::1") return true;
  if (isIP(h) === 4) {
    const [a, b] = h.split(".").map(Number);
    return a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
  }
  if (isIP(h) === 6) return /^f[cd][0-9a-f]{2}:/.test(h) || /^fe[89ab][0-9a-f]:/.test(h);
  return false;
}

/** https, or plain http to a local address; throws PqTlsError naming `what` otherwise. */
export function checkPqEndpointUrl(url, what) {
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new PqTlsError(`${what} is not a URL`);
  }
  if (u.protocol === "https:") return url;
  if (u.protocol === "http:" && isLocalPlaintextHost(u.hostname)) return url;
  if (u.protocol === "http:") {
    throw new PqTlsError(`${what} is plain http to ${u.hostname}, which is not a loopback, link-local or private address: use https (the endpoint must offer ${HYBRID_PQ_GROUP})`);
  }
  throw new PqTlsError(`${what} must be an https URL (got ${u.protocol})`);
}

/** A fetch-compatible function under the policy above. Bodies: string only (JSON-RPC, GET). */
export function createPqFetch(opts = {}) {
  const agent = new HttpsAgent({ keepAlive: true, minVersion: "TLSv1.3", ecdhCurve: HYBRID_PQ_GROUP, ...(opts.ca ? { ca: opts.ca } : {}) });
  const deadlineMs = opts.deadlineMs ?? DEFAULT_DEADLINE_MS;
  return async (input, init = {}) => {
    const url = new URL(String(input));
    if (url.protocol === "http:") {
      if (!isLocalPlaintextHost(url.hostname)) throw new PqTlsError(`plain http to ${url.hostname} is refused (https with ${HYBRID_PQ_GROUP} is required)`);
      const bound = AbortSignal.timeout(deadlineMs);
      return fetch(input, { ...init, signal: init.signal ? AbortSignal.any([init.signal, bound]) : bound });
    }
    if (url.protocol !== "https:") throw new PqTlsError(`unsupported protocol ${url.protocol}`);
    if (init.body !== undefined && init.body !== null && typeof init.body !== "string") throw new PqTlsError("unsupported request body type (string only)");
    const method = (init.method ?? "GET").toUpperCase();
    const headers = {};
    new Headers(init.headers).forEach((v, k) => {
      headers[k] = v;
    });
    const body = typeof init.body === "string" ? Buffer.from(init.body, "utf8") : undefined;
    if (body) headers["content-length"] = String(body.length);
    const signal = init.signal ?? undefined;
    return new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(signal.reason instanceof Error ? signal.reason : new PqTlsError("aborted"));
        return;
      }
      let settled = false;
      const release = () => {
        if (settled) return false;
        settled = true;
        clearTimeout(deadline);
        signal?.removeEventListener("abort", onAbort);
        return true;
      };
      const done = (r) => {
        if (release()) resolve(r);
      };
      const fail = (e) => {
        if (!release()) return;
        reject(e);
        req.destroy();
      };
      const refused = (e) => new PqTlsError(`request to ${url.hostname} failed (TLS 1.3 with ${HYBRID_PQ_GROUP} is required): ${String(e.code ?? e.message).slice(0, 120)}`);
      const closed = () => new PqTlsError(`the connection to ${url.hostname} closed mid-response`);
      const req = httpsRequest(url, { method, headers, agent }, (res) => {
        const chunks = [];
        let size = 0;
        res.on("data", (c) => {
          size += c.length;
          if (size > MAX_RESPONSE_BYTES) {
            fail(new PqTlsError("response too large"));
            return;
          }
          chunks.push(c);
        });
        res.on("aborted", () => fail(closed()));
        res.on("error", (e) => fail(refused(e)));
        res.on("close", () => fail(closed()));
        res.on("end", () => {
          if (!res.complete) {
            fail(closed());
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
            done(new Response(nullBody ? null : Buffer.concat(chunks), { status, statusText: res.statusMessage ?? "", headers: h }));
          } catch {
            fail(new PqTlsError(`unusable HTTP status ${status} from ${url.hostname}`));
          }
        });
      });
      const onAbort = () => fail(signal?.reason instanceof Error ? signal.reason : new PqTlsError("aborted"));
      const deadline = setTimeout(() => fail(new PqTlsError(`request to ${url.hostname} timed out after ${deadlineMs} ms`)), deadlineMs);
      signal?.addEventListener("abort", onAbort, { once: true });
      req.on("error", (e) => fail(e instanceof PqTlsError ? e : refused(e)));
      req.end(body);
    });
  };
}

export const pqFetch = createPqFetch();

/**
 * The fetch for a base URL this service was configured with, chosen on the PARSED scheme (a URL
 * scheme is case-insensitive): https goes through the hybrid-required transport; http keeps the
 * platform fetch (the caller's own configuration check decides which http hosts are allowed).
 * Anything else, or a value that is not a URL, throws.
 */
export function fetchFor(url) {
  const protocol = new URL(String(url).trim()).protocol;
  if (protocol === "https:") return pqFetch;
  if (protocol === "http:") return globalThis.fetch;
  throw new PqTlsError(`unsupported URL scheme ${protocol}`);
}
