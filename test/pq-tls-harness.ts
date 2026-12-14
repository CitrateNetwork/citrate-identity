/**
 * Real local TLS 1.3 JSON endpoints for the outbound-transport tests: one that offers only the
 * hybrid X25519MLKEM768 group and one that offers only X25519 (classical). The certificate is a
 * throwaway, generated per run and added to this process's default CA set (never committed).
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { createServer as createHttpsServer, type ServerOptions } from 'node:https';
import { type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import tls from 'node:tls';

export interface TlsEndpoint {
  url: string;
  /** HTTP requests that reached the handler. */
  requests(): number;
  /** Request bodies received. */
  bodies(): string[];
  close(): Promise<void>;
}

export function makeTestCert(): { cert: string; key: string } {
  const dir = mkdtempSync(join(tmpdir(), 'idp-pqtls-'));
  execFileSync(
    'openssl',
    [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
      '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
      '-keyout', join(dir, 'k.pem'), '-out', join(dir, 'c.pem'),
    ],
    { stdio: 'ignore' },
  );
  return { cert: readFileSync(join(dir, 'c.pem'), 'utf8'), key: readFileSync(join(dir, 'k.pem'), 'utf8') };
}

/** Trust `cert` for every TLS client in this process (default CA set plus the test CA). */
export function trustForProcess(cert: string): void {
  tls.setDefaultCACertificates([...tls.getCACertificates('default'), cert]);
}

export function startTlsEndpoint(
  pem: { cert: string; key: string },
  tlsOpts: Pick<ServerOptions, 'ecdhCurve' | 'minVersion' | 'maxVersion'>,
  /** Returns the reply, or null to accept the request and never answer. */
  respond: (body: string, path: string) => { status?: number; json: unknown } | null = (b) => ({
    json: { jsonrpc: '2.0', id: (JSON.parse(b || '{"id":1}') as { id: number }).id, result: '0x9d0c' },
  }),
): Promise<TlsEndpoint> {
  let n = 0;
  const got: string[] = [];
  const srv = createHttpsServer({ cert: pem.cert, key: pem.key, ...tlsOpts }, (req, res) => {
    let b = '';
    req.on('data', (c) => (b += c));
    req.on('end', () => {
      n += 1;
      got.push(b);
      const out = respond(b, req.url ?? '/');
      if (out === null) return;
      res.writeHead(out.status ?? 200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(out.json));
    });
  });
  return new Promise((resolve) =>
    srv.listen(0, '127.0.0.1', () =>
      resolve({
        url: `https://localhost:${(srv.address() as AddressInfo).port}`,
        requests: () => n,
        bodies: () => got,
        close: () =>
          new Promise<void>((r) => {
            srv.closeAllConnections?.();
            srv.close(() => r());
          }),
      }),
    ),
  );
}

/** The key-exchange group a client with Node's default group list negotiates with `url`. */
export function negotiatedGroup(url: string, ca: string): Promise<string> {
  const u = new URL(url);
  return new Promise((resolve, reject) => {
    const s = tls.connect({ host: u.hostname, port: Number(u.port), servername: u.hostname, ca, minVersion: 'TLSv1.3' }, () => {
      const name = (s.getEphemeralKeyInfo() as { name?: string }).name ?? '';
      s.end();
      resolve(name);
    });
    s.on('error', reject);
  });
}
