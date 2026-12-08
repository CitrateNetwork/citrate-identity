/**
 * TEST ONLY: serves oidc-provider style middleware (`provider.use(fn)`) on a real
 * node:http server, so a route module's HTTP behaviour (status codes, headers,
 * body parsing, CSRF and same-origin checks) runs unmodified. The "provider" here
 * carries only what the route modules read: `issuer`, `proxy`, `use`, `Session.get`.
 */
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

type Mw = (ctx: TestCtx, next: () => Promise<void>) => Promise<unknown>;
export interface TestCtx {
  method: string;
  path: string;
  query: Record<string, string>;
  req: IncomingMessage;
  res: ServerResponse;
}

export interface FakeSession {
  jti: string;
  accountId?: string;
}

export function fakeProvider(issuer: string, session: (req: IncomingMessage) => FakeSession | undefined) {
  const mws: Mw[] = [];
  return {
    issuer,
    proxy: false,
    use(fn: Mw) {
      mws.push(fn);
    },
    Session: {
      get: async (ctx: TestCtx) => {
        const s = session(ctx.req);
        if (!s) throw new Error('no session');
        return s;
      },
    },
    mws,
  };
}

export async function serve(provider: ReturnType<typeof fakeProvider>): Promise<{ url: string; close(): Promise<void> }> {
  const server = createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://x');
    const ctx: TestCtx = { method: req.method ?? 'GET', path: u.pathname, query: Object.fromEntries(u.searchParams), req, res };
    let i = 0;
    const next = async (): Promise<void> => {
      const mw = provider.mws[i++];
      if (!mw) {
        res.writeHead(404).end();
        return;
      }
      await mw(ctx, next);
    };
    next().catch(() => {
      if (!res.headersSent) res.writeHead(500).end();
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as AddressInfo;
  return { url: `http://127.0.0.1:${port}`, close: () => new Promise<void>((r) => server.close(() => r())) };
}
