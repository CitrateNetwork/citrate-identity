/**
 * #118: a Postgres connect that never answers must not hold a boot schema step forever (schema
 * steps are serialized, so one hung step would hold every later one). Service pools carry a
 * bounded connect timeout; the membership routes' boot then fails the attempt and retries.
 *
 * The "database" here is a local TCP listener that accepts and never answers.
 */
import { createServer, type Server, type Socket } from 'node:net';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type Provider from 'oidc-provider';

import { PG_CONNECT_TIMEOUT_MS, pgPoolOptions } from '../src/pg-schema.js';
import { membershipStoresHealth, mountMembershipKycStatusFromEnv } from '../src/sbt/kyc-status-routes.js';

let silent: Server;
const sockets: Socket[] = [];
let url = '';

beforeAll(async () => {
  silent = createServer((s) => {
    sockets.push(s); // accept, never answer
  });
  await new Promise<void>((r) => silent.listen(0, '127.0.0.1', () => r()));
  url = `postgres://u:p@127.0.0.1:${(silent.address() as AddressInfo).port}/db`;
});

afterAll(async () => {
  for (const s of sockets) s.destroy();
  await new Promise<void>((r) => silent.close(() => r()));
});

describe('#118: bounded Postgres connect', () => {
  it('service pools carry a connect timeout', () => {
    expect(PG_CONNECT_TIMEOUT_MS).toBeGreaterThan(0);
    expect(PG_CONNECT_TIMEOUT_MS).toBeLessThanOrEqual(30_000);
    expect(pgPoolOptions('postgres://x/y')).toEqual({ connectionString: 'postgres://x/y', connectionTimeoutMillis: PG_CONNECT_TIMEOUT_MS });
  });

  it('a database that never answers fails the membership boot attempt in bounded time, and it is retried', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const began = Date.now();
    await mountMembershipKycStatusFromEnv({ use: () => undefined } as unknown as Provider, { DATABASE_URL: url }, { retry: { baseMs: 60_000, maxMs: 60_000 } });
    expect(Date.now() - began).toBeLessThan(PG_CONNECT_TIMEOUT_MS + 5_000);
    expect(membershipStoresHealth()).toMatchObject({ ready: false, state: 'retrying', failures: 1 });
  });
});
