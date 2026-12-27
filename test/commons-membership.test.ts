import type Provider from 'oidc-provider';
import { describe, expect, it, vi } from 'vitest';
import { mountCommonsMembershipRoute } from '../src/sbt/commons-routes.js';
import type { PaidVerdict } from '../src/sbt/paid-membership.js';

const sub = '11111111-1111-4111-8111-111111111111';
const address = '0x' + 'a1'.repeat(20);
const path = '/membership/commons';
type Options = Parameters<typeof mountCommonsMembershipRoute>[1];

function fixture() {
  let handler!: Parameters<Provider['use']>[0];
  const token = { accountId: sub, clientId: 'citrate-commons', isExpired: false };
  const provider = {
    use(fn: typeof handler) { handler = fn; },
    AccessToken: { find: async (key: string) => key === 'valid' ? token : null },
  } as unknown as Provider;
  const check = vi.fn(async (_sub: string): Promise<PaidVerdict> => 'paid');
  const stores: NonNullable<ReturnType<Options['deps']>> = {
    bindings: {
      get: vi.fn(async () => ({ account: address, chainId: 40204 })),
      getByAccount: vi.fn(async () => ({ sub })),
    },
    registry: { ownerOf: vi.fn(async () => null) },
    registrations: { getBySub: vi.fn(async () => ({ status: 'active' as const })) },
  };
  const opts: Options = {
    deps: () => stores,
    limiter: { hit: async () => true },
    paid: { check },
  };
  mountCommonsMembershipRoute(provider, opts);
  async function request({ url = path, method = 'GET', authorization = 'Bearer valid' } = {}) {
    const headers = new Map<string, string>();
    let body: unknown;
    const res = {
      statusCode: 0,
      setHeader: (key: string, value: string) => headers.set(key, value),
      end: (value: string) => { body = JSON.parse(value); },
    };
    const ctx = { path: url.split('?')[0], req: { url }, res, method, headers: { authorization } };
    const next = vi.fn(async () => {});
    await handler(ctx as unknown as Parameters<typeof handler>[0], next);
    if (!next.mock.calls.length) expect(headers.get('cache-control')).toBe('no-store');
    return { status: res.statusCode, body, next };
  }
  return { token, check, stores, opts, request };
}

describe('Commons membership projection', () => {
  it('returns exactly the requesting subject, payment result and verified Core address', async () => {
    const { request, check, stores } = fixture();
    const result = await request();
    expect(result.status).toBe(200);
    expect(result.body).toEqual({ sub, member: true, address });
    expect(check).toHaveBeenCalledWith(sub);
    expect(stores.bindings.get).toHaveBeenCalledWith(sub);
    expect(stores.registrations?.getBySub).toHaveBeenCalledWith(sub);
    stores.registry.ownerOf = async () => sub;
    expect((await request()).body).toEqual(result.body);
    expect(check).toHaveBeenCalledTimes(2);
  });
  it('requires a current Commons access token and rejects parameters before lookup', async () => {
    const { request, token, check } = fixture();
    expect((await request({ url: path + '?sub=other' })).status).toBe(400);
    expect((await request({ url: path + '/other' })).next).toHaveBeenCalledOnce();
    expect((await request({ method: 'POST' })).status).toBe(405);
    expect((await request({ authorization: '' })).status).toBe(401);
    expect((await request({ authorization: 'Bearer unknown' })).status).toBe(401);
    token.isExpired = true;
    expect((await request()).status).toBe(401);
    token.isExpired = false;
    token.clientId = 'citrate-core';
    expect((await request()).status).toBe(403);
    expect(check).not.toHaveBeenCalled();
  });
  it('limits access before looking up membership', async () => {
    const { request, check, opts } = fixture();
    opts.limiter.hit = async () => false;
    expect((await request()).status).toBe(429);
    expect(check).not.toHaveBeenCalled();
  });
  it('does not read or disclose an unpaid identity’s wallet', async () => {
    const { request, check, stores } = fixture();
    check.mockResolvedValue('not_paid');
    expect((await request()).body).toEqual({ sub, member: false, address: null });
    expect(stores.bindings.get).not.toHaveBeenCalled();
  });
  it('never discloses missing, malformed, conflicting or inactive accounts', async () => {
    const { request, stores, opts } = fixture();
    const denied = async () => expect((await request()).body).toEqual({ sub, member: true, address: null });
    stores.registry.ownerOf = async () => 'another';
    await denied();
    stores.registry.ownerOf = async () => null;
    stores.bindings.getByAccount = async () => ({ sub: 'another' });
    await denied();
    stores.bindings.getByAccount = async () => null;
    await denied();
    stores.bindings.getByAccount = async () => ({ sub });
    stores.registrations = { getBySub: async () => ({ status: 'revoked' }) };
    await denied();
    stores.registrations.getBySub = async () => null;
    await denied();
    stores.registrations.getBySub = async () => ({ status: 'active' });
    stores.bindings.get = async () => ({ account: address, chainId: 1 });
    await denied();
    for (const account of ['bad', '0x' + '0'.repeat(40)]) {
      stores.bindings.get = async () => ({ account, chainId: 40204 });
      await denied();
    }
    stores.bindings.get = async () => null;
    await denied();
    opts.deps = () => undefined;
    await denied();
  });
  it('fails closed without forwarding upstream errors', async () => {
    const { request, check, stores, opts } = fixture();
    const unavailable = async () => expect(await request()).toMatchObject({
      status: 503, body: { error: 'membership_unavailable' },
    });
    check.mockResolvedValueOnce('unavailable');
    await unavailable();
    stores.registry.ownerOf = async () => { throw new Error('internal detail'); };
    await unavailable();
    opts.paid = null;
    await unavailable();
  });
});
