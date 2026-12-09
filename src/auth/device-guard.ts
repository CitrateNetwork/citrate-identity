/**
 * AUTH-HARDEN (owner decision 2026-12-08 round 3 item 6): the RFC 8628 device flow's user
 * code (8 digits, typed by a person) is guessable only as fast as `/device` accepts
 * submissions, and nothing bounded that. This charges every POST to the user-code
 * verification route against a per-IP budget before panva sees it.
 *
 * Data source (Rule 7): the request's client IP (rate-limit.ts `clientIp`, rightmost
 * proxy-appended X-Forwarded-For entry) and the shared limiter (Redis in production).
 */
import type Provider from 'oidc-provider';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { clientIp, type RateLimiter } from './rate-limit.js';

/** panva's default `routes.code_verification`. */
export const DEVICE_VERIFICATION_PATH = '/device';
export const DEVICE_WINDOW_MS = 15 * 60 * 1000;
/** User-code submissions per IP per window (a person needs a handful). */
export const DEVICE_SUBMITS_PER_IP = 20;

type Ctx = { method: string; path: string; req: IncomingMessage; res: ServerResponse; respond?: boolean };

export function mountDeviceGuard(provider: Provider, limiter: RateLimiter): void {
  provider.use(async (ctx: Ctx, next: () => Promise<void>) => {
    if (ctx.method !== 'POST' || ctx.path !== DEVICE_VERIFICATION_PATH) return next();
    const ip = clientIp(ctx.req, provider.proxy === true);
    if (!(await limiter.hit(`device:ip:${ip}`, DEVICE_SUBMITS_PER_IP, DEVICE_WINDOW_MS))) {
      ctx.respond = false;
      ctx.res.writeHead(429, {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        'retry-after': String(Math.ceil(DEVICE_WINDOW_MS / 1000)),
      });
      ctx.res.end(JSON.stringify({ error: 'too_many_requests', reason: 'too many device code attempts' }));
      return;
    }
    return next();
  });
}
