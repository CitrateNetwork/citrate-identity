/**
 * Deliver a signed KYC decision (engine or admin adjudication) to this service's own
 * `POST /kyc/webhook`, the one path that writes the KYC claim and the baseline entitlement.
 *
 * Why loopback (lane TIER-064, owner report 2026-12-20): both senders used to POST to
 * `${ISSUER_URL}/kyc/webhook`, the PUBLIC name. On the production host the container cannot reach
 * its own public address (the host firewall drops container -> host traffic, so the connect times
 * out), and the senders swallowed the failure. Every decision was recorded on the case and never
 * reached the claim store: the member stayed "not verified" in /userinfo, /account and the app, and
 * no baseline entitlement was granted. The webhook is served by this same process, so the
 * decision now goes to the loopback listener (`http://127.0.0.1:${PORT}/kyc/webhook`), which needs
 * no DNS, TLS, proxy or firewall rule. `KYC_DECISION_DELIVERY_URL` overrides it (a full URL to a
 * `/kyc/webhook`) for a split deployment.
 *
 * A failed delivery is logged (case id and the HTTP status or error code only, never the body) and
 * reported to the caller, so it can no longer look like success.
 */

export type DeliveryEnv = { KYC_DECISION_DELIVERY_URL?: string; PORT?: string };

/** Where the signed decision is sent. Throws on a malformed override (a config error). */
export function kycDecisionDeliveryUrl(env: DeliveryEnv = process.env): string {
  const explicit = (env.KYC_DECISION_DELIVERY_URL ?? '').trim();
  if (explicit) {
    let u: URL;
    try {
      u = new URL(explicit);
    } catch {
      throw new Error('KYC_DECISION_DELIVERY_URL is not a URL');
    }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('KYC_DECISION_DELIVERY_URL must use http or https');
    if (u.pathname.replace(/\/+$/, '') !== '/kyc/webhook') throw new Error('KYC_DECISION_DELIVERY_URL must name the /kyc/webhook path');
    return u.toString().replace(/\/+$/, '');
  }
  const port = Number((env.PORT ?? '').trim() || 3000);
  if (!Number.isInteger(port) || port <= 0 || port > 65535) throw new Error('PORT is not a valid port');
  return `http://127.0.0.1:${port}/kyc/webhook`;
}

export type DeliveryResult = { ok: true } | { ok: false; reason: string };

export interface SignedDecision {
  body: Buffer;
  headers: Record<string, string>;
}

/** Read the case id from a signed decision body for logging; never throws. */
function caseIdOf(body: Buffer): string {
  try {
    const v = (JSON.parse(body.toString('utf8')) as { caseId?: unknown }).caseId;
    return typeof v === 'string' ? v : 'unknown-case';
  } catch {
    return 'unknown-case';
  }
}

/** POST the signed decision to the webhook. Never throws. */
export async function deliverKycDecision(
  signed: SignedDecision,
  opts: { env?: DeliveryEnv; fetchImpl?: typeof fetch; timeoutMs?: number } = {},
): Promise<DeliveryResult> {
  const caseId = caseIdOf(signed.body);
  let reason: string;
  try {
    const url = kycDecisionDeliveryUrl(opts.env ?? process.env);
    const r = await (opts.fetchImpl ?? fetch)(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...signed.headers },
      body: signed.body,
      signal: AbortSignal.timeout(opts.timeoutMs ?? 15_000),
    });
    if (r.ok) return { ok: true };
    reason = `http_${r.status}`;
  } catch (e) {
    const err = e as { cause?: { code?: unknown }; name?: unknown; message?: unknown };
    reason = typeof err.cause?.code === 'string' ? err.cause.code : typeof err.name === 'string' ? err.name : 'error';
  }
  // eslint-disable-next-line no-console
  console.warn(`[kyc] decision delivery FAILED for ${caseId} (${reason}); the claim was not written`);
  return { ok: false, reason };
}
