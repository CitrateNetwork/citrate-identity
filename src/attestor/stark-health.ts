/**
 * Health and operator alerts of the STARK attestor (`stark-routes.ts`). What an operator must
 * learn without reading code:
 *
 *  - `halted`: the attestor client stopped (frozen / diverged / root-reused / rejected). It stays
 *    stopped until the process restarts, by design; every POST answers 503 attestor_halted.
 *    Runbook: docs/STARK_ATTESTOR_RUNBOOK.md.
 *  - `blocked`: root posts cannot be sent and retried posts will keep failing until something
 *    outside identity changes. Today: `eth_call_from_contract_refused`, the Citrate node refuses
 *    an eth_call whose `from` is a contract (EIP-3607 applied to eth_call, RejectCallerWithCode;
 *    tracked as G-19, fixed in the node, never bypassed here). Commitments keep queueing.
 *  - `degraded`: a flush gave up for a transient reason (sponsor, bundler, RPC); the next tick
 *    retries. No alert until it repeats {@link DEGRADED_ALERT_AFTER} times in a row.
 *  - `ok`, or `disabled` (not configured / boot refused, with the boot reason).
 *
 * Alerts reuse the operator alerting of the auth lockouts (`auth/backoff.ts`): one JSON line
 * `[citrate-identity][attestor-alert]` in the operator log and a mail to ATTESTOR_ALERT_EMAIL
 * (falling back to AUTH_ALERT_EMAIL). One alert per state change, never per tick, and the
 * recovery to `ok` is alerted too. Never throws; never carries a commitment or a person.
 * `/health` shows the snapshot under `starkAttestor`.
 */
import { sendEmail } from '../email-send.js';

export type StarkAttestorState = 'ok' | 'degraded' | 'blocked' | 'halted' | 'disabled';

export interface StarkAttestorHealth {
  state: StarkAttestorState;
  /** Machine reason: the halt reason, the blocking cause code, or the boot refusal. */
  reason?: string;
  /** ISO time the current state began. */
  since: string;
  /** Pending work at the last tick (counts only). */
  pendingAdds?: number;
  pendingRevokes?: number;
  /** ISO time of the last root post that landed. */
  lastPostAt?: string;
}

export interface AttestorAlert {
  event: 'stark_attestor';
  state: StarkAttestorState;
  previous: StarkAttestorState;
  reason?: string;
  at: string;
}

/** Consecutive transient give-ups before `degraded` is alerted. */
export const DEGRADED_ALERT_AFTER = 3;

/** Default alert sink: operator log line + operator mail. Never throws. */
export async function defaultAttestorAlert(a: AttestorAlert, env: NodeJS.ProcessEnv = process.env): Promise<void> {
  // eslint-disable-next-line no-console
  console.error(`[citrate-identity][attestor-alert] ${JSON.stringify(a)}`);
  const ops = (env.ATTESTOR_ALERT_EMAIL ?? env.AUTH_ALERT_EMAIL ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const text = Object.entries(a)
    .map(([k, v]) => `${k}: ${v}`)
    .join('\n');
  for (const to of ops) {
    try {
      await sendEmail({
        to,
        subject: `[Citrate identity] STARK attestor ${a.state}${a.reason ? ` (${a.reason})` : ''}`,
        text: `${text}\n\nRunbook: docs/STARK_ATTESTOR_RUNBOOK.md`,
        html: `<pre>${text.replace(/[<>&]/g, '')}</pre><p>Runbook: docs/STARK_ATTESTOR_RUNBOOK.md</p>`,
      });
    } catch {
      /* an alert never blocks the attestor */
    }
  }
}

export class StarkAttestorMonitor {
  private h: StarkAttestorHealth;
  private transient = 0;
  private degradedAlerted = false;

  constructor(
    private readonly alert: (a: AttestorAlert) => Promise<void> = (a) => defaultAttestorAlert(a),
    private readonly now: () => number = Date.now,
  ) {
    this.h = { state: 'disabled', reason: 'not_configured', since: this.iso() };
  }

  snapshot(): StarkAttestorHealth {
    return { ...this.h };
  }

  /** For `/health`: the snapshot, or undefined when the STARK attestor is not configured at all. */
  health(): StarkAttestorHealth | undefined {
    return this.h.state === 'disabled' && this.h.reason === 'not_configured' ? undefined : this.snapshot();
  }

  /** Boot refused or not configured: no alert unless the operator had enabled it. */
  async disabled(reason: string, enabled: boolean): Promise<void> {
    await this.set('disabled', reason, enabled);
  }

  async ok(p?: { pendingAdds: number; pendingRevokes: number; posted?: boolean }): Promise<void> {
    this.transient = 0;
    const alertRecovery = this.h.state !== 'ok' && this.h.state !== 'disabled' && (this.h.state !== 'degraded' || this.degradedAlerted);
    await this.set('ok', undefined, alertRecovery);
    this.degradedAlerted = false;
    this.counts(p);
  }

  async halted(reason: string): Promise<void> {
    await this.set('halted', reason, true);
  }

  async blocked(code: string, p?: { pendingAdds: number; pendingRevokes: number }): Promise<void> {
    await this.set('blocked', code, true);
    this.counts(p);
  }

  async degraded(reason: string, p?: { pendingAdds: number; pendingRevokes: number }): Promise<void> {
    if (this.h.state === 'halted' || this.h.state === 'blocked') return;
    this.transient++;
    const alertNow = this.transient >= DEGRADED_ALERT_AFTER && !this.degradedAlerted;
    if (alertNow) this.degradedAlerted = true;
    await this.set('degraded', reason, alertNow);
    this.counts(p);
  }

  private counts(p?: { pendingAdds: number; pendingRevokes: number; posted?: boolean }): void {
    if (!p) return;
    this.h.pendingAdds = p.pendingAdds;
    this.h.pendingRevokes = p.pendingRevokes;
    if (p.posted) this.h.lastPostAt = this.iso();
  }

  private async set(state: StarkAttestorState, reason: string | undefined, alert: boolean): Promise<void> {
    const prev = this.h;
    const changed = prev.state !== state || prev.reason !== reason;
    if (changed) {
      this.h = { state, ...(reason ? { reason } : {}), since: this.iso(), ...(prev.lastPostAt ? { lastPostAt: prev.lastPostAt } : {}) };
    }
    if (alert && (changed || state === 'degraded')) {
      try {
        await this.alert({ event: 'stark_attestor', state, previous: prev.state, ...(reason ? { reason } : {}), at: this.iso() });
      } catch {
        /* never throws */
      }
    }
  }

  private iso(): string {
    return new Date(this.now()).toISOString();
  }
}

/** The process-wide monitor `/health` reads (one STARK attestor per identity process). */
export const starkAttestorMonitor = new StarkAttestorMonitor();
