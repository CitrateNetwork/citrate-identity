/**
 * Recovery notifications (ADR_PQ_ACCOUNTS 13.2 step 3): every co-sign request is
 * announced to the account's contacts BEFORE anything is signed, and again when
 * signed. Delivery is email over the shared transport (email-send.ts, Resend).
 * The body names the account, the request id and the proposed config hash, and
 * how to cancel. It never carries keys, mu or signatures.
 */
import { sendEmail } from '../email-send.js';

export type RecoveryNoticeKind = 'requested' | 'signed' | 'opted_in' | 'opted_out' | 'lockout';

export interface RecoveryNotice {
  kind: RecoveryNoticeKind;
  account: string;
  at: number;
  requestId?: string;
  newConfigHash?: string;
}

export interface RecoveryNotifier {
  /** Sends `notice` to each address; resolves to the number delivered. Never throws. */
  notify(to: string[], notice: RecoveryNotice): Promise<number>;
}

const SUBJECTS: Record<RecoveryNoticeKind, string> = {
  requested: 'Citrate recovery requested for your account',
  signed: 'Citrate co-signed a recovery for your account',
  opted_in: 'Citrate recovery guardian enabled',
  opted_out: 'Citrate recovery guardian removal started',
  lockout: 'Repeated failed recovery attempts on your account',
};

function lines(n: RecoveryNotice): string[] {
  const when = new Date(n.at).toISOString();
  const out = [`Account: ${n.account}`, `Time: ${when}`];
  if (n.requestId) out.push(`Request: ${n.requestId}`);
  if (n.newConfigHash) out.push(`Proposed configuration hash: ${n.newConfigHash}`);
  switch (n.kind) {
    case 'requested':
      out.push(
        'Someone asked Citrate to co-sign a recovery of this account. Citrate is one of your guardians and can never recover the account alone: a second guardian must agree, and you have at least 14 days to cancel any recovery from your wallet.',
        'If this was not you, cancel the recovery from your wallet and contact support.',
      );
      break;
    case 'signed':
      out.push(
        'Citrate co-signed the recovery above. It takes effect only with a second guardian, and only after the account timelock (at least 14 days). If this was not you, cancel it from your wallet now.',
      );
      break;
    case 'opted_in':
      out.push('Citrate now holds one of your recovery guardians. Citrate can never recover your account alone.');
      break;
    case 'opted_out':
      out.push('Citrate will delete its guardian keys once your wallet has removed the Citrate guardian from the account.');
      break;
    case 'lockout':
      out.push('Recovery requests for this account were refused repeatedly and are temporarily blocked.');
      break;
  }
  return out;
}

const escapeHtml = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/** Email notifier over the shared transport. */
export const emailRecoveryNotifier: RecoveryNotifier = {
  async notify(to, notice) {
    const body = lines(notice);
    let delivered = 0;
    for (const addr of to) {
      const ok = await sendEmail({
        to: addr,
        subject: SUBJECTS[notice.kind],
        text: body.join('\n\n'),
        html: `<div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:560px;color:#0e1a13">${body
          .map((l) => `<p style="font-size:14px;line-height:1.6">${escapeHtml(l)}</p>`)
          .join('')}<p style="font-size:12px;color:#8a978d">Citrate Network</p></div>`,
      }).catch(() => false);
      if (ok) delivered += 1;
    }
    return delivered;
  },
};
