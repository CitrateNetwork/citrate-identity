/**
 * VERI admin/compliance dashboard (VERI-S4 UI) — a branded, server-rendered page at
 * GET /admin/kyc that lists KYC cases and lets an admin approve/reject a review with
 * one click. Same origin as the API, so the browser's OIDC session cookie authorizes
 * every fetch; the route + this page are both gated by KYC_ADMIN_SUBS.
 *
 * On-brand: self-hosted Space Grotesk / Geist / Geist Mono, warm-paper canvas,
 * evergreen header, citric-green accent — matching /verify and the SIWE login.
 */

/**
 * @param opts.reviewerReading whether the server accepts a reviewer-entered document reading
 *   (KYC_REVIEWER_READING=on, never in production). Only then does the console ask for one.
 * @param opts.superAdmin whether the signed-in admin is in KYC_SUPER_ADMIN_SUBS. Only then does a
 *   waiting case offer "Move verification here" (KYC-MOVE-065). The server checks it again.
 * @param csrfToken session-bound token (PBA-L3a-001). Embedded in a meta tag and
 *   sent as `x-csrf-token` on every state-changing fetch; base64url, so safe in
 *   an attribute without escaping.
 */
export function renderAdminKycUI(csrfToken: string, opts: { reviewerReading?: boolean; superAdmin?: boolean } = {}): string {
  if (!/^[A-Za-z0-9_-]*$/.test(csrfToken)) throw new Error('renderAdminKycUI: csrf token must be base64url');
  return `<!doctype html>
<html lang="en" data-theme="light"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#0f2a1a">
<meta name="csrf-token" content="${csrfToken}">
<title>KYC compliance — Citrate</title>
<style>
@font-face { font-family:'Geist'; src:url('/fonts/Geist-Regular.woff2') format('woff2'); font-weight:400; font-display:swap; }
@font-face { font-family:'Geist'; src:url('/fonts/Geist-Medium.woff2') format('woff2'); font-weight:500; font-display:swap; }
@font-face { font-family:'Geist'; src:url('/fonts/Geist-SemiBold.woff2') format('woff2'); font-weight:600; font-display:swap; }
@font-face { font-family:'Geist Mono'; src:url('/fonts/GeistMono-Regular.woff2') format('woff2'); font-weight:400; font-display:swap; }
@font-face { font-family:'Geist Mono'; src:url('/fonts/GeistMono-Medium.woff2') format('woff2'); font-weight:500; font-display:swap; }
@font-face { font-family:'Space Grotesk'; src:url('/fonts/SpaceGrotesk.ttf') format('truetype'); font-weight:100 900; font-display:swap; }
:root {
  --font-display:'Space Grotesk',system-ui,sans-serif; --font-sans:'Geist',system-ui,sans-serif; --font-mono:'Geist Mono',ui-monospace,monospace;
  --canvas:#f1eee6; --surface:#faf8f3; --surface-2:#ffffff; --surface-sunk:#ecebe4; --border:#dbdcd5; --border-strong:#c3c4be;
  --text-1:#0e0f0c; --text-2:#555851; --text-3:#8a8c84; --accent:#8ecc09; --accent-fg:#112005; --accent-tint:#e8f3c6;
  --success:#4f8a05; --success-bg:#ecf5d4; --danger:#a72414; --danger-bg:#f6e1de; --amber:#8a6b05; --amber-bg:#fbf0cc;
  --header-bg:#0f2a1a; --header-fg:#f1eee6; --header-fg-2:#9db8a6; --r-1:6px; --r-2:9px; --tr:0.14em;
}
* { box-sizing:border-box; } html,body { margin:0; padding:0; }
body { background:var(--canvas); color:var(--text-1); font-family:var(--font-sans); font-size:15px; line-height:1.5; -webkit-font-smoothing:antialiased; }
.brand { display:flex; align-items:center; gap:.6rem; background:var(--header-bg); color:var(--header-fg); padding:.85rem 1.5rem; }
.brand .mark { width:22px; height:22px; border-radius:5px; background:var(--accent); box-shadow:0 0 0 3px rgba(142,204,9,.18); }
.brand .word { font-family:var(--font-display); font-weight:600; letter-spacing:-.01em; font-size:15px; }
.brand .tag { font-family:var(--font-mono); font-size:10px; letter-spacing:var(--tr); text-transform:uppercase; color:var(--header-fg-2); margin-left:auto; }
.wrap { max-width:72rem; margin:0 auto; padding:1.5rem; }
h1 { font-family:var(--font-display); font-weight:500; font-size:26px; letter-spacing:-.015em; margin:.5rem 0 .25rem; }
.sub { color:var(--text-2); font-size:14px; margin:0 0 1.25rem; }
.tabs { display:flex; gap:.4rem; margin-bottom:1rem; }
.tabs button { font-family:var(--font-mono); font-size:11px; letter-spacing:.06em; text-transform:uppercase; height:32px; padding:0 12px; border-radius:var(--r-1); border:1px solid var(--border); background:var(--surface-2); color:var(--text-2); cursor:pointer; }
.tabs button.on { background:var(--accent); color:var(--accent-fg); border-color:var(--accent); font-weight:600; }
.card { background:var(--surface); border:1px solid var(--border); border-radius:var(--r-2); overflow:hidden; box-shadow:0 14px 38px -18px rgba(14,15,12,.30); }
table { width:100%; border-collapse:collapse; font-size:13.5px; }
thead th { font-family:var(--font-mono); font-size:10px; letter-spacing:var(--tr); text-transform:uppercase; color:var(--text-3); text-align:left; padding:.7rem 1rem; border-bottom:1px solid var(--border); background:var(--surface-sunk); }
tbody td { padding:.7rem 1rem; border-bottom:1px solid var(--border); vertical-align:middle; }
tbody tr:last-child td { border-bottom:0; }
.mono { font-family:var(--font-mono); font-size:12px; color:var(--text-2); }
.badge { display:inline-block; font-family:var(--font-mono); font-size:10px; letter-spacing:.05em; text-transform:uppercase; padding:.2rem .5rem; border-radius:999px; font-weight:500; }
.b-pending { background:var(--amber-bg); color:var(--amber); } .b-verified { background:var(--success-bg); color:var(--success); }
.b-rejected { background:var(--danger-bg); color:var(--danger); } .b-created,.b-review { background:var(--surface-sunk); color:var(--text-2); }
.act button { height:32px; padding:0 12px; border-radius:var(--r-1); font-family:var(--font-sans); font-weight:600; font-size:12.5px; cursor:pointer; border:1px solid; }
.act .approve { background:var(--accent); color:var(--accent-fg); border-color:var(--accent); }
.act .reject { background:var(--surface-2); color:var(--danger); border-color:var(--border-strong); margin-left:.35rem; }
.act .reopen { background:var(--surface-2); color:var(--text-1); border-color:var(--border-strong); }
.act .move { background:var(--surface-2); color:var(--text-1); border-color:var(--border-strong); margin-left:.35rem; }
.act button:hover { filter:brightness(1.04); }
.empty { padding:2.5rem 1rem; text-align:center; color:var(--text-3); }
.foot { color:var(--text-3); font-size:12px; margin-top:1rem; }
</style></head>
<body>
<header class="brand"><span class="mark"></span><span class="word">Citrate</span><span class="tag">Compliance</span></header>
<div class="wrap">
  <h1>KYC cases</h1>
  <p class="sub">Review and adjudicate in-house identity verifications. Approving mints the baseline entitlement; the biometric is destroyed on decision.</p>
  <div class="tabs" id="tabs">
    <button data-s="pending" class="on">Pending</button>
    <button data-s="">All</button>
    <button data-s="verified">Verified</button>
    <button data-s="rejected">Rejected</button>
  </div>
  ${opts.superAdmin === true ? '<div class="card" style="padding:12px;margin-bottom:12px"><label for="reset-identifier"><b>Reset verification</b> (super admin): email, identity subject, linked wallet or case id</label><br><input id="reset-identifier" autocomplete="off" style="width:60%" placeholder="identifier"> <button id="reset-find" class="move">Find</button></div>' : ''}
  <div class="card"><table>
    <thead><tr><th>Subject</th><th>Status</th><th>Decision</th><th>Screening</th><th>Created</th><th>Action</th></tr></thead>
    <tbody id="rows"><tr><td colspan="6" class="empty">Loading…</td></tr></tbody>
  </table></div>
  <p class="foot" id="foot"></p>
</div>
<script>
(() => {
  const rows = document.getElementById('rows'), foot = document.getElementById('foot');
  let filter = 'pending';
  const CSRF = document.querySelector('meta[name="csrf-token"]').getAttribute('content');
  const REVIEWER_READING = ${opts.reviewerReading === true ? 'true' : 'false'};
  const SUPER_ADMIN = ${opts.superAdmin === true ? 'true' : 'false'};
  // What a refusal code means for the reviewer. Codes only: nothing here is case data.
  const REFUSALS = {
    document_unreadable_reverify_required: 'The document could not be read (name and date of birth). The member must verify again with a readable document. Nothing was changed.',
    document_analyzer_unavailable: 'The document reader is not available, so this case cannot be approved now. Nothing was changed.',
    no_document_captured: 'This case has no captured document. The member must verify again with a document. Nothing was changed.',
    reviewer_reading_disabled: 'A typed document reading is not accepted here. Nothing was changed.',
    self_adjudication_refused: 'You cannot decide your own case. Another admin has to.',
    self_adjudication_check_unavailable: 'The check that this is not your own case could not be completed, so nothing was changed. Try again.',
    case_rejected: 'This case was rejected. It cannot be approved afterwards. If the rejection was a mistake, use Reopen on the Rejected tab so the member can capture again.',
    case_already_rejected: 'This case is already rejected. Nothing was changed.',
    reason_required: 'Write a reason (at least 10 characters). Nothing was changed.',
    case_not_rejected: 'Only a rejected case can be reopened. Nothing was changed.',
    case_superseded: 'The member has a newer case, so this one is not reopened. Nothing was changed.',
    case_legal_hold: 'This case is under a legal hold and cannot be reopened. Nothing was changed.',
    screening_hit_not_reopenable: 'This case has a screening hit. It is not reopened here. Nothing was changed.',
    not_a_manual_rejection: 'This rejection was made by the automatic checks, not by an admin, so it is not reopened here. Nothing was changed.',
    self_reopen_refused: 'You cannot reopen your own case. Another admin has to.',
    self_reopen_check_unavailable: 'The check that this is not your own case could not be completed, so nothing was changed. Try again.',
    engine_decision_required: 'The automatic checks have not decided this case yet, so there is nothing to review. The member must finish the capture. Nothing was changed.',
    engine_never_ran: 'The automatic checks never ran on this case. The member must verify again. Nothing was changed.',
    evidence_changed_since_decision: 'What is stored for this case changed after it was decided. The member must finish the capture again so it is checked again. Nothing was changed.',
    face_match_required: 'The face capture was not matched to the stored document, or no match ran on it. The member must verify again. Nothing was changed.',
    face_match_unavailable: 'The face match did not run: the face-match service was unavailable when this case was checked. This says nothing about the member. Once the service is back, the member must verify again. Nothing was changed.',
    screening_hit_not_approvable: 'This case has a screening hit. It cannot be approved here.',
    screening_not_clear: 'The screening result on record is not clear. The member must verify again. Nothing was changed.',
    case_busy_try_again: 'This case is being updated right now. Nothing was changed; try again in a moment.',
    case_expired_reverify_required: 'This verification has expired. The member must verify again.',
    case_revoked: 'This credential was revoked and cannot be approved again.',
    one_person_gate_unavailable: 'The one-person check is not available, so nothing can be approved now.',
    'one_person_check_refused:duplicate-person': 'Refused: this document already belongs to a verified member. A second record is never created here. If the member believes this is wrong, they should contact support.',
    // Move verification to a new account (super admins only).
    super_admin_required: 'Only a super admin can move a verification. Nothing was changed.',
    self_move_refused: 'You cannot move a verification to or from your own account. Nothing was changed.',
    self_move_check_unavailable: 'The check that neither account is yours could not be completed, so nothing was changed. Try again.',
    move_requires_document_reading: 'This case\\'s document could not be read, so a move cannot rest on it (a typed name and date of birth are not enough to move a verification). The member must verify again with a readable document. Nothing was changed.',
    same_account: 'The old account and this case belong to the same account. Nothing was changed.',
    target_case_not_owned_by_to_sub: 'This case belongs to a different account than the one named. Nothing was changed.',
    target_case_not_pending: 'This case is not waiting for review, so there is nothing to move. Nothing was changed.',
    target_case_superseded: 'The new account has a newer case; move to that one. Nothing was changed.',
    from_not_verified: 'The old account has no live verification to move. Nothing was changed.',
    from_not_bound: 'The old account\\'s verification is not linked to a person record, so there is nothing to move. Nothing was changed.',
    target_not_duplicate_person: 'This case is not waiting because its document matched an already verified member, so a move does not apply. Review it normally. Nothing was changed.',
    target_not_same_person: 'This case\\'s document does not belong to the same person as the old account. Nothing was changed.',
    rate_limited: 'Too many moves in the last hour. Nothing was changed; try again later.',
    // Confirm the held revoke of the old account's member leaf (super admins only).
    no_move_on_record: 'No verification move is recorded for this case, so there is no old leaf to revoke. Nothing was changed.',
    no_pending_revoke: 'This move held no revoke: the old account had no member registration that could still be on chain. Nothing was changed.',
    // Reset verification (super admins only).
    identifier_not_found: 'No account with a KYC record matches that identifier. Nothing was changed.',
    identifier_ambiguous: 'That identifier matches more than one account. Use the identity subject or a case id instead. Nothing was changed.',
    identity_lookup_unavailable: 'The account lookup is not available right now. Nothing was changed; try again.',
    legal_hold: 'A case of this account is on legal hold, so it cannot be reset. Nothing was changed.',
    person_verified_on_other_account: 'This person\\'s current verification is on another account (for example after a move), so this account\\'s record cannot be released. Reset the account that holds the current verification instead, if that is what you mean. Nothing was changed.',
    self_reset_refused: 'You cannot reset the verification of your own account. Nothing was changed.',
    self_reset_check_unavailable: 'The check that this account is not yours could not be completed, so nothing was changed. Try again.',
    changed_meanwhile_try_again: 'The account\\'s cases changed while this ran. Nothing was changed; try again.',
    old_leaf_add_pending: 'The old account\\'s member leaf is still waiting to be added on chain. Try again after the next root post. Nothing was changed.',
    attestor_unavailable: 'The member attestor is not running right now, so nothing can be queued. Nothing was changed; try again later.',
  };
  const FOLLOW_UP = {
    registration_handed_over: 'The old account\\'s member registration was handed over: the new account can register its own member token.',
    old_account_leaf_revoke_pending_confirm: 'The old account\\'s member leaf is still on chain (its standing has lapsed). Its revoke is held until you confirm it.',
    old_account_registration_kept_on_chain: 'The old account\\'s member registration stays on chain; its standing has lapsed because the old account is no longer verified. A revoke on chain is a separate step.',
    new_account_registration_held_by_old_account: 'The new account cannot register as a member until the old account\\'s registration record is handled.',
    old_account_token_mint_on_record: 'The old account has a member token mint on record.',
    new_account_token_mint_held_by_old_account: 'The new account cannot get a member token until the old account\\'s mint record is handled.',
    old_account_member_records_unreadable: 'The old account\\'s member records could not be read; check them by hand.',
    paid_membership_not_moved: 'The old account has paid membership and the new account does not. Paid membership is per account and was not moved; handle it in the membership service.',
    paid_membership_unreadable: 'The paid membership status of an account could not be read; check it in the membership service.',
  };
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"]/g, (c) => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
  const fmt = (t) => { try { return new Date(t).toLocaleString(); } catch { return String(t); } };
  const badge = (s) => '<span class="badge b-' + esc(s) + '">' + esc(s) + '</span>';

  async function load() {
    rows.innerHTML = '<tr><td colspan="6" class="empty">Loading…</td></tr>';
    try {
      const r = await fetch('/admin/kyc/cases' + (filter ? '?status=' + filter : ''), { credentials: 'same-origin' });
      if (r.status === 403) { rows.innerHTML = '<tr><td colspan="6" class="empty">Not authorized — sign in as an admin (KYC_ADMIN_SUBS).</td></tr>'; return; }
      const { cases } = await r.json();
      if (!cases || !cases.length) { rows.innerHTML = '<tr><td colspan="6" class="empty">No ' + esc(filter || '') + ' cases.</td></tr>'; foot.textContent = ''; return; }
      rows.innerHTML = cases.map((c) => {
        const canAct = c.status === 'pending';
        // A rejection made by mistake: the server reopens only a rejection an admin wrote.
        const canReopen = c.status === 'rejected' && c.screeningResult !== 'hit';
        const act = canAct
          ? '<div class="act"><button class="approve" data-id="' + esc(c.caseId) + '" data-d="verified">Approve</button>'
            + '<button class="reject" data-id="' + esc(c.caseId) + '" data-d="rejected">Reject</button>'
            + (SUPER_ADMIN ? '<button class="move" data-move="' + esc(c.caseId) + '" data-sub="' + esc(c.externalUserId) + '" title="Super admin: move a member\\'s verification from their old account to this case.">Move verification here</button>' : '')
            + '</div>'
          : (SUPER_ADMIN && c.heldRevoke)
            ? '<div class="act"><button class="move" data-revoke="' + esc(c.caseId) + '" title="Super admin: after a verification move, send the held revoke of the old account\\'s member leaf.">Revoke old leaf</button></div>'
          : canReopen
            ? '<div class="act"><button class="reopen" data-reopen="' + esc(c.caseId) + '" title="Send this case back to capture. This does not approve it.">Reopen</button></div>'
            : '<span class="mono">—</span>';
        return '<tr><td class="mono" title="' + esc(c.caseId) + '">' + esc((c.externalUserId || '').slice(0, 12)) + '…</td>'
          + '<td>' + badge(c.status) + '</td>'
          + '<td class="mono">' + esc(c.decision || '—') + '</td>'
          + '<td class="mono">' + esc(c.screeningResult || '—') + '</td>'
          + '<td class="mono">' + fmt(c.createdAt) + '</td>'
          + '<td>' + act + '</td></tr>';
      }).join('');
      foot.textContent = cases.length + ' case(s).';
    } catch (e) { rows.innerHTML = '<tr><td colspan="6" class="empty">Error: ' + esc(e.message || e) + '</td></tr>'; }
  }

  // Reopen: back to capture so the member can do the ID capture again. Never an approval.
  async function reopen(b) {
    const caseId = b.getAttribute('data-reopen');
    const reason = prompt('Reopen this rejected case? The member will be able to do the ID capture again and the automatic checks will decide it afresh. This does NOT approve the case. Why are you reopening it? (required, at least 10 characters)');
    if (reason === null) return;
    b.disabled = true;
    try {
      const r = await fetch('/admin/kyc/reopen', { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json', 'x-csrf-token': CSRF }, body: JSON.stringify({ caseId, reason }) });
      const j = await r.json();
      if (!r.ok && REFUSALS[j.error]) { alert(REFUSALS[j.error]); b.disabled = false; return; }
      if (!r.ok) { alert('Failed: ' + (j.reason || j.error || r.status)); b.disabled = false; return; }
      alert('Reopened. The member can now start the verification again from the app or the website.');
      load();
    } catch (e) { alert('Error: ' + (e.message || e)); b.disabled = false; }
  }

  // Super admin: move a verification from the member's old account to this (new) account's case.
  // Confirm step and a written reason; the server re-checks everything and refuses by code.
  async function movePerson(b) {
    const toCaseId = b.getAttribute('data-move'), toSub = b.getAttribute('data-sub');
    const fromSub = prompt('Move a verification to this account. Old account subject (the account that holds the verification now):');
    if (!fromSub) return;
    const post = async (body) => {
      const r = await fetch('/admin/kyc/move-person', { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json', 'x-csrf-token': CSRF }, body: JSON.stringify(body) });
      return { r, j: await r.json() };
    };
    b.disabled = true;
    try {
      // First what the move would rest on (nothing is written), shown before the confirm.
      const p = await post({ fromSub: fromSub.trim(), toCaseId, toSub, preview: true });
      if (!p.r.ok) { alert(REFUSALS[p.j.error] || ('Failed: ' + (p.j.reason || p.j.error || p.r.status))); b.disabled = false; return; }
      const pv = p.j;
      const paid = pv.paidMembership || {};
      const facts = 'Identity link: ' + (pv.readingSource === 'analyzer' ? 'the document reading of this case (readingSource ' + pv.readingSource + ')' : 'readingSource ' + pv.readingSource)
        + '\\nAssurance: ' + pv.assurance + ' (policy ' + pv.policy + ')'
        + '\\nPaid membership: old account ' + (paid.oldAccount || 'unknown') + ', new account ' + (paid.newAccount || 'unknown');
      if (pv.alreadyMoved) { alert('This move was already made.\\n\\n' + facts); b.disabled = false; return; }
      const reason = prompt('Why is this verification being moved? (required, at least 10 characters; recorded in the audit log)');
      if (reason === null) { b.disabled = false; return; }
      const ok = confirm('Move the verification from the old account\\n  ' + fromSub.trim() + '\\nto this account\\n  ' + toSub + '\\n\\n' + facts + '\\n\\nThe old account stops being verified, this case becomes verified, and the move is recorded in the audit log. Nothing is written on chain. Continue?');
      if (!ok) { b.disabled = false; return; }
      let { r, j } = await post({ fromSub: fromSub.trim(), toCaseId, toSub, reason });
      if (!r.ok && REFUSALS[j.error]) { alert(REFUSALS[j.error]); b.disabled = false; return; }
      if (!r.ok) { alert('Failed: ' + (j.reason || j.error || r.status)); b.disabled = false; return; }
      const notes = (j.followUp || []).map((k) => '- ' + (FOLLOW_UP[k] || k)).join('\\n');
      alert((j.alreadyMoved ? 'This move was already made; nothing changed.' : 'Moved. This account is now verified and the old account is not.') + (notes ? '\\n\\n' + notes : ''));
      // Either decision notice may fail; repeating the move re-sends both and changes nothing else.
      for (;;) {
        const failed = [];
        if (j.entitlementDelivered && j.entitlementDelivered.newAccount === false) failed.push('the new account (its verified status is not delivered yet)');
        if (j.entitlementDelivered && j.entitlementDelivered.oldAccount === false) failed.push('the old account (its verified claim stays until this is delivered)');
        if (!failed.length) break;
        if (!confirm('The decision was not delivered to ' + failed.join(' and ') + '.\\n\\nRe-send both notices now? (The move itself is already made; re-sending changes nothing else.)')) break;
        ({ r, j } = await post({ fromSub: fromSub.trim(), toCaseId, toSub, reason }));
        if (!r.ok) { alert(REFUSALS[j.error] || ('Failed: ' + (j.reason || j.error || r.status))); break; }
      }
      if (j.registrationHandover && j.registrationHandover.pendingRevokes > 0) await confirmRevoke(toCaseId);
      load();
    } catch (e) { alert('Error: ' + (e.message || e)); b.disabled = false; }
  }

  // Super admin: send the held revoke of the old account's member leaf after a move. Confirm step.
  async function confirmRevoke(toCaseId) {
    const ok = confirm('Revoke the old account\\'s member leaf on chain now?\\n\\nThe revoke is queued once and the attestor posts it at its next run. The old account\\'s member token stops working at its next check. This cannot be undone. Cancel keeps it held; use "Revoke old leaf" on this case later.');
    if (!ok) return;
    try {
      const r = await fetch('/admin/kyc/move-person/confirm-revoke', { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json', 'x-csrf-token': CSRF }, body: JSON.stringify({ toCaseId }) });
      const j = await r.json();
      if (!r.ok && REFUSALS[j.error]) { alert(REFUSALS[j.error]); return; }
      if (!r.ok) { alert('Failed: ' + (j.reason || j.error || r.status)); return; }
      alert(j.alreadyConfirmed ? 'The revoke was already confirmed; nothing more was sent.' : 'Revoke queued. The attestor posts it at its next run.');
    } catch (e) { alert('Error: ' + (e.message || e)); }
  }

  const RESET_NOTES = {
    registration_handed_over: 'The member registration was removed; the member registers again after verifying.',
    old_leaf_revoke_pending_confirm: 'The old member leaf is still on chain (its standing has lapsed). Its revoke is held until you confirm it.',
    token_mint_on_record: 'A member token mint is on record for this account. It was not changed.',
    member_records_unreadable: 'The member records could not be read; check them by hand.',
    paid_membership_kept: 'Paid membership is per account and stays.',
    paid_membership_unreadable: 'The paid membership status could not be read.',
  };
  // Super admin: reset a member's verification by an identifier. Find (nothing written), then a
  // reason and a confirm.
  async function resetPerson() {
    const box = document.getElementById('reset-identifier');
    const identifier = (box.value || '').trim();
    if (!identifier) return;
    const post = async (body) => {
      const r = await fetch('/admin/kyc/reset-person', { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json', 'x-csrf-token': CSRF }, body: JSON.stringify(body) });
      return { r, j: await r.json() };
    };
    try {
      const p = await post({ identifier, preview: true });
      if (!p.r.ok) { alert(REFUSALS[p.j.error] || ('Failed: ' + (p.j.reason || p.j.error || p.r.status))); return; }
      const f = p.j;
      const cases = (f.cases || []).map((c) => '  ' + c.caseId + '  ' + c.status + (c.legalHold ? '  (legal hold)' : '')).join('\\n');
      const found = 'Found by ' + f.matchedBy + ': account\\n  ' + f.sub + '\\nVerified now: ' + (f.verified ? 'yes' : 'no') + '\\nPerson record: ' + (f.personBound ? 'yes' : 'no')
        + '\\nMember registration: ' + (f.accountMember ? f.accountMember.registration : 'unknown') + ', token mint: ' + (f.accountMember ? f.accountMember.tokenMint : 'unknown')
        + '\\nPaid membership: ' + f.paidMembership + '\\nCases:\\n' + cases;
      const reason = prompt(found + '\\n\\nWhy is this verification being reset? (required, at least 10 characters; recorded in the audit log)');
      if (reason === null) return;
      if (!confirm('Reset the verification of\\n  ' + f.sub + '\\n\\nIts cases are marked revoked (kept), its verified standing ends, its one-person record is released so the member can verify again from scratch, and its member registration is removed (the old leaf revoke is held for your confirm). Nothing is written on chain now. Continue?')) return;
      const { r, j } = await post({ identifier, reason });
      if (!r.ok) { alert(REFUSALS[j.error] || ('Failed: ' + (j.reason || j.error || r.status))); return; }
      if (j.alreadyReset) { alert('This account was already reset; nothing changed.' + (j.entitlementDelivered === false ? ' The decision notice could not be delivered; try again later.' : ' The decision notice was sent again.')); return; }
      const notes = (j.followUp || []).map((k) => '- ' + (RESET_NOTES[k] || k)).join('\\n');
      const delivered = j.entitlementDelivered === false ? '\\n\\nThe decision was not delivered to the account (its claim is not updated yet). Run the reset again to re-send.' : '';
      alert('Reset. The member can sign in and verify again.' + (notes ? '\\n\\n' + notes : '') + delivered);
      if (j.registrationHandover && j.registrationHandover.pendingRevokes > 0) await confirmRevoke(j.caseId);
      box.value = '';
      load();
    } catch (e) { alert('Error: ' + (e.message || e)); }
  }
  const resetFind = document.getElementById('reset-find');
  if (resetFind) resetFind.addEventListener('click', resetPerson);

  rows.addEventListener('click', async (ev) => {
    const rv = ev.target.closest('button[data-revoke]'); if (rv) { rv.disabled = true; await confirmRevoke(rv.getAttribute('data-revoke')); rv.disabled = false; return; }
    const ro = ev.target.closest('button[data-reopen]'); if (ro) { await reopen(ro); return; }
    const mv = ev.target.closest('button[data-move]'); if (mv) { await movePerson(mv); return; }
    const b = ev.target.closest('button[data-id]'); if (!b) return;
    const caseId = b.getAttribute('data-id'), decision = b.getAttribute('data-d');
    const reason = decision === 'rejected' ? (prompt('Reason for rejection?') || 'rejected by admin') : 'approved by admin';
    b.disabled = true;
    try {
      const post = (extra) => fetch('/admin/kyc/adjudicate', { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json', 'x-csrf-token': CSRF }, body: JSON.stringify(Object.assign({ caseId, decision, reason }, extra)) });
      let r = await post({});
      let j = await r.json();
      // TOK1B I1-2: a person is bound from the analyzer's reading of the stored document. When it
      // cannot read name and date of birth the member verifies again with a readable document.
      if (!r.ok && decision === 'verified' && REVIEWER_READING && (j.error === 'document_unreadable_reverify_required' || j.error === 'adult_check_not_passed')) {
        // Outside production only: the reviewer reads all four fields OFF THE DOCUMENT. Not stored here.
        const name = prompt('Full name exactly as printed on the document:');
        const dob = name ? prompt('Date of birth on the document (YYYY-MM-DD):') : null;
        const docNumber = dob ? prompt('Document number:') : null;
        const issuingCountry = docNumber ? prompt('Issuing state (3-letter code on the document):') : null;
        if (name && dob && docNumber && issuingCountry) { r = await post({ documentReading: { name, dob, docNumber, issuingCountry } }); j = await r.json(); }
      }
      if (!r.ok && REFUSALS[j.error]) { alert(REFUSALS[j.error]); b.disabled = false; return; }
      if (!r.ok) { alert('Failed: ' + (j.reason || j.error || r.status)); b.disabled = false; return; }
      // The decision is recorded on the case, but the member's verification claim is written only
      // when the decision reaches /kyc/webhook. Say so when it did not, instead of looking done.
      if (j.entitlementDelivered === false) alert('Decision recorded, but it was not delivered to the member account (the member status will not change yet). Approve again to retry, or check the service log.');
      load();
    } catch (e) { alert('Error: ' + (e.message || e)); b.disabled = false; }
  });

  document.getElementById('tabs').addEventListener('click', (ev) => {
    const b = ev.target.closest('button[data-s]'); if (!b) return;
    filter = b.getAttribute('data-s');
    for (const t of document.querySelectorAll('#tabs button')) t.classList.toggle('on', t === b);
    load();
  });

  load();
  setInterval(load, 8000);
})();
</script>
</body></html>`;
}
