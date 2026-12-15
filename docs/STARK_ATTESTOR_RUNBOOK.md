---
created: 2026-12-09
branch: feat/b21-stark-attestor-followups
author: Larry Klosowski
status: active
---

# STARK attestor: operator runbook

The STARK attestor (`src/attestor/stark-routes.ts`) registers KYC-verified members' 48-byte commitments and posts the member-tree root to AttestorRegistry as UserOps from the role:InitialAttestor PQAccount. This page says what each health state means and what to do. Code and env reference: the header of `src/attestor/stark-routes.ts`. Alerting: `src/attestor/stark-health.ts`.

## Where to look

- `GET /health` -> `starkAttestor: { state, reason?, since, pendingAdds?, pendingRevokes?, lastPostAt? }`. The field is absent when `CITRATE_MEMBERSHIP_ATTESTOR` is unset. The probe answers 200 in every state: a stopped attestor is reported, not a reason for the orchestrator to restart the process.
- Operator log: one `[citrate-identity][attestor-alert] {...}` line per state change, mailed to `ATTESTOR_ALERT_EMAIL` (falls back to `AUTH_ALERT_EMAIL`). The recovery to `ok` is alerted too.
- A decided revocation unpublished for over 1 h logs `[stark-attestor] ALERT ... revocation(s) unpublished`.
- No alert or log line carries a commitment, a person id or a key.

## States

| state | reason | what it means | members see |
|---|---|---|---|
| `ok` | | root posts land | normal |
| `degraded` | `starting` | the boot runs in the background after the server listens (chain, key and registry-history checks; at most `STARK_ATTESTOR_SYNC_MAX_SEC`, default 1800 s). Progress lines: `[stark-attestor] registry history: block N of HEAD`, then `[stark-attestor] up after N s`. OIDC and every other route are served meanwhile. | `POST`/`GET` answer 503 `stark_attestor_starting` |
| `degraded` | `root_post_failed: ...`, `registry_paused`, `worker_error: ...` | a flush gave up for a transient cause (sponsor, bundler, RPC, the registry's 72 h emergency pause); the next tick retries. Alerted after 3 in a row. | registrations queue (`status: queued`) |
| `blocked` | `eth_call_from_contract_refused` | the node refuses `eth_call` with `from` = a contract (EIP-3607 on eth_call, revm `RejectCallerWithCode`, G-19). Every root post is simulated that way first, so none can be sent. Detected at boot by a read-only probe and on every flush. | registrations queue; nothing reaches chain |
| `halted` | `frozen`, `diverged`, `root-reused`, `rejected` | the attestor client stopped itself; sticky until restart | `POST` answers 503 `attestor_halted` |
| `disabled` | `boot_refused`, `halted_at_boot: ...` | enabled by env but the boot checks failed or passed `STARK_ATTESTOR_SYNC_MAX_SEC` (the `[stark-attestor] disabled: ...` log line has the cause) | every call 503 `stark_attestor_unconfigured` |

## What to do

### `blocked: eth_call_from_contract_refused` (G-19)
1. Do NOT work around it in identity (no unsimulated sends, no EOA sender). The fix is in the node RPC (RPC-AA lane).
2. Confirm on the identity RPC: an `eth_call` with `from` = the attestor PQAccount fails with `RejectCallerWithCode`.
3. After the node fix is deployed, restart identity (or wait for the next tick: the state returns to `ok` on the first landed post) and check `lastPostAt` moves and `pendingAdds` drains.

### `halted`
A halt is deliberate and needs a person. Restarting does not fix the cause; it only re-runs the checks.
- **`frozen`**: the attestor account was removed from AttestorRegistry, frozen by the guardian, or lost the KYC scope. Check `isActive(attestor)` / `hasScope(attestor, 1)` on chain. This is governance's call (an Attestor-class proposal unfreezes). Restart identity only after the chain shows the attestor active and scoped. Pending work stays in `attestor_outbox`.
- **`diverged`**: a root or log on chain does not reproduce from the event log (a fabricated root, or a second writer with the attestor key posting a wrong tree). Treat it as a possible key compromise: page security, ask the guardian to freeze the attestor, and do not restart until the chain history is explained. The replay check runs again at boot, so identity will halt again, by design, until the history reproduces.
- **`root-reused`**: the next root was already posted once. This only happens if the tree would return to an earlier state, which commit order forbids; treat it like `diverged`.
- **`rejected`**: the registry refused a call for a reason a retry cannot fix (e.g. `InvalidFieldElement`, `NonzeroEmptyRoot`). Collect the log line, file a private security issue, and restart only once it is understood.

Restart procedure (any halt, after the cause is resolved):
1. Restart the identity service the usual way for this deployment.
2. The server is healthy and serves OIDC at once; the attestor boots in the background. Watch for `[stark-attestor] up after N s`, or `[stark-attestor] disabled:` (boot re-runs the mode, scope, key and full-replay checks). The replay reads `eth_getLogs` in 1,000-block pages (the node's limit), about 10 s each on a Citrate node, so a registry with events takes minutes; an attestor that never posted skips the scan (its counters and logs are zero).
3. `GET /health`: `starkAttestor.state` should be `ok` (or `blocked` if G-19 still applies).
4. The pending queue drains on the next ticks; overdue revocations alert after 1 h.

### `degraded`
Usually the sponsor or bundler. Check both are up and that the sponsor has the `attestor-registry` allow rule (selectors `0xa8df4682`, `0xa2d6c973`, senders = the attestor). The sponsor and gate settings the attestor depends on (`SPONSOR_ATTESTOR_*`, the paymaster gas fields, the creation proof) are listed by name in [`DEPLOY.md` section 9](../DEPLOY.md#9-sponsored-operations-what-the-sponsor-and-the-gate-must-be-set-to). `registry_paused` clears when the emergency pause expires (at most 72 h); revocations are not paused on chain.

## KYC expiry (owner decision 2026-12-09)
An expired KYC blocks new commitments and renewals only. The member keeps their leaf and any SBT; `GET` returns `kycStatus: "kyc_expired"` and withholds the path until they re-verify. A dedup or fraud revoke still removes the leaf at the next tick.
