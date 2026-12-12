---
created: 2026-11-27T00:00:00Z
last_updated: 2026-12-12
branch: ops/oauth-relay-env-tpl
author: Larry Klosowski
status: active
planset: 2026-11-07-v060 (L6-WP04, AR-E8.1 / F-20)
---

# OAuth token relay (`/oauth/relay/v1`)

Citrate Core connects members to GitHub, Google, Notion, Slack and other providers whose token
endpoint needs a client secret. A desktop binary cannot keep a secret, so the
code exchange runs here: the app sends the authorization code and PKCE
verifier, this authority adds the client secret, calls the provider's fixed
token endpoint, and returns the provider's answer unchanged. Nothing is stored.

Source: [`src/oauth-relay/routes.ts`](../src/oauth-relay/routes.ts),
provider table [`src/oauth-relay/providers.ts`](../src/oauth-relay/providers.ts),
tests [`test/oauth-relay.test.ts`](../test/oauth-relay.test.ts). The interface
is frozen in the v0.6.0 planset, lane L6 section 3.1; this page does not restate
the lane design.

## Endpoints

All three are `POST`, `Content-Type: application/json`, body at most 8 KiB, and
`Authorization: Bearer <auth.citrate.ai access token>` issued to the
`citrate-core` or `citrate-gui-native` client (owner decision L6-Q5: signed-in
members only).

| Path | Body | Upstream call |
|---|---|---|
| `/oauth/relay/v1/{provider}/token` | `code`, `code_verifier` (RFC 7636), `redirect_uri`, optional `resource` (https, RFC 8707) | provider token endpoint, `grant_type=authorization_code` |
| `/oauth/relay/v1/{provider}/refresh` | `refresh_token`, optional `resource` | provider token endpoint, `grant_type=refresh_token` |
| `/oauth/relay/v1/{provider}/revoke` | `token` | provider revocation endpoint, where one exists |

Answers:

- `token` and `refresh`: the provider's status, body and content type, byte for
  byte (Slack excepted, below). No token length or shape is checked. GitHub answers some errors with 200
  and an `error` field; those pass through as well.
- `revoke`: `200 {"revoked":true,"upstream_status":N}` or
  `502 {"error":"provider_rejected","revoked":false,"upstream_status":N}`
  (Slack adds `provider_error` when `auth.revoke` answers `ok:false`).
- Slack `token` and `refresh` are never relayed raw: they are parsed, checked
  and rebuilt; see
  [Slack](#slack-core-slack-mcp-user-app).
- Every answer, relayed or the relay's own, carries `Cache-Control: no-store`
  and `X-Content-Type-Options: nosniff`.
- Relay errors:

| Status | `error` | When |
|---|---|---|
| 400 | `bad_request` | missing field, bad `code_verifier`, unregistered `redirect_uri`, non-JSON body |
| 400 | `unsupported_operation` | refresh or revoke on a provider without that endpoint |
| 401 | `not_signed_in` | no bearer, unknown or expired bearer, or a bearer issued before the account's revocation epoch (see below) |
| 403 | `client_not_permitted` | bearer issued to another relying party |
| 404 | `unknown_provider` / `unknown_operation` | provider or operation not in the table |
| 413 | `bad_request` | body over 8 KiB |
| 429 | `rate_limited` | per-IP or per-account budget spent (`Retry-After` set) |
| 502 | `provider_rejected` | upstream unreachable, redirected, oversized, or echoed the secret |
| 503 | `not_configured` | `{PROVIDER}_CLIENT_ID` or `{PROVIDER}_CLIENT_SECRET` unset; provider never called |
| 503 | `relay_disabled` | `OAUTH_RELAY=0` |

## Providers

| id | Token and refresh | Revoke | Client auth | Accepted `redirect_uri` |
|---|---|---|---|---|
| `github` | `https://github.com/login/oauth/access_token` (form body, `Accept: application/json`) | `DELETE https://api.github.com/applications/{client_id}/token`, Basic, JSON `{access_token}` | secret in form body | `http://127.0.0.1:8975/oauth/callback` |
| `notion` | `https://api.notion.com/v1/oauth/token` (JSON body) | none | Basic | `https://auth.citrate.ai/oauth/callback` (the hosted bounce, because Notion rejects an http loopback) |
| `slack` | `https://slack.com/api/oauth.v2.user.access` (form body) | `POST https://slack.com/api/auth.revoke`, form `token`, no client credentials | secret in form body | `https://auth.citrate.ai/oauth/callback` (the hosted bounce) |
| `google` | `https://oauth2.googleapis.com/token` (form body) | `POST https://oauth2.googleapis.com/revoke`, form `token`, no client credentials | secret in form body | `http://127.0.0.1:8975/oauth/callback` (a Desktop client accepts any loopback) |
| `asana` | `https://app.asana.com/-/oauth_token` (form body) | `POST https://app.asana.com/-/oauth_revoke`, form `token` plus client credentials | secret in form body | `https://auth.citrate.ai/oauth/callback` (the hosted bounce) |
| `hubspot` | `https://mcp.hubspot.com/oauth/v3/token` (form body) | none (the MCP issuer advertises none) | secret in form body | `https://auth.citrate.ai/oauth/callback` (the hosted bounce) |

Each row accepts exactly one `redirect_uri`, compared as a whole string (no
trailing slash, case or query variants). LinkedIn is not a row: its token
never reaches the desktop, so `/oauth/relay/v1/linkedin/*` answers 404.

Known limit (accepted): Notion, Slack, Asana and HubSpot share the hosted bounce
`https://auth.citrate.ai/oauth/callback`, and GitHub and Google share the
loopback, so the relay cannot tell one provider's callback from another's by its
redirect. A code sent to the wrong provider's
exchange is refused by that provider, which did not issue it. The binding of a
callback to the flow that started it (`state` and the PKCE verifier) is
enforced in Citrate Core, not here.

### Google (Citrate Core Desktop client)

The Desktop client of the `citrate-core-support` project (citrate-core
`docs/CONNECTIONS_RUNBOOK.md` section 2.2) serves Drive, Sheets and Calendar,
and the Google Drive and Gmail MCP servers. It is not the `CITRATE_AA_GOOGLE_*`
client, which is the Web client for this authority's own Google sign-in.

- `token`: code, PKCE verifier and the loopback redirect, with the client
  secret in the form body.
- `refresh`: the same endpoint with `grant_type=refresh_token`. Google answers
  without a new refresh token; the app keeps the one it has.
- `revoke`: the access or refresh token as form field `token`; no client
  credentials. Revoking either ends the whole grant.

While the app is unverified, only the test users listed on the Google Auth
Platform Audience page can consent, and restricted scopes (`drive.readonly`)
show Google's unverified-app warning.

### Asana and HubSpot MCP

Both clients use the hosted callback and PKCE. The relay exchanges codes and
refreshes tokens using form-encoded client credentials from the reference-only
deployment template.

- Asana uses `https://app.asana.com/-/oauth_token`. Pass the refresh token
  as `token` to the relay revoke route.
- HubSpot uses `https://mcp.hubspot.com/oauth/v3/token`. Serialize refreshes
  and replace the stored refresh token with the one returned by HubSpot.
  The MCP issuer advertises no revocation endpoint, so the relay returns
  `unsupported_operation` for revoke.

After deployment, use a consenting QA account to verify exchange, refresh and
an MCP read. Verify Asana refresh-token revocation separately.

### Slack (Core Slack MCP user app)

App ID `A0CM5JALP3R` (informational, not read by the relay), token rotation on,
MCP on. User scopes only: `search:read.public`, `channels:read`,
`channels:history`, `users:read`. No bot scopes.

- The desktop opens `https://slack.com/oauth/v2_user/authorize` with
  `client_id`, `user_scope` (the four scopes above), `redirect_uri` (the hosted
  bounce), `state` and an S256 `code_challenge`.
- `token`: `oauth.v2.user.access` with `grant_type=authorization_code`, `code`,
  `code_verifier`, `redirect_uri`, `client_id`, `client_secret`.
- `refresh` (token rotation): the same method with
  `grant_type=refresh_token`. Slack's token rotation page shows refresh on
  `oauth.v2.access`; the `oauth.v2.user.access` reference lists
  `grant_type` and `refresh_token` as arguments, and the relay uses it because
  the tokens come from that method. To be confirmed against the live app
  during QA. Rotated tokens (`xoxe.xoxp-...`, refresh
  `xoxe-1-...`) are long; they reach the app untruncated.
- `revoke`: `auth.revoke` with the token as a form field.

Slack answers HTTP 200 with `ok:false` on errors, and one exchange can mint a
bot token beside the user token, so the relay never relays Slack's raw body
(`src/oauth-relay/slack.ts`). It parses the answer strictly (a duplicate key
or nesting deeper than 32 levels is refused), validates it, and on success
sends a new JSON body built only from these fields:

- `ok`, `app_id`, `scope`, `token_type`, `access_token`, `expires_in`,
  `refresh_token`, `is_enterprise_install`
- `authed_user`: `id`, `scope`, `token_type`, `access_token`, `expires_in`,
  `refresh_token`
- `team` and `enterprise` (or `null`): `id`, `name`

Every other field (for example `id_token`, `warning`, `response_metadata`) is
dropped. A Slack token is any string containing `xox<letter>-`, `xoxe.` or
`xoxe-`, found by a scan of the raw bytes and of every decoded key and string
value at any depth, arrays included.

| Slack answer | Relay answer |
|---|---|
| `ok:true`, user tokens only (`xoxp-` / `xoxe.xoxp-`, refresh `xoxe-`), every granted scope (top-level `scope` and `authed_user.scope`, strings) in the approved set | `200` with the rebuilt body |
| unparseable with a token in its bytes, a duplicate key, nesting past the bound, an allowlisted field of the wrong type (for example a non-string `scope`), or no access token | revoked, then `502 ... "provider_error":"malformed_answer"` |
| `ok:false` with `ratelimited` | `429 {"error":"rate_limited","provider_error":"ratelimited"}` |
| `ok:false` with `internal_error`, `fatal_error`, `service_unavailable` or `request_timeout` | `502 {"error":"provider_rejected","provider_error":"<code>"}` |
| `ok:false` with any other plain error code | `400 {"error":"provider_rejected","provider_error":"<code>"}`; nothing else from the answer |
| `ok:false` with any other error value, or not JSON, or no token | `502 provider_rejected`, no detail |
| a token anywhere but `access_token`, `refresh_token`, `authed_user.access_token`, `authed_user.refresh_token` (for example `enterprise.access_token`, an array element, an object key, a JSON-escaped value), or a known token field that is not exactly one Slack token | revoked, then `502 ... "provider_error":"unexpected_token_field"` |
| any bot or app token (`token_type` not `user`, `bot_user_id`, `bot`, `incoming_webhook`, or an access token `xox...` but not `xoxp-`) | every token revoked at `auth.revoke`, then `502 {"error":"provider_rejected","provider_error":"bot_token_refused","revoked":true}` |
| a granted scope outside the approved set | revoked, then `502 ... "provider_error":"scope_not_approved"` |
| no granted scope reported, or an empty or whitespace scope string | revoked, then `502 ... "provider_error":"scope_missing"` (fail closed) |

"Revoked" means every Slack token in the answer, access and refresh
(`xoxe-`), is sent to `auth.revoke`. `revoked` is `false` when any revocation
call failed or a known token field held a value that is not a Slack token (it
cannot be revoked). The same checks run on `refresh` answers. A Slack answer
withheld for any other reason has its tokens revoked the same way and carries
`revoked`: one that echoed the client secret, a 3xx, an `ok:false` answer that
still carries a token, and an answer over the 256 KiB cap (the tokens in the
bytes read before the cap). PKCE stays
required: a Slack code exchange without a valid `code_verifier` is refused
with 400 before any outbound call.

Slack docs used (checked 2026-11-27):

- MCP server, confidential OAuth, `oauth/v2_user/authorize` and `oauth.v2.user.access`: https://docs.slack.dev/ai/mcp-server
- `oauth.v2.user.access` arguments (`code_verifier`, `grant_type`, `refresh_token`), response and `ok:false` shape: https://docs.slack.dev/reference/methods/oauth.v2.user.access
- User and bot scopes, `oauth.v2.access` versus `oauth.v2.user.access`: https://docs.slack.dev/authentication/installing-with-oauth
- Token rotation (`grant_type=refresh_token`, `xoxe.` prefixes, 12 hour expiry): https://docs.slack.dev/authentication/using-token-rotation
- `auth.revoke` (token as POST parameter, `{"ok":true,"revoked":true}`): https://docs.slack.dev/reference/methods/auth.revoke

## Guarantees

- Never logs a request body, response body, code, verifier, token, secret or
  account id. A log line is `[oauth-relay] provider=<id> op=<op> outcome=<x> status=<n>`.
- Only whitelisted fields go upstream. A client-supplied `client_id` or
  `client_secret` is dropped. The member's bearer never goes upstream.
- Upstream redirects are not followed.
- A provider answer containing the client secret (raw, percent-encoded,
  form-encoded with `+` for space, or inside the Basic credential) is replaced
  by `502 provider_rejected`.
- Account epoch (PBA-L3a-008, `src/auth/account-epoch.ts`): a password reset or
  "sign out everywhere" stamps the account with the second it happened. A bearer
  whose `iat` is before that second is refused `401 not_signed_in` with no
  upstream call, from that moment on rather than at its expiry. A token issued
  in the same second as the stamp survives (the reset's own new sign-in). The
  app signs in again and retries. The same check applies to the other bearer
  routes on this authority (`/kyc/handoff`, `/identity/:sub/wallets`,
  `/identity/:sub/orchard-proof`, `/aa/enroll-validator`, `/aa/register-wallet`,
  `/aa/guardians`, `POST /logout`, `GET /sessions/events`). Provider tokens the
  app already holds are not touched; the epoch revokes the member's Citrate
  credential, not their GitHub or Notion grant. A token with no `iat` on a
  stamped account, or an epoch-store error, is refused too (fail closed).
  Clock skew: the stamp comes from the clock of the instance that wrote it and
  `iat` from the clock of the instance that issued the token, so a token issued
  just after the stamp by a host lagging the epoch writer is refused for up to
  that skew (the app signs in again); keep instances on NTP.
- Rate limits: 120 per IP and 40 per account per 15 minutes, shared through
  Redis in production (`src/auth/rate-limit.ts`).

## Environment

| Var | Effect |
|---|---|
| `OAUTH_RELAY` | `0` turns every relay route off. Unset means on. |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | GitHub connections app. Not the `CITRATE_AA_GITHUB_*` login federation app. |
| `NOTION_CLIENT_ID`, `NOTION_CLIENT_SECRET` | Notion public integration. |
| `SLACK_CLIENT_ID`, `SLACK_CLIENT_SECRET` | Core Slack MCP user app. `SLACK_APP_ID` is informational and not read. |
| `ASANA_CLIENT_ID`, `ASANA_CLIENT_SECRET` | Core Asana MCP app. |
| `HUBSPOT_CLIENT_ID`, `HUBSPOT_CLIENT_SECRET` | Core HubSpot MCP auth app. |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Core Google Desktop client. Not the `CITRATE_AA_GOOGLE_*` sign-in client. |

The compose file passes these names through (`test/relay-compose-passthrough.test.ts` fails if a provider row or a template line has none); `.env` holds the values. Values
live in 1Password only:

- `op://citrate-infra/identity.oauth-relay/GITHUB_CLIENT_ID`
- `op://citrate-infra/identity.oauth-relay/GITHUB_CLIENT_SECRET`
- `op://citrate-infra/identity.oauth-relay/NOTION_CLIENT_ID`
- `op://citrate-infra/identity.oauth-relay/NOTION_CLIENT_SECRET`
- `op://citrate-infra/identity.oauth-relay/SLACK_CLIENT_ID`
- `op://citrate-infra/identity.oauth-relay/SLACK_CLIENT_SECRET`
- `op://citrate-infra/identity.oauth-relay/ASANA_CLIENT_ID`
- `op://citrate-infra/identity.oauth-relay/ASANA_CLIENT_SECRET`
- `op://citrate-infra/identity.oauth-relay/HUBSPOT_CLIENT_ID`
- `op://citrate-infra/identity.oauth-relay/HUBSPOT_CLIENT_SECRET`
- `op://citrate-infra/identity.oauth-relay/GOOGLE_CLIENT_ID`
- `op://citrate-infra/identity.oauth-relay/GOOGLE_CLIENT_SECRET`

## Deploy checklist (operator)

Keep resolved values off the operator filesystem, terminal, chat, and shell
history. On the authorized deployment host, work in the directory containing
the current identity `.env`.

1. Check that the registered callback matches each app. GitHub uses
   `http://127.0.0.1:8975/oauth/callback`; Google's Desktop client accepts
   any loopback, so it has nothing to register. Notion, Slack, Asana, and
   HubSpot use `https://auth.citrate.ai/oauth/callback`. LinkedIn has its
   own callback in [OAUTH_LINKEDIN.md](OAUTH_LINKEDIN.md).
2. Use the tracked [1Password template](../deploy/oauth-relay.env.tpl) from the
   reviewed commit. It contains the GitHub, Notion, Slack, Google, LinkedIn,
   Asana, and HubSpot ID/secret pairs. Confirm the HubSpot
   reference resolves the rotated credential before proceeding.
3. Run the following from the operator checkout, substituting the approved host
   and identity directory. Allow one operator to update the file at a time.
   First resolve any prior rollout and remove its named backup. The completion
   marker is emitted only when injection succeeds. The remote
   script validates the exact fourteen nonempty assignments, creates a mode-0600
   backup, and atomically replaces `.env`. It prints no values.

   ```sh
   { op inject -i deploy/oauth-relay.env.tpl && printf "\n__RELAY_INJECT_COMPLETE__\n"; } |
     ssh <deploy-host> '
       set -eu
       cd <deploy-dir>
       umask 077
       test -f .env
       incoming=$(mktemp .env.relay-input.XXXXXX)
       next=
       cleanup() {
         rm -f "$incoming"
         if test -n "$next"; then rm -f "$next"; fi
       }
       trap cleanup EXIT
       next=$(mktemp .env.relay-next.XXXXXX)
       cat > "$incoming"
       prefixes="GITHUB NOTION SLACK GOOGLE LINKEDIN ASANA HUBSPOT"

       awk -v prefixes="$prefixes" "
         BEGIN {
           n = split(prefixes, names, \" \")
           for (i = 1; i <= n; i++) {
             expected[names[i] \"_CLIENT_ID\"] = 1
             expected[names[i] \"_CLIENT_SECRET\"] = 1
           }
         }
         done { exit 1 }
         /^__RELAY_INJECT_COMPLETE__$/ { done = 1; next }
         /^[[:space:]]*(#|$)/ { next }
         {
           equals = index(\$0, \"=\")
           key = substr(\$0, 1, equals - 1)
           value = substr(\$0, equals + 1)
           if (!equals || !(key in expected) || seen[key]++ ||
               value ~ /^[[:space:]]*$/ || value ~ /op:\/\//) exit 1
           print
         }
         END {
           if (!done) exit 1
           for (key in expected) if (seen[key] != 1) exit 1
         }
       " "$incoming" > "$next"

       prefix_pattern=$(printf "%s" "$prefixes" | tr " " "|")
       awk -v pattern="^[[:space:]]*(export[[:space:]]+)?(${prefix_pattern})_CLIENT_(ID|SECRET)[[:space:]]*=" \
         "\$0 !~ pattern" .env >> "$next"
       backup=$(mktemp .env.relay-backup.XXXXXX)
       cat .env > "$backup"
       mv -f "$next" .env
       printf "Identity environment updated. Protected backup: %s\n" "$backup"
     '
   ```

4. Deploy the reviewed commit:
   `GIT_SHA="$(git rev-parse HEAD)" docker compose up -d --build identity`.
5. Verify without printing a value:
   - Check the required credential pairs are present inside the running
     container and report only which variable names are missing.
   - Unauthenticated POSTs to the GitHub, Slack, Asana, and HubSpot relay token
     routes return HTTP 401. Confirm health returns 200 and the hosted callback
     still returns 302.
6. After the deployment checks pass, delete the exact backup path printed in
   step 3 using `rm -- "$backup"` on the deployment host. The backup contains
   live-equivalent secrets. Keep it only while deciding whether to roll back.
7. Record live QA from a consenting Core account. Check code exchange and a read
   through each MCP server, serialized refresh and replacement-token persistence
   for HubSpot, and refresh plus revocation for Asana. Record build and deployment
   identifiers and outcomes without credential values.

If the update causes a regression, set `backup` to the exact path printed in
step 3 on the deployment host. Restore it atomically and recreate the identity
service at the last good revision.

```sh
restore=$(mktemp .env.relay-restore.XXXXXX)
if cat "$backup" > "$restore" && mv -f "$restore" .env; then
  printf 'Previous environment restored. Recreate the last good service.\n'
else
  rm -f "$restore"
  exit 1
fi
```

Delete the backup after verifying the restored deployment.
For emergency relay shutdown, set `OAUTH_RELAY=0` and recreate the service.
The bounce, OIDC, SIWE, and KYC routes stay available.

LinkedIn uses its own routes, not this relay's endpoints: see
[`OAUTH_LINKEDIN.md`](OAUTH_LINKEDIN.md).
