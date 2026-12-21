# DevOps Request — Deploy `citrate-identity` (auth.citrate.ai)

> **Audience:** the DevOps engineer who owns the droplets + SSH. This is a request +
> runbook to stand up the **Citrate OIDC authority** on a Docker VPS. It is the
> **identity root for every Citrate app** (explorer, dashboard, studio) and is
> currently **blocking client demos** — once it's live at a public HTTPS URL, the
> app team can point their apps at it and demo immediately.
>
> The app is **feature-complete and tested (100 passing tests)**. The only thing
> left is this deployment. You retain full ownership of the droplet, DNS, secrets,
> and backups.

---

## 1. What you're deploying
A long-running **Node.js** service (panva `oidc-provider` + SIWE wallet login). It is
**stateful**, so it is NOT serverless — it runs as a container with **Redis**
(authority state: sessions/grants, SIWE nonces, logout bus) and **Postgres** (KYC
claims). `docker-compose.yml` wires all of it, with **Caddy** terminating TLS.

```
            ┌───────── Caddy (80/443, auto Let's Encrypt) ─────────┐
 client ───▶│  https://auth.citrate.ai  ──▶  identity:3000 (Node)  │
            └──────────────────────────────────┬───────────────────┘
                                   ┌────────────┴────────────┐
                              redis:6379                 postgres:5432
                         (state, nonces, bus)            (KYC claims)
```

Everything is in this repo: `Dockerfile`, `docker-compose.yml`, `Caddyfile`,
`.env.production.example`.

---

## 2. What we need from you (prereqs)
1. **A droplet** — Ubuntu 22.04+ with **Docker + Docker Compose v2**. Sizing: **2
   vCPU / 4 GB RAM / 40 GB disk** is comfortable for demos (it's light; Postgres +
   Redis + Node). 1 GB works but 4 GB is safer.
2. **DNS** — an **A record** `auth.citrate.ai` → the droplet's public IP. (A staging
   host like `auth-staging.citrate.ai` is fine for first demos.) **Set this BEFORE
   `docker compose up`** so Caddy can obtain the TLS cert.
3. **Firewall** — allow **inbound 80 + 443 only**. Do **not** expose Postgres (5432)
   or Redis (6379) publicly — they stay on the internal compose network.
4. **Repo access** — a GitHub deploy key or PAT for `CitrateNetwork/citrate-identity`
   (private).
5. **(Optional) WalletConnect project id** — a free id from https://cloud.reown.com
   enables the mobile/QR wallet connector on the login page (injected wallets work
   without it).

---

## 3. Runbook (≈15 min after DNS propagates)
```bash
# 0) On the droplet, as a deploy user with docker access:
git clone git@github.com:CitrateNetwork/citrate-identity.git
cd citrate-identity

# 1) Create the env file from the template and fill it in (see §4):
cp .env.production.example .env
#    Generate each secret with:  openssl rand -hex 32
#    Required: COOKIE_KEYS, POSTGRES_PASSWORD, REDIS_PASSWORD, KYC_WEBHOOK_SECRET
#    Set: ISSUER_URL + ISSUER_HOST (auth.citrate.ai), EXPLORER_ORIGIN, DASHBOARD_ORIGIN
$EDITOR .env

# 2) Bring it up (builds the image, starts postgres+redis+identity+caddy):
docker compose up -d --build

# 3) Watch it become healthy:
docker compose ps
docker compose logs -f identity   # should log a clean boot (no fail-closed throw)

# 4) Verify (after Caddy gets the cert — give it ~30s on first boot):
curl -s https://auth.citrate.ai/health                              # {"status":"ok"}
curl -s https://auth.citrate.ai/.well-known/openid-configuration    # issuer = https://auth.citrate.ai
curl -s https://auth.citrate.ai/jwks                                # RS256 public keys
```
If `identity` refuses to boot, that's **by design** — `assertProductionConfig`
fail-closes on missing/unsafe `COOKIE_KEYS` / `ISSUER_URL` / `DATABASE_URL` /
`REDIS_URL`. The log line names exactly which one. Fix `.env`, `docker compose up -d`
again.

---

## 4. Environment reference (`.env`)
| Var | Required? | Notes |
|---|---|---|
| `NODE_ENV` | yes | `production` (triggers fail-closed checks) |
| `PORT` | yes | `3000` (matches Dockerfile/healthcheck/compose) |
| `ISSUER_URL` | **yes** | `https://auth.citrate.ai` — public HTTPS, no localhost |
| `ISSUER_HOST` | **yes** | `auth.citrate.ai` — the host Caddy gets a cert for |
| `COOKIE_KEYS` | **yes** | comma-separated, each **≥32 chars**; `openssl rand -hex 32`. Rotate by **prepending** a new key |
| `SESSION_IDLE_TTL_SECONDS` | optional | browser session ends after this long without a sign-in request. Default `1209600` (14 days, unchanged); proposed `43200` (12h) |
| `SESSION_ABSOLUTE_TTL_SECONDS` | optional | browser session ends this long after the last sign-in. Default unset (no limit, unchanged); proposed `604800` (7d). Must be ≥ the idle value; both are capped at `2592000` (30 days); otherwise the authority refuses to boot |
| `ACCOUNT_SESSION_CONTROLS` | optional | `1` = "Sign out" / "Sign out of all sessions" on `/account`, the per-account Session/Grant index in Redis, and `POST /logout {"everywhere":true}` ending them. Unset = none of it, as before |
| `RP_LOGOUT_SEAMLESS` | optional | `1` = `/session/end` with a valid `id_token_hint` for the browser's own account signs out without a confirm click, and confirming always ends the whole browser session. Unset = panva's default confirm page |
| `ORCHARD_SIGNED_OUT_URI` | optional | `1` = register `https://<orchard origin>/join?signed_out=1` as a post-logout URI for the `citrate-orchard-*` clients (needed before the landing site's `ORCHARD_OIDC_END_SESSION=1`). Unset = only `<origin>/` |
| `OIDC_PROMPT_SELECT_ACCOUNT` | optional | `1` = accept `prompt=select_account` (shows the sign-in page so the member can pick the account). Unset = refused, as before |
| `AUTH_ROOT_REDIRECT_URL` | optional | `https://www.citrate.ai/join` = `GET /` redirects there. Must be https; unset = `GET /` is a 404 |
| `EXPLORER_ORIGIN` | **yes** | `https://explorer.citrate.ai` (CORS + redirect_uri) |
| `DASHBOARD_ORIGIN` | **yes** | `https://dashboard.citrate.ai` |
| `STUDIO_ORIGIN` | optional | only if studio runs as a hosted web origin |
| `POSTGRES_USER`/`POSTGRES_PASSWORD`/`POSTGRES_DB` | **yes** | compose builds `DATABASE_URL` from these. (Or set `DATABASE_URL` directly for an external DB.) |
| `REDIS_PASSWORD` | **yes** | compose builds `REDIS_URL` from it. (Or set `REDIS_URL` directly.) |
| `KYC_WEBHOOK_SECRET` | **yes**\* | shared secret for `POST /kyc/_set`,`/kyc/_revoke`; unset = those endpoints disabled |
| `KYC_STATUS_SECRETS` / `KYC_STATUS_SECRET` | for `GET /kyc/status` | per-caller status secrets `name:secret,…` (one per relying service, e.g. `membership:…,treasury-signer:…`) and/or one `KYC_STATUS_SECRET`. **No fallback to `KYC_WEBHOOK_SECRET`**: unset = `/kyc/status` disabled (503), and a status secret equal to the webhook secret also disables it |
| `KYC_SUPER_ADMIN_SUBS` | optional | comma-separated subjects (each also in `KYC_ADMIN_SUBS`) allowed to move a member's verification to a new account (`POST /admin/kyc/move-person`, the console's "Move verification here"). Unset = nobody can (fail closed). Regular KYC admins never can |
| `KYC_SUPER_ADMIN_SELF_MOVE` | optional | `on` lets a super admin move a verification to or from **their own** account, or reset their own verification. Off by default (any other value is off). Switch it on only for a deliberate test of the move on your own accounts, and off again after |
| `CITRATE_RPC_URL` | optional | chain-40204 RPC; enables EIP-1271 (Safe/contract-wallet) logins. EOA + WalletConnect work without it |
| `WALLETCONNECT_PROJECT_ID` | optional | enables the login-page QR/mobile connector (not fail-closed) |
| `LINKEDIN_CLIENT_ID` / `LINKEDIN_CLIENT_SECRET` | optional | LinkedIn app for `GET /oauth/linkedin/start` and `/oauth/linkedin/callback`; either unset = `/start` answers 503. Own 1Password item `identity.linkedin-relay`; see [`docs/OAUTH_LINKEDIN.md`](docs/OAUTH_LINKEDIN.md) |
| `OAUTH_RELAY` | optional | `0` turns the OAuth token relay off (every `/oauth/relay/v1/*` route answers 503). Unset = on |
| `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET` | optional | GitHub connections app for the relay. Either unset = GitHub relay answers 503, never called. Not the `CITRATE_AA_GITHUB_*` login app. Set from 1Password only; see [`docs/OAUTH_RELAY.md`](docs/OAUTH_RELAY.md) |
| `NOTION_CLIENT_ID` / `NOTION_CLIENT_SECRET` | optional | Notion public integration for the relay; same rules as GitHub |
| `SLACK_CLIENT_ID` / `SLACK_CLIENT_SECRET` | optional | Core Slack MCP user app for the relay (approved user scopes only); same rules as GitHub |
| `ASANA_CLIENT_ID` / `ASANA_CLIENT_SECRET`, `HUBSPOT_CLIENT_ID` / `HUBSPOT_CLIENT_SECRET` | optional | Core Asana and HubSpot MCP apps for the relay; same rules as GitHub |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | optional | Core Google Desktop client for the relay (Drive, Sheets, Calendar); same rules as GitHub. Not the `CITRATE_AA_GOOGLE_*` sign-in client |

A verification move also hands the old account's STARK member registration over: its row leaves `stark_member_commitments` (one row per person) so the new account can register its own commitment, and the old leaf's revoke is held in `stark_member_handover_revokes` (created on boot by the STARK attestor, or by the first move that needs it). Nothing is posted on chain until a super admin confirms it (`POST /admin/kyc/move-person/confirm-revoke`, console button "Revoke old leaf"); the confirm queues the revoke once on the attestor outbox and the worker posts it at its next run. Until then the old account's member standing lapses through the KYC gate. Rollback note: rolling back to a build before this one does not restore the `stark_member_commitments` rows a move removed, and held revokes stay pending (unsent) until a build with the confirm route is back.

**Reset verification (super admins, `POST /admin/kyc/reset-person`, console box "Reset verification").** Finds one account by email, identity subject, linked wallet or case id (ambiguous refused) and, in one transaction: marks its verified, pending and created cases `revoked` (kept), releases its one-person record (person, tags, links) so the same document can verify again, and removes its STARK registration with the old leaf revoke held for the same confirm as a move (`/admin/kyc/move-person/confirm-revoke`, keyed by the reset's case id). Refused while a case is on legal hold, while the person is verified on another account, and for the super admin's own account unless `KYC_SUPER_ADMIN_SELF_MOVE=on` (the same switch as the move). Paid membership and any token mint are reported, not changed. Audited as `kyc.person.reset` (hashed person refs, no PII). No new env vars or tables.

\*`KYC_WEBHOOK_SECRET` is only needed when the KYC vendor webhook is wired; safe to
set now so it's ready.

---

## 5. Persistence, backups, security
- **JWKS signing keys** — persisted in the `identity_keys` volume
  (`/app/.keys/jwks.json`, generated on first boot). **Back this volume up.** If it's
  lost, all issued tokens stop verifying and every RP must refetch `/jwks` — a forced
  re-login for everyone. (Future: move to a secrets manager — TD-7.)
- **Postgres** — KYC claims (no PII; only `{status, verified_at, expires_at,
  vendor_ref}`). Back up the `postgres_data` volume (or `pg_dump`).
- **Redis** — AOF persistence is on (`appendonly yes`), password-protected. Holds
  sessions/nonces (ephemeral); a loss just logs users out.
- **Secrets** — the filled `.env` is git-ignored; keep it on the droplet only (or
  your secrets manager). Never commit it.
- **Network** — only 80/443 public; Postgres/Redis are internal to the compose
  network. The app trusts `X-Forwarded-*` (`provider.proxy=true`) so it issues
  correct `https` URLs + Secure cookies behind Caddy/any TLS terminator.

---

## 6. If the droplet already has ingress
If you front services with your own nginx/Caddy/Traefik, **delete the `caddy`
service** from `docker-compose.yml`, publish `identity`'s port internally, and point
your proxy at it — forwarding `X-Forwarded-Proto/Host`. The app already trusts those
headers.

---

## 7. App-team coordination (not your task, for context)
Once live, the app team sets, in explorer/dashboard/studio:
`NEXT_PUBLIC_OIDC_ISSUER=https://auth.citrate.ai`, `OIDC_ISSUER`, `OIDC_JWKS_URL=
https://auth.citrate.ai/jwks`, client_id, scopes. Their redirect URIs
(`${origin}/auth/callback`) are already registered via `EXPLORER_ORIGIN` /
`DASHBOARD_ORIGIN`. See `citrate-explorer/AUTH_HANDOFF.md`.

---

## 8. Ops
- **Health/uptime:** point your monitor at `GET /health` (200 `{status:"ok"}`; also
  reports `redis`/`db` booleans).
- **Logs:** `docker compose logs -f identity` (and `caddy`).
- **Update:** `git pull && docker compose up -d --build`.
- **Rollback:** `git checkout <prev> && docker compose up -d --build` (or redeploy a
  pinned image).
- **Scaling (later):** it's HA-ready — Redis-backed state means you can run multiple
  `identity` replicas behind Caddy/an LB. Single instance is fine for demos.

---

## 9. Sponsored operations: what the sponsor and the gate must be set to
Identity sends operations from its own accounts through `citrate-bundler` (gate, bundler,
sponsor): the attestor account (STARK member-tree root posts, and the fallback mint when that
path is on) and, when `FAUCET_STARTER=on`, the starter faucet account. All of them are built by
one function (`src/sbt/sponsored-op.ts`), so the settings below hold for every one.

Names only; values live in the deploy books and 1Password, never here.

**On identity (`.env`):**

| Var | Notes |
|---|---|
| `SBT_ATTESTOR_ACCOUNT` | the attestor account. The sponsor's `SPONSOR_ATTESTOR_ACCOUNT` must be this same address |
| `SBT_ATTESTOR_FACTORY_DATA` | the account's `createAccount(cfg, userSalt)` calldata. Identity sends it to the gate on every bundler call (header `x-citrate-pq-account-creation`) and names it to the sponsor; the boot refuses a value that does not create `SBT_ATTESTOR_ACCOUNT` |
| `SBT_MINT_BUNDLER_URL`, `SBT_MINT_SPONSOR_URL`, `SBT_MINT_PAYMASTER` | the gate URL, the sponsor URL and the block-0 paymaster. Identity signs only for this paymaster |
| `FAUCET_STARTER_ACCOUNT`, `FAUCET_STARTER_FACTORY_DATA` | the same pair for the faucet account, when the faucet is on |

**On the sponsor (`citrate-bundler` `.env`; see that repo's `DEPLOY.md`):**

| Var | What identity needs from it |
|---|---|
| `SPONSOR_ATTESTOR_ACCOUNT` | set, and equal to `SBT_ATTESTOR_ACCOUNT`. Without it the attestor shares the general per-account hourly limit and its retries can use it up |
| `SPONSOR_ATTESTOR_LIMIT_PER_HOUR` | the attestor's own hourly limit. A retried root post is counted again |
| `SPONSOR_ATTESTOR_MAX_FEE_PER_GAS_WEI` | at or above the gas price the node answers (`eth_gasPrice`). Identity names that price for both fee fields; a ceiling below it refuses every attestor operation |
| `SPONSOR_ATTESTOR_MAX_COST_PER_OP_WEI` | must clear two floors, and the larger one decides: the sponsor's own boot minimum, and (10,000,000 + `SPONSOR_PM_VERIFICATION_GAS` + `SPONSOR_PM_POSTOP_GAS`) x the node's `eth_gasPrice`. The second floor exists because the sponsor prices the first (stub) request of every operation, and that request declares 10,000,000 verification gas for the estimate. A cap below it refuses every attestor operation. The paymaster's on-chain `maxCostPerOp` must clear it too. Not above `SPONSOR_DAILY_BUDGET_WEI` |
| `SPONSOR_MAX_COST_PER_OP_WEI` | with the faucet on: the general cap must clear the same floor, (10,000,000 + the two paymaster gas settings) x the node's `eth_gasPrice`, for the faucet's operations |
| `SPONSOR_ALLOW_RULES` | an `attestor-registry` rule (the registry's `commit` and `revoke`, senders = the attestor). The faucet's rule, when the faucet is on, is described in `citrate-bundler` |
| `SPONSOR_PM_VERIFICATION_GAS` | any value in the sponsor's range (up to 2,000,000). Identity signs over the paymaster verification gas the sponsor answers up to 2,000,000, so the value a member's mint needs also serves identity's own operations |
| `SPONSOR_PM_POSTOP_GAS` | at most 100,000 (the default is 0). Above that identity refuses to sign its own operations |

**Checks after a change to any of these (read-only):**

- `GET /health` on identity: `starkAttestor.state` is `ok`, and after the next registration
  `lastPostAt` appears. A cost cap below the floor above shows as `degraded` with
  `root_post_failed` on every post. `degraded` with `root_post_failed` names the sponsor's or the bundler's
  answer; see [`docs/STARK_ATTESTOR_RUNBOOK.md`](docs/STARK_ATTESTOR_RUNBOOK.md).
- The numbers the node, bundler, gate, sponsor and the member app must agree on for a mint
  (per-operation cap, bundle limit, block ceiling) are owned by `citrate-bundler` and
  `citrate-core`; identity enforces none of them.

---

**Bottom line:** provision the droplet + DNS + firewall, fill `.env` (4 secrets +
the issuer/origins), `docker compose up -d --build`, verify `/health` + discovery
over HTTPS. Then the demos are unblocked. Ping the app team with the live issuer URL.

## 9. Outbound TLS: the hybrid post-quantum group is required

The server's own calls to the chain RPC (`CITRATE_RPC_URL`, `CITRATE_PQ_ACCOUNT_RPC_URL`,
`CITRATE_AA_RPC_URL`, `PQ_RECOVERY_RPC_URL`), to the bundler and sponsor
(`SBT_MINT_BUNDLER_URL`, `SBT_MINT_SPONSOR_URL`) and to AWS STS and KMS (the recovery guardian
keys) go through `src/pq-tls.ts`: TLS 1.3 offering only the `X25519MLKEM768` group. An endpoint
that does not offer it is refused; there is no classical fallback and no setting that enables
one. Plain http is accepted only for a loopback, link-local or private address (a local devnet
node, the AWS metadata endpoints).

A setting the transport would refuse (plain http to a host that is not loopback, link-local or
private; another scheme) stops the start with a message that names the setting.

Before deploying a build that carries this, and after any change of region or endpoint, run the
read-only probe where the service runs (handshake only; it sends no request and reads no
credential):

```bash
docker compose exec identity node dist/pq-tls-probe.js
# PASS    sts.<region>.amazonaws.com:443 TLSv1.3 X25519MLKEM768
# PLAIN   <SETTING> 127.0.0.1 (plain http to a local address: allowed, nothing to negotiate)
# REFUSED <SETTING> is plain http to <host>, ...          (only when a setting is wrong)
# RESULT: PASS (n of n endpoints will be accepted by the transport: ...)
```

Exit 0 means every endpoint the environment names will be accepted by the transport. Exit 1
names the endpoint or the setting that would be refused: do not deploy until it is fixed (for
one of our own hosts, its TLS configuration; for a vendor endpoint, its region or address; for
a setting, its URL).

If an endpoint stops offering the group after the deploy, the feature behind it refuses and
says so in the log (`PqTlsError`, with the host): account recovery for STS and KMS; contract
wallet sign-in checks, PQ account reads, minting and the attestor for the chain RPC, the
bundler and the sponsor. Sign-in itself stays up. There is no setting that turns the
requirement off. The two ways back are: fix the endpoint (ours: restore its TLS configuration;
a vendor's: move to a region or address that offers the group, then run the probe), or run the
previous image until it is fixed (`docker tag <rollback tag> ...; docker compose up -d identity`).

To notice before members do, run the probe on a schedule on the host and alert on a non-zero
exit, for example every 15 minutes from cron:

```bash
*/15 * * * * cd <deploy dir> && docker compose exec -T identity node dist/pq-tls-probe.js >/var/log/citrate-pq-probe.log 2>&1 || logger -p user.err -t citrate-pq-probe "hybrid TLS probe failed: see /var/log/citrate-pq-probe.log"
```

The treasury signer (`services/treasury-signer`, its own image) follows the same rule for its
chain RPC through `pq-tls.mjs`.
