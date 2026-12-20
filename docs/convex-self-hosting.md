# Self-hosting Convex (FreeSocks Control Plane)

The control plane runs entirely on a **self-hosted Convex backend** (the
`convex/` functions + HTTP router) plus a static Svelte SPA. The previous
Hono/Cloudflare-Workers stack has been removed. See **§6** for the fresh-deploy
cutover runbook and **§7** for the reverse proxy that serves the SPA.

## Prerequisites

- Docker (Compose v2)
- `bun install` installs the `convex` CLI

## 1. Configure the backend

The docker-compose stack lives at the repo root (`docker-compose.yml`, project
name `fcp`). Its config is `.env.docker` (kept separate from `.env` / `.env.local`,
which Vite and the Convex CLI load):

```sh
cp .env.docker.example .env.docker
openssl rand -hex 32          # paste the result into INSTANCE_SECRET in .env.docker
```

## 2. Start the backend + dashboard

```sh
bun run selfhost:up
```

- Backend API → http://127.0.0.1:3210
- HTTP actions → http://127.0.0.1:3211
- Dashboard → http://localhost:6791

Data persists in the `fcp_data` Docker volume (SQLite). Set `POSTGRES_URL` in
`.env.docker` to move to Postgres when single-box write throughput is outgrown.

## 3. Point the CLI at the backend

```sh
bun run selfhost:env          # generates an admin key + writes .env.local for you
```

This writes `.env.local` (gitignored) with `CONVEX_SELF_HOSTED_URL` +
`CONVEX_SELF_HOSTED_ADMIN_KEY` (and the `VITE_CONVEX_*` URLs the SPA uses from P9).

> **Do not** run a bare `convex dev` and pick **"Start without an account (run
> Convex locally)"**: that boots a _separate_ CLI-managed backend (on a
> different port) instead of this docker one, and writes a conflicting
> `CONVEX_DEPLOYMENT` into `.env.local` (you'll then hit
> _"CONVEX_SELF_HOSTED_URL … must not be set when CONVEX_DEPLOYMENT is set"_).
> Always run the step above first; `.env.local` must contain the
> `CONVEX_SELF_HOSTED_*` vars and **no** `CONVEX_DEPLOYMENT`.

## 4. Deploy functions + schema

```sh
bun run convex:dev            # watch mode: pushes convex/ and writes convex/_generated
# one-shot:
bunx convex dev --once
```

For CI / non-interactive deploys: `bun run convex:deploy`.

## 5. Function environment variables

Convex functions read config from **deployment** env vars (separate from the
SPA's build-time `VITE_*`). Set with `bunx convex env set NAME value` (or the
dashboard → Settings → Environment Variables). `bunx convex env list` shows what's set.

**Required for a functioning deploy:**

| Var                                              | Used by                                                                                                                                                                                                                         |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SESSION_SIGNING_KEY`                            | member `fs_session` cookie HMAC: `openssl rand -hex 32`                                                                                                                                                                         |
| `ADMIN_SESSION_SIGNING_KEY`                      | admin `fs_admin_session` cookie HMAC: `openssl rand -hex 32`                                                                                                                                                                    |
| `ADMIN_BOOTSTRAP_SECRET`                         | first-run admin passkey bootstrap gate: `openssl rand -hex 32`                                                                                                                                                                  |
| `IP_HASH_SALT`                                   | HMAC salt for free-tier IP keying + login rate-limit: `openssl rand -hex 32`                                                                                                                                                    |
| `EDGE_MARK_PEPPER`                               | optional: HMAC pepper for the origin block detector's per-member-per-window dedupe mark (`docs/edges.md`); falls back to `IP_HASH_SALT`. `openssl rand -hex 32`                                                                 |
| `EDGE_SIMULATOR_ALLOW`                           | test deployments only, never production: `simulate-blocks` accepts test block evidence for the block detector (`docs/edges.md` "Simulating a block on a test deployment"). Unset it with `convex env remove`                    |
| `EDGE_PROBE_GLOBALPING_TOKEN`                    | optional env fallback for the Globalping probe token (normally a write-only setting under Admin → Telemetry → Probes)                                                                                                           |
| `EDGE_PROBE_RIPEATLAS_KEY`                       | optional env fallback for the RIPE Atlas probe key (same)                                                                                                                                                                       |
| `ACCOUNT_ID_PEPPER`                              | keyed-hash pepper for account numbers (a leaked hash column is useless without it): `openssl rand -hex 32`. **Set once before launch; changing it invalidates every account number.**                                           |
| `CAP_API_ENDPOINT`, `CAP_SITE_KEY`, `CAP_SECRET` | self-hosted **Cap** captcha siteverify (free issuance + account login). `CAP_API_ENDPOINT` is the backend-internal Cap URL (e.g. `http://cap:3000`); `CAP_SECRET` is the site key's secret. Replaced Cloudflare Turnstile (W1). |
| `WEBAUTHN_RP_ID`                                 | passkey RP id = the bare domain (e.g. `freesocks.org`)                                                                                                                                                                          |
| `WEBAUTHN_ORIGIN`                                | allowed page origin(s), comma-separated (e.g. `https://app.freesocks.org`)                                                                                                                                                      |

(Backend connection config is no longer required env: it lives per-instance in the
`backendServers` table, managed in the admin CMS. See `REMNAWAVE_*` below for the
optional one-time bootstrap.)

> **Beta compose stack:** the in-stack `deployer` **auto-generates the five
> pure-random secrets** above (`SESSION_SIGNING_KEY`, `ADMIN_SESSION_SIGNING_KEY`,
> `ADMIN_BOOTSTRAP_SECRET`, `IP_HASH_SALT`, `ACCOUNT_ID_PEPPER`) once and persists
> them in the deployment env — leave them as `CHANGE_ME` in `.env.convex` to use
> that. It never regenerates an already-set value. The deployer prints the
> generated `ADMIN_BOOTSTRAP_SECRET` (for the first passkey) in its log on every
> deploy; it's also visible on the dashboard's env screen. (A bare
> `bunx convex env get` from the host shell fails — see the note below.) A
> standalone `bunx convex deploy` (no compose) still needs them set manually.

> **Which file, and applying a change later.** Every var in this section is a Convex
> **deployment** env var and belongs in **`.env.convex`** (the deployer pushes each one
> via `convex env set` on `up`). Compose/build config — ports, `INSTANCE_SECRET`,
> `POSTGRES_PASSWORD`, the `VITE_FS_*` build pins, backup creds — belongs in `.env.beta`
> instead; a deployment var placed there will **not** reach the backend. `.env.convex.example`
> lists every deployment var (optional ones commented). To change one after the first deploy,
> edit `.env.convex` and re-run just the deployer:
>
> ```sh
> docker compose -f docker-compose.stack.yml --env-file .env.beta up -d --no-deps --force-recreate deployer
> docker compose -f docker-compose.stack.yml --env-file .env.beta logs --tail=50 deployer   # look for: env set <KEY>  →  [deploy] OK
> ```
>
> A bare `bunx convex env set` from the host shell fails with _"No CONVEX_DEPLOYMENT set"_ — the
> self-hosted CLI creds (URL + admin key) live in the stack, not your shell, so drive env changes
> through the deployer (or a `docker compose run --rm --no-deps --entrypoint bash deployer` shell
> that exports the admin key from `/keys/admin_key`).

**Optional / feature-gated:**

| Var                                                                                                                                                                                                                                             | Default                              | Used by                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ENVIRONMENT`                                                                                                                                                                                                                                   | `production`                         | set to `development` ONLY for local http (drops the cookie `Secure` flag)                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `WEBAUTHN_RP_NAME`                                                                                                                                                                                                                              | `FreeSocks Admin`                    | admin passkey display name                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| `WEBAUTHN_RP_NAME_MEMBER`                                                                                                                                                                                                                       | `FreeSocks`                          | member (opt-in) passkey display name — members and admins register against the same RP ID but see different names                                                                                                                                                                                                                                                                                                                                                                                         |
| `CAP_PUBLIC_ENDPOINT`                                                                                                                                                                                                                           | `/cap`                               | same-origin path the browser Cap widget posts challenges to (Caddy proxies it to the `cap` service); echoed to the SPA via `/api/v1/config` with `CAP_SITE_KEY`                                                                                                                                                                                                                                                                                                                                           |
| `CAP_DEV_BYPASS`                                                                                                                                                                                                                                | unset                                | LOCAL DEV ONLY (requires `ENVIRONMENT=development`): treat every captcha token as valid so the flows work without a Cap server. Double-gated; prod ignores it.                                                                                                                                                                                                                                                                                                                                            |
| `TRUSTED_PROXY`                                                                                                                                                                                                                                 | unset                                | legacy alias for `TRUSTED_PROXY_HOPS=1` — set `true` when Caddy is the public edge (topology (a)) and overwrites `X-Forwarded-For`. **Required behind a single Caddy** — unset (and no `TRUSTED_PROXY_HOPS`) means anonymous-issuance fails closed with `freetier.ip_unresolved`.                                                                                                                                                                                                                         |
| `TRUSTED_PROXY_HOPS`                                                                                                                                                                                                                            | unset (`TRUSTED_PROXY=true` ≡ 1)     | integer ≥1: trusted appending reverse-proxy hops counted from the RIGHT of `X-Forwarded-For`. `1` = Caddy is the edge; `2` = one proxy fronts Caddy (Pangolin / CF Tunnel / ngrok / LB — also set the compose var `CADDY_TRUSTED_PROXIES` on the `web` service to that peer's IP/CIDR); +1 per extra hop. Wins over `TRUSTED_PROXY`; garbage/<1 → fail closed. Verify via `GET /api/v1/admin/client-ip`. See `docs/beta-deploy.md` §"Client IP".                                                          |
| `CF_FRONTED`                                                                                                                                                                                                                                    | unset                                | set `true` ONLY when a real Cloudflare edge fronts the origin AND the origin rejects direct (non-CF) traffic. Makes the backend trust `cf-connecting-ip`. In the default Caddy-direct topology leave it UNSET — a client-supplied `cf-connecting-ip` is otherwise spoofable. See `docs/threat-model-cdn-blinding.md`.                                                                                                                                                                                     |
| `POP_EXPECTED_HOST`                                                                                                                                                                                                                             | unset                                | v2 PoP cross-vhost host check; defaults to `WEBAUTHN_ORIGIN`'s host when unset. Set if the public host differs from the WebAuthn origin.                                                                                                                                                                                                                                                                                                                                                                  |
| `FCP_NODE_API_ORIGIN`                                                                                                                                                                                                                           | unset                                | The address nodes talk to FCP at when the member-facing origin is behind a CDN (https; a direct or tailnet name). The installer, its install command and the node role's `fcp_api_url` use it, and the installer and code exchange answer only through the Caddyfile's node site (`docs/servers.md` "Installing a node with one line").                                                                                                                                                                   |
| `POP_REQUIRED`                                                                                                                                                                                                                                  | unset                                | CDN-blinding Phase 2: set `true` (after the client soaks) to reject legacy cookie-only sessions and require proof-of-possession. Sessions already bound to a PoP key always enforce it regardless. Watch the admin dashboard's _Session protection_ card (`statusSummary.pop.readyToEnable`) for readiness before flipping. Already flipped on beta (2026-07). See `docs/threat-model-cdn-blinding.md`.                                                                                                   |
| `DEV_MOCK_BACKEND`                                                                                                                                                                                                                              | unset                                | LOCAL DEV ONLY: set `true` (requires `ENVIRONMENT=development`) to issue synthetic subscriptions without a real Remnawave/Outline, so the get-account flow works locally. Double-gated; a `production` deployment ignores it. NEVER in prod.                                                                                                                                                                                                                                                              |
| `REMNAWAVE_BASE_URL`, `REMNAWAVE_API_TOKEN`                                                                                                                                                                                                     | none                                 | One-time bootstrap only: `seed:seedCutover` seeds the primary Remnawave instance into `backendServers` from these if set. After cutover, manage instances in the admin CMS (Servers -> Backends) and remove these. A fresh install can skip them and add every instance in the CMS.                                                                                                                                                                                                                       |
| `FREE_TIER_DAILY_CAP`                                                                                                                                                                                                                           | —                                    | **Removed.** The per-IP/day free-account cap is now the admin-tunable `freetier.create` rate-limit policy (default 3), editable in the admin CMS → Rate limits (no deploy needed).                                                                                                                                                                                                                                                                                                                        |
| `SUBSCRIPTION_RETENTION_DAYS`                                                                                                                                                                                                                   | `90`                                 | retention for long-`deleted` subscription rows (history only; the backend user is already gone). Other `*_RETENTION_DAYS` knobs: `AUDIT` (180), `WEBHOOK` (90), `TIER_HISTORY` (365).                                                                                                                                                                                                                                                                                                                     |
| `FREE_TIER_EXPIRY_DAYS`                                                                                                                                                                                                                         | —                                    | **Removed.** The free-account lifetime is now the admin-tunable `freetier.expiryDays` setting (default 90), editable in the admin CMS → Settings (no deploy). Drives both the issued key's backend expiry and the cleanup sweep.                                                                                                                                                                                                                                                                          |
| `WEBHOOK_SIGNING_SECRET`                                                                                                                                                                                                                        | none                                 | HMAC for `POST /api/webhooks/billing` (the billing seam). **Required once a billing portal posts webhooks**; while unset the endpoint answers a distinct `503 webhook.not_configured` (never a misleading 400). Day-1 paid upgrades use admin-minted membership codes, which don't need this.                                                                                                                                                                                                             |
| `PUBLIC_BASE_URL`                                                                                                                                                                                                                               | none                                 | the deployment's public origin (e.g. `https://beta.freesocks.org`); the backend builds absolute IPN + success/cancel URLs from it. **Required for any self-service billing rail.** See `docs/billing.md`.                                                                                                                                                                                                                                                                                                 |
| `NOWPAYMENTS_API_KEY`, `NOWPAYMENTS_IPN_SECRET`, `NOWPAYMENTS_API_URL`                                                                                                                                                                          | API_URL=`https://api.nowpayments.io` | crypto rail. The key creates invoices; the IPN secret verifies callbacks (HMAC-SHA512). **Required once the NOWPayments rail is enabled in Admin → Billing**; while the IPN secret is unset `/api/webhooks/nowpayments` answers `503 billing.not_configured`. See `docs/billing.md` for the USD off-ramp.                                                                                                                                                                                                 |
| `BTCPAY_API_URL`, `BTCPAY_STORE_ID`, `BTCPAY_API_KEY`, `BTCPAY_WEBHOOK_SECRET`                                                                                                                                                                  | none                                 | self-hosted Bitcoin rail (on-chain + Lightning) via the operator's own BTCPay Server — so there is no default API URL. Required once the BTCPay rail is enabled; while the webhook secret is unset `/api/webhooks/btcpay` answers `503 billing.not_configured`. The API key needs **both** `btcpay.store.cancreateinvoice` and `btcpay.store.canviewinvoices` (the settle cross-check reads the invoice back). Minimum server version **2.4.2**. See `docs/billing.md` + `docs/btcpay-server-runbook.md`. |
| `STRIPE_API_KEY`, `STRIPE_WEBHOOK_SECRET`                                                                                                                                                                                                       | none                                 | card rail (Phase 2). Required once the Stripe rail is enabled.                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| `PAYPAL_CLIENT_ID`, `PAYPAL_SECRET`, `PAYPAL_WEBHOOK_ID`, `PAYPAL_API_BASE`                                                                                                                                                                     | none                                 | PayPal rail (Phase 3). Required once the PayPal rail is enabled. `PAYPAL_API_BASE` = `https://api-m.paypal.com` (live) or the sandbox host.                                                                                                                                                                                                                                                                                                                                                               |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_WEBHOOK_SECRET`                                                                                                                                                                                                 | none                                 | Optional fallbacks for the Telegram gift shop (docs/billing.md § "Telegram gift shop"). Prefer Admin → Billing → Telegram gift shop: paste the BotFather token there (write-only), and **Register webhook** makes the secret Telegram echoes in `x-telegram-bot-api-secret-token`. A saved value wins. While no secret is set `POST /api/webhooks/telegram` answers `503`.                                                                                                                                |
| `BILLING_PENDING_TTL_HOURS`, `BILLING_ORDER_RETENTION_DAYS`                                                                                                                                                                                     | `48`, `365`                          | abandoned-checkout expiry window + terminal-order retention.                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| `FS_SERVER_HPKE_SK`, `FS_MANIFEST_SK`, `FS_MANIFEST_SK_PQ`                                                                                                                                                                                      | Generated                            | `FS_SERVER_HPKE_SK` (with the matching `VITE_FS_SERVER_HPKE_*` pins in the browser app) is required for sealed signup and first-admin enrollment. The manifest keys turn on signed epoch keys: they need the HPKE epoch store, and a build with `VITE_FS_MANIFEST_PK` refuses to seal without a live epoch. See [Secrets](secrets.md).                                                                                                                                                                    |
| `WEBAUTHN_CHALLENGE_RETENTION_DAYS`                                                                                                                                                                                                             | `1`                                  | retention (days past `expiresAt`) for consumed/expired passkey challenge rows before the daily sweeps delete them.                                                                                                                                                                                                                                                                                                                                                                                        |
| `EDGE_RETENTION_DAYS`, `EDGE_ROTATION_RETENTION_DAYS`, `PANEL_OP_RETENTION_DAYS`, `SNI_ROLLOUT_RETENTION_DAYS`, `EDGE_SETUP_RUN_RETENTION_DAYS`, `ACTIVATION_RUN_RETENTION_DAYS`, `EDGE_HOST_HIDE_RETENTION_DAYS`, `PORT_CHANGE_RETENTION_DAYS` | `30`, then `90` each                 | retention of destroyed edges, terminal rotations and the servers/edges workflow rows (ledger ops, name rollouts, setup and activation runs, released Host hides, port changes). A row something still reads is never deleted (`docs/edges.md` "Reconcile cron", Retention).                                                                                                                                                                                                                               |
| `MAINTENANCE_HOLD_RETENTION_DAYS`, `OBLIGATION_RETENTION_DAYS`                                                                                                                                                                                  | `90` each                            | retention of released maintenance holds and settled obligations (an open hold, an outstanding obligation and the confirmed create of an origin name's DNS record are never deleted).                                                                                                                                                                                                                                                                                                                      |
| `MEMBERS_JOIN_URL`, `MEMBERS_ACCOUNT_URL`                                                                                                                                                                                                       | none                                 | optional member-portal links surfaced in `/api/v1/config`                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| `DONATE_URL`, `CONTACT_URL`                                                                                                                                                                                                                     | none                                 | optional links surfaced in `/api/v1/config`: the renew/upgrade callouts point lapsed/expiring members at `DONATE_URL` (e.g. `https://unredacted.org/donate`) with `CONTACT_URL` (`https://unredacted.org/contact`) as the secondary CTA                                                                                                                                                                                                                                                                   |
| _(S3 subscription mirrors — see the note below the table)_                                                                                                                                                                                      | n/a                                  | **Moved to the DB.** Mirror buckets are configured in the admin CMS (Admin → Storage), not env. No `S3_*` env vars remain.                                                                                                                                                                                                                                                                                                                                                                                |

The SPA build reads `VITE_CONVEX_SITE_URL` (the public HTTP-actions origin that
`/api` is proxied to). Backend instance connection config (Remnawave `baseUrl` +
`apiToken`, Outline `apiUrl`) lives per-row in the `backendServers` table (admin
CMS, Servers -> Backends), never in env. The `REMNAWAVE_*` vars only seed the first
Remnawave instance at cutover. Likewise, **S3 subscription-mirror buckets** live
per-row in the `mirrorProviders` table (admin CMS, "Storage mirrors"), each with
its own `secretAccessKey` (stored server-side, never returned) and optional
preferred country codes. Mirrors are **opt-in + lazy**: a member who can't reach
the normal subscription URL provisions one (country-tiered, capped by the
`mirror.maxPerUser` admin setting in CMS → Settings, default 3); nothing is mirrored
proactively. Country tiering reads `CF-IPCountry` to prefill the picker, so it only
helps when **`CF_FRONTED=true`** (otherwise the member just selects their region) —
the code is transient and never stored. A mirror bucket must allow anonymous reads of
objects and deny anonymous listing (the provider's Test connection checks both). See
`docs/mirrors.md` and `docs/threat-model-cdn-blinding.md`.

### Node runtime for `"use node"` actions

Actions that use npm SDKs (`convex/relayProviderOps.ts`, `convex/relayProbeOps.ts`, …) run on the backend image's `/usr/bin/node`. Upstream
(`ghcr.io/convex/convex-backend`) installs the exact version in that repo's `.nvmrc` and does
not follow Node security releases (22.22.2 from March 2026 was still current upstream when
22.23.4 shipped in October; the pinned release's 24.22.3 is behind the 24.24.0 security
release), so the stack builds `docker/convex-node/`: the pinned Convex
image with the official binary from a pinned `node:<x.y.z>-bookworm-slim` image copied over it.
The dashboard, a Node server, gets the same overlay; `keygen` runs no Node and stays on the
plain image. The overlay pin stays on the major in upstream's `.nvmrc` (the re-pin PR says when
that major moves or passes the overlay): Node 24 since the npm 1.51.1 anchor, whose `.nvmrc` is
24.22.3; it was Node 22 up to the npm 1.48.0 anchor. Dependabot ignores majors there, so the
re-pin PR that crosses a major moves the overlay by hand. That folder has its own Dependabot entry, checked
every day (`.github/dependabot.yml`), so a Node release, security or not, reaches a PR within a
day; GitHub's advisory database never covers the Node runtime, so no security update would.
An end-of-life Node line gets no security releases, so `convex-release-watch.yml` fails from 90
days before the overlay major's end (Node 24 ends 2028-04-30). The deploy entrypoint runs
`bunx convex run netOps:runtimeInfo` before `convex deploy` (when the running
deployment already has it) and again after, and fails when the runtime is below the highest
`engines.node` floor among the node-action dependencies (`scripts/node-floor.mjs`;
`DEPLOY_SKIP_NODE_FLOOR=true` bypasses). The observed version is shown on the admin dashboard.

**Every non-test file under `convex/` is a bundler entry point**, not only the files that
export functions: the CLI skips `_generated/`, `schema.ts` and names with more than one dot
(`*.test.ts`, `*.d.ts`) and bundles the rest for the V8 isolate unless the file starts with
`'use node';`. A helper under `convex/lib/` that imports a Node built-in (`node:tls`,
`node:http2`, …) or a dependency that requires one therefore needs the directive itself, and
must be imported only from other `"use node"` modules (a pure helper shared with queries and
mutations belongs in a separate file without the directive). The converse holds too: a
`"use node"` module may define actions only; a query or mutation it needs goes in an isolate
module and is reached through `ctx.runQuery`/`ctx.runMutation`. `bun run convex:bundle-check`
(`scripts/convex-bundle-check.mjs`) reproduces the deploy's isolate/node bundle split offline
with the CLI's own esbuild and runs in CI, so this fails on the pull request rather than in
`docker/deploy-entrypoint.sh`.

### Background work in lanes

The backend runs every function kind from a small pool (`APPLICATION_MAX_CONCURRENT_*`, 16
each in `docker-compose.stack.yml`, except V8 actions at 128; HTTP actions share the V8-action
pool and hold a slot for their whole life, so a full pool makes every `/api` call wait before it
starts), and it runs at most
`SCHEDULED_JOB_EXECUTION_PARALLELISM` scheduled jobs at once (upstream default 8, not set
here), first due first. A cron that schedules one job per row fills both: member requests wait
for a permit (and fail after 5 s for a query or mutation, 10 s for an action), and every other
scheduled job, including ones a member's request started, queues behind the burst. So
background work over many rows runs in a bounded lane instead:

- **One driver per pass, a few rows in flight** (`convex/lib/lanes.ts` `inLanes`): it starts
  rows while under its budget and schedules itself again with what is left. A row that throws
  is counted and skipped; the rest still run.
  - `edge-latency`: `edgeLatency.refreshLocations`, 2 locations at a time (mutations), 60 s
    per driver run. Its rows are durable (pending lanes in `appState`, each taken off by the
    row's own job), because a lost row would skip a window for good; the next tick resumes a
    pass whose driver died.
  - `mirror-verify`: the rewrites one run asks for go to `storage.rewriteVerified`, one V8
    action rewriting 2 keys at a time, 90 s per driver run. Every mirror action holds one
    V8-action slot and starts no other action: it fetches the backend bodies in its own run
    (`backends.fetchSubscriptionContentIn`), never through `ctx.runAction`.
- **A dispatch gate for long actions**: a probe run is handed to its executor
  (`probeOps.execute`, which waits on the source for up to 150 s) only by
  `probes.dispatchRun`, which marks it running when fewer than `PROBE_LANES` (4) run and
  otherwise asks again 5 s later, due from then (waiting never counts against the run's 10-minute
  timeout). Every probe goes through it, whoever asked (the `edge-probe`
  cron, the detector, an admin, a qualification). A run marked running more than 4 minutes ago
  holds no lane: its executor died, and the stuck-run sweep settles it.
- **Paged chains** for deletes and other sweeps (`retention.ts`, `probes.sweepFinished`): one
  page per job, the next scheduled by the last.

A new cron that touches many rows uses one of these, never `ctx.scheduler.runAfter` in a loop
over rows. We do not use `@convex-dev/workpool`: these three patterns cover the lanes in
about 100 lines, with no component, no extra dependency and no extra tables to deploy.

### Module weight

The backend evaluates a function's whole module graph in a fresh V8 context on **every call**:
the compiled code is cached, but the top level of every module the function's file reaches
runs again each time. So anything a module builds at load (a zod schema, a table derived from
one, a registry of either) costs CPU on every call of every function that can reach it, whether
the call uses it or not.

The delivery path (`deliveryContext`, `subscriptions`, `edgeRender` and the rest) once reached
about 18,000 zod schema constructions per evaluation, so a query that read one document cost
many times its database work, and each subscription fetch makes about a dozen such calls. Most
of it came from two client contracts (`servers.ts`
and `sni.ts`, hundreds of schemas each) imported for one constant and three slug helpers, plus
the provider template, Remnawave response and edge account-settings schemas, all built at load.

The rules:

- **Backend code imports only types from a schema-heavy contract.** A constant or helper the
  backend needs lives in a zod-free file beside it (`serverTimings.ts`, `sniRules.ts`,
  `privateDelivery.ts` in `src/shared/contracts/`), re-exported by the contract so the SPA's
  imports do not change. Request bodies the HTTP routes validate with live the same way in
  `serverRequests.ts` and `sniRequests.ts`: `http.ts` evaluates every route module on every
  HTTP request, subscription fetches included.
- **Schemas the backend uses build on first use**: `lazy(() => z.object(...))` and
  `lazyRecord({ key: () => ... })` from `convex/lib/lazy.ts`, called as `Schema()` where it is
  used. A value is built at most once per evaluation.
- **The delivery path loads only what it uses.** The modules a subscription fetch runs
  (`deliveryContext`, `subscriptions`, `edgeRender`, `freedomDelivery`, `edgeLanes`,
  `edgeTrust`) load no zod and none of the hub modules whose graphs reach most of the
  backend (`nodeIntents`, `relays`, `relayListeners`, `backendSetup`, the backend registry,
  the provider templates, the edge account settings). A helper they need from a hub lives in
  a light module the hub re-exports: `lib/backend/nodeReads.ts`, `lib/edges/relayReads.ts`,
  `lib/edges/providerFacts.ts`, `lib/edges/locationKey.ts`, `lib/edges/costTies.ts`.
- `convex/moduleWeight.test.ts` bundles the hot modules the way the CLI does: the delivery
  path must bundle no zod and no hub; other hot modules are evaluated once and the zod
  schemas they build counted against a budget; and a new value import from a schema-heavy
  contract is refused. A failure there is fixed with one of the rules above, not by raising
  a budget or listing an exception.

What costs is code that RUNS at load, not code size. Measured locally on the pinned Convex
backend image, idle, CPU per call: an empty module 0.8 ms; 2.2 MiB of code inside a function
that never runs, 700 KiB of word-list data or 12,000 plain constants, all still 0.8 ms; 12,000
exports about 13 ms; zod's own setup 2.3 ms; a module reaching `nodeIntents` about 12 ms. So a
heavy module only costs the calls whose graph reaches it.

`http.ts` builds about 3,600 schemas per HTTP request (it built about 20,000 before this),
most of them the request schemas its routes validate with.

## 6. Cutover to Convex (P11, start fresh)

No data is migrated (free users churn within the expiry window; there are no OIDC
members to carry). On a fresh backend:

1. **Stand up + deploy**: steps 1 to 4 above, then `bunx convex deploy -y` (CI uses
   `CONVEX_SELF_HOSTED_URL` + `CONVEX_SELF_HOSTED_ADMIN_KEY`).
2. **Set env**: every Required var in §5 (and `ENVIRONMENT` left at `production`
   so cookies are `Secure`; set `TRUSTED_PROXY_HOPS` to the number of proxies in
   front of the backend since you're behind the proxy in §7 — `1` when Caddy is
   the public edge. The legacy `TRUSTED_PROXY=true` is still accepted as an alias
   for `TRUSTED_PROXY_HOPS=1`).
3. **Seed tiers + settings + client catalog** (idempotent):

   ```sh
   bunx convex run seed:seedCutover '{}'
   ```

   Manifest-enabled deployments require the volatile HPKE epoch store. The
   stack Compose file places it on a private network with the Convex backend.
   Run the normal secrets bootstrap for the deployment's env file to generate
   `HPKE_EPOCH_STORE_TOKEN` before upgrading. When using a manually managed
   backend, run the sidecar on a private backend network, set
   `HPKE_EPOCH_STORE_URL` and `HPKE_EPOCH_STORE_TOKEN` in the Convex deployment
   environment, and run `bunx convex run lib/hpkeCrypto:initializeEpochStore '{}'`
   after deploying. The Compose deployer automates initialization. The next maintenance tick
   replenishes the store after a restart. Operators can run the initialization
   action to publish a new epoch immediately.

   `seedCutover` seeds the default-free + member tiers, app settings (including the
   device-limit enforcement default, OFF), the primary Remnawave instance (from
   `REMNAWAVE_*` env, if set), the recommended-client catalog, and the
   **connection-mode catalog** (the `connectionModeFamilies` / `connectionModes` /
   `modePlacements` tables — full admin CRUD at Admin → Connection modes; the
   compiled defaults also serve reads while the tables are empty, so the picker
   is never blank pre-seed). Tiers still linked by the deprecated pairwise
   `peerTierId` get a shared `peerGroup`.
   (The beta compose `deployer` service runs it automatically.) Adjust the
   tier limits afterward in the admin CMS (Tiers) or edit `convex/seed.ts`.

   **Upgrading a deployment that predates the 2026-07-28 mode-catalog release**:
   that release's `seedCutover` performed the one-time migration (appSettings
   copy/pool fold-in, legacy `evade`/`privacy` user-id rewrite) — and the
   CURRENT code no longer carries it. Such a deployment MUST pass through the
   migration release first (take a Convex snapshot export before it); jumping
   straight to post-migration code seeds the compiled defaults and leaves
   legacy user rows unreadable. Once the migration release has run and
   verified, the one-shot `seed:cleanupLegacyModeSettings` deletes the dead
   appSettings rows it absorbed (`connectionMode.*` except the live
   `connectionMode.default` pointer, `connectionModeFamily.*`,
   `remnawave.modePlacement.*`); it refuses to run while any user still holds
   a pre-rename mode id, so running it too early is loud, not destructive.

   Operator-run functions for later (never run automatically):
   `seed:refreshDefaultClients` re-syncs the recommended-client catalog after a
   code update changes `DEFAULT_CLIENTS` (upserts by name, overwrites the
   default-managed fields, preserves each row's `enabled` flag and any
   admin-added clients); `lifecycle:purgeInactiveFree` is the only path that
   actually removes idle free accounts the `deactivate-idle-free` cron has
   deactivated-and-retained; and `seed:cleanupLegacyModeSettings` is the
   one-shot post-migration cleanup described above. On the beta stack run them
   through the deployer container (see `docs/beta-deploy.md` §"One-off
   functions").

   The mode group pools are FCP's own: setting a backend up (**Set up FCP** at
   `/admin/setup`, or a backend's Set up on **Servers → Nodes**) makes a group
   per mode on the panel and adds it to that mode's pool itself
   (`convex/backendSetup.ts`, its `placements` step). The node role only
   enrolls nodes into those groups; it does not set pools. A pool can still be
   edited by hand under **Servers → Settings → Mode pools**. Enable
   `freedom-reality` in **Admin → Connection modes** once a node serves it.

4. **Register Outline servers** (only if using the Outline backend): admin CMS →
   **Servers -> Backends** (the `apiUrl` secret is stored server-side, never echoed back).
5. **Bootstrap the first admin passkey**: open `/admin` in a browser; the wizard
   appears while `passkeyCredentials` is empty. Paste `ADMIN_BOOTSTRAP_SECRET`,
   register a passkey. Bootstrap **locks forever** once any credential exists.
   Sign-in is **usernameless**: the passkey is discoverable, so `/admin` just
   shows a "Sign in with a passkey" button (a username field is a fallback only).
   **Add further admins** from the CMS — **Admins → Invite an admin** mints a
   one-time link (24h) the new person opens on their own device to register their
   passkey; no second bootstrap secret needed.
6. **Issue `fsv1_` service tokens** (if any external callers): admin CMS → API Tokens,
   **or headless** (the zero-touch path for automation such as `ansible-role-freesocks`):
   ```sh
   bunx convex run adminApi:mintAutomationToken \
     '{"scopes":["admin:servers:read","admin:servers:write"]}'
   ```
   This mints a scoped `fsv1_` token attributed to a synthetic, credential-less
   `automation` admin (a valid audit actor that can never sign in — it has no
   passkey). `admin:servers:write` registers rows (they start off) but cannot move,
   activate or delete a backend, nor bind mode pools: a role run that binds pools
   (`operation_mode=bootstrap` with `fcp_enabled`) needs `admin:servers:manage` too
   (docs/servers.md § "Writes: the operations ledger"). Only `admin:*` scopes are
   allowed. It uses the same self-hosted admin key as `seed:seedCutover`, so no browser/passkey is needed — and the HTTP
   `/api/v1/admin/tokens` route deliberately stays cookie-gated, so a leaked token
   can't mint another token over the public edge.
7. **Verify** (§8), then point DNS at the reverse proxy and decommission the old stack.

## 7. Reverse proxy

Convex does **not** serve your SPA. A reverse proxy terminates TLS, serves the
static `vite build` output, and routes the API surface to the HTTP-actions port.
Example `Caddyfile` (the SPA's `apiClient` calls same-origin `/api/*` + `/healthz`):

```caddy
{
    # Client-IP trust: leave the sentinel default when Caddy is the public edge.
    # If a proxy fronts Caddy (Pangolin / CF Tunnel / ngrok / LB), set
    # CADDY_TRUSTED_PROXIES to its peer IP/CIDR + TRUSTED_PROXY_HOPS=2 on the
    # backend. See docs/beta-deploy.md §"Client IP".
    servers {
        trusted_proxies static {$CADDY_TRUSTED_PROXIES:192.0.2.255/32}
    }
}

app.freesocks.org {
    encode gzip

    # Security headers. The captcha (self-hosted Cap) is bundled + served
    # same-origin, so the CSP is pure 'self' — ZERO third-party origins. Inline
    # STYLES are allowed (Svelte style bindings); inline SCRIPTS are not (the FOUC
    # theme logic is the external /theme-init.js). worker-src allows blob: for
    # the bundled PoP signer and Cap's proof-of-work solver;
    # 'wasm-unsafe-eval' lets Cap's WASM compile (served same-origin via /cap).
    header {
        # Add the site policy so proxied subscription documents keep their sandbox.
        +Content-Security-Policy "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; worker-src 'self' blob:; child-src 'self' blob:"
        # COOP/CORP isolate the context; COEP require-corp is now ENFORCEABLE
        # (every subresource is same-origin — the Turnstile iframe that blocked it
        # is gone). Permissions-Policy denies features the app never uses.
        Cross-Origin-Opener-Policy "same-origin"
        Cross-Origin-Resource-Policy "same-origin"
        Cross-Origin-Embedder-Policy "require-corp"
        Permissions-Policy "accelerometer=(), browsing-topics=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
        Strict-Transport-Security "max-age=31536000"
        Content-Security-Policy-Report-Only "require-trusted-types-for 'script'"
        X-Content-Type-Options "nosniff"
        Referrer-Policy "no-referrer"
        -Server
    }
    # Integrity-Policy "blocked-destinations=(script)" stays DEFERRED. Every chunk
    # now carries SRI (entry/css in index.html + an import map covering all dynamic
    # chunks), and the PoP signer ships inline. Check both the signing and
    # captcha workers in supported browsers before enabling the header.

    # API + health/readiness → Convex HTTP actions (:3211)
    @api path /api/* /healthz /readyz
    handle @api {
        reverse_proxy 127.0.0.1:3211 {
            header_up -CF-Connecting-IP   # strip client-spoofable header (A1)
        }
    }
    # Self-hosted Cap captcha (same-origin): ONLY the widget API. Cap's admin
    # dashboard needs a relaxed CSP, so it stays off this origin (ssh -L to :3000).
    @capWidget {
        method POST
        path_regexp ^/cap/[A-Za-z0-9_-]+/(challenge|redeem)$
    }
    handle @capWidget {
        uri strip_prefix /cap
        reverse_proxy 127.0.0.1:3000
    }
    @capOther path /cap /cap/*
    respond @capOther 404
    # Never serve source maps publicly.
    @maps path *.map
    respond @maps 404
    # Everything else → the built SPA, with history-API fallback to index.html
    handle {
        root * /srv/freesocks/dist
        try_files {path} /index.html
        file_server
    }
}
# Lock the Convex dashboard to your network / behind auth. Cap's admin dashboard is
# reached on its loopback port only (ssh -L 3000:127.0.0.1:3000 <host>).
```

Build the SPA with the public actions origin baked in:
`VITE_CONVEX_SITE_URL=https://app.freesocks.org bun run build` (here `/api` is
same-origin, so the value only matters if you split the actions onto another host).
The build stamps sha384 `integrity` (SRI) on the entry script/style + the theme
script, AND emits an import map with an `integrity` section over every dynamic
chunk (+ a `dist/sri-manifest.json` for the OOB verifier) automatically (the Vite
`sriPlugin`); no operator action is needed.

## 8. Cutover verification checklist

- `GET /healthz` → `{ok:true}` (liveness); `GET /readyz` → 200 with a real DB ping (503 if
  Postgres is down); `GET /api/v1/config` → tiers + the Cap `{apiEndpoint, siteKey}`.
- `GET /api/v1/status` → `{generatedAt, configFetch, locations, censorship, incidents}`
  (empty locations/incidents and `configFetch: "ok"` on a fresh deploy); publish a test
  incident from **Admin → Status** and confirm it appears.
- Anonymous **get-account**: solve the Cap captcha → account created + account number revealed
  once (in the blocking save-it modal) + support ID; 2nd same-IP/day call is capped (429).
  With referrals enabled (default), `GET /api/v1/account/referrals` as a member returns
  a freshly-minted `FSR-…` code.
- **Account login** with that number → `fs_session` set → `/account` renders; a wrong
  number → generic 401, constant-time.
- **Rotate** → new number revealed once, old number dead.
- **Admin**: bootstrap wizard (zero credentials) → register passkey → authenticate →
  bootstrap locks; edit a tier and confirm it persists.
- **Cron**: a lapsed member moves active→grace→disabled on the schedule.
- **Backup**: `convex export` → `import --replace-all` round-trips into a fresh backend.

## Stop / reset

```sh
bun run selfhost:down                                       # stop containers (keeps fcp_data)
docker compose --env-file .env.docker down -v               # stop + wipe the fcp_data volume
```

## Backups

```sh
# Outside the checkout: an export holds member data, and anything in the repo
# directory is in the build context of the stack images.
mkdir -p -m 700 ~/fcp-snapshots
bunx convex export --path ~/fcp-snapshots/snapshot.zip
bunx convex import --replace-all ~/fcp-snapshots/snapshot.zip
```

> Pin the `:latest` image tags in `docker-compose.yml` to a specific `:<rev>`
> before any production use. The beta/prod stack already does — see the comment
> on the `backend` service in `docker-compose.stack.yml`. The short version:
> every Convex image tag is a 40-char git sha that maps 1:1 to a GitHub release
> (`precompiled-<date>-<sha7>`), backend and dashboard must be on the SAME sha,
> and `git log <pinned>..<target>` is the changelog (Convex stopped maintaining
> `self-hosted/CHANGELOG.md` in 2025-09). Upgrades run in-place DB migrations,
> so export first and wait for `Migration complete` in the backend log.
>
> Dependabot cannot see past a git-sha tag, so
> `.github/workflows/convex-repin.yml` opens a monthly re-pin PR (anchored to
> the newest ship.convex.dev release), `convex-release-watch.yml` files an
> issue only if that flow stalls, and `convex/deployPins.test.ts` fails the
> build if the two images drift apart or someone re-floats one to `:latest`.
> The full upgrade procedure (export-first, beta soak, rollback truth) lives in
> `docs/beta-deploy.md` § Upgrading the Convex backend.

### Three Convex versions, only one of them semver

Easy to conflate, so worth stating plainly:

| what                        | where                       | versioning                           | tracked by                     |
| --------------------------- | --------------------------- | ------------------------------------ | ------------------------------ |
| `convex-backend` image      | `docker-compose.stack.yml`  | 40-char git sha = one GitHub release | `convex-repin.yml` (+ watcher) |
| `convex-dashboard` image    | `docker-compose.stack.yml`  | same git sha, must match the backend | `deployPins.test.ts`           |
| `convex` npm (client + CLI) | `package.json` / `bun.lock` | real semver (`1.44.0`)               | Dependabot (`bun` ecosystem)   |

The versions on [ship.convex.dev](https://ship.convex.dev/) are the **npm
package**, not the backend image — there is no `convex-backend:v1.44.0` to pin
to, and there never has been. The images carry only per-commit git shas plus
`latest` (the curated `self-hosted-release-<date>-<sha>` git tags stopped in
2025-09). The monthly re-pin bridges the two: it pins the backend to the
**anchor** of an npm release — the first precompiled build whose commit
contains that version's release commit — so every image bump still
maps to a named, release-noted version.

The npm half is not cosmetic: `docker/deploy-entrypoint.sh` runs `bunx convex …`
from this repo's lockfile, so the pinned CLI is what pushes functions, schema and
env to the pinned backend. Convex's self-hosted README asks you to keep it
current, which is why `convex` (and `@convex-dev/*`) are the only npm packages
enrolled in Dependabot.
