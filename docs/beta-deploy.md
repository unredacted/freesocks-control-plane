# Beta deploy: beta.freesocks.org (Caddy + docker compose)

Stand up the whole beta stack on one host with `docker compose up`. Everything
runs in the stack: Postgres, the self-hosted Convex backend, a Caddy tier that
terminates TLS + serves the SPA + proxies the API, and two one-shot jobs that
deploy the functions, set the deployment env, and seed. No Bun on the host, no
manual admin-key copy. The only manual step is registering the first admin
passkey (a browser action). App-layer encryption (CDN-blinding) ships **dark** for
beta (plaintext over TLS, dual-mode); see §7 to turn it on later.

```
beta.freesocks.org ─▶ Caddy (auto Let's Encrypt TLS + security headers)
                        ├─ /api/*, /healthz ─▶ backend:3211  (Convex HTTP actions, compose network)
                        └─ everything else  ─▶ built SPA (/srv/dist), SPA-fallback to index.html

  postgres (datastore) ◀─ backend  ·  backend :3210 + dashboard :6791 bind to 127.0.0.1 only
  keygen (one-shot) ─▶ admin key ─▶ deployer (one-shot): convex deploy + env set + seedCutover
```

Files: `docker-compose.stack.yml`, `Caddyfile`, `docker/web.Dockerfile`,
`docker/deploy.Dockerfile`, `.env.beta.example`, `.env.convex.example`.

## 0. Prerequisites

- A host with Docker + docker compose v2, ports **80 + 443** open to the internet.
- DNS: an **A (and AAAA) record for `beta.freesocks.org`** pointing at the host's
  public IP. Caddy needs it resolvable before it can get a cert (the rest of the
  stack comes up regardless).
- The repo checked out on the host (it is the build context). Nothing else: the
  SPA build, function deploy, and seeding all run inside the stack.
- A real **Remnawave backend** (base URL + API token) if you want the subscription
  step to mint real keys. Beta has no dev mock. Account creation never needs a
  backend; only the proxy-subscription step does, and with no backend instance it
  shows "no active instances" (see §4).

## 1. Fill the two env files

```sh
bun run bootstrap                     # creates owner-only env files and generates secrets
$EDITOR .env.beta .env.convex         # then fill the EXTERNAL creds by hand (below)
```

**Generated for you** — the layered, idempotent secret setup (never overwrites a
value already set, so it is safe to re-run on testing/beta/prod):

- `bun run bootstrap` (which runs `bun install --frozen-lockfile` first — so it works on a
  fresh/stale host — then `scripts/bootstrap-secrets.mjs`) fills `.env.beta`'s `INSTANCE_SECRET`,
  `POSTGRES_PASSWORD`, `EDGE_CLIENT_CHECK_SECRET` (FCP's own client check, see Operations),
  `CAP_ADMIN_KEY` (it prints `CAP_ADMIN_KEY` — you need it to
  log into the Cap dashboard), and generates the **CDN-blinding keypair**: the
  `VITE_FS_*` public pins in `.env.beta` (baked into the SPA build) + the matching
  `FS_*` secrets in `.env.convex`. Signup and first-admin enrollment require
  these matching keys. See `docs/secrets.md`.
- The **five core app secrets** (`SESSION_SIGNING_KEY`, `ADMIN_SESSION_SIGNING_KEY`,
  `ADMIN_BOOTSTRAP_SECRET`, `IP_HASH_SALT`, `ACCOUNT_ID_PEPPER`) are auto-generated
  ONCE by the `deployer` itself — **leave them `CHANGE_ME`**. `ACCOUNT_ID_PEPPER`
  is set once (changing it invalidates every account number); the deployer prints
  the generated `ADMIN_BOOTSTRAP_SECRET` at the end of every deploy (§3).

**Fill by hand** — the EXTERNAL credentials that can't be generated: `.env.beta`
`SITE_ADDRESS` + `ACME_EMAIL`; `.env.convex` `CAP_SITE_KEY` / `CAP_SECRET` (created
in the Cap dashboard on first boot — see Operations), `WEBAUTHN_RP_ID` /
`WEBAUTHN_ORIGIN`, and any billing-rail keys. Keep `ENVIRONMENT=production` +
`TRUSTED_PROXY=true`. The `deployer` aborts if a non-auto-generated `CHANGE_ME`
remains (so a forgotten external cred fails fast, but the five core secrets and the
bootstrap-filled values do not block it).

To also seed a Remnawave instance automatically, set `REMNAWAVE_BASE_URL` +
`REMNAWAVE_API_TOKEN` in `.env.convex` (else add it in the CMS in §4).

## 2. Bring up the whole stack

```sh
docker compose -f docker-compose.stack.yml --env-file .env.beta up -d --build
```

This builds the SPA + deployer images, then starts, in order:

1. `postgres` (the datastore) and `backend` (waits for Postgres healthy);
2. `keygen` (one-shot): derives the admin key into a shared volume;
3. `deployer` (one-shot): `convex env set` for every line in `.env.convex`
   -> `convex deploy` (functions + schema) -> `seed:seedCutover` (tiers, settings,
   and the Remnawave instance if `REMNAWAVE_*` is set) ->
   `userStats:reconcileUserCounts` (refreshes the dashboard's user-status
   counters);
4. `web` (Caddy) and `dashboard`.

**First-up race:** `web` does not wait on the `deployer`, so on the FIRST `up`
the SPA is reachable while `/api` still 404s until the deploy finishes (usually
under a minute — `logs -f deployer` ends with `[deploy] OK`). Harmless on a
fresh host (nobody has a link yet); on a redeploy the old functions keep
serving, so there is no gap at all.

Confirm the deploy job succeeded:

```sh
docker compose -f docker-compose.stack.yml --env-file .env.beta logs deployer   # ends with "[deploy] OK"
docker compose -f docker-compose.stack.yml --env-file .env.beta ps              # backend + postgres healthy
```

`keygen` and `deployer` are **one-shot jobs**: they show `Exited (0)` in `ps` when
they succeed (that is normal, not an error). Caddy obtains the TLS cert on the
first request once DNS resolves (`logs web`); the backend `data` + Postgres
`pgdata` + the LE cert in `caddy_data` all persist across restarts.

## 3. Bootstrap the first admin passkey

Open `https://beta.freesocks.org/admin` from an operator-verified instance. The
build needs the matching HPKE pins and a live signed epoch before enrollment.
While no passkey exists, paste `ADMIN_BOOTSTRAP_SECRET` into the wizard and
register a passkey. Both enrollment requests are sealed to the origin. Bootstrap
locks once a credential exists.

The `deployer` **prints the bootstrap secret at the end of a deploy only while
no admin credential exists yet** (look for the `ADMIN_BOOTSTRAP_SECRET = …`
line in `docker compose ... logs deployer`) — once a passkey exists it isn't
printed again, so it doesn't linger in retained deploy logs. It's auto-generated
into the deployment env, not `.env.convex`. You can also read it any time from
the dashboard's env screen, or via the deployer container (a bare `bunx convex
env get` from the host shell fails with _"No CONVEX_DEPLOYMENT set"_ — see
§"One-off functions" below).

## 4. Add a backend instance (the subscription step needs one)

Account creation never needs a proxy instance: `/get-account` mints the account
and reveal-once number with just a Cap captcha check, even on a fresh box. The proxy
**subscription** does need an active instance of the account's backend type. If you
did not set `REMNAWAVE_*` in `.env.convex`, add one in the admin CMS: **Backend
servers** -> add a Remnawave instance (base URL + API token; use **Test connection**
before saving). Until then, the "Create subscription" step (on `/get-account` or
`/account`) shows a clean "No proxy server is available right now" notice instead of
a key; the account itself is unaffected.

## 5. Verify

```sh
curl -fsS https://beta.freesocks.org/healthz            # -> ok (proxied to :3211)
curl -sI  https://beta.freesocks.org | grep -i -E 'content-security-policy|strict-transport'
```

In a browser:

- the home page loads over a valid TLS cert;
- `/get-account` step 1 ("Create my account") reveals the account number (after the
  Cap captcha, in the blocking download-then-paste-back modal) even with no backend
  instance; step 3 ("Get connected") issues a key after §4;
- `/status` renders (empty locations/incidents until §4 + a first published incident);
- signing in with that account number works;
- `/admin` passkey login works;
- the session cookie is `Secure` (DevTools), because `ENVIRONMENT=production`.

### Billing rails (only if any rail is enabled)

Nothing in the checks above touches billing, so a misconfigured rail ships silently and
is discovered by a member who cannot pay. Per enabled rail:

- Admin → **Billing** shows the rail as **ready**, not `enabled · missing …`.
- Admin → Billing → **Test connection** passes (it probes real credentials).
- The webhook URL is reachable **from the processor's side**, which is the part local
  checks cannot prove. An unset secret answers a distinct `503`, so a `200`/`400` here
  means the route is live and the secret is set:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://beta.freesocks.org/api/webhooks/btcpay
```

- After the first real payment, confirm the audit log has **no**
  `billing.settle_detail_unavailable` entry — that means the BTCPay API key is missing
  `btcpay.store.canviewinvoices` and grants are running with the amount and
  partial-payment guards off (`docs/btcpay-server-runbook.md` §4).

## 6. Updating / redeploying

A release has **two independently-built halves**, and a normal update must
refresh BOTH or you get a version mismatch:

- **`web`** — the SPA (Caddy serves the `vite build` output). Frontend changes
  (any new page/route/component, e.g. a new admin screen) live here.
- **`deployer`** — a one-shot that runs `convex deploy` (functions + schema +
  crons) and applies `.env.convex`. Backend changes live here.

```sh
git pull
docker compose -f docker-compose.stack.yml --env-file .env.beta up -d --build --force-recreate web deployer
docker compose -f docker-compose.stack.yml --env-file .env.beta logs --tail=40 deployer  # expect "[deploy] OK"
```

For the first upgrade to the volatile HPKE epoch store, rerun the secrets
bootstrap to add `HPKE_EPOCH_STORE_TOKEN` and configure the backup signing
key. Stop `web` and `backup` before recreating the backend on the new private
network. Wait for the deployer before restarting ingress and backups.

```sh
bun run bootstrap
docker compose -f docker-compose.stack.yml --env-file .env.beta stop web backup
docker compose -f docker-compose.stack.yml --env-file .env.beta up -d --build --force-recreate backend hpke-epoch-store keygen deployer
docker compose -f docker-compose.stack.yml --env-file .env.beta wait deployer
docker compose -f docker-compose.stack.yml --env-file .env.beta up -d --build web backup
```

Continue to the last command only after `wait deployer` exits successfully.

Take the pre-upgrade export first: rolling back this release means restoring it.
A functions-only rollback cannot apply the previous schema, since new epoch rows
carry no `seed` and users, sessions, admin users and subscriptions gain fields
the previous schema rejects.

`--build` rebuilds both images from the pulled source; `--force-recreate web
deployer` then recreates **both** containers — `web` restarts with the new SPA,
and the **one-shot `deployer` actually re-runs** (a bare `up -d` rebuilds its
image but typically will NOT re-run an already-exited one-shot, so the backend
silently stays on the old code). Naming a service scopes the action to it, so
**don't** force-recreate only one half:

- only `deployer` re-run → **new backend, stale SPA**: new admin pages/routes are
  missing from the UI (the SPA never calls the new endpoints).
- only `web` rebuilt → **new SPA, old backend**: new API behavior is missing
  (e.g. usernameless admin sign-in returning `username required`, `/admin`
  re-prompting an already-signed-in admin).

Always confirm the deployer log ends with `[deploy] OK`. Everything it does
(`convex deploy`, env apply, seed) is idempotent, so re-running is safe. The
`Failed to resolve http.js:/api/...` and `Module not in functions: …` lines in
the backend log during a push are benign analyzer chatter, not errors.

The recipe names only `web deployer`, so don't count on it to apply a change to
the `backend` service itself (its `environment:` in the compose file, such as
the `RUST_LOG` default). Recreate the backend explicitly; this also drops its old
container log, which is the point when the change is a logging one
([`docs/privacy.md`](privacy.md) §4):

```sh
docker compose -f docker-compose.stack.yml --env-file .env.beta up -d --force-recreate --no-deps backend
```

Changes to the compose file's isolation (networks, `user:`, capabilities,
read-only roots; [`docs/convex-security.md`](convex-security.md)) apply to every
service, so recreate the whole stack. A new required infra secret (such as
`BACKUP_DB_PASSWORD`) has to exist first, or compose refuses to start anything:

```sh
git pull
bun scripts/bootstrap-secrets.mjs .env.beta   # fills only missing secrets; never overwrites
docker compose -f docker-compose.stack.yml --env-file .env.beta up -d --build --force-recreate --remove-orphans
docker compose -f docker-compose.stack.yml --env-file .env.beta ps   # every service healthy / exited 0
```

The one-shots run first: `data-perms` hands the backend's data volume to its
unprivileged uid and `db-roles` creates the backup role. Both are idempotent.

Header-only Caddyfile tweaks need no rebuild:

```sh
docker compose -f docker-compose.stack.yml --env-file .env.beta exec web \
  caddy reload --config /etc/caddy/Caddyfile
```

### Reading the build output (what scrolled past?)

On a TTY, BuildKit collapses each `RUN` step to the last handful of lines
(`=> => # …`) and overwrites them in place, so `bun run build` chatter flies by
unreadably. Two things to know before chasing it:

**A build that finished did not hit an error.** `bun run build` exits non-zero on
a real failure, which fails the `RUN`, which aborts the build — and BuildKit then
prints that step's full log at the end and stops. So anything you saw scroll past
on a build that reached `Successfully built` was a **warning**, by construction.

To read them anyway, disable the collapsing renderer and tee to a file. **Every
recipe below starts with `set -o pipefail`, and that line is not optional:** a
shell pipeline reports the exit status of its LAST command, so without it a
failed build hands you `tee`'s cheerful `0` and the guarantee above quietly stops
holding. (`pipefail` is a shell option, not a per-command flag — set it once per
interactive shell and every later pipeline inherits it, or keep pasting the whole
block.)

`--progress` is a **global** compose flag, so it goes before the subcommand, not
after (`docker compose build --progress=plain` warns and tells you the same):

```sh
set -o pipefail
docker compose --progress plain -f docker-compose.stack.yml --env-file .env.beta \
  build web 2>&1 | tee /tmp/fcp-build.log
echo "build exit: $?"
```

The same flag works on the combined deploy command, which is usually what you
actually want to capture:

```sh
set -o pipefail
docker compose --progress plain -f docker-compose.stack.yml --env-file .env.beta \
  up -d --build --force-recreate web deployer 2>&1 | tee /tmp/fcp-deploy.log
echo "deploy exit: $?"
```

A non-zero exit there means the build failed or a container was not recreated —
do not read the log for warnings and assume you deployed. Confirm the deploy
landed the usual way regardless (`logs --tail=40 deployer` ends with
`[deploy] OK`).

**If the step prints `CACHED` with no output**, add `--no-cache` to a `build web`
run. It is slow (it re-runs `bun install` too), but it is the only in-Docker way
to force the step, and the deploy host has nothing else — §0 requires Docker and
compose and explicitly _not_ Bun, so a bare `bun run build` there just fails with
`command not found`. In practice you rarely need it: `RUN bun run build` sits
after `COPY . .`, so any source change invalidates the layer and a real deploy
after a `git pull` always executes it. `CACHED` means you are re-running a build
whose output you already have.

```sh
set -o pipefail
docker compose --progress plain -f docker-compose.stack.yml --env-file .env.beta \
  build --no-cache web 2>&1 | tee /tmp/fcp-build.log
echo "build exit: $?"
```

On a **dev machine** (not the deploy host), `bun run build` is the identical
command the image runs and is far quicker to iterate against.

A non-zero exit there means the build failed or a container was not recreated —
do not read the log for warnings and assume you deployed. Confirm the deploy
landed the usual way regardless (`logs --tail=40 deployer` ends with
`[deploy] OK`).

Known-benign lines you will see and can ignore:

- **`See https://rolldown.rs/options/checks#plugintimings`** with a plugin
  percentage breakdown — a Rolldown performance report, not a diagnostic.
- **`Some chunks are larger than 500 kB`** — the member SPA entry chunk is ~1.2 MB
  (365 kB gzipped). Real, known, and tracked; the admin CMS and the HPKE crypto
  are already split out.
- **`Failed to resolve http.js:/api/...`** and **`Module not in functions: …`** in
  the _backend_ log during a `convex deploy` — benign analyzer chatter (above).

`@hpke/common`'s `INVALID_ANNOTATION` blocks used to dominate this log; they are
muted in `vite.config.ts` (`build.rolldownOptions.checks`) precisely so the list
above stays short enough to scan.

## One-off functions (running `bunx convex …` against the stack)

The host shell has no Convex CLI credentials, so a bare `bunx convex run` /
`bunx convex env get` fails with _"No CONVEX_DEPLOYMENT set"_. Run one-offs
through the **deployer container**, which has the backend URL and can read the
admin key from the shared `/keys` volume:

```sh
docker compose -f docker-compose.stack.yml --env-file .env.beta \
  run --rm --no-deps --entrypoint bash deployer -c '
    export CONVEX_SELF_HOSTED_ADMIN_KEY="$(grep "|" /keys/admin_key | tail -n1 | tr -d "[:space:]")" \
    && bunx convex run seed:refreshDefaultClients "{}"'
```

Swap the final command for whatever you need — the common ones:

- `bunx convex run seed:refreshDefaultClients '{}'` — re-sync the recommended-client
  catalog after a code update changes the defaults (preserves `enabled` flags and
  admin-added clients). This is how per-app flags such as `xhttp` reach a seeded
  deployment (`docs/client-compatibility.md` § "XHTTP in the client catalog").
- `bunx convex run lifecycle:purgeInactiveFree '{}'` — the only path that actually
  removes idle free accounts the `deactivate-idle-free` cron deactivated-and-retained.
- `bunx convex run serverAdmin:removedBackends '{}'`, then
  `bunx convex run serverAdmin:purgeRemovedBackend '{"backendServerId":"<id>"}'` (a dry run: it
  reports the rows per table) and the same with `"dryRun":false` — clears the server-management
  rows a backend server removed before they were cleaned up left behind (`docs/servers.md` §
  "Removing a backend server").
- `bunx convex env get ADMIN_BOOTSTRAP_SECRET` / `bunx convex env list` — read
  deployment env (the deployer log also prints the bootstrap secret every deploy).
- `bunx convex run edgeMaintenance:freeze '{}'` / `seedEdgesReset:status '{}'` /
  `seedEdgesReset:wipe '{"confirm":"wipe-edges"}'` / `edgeMaintenance:thaw '{}'` — the edge
  reset drain that precedes a breaking change to the edge tables (`docs/edges.md` §
  "Maintenance switch and reset drain"; the wipe refuses while `status` reports blockers
  and unless the deployment opted in with `bunx convex env set EDGE_RESET_ALLOW wipe-edges`,
  which you remove again afterwards).

Everything the deployer applies on `up` (deploy, env, seed) stays the normal path
(§6) — this recipe is only for ad-hoc operator runs.

Operator-run one-offs that live in the code (all safe to rerun): `seed:seedCutover`,
`userStats:reconcileUserCounts`, `lifecycle:purgeInactiveFree`, and
`backendServers:migrateRemnawaveUserIds` (the 2.x → 3.x backend re-key — runbook in
`docs/backends.md` § "Upgrading a backend to Remnawave 3.x"; dry-run with `{"dryRun": true}` first).

## 7. Turning on app-layer encryption later

1. Generate the keypairs: `node scripts/gen-hpke-keys.mjs` (prints the Ed25519 +
   ML-DSA manifest keys and the X-Wing server key, public + private halves).
2. Add the private halves to `.env.convex` (`FS_MANIFEST_SK`, `FS_MANIFEST_SK_PQ`,
   `FS_SERVER_HPKE_SK`; `POP_REQUIRED` after the client soaks) so the deployer sets
   them.
3. Pass the public halves as build args to the web image (uncomment the `args` in
   `docker-compose.stack.yml`): `VITE_FS_MANIFEST_PK`, `VITE_FS_MANIFEST_PK_PQ`,
   `VITE_FS_SERVER_HPKE_KID`, `VITE_FS_SERVER_HPKE_PK`, then re-run §6.

See `docs/threat-model-cdn-blinding.md`.

## Notes

- **Image pinning.** EVERY image is pinned by digest, and to an exact version
  tag (`caddy:2.11.7-alpine`, `postgres:18.6-trixie`, `valkey/valkey:9.1.3-alpine`,
  never a floating `2-alpine` or `18`): the Convex backend + dashboard (and
  `keygen`, which reuses the backend image), `cap`, `valkey`, `postgres`
  (compose + the backup image), and the `caddy` / `oven/bun` Dockerfile bases.
  Dependabot proposes updates daily, and the compose files and the `docker/`
  Dockerfiles share ONE PR (the `stack-images` group in
  `.github/dependabot.yml`), so the postgres compose/backup pair and the Caddy
  pins move together. Its PRs name versions: "2.11.7-alpine to 2.11.8-alpine"
  is a release, "2.11.7-alpine to 2.11.7-alpine" a rebuild of the same version
  (a base-image refresh, or one architecture re-pushed). To re-pin by hand,
  take the exact tag and its digest from
  `docker buildx imagetools inspect <image>:<exact tag>` and change every file
  that pins it (`convex/deployPins.test.ts` fails on a missed half or a
  floating tag). For the Convex images specifically, use the monthly flow
  instead — see § Upgrading the Convex backend below.
- **Privacy defaults.** The stack does not persist client IPs anywhere by
  default — Caddy access logs are explicitly discarded, the backend's request
  log is silenced, and Cap is configured not to surface a peer IP. The full
  chain + a downstream-deployer checklist is in [`docs/privacy.md`](privacy.md).
- **Datastore.** The stack runs **Postgres 18** (the `postgres` service). Set
  `POSTGRES_PASSWORD` in `.env.beta`; the backend connects with `POSTGRES_URL` (no
  db name) and uses the database named after `INSTANCE_NAME` with hyphens replaced
  by underscores, which is why `POSTGRES_DB` is `freesocks_beta` and must stay in
  sync with `INSTANCE_NAME`. SSL on the link is disabled via `DO_NOT_REQUIRE_SSL`
  (private compose network). The backend `data` volume still holds file/module/
  search storage (until S3). Postgres data is the `pgdata` volume; PG18's image
  volume is `/var/lib/postgresql`, not the pre-18 `/data` path. Back up with
  `bunx convex export` (through the deployer, into a directory outside the
  checkout: § Upgrading the Convex backend, step 2) and/or `pg_dump`.
- **Client IP.** Trust is topology-dependent — the backend reads the resolved IP per
  `convex/lib/http.ts:resolveClientIp`; verify live via the admin self-diagnostic
  `GET /api/v1/admin/client-ip` (returns `{ resolvedIp, rule, hops, chain }` for your own request):
  - **(a) Caddy is the public edge** (default): `TRUSTED_PROXY=true` (≡ `TRUSTED_PROXY_HOPS=1`);
    `CADDY_TRUSTED_PROXIES` unset. Caddy overwrites `X-Forwarded-For` with the immediate peer, so
    the chain is one entry and can't be spoofed.
  - **(b) Something fronts Caddy** (Pangolin / CF Tunnel / ngrok / LB — **this beta runs behind
    Pangolin over Tailscale**): set `CADDY_TRUSTED_PROXIES` to the fronting peer's IP/CIDR (e.g. the
    tailnet `100.64.0.0/10`, or the peer `/32`) on the `web` service, and `TRUSTED_PROXY_HOPS=2` on
    the backend (+1 per extra appending hop). Caddy then trusts + preserves the fronting proxy's XFF
    and appends the peer; the backend **right-anchors** the chain, so it stays correct even if a hop
    appends rather than discards a client-supplied header (Traefik/Pangolin discard by default). If
    the diagnostic's `chain` rightmost entry is the compose gateway `172.18.0.1` instead of the
    Tailscale peer, Docker's userland proxy masked the source — add `172.18.0.1` to
    `CADDY_TRUSTED_PROXIES` and bump `TRUSTED_PROXY_HOPS`.
  - **(c) Cloudflare CDN edge**: `CF_FRONTED=true` on the backend **+
    `CADDY_TRUST_CF_HEADER=true` on the `web` service** (the stock Caddyfile otherwise strips
    `CF-Connecting-IP` AND the `CF-IPCountry`/`CF-Region-Code`/`CF-IPCity` geo headers before
    they reach the backend — so `resolveCountry` mirror tiering and the analytics geo options
    also depend on the flag) + origin locked to CF-only traffic.
  - **(d) Cloudflare in front of a Pangolin-style tunnel** (CF → Pangolin → Caddy): XFF **cannot**
    carry the visitor here — Pangolin discards the transport chain (see (b)), so Cloudflare's
    appended visitor entry is destroyed and no `TRUSTED_PROXY_HOPS` value recovers it. Use
    `cf-connecting-ip` instead, which Pangolin passes through untouched: topology (c)'s two flags,
    since the origin only accepts CF-sourced traffic via the tunnel. For **analytics-only** geo
    (without widening the security-path trust), the Admin → Settings analytics card's "Visitor IP
    source" (`analytics.ipHeader`) reads the header for the Umami origin alone.

  `CF_FRONTED` unset trusts no `cf-connecting-ip` (it would be spoofable); with
  `CADDY_TRUST_CF_HEADER` unset Caddy strips it upstream anyway, so the two layers can't disagree.

- **Dashboard.** By default, reach it over an SSH tunnel:
  `ssh -L 6791:127.0.0.1:6791 -L 3210:127.0.0.1:3210 <beta-host>`, then open
  `http://127.0.0.1:6791` (function `console.*` logs live here, under **Logs**).
  It asks for a **deployment URL** (`http://127.0.0.1:3210` over the tunnel) and
  the **admin key** every time. Retrieve the admin key on the host with
  `docker compose -f docker-compose.stack.yml --env-file .env.beta exec backend ./generate_admin_key.sh`
  (the `--env-file` is required — Compose validates the whole file's `${VAR:?}`
  guards on every subcommand, so omitting it aborts with a misleading
  "CAP_ADMIN_KEY is missing"). The key is derived from `INSTANCE_SECRET`, so it's
  stable; the `keygen` service also wrote it to the `convexkey` volume at
  `/keys/admin_key`. It is a long-lived, FULL-CONTROL credential (read all data,
  run any function, deploy code) — treat it like a root password; "rotating" it
  means changing `INSTANCE_SECRET`.

  **Optional — expose it through Caddy (no tunnel).** Uncomment the two site
  blocks at the bottom of the `Caddyfile`, point DNS for both hostnames at the
  host, set `CONVEX_DASHBOARD_ADDRESS` + `CONVEX_API_ADDRESS` +
  `CONVEX_DASHBOARD_DEPLOYMENT_URL` in `.env.beta` (see `.env.beta.example`),
  `up -d`, then reload Caddy. It needs **two** subdomains — one for the dashboard
  UI, one for the deploy API the dashboard's browser calls (the UI is a Next.js
  app that can't live under a sub-path).

  **Security — don't rely on the subdomain being secret.** Caddy's Let's Encrypt
  cert publishes the exact hostname to public Certificate Transparency logs
  (crt.sh), so a "random" subdomain is discoverable in minutes — it is at most
  minor defense-in-depth, never the gate. The deploy-API host fronts the
  admin/deploy surface (admin key = full control; unauthenticated callers still
  reach only `publicConfig.get`), so put a **real** front-door on both hosts: the
  `@gate remote_ip` IP allowlist baked into the Caddy blocks (your operator
  IPs/VPN), or `basic_auth`/mTLS. In prod, gate **both** behind Pangolin (auth +
  CrowdSec). To hide the name itself you'd need a wildcard cert (DNS-01) + wildcard
  A record so it never reaches CT — defense-in-depth, not the lock.

## Operations (A3/A4)

### Captcha (Cap) first-run

The `cap` service runs the self-hosted [Cap](https://trycap.dev) captcha. Caddy
passes **only the widget API** to it: `POST /cap/<siteKey>/challenge` and
`POST /cap/<siteKey>/redeem`, under the strict member CSP. Everything else under
`/cap` answers 404 on the member origin. The `ADMIN_KEY`-gated admin dashboard
needs `script-src 'unsafe-inline' 'unsafe-eval'` and no COEP, so it is not
served there: reach it over the loopback port the `cap` service publishes,

```sh
ssh -L 3000:127.0.0.1:3000 <beta-host>   # then open http://127.0.0.1:3000
```

Open the dashboard that way, log in with `CAP_ADMIN_KEY`, create a
site key, and put the **site key** + **secret** into `.env.convex` as
`CAP_SITE_KEY` / `CAP_SECRET` (the backend reads them;
`CAP_API_ENDPOINT=http://cap:3000`, `CAP_PUBLIC_ENDPOINT=/cap`). Re-run the
deployer (`docker compose ... up -d`) so the env applies.

**Key protocol.** Cap creates a key with protocol `hashwx` unless told
otherwise; `sha256-pow` works too. The bundled widget (`@cap.js/widget` 0.1.62
with `@cap.js/wasm` 0.0.8, pinned exactly) solves both, from same-origin WASM
(`src/client/lib/cap-wasm-config.ts`: `cap_wasm_bg.wasm` for `sha256-pow`,
`hashwx.wasm` for `hashwx`), under the strict member CSP above. An older widget
fails a `hashwx` key in the browser with `unsupported format-2 protocol
'hashwx'`; if the widget is ever pinned back, create keys with `sha256-pow`.

**After a rebuild that wiped valkey** (Cap keeps its keys there), the site key
no longer exists: the widget fails, and `POST /cap/<siteKey>/challenge` answers
`404 {"error":"Invalid site key or secret"}`. Recreate the key, in the dashboard
as above, or headlessly with the admin API (from the host, against the loopback
port; the session token never leaves it):

```sh
# 1. a session: {session_token, hashed_token, expires}
curl -s -X POST http://127.0.0.1:3000/auth/login \
  -H 'content-type: application/json' -d '{"admin_key":"'"$CAP_ADMIN_KEY"'"}'
# 2. the bearer is base64(JSON {"token": session_token, "hash": hashed_token})
AUTH=$(printf '{"token":"%s","hash":"%s"}' "$SESSION_TOKEN" "$HASHED_TOKEN" | base64 | tr -d '\n')
# 3. a key: {siteKey, secretKey}
curl -s -X POST http://127.0.0.1:3000/server/keys -H "Authorization: Bearer $AUTH" \
  -H 'content-type: application/json' \
  -d '{"name":"freesocks","instrumentation":true,"protocol":"hashwx"}'
```

Put the new `siteKey` / `secretKey` into `.env.convex` as `CAP_SITE_KEY` /
`CAP_SECRET` and re-run the deployer. The SPA reads the site key from
`/api/v1/config` at runtime, so no SPA rebuild is needed.

> **"Instrumentation challenges" can stay ON** (it defaults on in the dashboard,
> labelled "recommended"; "block automated browsers" depends on it). Cap's
> instrumentation runs a server-supplied, per-challenge-randomised **inline**
> script inside a sandboxed `<iframe srcdoc>`, and that script deliberately
> calls `eval()`/`new Function()` to detect emulated/headless JS engines. The
> srcdoc iframe inherits the member CSP, so two `script-src` grants make it
> work: a **per-request nonce** authorises the inline script itself (Caddy puts
> `'nonce-{http.request.uuid}'` in the header AND templates the same UUID into
> `<meta name="csp-nonce">`; `main.ts` hands it to `window.CAP_SCRIPT_NONCE`,
> which the widget stamps on the srcdoc script), and **`'unsafe-eval'`** lets
> the probes run (without it they throw, the probe silently returns null, and
> the widget reports `instr_timeout` after 20 s). `CAP_ISOLATE=true` removes
> `allow-same-origin`, so
> the frame cannot read member cookies, storage or interactions. Do not remove
> it: the instrumentation script is not covered by SRI, so a same-origin frame
> would give a tampered `/cap` response the member page. The settings that
> would then refuse every solve (behavior `block`, automated-interaction
> blocking, as in the Strict preset) are turned into reports by the overlay
> (docs/privacy.md section 3), so any preset works. Instrumentation + the proof-of-work challenge + the
> DB-driven per-IP rate limits (A1/W2) together are the anti-abuse stack.

The backend verifies tokens over the compose network
(`CAP_API_ENDPOINT=http://cap:3000`), never through Caddy.

### Upgrading Cap v3 to v4

Merge/deploy the widget update before the server migration.
The production image is built from the pinned Cap image through
`docker/cap/`; **do not replace this build with the unmodified upstream image**.
The overlay disables request analytics, visitor fingerprints, geo lookup and
detailed logs (see `docs/privacy.md` §3). DuckDB retains only legacy aggregate
counts, on the explicit `cap_data` volume. Behavior scoring, automated-interaction
blocking and agent blocking must remain off with the isolated widget.

Before a deployment, run `bun run test:integration:cap`. It exercises real browser
solves on v3, upgrades the same Valkey state to the current image, checks both
SHA-256 and older Argon2 secrets, replaces sessions/API keys, rotates secrets,
checks persistence/privacy/readiness, and restores the v3 snapshot. Also run
`bun run test:integration:s3` for the SeaweedFS test-image update.

For the real upgrade, use the normal compose arguments/project/env file for
this host in every command below. Keep backups **outside the checkout** in a
private directory (`umask 077`); they contain Cap secrets and sessions.

1. Save the old image ref, `.env.beta` and `.env.convex` privately. Stop member
   traffic at the fronting edge for the credential-change window. Stop `cap`,
   leaving Valkey running, then take a consistent snapshot:

   ```sh
   docker compose ... exec -T valkey valkey-cli SAVE
   docker compose ... cp valkey:/data/dump.rdb /private/backup/cap-v3.rdb
   ```

2. Recreate with the new compose file using `up -d --build --force-recreate cap`.
   Check `/cap/health` returns 200 (including Valkey readiness) and the service
   is healthy. Detailed errors are suppressed by design; fixed severity notices
   remain in `logs cap`. Check `/cap/` and its assets through the real fronting
   auth layer. Keep management routes, including `/cap/server/*`, protected.
3. Log in again using `CAP_ADMIN_KEY`. V3 dashboard sessions and management API
   keys are invalidated. Replace any management API keys in use and delete the
   old ones.
4. Inspect each site key. **Secrets created by 3.1.17 already use SHA-256 and
   remain valid.** Keys still using older Argon2 hashes are marked "Reset secret"
   and their siteverify returns 403 until reset. Reset those under Settings →
   Danger zone, update `CAP_SECRET` in `.env.convex`, and recreate/run the deployer
   so the backend receives it. `CAP_SITE_KEY` and the public endpoint stay the
   same. Avoid changing `CAP_ADMIN_KEY` during this migration.
5. Verify create-account and login (including a failed submission followed by
   retry) in a browser. Confirm no third-party captcha requests. Reopen traffic
   only after a real token verifies with the configured backend secret.

For rollback, stop `cap` **and Valkey**. With Valkey stopped, copy the saved RDB
back to `/data/dump.rdb` on the **same named Valkey volume**, preserving its
ownership. Restore the pre-upgrade compose ref and matching `.env.convex`, then
start Valkey, Cap v3 and the deployer. Verify login/create-account again before
reopening traffic. Do not run v3 against the modified v4 state and assume that
rotated secrets or invalidated sessions can be recovered without the snapshot.
Keep `cap_data` when recreating v4; include it with Valkey in future private
Cap backups. Do not use `down -v` on the production stack.

### Health & monitoring

- **`/healthz`** — liveness only (process up). Used by the compose healthchecks.
- **`/readyz`** — deep readiness: does a real datastore round-trip and returns
  **503** if Postgres is unreachable. **Point your external uptime monitor at
  `https://<host>/readyz`** and alert on non-200. This is the launch alerting
  baseline; pair it with Convex log streaming (below) for error-rate alerts.
- **Error visibility.** Stream the backend's logs off-box and alert on the rate
  of `issuance failed` / `create failed` lines and 5xx envelopes. Minimal setup:
  `docker compose -f docker-compose.stack.yml logs -f backend | <log shipper>`,
  or a sidecar that tails and POSTs to a webhook. The audit log
  (admin CMS → Audit log) is the pull-based record of lifecycle events.

### FCP's own client check (the `edge-client-check` service)

A real sing-box / Xray client FCP drives through an edge address (docs/edges.md § "FCP's own
client check"). It does nothing until `EDGE_CLIENT_CHECK_SECRET` is set in `.env.beta`:

```sh
bun run bootstrap   # adds EDGE_CLIENT_CHECK_SECRET to .env.beta (idempotent)
docker compose -f docker-compose.stack.yml --env-file .env.beta up -d --build edge-client-check
docker compose -f docker-compose.stack.yml --env-file .env.beta up -d --force-recreate deployer
```

The deployer sets the same secret on the deployment (its log says
`env set EDGE_CLIENT_CHECK_SECRET (from the compose env)`). Then Admin, Edges, Settings, "FCP's
own client check" should read "Answering" with both engines' versions. The service has no
published port and logs only one line at start. To rotate the secret, change it in `.env.beta`
and recreate both `edge-client-check` and `deployer`.

### Backups & restore

The `backup` service `pg_dump`s the datastore every `BACKUP_INTERVAL_SECONDS`
and uploads offsite via `BACKUP_S3_*`, pruning to `BACKUP_RETENTION` local
copies. **Offsite storage is enforced**: with `BACKUP_S3_*` unset the container
exits fatally and **crash-loops on first deploy** (visible in `docker compose
ps`) unless `BACKUP_ALLOW_LOCAL_ONLY=true` explicitly accepts the risk — accounts
are anonymous, so a lost datastore is unrecoverable. This is intentional; if a
first deploy shows the backup container restarting, that's why. The sidecar
has a **success healthcheck** (`/backups/.heartbeat` is touched only when the
dump AND the offsite upload succeeded), so a wedged loop — or a silently
failing S3 destination — shows `unhealthy`. A failed cycle is retried after
`BACKUP_RETRY_SECONDS` (default 300), doubling on each further failure up to the
interval, so a first cycle that raced a Postgres restart is retried within
minutes instead of a day later; a failed upload still prunes local copies to
`BACKUP_RETENTION`, so retries never fill the disk. Set `BACKUP_AGE_PUBLIC_KEY` (an age
X25519 recipient; keep the private half offline) so dumps are encrypted
client-side before upload. Offsite upload requires this recipient or an explicit
`BACKUP_ALLOW_UNENCRYPTED=true` opt-in. A dump carries `accountIdHash` and live
subscription tokens, and **every Convex deployment env var**: Convex keeps them in
its `_environment_variables` system table, so the session signing keys,
`ACCOUNT_ID_PEPPER`, the HPKE static and manifest signing keys, processor
credentials and `HPKE_EPOCH_STORE_TOKEN` are all inside, as are the panel API
tokens in `backendServers`. Treat a dump as the whole secret set: keep the age
private key offline, and after a suspected dump leak rotate those secrets and the
panel tokens. The epoch seeds are the exception (they live only in the volatile
store), which is why past sealed logins stay private even then.
Also back up the **secret set** (the `bunx convex env` values, especially
`ACCOUNT_ID_PEPPER` — losing it invalidates every account number). Export it
alongside each dump, encrypted with the same age recipient, through the
deployer container and into the snapshot directory outside the checkout (§
Exports stay outside the checkout, below):

```sh
install -d -m 700 "$HOME/fcp-snapshots"
docker compose -f docker-compose.stack.yml --env-file .env.beta \
  run --rm --no-deps -T --entrypoint bash deployer -c '
    export CONVEX_SELF_HOSTED_ADMIN_KEY="$(grep "|" /keys/admin_key | tail -n1 | tr -d "[:space:]")" \
    && bunx convex env list' \
  | age -r "$BACKUP_AGE_PUBLIC_KEY" -o "$HOME/fcp-snapshots/convex-env-$(date -u +%Y%m%d).txt.age"
```

The sidecar dumps as the read-only `fcp_backup` role (`pg_read_all_data`),
which the one-shot `db-roles` service creates and refreshes on every `up` from
`BACKUP_DB_PASSWORD`; it never holds the superuser password. Restores (below)
still run as the superuser `convex`. To rotate the role's password, change
`BACKUP_DB_PASSWORD` in `.env.beta` and recreate `db-roles` and `backup`.

Backup coverage notes:

- The dumps cover **Postgres** (every table). The backend's **`data` volume**
  holds the self-hosted Convex instance's local state (instance metadata, file
  storage for any S3-less blobs); its loss is NOT covered by the dumps — treat
  it as rebuildable-from-scratch except for any locally-stored file blobs, and
  snapshot it at the host level if you use local file storage.
- The sidecar prunes **local** copies only — offsite bucket objects grow
  forever. Set an S3 lifecycle rule on the bucket (e.g. expire
  `db-backups/*` after 30 days) to match the local `BACKUP_RETENTION` intent.
- `backup.sh` runs a **pre-dump sanity check** (Convex's internal `documents`
  table must exist and hold rows) so a `POSTGRES_DB`/`INSTANCE_NAME` mismatch fails the heartbeat
  instead of green-dumping the wrong (empty) database. `POSTGRES_DB` is an
  `.env.beta` var shared by the postgres env, its healthcheck, and the backup
  sidecar — set it there, never by editing the compose file.

**Pre-launch check:** `docker compose -f docker-compose.stack.yml logs backup |
grep uploading` must show offsite uploads (not the LOCAL ONLY warning), and the
restore drill below must have been run at least once.

Configure a producer signing key before starting the backup service. Create a
deployment-specific EC key under `umask 077` using
`openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out producer.pem`.
Set `BACKUP_SIGNING_KEY_FILE` to its
absolute path outside the checkout. Export its public key with
`openssl pkey -in producer.pem -pubout -out producer.pub.pem`, and pin that
public key through a channel independent of the backup bucket. Preserve trusted
old public keys for any retained dumps they signed.

Restore a dump after verifying its producer signature. Keep the dump and its
detached signature together. Legacy unsigned dumps require independently
established provenance before use.

```sh
set -euo pipefail
# DUMP points to the locally staged, read-only download (.sql.gz or .sql.gz.age).
openssl dgst -sha256 -verify "$BACKUP_VERIFY_KEY_FILE" -signature "$DUMP.sig" "$DUMP"
# For an encrypted dump, decrypt these verified bytes to a private local file.
if [[ "$DUMP" == *.age ]]; then
  umask 077
  age -d -i "$AGE_KEY_FILE" -o "${DUMP%.age}" "$DUMP"
  DUMP="${DUMP%.age}"
fi
gunzip -c "$DUMP" \
  | docker compose -f docker-compose.stack.yml --env-file "$FCP_ENV_FILE" exec -T postgres \
      psql -U convex -d "$POSTGRES_DB" -v ON_ERROR_STOP=1
```

### Before reopening access after a datastore restore

Keep public ingress closed for both a SQL restore and a Convex
`import --replace-all`. Stop `web` and `backup` before the restore and use the loopback
deployment endpoint from the host or the instance-admin deployer. Deploy the
current recovery functions to the restored instance while ingress is closed.

From that instance-admin Convex CLI, run
`bunx convex run apiTokens:revokeRestoredTokens '{"cursor":null}'`. If the
response has `isDone: false`, repeat with the returned `cursor` until it reports
`isDone: true`. This invalidates all restored bearer tokens, including member
tokens. Reissue only authorized tokens after completing recovery and before
restarting the affected automation.

Keep a current administrator passkey inventory outside the datastore
snapshots. Update the independently trusted copy whenever admin access or
passkeys change. The instance-admin command
`bunx convex run admins:recoveryPasskeyInventory '{}'` exports the active
admin usernames and their passkey IDs and public keys. Retain the inventory
in protected operator storage so a backup writer cannot replace it.

After restoring and while ingress is still closed, run
`bunx convex run admins:reconcileRestoredAdmins "$(cat "$APPROVED_ADMINS_FILE")"`
with that current, independently trusted inventory. Reconciliation removes
unapproved passkeys, deactivates unapproved admin accounts, invalidates
restored admin sessions, and clears old invitations. It aborts before making
changes if no approved passkey matches. In that case keep ingress closed
until an operator establishes a trusted administrator. Reopen access only
after both token and administrator recovery succeed.

Run `bunx convex run lib/hpkeCrypto:initializeEpochStore '{}'` after any data
import and before restarting `backup` and `web`. The action prepares a fresh
epoch when manifest signing is enabled and deletes legacy epoch rows that
contained private seeds. Apply normal protected retention to previously
created backups, which can still contain those seeds.

Run a **restore drill** before launch and periodically after:
`bash docker/restore-verify.sh` verifies the signature with `BACKUP_VERIFY_KEY_FILE` and restores the latest dump into a scratch DB,
asserts core-table row counts, and drops it (set `AGE_KEY_FILE` for encrypted
dumps; it decrypts with the backup image's `age`, so the host needs none, and
any SQL error fails the drill). A backup that has never been restored is not a
backup.

### Exports stay outside the checkout

The deployer image is built from the whole checkout (`COPY . .` in
`docker/deploy.Dockerfile`), so anything sitting in the repo directory at build
time is baked into the image, and stays in its layers after the file itself is
deleted. A `convex export` zip carries every member's `accountIdHash` and live
subscription tokens in plaintext; an env capture carries `ACCOUNT_ID_PEPPER`. So
every recipe here writes them to **`$HOME/fcp-snapshots`** (mode 700, owned by
whoever runs the stack commands; §0 does not require root), outside the
checkout. Any directory outside the checkout works; use the same one in every
recipe. As a backstop, `.dockerignore` and `.gitignore` both exclude
`snapshots/`, `*.zip`, `*.sql`, `*.sql.gz*`, `*.age` and `convex-env-*`, and
`convex/deployPins.test.ts` holds the `.dockerignore` list in place.

The `web` image's final stage copies only the built `dist/` and the `Caddyfile`,
so a stray export never reaches the image Caddy runs. Its build stage does copy
the whole context, though, so the host's build cache can still hold one.

**An export already in the checkout** (from the old `mkdir -p snapshots` recipe,
or written by hand). From the checkout, list what is there:

```sh
find . \( -path ./.git -o -path ./node_modules \) -prune -o \
  \( -name snapshots -o -name '*.zip' -o -name '*.sql' -o -name '*.sql.gz*' \
     -o -name '*.age' -o -name 'convex-env-*' \) -print
```

Move what you still need (the newest pre-upgrade export, say) into
`~/fcp-snapshots` and delete the rest. Deleting the file does not take it
out of the deployer image, so rebuild the image, remove the exited one-shot
container that still holds the old image (the next §6 deploy recreates it), and
prune the old image layers and the build cache:

```sh
install -d -m 700 "$HOME/fcp-snapshots"
mv <file you keep> "$HOME/fcp-snapshots/"  # then rm the rest, and rmdir snapshots
docker compose -f docker-compose.stack.yml --env-file .env.<stack> build deployer
docker compose -f docker-compose.stack.yml --env-file .env.<stack> rm -f deployer
docker image prune -f
docker builder prune -af
```

`docker image prune` also drops the older dangling deployer images, which hold
whatever the checkout held at their build. Both prunes are host-wide, and
`docker builder prune -a` makes the next build re-run `bun install`, so it is
slower once. Check the rebuilt image
holds none of them (no output):

```sh
docker compose -f docker-compose.stack.yml --env-file .env.<stack> \
  run --rm --no-deps --entrypoint sh deployer -c \
  'find /app -path /app/node_modules -prune -o \( -name snapshots -o -name "*.zip" -o -name "*.sql" -o -name "*.sql.gz*" -o -name "*.age" -o -name "convex-env-*" \) -print'
```

The host already holds the live database, so an export that never left it needs
no rotation. If the image or the file was ever copied off the host (`docker
save`, a registry push), treat its contents as disclosed.

### Upgrading the Convex backend (image re-pin)

**Policy.** The `convex-backend`/`convex-dashboard`/`keygen` pins in
`docker-compose.stack.yml` are bumped **monthly**:
`.github/workflows/convex-repin.yml` opens a PR on the first Monday, anchored
to the newest version announced on [ship.convex.dev](https://ship.convex.dev/)
(the `convex` npm releases) that is **at least 7 days old**. An "anchor" is the
first precompiled release whose commit contains that version's release commit
(`npm release version X.Y.Z`, or `Bump convex to X.Y.Z and add changelog` from
1.51.1) and whose images are on the registry — Convex publishes no notes for
individual backend builds, so anchoring gives every bump real release notes and
keeps the backend in lockstep with the Dependabot-managed `convex` CLI in
`bun.lock` (land any open Dependabot
`convex` PR in the same window; the deployer's pinned CLI is what pushes to the
upgraded backend). Nothing auto-merges and nothing auto-deploys. A new pin
soaks on **beta ≥3 days** before prod deploys the same commit.

_Security exception:_ a fix for an actively exploited backend issue jumps the
queue — `gh workflow run convex-repin.yml -f version=X.Y.Z` (or
`-f release_tag=precompiled-…` when the fix is not in any npm release yet), and
the soak collapses to "beta is green" at operator judgment.

_Node security releases_ never wait for this flow: the images' Node comes from
`docker/convex-node/`, whose own Dependabot entry is checked every day. No
migration runs, so beta green is enough soak.

_Escalation:_ `convex-release-watch.yml` files an issue only when the pinned
release is older than its staleness threshold — i.e. only when this flow has
stalled. Being some releases behind is normal; Convex ships near-daily.

Caveat to keep in mind while reviewing the PR: the npm release notes describe
the CLI/client surface. The PR's release-to-release compare link is the
**only** changelog for backend internals — skim it for renamed or
newly-required backend env vars (the `backend` service sets a specific list in
the compose file; `RUST_LOG=info,convex-cloud-http=warn,common::http=warn` is
the fragile one: both are log target names, and a rename puts request URIs,
member subscription tokens included, back in the log),
Postgres schema changes, and changes to `generate_admin_key.sh` (the `keygen`
one-shot parses its output).

**Pre-upgrade checklist** (run on beta first; repeat on prod with `.env.prod`
before the prod deploy — the beta export is not a prod backup):

1. `backup` service healthy, heartbeat fresh:

   ```sh
   docker compose -f docker-compose.stack.yml --env-file .env.beta ps backup
   docker compose -f docker-compose.stack.yml --env-file .env.beta exec backup ls -l /backups/.heartbeat
   ```

2. Take an on-demand snapshot export through the deployer container (the
   "One-off functions" recipe with a host mount; `--no-deps` is right — the
   backend is already running on the OLD image, which is exactly the state you
   want the export to capture). The mount is the snapshot directory OUTSIDE the
   checkout: an export in the repo directory gets baked into the next deployer
   image (§ Exports stay outside the checkout):

   ```sh
   install -d -m 700 "$HOME/fcp-snapshots"
   docker compose -f docker-compose.stack.yml --env-file .env.beta \
     run --rm --no-deps -v "$HOME/fcp-snapshots:/snapshots" --entrypoint bash deployer -c '
       export CONVEX_SELF_HOSTED_ADMIN_KEY="$(grep "|" /keys/admin_key | tail -n1 | tr -d "[:space:]")" \
       && bunx convex export --path "/snapshots/pre-upgrade-$(date -u +%Y%m%dT%H%M%SZ).zip"'
   ```

3. Capture the deployment env alongside it (encrypted, same recipient as the
   dumps — see § Backups & restore):

   ```sh
   docker compose -f docker-compose.stack.yml --env-file .env.beta \
     run --rm --no-deps -T --entrypoint bash deployer -c '
       export CONVEX_SELF_HOSTED_ADMIN_KEY="$(grep "|" /keys/admin_key | tail -n1 | tr -d "[:space:]")" \
       && bunx convex env list' \
     | age -r "$BACKUP_AGE_PUBLIC_KEY" -o "$HOME/fcp-snapshots/convex-env-$(date -u +%Y%m%d).txt.age"
   ```

   Note the export does **not** cover the backend's `data` volume (file blobs)
   — see the coverage notes in § Backups & restore.

   From the npm 1.51.1 anchor the backend can hold a deployment variable as a
   _secret_: functions read it, but `convex env list` prints `[Secret omitted]`
   in place of its value, so this capture would not hold it. Nothing here makes
   one (the deployer's `convex env set` leaves variables readable). If you mark
   one by hand, keep its value in `.env.convex` or the password manager.

**Deploy.** Different from the §6 recipe (which recreates `web deployer` only)
— an image re-pin must recreate the three Convex containers:

```sh
git pull
docker compose -f docker-compose.stack.yml --env-file .env.beta \
  up -d --build --force-recreate backend dashboard keygen deployer
```

`--build` because the backend and dashboard are built, not pulled:
`docker/convex-node/` puts a patched Node on top of the pinned image
(see `docs/convex-self-hosting.md` § Node runtime). The same command deploys a
Node-only re-pin of that file. `keygen` re-runs on the new binary (its
`generate_admin_key.sh` ships in the backend image); the deployer re-push is
idempotent insurance, and its log prints the Node the backend now runs
(`node-floor: backend Node v…`). Backend +
dashboard restart, so there is a short API gap — fine on beta, announce it for
prod.

**Verify:**

```sh
docker compose -f docker-compose.stack.yml --env-file .env.beta logs backend | grep -i migration
# each `Executing Migration N/M` line names the line to wait for (`Migrated N`);
# done at `db metadata version up to date at M` + `Migration complete`. A big
# jump may run several and take a while — do NOT restart the backend mid-migration.
docker compose -f docker-compose.stack.yml --env-file .env.beta logs --tail=40 deployer   # [deploy] OK
curl -fsS https://beta.freesocks.org/readyz
# no request URIs in the new binary's log (a renamed log target shows up here; docs/privacy.md §4)
docker compose -f docker-compose.stack.yml --env-file .env.beta logs --no-log-prefix backend \
  | awk '/uri: \/|"(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) \// { n++ } END { print n+0, "request URIs"; exit (n > 0) }'   # 0, exit 0
docker compose -f docker-compose.stack.yml --env-file .env.beta ps   # nothing unhealthy/restarting
```

Plus: the dashboard loads over the SSH tunnel, and the next backup cycle goes
green (the sidecar talks to Postgres, not the backend, but a green cycle after
the upgrade is the cheapest proof nothing wedged).

**Prod promotion.** Same commit, ≥3 days later: rerun the full pre-upgrade
checklist against `.env.prod` (including prod's own export), deploy, verify.

**Rollback truth.** Re-pinning back to the old sha is **not** a rollback once
migrations have run: upgrades apply in-place DB migrations, Convex documents no
downgrade path, and an older binary against a migrated database is undefined
behavior. The only real rollback is restore-from-backup — `bunx convex import
--replace-all` of the pre-upgrade export (via the same deployer recipe), or the
pg_dump restore above. Follow the post-restore access checks before reopening ingress.

One more drift hazard: the **dev stack** (`docker-compose.yml`) deliberately
runs `:latest`, so local dev can be _ahead_ of beta/prod — behavior that works
locally may come from a build the stack does not have yet.

### Image vulnerability scan

`.github/workflows/image-scan.yml` runs Grype over every image
`docker-compose.stack.yml` runs: the built ones (web, deployer, backup, and the
backend and dashboard on the Node overlay, with the stack's own build args) and
the Cap privacy overlay, and the pulled ones (postgres, valkey, keygen). It reads the service list and
every ref from the stack file, so a new service or a re-pin needs no edit
there (a service built from one stage of a shared Dockerfile, like
`hpke-epoch-store`, is scanned as that stage). It runs daily after Dependabot,
on pull requests and pushes to main that touch `docker/**`, the stack file,
`package.json` or `bun.lock` (the deployer image installs them), and on demand
(`gh workflow run image-scan.yml`). Findings land in the Security tab under
code scanning, one `image/<service>` category per service; the run's summary
has the counts.

Alerts alone went unread (over a thousand open by Dec 2026), so the daily run
on main also keeps one issue, **"Image scan: critical CVEs with a released
fix"**, open while any image has a critical finding: a table per service
(built here or upstream) and every critical CVE with its package, path and
fixed version. A finding that does not apply is dismissed in the Security tab
with the reason, and the next run leaves it out of the issue. The issue closes
by itself once none remains, and a run where a scan failed leaves it alone
rather than reading the missing image as clean.

It complements the update bots rather than replacing them: scanner data lags a
new CVE by days to weeks, so a Node security release still arrives first as the
daily Dependabot PR for `docker/convex-node/`. Only CVEs with a released fix are
reported, and no run fails on one. On a pull request, GitHub's code scanning
check flags the alerts the change adds over main's last scan. Acting on an
alert:

- **A built image:** bump the base image (often a Dependabot PR is already
  open) or the dependency.
- **A pulled image:** the fix is a newer upstream image: a Dependabot or
  `convex-repin.yml` PR, or a by-hand re-pin. Nothing in this repo patches it.
- **`keygen`'s `node`:** keygen is the plain upstream Convex image, so it
  carries upstream's lagging Node. It runs only `generate_admin_key.sh`, never
  Node, so dismiss those as "won't fix"; the `backend` and `dashboard` alerts
  are the ones that count.

Grype was picked because it reads the bare `/usr/bin/node` binary in the Convex
images; Trivy reports no Node CVE there. Its image is a FROM line in
`docker/ci-tools/Dockerfile` (never built), with the other images the workflows
and scripts `docker run`: Dependabot keeps them current there, and
`convex/deployPins.test.ts` fails a digest pin written into a workflow or a
script instead. The vulnerability database is fetched fresh on every run.

The backup image builds `age` from source on the Go image in
`docker/backup.Dockerfile` (Debian's package carried an old Go standard
library and its critical CVEs). Dependabot moves the Go image; move
`AGE_VERSION` by hand. A dump written by an older `age` still decrypts. A service
removed from the stack keeps its `image/<service>` alerts open until you delete
that configuration on the code scanning tool status page.

### Dependency audit

GitHub's dependency graph does not read `bun.lock`, so Dependabot alerts and
security updates never fire for the npm tree, and Dependabot's version updates
move direct dependencies only. `.github/workflows/dependency-audit.yml` runs
`bun audit` (the npm advisory database, every package in the lockfile) daily,
on pull requests and pushes to main that touch `package.json` or `bun.lock`,
and on demand. A pull request fails on a high or critical advisory; on main the
daily run keeps one issue, **"Dependency audit: high or critical npm
advisories on main"**, open until the audit is clean.

The fix is usually `bun audit fix`, which upgrades a transitive package inside
every dependent's range and changes only `bun.lock`. `bun audit fix --dry-run`
names a dependent whose range blocks the fix: bump that dependent, or add an
`overrides` entry once the newer version is checked against it.

### Convex security advisories

Convex publishes advisories on its upstream repository.
`convex-release-watch.yml` runs daily and keeps one issue, **"Convex
self-hosted: a security advisory postdates the pinned release"**, open while
any advisory was published after the pinned release. Read each: one that
affects the self-hosted backend or dashboard, fixed in a newer release, is a
reason to re-pin now (`gh workflow run convex-repin.yml -f
release_tag=<release>`) rather than at the first-Monday run. The issue closes
once the pin postdates every advisory.

### Rollback (A4)

Deploys are idempotent and the contract changes are kept additive (backend-first
is safe). To roll back:

1. **Backend/functions:** check out the previous good tag and re-run the deployer
   (`docker compose -f docker-compose.stack.yml up -d --build --force-recreate deployer`
   — `--force-recreate` so the one-shot actually re-runs), or in CI
   re-tag the previous good commit (`git tag -f vX … && git push -f --tags`), or
   `git revert` the bad commit and tag. `convex deploy` replaces the function set.
2. **SPA:** rebuild the `web` image from the previous tag
   (`docker compose ... up -d --build web`) — it bakes the SPA from that checkout.
3. **Schema:** Convex applies schema on deploy; a rollback that drops a field
   only affects new writes. Restore from a backup only if data was corrupted.
4. **Convex backend image:** there is no image rollback once its in-place DB
   migrations have run — restore the pre-upgrade export instead. See
   § Upgrading the Convex backend above.

### Incident runbook (quick reference)

- **Backend down / `/readyz` 503:** check `docker compose ps`, `logs backend`,
  `logs postgres`; restart `backend`; if Postgres is the cause, see below.
- **Backend restarted by itself, exit code 0:** usually a disk stall. If a write
  to Postgres takes longer than `POSTGRES_TIMEOUT_SECONDS` (120 here, 30 in
  Convex itself), Convex retries it, and exits when it can't tell whether the
  first attempt was saved. `logs postgres` then shows a burst of
  `duplicate key ... "documents_pkey"` followed by `Broken pipe`. Look for a VM
  snapshot (`journalctl -t qemu-ga`) and for a long `sync=` in the
  `checkpoint complete` lines.
- **Postgres disk full:** prune old WAL/backups, grow the volume, restart. The
  `backup` service keeps only `BACKUP_RETENTION` local copies; offsite is durable.
- **Cert expiry:** Caddy auto-renews; if it fails, check `logs web`, that `:80`
  is reachable (ACME HTTP-01), and `ACME_EMAIL` is set.
- **Cap (captcha) outage:** `/get-account` + login fail closed. Check `logs cap`
  / `logs valkey`; restart. As a temporary measure an operator can loosen the
  `freetier.create` / `account-login.*` limits in the admin CMS, but the captcha
  is a primary anti-abuse control — restore it promptly.

### Cap image provenance (accepted risk)

The `cap` service builds `docker/cap/Dockerfile`, whose base is pinned **by digest** to `tiago2/cap` — an individual's
Docker Hub repo, not an org image. The digest pin prevents silent substitution;
the residual risk is **availability** (repo deleted/renamed ⇒ future pulls
fail; the host's local image cache keeps the current one running). Before GA,
mirror the digest into an org-controlled registry and repoint the compose
Dockerfile's `FROM` line, retaining the privacy overlay:

```
docker pull tiago2/cap@sha256:<pinned-digest>
docker tag  tiago2/cap@sha256:<pinned-digest> ghcr.io/<org>/cap:<version>
docker push ghcr.io/<org>/cap:<version>      # then keep a digest pin on the mirror
```

## Walking the edges on a test deployment

Two walks prove the parts of edges that cannot be exercised by hand alone. Both run on a test
deployment only; production never gets `EDGE_SIMULATOR_ALLOW`. Anything billable (a spare, a
front, a machine), a real client and every typed approval are the owner's; deploys, env changes
and one-offs follow "One-off functions" above.

### Walking automatic rotation

Proves: test block evidence, the detector, the start checks, a burn onto a tested spare, the
epoch, members' subscriptions changing and a real client moving by itself
(`docs/edges.md` "Simulating a block on a test deployment").

Preconditions

1. In `.env.convex`: `EDGE_MARK_PEPPER=<openssl rand -hex 32>` and
   `EDGE_SIMULATOR_ALLOW=simulate-blocks`; recreate the deployer and check the log for both
   `env set` lines. Every admin page then shows "Block simulator is on", and the
   `mark_pepper_missing` preflight warning is gone.
2. A fronted node live behind two published L4 edges and **no tested spare yet** (the first
   negative check needs its absence).
3. Edges, Settings: Automatic protection on, then **turn `edge.autoProvisionToDesired` off**
   so nothing is provisioned during the walk (detection, rotation and standby publishing stay
   on). The origin's own Auto rotate on (guided-setup origins have it). Keep the default
   cooldown. Caps for a test: `detect.fleetRotationsPerDay` 3, `maxRotationsPerRelayPerDay` 2.
   The fleet brake needs three suspected origins, so a one-origin test cannot engage it.
4. Probes on; pick a country with address checks on where the edges read reachable from at
   least two networks (Edges, Probes).
5. A controlled client on a desktop machine that refreshes by itself on a short interval, with
   an automatic url-test group holding primary and backup and a log of the address each
   connection dials (`docs/client-compatibility.md` "Refresh behaviour": Clash Party, or a
   bare Mihomo core with a proxy-provider on the member's URL). Record its name and version.

Walk

1. Baseline: no attention items. Fetch the member's key through the web container (the
   subscription route answers on the site's Host; with an https Caddy use
   `curl --resolve <site>:443:127.0.0.1 https://<site>/api/v1/sub/<token>`), note the
   endpoints and the `ETag`, fetch again with `If-None-Match` and expect 304 (once with
   `--compressed`).
2. Start a poller standing in for an app: a shell loop every 60 s sending `If-None-Match`,
   logging time, status and endpoints. It proves the HTTP contract, not client behaviour.
3. The real report path: report a problem from the member page (primary connection, country
   consent). The consent block's country starts as the member's "Where are you connecting from?"
   answer; the connection question is asked only while the member's last download matches the
   origin's current addresses. Admin, Telemetry, Recent events shows the report's country and,
   under Origin, the origin, `primary, counted` (weight 1) and a link to the primary edge.
4. No tested spare: Simulate a block (test) on the member's primary edge in the chosen country.
   Within one detector pass the origin is suspected and the start is refused
   `edge.no_verified_spare` (attention `needs_test`, critical); no rotation exists and the test
   block stays live. End it. Then add a spare from the node's approved account and template
   (billable) and test it (Try it, Works).
5. Client failover, measured: on the controlled client's machine, block the member's primary
   address (pf on macOS, nftables on Linux). Record the time to the first connection dialled to
   the backup address.
6. Simulate a block on the same edge again. Within one pass: `edge.block_suspected` (simulated,
   corroborated), then a rotation `replace` + `burn`, actor system, reason
   `detector:reports:simulated`, "Blocked in" showing the country, a Test block marker; phases
   select, verifying, publishing (host_flipping only for the listener's template edge),
   confirming, finalizing, done; epoch +1; the test block shows `consumed`.
7. Members moved (HTTP): the poller turns 200 with a new `ETag` within a minute of `done`, the
   body lists the spare and not the burned address, the next poll is 304.
8. Cooldown, right away while the origin's cooldown is well ahead: simulate a block on the new
   primary; within one pass it is suspected, vetoed `cooldown`, nothing starts. End it as soon
   as the veto shows.
9. Members moved (client), no manual action: wait for the controlled client's own scheduled
   refresh. The evidence is the client's log and loaded configuration (its update time, the
   new address), not the subscription's delivery stamp (the poller moves that too). Then its
   first connection to the spare. Record block, failover, rotation done, client refresh and
   first dial to the spare; lift the client-side block.
10. Afterwards: suspicion clears after three passes; nothing was provisioned; the burned edge
    drains for `edge.burnedDrainMinutes`, then is destroyed (check later, and at the provider);
    an L7 front is first kept up while apps that have not refreshed may still hold it
    (`edge.drainHold.*`, docs/edges.md "Fronts kept up for apps that have not refreshed").
11. The opt-in: `bunx convex env remove EDGE_SIMULATOR_ALLOW` (deployer recipe). A live test
    block stops counting at the next pass and new ones are refused (403). Set it again if more
    walks follow.
12. Replenishment (billable): turn `edge.autoProvisionToDesired` back on; upkeep provisions one
    spare within the account's budget; test it.
13. Wind down: leave automation on with the caps, or switch it off. Record the timings.

### Walking an L7 front

Proves: a CDN front for the WebSocket mode, its automatic proof, its renewal, a manual and an
automatic L7 replacement.

Inputs (the owner's): an L7 provider account that carries WebSocket, its API token with the
scopes the account form lists, a daily allocation budget above 0, its DNS account and zone when
the adapter needs one, and a machine for a front node.

1. Set up this backend with the origin DNS account and zone (origin names `<label>.<zone>`) and
   the `freedom-ws` placement, so its group has a pool.
2. Enable `freedom-ws` in Admin, Connection modes (decide whether it becomes the default).
3. Mint an `admin:edges:register` token bounded to the backend; run the node role with
   `node_mode=freedom-ws`; expect `machine_ready` (origin name resolving, public certificate,
   WebSocket path proxied, a foreign Host answered).
4. Add the L7 account under Edges, Providers and test it. Check the origin TLS contract for the
   adapter (`docs/edges.md` "Node role contract"); the plan refuses `dns_zone_missing`,
   `origin_transport_missing`, `zone_mode_unknown` and `origin_tls_mismatch` before anything is
   provisioned.
5. Protect the node: one front is provisioned (minutes on an asynchronous adapter), proven end
   to end with the qualification credential (no Try it for L7), the account is trusted
   automatically, the run rehearses; approve by typing the node name; the node goes live.
6. Member check: switch the test member to the WebSocket mode in place (same URL). The body
   holds the front hostname in sing-box, Clash and link formats and none of the node's
   addresses; a real client connects.
7. Proof upkeep: over a few hours the reconcile renews the proof before its lifetime ends; the
   front never leaves rendering.
8. Manual Replace: a new front is provisioned and proven, published, epoch +1; the old one
   drains; the poller sees the new hostname.
9. Automatic: turn `edge.l7.autoSelect` on (a listener only frontable at L7 is refused
   `edge.l7_auto_select_disabled` otherwise). File no real reports against the front in the 30
   minutes before (every country the start snapshots must read reachable for the new front).
   Simulate a block on the front in a country where the probes have vantages; the rotation shows
   that country under "Blocked in"; the new front must read reachable there within 15 minutes
   (from provisioning, or the start when a standby is used), across several detector passes,
   else the rotation fails `qualification_inconclusive`. The test block is consumed either way,
   so nothing repeats. Members move as in the rotation walk. For the controlled client, compare
   the old and new hostnames' addresses first: a CDN often answers both from shared addresses,
   and blocking those would cut the replacement too; then emulate the block by name (point the
   old hostname at an unroutable address in the machine's hosts file).
10. Clean up: decide whether the front node stays; turn `edge.l7.autoSelect` off if not soaking.
