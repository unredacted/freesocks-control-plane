# Project inventory: features, open work, and code status

**Updated 2026-09-08 (client-compatibility CI).** Landed: a **client-compatibility suite**
(`tests/compat/`, `scripts/compat/`, `docker/compat/`, `docker-compose.compat.yml`; runbook
`docs/client-compatibility.md`) run by the new **Client compatibility** workflow on every PR:
every catalogued client's subscription rendered through FCP's real `/api/v1/sub` handler against
a live throwaway Remnawave backend (format per User-Agent, exact-UA cache isolation, refresh after
a Host change), pinned sing-box + Mihomo engines through a REALITY tunnel to an origin only the
proxy can reach (HTTPS, remote DNS, UDP DNS, wrong-credential fail-closed), the checksum-verified
**SFL 1.14.0 Linux package** imported + refreshed for real (deep link and manual URL entry, its
own daemon started in the container), and the report-issue dialog in Chromium + Firefox. Also a
nightly latest-upstream discovery job, a manual deployed-fronts smoke workflow (canary
subscription), SFL in a real Debian 13 Xfce session (a KVM guest on a standard hosted runner), and
a release-time certification gate over `tests/compat/application-evidence.json`. Found by the suite: the official SFL/SFW desktop
clients send `SFL (sing-box 1.14.0; language en_US)`, which the sing-box User-Agent rewrite in
`convex/lib/backends/remnawave.ts` did not match (the member-reported `decode config: invalid
character 'd'` import failure on Linux); fixed + pinned by tests. The report dialog also gained
a viewport-height cap with internal scrolling (its Send button could sit below a short screen).

**Updated 2026-07-16 (status page + referrals, branch `v2`).** Landed: the **public
network-status page** (`/status` — per-location online + coarse load bands, an
operator-curated country × connection-mode censorship-availability matrix, and
operator-published incidents, all CMS-editable; §1.7/§1.9); the member **node
surface** (the Access Pass shows the key's node label + location load band and
deep-links to `/status#loc-<code>`; the location picker shows load hints);
and the **referral program** (`FSR-…` share links, paid-conversion-gated
rewards: instant referee bonus + vested referrer bonus + monthly cap; §1.7).
Earlier: the 2026-07-16 locations + node-status + billing-hardening batch
(§1.5/§1.9), and the 2026-07-13 doc reconcile below.

**Updated 2026-07-13 (doc reconcile, branch `v2`).** Landed since the 2026-07-08 note:
**in-app donations** (membership add-on + standalone card funding a shared monthly
free-user bandwidth bonus, with GB-only public impact surfaces — §1.7 / `docs/billing.md`);
the **BTCPay** self-hosted Bitcoin rail (4th rail); **opt-in member passkeys** (§1.1);
the **DB-driven client catalog** gained `easeOfUse` + open-source/license metadata and
install-page links (refresh via operator-run `seed:refreshDefaultClients`); the
**account-number reveal** became a forced download + paste-back verify (§1.9); the
**Xray no-log hardening** admin card (§1.6 / `docs/backends.md`); the **site announcement
banner** (`site.*` settings); **`freeGrants` + `auditLog.ipHash` schema-dropped** (the
no-stored-IP work is complete — `docs/privacy.md`); the legacy `turnstileToken` fallback
removed; **i18n native-review packets** (`bun run i18n:review` → `translation-review/*.md`);
a WCAG pass (zero contrast failures; 44px mobile touch targets); and the Remnawave
update-user contract-safety fixes (pinned in `docs/backends.md`).

**Previous update 2026-07-08 (audit-fix pass, branch `v2`).** A full-pass audit + fixes landed:
(WS1) issuance never mints a mode group-less Remnawave key — an unbound connection mode now
falls back across pools (mode → default → any bound) and `switchMode` rejects an unbound
target instead of tombstoning a live key; (WS2) **idle free users are deactivated + RETAINED,
never deleted** — a new `users.status:'inactive'` (login-reactivatable) + `users.freeKeyExpiresAt`
idle marker; the daily cron is now `deactivate-idle-free`, and operator-run `purgeInactiveFree`
is the only removal path; (WS3) `adminApi.statusSummary` reads a maintained `appState`
user-status counter (self-healed by a daily `user-counts-reconcile` cron) instead of an O(users)
scan that 500-ed the /status health-gate; (WS4) the fronted `/api/v1/sub` route sends
`Vary: User-Agent` (+ `private, no-store` for HWID requests); (WS5) `/api/v1/config` +
`/api/v1/hpke/keys` are per-IP rate-limited; (WS6) removed dead migration-era symbols
(`tiers.list`/`listActive`, `BILLING_PROCESSORS`, `remnawaveNodes.stablePlacement`).

**Update 2026-07-28 (branch `beta`): the DB-driven mode catalog + multi-backend overhaul.**
The compiled connection-mode catalog became three tables — `connectionModeFamilies`,
`connectionModes` (string slugs stay the wire id; full admin CRUD at **Admin → Connection
modes**: create/edit/delete families + modes, deliveryStyle/icon/audience/order/backend
applicability, family-default + censorship-recommendation flags, strand-nobody delete guards),
and `modePlacements` keyed `(modeSlug, backend)` behind a per-backend `PlacementResolver`
registry (`convex/lib/placement.ts`) — so any backend can participate in modes and availability
is per-backend (`availableBackends`; the SPA judges against the member's own backend). A
declarative capability record (`convex/lib/backends/capabilities.ts`) replaced the
`backend === 'remnawave'` branch sites; backend-id unions all derive from `BACKEND_IDS`
(`src/shared/contracts/backendIds.ts`); tiers gained a symmetric N-ary `peerGroup`
(`peerTierId` is a deprecated read-fallback). The migration release's `seedCutover` converted
legacy state automatically (appSettings copy/pools folded into rows, legacy `evade`/`privacy`
user ids rewritten, peer pairs grouped). **The deploy-2 cleanup landed right after on `beta`**:
the legacy shims (`LEGACY_MODE_ID_MAP` + read-point canonicalization, the appSettings pool
read-fallback, `users.canonicalizeConnectionMode`, the seed absorb/rewrite steps) are GONE, and
the one-shot `seed:cleanupLegacyModeSettings` deletes the dead appSettings rows (guarded: refuses
while any user still holds a pre-rename id). A deployment predating the migration release must
pass through it before taking deploy-2 code — on `main` that meant TWO sequential PRs (both
deployed to prod 2026-07-30; 1478 member rows migrated, cleanup ran on both stacks).
`ansible-role-freesocks` migrated to the generic placement route + per-slug default-mode PATCH
and both stacks converged with it, after which the legacy Remnawave placement-route ALIAS (and
its `evade`/`privacy` id mapping) was REMOVED (2026-07-30) — the legacy path now 404s, pinned
by a test. Behavior fixes shipped with the overhaul: the geo suggestion can no
longer point at a disabled/unbound mode; switch-mode validates per-(mode, backend) availability;
switch-mode on a placement-less backend is a preference no-op (no more tombstoning a working
key); the /status matrix stopped leaking deprecated columns and the admin matrix editor stopped
erasing disabled modes' cells on save.

**Last reconciled against the code: 2026-07-13.** The note below is from the earlier
node-placement reconcile and still holds. **2026-07-07** (branch `v2`, after the node-placement
redesign — Phases 1–5a). That redesign replaced the earlier mode group-pool "load balancing" (which
balanced nothing in a real fleet: a Remnawave internal mode group is a set of transports, not a node)
with **issuance-time node placement**. The generic backend layer is now **mode group-free** — it
carries an opaque **`placement` handle** (`subscriptions.backendPlacement`); only Remnawave-local
code maps it to a mode group UUID. A **connection mode** (renamed from "connection profile"; leaf ids
`freedom-ws` / `freedom-reality` / `freedom-xhttp` / `privacy-reality` / `privacy-hysteria` under the parent families `freedom` /
`privacy`, data-driven with a `deliveryStyle` capability flag and an admin `enabled` toggle at
both levels) binds a **pool of per-node mode groups**
(`remnawave.modePlacement.<id>.squads`), and issuance homes each new key to the **least-loaded
node** of that pool by node telemetry (`usersOnline` + optional realtime bandwidth, cached in
`remnawaveNodeStats` by the healthcheck cron); the pick is persisted so tier pushes never re-home
a live key. Remnawave specifics moved behind a namespaced admin surface — **Admin → Remnawave**
(placement binding, now `PATCH /api/v1/admin/backends/remnawave/mode-placements`
[`admin:servers:write`] — the original `/admin/remnawave/mode-placements` path this redesign
introduced was removed 2026-07-30; `GET /api/v1/admin/remnawave/node-stats`
[`admin:servers:read`]) — while the mode catalog moved to the per-entity
`/api/v1/admin/connection-modes` CRUD routes (`admin:settings:write`; the bulk PATCH this
paragraph originally described is gone). A one-time cutover migration copied live subs/users/settings onto
the new fields, after which the old fields (`subscriptions.remnawaveSquadUuid`,
`users.connectionProfileId`, `tiers.remnawaveSquadUuid`, the `remnawaveSquadStats` table) + the
migration itself were **removed** (Phase 5b). See `docs/backends.md` § "Node placement".

Earlier the pre-launch polish pass added: **connection-mode descriptions** — admin-editable
label + description that override the member picker's translated copy per-mode when set; per-
instance **`maxKeys` capacity caps**; the **device-limit enforcement toggle**
(`devices.enforcementEnabled`, default OFF = unlimited-by-default) that gates every
`hwidDeviceLimit` send, plus the **FCP-front HWID fix** — `GET /api/v1/sub/<token>` now
forwards `x-hwid`/`x-device-os`/`x-ver-os`/`x-device-model` so backend device registration +
enforcement work through the front, with app-compatibility gating in the connect UI; the
**privacy-by-default** hardening (explicit Caddy `log … output discard`, `RUST_LOG` request-
line silencing, Cap error-log/geo posture — see `docs/privacy.md`); a **Docker refresh**
(digest re-pins, valkey 8→9, a backup-sidecar healthcheck); and **first-deploy** fixes
(loud `convex env set` failures, the bootstrap secret printed every deploy).
Earlier: the full-audit pass:
the **retryable webhook dedupe claim** (a grant that throws no longer strands the event —
`webhookEvents.status` pending/processed/failed), member **device revocation**
(`POST /api/v1/account/devices/revoke`, Remnawave HWID), WebAuthn-challenge **retention
sweeps**, rate limits on rotate + device-revoke, translated
member error codes, a lazy-loaded Cap widget, per-route titles + back/forward scroll
restoration, a proactive admin auth gate, membership-code pagination, rate-limit
reset-to-default, and URL-persisted admin filters; before that, the improvement-roadmap
pass: an admin landing **dashboard** with a shared `GET /admin/status` and audit-log filtering,
an admin-configurable **theme system**, **admin/passkey lifecycle** (deactivate/reactivate and
per-passkey revoke, guarded), IaC-friendly **by-slug / by-name CRUD** with declarative
mode group↔tier binding and an **automation-token** bootstrap for the Ansible role, per-rail
**billing readiness**, tier **duplicate**, onboarding **skeletons**, a copy sweep, and the
**Paraglide** i18n migration; on top of the earlier launch-readiness pass: Cap captcha, W2
rate-limit policies, W3 support ID, W4 redemption codes, i18n/RTL, and the A1–A4 plus P1/P2
hardening). This is a map, not a spec; if it disagrees with the source, trust the source and fix
this file. It exists so a new maintainer (or a future automated pass) can tell at a glance what's
**live**, what's **deliberately deferred or scaffolded**, and what's genuinely **open work**, and,
in particular, so nobody deletes intentional scaffolding while "removing dead code."

> **Stack, in one line.** The backend is a **self-hosted Convex deployment** (everything
> under `convex/`: queries/mutations/actions + the `convex/http.ts` HTTP router + the
> `convex/crons.ts` native crons). The frontend is a **static Svelte 5 SPA** (`src/client/`,
> built by Vite) that talks to the Convex HTTP surface through a cookie-auth `apiClient`.
> The previous Hono/Cloudflare-Workers stack (Drizzle/D1, the `PlatformAdapter` +
> `src-entries/*`, `KvStore`, OIDC/Authentik, CiviCRM, wrangler/Fastly) has been removed.

Detailed companions, referenced rather than duplicated here:

- [`docs/convex-self-hosting.md`](convex-self-hosting.md): self-hosting + fresh-deploy cutover runbook + env checklist.
- [`docs/backends.md`](backends.md): proxy-backend dispatch (Convex actions) + adding a backend.
- [`docs/servers.md`](servers.md): server management (read-only today): backend observation, the
  non-secret caches and digests, the `/api/v1/admin/servers/` surface. Ships dormant.
- [`docs/outline-setup.md`](outline-setup.md): registering/operating Outline servers via the admin CMS.
- [`docs/account-number-design.md`](account-number-design.md): account-number auth design + implementation status.
- [`docs/secrets.md`](secrets.md): every secret/credential — who generates it (deployer auto-gen / `bun run bootstrap` / external), rotation, and blast radius.
- [`docs/billing.md`](billing.md): self-service membership purchases — self-upgrade + **gift codes** — and the NOWPayments USD off-ramp ops.
- [`docs/btcpay-server-runbook.md`](btcpay-server-runbook.md): provisioning and operating the BTCPay Server itself — host, minimum version (2.4.2), `pay.freesocks.org` hostname gotchas, the three-key inventory, chains, backups, upgrades.

(Security-audit findings are tracked in the operator's private tracker, not in this repo;
report new issues via [`SECURITY.md`](../SECURITY.md).)

**Status legend**

| Tag             | Meaning                                                                                    |
| --------------- | ------------------------------------------------------------------------------------------ |
| **Live**        | Wired and active in the default config.                                                    |
| **Dormant**     | Fully implemented and wired, but off by default behind a flag/setting. Keep it.            |
| **Deferred**    | Intentionally not built yet; a known follow-up. The seam/hook exists. Keep it.             |
| **Scaffolding** | Deliberately-retained forward-compat surface with no current caller. **Keep it** (see §3). |

---

## 1. Features

### 1.1 Identity & authentication: three schemes (+ opt-in member passkeys), NO OIDC

- **Account number** (members): a random **32-digit** credential (~106 bits), minted once at
  account creation (reveal-once), stored only as a peppered keyed hash
  (`HMAC-SHA256(ACCOUNT_ID_PEPPER, number)`), the **only** member identity. `POST /api/v1/auth/account-login`
  (Cap captcha + strict per-IP + per-(prefix,IP) rate limits + constant-time, generic-failure) → signed `fs_session`
  cookie. Rotatable (`POST /api/v1/account/account-id/rotate`). `convex/auth.ts`,
  `convex/accountId.ts`, `convex/lib/accountId.ts`. **Live.** See `account-number-design.md`.
- **Support ID** (W3): a non-secret `FS-XXXX-XXXX` Crockford-base32 handle minted per user at
  creation (lazily backfilled), uniqueness-checked, NOT a credential (can't log in). The
  human-shareable identifier for support (collision-free, unlike the 4-digit prefix). Shown on
  the Account page; admin user-search resolves it. `convex/supportId.ts`, `convex/lib/supportId.ts`. **Live.**
- **WebAuthn passkeys** (admins): first-run **bootstrap wizard** (gated by
  `ADMIN_BOOTSTRAP_SECRET`, re-checked at options _and_ verify, **locks forever** once any
  credential exists) + authenticate; signed `fs_admin_session` cookie; per-IP throttle +
  anti-enumeration (well-formed options for unknown usernames); **multi-admin invites** + an
  admin **lifecycle** (deactivate/reactivate, per-passkey revoke) under a **last-admin guard**
  (an "effective admin" = active + ≥1 passkey; neither op may drop that count to zero).
  Deactivation is enforced everywhere: `resolveAdmin` re-checks the bound admin's `isActive` on
  **every request** (and the login verify path refuses), so a disabled admin loses access
  immediately rather than at session-TTL. `convex/webauthn.ts` (V8 runtime) + `convex/admins.ts`. **Live.**
- **Member passkeys (opt-in)**: a member can additionally register WebAuthn passkeys as a
  convenience login (`POST /api/v1/auth/passkey/authenticate/*` also mints the normal
  `fs_session`); the account number remains the ONLY recovery credential, so losing every
  passkey costs nothing. Separate member-scoped tables (`memberPasskeyCredentials` +
  challenge tables with their own retention sweeps) keep the realms isolated from admin
  WebAuthn; RP display name via `WEBAUTHN_RP_NAME_MEMBER`. `convex/memberWebauthn.ts`
  (V8 runtime) + `convex/memberPasskeys.ts`; UI `PasskeyManager.svelte` (Account →
  Security + sign-up). **Live.**
- **`fsv1_` API tokens** (services): SHA-256-hashed, scoped (`SCOPE_GROUPS.member|admin` in
  `src/shared/contracts/scopes.ts`, incl. `admin:status:read`), optional expiry,
  `subjectType: service|user`, debounced last-used, soft-revoke. Minted in the CMS **or**
  headlessly for IaC via `bunx convex run adminApi:mintAutomationToken` (a credential-less
  synthetic `automation` admin actor that can never establish a cookie session — the public
  cookie gate is deliberately **not** relaxed). `convex/apiTokens.ts`, `convex/adminApi.ts`. **Live.**
- Identity resolution is **per-route**, not middleware: each `httpAction` calls
  `resolveMember` / `resolveAdmin` / `resolveBearer` in `convex/lib/http.ts` (signed cookie
  OR `fsv1_` token); admin token callers are scope-gated, cookie sessions are full-privilege. **Live.**

### 1.2 Free-tier account creation (`convex/freeTier.ts`): **Live**

- Cap-captcha-gated anonymous account creation via `POST /api/v1/account`
  (`createFreeAccount`): mint user + reveal-once account number + support ID + the
  member's own referral code + member session; an optional `referralCode` in the body
  binds the account to its referrer (`referralApplied` in the response; §1.7 referrals).
  **Decoupled from proxy issuance**, so it never depends on a backend being available; the
  proxy key is created separately by the signed-in member (§1.4).
- **Serializable per-(IP, day) cap — no stored IP**: the cap is the ephemeral, serializable
  `freetier.create` rate-limit counter. `createFreeAccount` RESERVES a slot before creating the
  account; Convex's serializable OCC makes two concurrent creates conflict on the bucket row, so the
  cap holds exactly (closes the historical over-issuance race **by construction**,
  proven in `convex/freeTier.test.ts`). The hashed IP lives only in that auto-expiring counter — there is
  **no durable per-IP store** (the old `freeGrants.ipHash` ledger was removed; see `docs/privacy.md`).
- Cap reached (same IP, day): `cap_reached` (`{ ok:false, reason:'cap_reached' }`). There is no key
  to hand back, so the visitor signs in with their existing number. A compensating
  `rateLimits.release` gives the slot back if the mint/session step fails, so a transient error
  doesn't burn the IP's daily allowance.
- Fail-closed client-IP resolution (`convex/lib/http.ts`): `x-forwarded-for` right-anchored to
  the trusted end, taking `chain[len - hops]` where `hops` = `TRUSTED_PROXY_HOPS` (or `1` via the
  legacy `TRUSTED_PROXY=true`); `2`+ when a proxy fronts Caddy (Pangolin / CF Tunnel / ngrok / LB,
  with `CADDY_TRUSTED_PROXIES` set on the `web` service). `cf-connecting-ip` only when
  `CF_FRONTED=true` (a real Cloudflare edge in front, else it's client-spoofable); refuse on an
  unresolvable/too-short chain. Admin self-diagnostic: `GET /api/v1/admin/client-ip`. Caddy also
  strips client-supplied `CF-Connecting-IP` upstream as defense in depth.
- `deactivate-idle-free` daily cron reclaims idle free users' keys (backend + S3) and moves the
  row to `inactive` (RETAINED, login-reactivatable) — never deletes; operator-run `purgeInactiveFree` removes.

### 1.3 Entitlements, tiers & lifecycle (`convex/lifecycle.ts`, `convex/tiers.ts`): **Live**

- `tiers` are entitlement templates (traffic/device/hwid limits, `backend` discriminator,
  per-tier `expirationDaysAfterMembershipLapse`). Admin CRUD via `convex/adminApi.ts`.
- **Speed limits** (`tiers.speedLimitMbps`, free 100 / member unlimited by default): **Stored
  only**. No backend can apply a per-user speed cap, so nothing is sent or shown to members
  (`docs/backends.md` § "Speed limits").
- **`setMembership`** / `applyMembership` is the single entitlement seam: sets a user's tier +
  expiry (re-activating a lapsed user), records `tierHistory` + audit, and schedules a durable
  `pushTierToBackend` (event-driven, **not** a cron; retries with backoff + audits on final
  failure). Driven by admin edits, **membership-code redemption** (§1.7), and the billing webhook.
- `runGraceSweep` cron: `active → grace` for lapsed members, `grace → disabled` past **each
  tier's** grace window (and disables the backend sub so the key stops routing).

### 1.4 Subscription delivery (`convex/lib/issuance.ts`, `convex/account.ts`): **Live**

- Backend-agnostic issue / mirror / teardown saga, run as a signed-in member action:
  `/api/v1/account` **regenerate** (create-or-replace the proxy key) + **switch-backend** (24h
  tombstone overlap). A missing/empty backend surfaces as a retryable `backend.unavailable`
  (503), mapped in `convex/http.ts`. Optional S3 multi-provider mirrors; `tombstone-sweep`
  cron hard-deletes after the grace window.
- **FCP-fronted subscription URL** (`GET /api/v1/sub/<token>`): the evade path hands the client an
  FCP-origin subscription URL (opaque per-sub `subToken`, rotates per key) instead of the backend
  backend URL, so the proxy app fetches config from us — hiding the backend origin, with a short
  User-Agent-keyed TTL cache (`subscriptionBodies`, one row per key and UA, beside the key's row) fronting the backend. Public/unauthenticated
  (the token is the capability); the SPA builds the URL from its own origin + the sealed `subToken`
  (`subscriptionDisplayUrl`), so no deployment-origin env is needed. Every member UI surface
  (account view + sign-up) fronts uniformly. Privacy members copy via sealed `/api/v1/subscription/content`. See
  `docs/backends.md` + `docs/threat-model-cdn-blinding.md`.
- Switch-backend interim: free-tier users switch via the default-free peer tier on the target
  backend; **paid cross-backend switching returns 409** until the billing portal defines tier
  linkage (CiviCRM's linkage is gone). Documented in `convex/account.ts`.
- **The question for returning members** (`diagnostics.returnQuestion`, **off by default**): one
  optional card under the key for a member back on a key unused for two weeks, seven fixed
  answers, once per browser in 90 days. Who is asked is decided in the browser
  (`src/client/lib/returnQuestion.ts`); `POST /api/v1/return-question` is anonymous and always
  sealed; only weekly totals are kept (`returnAnswers`, 12 months). Switch and results: Admin →
  Telemetry. English only until a native speaker writes a language's text and it joins
  `RETURN_QUESTION_LOCALES`. `docs/privacy.md` §7c.

### 1.5 Proxy backends (`convex/backends.ts` + `convex/lib/backends/*`)

- **Generic + instance-based.** Dispatch (`convex/backends.ts`) resolves a backend INSTANCE (a
  `backendServers` row of any type) and calls that type's provider from the registry
  (`convex/lib/backends/registry.ts`). The DB half (pool selection, key→instance resolution, the
  `backend-healthcheck` cron) is generic in `convex/backendServers.ts`; instances are admin-managed
  (the CMS Servers -> Backends tab). See `backends.md`.
- **Remnawave** (surfaced to users as **"Xray"**): pure HTTP provider. **Live, default.** Instances
  are DB rows; the primary is seeded from `REMNAWAVE_*` env at cutover, then managed in the CMS.
- **Outline**: pure HTTP provider + DB instances. **Dormant** (`outline.enabled=false`). See
  `outline-setup.md`.

### 1.6 Admin CMS (`/api/v1/admin/*` + `src/client/routes/admin/*`): **Live**

- **Dashboard** (the `/admin` landing; replaced the old `→ /admin/tiers` redirect): a health
  strip + users-by-status + per-backend health + a billing mini-backend, all from the shared
  **`GET /api/v1/admin/status`** (`statusSummary`; scope `admin:status:read`; counts + health
  booleans only, never a secret — also consumed by the Ansible post-deploy health gate).
- **Tiers** (CRUD + **Duplicate** — a pre-filled create; the one-default-free-per-backend
  invariant auto-clears on save); **Users** (search by **support ID** or 4-digit prefix;
  status/tier filters; disable / **re-enable** / reset-traffic / resync / **grant-or-extend
  membership**; backend shown; **paginated**); **Admins** (invite links + deactivate/reactivate
  - per-passkey revoke, §1.1); **API tokens** (create / reveal-once / revoke; scope **group**
    toggles); **Servers** (one leaf, three tabs: **Backends**, CRUD + test-connection, secret
    `config`/`apiUrl` stored server-side, only ever returned masked, + the Xray no-log hardening
    card; **Nodes**, each node's one page with its activation and edges; **Mode pools**, per-mode
    node-placement mode group pools —
    write-only UUIDs, with per-mode bound counts — + a read-only per-placement node-load
    table; the hardening card is a dry-run `logging-status` / apply `harden-logging` against
    every backend config profile, plus the newest check's one-line summary
    (`logging-last-check`; the hourly `logging-privacy` cron applies it on its own),
    §"Xray logging privacy harden" in `docs/backends.md`); **Billing** (per-rail config + a **readiness** check
    that flags enabled-but-misconfigured rails; §1.7); **Storage mirrors** (provider pool, §1.7);
    **Client apps** (the DB-driven recommended-client catalog — `convex/clients.ts`, `AdminClients.svelte`,
    `/admin/clients`; per-client `easeOfUse` (easy/moderate/advanced) + `openSource`/`license`/
    `sourceUrl` metadata, install-page `homepageUrl`s, per-platform `installUrls` and `appStoreMissing` (countries whose App
    Store lacks the app), sorted OSS-first-then-easiest; tri-state
    `ipv6` and `xhttp` flags, the second hiding apps that can't use XHTTP from members on an
    XHTTP mode (`docs/client-compatibility.md`); a verified `autoRefresh` value (`on` / `off` /
    `never` / unset): only `on` apps are recommended to members (one "Our pick" per platform
    with three numbered steps, the others folded under "Other apps that work"), the rest sit in
    a collapsed "Not recommended" group by reason, with admin-editable wording (`clients.guidance`,
    `/api/v1/admin/client-guidance`; `docs/client-compatibility.md` § "Recommended apps"); the
    defaults are re-synced by operator-run `seed:refreshDefaultClients`, which preserves
    `enabled` flags + admin-added rows); **Theme** (preset gallery + hue slider + live preview; §1.7); **Rate-limit policies**
    (W2); **Membership codes** (W4); **Status page** (`/admin/status` — publish/edit/
    resolve/delete incidents, curate the country × connection-mode censorship matrix (one
    row per country on the censored-country list, Settings),
    tune the load-band thresholds; scope `admin:servers:write`, routes
    `/api/v1/admin/status/{page,incidents}`); App settings (incl. the **Verification** backend — `setVerification` /
    `PATCH /api/v1/admin/verification`, surfaced in `HpkeVerifyModal` — and the **site
    chrome** block: the announcement banner + footer source link, `site.*` namespace in
    `convex/lib/siteConfig.ts`, `PATCH /api/v1/admin/site`, rendered by `SiteBanner.svelte`;
    and the **home page image** beside the hero headline — an admin upload (PNG/JPEG/WebP,
    ≤512 KB, checked from the bytes in `convex/lib/siteImage.ts`) stored in the `siteImages`
    table so database backups carry it, `PUT`/`DELETE /api/v1/admin/site/home-image`, served
    publicly at `GET /api/v1/site/home-image?v=<version>` (per-IP `site.image.fetch`), with
    `src/client/assets/home-poster.png` as the built-in default; `HomeImageCard.svelte`);
    **Audit log** (filter by action / actor / since).
- **IaC-addressable mutations** (for the Ansible role): idempotent **`PUT …/backend-servers/by-slug/{slug}`** + **`DELETE …/by-slug/{slug}`**, **`PUT …/tiers/by-slug/{slug}`**, and **`PUT
…/mirror-providers/by-name/{name}`**. Each is a single keep-secret-on-blank upsert; no
  client-side id resolution. Backed by `convex/adminApi.ts` / `convex/mirrorProviders.ts`.
  Node placement is bound separately via **`PATCH …/backends/remnawave/mode-placements`**
  (`admin:servers:write`): the role creates one mode group per node and binds each connection mode's
  pool there — per mode via full-replace `squadUuids` or the append/detach forms
  `addSquadUuids`/`removeSquadUuids` (so a node deploy adds/removes just itself; UUIDs stay
  write-only, server-side UUID-validated). (The by-slug tier upsert no longer carries a mode group
  field — the old tier-level `remnawaveSquadUuid` bind was removed in Phase 5b; node placement
  is per connection mode.)

- **Edges** (Admin -> Servers, `/admin/servers/...`, `docs/edges.md`; scopes `admin:servers:read` /
  `admin:servers:manage` for infrastructure, `admin:settings:*` for the `edge.*` config; no edges route takes the node
  role's `admin:edges:register`, which is for the Servers by-name routes): origins are
  ANY origin (a backend node, a whole backend server such as Outline, or a manual address) with
  **listeners** (protocol / stream transport / security from a catalogue, names with
  retire/drain, REALITY target, origin transport, a match rule for the renderer, the backend
  transport and the backend Host FCP owns for it); provider accounts (write-only credentials,
  qualification gate, live inventory); edge templates; the published pool with per-listener
  template edges; adoption; provision / rotate / burn with a polled live progress view and a
  per-rotation audit trail; a persisted Host state machine (`convex/hostOps.ts`); an
  **edge-required delivery policy** (a covered subscription is served a rendered body or 503,
  never the origin body; mirrors are revalidated or stubbed; the account view drops the raw
  URL); a maintenance switch (`edgeMaintenance`) + reset drain (`seedEdgesReset`).
  **Servers → Probes** (`/admin/servers/probes`; the old `/admin/edges/probes` and
  `/admin/telemetry/probes` redirect) holds the reachability matrix over every probe target, run
  history, "probe now" and a probe audit feed; probe settings live under Servers → Settings. **Every
  route under `/api/v1/admin/edges/` is HPKE-sealed by verb.** The node role's by-slug
  registration (`PUT …/edges/relays/by-slug/{slug}`, contract v1) is retired; `GET
…/relays/by-slug/{slug}` stays as an admin read of `publishedEndpoints`, `connectionPlan` and
  `hostsPlan`. **The admin CMS section** (own lazy chunk,
  `src/client/routes/admin/edges/`, under the Servers group of the admin sidebar
  `Overview | Nodes | Countries | SNIs | Providers | Settings | Backends`, all under
  `/admin/servers`; old `/admin/edges/...` addresses redirect) has a
  **simple face** in plain words (the Overview with "Front a node" = the guided setup runs, a
  per-node page, provider cards; `simple/`) and the technical pages (All origins under Nodes): the fleet dashboard (fleet tiles, server-ranked
  attention list, readiness), the **manual setup** driven entirely by the origin-scoped
  `setup-status` endpoint, per-origin pages (edges, listeners, rotations, probes, timeline,
  quarantine resolver), the per-account page, templates, probes and settings, on top
  of the operator endpoints `setup-status`, `test-provision` (first edge from a tested but
  unqualified account), `preflight` (read-only dry run), `attention`, `timeline`, `quarantine`,
  `providers/usage`, `adopt-host`, `maintenance` and `delivery-bindings`. Member side: the
  report dialog asks which connection was in use when the key sits behind edges; an
  edge-required single-key subscription is shown as a dynamic access key. **Dormant by default** (every `edge.*` switch ships off).

### 1.7 Integrations & runtime

- **Client-compatibility CI** (`tests/compat/`, `scripts/compat/`, `docker/compat/`;
  `docs/client-compatibility.md`): **Live** as the **Client compatibility** workflow (PR gate +
  nightly latest-upstream discovery), plus the manual **Deployed client compatibility** smoke
  workflow (needs the `FCP_COMPAT_SMOKE_TARGETS` canary secret; `scripts/compat/make-canary.sh`
  makes the canary) and the **Client compatibility (desktop VMs)** workflow (SFL in a Debian 13 Xfce
  KVM guest on a standard hosted runner, `scripts/compat/desktop-vm.sh`). `tests/compat/manifest.ts`
  is the versioned matrix (pinned engine/package SHA-256s + per-client User-Agents + an explicit
  coverage limitation per client); `convex/clientCompatibility.test.ts` fails the offline suite
  when an enabled default client lacks a manifest entry. Only the SFL Linux package is driven as
  a real application; every other app is "manual verification required" until device evidence
  lands in `tests/compat/application-evidence.json` (`scripts/compat/certify.ts`).

- **Self-service membership billing** (`convex/billing.ts`, `convex/lib/processors/*`,
  `convex/lib/billingConfig.ts`; `docs/billing.md`): signed-in members buy a fixed-term
  membership via a hosted-redirect rail — **NOWPayments (crypto, Live)**, **BTCPay
  (self-hosted Bitcoin/Lightning; Greenfield invoices, `BTCPay-Sig` HMAC webhook,
  InvoiceSettled-only grant — `convex/lib/processors/btcpay.ts`)**, **Stripe (card)**
  and **PayPal** as phased adapters. `POST /api/v1/billing/checkout` mints an opaque
  `userId`-bound order (no payer PII stored) → processor invoice → `/api/webhooks/<processor>`
  verifies + dedupes + grants exactly once via `applyMembership`. Catalog/toggles in the
  `appSettings` `billing.*` namespace, edited in Admin → Billing. The SPA `UpgradeMembership`
  backend + `/account?order=<ref>` polling complete the loop. **Gift purchases**: the same
  checkout takes `orderKind:'gift'` + a `quantity` (1–50) and mints that many shareable,
  hash-only redemption codes bound to the buyer; the plaintexts reveal once
  (`GiftRevealModal`) and the `billing-gift-reveal-sweep` cron clears any un-acknowledged
  buffer (see `docs/billing.md`). **Telegram gift shop** (`convex/telegramBot.ts`,
  dormant): a bot that sells gift codes only, for Telegram Stars only (Telegram's rule for digital goods);
  userless `channel:'telegram'` orders whose codes are bound to nobody, in-chat
  delivery, no chat stored (`docs/billing.md` § "Telegram gift shop"). **Code-complete (NOWPayments + BTCPay; Stripe/PayPal
  scaffolded behind admin toggles) and DORMANT until switched on** — `billingConfig` ships every rail
  `enabled:false` with placeholder prices, so no billing is active until an admin sets keys/prices and
  enables a rail. "Live" elsewhere in this file means _the code path is production-ready_, not that the
  rail is currently taking money; per-rail state is whatever Admin → Billing says. **BTCPay additionally
  needs a server that does not yet exist** — provisioning is `docs/btcpay-server-runbook.md`. The USD
  off-ramp is an ops runbook, and it covers only the NOWPayments leg (NOWPayments → USDC →
  Coinbase/Kraken → ACH); crypto received into the org's own BTCPay wallet has **no documented or
  automated path to USD** (BTCPay removed its exchange/custodian integration in 2.0.0).
- **Donations** (`convex/donations.ts`, `convex/lib/donationBonus.ts`; `docs/billing.md` §Donations):
  an optional add-on at membership checkout **and** a standalone give (`kind:'donation'`, no tier),
  on both `/account` and `/get-account` (`DonateCard` + `DonationAmountPicker`, shared amount UI).
  The donation rides the same processor charge; `billingOrders.donationCents` + the
  `billing.order.paid` audit + the admin billing log record how much. A first settled donation
  stamps `users.firstDonatedAt` → a persistent donor badge. Donations in a calendar month
  accumulate into a shared pool (`appState donation:freeBonus`) that raises **every free user's**
  monthly cap by `min(cap, monthDonatedUSD × rate)`, applied fleet-wide via Remnawave
  `bulk/update` (`donations.applyFreeBonus`, scheduled on grant + the hourly
  `donation-bonus-reconcile` cron) and reset to base at the month boundary. Config in
  `billing.donation.*` (Admin → Billing → Donations); DORMANT until billing is enabled + amounts set.
  **Impact dashboards:** a bounded per-month ledger (`appState donation:history`, 24 months,
  upserted by `recordDonation`) + a `freeActive` tally in the daily user-counts reconcile feed
  `publicConfig billing.donation.{freeUsersHelped,history}` (GB/user counts only — dollar totals
  are never public) and the member's own `donatedCentsTotal`/`donationCount` on the account view;
  rendered as dithered charts (`DitherChart.svelte`, hand-rolled Bayer-dither canvas, no chart
  lib) in the account impact backend (`MemberImpact.svelte`) and a home-page impact section.
- **Public network-status page** (`/status` + `GET /api/v1/status`, `convex/statusPage.ts` +
  `convex/lib/statusPage.ts` + `convex/lib/loadBands.ts`): per-location online bits +
  **coarse load bands** (`quiet/busy/crowded` from the nodes' CPU load, shown as
  Not busy, Busy and Crowded — never raw numbers, the same privacy posture as
  GB-only donations), an operator-curated
  **censorship-availability matrix** (country × connection-mode, `status.censorship`
  in the `status.*` namespace), and **operator-published incidents** (`statusIncidents` table,
  location-scoped, public for 30 days post-resolution). All data reuses the existing
  healthcheck cron signals (`lastHealthOkAt`, `fleetStats`, the per-node CPU load in
  `backendNodeInventory`); nothing new is probed. Plus whether apps get their
  configuration (`configFetch`, overall and per location: the subscription and copy
  routes' answers, counted in sharded five-minute `configFetchBuckets`, graded by
  admin-set thresholds; states only in public, counts on Admin → Status;
  `convex/lib/configFetchHealth.ts`, docs/backends.md). Public + per-IP rate-limited
  (`status.fetch` policy). The member surfaces link in: the site header and footer
  link to `/status`, and the Access Pass shows the key's **node label + load band** and
  deep-links to `/status#loc-<code>` (`account.getNodeStatus` gained `load`); the
  location picker shows per-location load hints (`LocationEntry.load` on
  `publicConfig.locations`). **Live.**
- **Tier-gated locations + "Switch location"** (`convex/lib/locationAccess.ts`;
  docs/backends.md § "Node placement"): a backend instance may be limited to some tiers
  (`backendServers.allowedTierIds`, a hard issuance filter); members-only locations stay
  in `publicConfig.locations` (`tiers`) and read **Members only** on the home page's
  "Where our servers are" section, in the location picker (a tap opens a membership note,
  never a pick) and in the "Switch location" dialog. "Switch location" moves a key
  between locations keeping its link (`POST /api/v1/account/switch-location`; paid tiers
  by default, `tiers.canSwitchLocation`); a tier without it keeps its first key's
  location and gets a membership note with "Switch server instead". "Switch server" now
  stays within the key's location. A key left on a location its tier lost is moved off
  at the next tier push, or at once when an admin narrows the location
  (`account.relocateForTier`). **Live (dormant until an instance
  lists tiers).**
- **Account-page location globe** (`KeyLocationGlobe.svelte`, beside the Access Pass):
  a small cobe globe (`cobe`, a dynamically-imported chunk) showing every
  location that carries **map coordinates** as a dot, with the member's own key as the
  bright marker facing the camera; a server/location switch animates the rotation over
  to the new point. Coordinates are operator-entered per instance
  (`backendServers.locationLat/Lng`, city-level, set/cleared as a pair — the label
  already names the city publicly), editable in the CMS server form and the by-slug
  upsert (Ansible can set them), projected as `coords` on `publicConfig.locations`.
  Fail-soft: no coords anywhere → the backend doesn't render (old single-column layout).
  **Live.**
- **Referral program** (`convex/referrals.ts` + `convex/lib/{referralCode,referralConfig}.ts`):
  word-of-mouth growth. Every member gets a shareable `FSR-XXXX-XXXX` code
  (`users.referralCode`, lazily backfilled, non-secret); `?ref=` links captured into
  localStorage bind at account creation (`POST /api/v1/account` takes an optional
  `referralCode` — an invalid code never blocks signup; one referrer per referee).
  Rewards fire ONLY on the referee's **first paid-tier grant** (any rail — billing,
  gift/redemption code, admin grant — via the `applyMembership` hook; grants made BY
  referral rewards deliberately don't cascade): the referee gets bonus days instantly,
  the referrer's bonus **vests** after `referral.vestingDays` while the referee stays a
  member, bounded per calendar month (`referral.maxRewardsPerMonth`). Config in the
  `referral.*` namespace (Admin → Billing "Referral program" card,
  `/api/v1/admin/referrals/config`; default ON — needs no external keys); public knobs
  on `publicConfig.referrals`; member card on the Account page
  (`GET /api/v1/account/referrals`, rate-limited `account.referrals`). Audits
  `referral.{bound,converted,rewarded,void}`. **Live.**
- **Billing webhook seam** (legacy/ops): `POST /api/webhooks/billing` (`convex/webhooks.ts`),
  HMAC-SHA256-verified (`WEBHOOK_SIGNING_SECRET`) + deduped by `eventId` (`webhookEvents`
  table) → maps `{accountId, tierSlug, expiresAtMs?}` onto `lifecycle.setMembership`. Kept as
  a generic transport entitlement seam alongside the self-service rails above. The dedupe row is
  a **status-tracked claim** (`pending → processed | failed`, shared with the processor
  webhooks): a grant that throws leaves the event retryable instead of silently ACKing the
  sender's retry as a duplicate. **Live.**
- **Member device revocation** (`convex/account.ts:revokeDevice` + `convex/backends.ts` +
  `POST /api/v1/account/devices/revoke`): a member frees one HWID slot from the Account page
  (ownership-checked against their own key, confirmation-gated, rate-limited via the
  `account.device-revoke` policy) instead of the nuclear full-key regenerate. Remnawave only
  (Outline has no device concept → typed 409). **Live.**
- **Member account deletion** (`convex/accountDeletion.ts` + `POST /api/v1/account/delete`,
  contract `AccountDeleteRequest` / `AccountDeleteResponse` in `src/shared/contracts/account.ts`):
  the member deletes their own account from Account -> Security (typed confirm word in their
  language, a member session signed in within the last few minutes, never a token; a current
  paid membership needs an explicit acknowledgement, else 409 `account.delete_paid_membership`;
  rate-limited via the `account.delete` policy). The request locks the account (status
  `deleted`, every session and user token deleted, every key's `subToken` cleared); then the
  backend users and S3 mirrors go through `deleteSubscriptionEverywhere` BEFORE any local row
  (retried with backoff, abandoned and audited after `DELETE_MAX_ATTEMPTS`), and the local rows
  are deleted or unlinked in bounded transactions with the `users` row last. Resumable state on
  the row (`deletionRequestedAt` / `deletionAttempts` / `deletionRetryAfter`, index
  `by_deletion_retry`); the `account-deletions` cron resumes due ones. What is deleted, unlinked
  or kept is in `docs/privacy.md` § "Deleting an account". Audit actions
  `account.delete.request` / `.completed` / `.backend_abandoned` carry no user id. **Live.**
- **Umami analytics origin** (`convex/lib/{analyticsConfig,umami}.ts` + `convex/analytics.ts` +
  `src/client/lib/analytics.ts` + `PageviewBeacon.svelte`; `docs/privacy.md` §6): anonymous
  pageview counts relayed **server-side** to an operator-run Umami — the SPA loads no Umami
  script and never learns the Umami host (`publicConfig.analytics` = the enabled bit only).
  `POST /api/v1/telemetry` (per-IP `telemetry.send` policy) sanitizes against a server-side
  **route allowlist** (`ROUTE_ALLOWLIST`; unknown → `/other` — new member routes must be added
  there) and forwards to `<umamiUrl>/api/send` (1s timeout, fail-soft 202). Config in the
  `appSettings` `analytics.*` namespace, edited on Admin → Settings
  (`GET/PATCH /api/v1/admin/analytics`, `admin:settings:read|write`); `analytics.forwardIp`
  (default off) embeds the visitor IP per request as `payload.ip` (Umami v2.17+; no
  Umami-side config, so a shared multi-site instance is unaffected), sourced from
  `resolveClientIp` or an operator-chosen single-IP CDN header (`analytics.ipHeader`:
  Cloudflare/Fastly/custom — analytics-only trust, never rate limits; the Cloudflare
  header also needs `CADDY_TRUST_CF_HEADER=true` on the web service). `analytics.geoMode`
  `'coarse'` sends country+region GEO HEADERS instead (from the CF edge's
  cf-ipcountry/cf-region-code) — IP never sent, city structurally absent. Audited as
  `admin.analytics.change` (booleans + truncated URL hash; never the host). **DORMANT by
  default** — ships disabled until an admin sets the URL + website id and enables it.
- **DNS in app configs** (`convex/templateDns.ts`,
  `lib/backend/subscriptionTemplates/dns.ts`): the templates name no resolver for the member's
  own network (apps use the device's own DNS to find a server). The one setting is the tunnel
  resolver, `appSettings` `templates.dns.tunnel` (public IPv4 only), edited on Admin → Settings
  (`GET/PATCH /api/v1/admin/template-dns`, `admin:settings:read|write`, audited
  `admin.template_dns.change`). A change re-syncs every backend's templates. See
  docs/servers.md "The resolvers in app configs".
- **Node-local DNS resolver** (`convex/nodeResolver.ts`, `lib/backend/resolverRoute.ts`,
  `lib/resolverConfig.ts`): per backend, the profile sends members' port-53 DNS and Freedom's
  own lookups to the unbound the node role runs on each node's loopback. On only once every node
  reported `nodeResolver` ready (no acknowledgement for nodes no role runs); while on, a node
  without it never passes machine verification. Written through the ledger with the logging
  posture; hourly `node-resolver` cron. Card: Settings → Backends → Node DNS
  (`GET …/admin/servers/config/resolver`, `PATCH …/config/resolver/backends/{id}`, audited
  `admin.resolver.backend`). While on (and the block is seen on the profile), that backend's
  templates name the placeholder `192.0.2.53` (plain DNS) instead of the tunnel resolver; Off
  drains for 7 days before the node rule is stripped. **DORMANT by default.** See
  docs/servers.md "The node-local DNS resolver".
- **Self-hosted Cap captcha** (`convex/lib/captcha.ts` + `src/client/components/CapWidget.svelte`):
  proof-of-work CAPTCHA gating free issuance + account login. Replaced Cloudflare Turnstile (W1)
  — the widget is bundled from npm and challenge traffic is same-origin (Caddy `/cap` → the `cap`
  service), so there are now **zero third-party runtime scripts**. **Live.**
- **Membership redemption codes** (W4, `convex/membershipCodes.ts`): admin-minted
  `FSM-XXXX-XXXX-XXXX` bearer codes (stored hashed) a signed-in member redeems
  (`POST /api/v1/account/redeem-code`) to grant/extend a paid tier — the **day-1 upgrade path**,
  no billing portal required. Single-use serializable consume → `applyMembership`; hard
  rate-limited; generic no-oracle failure. **Live.**
- **DB-driven rate-limit policies** (W2, `convex/lib/rateLimitPolicy.ts` + `rateLimits.enforce`):
  every limit (free-tier cap, login, regenerate/switch, redeem, webhook) is an admin-editable
  `{max,windowMs,enabled}` stored under `appSettings.ratelimit.*`, resolved per request with a
  fail-safe fallback to the compiled default. **Live.**
- **Admin-configurable theme** (`convex/lib/themeConfig.ts` + `convex/publicConfig.ts` +
  `src/client/lib/theme.ts`, `theme-init.js`): curated presets (**Emerald** default / Teal /
  Indigo / Classic monochrome) + an optional accent-**hue** override (hue-only, so each preset's
  AA-tuned lightness/chroma ramp is preserved). Resolved server-side (`resolveTheme`,
  bounds-checked, fail-safe), exposed via the public `publicConfig.get`, applied client-side
  through an unlayered `<style>` with a `theme-init.js` localStorage replay (no flash-of-default
  on reload). Edited in Admin → Theme (`PATCH /api/v1/admin/theme`, audited `admin.theme.change`).
  Brand hue stays distinct from the semantic success/health green. **Live (Emerald default).**
- **i18n + RTL** (`messages/*.json` + **Paraglide/inlang**, `src/client/lib/i18n/`):
  `messages/en.json` is the authoritative source, compiled to typed messages
  (`bun run i18n:keys` + `i18n:compile`); `t()` is a thin shim over the compiled `m` (the old
  hand-rolled TS catalogs are gone). Locales en/fa/ar/ru/zh, RTL via `<html dir>`, persisted
  language switcher, Persian/Arabic-Indic digit normalization. **Translations are human-only
  (policy, 2026-07-15):** the Google-backed `i18n:translate` machine-translate script was
  removed — no third-party services in the translation pipeline (the existing first-pass
  locale fills predate the policy and are being replaced by the native review). New strings
  ship English-fallback in fa/ar/ru/zh until a native reviewer fills them via the review
  packets. Critical journey strings done. `bun run i18n:review`
  (`scripts/i18n-review-packet.ts`) generates the per-locale native-review packets in
  `translation-review/*.md` (English-vs-current tables per namespace, missing keys flagged,
  ICU plurals per variant, reviewer instructions); the human review pass is in progress.
  **Live (English authoritative; other locales first-pass MT pending native review).**
- **S3 subscription mirrors** (`convex/storage.ts` V8 actions + `convex/mirrorProviders.ts`):
  the censorship-resistance hedge, **opt-in + lazy**. Providers are a DB pool (`mirrorProviders`,
  admin CMS → "Storage mirrors", country-tiered, no env flag — replaced `S3_MIRRORS_ENABLED`/
  `S3_PROVIDER_*`). A config hits S3 ONLY when a member who can't connect requests a mirror
  (`storage.provisionMirror`, capped by `mirror.maxPerUser`, capability-URL'd, country picked from
  `CF-IPCountry` transiently + never stored) — never proactively. The SPA exposes it via the
  understated "trouble connecting?" flow (`MirrorHelp.svelte`), gated on `publicConfig.mirrorsEnabled`
  (an active provider and `mirror.maxPerUser` > 0). The same flow suggests one other connection
  mode when the server says one is available to the member (`src/client/lib/modeToTry.ts`): a
  mode switch they confirm, never a second transport on the key. A Privacy mode has no mirrors, so
  its "Trouble connecting?" is `RawModeHelp.svelte`: the same suggestion and the report button.
  Picking a Privacy mode while connecting from a country on the censored-country list warns first
  and makes staying on Freedom the main button (`src/client/lib/privacyWarning.ts`; at sign-up
  under the picker, with a key in the switch dialog). It never refuses. Every requested mirror is tracked in the sync
  ledger (`convex/mirrorCopies.ts`: per copy, does the object hold what FCP would serve now; counts,
  attention past an hour, per-copy detail and re-check on Admin -> Storage and the dashboard), read
  back through its public URL (`mirror-verify`), withdrawn when its provider is removed, and
  written with `Cache-Control: no-cache`. Each mirror is one object per format at sibling paths
  of one random id (`mirrors/<id>` base64 links, `.yaml` Clash/Mihomo, `.json` sing-box;
  `src/shared/mirrorFormats.ts`, `convex/lib/mirrorFormats.ts`), each rendered as the main link
  answers an app of that format, tracked as one copy (one combined hash), read back and deleted
  together; the member page hands each app the one in its format (`publicConfig.clients[].format`).
  A mirror is shaped only by the member's own answer to
  "Where are you connecting from?"; with `delivery.country.ask` on (off by default) the member is
  asked it at sign-up and when a key with no answer gets a mirror (`region` on the regenerate and
  mirror requests, sealed only; docs/privacy.md). **`docs/mirrors.md`** is the full description.
  See `docs/threat-model-cdn-blinding.md` for the deliberate availability-vs-confidentiality trade.
  **Dormant** (no providers configured yet).
- **Config donations** (`convex/configDonations.ts`, `convex/lib/configDonations/`, Admin →
  Services → Config donations): FCP makes keys under a tier the admin picks and gives them to an
  outside platform (MahsaServer first), keeps a set number live, updates their links, replaces dead
  ones and withdraws them. **Dormant** until an admin sets a platform up. Donated keys have no
  `users` / `subscriptions` row on purpose. **`docs/config-donations.md`** is the full description.
- **Automated backups** (A3, `docker/backup.sh` + the `backup` compose service): scheduled
  `pg_dump` shipped offsite to S3-compatible storage. **Live when `BACKUP_S3_*` is set** (else
  local-only with a loud warning).
- **Edge providers + probes** (`convex/lib/edges/providers/*`, `convex/edgeProviderOps.ts`;
  `convex/lib/edges/probes/*`, `convex/probeOps.ts`, `convex/probeSockets.ts`; `convex/lib/edges/frontCheck/*`,
  `convex/frontQualifyOps.ts`; `docs/edges.md`): L4 load-balancer adapters and L7 CDN-front
  adapters for the supported providers (`src/shared/contracts/edgeProviderIds.ts`), a
  resource-step ledger with four-outcome discovery, operation claims and shared external locks,
  an authenticated end-to-end front qualification for L7 edges, and reachability probes via the
  official `globalping` SDK, check-host.net and optional RIPE Atlas. Pinned deps (verified
  against the registry at install): `yaml` 2.9.0 (Clash rendering), `@scaleway/sdk-lb` 2.13.1 +
  `@scaleway/sdk-client` 2.7.0, `cloudflare` 7.1.0 (TypeScript SDK, retries off), `fastly`
  16.1.0 (official JavaScript SDK behind a typed wrapper), `globalping` 0.4.0. Every adapter's
  wire contract (each endpoint FCP calls) is pinned by `wireContract.test.ts` and the
  `.github/workflows/edge-providers.yml` matrix, credential-free. **Action runtime floor:** the
  `"use node"` actions run on the Node that `docker/convex-node/` swaps into the self-hosted
  backend image (upstream's own lags Node security releases; the overlay pin has a daily
  Dependabot entry);
  `scripts/node-floor.mjs` derives the highest `engines.node` among those deps
  and `docker/deploy-entrypoint.sh` fails the deploy below it (`DEPLOY_SKIP_NODE_FLOOR=true` to
  bypass); the dashboard shows the observed version; the adapters, registry, front-check socket
  layer and internal probe carry `'use node';` themselves (every file under `convex/` is a
  bundler entry point) and `scripts/convex-bundle-check.mjs` reproduces the deploy bundle split
  offline in CI. **Dormant** until the operator adds
  accounts and flips the `edge.*` switches; L7 automatic selection additionally waits for
  `edge.l7.autoSelect`.
- **Email / notifications**: **intentionally absent.** Accounts are anonymous: no contact
  details are collected and the control plane sends nothing. Lifecycle transitions (grace,
  disabled) are recorded to the audit log only. There is no email subsystem, and adding one
  is a non-goal.

### 1.8 Scheduled jobs (`convex/crons.ts`): **Live**

Convex runs these natively (no Workers triggers, no node-cron):

- `grace-sweep` (10 min): `active→grace→disabled` (cursor-drained; backend-disable first).
- `tombstone-sweep` (10 min): hard-delete subscriptions past their 24h regenerate/switch grace.
- `account-deletions` (10 min): resume member account deletions whose next attempt is due (a
  failed backend delete's backoff, a revocation drain, or a run that died holding its lease).
- `revocation-watch` (5 min): revoked Hysteria keys; restart a node (through the operations
  ledger) when one keeps moving bytes after its revocation. Off unless `revocation.watch` is on
  (`docs/backends.md` "Revoking a key with an open Hysteria connection").
- `backend-healthcheck` (10 min): ping active backend instances of every type; stamp
  `lastHealthOkAt` + rtt (feeds pool selection); for Remnawave, also refresh the
  `remnawaveNodeStats` node-load cache that feeds issuance-time node placement.
- `deactivate-idle-free` (daily 03:00 UTC): deactivate + RETAIN idle free users (reclaim key →
  `status:'inactive'`; paginated over `by_tier_status_freekey`). Never deletes.
- `user-counts-reconcile` (daily 04:00 UTC): recompute the `appState` user-status counter (self-heal).
- `session-counts-reconcile` (daily 04:10 UTC): recompute the `appState` session counter behind
  the admin dashboard's PoP readiness tally (self-heal; bumped live on every session write).
- `session-sweep` / `rate-limit-sweep` / `replay-guard-sweep` (hourly): drop expired
  `sessions` / `rateLimits` / `replayGuard` rows. Hourly because each run drains at most
  500 × 51 rows and `replayGuard` gains one row per PoP-signed request.
- `epoch-key-rotate` (10 min) / `epoch-key-sweep` (daily): CDN-blinding HPKE epoch keys.
- `admin-invite-sweep` (daily): drop expired admin-invite tokens (multi-admin onboarding).
- `retention-audit` / `retention-webhooks` / `retention-tier-history` /
  `retention-subscriptions` / `retention-billing-orders` /
  `retention-webauthn-auth` / `retention-webauthn-reg` /
  `retention-member-webauthn-auth` / `retention-member-webauthn-reg` (daily): bounded
  deletes of the append-only tables past their retention window (P2; the WebAuthn
  challenge sweeps — admin and member — close the last unswept-table gap).
- `donation-bonus-reconcile` (hourly): re-cap the free fleet's traffic limits from the
  shared donation bandwidth bonus (bulk update ≤500 uuids/chunk; handles the month roll).
- `logging-privacy` (hourly): check every Remnawave config profile and turn Xray logging off on
  any found logging (the hardening card's safe read-modify-write; a no-op once hardened). A
  backend a server change holds is only read and left for the next run. Stores the newest
  check as counts (`appState` `logging:lastCheck`, shown on the card) and audits
  `remnawave.logging_hardened` only when it changed a profile (`docs/privacy.md` §5).
- `billing-pending-sweep` (15 min): expire abandoned membership checkouts (never grants).
- `billing-gift-reveal-sweep` (hourly): clear the transient plaintext gift-code reveal from
  paid gift orders the buyer never acknowledged, so plaintext never lingers at rest (the
  codes stay hash-only in `redemptionCodes`).
- `mirror-refresh` (6h): a full pass over every mirrored key (pages the sync ledger, not every
  active key; continues in new runs); each copy is rewritten only when its object does not hold
  what FCP serves (no-op unless a mirror provider exists).
- `mirror-barrier-repair` (5 min): repair an upload a policy move overtook, retry a failed copy,
  delete a copy nothing should serve (cleared, torn down, withdrawn); backoff per record.
  `mirror-barrier-repair`, `mirror-verify`, `sni-qualify` and `country-lists` enter through V8
  gates (`convex/cronGates.ts`) that start their action only when something is due.
- `mirror-verify` (15 min): read mirror copies back through their public URL (~6h per copy) and
  rewrite or flag the ones that do not serve what FCP wrote (`docs/mirrors.md`).
- `mirror-copies-reconcile` (daily 04:20 UTC): rebuild the `stats:mirrorCopies` counter and drop
  orphaned ledger rows.
- `country-keys-reconcile` (daily 05:45 UTC): recount the `stats:countryKeys` counter (how many
  keys are set to each country, Admin -> Servers -> Countries; `docs/edges.md` § The country view).
- `node-keys-reconcile` (daily 05:55 UTC, and once after every deploy): recount the
  `stats:nodeKeys` counter (keys per node and mode group; `docs/servers.md` § Node numbers).
- `retention-check-history` (daily 04:55 UTC): delete the 24-hour check bar series nothing wrote
  to for a day (`checkHistory`; `docs/servers.md` § Node numbers).
- `edge-reconcile` (5 min): edges — re-kick stale rotations, settle edges with an
  unknown provider outcome by discovery, refresh provider health, drain → destroy with a
  claimed reverse-order ledger walk, pool upkeep (config-gated), finish origin deletes.
- `edge-probe` (5 min): budgeted reachability probes of every probe target (published edges,
  opted-in origin nodes, enabled custom targets) from the configured countries (no-op unless
  `edge.probe.enabled`). `retention-edge-probes` (daily) prunes settled runs after two weeks.
- `edge-country-expiry` (hourly): per-country results of edges past their window lapse to not
  known; the provider-location grades and every edge's copied country state follow
  (`edgeCountry.ts`, whether or not probes run).
- `edge-block-detector` (5 min): per-origin scoring of attributed reports, node load and probe
  verdicts; automatic rotation only with edge-level evidence and every gate open, held fleet-wide
  by the fleet brake (a mass block) and the fleet's daily cap.
- `alerts-dispatch` (5 min): opt-in operator alerts (`alerts.*`): new alert-worthy edge attention
  items and system signals (node offline, backend down, a job stopped, spend near cap) posted
  to the operator's webhook as ntfy JSON: one per alert with labels, counts, a next step and a
  link, a reminder for critical ones after 12 h, and "Resolved" once cleared.

Every sweep stamps a per-cron heartbeat (`convex/cronHeartbeat.ts`, `cronHeartbeats` table,
stamped at start) surfaced as a freshness backend on the admin dashboard.

### 1.9 Frontend SPA (Svelte 5 runes): **Live**

- Public: `Home`, `GetAccount` (Cap widget + backend chooser radiogroup when dual-backend on;
  the reveal-once account number is a blocking one-step `AccountNumberReveal` modal: save it
  as a file, copy it or write it down, then tick a box before Continue (ticked with nothing
  saved or copied, the first Continue asks once), with a `beforeunload` guard until then;
  the per-platform, catalog-driven `ConnectClient` section comes first after issuance, then the
  key, its help and usage), `Account` (member
  view + regenerate / switch-backend / switch-mode / rotate / **redeem code** / support-ID
  display / opt-in passkeys / **referrals card**), `Login` (account-number sign-in: show/hide,
  password-manager autofill, digit normalization; passkey sign-in when one is registered),
  and **`Status`** (the public network-status page: location cards with online + load-band
  badges, the censorship-availability matrix, and incidents — deep-linkable per location
  as `/status#loc-<code>`).
  `Home` + `GetAccount` show loading **skeletons** (no config-gated/auth-state content flash);
  the `Account` page surfaces a calm account-number **recovery** hint (rotate if you didn't save
  it). Localized via `lib/i18n`; a `LanguageSwitcher` in the header.
- **Admin CMS is deliberately English-only** (decision 2026-07-01): operators are
  English-speaking, so the 29 admin `.svelte` files bypass the Paraglide catalog entirely.
  This is an intentional inconsistency with the fully-translated member surface, not an
  oversight — don't file it as an i18n gap, and don't route admin strings through `t()`
  without revisiting the decision here.
- Admin (lazy-loaded behind `AdminRouter`): `AdminEntry`/`AdminLogin`/`AdminBootstrap`/`AdminLayout`
  - **Dashboard** / Tiers / Users / **Admins** / Tokens / **Servers** (Backends, Nodes, Mode pools) /
    **Clients** / **Billing** / **Storage** mirrors / **RateLimits** / **MembershipCodes** /
    **Theme** / Settings / Audit pages + editors/modals. Custom History-API router; all data via TanStack Query + the
    zod-validating `apiClient` (`lib/api.ts`, `lib/queries.ts`); errors localized via `lib/errors.ts`.

---

## 2. Open work / to-dos

There are **no `TODO`/`FIXME` markers in `convex/` or `src/`**; open work lives here and in
the companion docs. Sizes: S/M/L.

| Item                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | Size | Where it's tracked                       |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---- | ---------------------------------------- |
| **Self-service billing**: the crypto rails (NOWPayments, **BTCPay** — self-hosted Bitcoin/Lightning) are **Live**; **Stripe + PayPal** are implemented, wired, unit-tested, and **sandbox-dry-run-verified** (2026-07 operator pass) — enabling them is now just the admin toggle. Remaining is the non-code launch checklist: NOWPayments US-nonprofit ToS confirmation + opening the USDC→Coinbase/Kraken→ACH off-ramp account (the runbook itself is documented in `docs/billing.md`). Admin → Billing flags enabled-but-misconfigured rails (readiness) and has a **live per-processor credential probe** (`POST /api/v1/admin/billing/test-connection` — shipped 2026-07-18).                                                        | M    | `docs/billing.md`, this file (§1.6/§1.7) |
| **Native-speaker translation review** + extracting remaining marketing copy into i18n keys (the non-English locales are a first-pass MT; the critical journey strings are done). All 4 locales are at 0/768 missing keys (2026-07-18); what remains is a native-quality pass over the MT text itself (review packets in `translation-review/`).                                                                                                                                                                                                                                                                                                                                                                                           | M    | this file (§1.7)                         |
| ~~**`POP_REQUIRED` flip** + **PoP `sid`-binding**~~ — **both DONE**: the flip is live on beta (2026-07-13), and sid-binding shipped 2026-06-28 as the public per-session token (`sessions.popSessionToken`, folded into the canonical PoP message — see `convex/lib/pop.ts` + the threat model). Kept here one release as a tombstone since earlier notes listed them open.                                                                                                                                                                                                                                                                                                                                                               | —    | `docs/threat-model-cdn-blinding.md`      |
| **Paid cross-backend switch — portal tier model**: the linkage MECHANISM shipped (`tiers.peerTierId` + `tiers.getPeerTier`; `account.switchBackend` 409s only when NO peer tier is linked, with an actionable message). What remains is the linked-tier model design once a billing portal exists, and actually linking paid peers in the CMS.                                                                                                                                                                                                                                                                                                                                                                                            | M    | `convex/account.ts`                      |
| **Outline WSS `accessUrl` / `ssconf://` contract** (latent): needs the FreeSocks Outline fork's real WSS create-key response shape before any WSS server is routed to.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | M    | `docs/outline-setup.md`                  |
| **Status-page hardening follow-ups** (deferred by design): auto-derived incidents from healthcheck flapping (too noisy — incidents are operator-published only), public uptime %/SLA math (needs durable health history we deliberately don't keep), and automated censorship-matrix probing (needs in-country vantage points).                                                                                                                                                                                                                                                                                                                                                                                                           | M    | `convex/lib/statusPage.ts`               |
| ~~**Remnawave 3.x port**~~ — **DONE** (2026-09-01): the provider speaks both the 2.x (`uuid`) and 3.x (numeric `id`) contracts by id shape; numeric ids are stored instance-scoped (`<backendServerId>:<id>`, `convex/lib/backendUserId.ts`); the operator-run `backendServers:migrateRemnawaveUserIds` re-keys a backend's existing subscriptions after ITS upgrade (runbook: `docs/backends.md` § "Upgrading a backend to Remnawave 3.x"). What remains is operational: upgrading the real backends one at a time and running the migration per backend.                                                                                                                                                                                | —    | `docs/backends.md`                       |
| **Client application certification evidence**: the automated suite proves subscription formats for every catalogued client, tunnels for the reference sing-box/Mihomo engines, and import/refresh for the packaged SFL Linux app. Every other app (Hiddify, Karing, v2rayNG/N, the Clash family, Throne, Shadowrocket, Anywhere, Outline) needs device evidence recorded in `tests/compat/application-evidence.json` for `scripts/compat/certify.ts` to pass (30-day expiry, exact FCP commit). Per-app device checklists: `docs/client-device-checklists.md` (records written by `scripts/compat/evidence.ts`). Operational: store the beta canary as `FCP_COMPAT_SMOKE_TARGETS`; add MX Linux to the desktop VM matrix (live ISO only). | M    | `docs/client-compatibility.md`           |
| **Admin referral drill-down**: referral events are audit-visible today (`referral.*`); a per-user referral view in the CMS is a follow-up if operators want it.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | S    | `convex/referrals.ts`                    |
| ~~**Deferred P2 perf/scale**~~ — **both CLOSED** (2026-07-18): (a) all daily sweeps drain-chain pages via `runAfter` until a partial page (retention.ts pattern, bounded at 50 rounds) — no table can outgrow its drain (the per-request tables `sessions` / `rateLimits` / `replayGuard` sweep hourly since 2026-11-22: 500 × 51 rows a day was below `replayGuard`'s write rate); (b) `appSettings.resolved` is per-key indexed reads (no table scan), which also can't load the ratelimit/billing namespaces on hot paths.                                                                                                                                                                                                             | —    | `retention.ts`, `appSettings.ts`         |

---

## 3. Code status register: scaffolding, dormant & deferred

> **Read this before deleting anything as "dead code."** Several symbols have no current
> caller **by design**: forward-compat hooks, feature foundations shipping dark, or
> dormant subsystems. They are intentionally retained. If you believe one should go, decide
> it deliberately and update this table.

| Symbol / artifact                                      | Location                                                                                                                                                              | Why it has no (full) caller                                                                                                                                                                                          | Disposition                    |
| ------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| `webhooks.ingest` billing seam                         | `convex/webhooks.ts`, `convex/http.ts`                                                                                                                                | The single transport point for the future billing portal; HMAC + dedupe + `setMembership` are all live, but no portal calls it today.                                                                                | **Keep** (seam ready)          |
| Entire **Outline** subsystem                           | `convex/backends.ts` (outline branches), `convex/lib/backends/outline.ts`, `convex/backendServers.ts` (generic pool; Outline rows live there), admin server routes/UI | Fully wired but unreachable until `outline.enabled=true` + a server is registered. Within it: `prometheusUrl` is reserved. (Pool scoring now uses real `lastHealthRttMs` — the old `latency*0` placeholder is gone.) | **Keep** (dormant)             |
| S3 mirroring (`storage.ts`)                            | `convex/storage.ts`, `convex/mirrorProviders.ts`, `convex/mirrorCopies.ts`, `convex/lib/issuance.ts`                                                                  | Skipped entirely unless ≥1 active mirror provider is configured (admin CMS → Storage mirrors).                                                                                                                       | **Keep** (dormant)             |
| `appState` table                                       | `convex/schema.ts`                                                                                                                                                    | Generic singleton key/value (issuance lock, the `stats:userCounts` user-status counter, tier-propagation cursors).                                                                                                   | **Keep** (live + scaffolding)  |
| `components/ui/label/`, other unused shadcn primitives | `src/client/components/ui/`                                                                                                                                           | shadcn primitives are kept as a complete kit even when a given primitive has no current import.                                                                                                                      | **Keep** (kit completeness)    |
| Dev **mock backend**                                   | `convex/lib/backends/mock.ts`                                                                                                                                         | Short-circuits every dispatch op so the full issuance/account flow works locally with no real instance. Double-gated: `DEV_MOCK_BACKEND=true` AND `ENVIRONMENT=development`.                                         | **Keep** (dev scaffolding)     |
| `fetchSubscriptionContent` (Remnawave/Outline)         | `convex/backends.ts`, `convex/lib/backends/*`                                                                                                                         | **Live** — the FCP-fronted `GET /api/v1/sub/<token>` serves member config through it (also the S3 mirror path). Part of the backend interface contract.                                                              | **Live**                       |
| `subscriptions.subCache` + its read fallback           | `convex/schema.ts`, `convex/lib/subscriptionBodies.ts` (`entriesForUa`, `legacyEntries`), `convex/memberCountry.ts` (`keptCache`)                                     | The old home of the cached bodies (now `subscriptionBodies`). Only cleared or moved: `subscriptionBodies:migrateLegacy` empties it on every row (docs/edges.md § "Deploy notes").                                    | **Remove** in the next release |

---

## How to keep this current

When you flip something Deferred/Dormant → Live, enable a dormant feature, or intentionally
retire a scaffold, update the relevant row here in the same change, and record resolved
security/bug items in the operator's private audit tracker. The companion docs hold
the detail; this file is the index.

## Read-limit rule (Convex per-execution cap)

A single query/mutation execution can read at most **32,000 documents / 8 MiB** on the
pinned self-hosted backend, and there is no knob to raise it. Any `.collect()` (or
filter-then-first) over a table that grows with traffic eventually throws, and because
`REDACT_LOGS_TO_CLIENT` is on, the caller only sees `Server Error` — even the admin CLI
(`bunx convex run`). Read the real message with `bunx convex logs --history 30` via the
deployer container (`docs/beta-deploy.md` § One-off functions).

Traffic-scaled tables (never `collect()` them without a selective index range): `users`,
`sessions`, `subscriptions`, `tierHistory`, `auditLog`, `billingOrders`, `webhookEvents`,
`redemptionCodes`, `referrals`, `rateLimits`, `replayGuard`, the WebAuthn challenge tables.
Origin tables (`relays`, `edges`, `edgeRotations`, …) are operator-scale and may be
collected; `probeRuns` grows with the probe budget and `relaySamples` with the 5-min detector
cadence, so both are read through indexed ranges (`by_target_requested`, `by_relay_at`) and
pruned (probe runs after 14 days, samples after 7 days).
`referrals` and `redemptionCodes` are swept daily (`retention.sweepReferrals`,
`retention.sweepRedemptionCodes`); the member referral card counts per state with
`take(REFERRAL_STATS_CAP + 1)` on `by_referrer_status` and shows "N+" past it.
Patterns that are safe: `take(page)` + drain-chain (the sweeps), `paginate()` (admin lists,
reconciles), an action adding up per-page counts from a paged query (Admin → Telemetry's
`issueReports:summary`, the revenue chart's `adminApi:billingRevenueSeries`: each page is its
own query, and a page budget sets `truncated`), `first()` on a compound index
(`assertBackendServerUnused`), or a **maintained counter** in `appState` bumped at every transition + a daily paginated reconcile
(`stats:userCounts`, `stats:sessionCounts`, `stats:mirrorCopies` in
`convex/lib/statusCounters.ts`; `stats:countryKeys`, keys by country with one count per country,
in `convex/lib/countryKeyCounts.ts`). `mirrorCopies` grows with the mirrors members ask for: paged by
the passes, attention figures from bounded index reads (`take(501)`), never collected. Both reconciles
share one protocol that is exact under concurrent writes: `begin` pins the scan boundary at
the newest visible `_creationTime`; each page is read and its `scanPos` recorded in the same
mutation; a change on a row the scan has already read (or will never read) is journaled,
one the scan has yet to read is not; `finish` writes scanned + journal. The session row also
carries `initialized`, and `statusSummary` reports PoP readiness as unknown (never "safe")
until the first reconcile has completed. Two incidents
so far: the users tally (2026-06, M2/WS3) and the live-sessions PoP tally (2026-09-04).
