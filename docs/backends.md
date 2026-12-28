# Backend abstraction

The control plane talks to N proxy backends through one generic dispatch layer + a provider
registry. This document describes the two core concepts (backend _types_ vs _instances_), how
dispatch works, and what's required to add another backend.

## Two concepts: type vs instance

- A **backend type** is the proxy software the control plane knows how to drive: `remnawave`,
  `outline`, and any future `wireguard` / `3x-ui` / .... The set of types lives in one place,
  `BACKEND_IDS` in `src/shared/contracts/backends.ts`; every `BackendId` union (client zod, server
  TS, the Convex validators) derives from it.
- A **backend instance** is one deployed server of a given type, with its own connection config +
  secret. Instances are rows in the **`backendServers`** table and are managed in the admin CMS
  (Servers -> Backends). Remnawave and Outline both have instances; a type can have many.

This split is what makes the system multi-backend: instance _management_ (pool selection at
issuance, key->instance resolution, health, load counters) is fully generic, and only the per-type
wire protocol is pluggable.

## Shape: a generic dispatch + a provider registry

1. **The provider registry** (`convex/lib/backends/registry.ts`). A `BackendProvider` is the set of
   pure operations for one type; `PROVIDERS` maps each `BackendId` to its provider (keying by
   `BackendId` keeps the map exhaustive at compile time):

   ```ts
   interface BackendProvider<C> {
     issue(config, spec) -> IssuedUser
     get(config, backendUserId) -> UserState
     update(config, backendUserId, patch) -> void
     resetTraffic(config, backendUserId) -> void
     remove(config, backendUserId) -> void
     removeDevice?(config, backendUserId, hwid) -> void        // optional: revoke one HWID device
     setStatus?(config, backendUserId, active) -> void         // optional: enable/disable
     bulkUpdateTrafficLimit?(config, ids, bytes) -> void       // optional: fleet re-cap in bulk
     getUserUsage?(config, backendUserId, days) -> UsageSeries // optional: member usage trend
     getFleetStats?(config) -> FleetStats                      // optional: admin dashboard stats
     getNodeStats?(config) -> NodeStats[]                      // optional: per-placement node load
     hardenLogging?(config, dryRun) -> report                  // optional: no-IP-log enforcement
     observePanel?(config, digestKey) -> PanelObservation      // optional: server management reads (docs/servers.md)
     fetchContent(config, backendShortId, ua?, subUrl?, hwid?) -> SubscriptionContent
     health(config) -> { keyCount: number | null, rttMs }
     testConnection(config) -> { ok, keyCount } | { ok:false, error }
   }
   const PROVIDERS: Record<BackendId, BackendProvider> = { remnawave, outline }
   ```

   **The capability record** (`convex/lib/backends/capabilities.ts`) is the DB-side mirror of the
   optional ops: `CAPABILITIES: Record<BackendId, {placement, nodePinning, deviceManagement,
nodeStats, locations, bulkTrafficUpdate, usageHistory, fetch404IsDeviceRejection,
accessKeyDelivery}>`. Domain code branches on these flags, never on backend-id literals; a
   consistency test pins each flag to the presence of the matching optional provider method (and
   `placement` to the placement-resolver registry), so the layers cannot drift. `publicConfig`
   ships a member-safe subset per backend (`backends.list[].capabilities`).

   `config` is the instance's `backendServers.config` (a variant of the schema's discriminated
   `backendServerConfig` union). The shared TS types (`IssueUserSpec`, `IssuedUser`, `UserState`,
   `UpdateUserPatch`, `SubscriptionContent`) live in `convex/lib/backends/types.ts`.

2. **Pure HTTP functions** in `convex/lib/backends/<id>.ts` that take a resolved config and `fetch`.
   No DB access. The provider object in the registry is a thin adapter over them. Reference:
   `convex/lib/backends/remnawave.ts` + `convex/lib/backends/outline.ts`.

3. **The generic instance module** `convex/backendServers.ts` (internal queries/mutations): the
   scored pool pick (`pickCandidatesForIssue`, filtered by backend type), key->instance resolution
   (`resolveKeyServer`: the instance the caller names, else `subscriptions.backendServerId`, else
   the instance a scoped id `<backendServerId>:<id>` names), `bumpKeyCount`, the per-type
   `healthcheck` action (cron), and `markHealthy`. This is shared by all types.

4. **The dispatch** `convex/backends.ts` (the `internalAction`s). It resolves an instance, then calls
   `PROVIDERS[instance.backend].<op>(instance.config, ...)`. Branches are allowed ONLY on declared
   capabilities (e.g. `capabilitiesOf(backend).nodePinning` gates the subscription node-pinning
   pass), never on backend-id literals; there is no env-based config.
   - `issueUser({ backend, spec })` dispatches on the tier's backend **type**, picks an active
     instance of that type from the scored pool (random among the top candidates; the CSPRNG pick
     lives in the action, not the query), issues, bumps the instance's key count, and returns the
     chosen `backendServerId` (the saga persists it on the subscription).
   - `getUser` / `updateUser` / `resetUserTraffic` / `setUserStatus` / `deleteUser` resolve the
     instance from the subscription row by `backendUserId`. The passed `backend` arg is vestigial
     (the resolved instance is authoritative).
   - Each of them also accepts a `backendServerId` hint for a key with no subscription row
     (issuance compensation, the origin's qualification account, a temporary test key); a hint
     that disagrees with a scoped id's own instance resolves nothing (the same integer on another
     backend is a different user). `fetchSubscriptionContent` takes the instance outright.
   - A key nothing resolves is refused with `backend.key_unresolved` (no identifier in the
     message): `getUser` never answers a made-up state for it, and a write never returns as if it
     had changed something. `deleteUser` still treats a backend user that is already gone (404) as
     success; an unresolvable INSTANCE is not "gone", so the tombstone sweep retries it and then
     abandons it with the `subscription.tombstone_abandoned` audit.

The contract stays permissive about per-type differences: `issueUser` takes a superset `spec` and
each provider applies what it supports (Outline drops `hwidDeviceLimit` / `trafficLimitStrategy` /
the opaque `placement` handle); `updateUser` is a sparse PATCH; `getUser` returns a normalized `UserState`
and the read path is fault-tolerant at its callers (every `getUser` caller reads in a try: the
member's `/account` serves its degraded `unknown` state, the admin user view shows no live state,
the usage carryover issues at the full tier limit, the idle-free sweep skips the key until the next
run); `fetchSubscriptionContent` lets each type decide what "content" is
and is only called when S3 mirroring is on.

A dev **mock backend** (double-gated: `DEV_MOCK_BACKEND=true` AND `ENVIRONMENT=development`,
`convex/lib/backends/mock.ts`) short-circuits every dispatch op so the full issuance + account flow
works locally without any real instance.

## Where dispatch is called from

Higher-level code never calls `fetch` directly; it runs the dispatch actions:

- **Issuance** goes through `issueNewSubscription` in `convex/lib/issuance.ts`, which calls
  `internal.backends.issueUser` (and, with mirroring on, `fetchSubscriptionContent` +
  `internal.storage.mirrorContent`), then persists the row including `backendServerId`.
- **Tier propagation** (`convex/lifecycle.ts -> pushTierToBackend`) calls
  `internal.backends.updateUser`; the **grace/disable sweep** + admin enable/disable call
  `internal.backends.setUserStatus` (Remnawave's dedicated `/actions/{enable|disable}`), and member
  **device revocation** calls `internal.backends.revokeDevice`.
- **Teardown** (`deleteSubscriptionEverywhere`, used by free-tier cleanup + the tombstone sweep)
  calls `internal.backends.deleteUser`.
- **`/account` reads** call `internal.backends.getUser`.
- **The FCP-fronted subscription URL** (`GET /api/v1/sub/<token>`, `convex/http.ts`) calls
  `internal.backends.fetchSubscriptionContent` to serve the member's config from our own origin
  instead of the backend backend URL. Public + unauthenticated (the opaque per-sub `subToken` is the
  capability), with a short server-side TTL cache (`subscriptionBodies`, one row per key and User-Agent)
  (Remnawave formats config by UA). It serves only an `active` key whose owner is `active` or in
  `grace` (`convex/lib/keyServing.ts`); anything else answers like an unknown token, so a
  regenerated key's old URL stops answering at once while the key itself keeps routing through its
  tombstone grace, and a disabled member's saved link stops handing out configs. It forwards the caller's UA (with one sing-box normalization
  exception — see "Subscription formats" below) and re-emits the allowlisted
  `subscription-userinfo` / `profile-update-interval` headers `fetchContent` returns
  (`SubscriptionContent.headers`, list `SUBSCRIPTION_PASSTHROUGH_HEADERS` in
  `convex/lib/backends/types.ts`), so the fronted URL is a faithful stand-in (an edge-rendered
  body carries FCP's own `profile-update-interval` instead, `edge.updateIntervalHours`,
  `docs/edges.md` "Asking whether a configuration changed"). Never the
  backend's `profile-web-page-url`: that is the key's own backend subscription URL (the
  backend's public address plus the key's capability), publicly fetchable, and its body
  carries the backend's entry names, which FCP renames only on its own routes
  (`docs/privacy.md` §5c). The response re-checks the stored headers against the same list,
  so a body cached (or served stale) from before a header left it does not carry it either.
  Not the backend's `profile-title`: FCP sets it itself on EVERY subscription
  response (fresh, cached, stale fallback, rendered edge body, Outline key) from the service
  name members see (`subscription.siteName`, the name their selector group carries; unset =
  `FreeSocks`) and the member's connection mode (`FreeSocks · Freedom XHTTP`; the name alone on a
  backend without modes, `docs/edges.md` § "Names in apps"), in the `base64:<utf-8 base64>` form
  the backend used, so apps show the deployment's name, never the backend product's.
  The account response includes subscription credentials for the owner's session or a member
  token with both `account:read` and `subscription:read`. A token with account access alone receives
  subscription metadata with empty `url` and `shortUuid` strings, a null `subToken`, and an empty
  `mirrors` array. Delivery policy can also withhold the raw URL and short ID for authorized readers.
  The SPA builds the fronted `<origin>/api/v1/sub/<token>`
  URL client-side (`subscriptionDisplayUrl` in `src/client/lib/utils.ts`), so no deployment-origin env
  is needed and every UI surface fronts uniformly. Privacy members still copy via the sealed
  `/api/v1/subscription/content`. See `docs/threat-model-cdn-blinding.md`.

### The `backend` discriminator: where it lives

- `BACKEND_IDS` (`src/shared/contracts/backends.ts`): the one list of backend types.
- `tiers.backend`: the type a tier issues **against** (what `issueUser` dispatches on). Free tiers
  can come in pairs (one per type, both `isDefaultFree`); the subscription endpoint picks the
  matching default-free tier from the user's choice (or the admin default).
- `subscriptions.backend` + `subscriptions.backendServerId`: the type that **issued** this row and
  the **instance** it lives on. Both stay put even if the tier later moves to a different type
  (existing users keep their backend until they regenerate or switch).

## Instances + config (the admin-managed half)

Each `backendServers` row is `{ backend, name, slug, config, isActive, priority, maxKeys,
location… }`: stable configuration only. `config` is a discriminated union carrying the per-type
connection secret:

- `remnawave`: `{ baseUrl, apiToken }`
- `outline`: `{ apiUrl, websocketEnabled, websocketDomain?, prometheusUrl? }` (the `apiUrl` embeds a
  secret path segment)

Admins add/edit/remove instances and run a pre-save connection test in the CMS (Servers → Backends).
The SPA receives `apiUrlMasked` for Outline and `apiTokenSet` for Remnawave. On edit, the secret
field starts blank. **Test connection** uses the instance `id` to look up the saved credentials
server-side. For Remnawave, leaving the token blank keeps it at the same base URL. To change
the URL, including its mount path, supply the token for that destination. Saving an edit and
using the by-slug API enforce the same rule.

Connection tests check both pasted and saved endpoints against the registration URL policy.
Private backend networks are supported. Use the final API URL, including its mount path,
because a redirect returns a failed test. For local development, `ALLOW_INTERNAL_BACKENDS=true`
also permits loopback endpoints.

For previously configured panels, compare saved URLs with the operator's inventory. If an earlier
edit may have sent a token to an unintended destination, revoke it on the original panel and save
a replacement for the intended URL.

**Load and health live beside the row** (`convex/lib/serverLoad.ts`). The key count sits in
`backendServerLoad` and the healthcheck's `lastHealthOkAt` + `lastHealthRttMs` (+ the fleet stats)
in `backendServerHealth`, one row each per instance. Convex caches a query until a write lands in
what it read, and the server row is read for its name, location and config by cached queries
(`publicConfig.get`, the status page, the subscription route's entry naming). With the count on
the row, every issuance evicted all of them and concurrent issuances on one instance conflicted.
The two side tables are separate so the readers that need the online bit (the location catalog,
the status page) never see a per-issuance write. `seed:migrateServerLoad` (run by `seedCutover`)
copies rows written before the split; until it runs, reads fall back to the old fields on the row.
The row keeps its copy, and a new row still gets `keyCount: 0` at creation, so a rollback to the
build before the split finds valid rows (it resumes from the copied figures). A later release
clears and drops those fields.

**Pool scoring**: `pickCandidatesForIssue` prefers instances health-checked within ~30 min (else
falls back to all active), then scores `latency_weight * lastHealthRttMs + key_count_weight *
keyCount`, then admin `priority`. Weights are admin-tunable via the `backend.scoring.*` settings.
The `backend-healthcheck` cron pings every active instance through its provider's `health` probe
and stamps `lastHealthOkAt` + rtt (+ key count for types that report one, i.e. Outline). For
Remnawave instances it also refreshes the `remnawaveNodeStats` node-load cache (via the
provider's `getNodeStats`) that feeds issuance-time node placement (see "Node placement").

**Redirects and body size** (`convex/lib/backends/backendFetch.ts`): every call to a backend
(panel API, the key's subscription URL, the health probe, an Outline management API) is made
with `redirect: 'manual'`, so a 3xx is an error like any other non-2xx and is never followed:
the panel bearer token goes to the panel and nowhere else, and a subscription body that can
reach a member unchanged comes from the backend itself. Answers are read with a cap (12 MiB for
an API answer, 8 MiB for a subscription body, 64 KiB on an error path) and refused past it. A
panel that answers its API or subscription URL with a redirect (an `http://` base URL behind an
HTTPS redirect, say) shows as unhealthy: store the URL it redirects to. The address rule
(`checkInfraUrl`) still judges the literal host when a URL is saved; V8 cannot resolve names, so
a name that resolves to a private address is not refused here.

**Bootstrapping Remnawave from env**: the cutover seed (`seed:seedCutover`) creates the first
Remnawave instance from `REMNAWAVE_BASE_URL` / `REMNAWAVE_API_TOKEN` if they are set, as a one-time
bridge. After that, instances are DB-managed and the env vars can be removed. A fresh install can
skip the env entirely and add every instance in the CMS.

## Adding a backend type

1. **Add the id** to `BACKEND_IDS` in `src/shared/contracts/backendIds.ts` — the single source of
   truth. Every derived surface follows automatically or FAILS TO COMPILE until you fill it in: the
   Convex validator (`convex/lib/backendIds.ts`), the zod enum (contracts), the `Record<BackendId,
...>` maps (providers, capabilities), plus exhaustiveness tests (`convex/lib/backendIds.test.ts`)
   for the one hand-written union left, the `backendServerConfig` variant set in `convex/schema.ts`
   (add the new config variant there).
2. **Write the pure HTTP functions** at `convex/lib/backends/<id>.ts` (mirror `remnawave.ts`),
   including a `health` + `testConnection`. Custom error classes must NOT capture URLs or secrets
   (see `OutlineApiError` / `RemnawaveApiError`, which record only status + path).
3. **Add a provider + a config type** in `convex/lib/backends/registry.ts`, register it in
   `PROVIDERS`, and declare its **capability row** in `convex/lib/backends/capabilities.ts` (both
   `Record<BackendId, ...>` maps make a missing entry a compile error; the consistency test keeps
   flags ⇔ optional methods honest).
4. **Placement (optional)**: if the backend has a mode→placement concept, register a
   `PlacementResolver` in `convex/lib/placement.ts` and flip its `placement` capability — issuance,
   the availability projection, the effective-mode gates, and the generic
   `GET|PATCH /api/v1/admin/backends/{backend}/mode-placements` route all pick it up with no
   further changes. Placement-less backends need nothing (modes declaring them are trivially
   available when enabled).
5. **Add an enable toggle + label** to `SETTINGS_DEFAULTS` in `convex/appSettings.ts`
   (`'<id>.enabled': false` + an entry in `subscription.backend_labels`). Defaulting `enabled` to
   `false` keeps the type dark until an admin turns it on; the free-tier + switch-backend paths
   check `settings['<id>.enabled']` before dispatching, and `publicConfig.backends.list` projects
   the entry to the SPA (the signup radio + switch buttons render one entry per enabled backend).
6. **Surface in the admin UI**: add the type's fields to `BackendServerEditor.svelte` (the type
   select already iterates `BACKEND_IDS`) and add the option to the tier backend `<Select>` in
   `TierEditor.svelte`. Declare the mode applicability where relevant (the connection-mode editor's
   backend checkboxes already iterate `BACKEND_IDS`).
7. **Cross-backend tiers**: give the equivalent paid tiers on each backend the same `peerGroup`
   string (symmetric + N-ary; free tiers auto-peer via the per-backend default-free row).
8. **Tests**: unit-test the pure HTTP functions with a stubbed `fetch` (mirror `remnawave.test.ts`),
   and add a `convex-test` case that issues through the dispatch (mirror `backendServers.test.ts`).

Most domain code needs no changes; it dispatches through `convex/backends.ts` and branches only on
capabilities.

## Remnawave API contract (pinned)

The Remnawave provider (`convex/lib/backends/remnawave.ts`) targets these exact routes, verified
against the upstream contract in `remnawave/backend` (`libs/contract/api/{routes,controllers}.ts` +
the NestJS controllers) on **both the 2.x and the 3.x line**. Remnawave **3.0.0 dropped the user
`uuid`**: users are addressed by their per-backend numeric `id` (path params, the `PATCH /api/users`
body, HWID `userId`, bulk `userIds`); `shortUuid`, mode groups, nodes, config profiles, system stats and
the public subscription URL are unchanged. The provider infers the contract **from the shape of the
id it is handed** — an integer string is a 3.x id, anything else goes out on the 2.x shapes — so a
mixed fleet keeps working while backends are upgraded one at a time, and a freshly issued key simply
carries whichever id the backend returned. The rows below show `{user}` where the two differ only by
that value (`{uuid}` on 2.x, `{id}` on 3.x). If you self-host a different backend version, confirm
these still match (the integration harness, `bun run test:integration:remnawave`, runs the whole
table against a real backend; `REMNAWAVE_TEST_IMAGE=remnawave/backend:2.8.0` runs it against 2.x).

**Stored id form.** Numeric ids are only unique per backend (two backends both mint user `2`), but
`subscriptions.backendUserId` is read through a unique index. The dispatch (`convex/backends.ts`)
therefore stores a numeric id **scoped to its instance** — `<backendServerId>:<id>` — and strips the
scope right before every provider call (`convex/lib/backendUserId.ts`); a 2.x uuid is stored
verbatim. Nothing outside the dispatch converts, and the admin UI shows the stored form. The provider tests assert the paths, so a drift here fails CI — this is the guard
that was missing when the `PATCH /api/users/{uuid}` / `/api/hwid-devices` mismatches shipped (they
"passed" only because the tests mocked the wrong paths too).

| Op                  | Method + path                                                                                                                         | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| issue               | `POST /api/users`                                                                                                                     | body carries `activeInternalSquads: [placement]` — the generic `placement` handle mapped to a mode group UUID (see "Node placement")                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| get                 | `GET /api/users/{user}`                                                                                                               |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| update              | `PATCH /api/users`                                                                                                                    | **the target is in the request BODY, not the path** (the route has no path param): `uuid` on 2.x, a JSON-number `id` on 3.x (the DTO requires one of them or `username`). The DTO takes `.optional()` NOT `.nullable()` for `trafficLimitBytes`/`expireAt`/`hwidDeviceLimit`, and refuses past expiry dates — the provider coerces `null` traffic → `0` (the backend's unlimited sentinel), omits a `null` expireAt or `null` hwidDeviceLimit (no clear semantics on update), and clamps a past expireAt to now+5min (FCP's grace sweep governs actual disablement)                                                                                                                                                                 |
| set status          | `POST /api/users/{user}/actions/{enable\|disable}`                                                                                    | dedicated action endpoints, not a `status` field on update. **NOT idempotent backend-side**: enable on an ACTIVE user 400s (`A030 "User already enabled"`), disable on a disabled user 400s (`A029`) — the provider swallows the matching-direction rejection (set-semantics), since the tier push unconditionally re-enables before every update                                                                                                                                                                                                                                                                                                                                                                                   |
| reset traffic       | `POST /api/users/{user}/actions/reset-traffic`                                                                                        |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| delete              | `DELETE /api/users/{user}`                                                                                                            | a 404 is treated as success (idempotent teardown)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| list devices        | `GET /api/hwid/devices/{user}`                                                                                                        | the HWID controller is `/api/hwid`; the user is a **path** param (not a query)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| delete device       | `POST /api/hwid/devices/delete`                                                                                                       | body `{ userUuid, hwid }` on 2.x, `{ userId, hwid }` (number) on 3.x                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| user usage          | `GET /api/bandwidth-stats/users/{user}?start&end`                                                                                     | member usage trend; **aggregate only** — the per-node `series`/`topNodes` are dropped (privacy)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| fleet stats         | `GET /api/system/stats` + `GET /api/system/stats/recap`                                                                               | admin dashboard (people online / countries / traffic + backend `version`); cached by the healthcheck cron. `nodes.totalOnline` is a number of PEOPLE, so it is not read: nodes online is counted from `backendNodeInventory` (disabled nodes left out, unknown past 30 min)                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| node stats          | `GET /api/internal-squads` + `…/{uuid}/accessible-nodes` + `GET /api/nodes` (+ best-effort `GET /api/bandwidth-stats/nodes/realtime`) | per-mode group node load (usersOnline / online / realtime bytes) → the issuance-time node-placement picker; cached in `remnawaveNodeStats` by the cron                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| node numbers        | `GET /api/nodes` + `GET /api/bandwidth-stats/nodes?start&end` (today, UTC)                                                            | per-node CPU (`system.info.cpus` + `system.stats.loadAvg`, 2.7+) and traffic today (`series[].total`, both lines); cached in `backendNodeInventory` by the cron, fail-soft (docs/servers.md "Node numbers")                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| bulk update         | `POST /api/users/bulk/update`                                                                                                         | body `{ uuids, fields }` on 2.x / `{ userIds, fields }` (numbers) on 3.x — a mixed chunk goes out as two calls; ids chunked ≤500 per call; used by the donation free-bandwidth re-cap (`donations.applyFreeBonus` — see `docs/billing.md`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| config profiles     | `GET /api/config-profiles` + `PATCH /api/config-profiles`                                                                             | the Xray logging privacy harden (see below); PATCH is a **full-replace** of one profile's `config`, so the provider always GET-merges first                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| host disable        | `PATCH /api/hosts { uuid, isDisabled }`                                                                                               | the edges hide/restore ledger flips ONE Host's disabled bit; nothing else travels (the update DTO omits absent fields), so address/port/names/transport stay untouched; confirmed by re-listing (`setHostDisabled`, capability `hostDisable`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| node transports     | `GET /api/nodes` + `GET /api/config-profiles/{uuid}`                                                                                  | origin listener discovery: the node row's `configProfile.activeConfigProfileUuid` + `activeInbounds[].{uuid,tag}` (verified against `libs/contract/models/nodes.schema.ts`; the `configProfileUuid` spelling is tolerated) select the profile, whose `config.inbounds[]` (raw Xray) is joined BY TAG with its derived `inbounds[].{uuid,tag}` rows. **Allowlisted read**: tag, protocol, port, `streamSettings.{network,security}`, REALITY `dest`/`target` + `serverNames`, TLS `serverName`, ws/httpupgrade `path`/`host`, gRPC `serviceName`, xhttp `path`/`host`/`mode`. Never `settings.clients`, `privateKey`, `shortIds`, certificates or the derived row's `rawInbound` (`listNodeInbounds`, capability `inboundDiscovery`) |
| sub content         | the public subscription URL (or `/api/sub/{shortUuid}`)                                                                               | fetched with NO admin token; forwards the client's `user-agent` + HWID headers (see "HWID / device limits" below)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| resolve by short id | `GET /api/users/by-short-uuid/{shortUuid}`                                                                                            | the 2.x→3.x key migration join (`backendServers.migrateRemnawaveUserIds`): the shortUuid survives the backend upgrade, the uuid does not                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| health probe        | `GET /api/users/by-username/fcp-health-probe-absent`                                                                                  | a 404 = reachable + token accepted. Version-neutral on purpose: `/api/users/{user}` 400s (not 404s) when the id shape does not match the backend's generation                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |

Most responses are wrapped in `{ response: ... }`; the provider's `unwrap()` tolerates both wrapped
and bare. HWID device metadata is surfaced as `platform` / `deviceModel` / first-seen / last-seen
(mapped from `createdAt` / `updatedAt`); the device `requestIp` and `userAgent` are deliberately
**not** read (metadata minimization). Subscription content is fetched from the backend's public
subscription URL, not an admin API route.

**Token scopes.** The FCP backend token needs, beyond user + HWID management, the **read** scopes
`user-usage:read`, `stats:read`, and `recap:read` for the usage/fleet observability, plus
**node-read** (`nodes:read` / `internal-squads:read`) for the node-placement telemetry
(`getNodeStats`). All the observability additions are read-only, so keep the token
least-privilege — none of them write. If the node-read scope is missing, `getNodeStats`
fail-softs (empty stats) and the placement picker degrades to declaration order — keys still
issue, they just stop favoring the emptier node. Two features DO write beyond user management:
the **config-profiles read+write** scope for the logging harden below, and the **bulk user
update** used by the donation re-cap — grant them only if you use those features.

## Upgrading a backend to Remnawave 3.x

The backend upgrade is an operator step outside FCP (the Ansible role does not manage the backend
image). FCP's part is a one-shot re-key of that backend's existing subscriptions, because a 2.x-era
key's `uuid` no longer exists on the upgraded backend — every per-user call on it 400s until the row
is remapped to the numeric id. Do the backends **one at a time**; keys on backends still running 2.x
are untouched (the migration skips any backend that reports a 2.x version).

1. **Deploy FCP** at a release that includes the dual-contract provider (2026-09-01 or later).
   Nothing changes for 2.x backends; new keys on a 3.x backend are stored scoped from the start.
2. **Upgrade the backend.** Remnawave 2.8.1+ requires `APP_SECRET` (not `change_me`) in the backend
   env — the container exits at startup without it. **Set `APP_SECRET` to the backend's current
   `JWT_AUTH_SECRET` value**: it is the JWT signing secret and it signs the backend's **API
   tokens** too (FCP's, the Ansible role's), which are verified by signature and then looked up
   by uuid — a different value invalidates every API token and every admin session at once, so
   you would have to mint a new token and update the FCP backend-server config before anything
   works again. `JWT_API_TOKENS_SECRET` was never read by the code and can be dropped;
   `JWT_AUTH_SECRET` is ignored from 3.0 on. (The `I_UNDERSTAND_REST_API_BREAKING_CHANGES`
   gate seen in 3.0 dev builds was removed before the 3.0.0 release; no released 3.x reads it.)
   Existing backend users keep their `id` and `shortUuid` across the upgrade; the `uuid` column
   is dropped.
3. **Re-key that backend's subscriptions** from the deployer container (bare `bunx convex run`
   does not work on the operator host — see `docs/beta-deploy.md` § One-off functions). Dry-run
   first; the report is per backend (`scanned` / `legacy` / `remapped` / `missing` / `failed` /
   `conflicts` / `complete`):

   ```sh
   bunx convex run backendServers:migrateRemnawaveUserIds '{"dryRun": true}'
   bunx convex run backendServers:migrateRemnawaveUserIds '{}'
   ```

   Each run walks up to 50 pages of 100 rows per backend (one action's time budget). While
   `complete` is false the report carries `continueCursor`: rerun with
   `{"serverId": "<that panel's serverId>", "cursor": "<continueCursor>"}` to RESUME from there
   (a run without a cursor starts over from the backend's first row, so on a large fleet it would
   never get past the first 5,000). `serverId` alone limits a run to one backend. The remap is
   compare-and-set and skips rows that are already scoped, so reruns are safe; every write
   run audits `admin.remnawave.user_ids_migrated` with the counts. `missing` rows are keys the
   backend no longer knows (the member's next regenerate re-issues them); `conflicts` means the
   backend reported an id another row already holds — investigate before touching those.

4. **Verify**: Admin → Servers → Backends shows the new backend version in fleet stats, the
   healthcheck cron stays green, and an affected member's account page loads live usage.

The integration harness pins a 3.x backend (`docker-compose.remnawave-test.yml`); its env file
(`docker/remnawave-test/.env`) already carries `APP_SECRET`.

## Xray logging privacy harden (Config Profiles)

Admin → Servers → Backends has a fleet-wide **no-log enforcement** card backed by three routes
(`admin:servers:read` / `admin:servers:write`):

- `GET /api/v1/admin/remnawave/logging-status` — dry-run: fetches every config profile and
  reports, per profile, whether the Xray `log` block + `policy.levels."0".statsUserOnline`
  already match the privacy posture (`docs/privacy.md` §5: `access:"none"`, `loglevel:"none"`,
  `dnsLog:false`, `maskAddress:"full"`, `statsUserOnline:false`).
- `POST /api/v1/admin/remnawave/harden-logging` — applies it: for each non-compliant profile the
  provider (`hardenXrayLoggingConfig` in `remnawave.ts`) GETs the profile, merges ONLY the
  `log` + `policy` keys, and PATCHes the full config back. It **refuses a profile with no
  transports** (a malformed read must never wipe a config), and the compliance check compares
  **field-by-field, never by JSON string** — the backend stores configs in Postgres `jsonb`,
  which canonically reorders object keys, so a stringify-compare reports false drift forever.
  Applying restarts the affected nodes (Xray reloads config); it is idempotent — re-applying a
  compliant fleet is a no-op.
- `GET /api/v1/admin/remnawave/logging-last-check` — the newest check, whoever ran it: when,
  automatic or manual, and counts only (profiles checked, found logging, turned off, skipped,
  panels unreadable or busy). The card (Servers → Backends) shows it as one line.

The same ledger op also carries FCP's **egress block** when the `egress-routes` run asks for it
(`profilePosture` in `lib/backends/remnawave.ts` = the logging merge, then
`lib/backend/egressRoute.ts`), so both land in one send; the logging run itself passes no egress
and leaves the block alone. See docs/servers.md "Egress routes".

The hourly `logging-privacy` cron (`backendServers.autoHardenLogging`) runs the same apply on its
own, so a profile that starts logging again is turned off within the hour. It writes nothing
while every profile is compliant (no node restart), records the result in `appState`
`logging:lastCheck`, and audits `remnawave.logging_hardened` (counts only) when it turned logging
off somewhere. How a write is made (the cron's and the Apply button's alike):

- **Where ledger ops can run** (server changes on and the backend set up,
  `backendServers.loggingThroughLedger`), each profile that logs is its own backend-write
  ledger op (`backendWrites.requestLoggingPatch`): a claim on the profile and every enabled node
  on it, taken before the last read and held until the write is settled, so no typed edit,
  rollout or node change interleaves with the read-modify-write; the send re-reads and refuses a
  profile that moved since the preview (`servers.profile_changed`: left for the next run), and
  the token the profile will have is in the op's postcondition before the send, so the observer
  counts it as FCP's own. A profile counts as turned off only once the ledger has SEEN that token
  (`panelState: observed`); a write whose answer was lost or whose read-back failed keeps its op
  open and its profile claimed, and is counted busy until a look settles it. A profile another
  change holds is read, counted busy, and tried the next hour. An admin's Apply is attributed to
  that admin (`actorAdminId`), the cron's to `cron:logging-privacy`. It touches no transport: no
  origin is claimed and nothing closes.
- **Elsewhere** no ledger op can be admitted, so the write is direct; a backend an older op
  still holds is left alone (the cron and the Apply button alike), and so is any backend whose
  ledger eligibility cannot be read (never a reason to skip the ledger). Before each PATCH the
  token the profile will have is recorded (`backendObserve.noteOwnProfileTokens`, appState
  `panel:ownProfileTokens:<id>`, one per profile, for 30 days), and an observation accepts it
  for that profile only, so a later observation attributes the change to FCP even when the
  re-read right after the write fails, no node is closed for a `servers.foreign_profile_edit`,
  and another profile that reaches the same config is still flagged.

This covers the backend-config half of the no-log posture; the node-container logging driver and
the Reality/transport settings remain the province of `ansible-role-freesocks` (see
`docs/privacy.md` §5).

## Testing the Remnawave integration against a real backend

The fast suite (`bun run test`) mocks `fetch`, so it can't catch a wrong endpoint path
or a response-shape drift — it only proves the code matches _our own_ mock. The
**integration test** closes that gap by driving the real provider (`remnawave.ts`)
against a **live Remnawave backend**:

```
bun run test:integration:remnawave     # needs Docker
```

That one command (`scripts/remnawave-integration.sh`) stands up an ephemeral backend
(`docker-compose.remnawave-test.yml`, pinned to the latest Remnawave release + Postgres 18),
bootstraps an admin + mints an API token (`scripts/remnawave-test-bootstrap.mjs`), runs
`convex/lib/backends/remnawave.integration.test.ts` (the full user lifecycle: issue → get →
update → enable/disable → reset-traffic → delete), then tears the backend down. It's excluded
from the fast suite (`vitest.integration.config.ts`; gated on `REMNAWAVE_TEST_URL` +
`REMNAWAVE_TEST_TOKEN`), so it never blocks CI unless explicitly run.

Two Remnawave quirks the harness handles (both bit us / would bite a naive caller):

- **Proxy guard.** The backend's `ProxyCheckMiddleware` rejects any request without
  `X-Forwarded-Proto: https` + `X-Forwarded-For`. A Caddy sidecar injects them —
  mirroring the beta/prod topology (FCP → reverse proxy → backend), so the provider is
  tested **unmodified**. In production the same headers come from the real TLS proxy.
- **Controller names ≠ OpenAPI resource labels.** The HWID controller is `/api/hwid`
  (not `hwid-user-devices`) and the API-tokens controller is `/api/tokens` (not
  `api-tokens`). Trust the NestJS `@Controller()` string, not the `resource` label.
- **Dashboard vs API auth.** Minting a token uses an admin JWT + an
  `X-Remnawave-Client-Type: browser` header; FCP's own runtime token is a ROLE.API
  token that skips that check.

When adding a new backend read/write (§"Adding a backend type"), extend the integration
test so the real contract stays pinned by an executable check, not just a comment.

### Management contract (nodes, config profiles, mode groups, Hosts)

The same command also runs `remnawave.management.integration.test.ts`, a **contract probe**
for the backend's management writes. FCP has no provider functions for most of these yet; the
probe speaks the backend API directly so the behaviours are established before any code depends
on them. Measured on the pinned backend (`remnawave/backend:3.4.4`), no node connected:

| Behaviour                                                                | Result                                           | Consequence for a caller                                                                                               |
| ------------------------------------------------------------------------ | ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| Transport uuid across a config `PATCH`, tag and protocol unchanged       | **stable**                                       | Listener bindings, Hosts and mode groups survive a `serverNames` / target edit                                         |
| Transport protocol changed under the same tag                            | accepted (200), **uuid replaced**                | A patch op must never change a transport's protocol                                                                    |
| Conditional update (`If-Match`, `If-Unmodified-Since` with stale values) | **ignored** (200, not 412)                       | The backend offers no precondition. One writer at a time is the caller's job                                           |
| Profile-name-only `PATCH` (`{uuid, name}`)                               | accepted; `config` and transport uuids untouched | A rename is not a config change                                                                                        |
| Invalid `config` (`inbounds` not an array)                               | refused with **500**; nothing stored             | Not a 4xx. A 5xx is never proof that nothing happened, so settle it by reading back. Validate the shape before sending |
| Wrong bearer token                                                       | **401**; nothing stored                          | Safe to treat as rejected before any change                                                                            |
| Same transport tag in a second profile                                   | **409**                                          | Tags are unique **backend-wide**, not per profile                                                                      |
| Identical Host created twice                                             | second create succeeds (**201**), new uuid       | Host attributes enforce no uniqueness. A lost create response must be resolved by discovery, never by a second create  |
| Partial Host `PATCH` (`remark`, `fingerprint`)                           | only the named fields change                     | Address, port and SNI need not be re-sent                                                                              |
| `POST /api/hosts/actions/reorder` `{hosts:[{uuid, viewPosition}]}`       | 200                                              |                                                                                                                        |
| Mode group rename (`PATCH {uuid, name}`)                                 | transport assignment kept                        |                                                                                                                        |
| Mode group `PATCH {uuid, inbounds}`                                      | replaces the assignment                          |                                                                                                                        |
| Node `PATCH {uuid, name, tags}`                                          | profile assignment kept; tags stored verbatim    |                                                                                                                        |
| Repeat `actions/disable` on a disabled node                              | **200** again                                    | Not an error, and not a guaranteed no-op: read the state first and skip the call                                       |
| `actions/restart` with `{forceRestart: true}`                            | **202** (2.x: **200**)                           | The answer means "queued", not "restarted", on either version                                                          |
| `xrayUptime` on a node that never connected                              | **`0`**                                          | A zero or missing uptime says nothing about when Xray started                                                          |
| A transport's `port` changed, tag and protocol unchanged                 | **uuid stable**; nodes on it re-apply            | A port change keeps bindings, Hosts and groups; the node listens on the new port seconds later                         |
| Two transports of one profile on the same port; a port of 70000          | **accepted** (200), stored as sent               | The backend validates neither: FCP checks the range, and collisions per node                                           |
| A transport added to a profile                                           | nodes re-apply; their `activeInbounds` unchanged | No node serves a new transport until it is assigned to it: adding one opens no port                                    |

What the backend **normalises** on a config write: it trims whitespace around each
`serverNames` entry, and it clears `settings.clients`. It does **not** lowercase or
de-duplicate names (`C.Example` and `c.example` are both kept), and it keeps a submitted
`realitySettings.publicKey`. Anything that compares a written config with a read-back must
apply the same normalisation first.

Nothing in this probe proves a **node-side** effect: no node is attached to the test backend.
Those are measured against a real backend-managed node by
`bun run test:integration:remnawave-node` ([servers.md](servers.md) § What a node does with a
profile).

## Node placement (issuance-time, per-backend)

FCP's instance pool (`convex/backendServers.ts`) spreads keys across distinct
backend-server rows by score (`latency_weight*rtt + key_count_weight*keyCount`,
admin-tunable) and skips instances at their optional `maxKeys` cap (all-at-capacity
→ the retryable `backend.unavailable`). That's the **generic** capacity layer.

Remnawave adds a second, **Remnawave-local** layer: which **node** a key lands on.
Remnawave has no entry-node balancer — a key's node is decided by which **internal
mode group** it's assigned to, and the operator models **one internal mode group per node**
(via Ansible). So FCP does one-time, **sticky-per-key node placement** at issuance:
home each new key to the emptiest node.

The generic layer stays backend-agnostic: it carries an opaque **`placement`
handle** (a `string`) end to end (`IssueUserSpec.placement`, persisted as
`subscriptions.backendPlacement` on placement-capable backends only). Only
Remnawave-local code interprets it as a mode group UUID
(`activeInternalSquads: [placement]`); Outline has no placement concept. Nothing
in `lib/backends/{types,registry}.ts`, `backends.ts`, `issuance.ts`, or
`subscriptions.ts` mentions "mode group".

**The placement seam** (`convex/lib/placement.ts`): a `PlacementResolver` per
placement-capable backend — `resolveTarget` (the (placement, backend) pair a new
key issues into), `boundModeSlugs`/`boundCounts` (per-backend availability +
admin feedback), `effectiveGate` (the re-issue anti-downgrade gate), and
`applyConfigPatch`/`summarize` (the write-only admin binding). Domain code
dispatches through `resolverFor(backend)`; backends without a resolver get a
trivial one (placement null, gate judged from the catalog). The registry ⇔
`CAPABILITIES[b].placement` invariant is pinned by a test.

How a placement is chosen for Remnawave (all Remnawave-local, under
`convex/lib/remnawavePlacement.ts` + the node-stats cache in
`convex/remnawaveNodes.ts`):

- A **connection mode** (a LEAF row in the DB-driven `connectionModes` table,
  grouped under a `connectionModeFamilies` row — full admin CRUD at
  **Admin → Connection modes**; compiled defaults in
  `convex/lib/connectionModes.ts` seed a fresh deploy and serve reads while the
  tables are empty) binds a **pool** of mode group UUIDs per backend, stored as a
  `modePlacements` row keyed `(modeSlug, backend)` with a backend-defined JSON
  config (Remnawave: `{"squadUuids": [...]}`). Bind it in **Admin → Remnawave**
  (one UUID per line, per mode) or via
  `PATCH /api/v1/admin/backends/remnawave/mode-placements` (scope
  `admin:servers:manage`; the node role's fleet token, `admin:servers:write`, is refused because
  rebinding a pool moves every new key) — the route the Ansible role's backend-bootstrap PATCHes,
  so a bootstrap run that binds pools needs a token holding `admin:servers:manage`
  (its legacy `/admin/remnawave/mode-placements` alias was removed 2026-07-30
  once the role converged). Per mode the patch composes three ops (applied replace → add →
  remove): `groupUuids` (full replace; `[]` clears), `addGroupUuids` (union,
  deduped), and `removeGroupUuids` — the add/remove forms exist so a node deploy
  can append or detach just ITSELF without knowing the rest of the pool. The
  pre-rename names `squadUuids` / `addSquadUuids` / `removeSquadUuids` are still
  accepted (node roles older than contract v2 send them); one mode's entry may not
  mix the two vocabularies (400).
  Replace/add entries are UUID-validated server-side; remove accepts any string
  so pre-validation garbage can be purged. Mode group UUIDs are **write-only** (never
  echoed back; audited as `poolBound` + pool size; reads get summaries only).
- A mode declares **backend applicability** (`connectionModes.backends[]`, the
  clients-catalog pattern) and is **available** on a backend when it is enabled
  (own toggle AND its family's) AND applicable AND — on placement-capable
  backends — bound there AND its pool has a node. `publicConfig.connectionModes[].availableBackends`
  ships the per-backend result; the SPA judges availability against the
  member's own backend.
- **A node in the pool** (`resolveServedModeIds`, lib/remnawavePlacement.ts): a
  bound pool counts once one of its mode groups has a node, by the panel's own
  count of the nodes wired to it (`remnawaveNodeStats.nodeCount`, live nodes and
  nodes still being brought up alike), or once an enrolled node serving the mode
  is live (the count can lag a go-live by one healthcheck). **And a Host for the key**
  (`hostCount`): the same healthcheck counts the Hosts a member of each group receives, by the
  panel's own rule (`hostsReachingSquad`: the Host's inbound is in the group, it is neither
  disabled nor hidden, and its own group list lets the group through). Live nodes with no Host
  give a key that names no server, so a pool where every group reads zero is not served, and a
  group that reads zero is picked last. A live enrolled node outweighs that zero only while it
  went live after the read. A count never read, and a rule this build does not know, are never
  zero. A key left in such groups says so on `/account` and `/get-account`
  (`subscription.noServers`, `keyHasNoServers`), in place of "Online". A group the panel was
  never read for is unknown, not empty, so a fresh deploy is not locked out; a
  failed group read keeps the last count. An enabled, bound mode whose pool has
  no node is not offered, not suggested, and refused as a member's choice; the
  re-issue gate treats it like an unbound one. A bundle ("Automatic") has no
  pool, so it is never served on its own: the gate and the "Switch server" view
  judge it by its members (`remnawaveUsable`: usable while at least two of its
  member modes are, the same rule as its availability).
- **The effective default.** The configured default while it is available;
  otherwise the first available mode in the same family, then in catalog
  order; with nothing available (bring-up) it stays the configured one. A
  member with no choice is judged ON THEIR BACKEND (`effectiveDefaultFor`: the
  account view, the suggestion, Remnawave issuance), so what they are shown is
  what their key issues into; the catalog-wide `isDefault` (publicConfig, the
  mode list) is for surfaces that know no backend yet. A group whose first
  membership read failed is unknown (`remnawaveNodeStats.nodeCountUnknown`),
  never empty. Admin, Connection modes shows
  both (`configuredDefault` is the admin's pick) and says "no node in its pool"
  on a bound pool without one.
- **The suggestion by country** (`convex/lib/modeSuggestion.ts`): the picker's
  "Suggested" mark. A country with a row in `delivery.country.modes` (Admin,
  Connection modes, Suggested modes by country: per country, mode slugs in order) gets
  the first of them available on the member's backend, censored-country list or
  not; otherwise a listed country is ranked by the status page's availability
  matrix, then the censorship-recommended mode; anywhere else, the effective
  default. The country is the member's own answer, else the request's CDN
  country (never stored). At sign-up the sealed region view
  (`connection-region?mode=`) carries a `suggestions` map, one verdict per answer
  the question offers, so a pick re-runs the suggestion on the page. The same
  card edits the exit locations (docs/edges.md, "Exit location by country").
- At issuance FCP picks the **least-loaded node** of the mode's pool
  (`pickByNodeLoad`): per-mode group node load — `usersOnline` (primary) + optional
  realtime bandwidth (secondary; weights `remnawave.nodePlacement.*_weight`, default
  usersOnline-only) — is aggregated from the mode group's accessible nodes and cached in
  `remnawaveNodeStats` by the `backend-healthcheck` cron (~10 min). Fresh + online
  mode groups win (lowest load first); stale / offline / unroutable ones sort last but
  stay selectable; a single-element or empty pool short-circuits.
- The chosen placement is **persisted on the subscription row**
  (`subscriptions.backendPlacement`). A tier push (`lifecycle.pushTierToBackend`)
  re-sends _that_ placement — it never re-picks (a legacy row with none resolves
  deterministically, pinned to its recorded backend) — so renewals/downgrades can't thrash a live
  key across nodes. Only **regenerate** / **switch-mode** / **switch-backend**
  re-pick. A switch made in place (the same key moved to another mode group) drops what the
  key was delivered from the old group once the PATCH has landed: cached bodies, pin, render
  snapshot, mirror hash; the mirrors are re-rendered at once (docs/edges.md "A key that moves
  in place").
- **Multi-backend pairing (2026-07-16):** a mode's pool may span several backends, and
  a mode group UUID only exists on its own backend — so issuance resolves the
  **(placement, backend) pair together** (`resolvePlacementTarget`): each pool mode group
  is attributed to its backend via its `remnawaveNodeStats` row, else (2026-12-12) via
  the `panelSquads` row of the panel FCP read it on (`placementPanels`: the stats cron
  covers active instances only, the panel reading every instance), and the pick pins
  `issueUser` to that instance (`pinServerId`). A mode group neither source knows
  (bring-up) can't be attributed; the pick then falls back to the historical
  global behavior. The in-place mode switch hard-pins to the key's OWN backend and
  falls back to a re-issue when the target mode has no mode group there. A group seen
  on ANOTHER panel never counts as this one's: before that, a pool listing an
  inactive panel's group (no stats row) let "Switch server" offer a move whose PATCH
  named that group on the key's own panel, which refused it (foreign key, `A039`)
  on every press. **Admin →
  Remnawave** shows a read-only per-placement node-load backend
  (`GET /api/v1/admin/remnawave/node-stats`, scope `admin:servers:read`).
- **Locations (member-facing):** a backend-server row may carry a `location` code
  - display label ("MCI" / "Kansas City, MO"; Admin → Servers or the by-slug
    upsert). One backend manages one location's nodes by convention. Active located
    Remnawave instances are projected publicly as `publicConfig.locations`
    (code/label/online/load-band only); a member may pick one when creating/regenerating a
    key (persisted as `users.preferredLocation`; 'auto' = least-loaded anywhere).
    The filter is **fail-soft**: a stale/offline location never blocks issuance.
    A location whose group for the mode no node serves is skipped the same way
    (`knownEmptyGroups`: a healthcheck read under 30 minutes old listed the
    group's nodes and found none, timed by `remnawaveNodeStats.nodeCountReadAt`,
    which a failed read does not move; no row, an unread count or an older zero
    is not proof). That covers a location set up to offer a mode before any of its
    nodes carries it: "Switch location" there answers `location.unavailable`,
    and a key pinned to that backend (an in-place mode switch, an Automatic
    key's other modes) is never moved into the empty group. An Automatic key
    asked to a location takes its main group from the first of its modes that
    can serve it there, before any mode falls back to another location. FCP's own checks
    (`includeInactive`) still may use it. Just after a backend is turned on,
    before its first healthcheck, its groups have no row and are not skipped.
- **Tier-gated locations** (`convex/lib/locationAccess.ts`): a backend-server row may
  list the tiers allowed a key there (`allowedTierIds`, Admin → Servers → Backends,
  "Who can use this location"; absent or empty = every tier; the by-slug upsert never
  touches it). Unlike the location pick this filter is **hard**: `resolvePlacementTarget`
  (`tierId`), `backendServers.pickCandidatesForIssue` and a pinned `issueUser` all drop
  an instance the member's tier is not on, so a members-only location never takes a
  free key, and with no instance left for the tier nothing is issued
  (`backend.unavailable`). The public catalog still lists such a location, with the
  tier slugs it is open to (`publicConfig.locations[].tiers`, null = everyone), so the
  home page, the picker and "Switch location" show it as **Members only** instead of
  hiding it. A tier says whether its members may move their key between locations
  (`tiers.canSwitchLocation`; absent = paid tiers yes, the default-free tier no;
  account view `user.tier.canSwitchLocation`). Such a tier picks its first key's
  location freely (among its own locations) and keeps it: the regenerate route
  refuses a location change once a key exists (`location.switch_requires_membership`, 403) and a members-only pick (`location.members_only`, 403), both judged by
  `account.locationChoiceCheck` before any rate-limit unit is spent.
- **Member "Switch location":** `POST /api/v1/account/switch-location`
  `{location, confirm:true}` (`account.switchLocation`, policy
  `account.switch-location`, response sealed when sealing is on) re-issues the key at
  that location carrying the sub token (the link does not change), and saves the
  location as the member's pick only once the key is there. Refusals mint nothing:
  `location.switch_requires_membership`, `location.members_only`, `location.same`,
  `location.unavailable` (the soft narrowing would have landed elsewhere). Audited
  `subscription.switch_location`.
- **Keys left where their tier may not go:** `lifecycle.pushTierToBackend` (every tier
  change: a lapsed membership's downgrade, an admin grant) asks
  `account.relocationNeeded` and, when the key's instance no longer takes the tier,
  schedules `account.relocateForTier`: under the member's issuance lock it re-issues
  the key at the member's pick (cleared to Automatic when the tier cannot use it),
  keeping the link (audit `subscription.relocate_for_tier`). A held lock or a location
  with no room retries 5 times, 5 minutes apart, then audits
  `subscription.relocate_failed` and leaves the key. Narrowing an instance's tiers in
  the CMS (dropping a tier, or limiting an open instance) schedules
  `account.relocateServerKeys`, which pages the instance's active keys
  (`by_backend_server_state`, 100 a page) and schedules `relocateForTier` for each
  member left there, 2 seconds apart. A tier an instance lists cannot be deleted
  (`tier.in_use`): dropping the id could open the instance to everyone.
- **Member node status:** `GET /api/v1/account/node-status` reports the online
  bit of the mode group behind the member's key (refreshed on demand, at most once per
  instance per minute via a serializable stampede guard; instance-health fallback
  for Outline/legacy keys), plus the key's location and the location's coarse
  **load band**. The SPA polls it (~30s) for the hero badge; the Access Pass
  shows the node label + band and deep-links to the public `/status#loc-<code>`.
- **Member "Switch server":** `POST /api/v1/account/switch-server`
  (`account.switchServer`) moves a key without changing its mode, trying in order:
  another mode group on the key's own backend (an in-place PATCH), another node of the
  key's current group (rotating the node pin; needs fresh stats showing more than one
  node AND a node on record, which only an app's fetch sets and every move clears), then
  another mode group anywhere (a re-issue carrying the sub token). It never changes the
  key's **location**: the re-issue narrows to the location code of the key's server and
  counts only a target there (`sameLocationProven`; an instance with no location set
  keeps the old any-server behavior). "Switch location" is the other button. With none it refuses
  `server.no_alternative` and changes nothing: a mode whose pool is one group with one
  node can never switch. The account view projects `subscription.canSwitchServer`
  from the same conditions (`convex/lib/switchServer.ts`, read-only), and the SPA shows
  the button only when it is true. A refusal hands back the rate-limit units the
  request charged (`account.switch-server` and the shared `account.reissue` /
  `account.reissue.day`), so it never spends the member's allowance for regenerate or
  switch-mode.
- **Public status page:** the same healthcheck signals feed `GET /api/v1/status`
  (the `/status` page) — per-location online + coarse load bands
  (`convex/lib/loadBands.ts`: the CPU load of the location's online nodes, their
  5-minute load averages over their cores as `/api/nodes` reports them
  (`system.stats.loadAvg`, `system.info.cpus`, cached per node in
  `backendNodeInventory`): Busy from 70%, Crowded from 90%, no band when no node
  reports it), plus operator-published
  incidents and the censorship-availability matrix (Admin → Status). Bands only,
  never raw counts — see `docs/privacy.md`.
- **Whether apps get their configuration (the status page's `configFetch`):**
  the healthcheck says the fleet is up; it does not see a config route that
  fails. So `GET /api/v1/sub/<token>` and `GET /api/v1/subscription/content`
  count what they answer (`convex/lib/configFetchHealth.ts`): a 5xx is a
  failure (the panel could not be reached with no cached body, a delivery
  refusal under edge-required delivery, a crash inside the route), except a
  refusal no fix on our side changes (`no_entries`, `app_notice`); a 2xx or 304
  is a success; a 4xx (unknown token, throttle, device limit) is not counted.
  Every failure is written, one success in eight (with weight eight), each as a
  scheduled write the answer never waits on, onto one of 16 bucket rows picked
  at random (`configFetchBuckets`: five-minute buckets, per backend server,
  swept after two hours by `config-fetch-sweep`), so concurrent polls rarely
  touch the same row. The window (15 minutes by default) is graded by failed
  share: Degraded from 10%, Outage from 50%, judged only from 20 requests, per
  location (a server's requests count for its location) and overall. All four
  are set in Admin → Status, which shows the counts; the public page shows the
  state alone (too few requests to judge reads as nothing to report), and the
  `/status` page reads Outage as a major outage, Degraded as partial. The state
  clears by itself once the window is clean: it opens no incident (incidents
  stay a person's words). A config request FCP never sees (FCP itself down, a
  proxy in front refusing, an S3 mirror) cannot be counted; the `/status` page
  then says it cannot reach the service, since its own API call fails too.

- **A key in two groups (a backup mode):** a mode may name a **backup mode**
  (`connectionModes.fallbackModeSlug`, Admin → Connection modes; same family, offering
  every backend the mode does, never itself, no backup of its own, never deleted while
  used). **No built-in mode has one: one transport per mode.** The built-in
  `privacy-hysteria` shipped with backup `privacy-reality` until
  `BUILT_IN_MODES_VERSION` 5, when the seed took it off once (a backup an admin sets
  again stays) and `connectionModes.dropBackupGroups` moved its keys out of the REALITY
  group (database first, only for a key still as listed, then the backend, then the
  delivery the old set shaped; a refused backend update is retried with backoff). A key of a mode with a backup is
  placed in its own group AND the backup mode's group **on the same backend**, so its
  subscription carries the backup's entry beside its own. The pair is
  `subscriptions.backendPlacement` + `subscriptions.backendExtraPlacements`, always
  written and sent together (`lib/placementSet.ts`): Remnawave **replaces** a key's
  groups with what an update names, so every writer sends
  `placementSet: {primary, extras}` (`UpdateUserPatch`; there is no lone `placement`
  any more): issuance (`resolveIssueTarget` resolves the backup's group pinned to the
  same backend, and refuses `mode.fallback_unbound` when it is not bound there, so a
  key never issues without it), the tier push (re-sends the stored pair; a legacy
  row has no extras), regenerate, switch-mode in place (into the mode: both groups;
  away from it: the target's own) and switch-server, and every restore after a
  failed PATCH. Such a mode is **available** only where its backup is too. A mode
  served beside a node's own (a Hysteria mode, with or without a backup) is available
  only while a node serves it (`nodeExtraModes.ts`, `serving`); the pinner keeps its
  keys on those nodes (`freedomDelivery.pinRules`, `lib/extraModeNodes.ts`). While none
  serves it right now a key with a backup pins among its backup mode's nodes, and a
  Hysteria key, which has none, is not narrowed and its account page says the UDP
  connection is unavailable (`udpUnavailable`). Under the freedom edge rule too, each tier is narrowed to the
  edge-covered nodes. "Switch server" rotates the pin only when the tier has another
  node, not merely the group. A key with no mode chosen takes the default mode's
  backup, and a pick on a backend without the backup's group retries the backends
  that have one.

- **A bundle mode ("Automatic", docs/auto-mode-design.md):** a Freedom mode may list
  other Freedom modes (`connectionModes.bundleModeSlugs`, Admin → Connection modes →
  "Combines modes"). It has no pool of its own (a placement patch for it is skipped and the
  pools page leaves it out), and it is never set up on a backend (`servers.mode_bundle`).
  The rules (`bundleProblem`, lib/connectionModes.ts): at least two members, all Freedom,
  none a bundle, none with a backup mode, none Hysteria, not all XHTTP, each offering
  every backend the bundle does; the bundle itself is URL-delivered with no backup. Every
  write that could break a bundle is checked against it, and deleting a member drops it
  from the bundle unless the bundle would then break. A bundle is available where at
  least two of its members are (`BUNDLE_DELIVERY_READY`, on). A key of it issues through
  `lib/bundleIssue.ts`: the main group is the first available member mode in the member's
  country order (`delivery.country.modes`, read by `countryExits.modeOrderForIssue` at
  issuance, at an in-place switch and at "Switch server"), picked by node load and
  location as usual; every other available member mode adds its group on THAT backend
  server, and one with no group there is left out. A member mode the operator leaves out
  in the member's country (`delivery.auto.leaveOut`, Admin → Connection modes → Country
  preferences → "Automatic leaves out") gets no group, unless that would leave none. A mode
  that becomes available after a key was issued reaches it only through Admin →
  Connection modes → "Add new methods to keys" (`bundleKeys.ts`: every key of the bundle,
  a page at a time, spaced out, under the member's issuance lock, gains a group of each
  member mode it lacks on its own backend server, in place; nothing it has is taken, and
  a PATCH that fails restores the set; audited `admin.connection_mode.bundle_refresh`). The pair goes out as the usual `placementSet`, so every writer above keeps it. A
  bundle key is never read as a key with a backup mode (`extraModeTiersOf` is null for a
  mode with no `fallbackModeSlug`). With delivery not ready (the switch off) a bundle key
  gets its main group alone. "Switch server" moves every mode: besides `excludeNode`, the
  other modes' pinned nodes go to `subscriptions.excludeBundleNodes`, kept out of those
  modes' next pick (`pinRules` `bundle.exclude`). The account view names the bundle key's
  modes no node serves right now (`subscription.bundleUnavailable`,
  lib/bundleDelivery.ts `bundleUnavailableOf`: no live node out of maintenance serves it),
  and the page says the app uses the others meanwhile.

  Suggestion (lib/modeSuggestion.ts): in a censored country an available bundle is
  suggested, judged by the best cell among its members (`withBundleCells`, also shown in
  the status page's matrix column for it), first at an equal cell; the operator's list
  for the country still wins. The picker shows what it includes and, for apps that show a
  plain list, "If one stops working, pick another in your app."

  Delivery of a bundle key (docs/auto-mode-design.md): `freedomDelivery.pinRules` names
  its modes (`lib/bundleDelivery.ts` `bundleModesOf`: the groups' modes, main first) and
  the modes each enrolled node serves (`nodeModesOf`, its own and its serving extra
  modes). The pinner cuts the panel body into one slice per mode (`pinBundleSlices`:
  rendezvous per mode, the main mode on the key itself so its pick is a plain key's,
  among that mode's nodes under the usual gate and edge rules; a node already picked is
  not taken again). `deliverBody` judges and renders each slice at its own node
  (`placeBody`); a slice that cannot be served leaves the body quietly, and only when
  none can is the body refused and counted. The slices merge in mode order
  (`lib/bundleMerge.ts`), a repeated name tagged by its mode: link lists one after the
  other; Mihomo / Clash with each mode's own auto group kept as `⚡ <mode>` and a top
  `fallback` over them (the first mode while it answers), `lazy`; sing-box with each
  mode's `urltest` and a top `urltest` over every entry, flat. The first slice's
  document is the frame (rules, DNS, selectors), its selectors folded to list the top
  group, each mode's group and every entry. The merged body is checked once more against
  every slice's origin and node addresses, a refused slice's included. The other modes'
  pins are `subscriptions.bundlePins` (cleared with the pin, renamed with the node), the
  key is counted on every pinned node (lib/nodeKeyCounts.ts `nodeKeyBuckets`), and every
  served slice's edges are noted as exposed. A whole body is cached under every part's
  token in order (`bundleCacheToken`; the route's context builds it from `bundlePins`); a
  body short of a mode is not (`uncached`). Mirrors carry every slice in every format,
  each format merged the same way, and the barrier token covers every slice's node.
  Known limit: drain holds and the operator-front key counts page keys by `pinnedNode`,
  so a bundle key's other modes do not hold a draining edge on those nodes (its app still
  has the other modes while it refreshes). The built-in `freedom-auto` ships disabled
  (built-ins version 4); a deployment missing one of its members gets it without that
  member, or not at all when the rest would not make a bundle.

Operator sizing: one mode group per node, add them all to the mode's pool, and FCP fills
the emptiest node at issuance. `maxKeys` on an instance is the generic hard cap for
the multi-backend / Outline case.

## Traffic quota across re-issues

A regenerate, a backend, mode or server switch that re-issues, and a country-exit move all mint
a new provider identity with a fresh traffic counter. On a tier with a traffic cap, each key
carries what earlier keys spent in the same traffic period (`convex/lib/quotaCarry.ts`):

- **Spent this period** = the old key's live usage plus the bytes that key itself still carried
  in, so a chain of re-issues never forgets an earlier key. The new row stores the total as
  `subscriptions.periodCarryBytes`, with `periodCarryUntil` = the start of the next period in
  UTC (calendar month for `MONTH`, Monday for `WEEK`, midnight for `DAY`, never for
  `NO_RESET`).
- **Every limit writer subtracts a live carry** through `keyTrafficLimit`: issuance, the tier
  push (`lifecycle.activeSubAndTier`), the donation re-cap (a carrying key leaves the bulk call
  and gets its own limit) and the grace settlement. None of them hands the spent bytes back
  mid-period.
- **The grace.** The superseded key keeps routing for 24 hours (its fronted URL and mirrors are
  retired at once, `convex/lib/keyServing.ts`). Its tombstone records the usage
  already counted (`graceBaseUsedBytes`), and the tombstone sweep charges anything spent after
  that to the member's current key before deleting the old one (`lifecycle.settleGraceUsage`).
  The spend is recorded before the provider update, so a retried sweep never charges it twice;
  a failed update schedules a tier push, which sends the same reduced limit with its own retry.
  A counter below the base means the provider reset it during the grace, and everything on it
  is charged as new-period spend.
- **A new period.** The hourly `quota-carry-expire` cron restores the full tier limit on keys
  whose `periodCarryUntil` has passed and drops the carry (index `by_period_carry_until`). It
  pages past failed restores (retried hourly); after a week it drops the carry and schedules a
  tier push, whose bounded retry sends the full limit and audits if it gives up. The
  provider resets its own counter on its own schedule, so the two can be apart by the panel's
  timezone offset. An admin traffic reset drops the carry too.
- **Best-effort.** A failed usage read issues at the full tier limit and a failed settlement
  leaves the member the bytes: a member replacing a key on a failing server must still get one.
  A fully spent quota carries as 1 byte, never 0 (0 means unlimited to Remnawave).

## Revoking a key with an open Hysteria connection

FCP disables a key for a lapsed membership and an admin disable, and deletes one at the
end of a regenerate, a switch and an idle free account's reclaim. For REALITY, XHTTP and
WebSocket that is enough: they authenticate every connection, so only one that is
already open lasts, until either side closes it (below). **Hysteria 2 is different.** It
authenticates once per QUIC connection, which carries everything the app opens later, and
the node core only removes the password from its table when the key is disabled or
deleted. A connection the member's app opened before the
revocation keeps carrying traffic until the node's core restarts. Measured on a real
node (`remnawave.hysteria.node-integration.test.ts`):

| What                                                       | Result                                                                                                                            |
| ---------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| Open connection after a disable                            | still served (watched for minutes)                                                                                                |
| Open connection after a delete                             | still served: the same as a disable                                                                                               |
| A new connection after either                              | refused at once                                                                                                                   |
| An app with keepalive, quiet for a minute                  | still served (apps keep the connection alive)                                                                                     |
| An app without keepalive, quiet past the idle timeout      | refused on its next request                                                                                                       |
| Bytes counted to a disabled key from its open connection   | yes                                                                                                                               |
| The backend's drop-connections action (by user or address) | no effect (it kills TCP sockets only)                                                                                             |
| A restart of the node's core                               | cuts it within seconds; a REALITY member loses about 1 s, a Hysteria member up to about 30 s (the app waits for its idle timeout) |

The idle timeout (`finalmask.quicParams.maxIdleTimeout`, 4 to 120 s, default 30) is not a
lever: an app's keepalive resets it. There is no maximum connection lifetime.
Device limits are unaffected either way: they apply when the app fetches its
subscription, never to an open connection.

**The revocation watch** (`convex/revocationWatches.ts`, rule in
`lib/revocationWatch.ts`, cron `revocation-watch` every 5 minutes) closes the gap
until the node core closes a removed user's connections itself
(`REVOKE_REACHES_OPEN_SESSIONS` in `lib/backends/capabilities.ts`). It is **off by
default** (Admin → Settings → Revoked Hysteria keys):

- A disabled key is still metered, so it is the evidence. A Hysteria-placed key FCP
  disables (the grace sweep, an admin disable) is watched. After a 3-minute settle time
  (the backend collects node stats late) its counted bytes are the baseline. Growth of
  `revocation.leakBytes` (256 KiB) or more past it means an open connection is serving
  the key. The watch then asks for a **cut**: a forced restart of each node behind the
  key's groups (`placementNodes`), sent through the operations ledger as a node restart
  (`actorRun: cron:revocation-watch`), so it never runs into an operator's own op on
  that node.
- Many leaks on one node make one restart, and a node is restarted at most once per
  `revocation.cutMinIntervalMinutes` (30). After a cut the key's watch starts over. A
  key still moving bytes after 2 cuts is reported (`revocation.stuck`) and not cut
  again. A watch ends when the key is gone, enabled again, or after
  `revocation.watchDays` (14).
- **An admin disable** also cuts at once, past the interval, when the key was online in
  the last 15 minutes (`revocation.adminDisableCutsNow`, on).
- **A delete waits.** A deleted key is not metered any more, so the tombstone sweep turns
  a Hysteria key off first (`subscriptions.revokeDrainUntil`) and deletes it
  `revocation.drainMinutes` (60) later, while the watch reads it. An idle free account's
  reclaim deletes at once: its key was idle.
- **Which keys:** a subscription remembers every Hysteria group it was ever placed in
  (`subscriptions.hysteriaGroups`, set at issuance and on every in-place switch, never
  cleared), so a key is watched by what it was issued into even after an operator changes
  the mode's pool or the member switches away in place. A cut restarts only the nodes
  behind those groups. A key revoked again starts a new window, baseline and cut count.
- **Before every restart** each key waiting on the node is read again (all of them, page by
  page): one the backend no longer knows or that is enabled again stops waiting, and a node
  nobody still waits on is not restarted. An admin cut counts as one of the key's cuts and
  is retried like any other. Removing a backend server purges its watches and cuts.
- **Left open:** a connection that stays idle (keepalive only) through the whole drain and
  carries traffic only after the delete is not seen. The fix for that is in the node
  core: close a removed user's connections, which a later core release may do.

Audit: `revocation.leak_seen`, `revocation.node_cut`, `revocation.node_cut_failed`,
`revocation.stuck` (counts and reasons only).

### A node without `NET_ADMIN`

The node role gives the node container no `NET_ADMIN`, because the node software's list of
online addresses depends on it (docs/privacy.md §5). What that means, measured on a real
node (`remnawave.no-log.node-integration.test.ts`):

- The list is off (`statsUserOnline: false` in the config the node runs).
- The backend still counts online users: it counts keys that moved traffic.
- A disabled key is refused on a new connection. A REALITY connection it had open stays
  open until either side closes it. The node software can close a removed key's
  connections only by looking up its addresses in that list, and then closes every
  connection from those addresses, other members' included.
- The backend's firewall plugins (address and port filters, torrent blocker) are not
  available on the node. FCP uses none of them.

## HWID / device limits

Remnawave enforces per-user device limits by **device fingerprint (HWID)**, and
it takes **two** conditions to actually enforce:

1. **Backend:** `HWID_DEVICE_LIMIT_ENABLED=true` on the Remnawave backend (set in the
   backend's own env / the Ansible role — **FCP can neither read nor set it**).
2. **Per-user:** a non-null `hwidDeviceLimit` on the user, which FCP sends only
   when _both_ the tier opts in (`hwidEnabled`) _and_ the deployment-level toggle
   `devices.enforcementEnabled` is on (Admin → Settings → Device limits).

When enforced, a subscription fetched **without** a valid `x-hwid` header is
rejected by the backend with **404**; a fetch **with** `x-hwid` registers/refreshes
that device and counts it against the limit.

**The FCP front forwards HWID headers — only while enforcement is on.** Members
fetch their config from `GET /api/v1/sub/<token>` (the FCP origin), and FCP
fetches the backend server-side. It forwards the client's `x-hwid` /
`x-device-os` / `x-ver-os` / `x-device-model`, and **bypasses the UA cache when
`x-hwid` is present** (each device must reach the backend to register + be
counted). A backend 404 is passed through as 404 (authoritative — not a 502, and
never a stale body). Without this forwarding, enforcement _and_ device
registration would be dead through the front (the device list would always be
empty) — this was a latent gap. **Gate:** forwarding happens only when
`devices.enforcementEnabled` is on — with the toggle off FCP never sends a
backend-side `hwidDeviceLimit`, so forwarding would only register arbitrary
devices with zero enforcement benefit (the headers are then dropped and the
normal UA-cache path applies). The route is also per-token rate-limited
(`subscription.fetch.token`, default 60/min) against UA-rotating cache-bypass
amplification and device-slot stuffing with a leaked/shared token. Its per-IP
limit (`subscription.fetch`, 120/min) is flood protection only, so it lets the
request through when its counter cannot be updated (several fetches from one IP
racing for the same row until Convex gives up retrying); before, that answered
500 (`convex/lib/throttleFailOpen.ts`).

**Not every app sends HWID.** Only apps that implement Remnawave device
identification (today **Karing** and **Throne**; tracked per-app as
`clients.hwid`) honor the limit. On a device-limited plan the connect UI splits
apps into "works with your device limit" vs "not recommended", and shows the HWID
hint — **only** when `devices.enforcementEnabled` is on and the member's tier is
device-limited. With the toggle off (the unlimited-by-default posture) the device
UI is neutralized entirely.

**Privacy-mode members** (a connection mode whose `deliveryStyle` is `rawConfig`)
import a static raw config (not a polling URL), so they never send an HWID and
can't honor a device limit — device limits are an `url`-delivery / fronted concept.

The device list + member self-service **revoke** (`POST /api/v1/account/devices/revoke`)
are Remnawave-only; Outline has no device concept and returns a typed 409.

## Speed limits

Each tier carries a per-user speed cap, `tiers.speedLimitMbps` (Mbps; 0 = unlimited),
edited on **Admin → Tiers** next to the monthly traffic. The deploy seed
(`seed.seedTierSpeedLimits`, run by `seedCutover`) fills tiers that never had a value
once: default-free tiers get **100**, every other tier (the `member` tier included) **0**.
A stored value is never overwritten, so an operator's edit, including a 0 on a free
tier, survives every later deploy. `resolveSpeedLimitMbps(tier)` in
`lib/backends/types.ts` turns it into `number | null` (null = unlimited).

**Reserved for a future feature: it does nothing today.** No backend can apply it, so it is stored and shown in Admin only (labelled as reserved there). The capability
flag `speedLimit` is `false` on both backends and nothing is sent at issuance, on the tier
push (`lifecycle.pushTierToBackend`) or in `lifecycle.activeSubAndTier`. Members are not
shown the cap. What was checked (2026-11):

- **Remnawave panel:** the create/update user bodies have no speed or bandwidth field in
  the 2.x contract (2.8.1) or the 3.x contract (3.4.20, which only adds
  `trafficLimitStrategy`). The 3.x **node plugins** (torrent blocker, ingress/egress
  filters, connection drop, pre/post-start, IP block executor) filter and drop; none
  shapes traffic.
- **Xray core (26.10.31):** policy levels carry timeouts, buffer size and stats switches,
  no rate. The only rate knobs are REALITY `limitFallbackUpload` / `limitFallbackDownload`,
  which cap traffic that fails REALITY auth, not users. The panel writes each client's
  `email` as its numeric user id and never sets a `level`, so a node cannot tell one
  tier's users from another's without a per-user list in the config profile, and every
  profile change reloads the core on every node.
- **Outline:** data limits only, no speed limit.

For now the cap is a setting only (owner's call, 2026-11). Enforcing it would need node-side
work; these are possible future work, not planned: the nodes already run
`fq` as root qdisc (the Ansible role's BBR setup), and `fq maxrate` caps each socket's
send rate, which is a per-connection (not per-user) cap that would apply to every user
on the node. A per-tier cap built on it means placing capped tiers on their own nodes.
Shaping per source address on the node (an nftables meter, or tc HTB/cake keyed by source
IP) comes closer to per-user, but only on direct nodes: behind a CDN or an L4 edge the
source is the front's address, and it still cannot tell one tier from another.
When a backend gains a way to apply the cap, flip `speedLimit` in its capability row
together with the provider change that sends `resolveSpeedLimitMbps`, and show the cap to
members only where the flag is true.

## Subscription formats (Clash, sing-box, base64)

Remnawave emits the subscription in **different formats chosen by the requesting
client's `User-Agent`** (raw v2ray/base64, sing-box JSON, Clash / Clash.Meta YAML).
FCP's fronted URL is **format-agnostic and transparent**: `GET /api/v1/sub/<token>`
forwards the caller's `User-Agent` upstream (`http.ts` →
`backends.fetchSubscriptionContent` → `remnawave.ts`), sends no `Accept` / format
override, passes Remnawave's `Content-Type` + body straight back, and caches
per-exact-UA. So a **Clash-family client** (Clash Verge Rev, FlClash, Clash Party,
Clash Meta for Android) that imports the fronted URL receives Clash YAML **iff the Remnawave
backend is configured to emit Clash output for that UA** — a **backend** concern
(which format it picks per UA), _not_ a change to the fronted route. If Clash clients
get base64 instead of YAML, fix that on the backend; the FCP front already does the
right thing. The template bodies themselves (what a sing-box or Clash body carries
beside the entries) are FCP's: setup installs them and the bootstrap sweep keeps every
set-up backend on what FCP ships, looking at the live ones hourly (`convex/lib/backend/subscriptionTemplates/`,
`docs/servers.md` § "Templates after setup", `docs/privacy.md` §5c).

**The ONE exception to exact-UA forwarding** (`normalizeSubscriptionUserAgent`,
`convex/lib/backends/remnawave.ts`): a UA that starts with `SFL/`, `SFW/`, the
official desktop shells' `SFL (sing-box ...` / `SFW (sing-box ...` form (the app
name is SFL on Linux and SFW elsewhere, per sing-box-for-desktop's
`src/main/userAgent.ts`), or `sing-box` is rewritten to a canonical
`SFA/<ver> (sing-box <ver>)` before the backend fetch,
carrying the client's core version through. The backend keys its sing-box output
on the app prefix and (probed live 2026-08-30) recognizes `SFA/SFI/SFM/SFT` but
not the newer SFL client or the bare CLI — those fell through to the base64
default, which sing-box rejects on import (`decode config: invalid character
'd'`). Only those UA shapes (the official SFL/SFW shells and the bare CLI) are
rewritten; recognized prefixes and sing-box-cored apps with their own backend
templates (Karing, Happ) pass through verbatim. `lib/edges/clientFamilies.ts`
(the edge-render family classifier) carries the same shell prefix list — change
both together. The fronted route's cache stays keyed by the **original** UA, so the
rewrite never changes which cache bucket a client hits. If a future backend
version learns the SFL prefix and serves it something SFL-specific, this
normalization masks that — remove it then.

Constraints to know:

- **Clash-family clients are `url`-delivery only.** In a `rawConfig` connection
  mode (privacy) the URL is hidden, the import deep-links are suppressed, and the
  raw-config copy path (`/api/v1/subscription/content`) sends no UA → it always
  returns the base64 default, never Clash. Recommend Clash apps for `url` modes (`freedom-ws`).
- **S3 mirrors hold one object per format** (`docs/mirrors.md` "Formats"). S3 does
  no UA negotiation, so the mirror jobs (`convex/storage.ts`) fetch each format with
  a fixed User-Agent (none for the base64 default, a current Mihomo for Clash YAML,
  the canonical sing-box app for its JSON; `convex/lib/mirrorFormats.ts`) and write
  them beside each other: the plain path, `.yaml` and `.json`. The member page hands
  each app the one in its format (the catalog's `format`, from the app's name by the
  rules a User-Agent goes by). A legacy Clash core pointed at the `.yaml` gets a
  Mihomo body it cannot read (the main link would have answered it the app notice).
- **The per-sub UA cache holds a few buckets** (keyed by exact UA), so a Clash UA
  gets its own bucket and never collapses into another client's format.

The recommended-client catalog marks the Clash-family additions (FlClash, Mihomo
Party) `schemeId: null` (manual paste of the subscription URL) rather than shipping
an unverified one-tap import scheme.

## Host management and node inventory (edges)

Two optional provider capabilities back `docs/edges.md`: `hostManagement`
(`listHosts` / `updateHost` / `createHost` / `deleteHost`: list the backend's client-facing
connection entries, repoint ONE of them by uuid, create one for an origin listener, delete
one by uuid) and `nodeInventory` (`getNodeInventory`: per-node online + users-online, cached
in `backendNodeInventory` by the healthcheck cron). Remnawave implements all of them
(`GET /api/hosts`, `PATCH /api/hosts { uuid, address, port, sni?, host? }`,
`POST /api/hosts { inbound, remark, address, port, sni?, host?, isDisabled }`,
`DELETE /api/hosts/{uuid}` (404 = success), `GET /api/nodes`); a backend without them throws
`backend.hosts_unsupported` from the dispatch (`convex/backends.ts`). The origin layer writes
ONE Host per origin LISTENER (remark `<node>-relay-<listenerKey>`) and only when the origin's
`hostMode` is `fcp`; every create and delete goes through the persisted Host state machine
(`convex/hostOps.ts`: intent persisted before the call, discovery by remark AND transport AND
address:port after an uncertain outcome, deletes confirmed only by read-back), and FCP never
touches a Host's transport, path or fingerprint.

Two further optional capabilities serve the guided (autopilot) setup: `hostDisable`
(`setHostDisabled(uuid, disabled)`: flip ONE Host's disabled bit and nothing else, so FCP can
hide a node's old direct Hosts while its edges serve members and restore them later; Remnawave
`PATCH /api/hosts { uuid, isDisabled }`, dispatch `backends.setHostDisabled`, refused with
`backend.hosts_unsupported` elsewhere) and `inboundDiscovery` (`listNodeInbounds(nodeUuid)`:
the transports a node serves as the allowlisted `PanelInbound` projection in
`convex/lib/backends/types.ts`; Remnawave joins `GET /api/nodes` with
`GET /api/config-profiles/{uuid}` by tag, see the contract table; dispatch
`backends.listNodeInbounds`, refused with `backend.inbounds_unsupported`). `hostDisable`
implies `hostManagement` (pinned by `capabilities.test.ts`). The pure mapper from
`PanelInbound[]` to listener candidates lives in `convex/lib/edges/inboundMapping.ts`
(`docs/edges.md` § "Listener catalogue", "Discovery"). Neither op has a dev mock branch: the
Host ops have none either (the fake edge provider stops at the provider layer).

`updateHost` takes `{ uuid, address, port, sni?, host? }`. `address` and `port`
always move. `sni` and `host` are three-valued: **absent** leaves the field alone
(the field is omitted from the PATCH body), a **string** sets it, and **null**
CLEARS it. A clear is sent as `''`, never `null`: the backend's update DTO
validates these as optional strings, so a null would 400 and reject the whole
PATCH, losing the address move with it. `''` and `null` read back alike
(`listHosts` normalises both to `null`), so a cleared field compares equal
whichever the backend returns. An edge layer change (an L4 IP front to an L7
hostname front or back) rewrites the whole `{address, port, sni, host}` tuple, so
no stale name from the previous layer is left behind.

### Backends as origin targets

An origin's target may be a **backend node** (needs `nodePinning`; Hosts FCP-managed when
`hostManagement` is present), a whole **backend server** (an Outline instance: FCP renders its
single access key by address rewrite, there is no Host, delivery is a dynamic
`ssconf://<fcp>/api/v1/sub/<token>` key and TCP-only because no edge provider forwards UDP), or
a **manual** address. `accessKeyDelivery` selects single-key rendering (one entry, no backup, no
auto group). See `docs/edges.md` § "Origins and Host modes".

## VLESS Encryption

**Why.** VLESS has no encryption of its own. A REALITY transport is end to end between the
member's app and the node, but a WebSocket transport behind a CDN is not: the CDN ends the
member's TLS and opens a second one to the node, so in between it holds the VLESS stream in the
clear: the member's id, the destination of every connection and any payload that is not itself
encrypted. VLESS Encryption is Xray's answer: a second handshake **inside** the VLESS stream,
between the app and the node's Xray, so whatever carries the stream sees ciphertext only. It
changes nothing about what a carrier sees outside the stream (the member's address, timing and
volume).

**What it is** (`convex/lib/backend/vlessEncryption.ts`). One method exists,
`mlkem768x25519plus`: every session's key exchange is the hybrid of X25519 and ML-KEM-768. The
key held in the configuration is what the member's app verifies the **node** by, so a carrier
cannot sit in the middle. Two kinds exist; FCP makes the first and reads both:

| Key        | Server holds          | Client holds         | The node stays verified against a quantum computer |
| ---------- | --------------------- | -------------------- | -------------------------------------------------- |
| ML-KEM-768 | a 64-byte seed        | a 1184-byte key      | yes                                                |
| X25519     | a 32-byte private key | a 32-byte public key | no (the session keys are hybrid either way)        |

It is set with two strings, dot-separated:

```
server (an inbound's settings.decryption)
  mlkem768x25519plus.<native|xorpub|random>.<ticket, e.g. 600s>[.<padding>...].<key>[.<key>...]
client (every entry's encryption)
  mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>[.<padding>...].<key>[.<key>...]
```

FCP writes `native` (the handshake as it is: the carrier already hides it from the network) with
10-minute tickets (`600s`): a client resumes within that time (`0rtt`) and pays the full
handshake otherwise. `0s` on the server turns tickets off and makes every client `1rtt`.

**Measured facts the design rests on.**

- **Xray 26.7.28** (the node image's version when this was built; it runs v26.11.9 now) has it (`xray vlessenc` prints a pair). The
  unit test derives exactly the client strings that command printed, for both key kinds.
- **An encrypted inbound refuses plain clients.** Xray's VLESS inbound runs the handshake on
  every connection once `decryption` is set (`proxy/vless/inbound/inbound.go`). A transport is
  encrypted or plain, never both, and `fallbacks` cannot be combined with it. So an existing
  transport is **never switched**: that would cut off every member holding its plain entry until
  their app fetched a new one, and an app that never refreshes for good. An encrypted transport
  is added **beside** the plain one (`addInboundFromTemplate` with `encrypted`), and the plain
  one keeps serving what members already hold.
- **The backend derives the client string itself** from the stored server string and writes it
  into the bodies it renders: link lists (`encryption=`), Clash (`encryption:`, Mihomo 1.19.13 or
  newer) and Xray JSON. A **sing-box** body leaves the encrypted entry out: sing-box has no VLESS
  Encryption. That is a **Remnawave 3.x** behavior: a 2.x backend still puts the encrypted entry in
  the sing-box body, as a plain VLESS outbound the encrypted inbound refuses, so serve an encrypted
  twin only from a 3.x panel (the nightly 2.x contract job pins both). `clientEncryption` is the same derivation, and the management integration test
  proves the two agree against a live backend: FCP adds the transport through its own guarded
  edit, and the entries the backend then renders carry exactly FCP's string.
- The ML-KEM-768 client key makes an entry about 1.6 kB longer.

**The server string is a secret**, handled like a REALITY private key: made inside the attempt
that writes it (`backendWrites.ts` `freshMaterial`), held in memory and the provider call only,
never stored, logged or returned. In the digests (`convex/lib/backend/digest.ts`,
[servers.md](servers.md) § "Nothing secret is read into FCP's database") it is redacted from the
shape hash, covered by the change token, and reduced on the observed transport to what is public:
the client string, how the handshake looks, what the node is verified by, and a keyed digest.

**FCP's own sessions speak it.** FCP opens VLESS sessions of its own in two places, and both
follow the transport:

- The **front qualification** of an L7 edge ([edges.md](edges.md) § "L7 edges") runs the
  session's handshake itself (`convex/lib/edges/frontCheck/vlessEncryption.ts`): one key (either
  kind), `native` or `xorpub`, a full handshake every time. It was written from Xray-core's own
  implementation and is proved against the pinned Xray (v26.11.9, the node image's) in the front-check integration
  test, over WebSocket, gRPC and XHTTP: real Xray completes the handshake and proxies, refuses
  another node's key, and gives a plain client nothing (and a plain transport gives an encrypted
  client nothing).
- A **test link** built from a transport's live parameters carries its client string as
  `encryption` (`readInboundForTest`); a link built from the test account's own body already
  has what the backend rendered.

FCP's own client check runs an encrypted entry with Xray alone for now (sing-box does not speak
the layer, and Mihomo is not asked yet).

**Delivery: the encrypted twin.** A WebSocket node serves the layer as a second transport beside
its plain one: another loopback port and another path behind the same front server, so it is
reached through the **same fronts** (a CDN forwards any path), with no front of its own. On the
listener it is the **encrypted twin** (`relayListeners.encryptedTwin`: the transport it is bound
to and the key it would have as a listener of its own). Its Host is named like every Host of the
node, `<node>-relay-<twin key>` (`lib/edges/listenerEncryption.ts` `twinRemarksOf`), so it pins
with the node, hides with it and follows its renames, and the renderer finds its entry in a body
by that name (`RenderMatcher.encrypted`). A twin entry is used only when it carries a client
string Xray would take (`parseClientEncryption`, not merely something other than `none`) and
speaks its listener's transport; every entry under a twin's name is a template either way and
never leaves as it came.

Which entry an app gets is the client family's **encryption rule**
(`edge.render.clients.<family>.encryption`, `src/shared/encryptionRule.ts`; Edges settings, per
family, "Encrypted connections"):

| Rule     | The app is handed                                                             | Default for                                           |
| -------- | ----------------------------------------------------------------------------- | ----------------------------------------------------- |
| `prefer` | per front the encrypted entry, then (after every first choice) its plain twin | Mihomo, v2rayNG, Happ, Streisand, Xray links, Hiddify |
| `only`   | the encrypted entry alone                                                     | none: a family moves here on evidence                 |
| `plain`  | the plain entry alone                                                         | sing-box, every other client                          |

- **`prefer` keeps every app connected.** An app that cannot speak the layer fails the first
  entry and uses the second. In a Clash body the automatic group then becomes a `fallback` group
  (the first entry that works, in order) instead of `url-test`: an entry and its twin are equally
  fast, so "the fastest" would be either. A link list has no group: the order is all it says.
  The plain entry keeps the connection's name and the encrypted one reads `… · Encrypted`
  ([edges.md](edges.md) § "Names in apps"), so an app that already holds the name (picked by
  hand, or a Clash group's remembered choice) stays on the plain entry: adding the encrypted
  entry never moves an old app onto something it cannot speak. A member of such an app is
  protected when they use the encrypted entry, which FCP cannot enforce until the family is
  `only`.
- **`plain` is where nobody has seen the app work.** sing-box does not speak the layer (the
  backend leaves the entry out of its format anyway, and an outbound under a twin's name is
  dropped, never copied: it would be the encrypted transport spoken plainly). An app FCP does not
  recognise may refuse a whole list over one entry it cannot read.
- **Every app has a floor: the first version that speaks it.** FCP reads the version from the
  app's User-Agent and serves an older one the plain rule whatever its family's rule; the floor
  only ever lowers a rule, never raises it (`ENCRYPTION_FLOORS` in
  `convex/lib/edges/clientFamilies.ts`, each row with its evidence, applied through
  `capEncryptionRule` in `edgeRender.decideForSubscription` and the rehearsal). A Mihomo-based
  app's floor is its first release on Mihomo 1.19.13; an Xray-based app's is its first that reads
  `encryption=` from a link on Xray v25.8.31 or later (v25.8.29 had the layer on a wire the next
  release changed). Hiddify: from app 5.5.5 (`HiddifyNext/5.5.5 (android) like ClashMeta v2ray
sing-box`; checked on a device on an encrypted-only body). Where a release is inferred, not confirmed, the floor is the later candidate. A
  User-Agent with no readable version gets what its row says: plain where the app always sends
  one, its family's rule where newer builds send none (Mihomo alpha builds). Anywhere sends no
  version and refuses the layer below iOS 26 while installing on iOS 18, so it gets at most both
  entries (`prefer`). Happ reads the field from a link (a current build connected on an
  encrypted-only body, checked on a device) but has no floor yet: its versions differ by platform
  and nothing shows when it began reading the field.
- **The body decides.** A node without a twin, or a twin whose Host does not exist yet, gives a
  body with the plain entry alone, rendered as it always was under any rule. A body with the twin
  alone (the plain Host kept out of a format on the backend) resolves the listener and is served
  encrypted, except to a `plain` family, which gets nothing to use.
- Where a family keeps the template entries beside the rendered ones (`dropTemplateEntries`
  off), only the kind its rule hands out stays (`retainedTemplates`): `plain` keeps no twin,
  `only` no plain entry of a listener that has a twin, sing-box never a twin.
- A listener the body holds only encrypted has nothing for a `plain` family, so its edges are
  out of that member's assignment before the pick (`listenerServable`): another listener of the
  same body serves them instead of an empty body.
- A cap on entries counts connections: a fallback rides with its entry. A single access key and
  an operator's test link are one entry, never a pair. A mirror's link list is made for no
  particular app (the `other` family), so it carries the plain entries.

- **Only through fronts it was checked on.** A twin is handed out through the fronts in
  `relayListeners.encryptedTwin.edges` and no other (`RenderMatcher.encrypted.edgeIds`): an
  endpoint on any other front has no twin and gets the plain entry under its ordinary name,
  whatever the rule (`only` included: no front is ever left without an entry). With no front
  checked nobody gets the twin; its entry is a template all the same and never leaves as it
  came. A kept template is never such a twin: its own address is whatever front the backend
  address names.

On the backend, the twin is a second transport of the profile that the mode's group carries
beside the mode's own ([servers.md](servers.md) § "A mode's encrypted twin"). A node serves it
once it is switched on there: its transport on, its address written switched off, and each
published front checked on the twin's path with the twin's client string before the address
goes on ([servers.md](servers.md) § "A node serving the encrypted twin").

**Engines run against it** (a test deployment, real fronts, the bodies as delivered,
2026-11-17). They are engines, not the apps built on them: no GUI app was run in that test (the
device checks of apps came later, below).

| Engine                          | Encrypted entries               | Plain entries | Auto group                              |
| ------------------------------- | ------------------------------- | ------------- | --------------------------------------- |
| Mihomo 1.19.30                  | connect                         | connect       | ordered, on the first encrypted entry   |
| Mihomo 1.19.12 (before 1.19.13) | time out (it ignores the field) | connect       | ordered, lands on the first plain entry |
| Xray 26.7.28 (the link list)    | connect                         | connect       | none in a link list                     |

Of these, Mihomo 1.19.30 is also run on every pull request, on a body FCP delivers for a real
node behind a front (`docs/client-compatibility.md` "Edge connection": the WebSocket node's
encrypted twin), and sing-box on the plain entry it gets. Xray as a client and the old Mihomo
are not in that gate: their results above are from the one manual run.

An old Mihomo loads the body without complaint and speaks plain VLESS to the encrypted
transport, which refuses it: only the ordered group (or picking the entry without `· Encrypted` by hand)
gets that member through. With Xray, the encrypted entry spoken plain, or with another key, does
not connect.

A member's report names the entry it is about, and a failed encrypted entry is never counted
against the front while the plain one is in the same body ([edges.md](edges.md) § "An address
the app holds twice"): an old app fails there whatever the front does.

**Apps checked on a device** (2026-11-22, each on an encrypted-only body from production): Happ
(a current build) and Hiddify (5.5.5 or later) connect. Every other app's rule rests on its
engine and its source, not on a device.

**What exists today.** The key material, the template (`buildTransport` takes a server string
for any VLESS transport), the `encrypted` flag on a WebSocket or REALITY transport template, the
observation, FCP's own sessions, the renderer's handling of a twin, a mode's twin on the
backend (Add a transport offers the flag; a mode can take the transport as its twin), and the
per-node switch with its checks. Every profile FCP builds is still born plain, and a node
serves a twin only where an admin switched it on. Hysteria is not VLESS and takes no part.

## Sensitive data

Backends need credentials that must never leak:

- Per-instance secrets live in `backendServers.config` (Remnawave `apiToken`, Outline `apiUrl`) and
  are **never returned** to the SPA; admin responses mask them (`apiUrlMasked` / `apiTokenSet`).
- Never write a raw secret into a log line or an audit `payload`. The healthcheck + the
  `OutlineApiError` / `RemnawaveApiError` classes deliberately avoid the config.
- Custom error classes for backend HTTP calls record only status + path, never the URL.
- A Remnawave error normally also carries a short slice of the backend's own error text (useful:
  validation and auth messages). **Config-profile calls are the exception.** A profile holds the
  REALITY private key, the short ids and the client list, and a rejection can echo what was
  submitted (a VLESS Encryption server string too), so every such call is made with `sensitive: true` (`call()` in `remnawave.ts`): the
  response body is not read, the error is `Remnawave <status> on <path>` and nothing more, and a
  schema mismatch lists the failing paths without zod's messages (an enum or literal mismatch
  quotes the received value). Any new call whose request or response can carry key material must
  set it too.
