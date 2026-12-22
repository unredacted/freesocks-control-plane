# "Auto" connection mode: design (approved 2026-12-17, built)

> **Status.** PR 1 (the model and the admin editor): `bundleModeSlugs`, the rules,
> the dark `freedom-auto` row, and availability composed but held off by
> `BUNDLE_DELIVERY_READY` (convex/lib/connectionModes.ts). PR 2 (issuance):
> `lib/bundleIssue.ts` resolves a bundle key's groups, the main one in the member's
> country order (`countryExits.modeOrderForIssue`); while the switch is off a bundle
> key gets its main group alone. PR 3 (delivery): a bundle key's body is cut into one
> slice per mode (`pinBundleSlices`), each slice judged and rendered at its own node
> (`placeBody` in lib/subscriptionDelivery.ts), link lists merged in mode order
> (lib/bundleMerge.ts), every pin recorded and counted (`bundlePins`), every slice's
> edges noted as exposed. PR 4 (merge): Mihomo / Clash and sing-box bodies merged
> (an ordered `fallback` over a group per mode for Mihomo, a flat `urltest` over every
> entry for sing-box), a leak check over the merged body against every slice's node, a
> cache key over every part's token (`bundleCacheToken`; a body short of a mode is not
> cached), and mirrors carrying every slice. Report attribution stays on the main mode's
> snapshot (`lastRender`): the account page lists the main mode's connections, and a
> report about another mode's entry stays at origin level; no `lastRenderBundle` is kept.
> PR 5 (member UX): the switch is on (`BUNDLE_DELIVERY_READY`); the picker says what
> Automatic includes; the account page names modes off right now; the suggestion rule and
> the matrix cell for a bundle; "Switch server" moves every mode
> (`excludeBundleNodes`); the per-country leave-out (`delivery.auto.leaveOut`); and the
> admin "Add new methods to keys" sweep (`convex/bundleKeys.ts`). The built-in
> `freedom-auto` still ships disabled: an operator turns it on.
> PR 6 (engines and docs): the compat job proves the failover in Mihomo and sing-box (a merged
> body whose first mode is dead reaches the origin through the second; all dead, nothing
> passes); the Mihomo top group checks at the modes' own URL and interval;
> docs/client-compatibility.md "Automatic" and docs/edges.md describe the merge. sing-box keeps
> the flat top `urltest` (no group of groups is relied on).

## Context

Members pick ONE connection mode (Freedom WebSocket, Freedom REALITY, Freedom XHTTP,
Privacy REALITY, Privacy Hysteria). When that mode is blocked where they are, they must
notice and switch by hand. The owner asked whether an "Auto" mode could hand a member
entries from all their available modes at once, so the app finds one that works.

**Verdict: possible, and worth doing, but only inside the Freedom family, and built on
the existing "key in two groups" mechanism.** Privacy modes must stay out.
Most of the work is in the delivery path, which today assumes one node per body.

## What the code does today (evidence)

**1. A key is tied to one mode through its group.**

- Issuance puts the key in one Remnawave internal squad (`subscriptions.backendPlacement`),
  picked from the mode's pool in `modePlacements` (`convex/lib/placement.ts`,
  `convex/lib/remnawavePlacement.ts`). Mode rows: `convex/lib/connectionModes.ts`.
- A key CAN already be in several groups: `activeInternalSquads = [primary, ...extras]`
  (`lib/backends/remnawave.ts:674`). `subscriptions.backendExtraPlacements` +
  `lib/placementSet.ts` exist for the Hysteria key that also sits in REALITY's group
  (`connectionModes.fallbackModeSlug`, docs/backends.md "A key in two groups"). Every
  writer (issuance, tier push, regenerate, switch-mode, switch-server, restore) already
  sends the whole `{primary, extras}` set. This is the seam Auto reuses.
- Traffic quota and device limit are per Remnawave user, so a key in N groups still has
  ONE quota and one device count. Nothing to change there.
- Node load placement picks the emptiest group per mode at issuance. Per-node key counts
  (`lib/nodeKeyCounts.ts`) are keyed `server|placement|node` from the single
  `subscriptions.pinnedNode`.

**2. The delivery path is one node, one origin, one render.**

- `GET /api/v1/sub/<token>` (`convex/http.ts:1335`) fetches the panel body, which holds
  every Host of every squad the user is in, then `pinSubscriptionToNode`
  (`lib/nodePinning.ts:213`) cuts it to ONE node. Everything after assumes that one node:
  `deliverBody` (`lib/subscriptionDelivery.ts:448`), one relay per node
  (`edgeRender.ts:683`), one `applyEdgeRender` (`lib/edges/renderPipeline.ts:158`), one
  `lastRender` snapshot, one cache epoch token.
- With a key in groups of two modes served by different nodes, today's pinner would
  silently drop one mode. That is the main thing to change.
- docs/privacy.md §5c promises "One node's entries" per body. Auto changes this to "one
  node per mode" and the doc must say so.

**3. FCP already writes an auto group, but only over one node's edge entries.**

- sing-box: `urltest` (`lib/edges/render/singbox.ts:280`). Mihomo/Clash: `url-test`, or
  `fallback` when an encrypted twin sits beside its plain entry
  (`lib/edges/render/clash.ts:224`). Named `⚡ Auto (fastest)`.
- Link lists cannot hold a group; order is the only signal (`render/links.ts:156`).
- FCP never serves Xray JSON (`remnawaveUserAgent.ts:13`), so there is no Xray balancer
  path. Not proposed here.
- Panel templates hold only a plain `select` group (`lib/backend/subscriptionTemplates/*`).
- (Before 2026-12-22; an Automatic key's names carry the method now, docs/edges.md "Names in
  apps".) Entry names never carry the mode. L7 shows "via CDN n", L4 shows "via <place>". REALITY
  and XHTTP behind the same L4 edge could share a name, so Auto needs a short method tag
  there.

**4. Client support (`lib/clientCatalog.ts`, `lib/edges/clientFamilies.ts`).**

| Runs an auto group from FCP                                                 | Flat list, member picks                                          |
| --------------------------------------------------------------------------- | ---------------------------------------------------------------- |
| sing-box apps, Karing (sing-box JSON, `urltest`)                            | Hiddify, v2rayNG, v2rayN, Throne, Anywhere, Shadowrocket (links) |
| Clash Verge Rev, FlClash, Clash Meta for Android, Clash Party (Mihomo YAML) | Outline (one key, not applicable)                                |

- Only Mihomo failover is proven by an engine test
  (`tests/edge-connection/member.integration.test.ts:1299`). No engine test covers
  sing-box `urltest` failover.
- The catalog records nothing about in-app "test all / best server". Hiddify may build
  its own auto group from links, but nothing in the repo shows it. Treat as unknown
  until evidence is recorded.
- For flat-list apps Auto still helps: the backup methods are already in the app, so
  "pick another entry" replaces "go to the website, switch mode, re-import". Order the
  list by the member's country preference so the first entry is the best bet.

**5. Censorship and safety research (Circumvention Corpus, plus repo history).**

- In favour: multi-transport tools held up best in the 2025 Iran shutdown
  (`2025-iran-shutdown-measurement`, §Tool Performance; `2025-miaan-stealth-blackout`).
  One survey recommends shipping several transports and falling back automatically
  (`2026-anon-proxies-clash-vpns-a`, §4.4). It also fits the repo's own history: blocks
  hit a whole transport class at once.
- Against:
  - **Linking (zig-zag):** a device that touches several endpoints lets a censor who
    flagged one find the others. Static proxies are enumerated quickly this way
    (`2026-fares-game`, §5.1); Geedge TSG implements it.
  - **Host profiling:** censors count connections per server (`2026-fares-game`, §5.2).
    An auto group's health checks add periodic connections to every member endpoint, a
    beacon-like pattern (`2026-nguyen-huu-multi-view-fusion-encrypted`, §V-C).
  - **More endpoints per key:** a free account (the censor's cheapest probe) learns
    every mode's edges, not one. This runs against the approved anti-enumeration work.
  - Mitigations: Freedom entries are replaceable edges, never origins; keep Mihomo
    `lazy: true`; let the operator drop a mode per country.
- **Privacy family must stay out.** Privacy is `rawConfig` (no URL, no S3 mirrors,
  sealed copy), keeps no country at all (`docs/privacy.md` §1, "Freedom-family keys
  only"), and decides family fail-closed (`lib/memberFamily.ts`). An auto-updating URL
  body mixing in privacy entries breaks all three guarantees. Its REALITY decoy is also
  blocked in some censored regions by design (`connectionModes.ts:85`). Hysteria
  (`privacy-hysteria`) is excluded for the same reason.
- Past decisions kept: XHTTP is never the only method (a bundle must contain at least one
  non-XHTTP mode, and sing-box bodies already drop XHTTP via `familyCarries`). VLESS
  Encryption stays gated per family by `ENCRYPTION_FLOORS` and the per-family
  `encryptionRule`. Auto renders each mode through the same renderer, so the gate is
  untouched.

## Options

- **A. Bundle mode on the multi-group seam (recommended).** A new Freedom mode row whose
  key sits in one group per bundled Freedom mode, on the same backend server. Delivery
  pins one node per mode, renders each mode's slice as today, merges the slices, and adds
  a cross-mode group.
- **B. Several keys or links per member, one per mode.** Rejected: separate quotas and
  device counts, more panel users, and apps keep a group per subscription, not across
  subscriptions.
- **C. Server-side auto-switch** (FCP moves the member's mode on blocked reports or
  matrix changes). Rejected as the main answer: FCP cannot see which connections work,
  and the member still waits for a re-fetch. Kept as a possible later add-on.
- **D. Within-node only** (Auto only across modes one node serves, like Hysteria +
  REALITY). Too narrow: WebSocket nodes and L4 nodes are different machines.

## Recommended design (Option A)

**Data model and contracts**

- `connectionModes.bundleModeSlugs?: string[]`: a mode with this field is a bundle.
- Validator (create and update):
  - Freedom family, `deliveryStyle: 'url'`, at least two members.
  - Members are not bundles, have no `fallbackModeSlug`, and all are Freedom.
  - Not all members are XHTTP.
  - Members offer every backend the bundle does.
  - Deleting a member drops it from the bundle; it is refused when the bundle would
    then break (fewer than two modes, XHTTP only).
- Seed `freedom-auto` disabled (`BUILT_IN_MODES_VERSION` 4, `since: 4`). Built-in name
  "Automatic".
- Availability (`resolveCatalogWithAvailability`): a bundle is available on a backend
  when at least two of its members are available there. With fewer it is hidden, and the
  member is just on that one mode.
- Public projection: add `bundle: string[]` (member slugs only, no placement).
- `subscriptions.bundlePins?: {placement: string, node: string}[]`: one pin per group.
  `pinnedNode` stays the primary group's pin, so existing readers keep working.
- `subscriptions.lastRender` stays the primary slice's snapshot. Add
  `lastRenderBundle?: lastRender[]` (one per mode slice) for labels and report attribution.
- Optional admin setting: `delivery.auto.dropByCountry` (`{country: [modeSlug]}`, the
  `delivery.country.modes` shape), to leave a method out of Auto in one country.

**Issuance and lifecycle**

- `resolveIssueTarget` for a bundle resolves each available member mode's group ON THE
  SAME backend server (location-preserving, as the fallback path does today):
  - primary = the member's first mode in country order (`preferredModesFor`, else
    catalog order);
  - extras = the rest.
  - The key goes out as `placementSet {primary, extras}`; every existing writer already
    carries it.
- Generalise `lib/extraModeNodes.ts` and the switch-server / degraded logic from "two
  groups" to "N groups":
  - "Switch server" rotates the pin of the slice the member last used, else the primary.
  - "Degraded" = a member mode with no serving node.
- A member mode that becomes available after issuance is NOT added in place (it would
  thrash keys). It joins on the next regenerate or switch, or through an admin "refresh
  Auto keys" sweep (paged, like `relocateServerKeys`).
- Node key counts: a bundle key counts once on each node it is pinned to (conservative
  capacity). Owner decision below.

**Delivery**

- New `pinSubscriptionPerMode` in `lib/nodePinning.ts`. It splits the body by node, maps
  node to mode through `panelNodeIntents.mode` and its extra modes, then runs the
  existing rendezvous `pickNode` per mode. It keeps the union of the chosen nodes'
  entries and records `bundlePins`. Non-bundle keys keep today's call unchanged.
- `deliverBody` runs the existing per-node steps per slice: `decideForSubscription`,
  `applyEdgeRender`, refusals. Then a new merge step (`lib/edges/render/merge.ts`):
  - **links:** concatenate slices in mode order.
  - **sing-box:** merge outbounds. One `urltest` per slice, plus a top `urltest` over
    the slice groups as the selector default.
  - **Mihomo/Clash:** merge proxies. One url-test or fallback per slice, plus a top
    `fallback` over the slice groups in mode order, so mode 1 is preferred while alive.
    Keep `lazy: true`.
- Rules that hold:
  - A slice refused for a member mode (unprotected node, leak check, family gate) drops
    only that slice.
  - The whole body is refused only when no slice survives.
  - The Hysteria guard, leak check and `finishMemberBody` run on the merged body.
- Names: `memberEntryNames` adds a short method tag only where two slices would produce
  the same name (for example "· XHTTP"). No em-dashes, no infrastructure names.
- Cache: the per-UA cache entry carries one relay and epoch token per slice. Any slice's
  epoch move invalidates the body.
- S3 mirrors get the merged bodies (Freedom only, `url` style, so they are allowed).

**Member and admin UX** (plain and short, no em-dashes)

- Picker, Freedom family ("Beat censorship"): "Automatic" first when available, with one
  line: "Your app tries each way to connect and uses one that works."
- Suggestion: Auto is the suggested mode in censored countries when available (owner
  decision 3), both in the picker and in the sign-up country suggestion. An operator
  country row overrides it.
- Account view: current mode "Automatic" with the included methods in a dropdown. For
  flat-list apps, one hint: "If one stops working, pick another in your app."
- Switch-mode into or out of Auto is an in-place PATCH of the group set (exists).
  Regenerate keeps Auto.
- Admin → Connection modes: "Bundle of" multi-select (Freedom modes only), shown on
  bundle rows. Country preferences card: an optional per-country "leave out" list.

## PR breakdown (each lands dark; `freedom-auto` stays disabled until the last)

1. **Model + admin:** `bundleModeSlugs`, validator, seed v4, availability, public
   projection, admin editor field, delete guard. convex-test.
2. **Issuance + lifecycle:** bundle `resolveIssueTarget` (`lib/bundleIssue.ts`), the
   member's country order at issuance and in-place switch, and `extraModeNodes` no
   longer reading a bundle key as a key with a backup mode. Tier push, regenerate,
   switch-mode and restore already send the whole group set.
3. **Per-mode pinning + link merge:** `pinBundleSlices`, `bundlePins`, key counts per
   pin, per-slice render, link-list merge with names told apart, every slice's edge
   exposure. A merged body is not cached.
4. **sing-box and Mihomo merge + cross-mode group:** merge codec, top group, twin and
   XHTTP gates per slice, guard and leak checks on the merged body, a cache key over
   every slice's token (so merged bodies cache again), mirrors carrying every slice.
   Report attribution stays on the main mode (no `lastRenderBundle`).
5. **Member UX + i18n + suggestion:** picker, account view, hint, country-prefs "leave
   out", the bundle suggestion rule in `lib/modeSuggestion.ts`, the bundle matrix cell,
   switch-server and the degraded note per mode, and the admin "refresh Automatic
   keys" sweep (adds a mode that became available after a key was issued); then
   `BUNDLE_DELIVERY_READY` on (moved here from PR 4, so no member lands on a bundle before
   its account view and switch-server know it).
6. **Docs + engine tests:** docs/backends.md (N groups), edges.md (merge), privacy.md
   §5c (one node per mode; Auto is Freedom-only), client-compatibility.md. Engine
   failover tests below.

## Test strategy (automated only, no hand tests)

- **convex-test:**
  - validator cases;
  - availability (fewer than two members means hidden);
  - issuance group sets per country order;
  - every lifecycle writer keeps the full set;
  - privacy and Hysteria never bundle;
  - an XHTTP-only bundle is refused;
  - family fail-closed stays Freedom;
  - per-mode pin stability (rendezvous);
  - merge per format, including twin `fallback`, sing-box dropping XHTTP, one slice
    refused versus all refused;
  - names unique, no infrastructure names.
- **Real panel** (`docker-compose.remnawave-test.yml`): a user in two squads gets both
  squads' Hosts. This confirms the panel behaviour the design relies on.
- **Engine failover** (`tests/edge-connection`, compat stack): serve a bundle body whose
  first slice points at a dead port; assert from the engine log that the second slice
  carried the request. Run for Mihomo 1.19.30 and sing-box 1.14.0. sing-box nested
  `urltest` is unproven, so this test decides its group shape.
  `assertSelectable`/`selectProxy` learn the nested group.
- **Compat manifest:** every catalogued UA gets a well-formed merged body;
  `application-evidence.json` records which link-list apps import multi-method lists
  cleanly.

## Risks

- **Enumeration and linking:** more edges per key, and one device touches several.
  Free accounts get Auto too (owner decision), so the cheapest censor probe sees every
  mode's edges. Mitigated by the per-country leave-out, Freedom edges being replaceable,
  and Mihomo `lazy` checks. Residual risk: faster burn of fronts in hostile networks.
- **Delivery-path complexity:** the single-node assumption is spread across pinning,
  render, cache, snapshots and attribution. Mitigated by keeping non-bundle keys on the
  untouched path, and by the slice-refusal rule.
- **Capacity:** a bundle key holds a slot on N nodes but uses one at a time. This is a
  deliberate choice, so backups have room when a whole transport is blocked. Node pages
  will show higher counts.
- **Flat-list apps** gain choice, not automation. Members may not notice the backups;
  the hint covers it.
- **sing-box nested groups** may need a flat `urltest` instead; the test decides.

## Owner decisions (2026-12-17)

1. **Freedom-only.** Privacy modes are never included.
2. **Everyone gets Auto**, free accounts and members alike. `delivery.auto.membersOnly`
   is dropped. Enumeration is mitigated by the per-country leave-out list, edges being
   replaceable, and Mihomo `lazy` checks.
3. **Auto is the suggested mode in censored countries** when it is available, so
   non-technical members land on it without choosing:
   - In `suggestModeFor` (`lib/modeSuggestion.ts`), a country on the censored list
     suggests an available bundle first.
   - The operator's explicit `delivery.country.modes` row for that country still
     overrides.
   - The status-page matrix cell for a bundle = the best cell among its members.
   - The sign-up country suggestion follows the same rule.
   - Seed `freedom-auto` with `isCensorshipRecommended: true`.
4. **Count load on every node a bundle key is pinned to** (left to the implementer by the owner).
   Blocks hit a whole transport in a whole country at once, so every key there moves to
   its backup together. Backup nodes must have room for that surge. Counting only the
   primary would make placement overfill them.
   - Counter buckets stay `server|placement|node`, so the Servers node page can split a
     node's keys into "main" and "backup" by placement.
   - Placement fills the emptiest node using that full count.
5. **Top group = ordered fallback** for Mihomo (`fallback` over the slice groups in
   country order). sing-box has no fallback type, so it gets `urltest` (fastest within
   tolerance) over the slice groups (left to the implementer by the owner). The engine test decides
   whether sing-box needs a flat `urltest` instead of a nested one.

## Verification (once implemented)

- `bun run test` (convex-test units), the Remnawave integration suite, and the
  edge-connection and compat suites with the new failover cases.
- Then turn on `freedom-auto` on beta only. The owner turns it on for prod.
