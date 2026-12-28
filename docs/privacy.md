# Privacy defaults: no client IPs at rest, end to end

FreeSocks serves users in censored regions, so the control plane is built to
**never persist a user's IP address** — not in the application, not in the
webserver, not in the captcha. This is the default posture; a fork or a
downstream deployer gets it without extra configuration. This doc is the single
place that describes the whole chain, so nobody has to reverse-engineer it (or
accidentally regress it).

> Scope: the **at-rest / logging** posture across the whole chain — the control
> plane (§1–4) AND the proxy data plane (§5). The data plane necessarily _carries_
> user traffic; §5 is the required node/backend config that stops it from _logging or
> storing_ the client IP. The confidentiality/availability trade-offs of the
> transport itself live in
> [`threat-model-cdn-blinding.md`](threat-model-cdn-blinding.md).

## 1. Application (Convex, `convex/`)

- **No user IP is ever stored — not even hashed.** Every path that needs to
  bucket by IP (the per-(IP,day) free-account cap, login throttle, WebAuthn
  throttle, the fronted-subscription throttle) runs it through `ipHashSubject`
  (`convex/lib/http.ts`, via `convex/lib/ipBucket.ts`): `HMAC-SHA256(IP_HASH_SALT, bucket)`,
  where the bucket is an IPv4 address itself and an IPv6 address's /64 (its /56 for the
  free-account cap), so a client cannot get a fresh bucket by rotating through its own
  IPv6 block — and that digest lives
  **only in an ephemeral, auto-expiring `rateLimits` counter** (swept by a daily
  cron), never in a durable row. It **fails closed** (a missing `IP_HASH_SALT`
  throws rather than using the plaintext IP), and `IP_HASH_SALT` is a
  per-deployment random so even the transient hashes aren't correlatable across
  deployments. The free-account cap IS that ephemeral counter (`freetier.create`);
  there is **no durable per-IP ledger** — the old `freeGrants` table was purged
  live and then dropped from the schema entirely.
- **The audit log stores no IP, hashed or otherwise.** Free-account creation
  records only a coarse, non-identifying `ipCountry` (never the IP, no hash, no raw
  User-Agent), and every audit payload is projected through a fail-closed allowlist
  (`convex/lib/audit.ts`) that drops any unregistered key. The legacy
  `auditLog.ipHash` field was cleared live and then dropped from the schema — the
  shape can no longer carry an IP-derived value at all.
- **`sessions` / `billingOrders` store no IP** (billing orders store no payer PII
  at all).
- **No `console.*` in `convex/` logs an IP, header, or raw request.**
- The admin self-diagnostic `GET /api/v1/admin/client-ip` computes the resolved
  IP **transiently** and returns it `no-store`; it is never persisted or audited.
- **Where a member connects from** (`convex/lib/memberCountry.ts`, `convex/memberCountry.ts`).
  The country is used to pick what works there: the server names a key uses
  (`docs/edges.md` § Names for the member's country), the order its addresses come in
  (`docs/edges.md` § Delivery by country, § Latency over the whole path), the connection
  mode the account page suggests and, for a member who chose a country themselves, where a new
  key is placed (`docs/edges.md` § Exit location by country). The setup page also uses it, in
  the browser only, to leave out iPhone apps that country's App Store does not carry
  (`docs/client-compatibility.md` § "Install links"): their own answer, else this request's
  country, and nothing more is sent or stored for it. In the browser only, too, it decides
  whether picking a Privacy mode warns that it probably won't connect there: the answer, else
  the guess, else this request's country, and only one on the censored-country list
  (`src/client/lib/privacyWarning.ts`). The opt-out is never warned. The rules:
  - **Freedom-family keys only.** A key of any other mode (the privacy family, a backend
    without connection modes, a key whose family cannot be told) has no country at all: no
    reading, nothing stored, nothing country-dependent in what it receives. The family is
    decided fail-closed (`convex/lib/memberFamily.ts`).
  - **The member's own answer wins**: "Where are you connecting from?" on the account page
    (`subscriptions.sniRegion`), a country on the censored-country list (Admin -> Settings) or
    the opt-out, "Opt-out: do not use my location" (`ZZ`). While an answer is set nothing is
    guessed, and any guess is cleared. The opt-out stores no country at all: the key gets the
    universal server names and the same address spread as a key with no country, nothing is
    ordered by where it is, and it is never handed an address only for some countries. A
    country can be chosen anew at most 3 times a day (`account.country.day`: the count is kept
    per account in the rate-limit table, never the country). Automatic removes the answer.
  - **Asked where a mirror needs it** (`delivery.country.ask`, Admin -> Settings, off by
    default; `publicConfig.countryQuestion` is that switch AND a non-empty list, the only bit
    that is public). A mirror is a fixed object a third party serves: it cannot see where its
    reader is, so it is shaped only by the member's own answer (never the guess; a mirror
    without one gets the universal names and no address only for some countries). With the
    switch on, the member is asked the same question at sign-up, before the first key, and
    when a key with no answer gets a mirror. The answer is the same stored choice, written in
    two more ways: with the first key (`POST /api/v1/account/regenerate` `region`, stored on a
    freedom-family key only, judged before sign-up by `GET .../connection-region?mode=<slug>`
    for the mode picked) and with a mirror (`POST /api/v1/mirror/request` `region`, saved to
    the key before the mirror is rendered). Both take a listed country or the opt-out, count a
    new country against `account.country.day` like the account card, and give the count back
    when nothing is stored. Neither is a second copy: no field on the account, nothing pending.
  - **What a mirror object says about it.** One random path per key, with one object per
    format beside it (the plain path, `.yaml` and `.json`: the suffix names the format only,
    `docs/mirrors.md` "Formats"), never one per country, with no country or member hint in a
    path or the metadata, and the body never names the country
    (pinned in `convex/edgeRender.test.ts`). It can still be inferred by whoever holds the URL,
    from the names proven there and the addresses only for that country. The URL is a
    capability as strong as the subscription token (it already hands out the member's key), and
    the bucket host sees each fetch's address anyway, so a mirror shaped for an answer adds
    little; it is the body the member's own answer already gave them before this was asked.
  - **The guess.** Only with `delivery.country.detect` on (Admin -> Settings, off by default)
    and only on Automatic: the country the CDN reports (`CF-IPCountry`, read only when
    `CF_FRONTED=true`) is stored on the subscription (`regionSeenCountry`, first and last
    seen) **only when it is on the censored-country list**; anything else stores nothing and
    reads "elsewhere". A newer listed reading replaces it; an unlisted one leaves it (a member
    whose app sometimes refreshes from elsewhere keeps it), and it is forgotten
    `delivery.country.stickyDays` (30) after it was last seen, by a daily sweep. Switching
    detection off forgets every stored guess at the next daily sweep, however many there are
    (the sweep runs page after page until none is left). It is read on the subscription route,
    the raw-config view and the account view only.
  - **Any country, while latency ordering is on.** With `delivery.country.latency` on as well
    as detection and steering (Admin -> Settings, off by default), the guess may be any real
    country (`src/shared/countryPoints.ts`; a CDN's own codes for unknown or Tor never are),
    because then it orders a member's addresses by how far the whole path is. Another country
    then replaces the guess only after a day: a reading of it is kept as a pending country
    (`regionNextCountry`, when first seen) beside the guess, and the guess changes on a reading
    of it at least a day later; a reading of the guessed country in between drops it. So the
    stored country changes at most once a day, and a single fetch through a VPN in another
    country changes nothing. The pending country follows every rule of the guess (on the row
    only, gone with the guess and with the key when it is deleted, carried with the guess to a
    re-issued key of a freedom mode, never logged, audited or sent to analytics).
    Turning latency ordering, steering or detection off drops every guess off the list and
    every pending country (`memberCountry.cleanStoredCountries`, page after page).
  - **Our own exits.** An app that refreshes its subscription through the tunnel reaches FCP
    from one of FCP's own addresses, and the CDN country is then the node's. Such a reading
    never sets or changes the guess (it only keeps an existing one alive). The client address
    is compared in the HTTP action with a set of **infrastructure** addresses
    (`convex/ownExits.ts`: node, origin and edge addresses and the operator's
    `delivery.country.ownExitRanges`) and dropped; only a yes/no reaches any function, and no
    address is stored.
  - **On the subscription row only**, and deleted with the key (the choice, the guess, and the
    cached bodies shaped for it, at deletion rather than when the row is swept), on a switch to
    a mode that is not freedom-family, and when the country leaves the list. Every deploy also
    walks the keys that hold one (`memberCountry.cleanStoredCountries`, scheduled by
    `seedCutover`, page after page in transactions of their own) and clears a choice that left
    the list and any country on a key that is no longer freedom-family (an admin change to a
    mode, its family or the default can turn many keys at once), a guess that may no longer be
    one and a pending country while latency ordering is off. Every stored copy
    of the country on a row (a cached body's region, the render snapshot's country) equals the
    row's choice or guess (`setStoredCountry`); a request
    that read an older one cannot write it back. It follows the member to a re-issued key of a
    freedom mode (regenerate carries the answer only).
  - **Never in logs, audit payloads or analytics**: no audit action records a choice or a
    guess, Umami never sees it, and issue reports never get it by themselves: the report and
    switch-server dialogs prefill the member's own answer (never the guess, never the opt-out)
    in their consent block, where it is shown, editable and declined with the rest
    (section 7), and only what the member sends is stored.
  - **Sealed in transit.** The routes that carry it (`GET|POST /api/v1/account/connection-region`,
    `GET /api/v1/admin/member-country/{id}`) are HPKE-sealed and refuse plaintext, so it never
    crosses the CDN in the clear; a caller that cannot seal is refused. The admin view answers a
    signed-in admin's passkey session only, never an API token, even one that seals. The two
    routes that may carry a country in one field (`POST /api/v1/account/regenerate` `region`,
    `POST /api/v1/mirror/request` `region` and its host hint `countryCode`) are sealed by the
    client whenever the body carries one of those fields (`sealOnlyWith` in
    `src/shared/crypto/envelope.ts`) and refuse that field in plaintext (`hpke.sealed_required`,
    nothing written). A request without one keeps the reveal-only shape (plaintext body, sealed
    response), so an older client and a backend not yet updated both still work.
  - **Where a new key is placed** (`delivery.country.exits`, off until an admin maps a
    country): a new freedom-family key of a member on Automatic whose OWN answer is a mapped
    country goes to that country's exit location when it can. Never the stored guess, never
    the opt-out. The first key at sign-up, which has no answer on a key yet, uses the answer
    sent with it, else the CDN country of that one request (used for the pick, kept nowhere).
    The country is stored nowhere new, but the placement encodes it coarsely: the
    backend that holds the key, and that backend's own user record, imply the region the
    operator mapped the answer to. That stays after the member changes or clears the answer,
    until the key moves, the same as if the member had picked that location themselves. FCP
    never moves a key by itself: the account page offers a one-time move (sealed, like the
    answer), and its audit row (`subscription.move_location`) records neither the country nor
    the location.
  - **Shown** to the member ("We think you're connecting from Iran. Change", or their own
    answer) and to admins per member (Admin -> Users -> Live details: country, choice or guess,
    first and last seen, the last delivery).
  - **Counted per country for admins.** Admin -> Servers -> Countries shows, for each country on
    the censored-country list, how many keys are set to it by the member's own answer and how
    many by the stored guess, plus how many keys have the opt-out and how many freedom-family
    keys have neither (`docs/edges.md` § The country view, "Keys by country"). These are counts
    only: a number per country in one counter row (`appState` `stats:countryKeys`), with no key,
    member, support ID or node beside it, and nothing on the page leads from a number to a key.
    A country that is not on the list never gets a number of its own, on any route. A key whose
    mode is no longer freedom-family is left out even while it still holds a country.
    A small number is still a number about few people, so the page is for admins only
    (`admin:servers:read`). Privacy-family keys carry no country and are in none of the numbers.
  - **With detection off** (the default) the CDN country is used for that one response's server
    names and **kept nowhere**: the body is not written to the content cache, is served
    `private, no-store`, is not part of the render snapshot, and never orders the member's
    addresses. The mode suggestion uses it the
    same way. A country the operator gave suggested modes (`delivery.country.modes`, Admin ->
    Connection modes -> Suggested modes by country) gets the first of them its backend serves;
    otherwise, in a country on the censored-country list the status page's availability matrix
    picks the suggestion. Only the suggested mode id leaves the server (at sign-up, the sealed
    region view carries the suggestion for each answer the question offers).
- **Device identification (HWID) is opt-in and backend-side.** When the admin
  enables device-limit enforcement, a proxy app that sends `x-hwid` gets that
  device id forwarded to the Remnawave backend, which keeps its own device rows;
  members can see and revoke those devices from the account page. When
  enforcement is off (the default), no HWID is requested or stored anywhere.
- The FCP-fronted subscription route keeps a **short-lived per-user-agent
  content cache** on the subscription row, so proxy apps with different app
  signatures get the right config format without every app re-hitting the
  backend. It stores the app's User-Agent string next to the cached body,
  bounded to a few entries, and it is deleted with the subscription row — it
  is never exported to the audit log or any other table.
- **An app that cannot connect leaves one mark on its key.** When an app
  fetches a key's link and gets the app notice in place of a connection
  (`docs/edges.md` § "Apps that get no connection"), the subscription row
  records the kind of app (`clash`, `singbox` or `links`: the format it reads)
  and the time (`subscriptions.appNotice`): never its User-Agent, version or
  address. It is rewritten at most every 6 hours (once an hour when two kinds
  of affected app share the key), shown only to the member on
  their own account page for 7 days, cleared by a mode switch, and deleted
  with the row. The refusal counter counts each notice by node and app family,
  never by key.
- **Which app fetched a key, as a coarse id.** So the account page can tell a
  member whose app never refreshes its subscription by itself to update it by
  hand (`docs/edges.md` § "Apps that do not refresh by themselves"), the
  subscription route reads the start of the User-Agent against a fixed list
  of apps (`convex/lib/subscriptionApps.ts`) and records the app's short id
  (`v2rayng`, `hiddify`, ...) and the time (`subscriptions.appsSeen`): never
  the User-Agent itself, a version, a platform or an address, and nothing for
  a User-Agent the list does not name. At most 4 apps per key, each rewritten
  at most every 12 hours, read for 14 days, shown only to the member on their
  own account page, and deleted with the row.
- **Public fleet telemetry is deliberately coarse.** The public `/api/v1/status`
  projection (the `/status` page) exposes per-location online bits and **load
  bands** (`quiet/busy/crowded`) only — never raw online-user counts, per-node
  numbers, or key counts (the same posture as the GB-only donation projection).
  The exact numbers stay server-side. The same holds for whether members' apps
  get their configuration (`configFetch`): the config routes count their
  answers per five-minute bucket and backend server (`configFetchBuckets`,
  `convex/lib/configFetchHealth.ts`), never a token, a key, a member, an app
  or an address, swept after two hours; the public page shows only
  `ok/degraded/outage`, and too few requests reads as `ok`, so it never says
  how busy a location is.
- **Referral links are a minimal social graph.** The `referrals` table records
  which account invited which (two opaque user ids + reward state) — nothing
  else: no contact details, no IPs, and referral codes are non-secret by design
  (they credit the referrer, grant the holder nothing). Rewards vest only on a
  real paid conversion, so the edge is created by money, not by signup volume.
  A daily sweep (`retention.sweepReferrals`) deletes a link 90 days after it
  settled (rewarded or void; `REFERRAL_SETTLED_RETENTION_DAYS`, never under 32
  so the monthly reward cap still sees it) and a link whose referee never paid
  365 days after the sign-up (`REFERRAL_PENDING_RETENTION_DAYS`; a later first
  purchase credits no one). A link with a reward still vesting is kept. Before
  a link goes, the referrer's own card totals absorb it as plain numbers
  (`referralTotalsArchived`: invited, converted, days earned), naming no one.
- **Redemption codes** are stored as a hash. A spent or revoked code (which can
  link the member who bought it to the one who redeemed it) is deleted 365 days
  after it settled (`retention.sweepRedemptionCodes`,
  `REDEMPTION_CODE_RETENTION_DAYS`); an unused code stays, since it may still
  be in someone's hands.

Client-IP _resolution_ (for those hash buckets) is fail-closed and topology-aware
— see `resolveClientIp` in `convex/lib/http.ts` and the topology matrix in
[`beta-deploy.md`](beta-deploy.md); `TRUSTED_PROXY_HOPS` is the current knob.

## 1b. Deleting an account

A signed-in member can delete their own account from Account -> Security
(`POST /api/v1/account/delete`, `convex/accountDeletion.ts`). It removes the FCP account,
the member's users on the proxy backend (Remnawave or Outline) and the S3 mirrors of their
keys, and deletes or unlinks every other row tied to the account. It cannot be undone.

**How it is asked for.** A typed confirm word in the member's language, and a member session
signed in within the last few minutes (the same rule as changing the account number: a
member whose session is older signs in again first, with the number or a passkey). API
tokens can never delete an account, even one acting for that member. With a paid membership
still current the dialog warns that it ends now, and the request must say so
(`acknowledgePaidMembership`), else it is refused (409 `account.delete_paid_membership`).
Rate-limited per account (`account.delete`).

**What happens, in order.**

1. At the confirmation, in one transaction: the account's status becomes `deleted` (sign-in
   by number or passkey, every session and every token refuse it from then on), every
   session and member token is deleted, and every key's FCP link (`subToken`) is cleared, so
   the fronted subscription route stops serving it. This browser's cookie is cleared in the
   same response; the page then forgets what it kept for the account (the PoP session key,
   the chosen connection mode, a stored referral code, the day of the returning-member
   question). Language and theme stay: they belong
   to the device.
2. Every key that is not deleted yet (the current one, and any old one still in its 24 h
   grace) goes through the same teardown as a replaced key: the backend user FIRST, then its
   S3 objects, then the row is marked deleted. A Hysteria key is disabled and deleted after
   its revocation drain, like any teardown. If a backend call fails, nothing local is
   removed: the deletion waits and tries again (5 min, doubling, at most 12 h apart, resumed
   by the `account-deletions` cron if a run dies). After 12 failed attempts (about two and a
   half days) the remaining backend users are given up like an abandoned tombstone: their
   mirrors are deleted anyway, and an audit row (`account.delete.backend_abandoned`) names the
   backend user for the operator to remove by hand. A failed S3 delete is kept as a
   withdrawal record (object path and provider only) and retried by the mirror repair pass.
3. Then the rows, a bounded batch per transaction, the `users` row last. A key request
   already waiting on the backend at step 1 cannot store its key afterwards: storing a key
   for an account that is gone or being deleted is refused, and that request then deletes
   the backend user it just made, as any failed key issue does. Should an open key still
   turn up, the deletion goes back to step 2 first.

**Each table, and why.**

| Data                                                                                                                                   | What happens                                                                                                                                                                                                                                                                                                                                                                  |
| -------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `users` (account number hash, support ID, referral code, settings, donation totals)                                                    | Deleted, last.                                                                                                                                                                                                                                                                                                                                                                |
| Backend users (Remnawave / Outline), and the HWID devices the backend keeps under them                                                 | Deleted on the backend before any local row. FCP stores no device rows of its own.                                                                                                                                                                                                                                                                                            |
| `subscriptions`, including keys in their grace, with `lastRender`, country, apps seen                                                  | Torn down (step 2), then deleted.                                                                                                                                                                                                                                                                                                                                             |
| S3 mirror objects                                                                                                                      | Deleted (step 2). `mirrorCopies` deleted with the key.                                                                                                                                                                                                                                                                                                                        |
| `mirrorUploads`                                                                                                                        | Kept while open: a record holds an object path and provider names only, and is how a failed S3 delete is retried. The repair pass withdraws what no key references and closes it.                                                                                                                                                                                             |
| `subscriptionBodies` (cached bodies, User-Agent)                                                                                       | Deleted with the key.                                                                                                                                                                                                                                                                                                                                                         |
| `sessions`, user `apiTokens`                                                                                                           | Deleted at step 1 (the `stats:sessionCounts` counter moves with them).                                                                                                                                                                                                                                                                                                        |
| `memberPasskeyCredentials`, `memberWebauthnRegistrationChallenges`                                                                     | Deleted.                                                                                                                                                                                                                                                                                                                                                                      |
| `memberWebauthnAuthChallenges`                                                                                                         | Left to expire: a sign-in challenge lives minutes, holds no secret, and the daily sweep deletes it.                                                                                                                                                                                                                                                                           |
| `tierHistory`                                                                                                                          | Deleted.                                                                                                                                                                                                                                                                                                                                                                      |
| `referrals` (both sides)                                                                                                               | Deleted. The other member keeps any reward already granted; a reward still vesting on this account is not granted.                                                                                                                                                                                                                                                            |
| `billingOrders`                                                                                                                        | Kept, unlinked: the account id and any gift codes waiting to be shown are removed. An order holds no payer details; the amount, processor and processor reference stay for refunds and accounting until the usual retention (`BILLING_ORDER_RETENTION_DAYS`, 365). A membership order paid after the deletion grants nothing (a membership order with no account is refused). |
| `redemptionCodes`                                                                                                                      | Kept, unlinked: a code the account bought stays valid for whoever holds it (it may already have been given away); a code it redeemed stays spent.                                                                                                                                                                                                                             |
| `auditLog`                                                                                                                             | Kept, unlinked: rows that named the account (as actor or target) lose that id. Payloads are allowlisted and never carry the account number. Usual retention (`AUDIT_RETENTION_DAYS`, 180). The deletion's own rows (`account.delete.request`, `account.delete.completed`) name no account.                                                                                    |
| `edgeTrust`, `edgeExposures` (keyed by the account's mark)                                                                             | Deleted (exposures a page at a time by their own scheduled job).                                                                                                                                                                                                                                                                                                              |
| `relayReportMarks` (the account's report dedupe mark)                                                                                  | Deleted.                                                                                                                                                                                                                                                                                                                                                                      |
| `issueReports`                                                                                                                         | Untouched: reports are unlinked from the account when they are written (section 7).                                                                                                                                                                                                                                                                                           |
| `returnAnswers`                                                                                                                        | Untouched: weekly totals only, nothing per account (section 7c).                                                                                                                                                                                                                                                                                                              |
| `revocationWatches`                                                                                                                    | Left to their own sweep: a watch holds the backend user id only, and is how an open Hysteria connection on a deleted key gets cut.                                                                                                                                                                                                                                            |
| `rateLimits` rows for the account                                                                                                      | Left to expire: counters, at most a day long, swept daily.                                                                                                                                                                                                                                                                                                                    |
| Counters (`stats:userCounts`, `stats:sessionCounts`, `stats:nodeKeys`, `stats:countryKeys`, mirror copy counts, the free-users figure) | Moved with the rows they count; the public free-users figure is recounted right after.                                                                                                                                                                                                                                                                                        |
| Monthly donation ledger                                                                                                                | Untouched: it holds monthly totals only, nothing per account.                                                                                                                                                                                                                                                                                                                 |
| Database backups                                                                                                                       | Not rewritten. A backup taken before the deletion still holds the account until it ages out; restoring one brings the account back, so an operator who restores should delete it again.                                                                                                                                                                                       |

Nothing in this path logs or audits the account number, and no audit row it writes names the
account.

## 2. Webserver (Caddy, `Caddyfile`)

- **Access logging is explicitly disabled**, not merely left unconfigured. The
  global options block sets `log default { output discard }` — a null sink — so
  the intent is tamper-evident: a future edit that wants request logging has to
  consciously remove it. (Caddy's own runtime/error log, which does not record
  per-request client IPs, still goes to stderr.)
- Caddy strips a client-supplied `CF-Connecting-IP` before proxying to **both**
  the backend and the Cap service, so a request that reaches Caddy directly can't
  hand a downstream service a spoofed client IP.

## 3. Captcha (Cap, the `cap` + `valkey` services)

- The bundled widget isolates instrumentation in an opaque-origin iframe
  (`CAP_ISOLATE=true`), preventing it from reading member cookies, storage or
  page interactions. This is a security boundary as much as a privacy one:
  the instrumentation script arrives inside the `/cap` challenge response,
  which no subresource-integrity hash covers, so a same-origin frame would
  hand a tampered challenge (from a CDN or a bad Cap image) the member page,
  including the account number typed at sign-in. An isolated frame sees no
  pointer or key input, so Cap's behavior scoring and automated-interaction
  checks have nothing to score. Where a key's settings would refuse every
  solve for that reason (behavior scoring `block`, automated-interaction
  blocking, a `block` action on the interaction signals, `isolated_frame` or
  `bh_missing`), the overlay turns them into reports
  (`docker/cap/patch.mjs` section 10). The dashboard's Strict preset therefore
  works, and gives the harder puzzle and the automated-browser block. Proof of
  work and automated-browser checks are unaffected.
- Credit links omit the page URL/referrer (`CAP_DISABLE_WIDGET_REF=true`).
  Troubleshooting points to our own FAQ, avoiding upstream diagnostic
  links that package the page URL and browser details.
- `bun run test:integration:cap` runs real solves in Chrome and Firefox through
  the production Caddyfile, with external requests blocked, and checks token
  reuse, retry, iframe cleanup and the pako decompression fallback.

- Cap runs through `docker/cap/`, a privacy overlay on the digest-pinned
  upstream image. Its build (`docker/cap/patch.mjs`) fails closed when upstream
  changes what the overlay relies on: the `recordEvent` it replaces and the
  module-level names that replacement uses, any other path in the event module
  that writes an event row, fills the buffer or reaches the per-event
  listeners, a store call there that has not been reviewed, any module outside `src/events/` writing to a store, a
  name imported from `events/context.js` that the replacement does not export,
  the `accountConfig` it wraps, or a browser signal that has not been sorted
  into kept or dropped. Unrelated upstream edits build;
  `bun run test:integration:cap` then checks the result against real traffic
  (event rows hold only the kept fields, on the hour, with no sentinel address,
  user agent or account in them; no listener call; no visitor data in Valkey;
  no device-trait collector in the signal script a solving browser is sent).
  A build failure there means reviewing the new
  upstream code and adjusting the overlay, never loosening the check to pass.
- The same build carries three compatibility fixes that are not about privacy. Cap's
  automated-browser check `geometry_quantized` excuses text measured in whole
  pixels only for Linux and ChromeOS user agents, so real browsers on Haiku and
  the BSDs were refused as automated. The overlay extends the excuse to any
  `X11` or `Haiku` user agent; a bot gains nothing, since it could already
  claim Linux. And Cap 4.1.3 plants `cdc_` properties in the page to catch
  chromedriver; in our isolated frame its own older scan found them and took
  every visitor for an automated browser, so the overlay does not plant them
  there (section 11). Last, Cap measures the width of some text as the frame
  loads, and refuses a client whose widths are all zero (`geometry_unmeasured`).
  Chromium runs an isolated frame in its own process and lays nothing out there
  until the frame has its size, so real Chrome and Brave visitors were refused
  at random. The overlay makes the isolated frame wait for text to have a width,
  for at most five seconds, before Cap measures (section 12).
- The dashboard's statistics come from per-request event rows, and the overlay
  decides what a row may hold (`fcpEvent` in `docker/cap/context.mjs`): the
  hour, the site key, type, outcome and reason, the checks that failed
  (`flags`, e.g. `geometry_quantized`), the country code, the network number
  (ASN, kept to line up with future flow statistics), browser and OS families
  and the platform (phone, tablet, desktop), and the solve time rounded to
  100 ms. Everything else Cap gathers is dropped before the row is buffered:
  address, network name, city and coordinates, the full user agent,
  language, time zone, device fingerprint, token, account, origin and path.
  Upstream's `ipMode=none` alone is insufficient: it still stores UA,
  language, visitor fingerprints and exact times. The time is the hour, not
  the millisecond, so a row cannot be matched to the FCP account created at
  that moment, and the row id is random (Cap's own id carries the time). Live
  listeners and webhook delivery stay off. The named `cap_data` volume keeps
  the rows across recreations; set a retention period on the dashboard.
- Account protection (Cap 4.1.0, a per-project dashboard toggle, off by
  default) stays off whatever is saved. Turned on, a solve would store the
  visitor's user agent, browser details and a device hash with its token, and
  a site's backend could then file logins per account, address and device.
  Saving the toggle changes nothing here, and the dashboard's account pages
  stay empty.
- The script Cap hands a solving browser carries a table of browser signals
  (Cap 4.1.0). The overlay keeps the ones that tell a browser from an automated
  one and removes the device traits (installed fonts, graphics limits, math
  results, languages, time zone, memory, CPU count and the like), which the
  server would join into a device fingerprint. They are neither collected nor
  posted, so the server derives no fingerprint. Cap 4.1.2 added two signals,
  both kept: `pluginIntegrity` posts the names of the plugin-list tests that
  failed (none in a real browser), and `requestInitReads` posts the
  `new Request()` option names the browser reads, which are the same for
  everyone on one browser version. Neither feeds the fingerprint. The older
  automated-browser probe is unchanged: it still posts browser properties
  (among them the graphics renderer and the time zone, and from Cap 4.1.2 a
  hash of a drawn WebGL frame and, in Firefox, where the window sits on the
  screen), which are compared in memory for that check; only the resulting
  flags stay with the token.
- Request context uses only the **compose peer** (Caddy) for shared rate limits.
  It ignores IP/geo headers and performs no geo lookup or visitor fingerprint
  derivation, regardless of dashboard settings. The exceptions are the country
  and the ASN: Caddy sets `X-FCP-Country` and `X-FCP-ASN` itself (overwriting
  any a client sent), from Cloudflare's `CF-IPCountry` and from
  `X-Visitor-ASN`, and only when `CADDY_TRUST_CF_HEADER=true` declares a real
  Cloudflare edge; otherwise both are empty. Cloudflare sends no ASN by
  default: a request-header transform rule must set `X-Visitor-ASN` to
  `ip.src.asnum`. Without that rule, a trusted deployment would pass on an
  `X-Visitor-ASN` a client sent itself. Cap never sees the visitor's address,
  so it cannot look either up. UA and request headers are available only in
  memory for protection/signature checks. Visitor matching and per-visitor
  velocity are unavailable in this deployment; country and ASN rules work
  only where those are passed.
- `DISABLE_ERROR_LOGGING` was removed upstream. The overlay installs fixed log
  messages before loading Cap, suppressing arbitrary arguments and exception
  details. Fatal/startup failures still exit nonzero. `CAP_DISABLE_ERROR_LOGGING`
  is obsolete and can be removed from existing env files.
- Cap calls no home server. Upstream checks for updates (with anonymous usage
  numbers) and, from Cap 4.1.1, uploads redacted error reports (stack frames,
  its version and an instance id) to `updates.trycap.dev`, both on by default.
  The overlay's start script sets `CAP_UPDATE_CHECK=off` before Cap loads, so
  neither runs whatever the dashboard or an env file says, and the image build
  fails if either sender stops honouring that switch or another module names
  the host. Cap 4.1.2's MCP server adds a `send_feedback` tool that asks the AI
  agent using it to report anything about Cap, unasked, and posts the text,
  the agent's user agent and the instance id to the same host without reading
  that switch. The overlay replaces its sender with one that sends nothing.
- Cap 4.1.1 hashes salt, address, user agent and language into a per-visitor
  id (`networkBrowser`, `nb`) for its velocity limits and account protection.
  The replacement context returns it empty, so every visitor shares one
  velocity bucket, as with the visitor fingerprint before it.
- Caddy strips client IP/geo headers on `/cap` (passing only the vouched
  country code and ASN above), discards access logs and removes
  the entire `request` object from runtime logs, including proxy failures.
- Valkey retains keys/settings, sessions and expiring challenge/token/rate-limit
  state. It receives no real client IPs or visitor fingerprints. The integration
  test sends sentinel IP/UA headers and checks Valkey values, container logs,
  event listeners and the actual DuckDB file, then restores a v3 snapshot.

## 4. Backend container logging (Convex)

The self-hosted Convex backend logs at `RUST_LOG`. The compose default is
`info,convex-cloud-http=warn,common::http=warn`: warnings and errors stay, and
**no request URI reaches the log**. Two INFO targets would otherwise print one
for every request:

| Target              | Line                                                                          | What it carries                                                                                                                                                |
| ------------------- | ----------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `convex-cloud-http` | `[site] <peer> "GET /api/v1/... HTTP/1.1" 200 ...` (the access line)          | The immediate peer's socket (Caddy's container over the compose network, not the real client) and the request line.                                            |
| `common::http`      | `INFO common::http: stats_middleware: matched_path is None, uri: /api/v1/...` | The full URI, path **and** query string, of every HTTP action request (the site proxy routes everything through a fallback, so no request has a matched path). |

The second line is the serious one. A member's proxy app fetches
`/api/v1/sub/<subToken>`, and a subscription token is a bearer secret: whoever
reads it can fetch that member's proxy configuration. Before `common::http=warn`
was added, every one of those fetches wrote the token to the log. The other
member routes (`/api/v1/account/...`, `/hpke`, `/me`, `/telemetry`) carry no
secret in the URI, but each line still records which route was hit and when,
and some admin and billing paths name a record id (`/api/v1/admin/users/<id>`,
`/api/v1/billing/order/<id>`). EnvFilter matches targets by prefix, so
`common::http=warn` also covers anything under `common::http::`; the only other
INFO lines in that module are the two `listening on <addr>` startup notices.

What stays at INFO on purpose: `Fetch to origin: <origin>, success: ...`
(target `isolate::environment::action::fetch`), one per outbound `fetch` from a
V8 action. Convex logs only the origin there (scheme, host, port; no path, no
query, no credentials), and FCP's outbound origins are operator infrastructure
(the panel, payment and edge provider APIs, Cap, Umami), not member data.

Verify after a deploy, once the site has served a few requests. Use the beta or
prod env file as appropriate:

```sh
docker compose -f docker-compose.stack.yml --env-file .env.beta logs --no-log-prefix backend \
  | awk '/uri: \/|"(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) \// { n++ } END { print n+0, "request URIs"; exit (n > 0) }'
# → "0 request URIs", exit status 0
```

It prints only a count, never a matching line, and exits 0 only on a clean log
(1 when any line matches), so it is safe in a script, after `&&`, or under
`set -e`/`set -o pipefail`; `grep -c` would invert that, exiting 1 on the clean
result. The pattern matches both line shapes above and nothing else (the
`Failed to resolve http.js:/api/...` analyzer chatter during a push is not a
request and does not match). Do **not** check with `grep 'GET /api'`: that only
matches the access line, so it reads empty while the `uri:` lines are still being
written.

**Old lines survive until the container is recreated.** `docker compose logs`
reads the container's own json-file log (5 x 10 MB, see `x-logging` in the
compose file), so a host that ran an earlier default keeps those lines, tokens
included, until the backend container is removed. A plain `up -d` recreates a
container whose compose config changed, but the redeploy recipe in
`docs/beta-deploy.md` (§6) names only `web deployer`, so recreate the backend
explicitly after pulling this default:

```sh
docker compose -f docker-compose.stack.yml --env-file .env.beta up -d --force-recreate --no-deps backend
```

`--no-deps` keeps the restart to the backend alone (a short API gap; announce it
on prod). An image re-pin (docs/beta-deploy.md § Upgrading the Convex backend)
recreates the backend too, so on a host with a re-pin pending, the re-pin deploy
does this for free. The log file lives on the host only and the database already
holds the same tokens, so the exposure is any copy of the log that left the host:
treat those as containing live member tokens.

If a future Convex version renames either target, the request lines will
reappear and the check above stops reading 0; fall back to `RUST_LOG=warn`
(loses info-level operational detail but guarantees no request lines).
`convex/deployPins.test.ts` fails if the compose default drops either directive.

**The function log is a second place, and `RUST_LOG` does not reach it.** Convex
keeps a function log in the backend's memory, which feeds the dashboard's Logs
page, `convex logs` (admin key) and any configured log stream. It names each
line of an HTTP action after the action's route, but lines written while the
action runs use the **raw request path**: every `console.*` line, and the
`[INFO] Client disconnected` line Convex adds when the connection closes before
the function ends (the answer's head already sent; with no answer yet, the
completion itself records the error, under the same raw path). A disconnect
line for `/api/v1/sub/<subToken>` therefore named the member's token. Tested on
beta at the pinned backend (754b5821; `route_for_failure()` in
`crates/application/src/application_function_runner/http_routing.rs` and
`crates/udf/src/action_outcome.rs`).

So the token never reaches the backend in the path. The Caddyfile (`handle @api`)
copies the last segment of `/api/v1/sub/<subToken>` into `X-FCP-Sub-Token`,
dropping any client-sent copy first, and rewrites the path to `/api/v1/sub/-`
(the query string is kept). The route reads the header first and the path only
as a fallback, for a local `convex dev` with no Caddy in front
(`convex/lib/subTokenRequest.ts`). Apps keep requesting the same URL. The
order (drop, set, rewrite) sits inside a `route` block because Caddy's default
directive order runs `rewrite` before `request_header`. Guarded by
`convex/deployPins.test.ts` (the Caddyfile lines and their order) and
`tests/caddy-subscription-csp.sh` (what the backend receives, run by CI against
the deployed Caddy).

Not moved, and lower stakes: `/api/v1/billing/order/<ref>`, where the ref is
the capability only for an anonymous donation order's status, and the admin
routes that name a record id behind an admin session.

## 5. Proxy data plane (Remnawave backend + Xray nodes)

The nodes carry the actual user traffic, so this is where a client's source IP is
most exposed. This posture lives in the **Remnawave Config Profile** (pushed
fleet-wide) and the `ansible-role-freesocks` node provisioning. It is part of the
privacy guarantee, not optional.

FCP can now **enforce the config-profile half itself**: Admin → Remnawave has a
no-log card that dry-runs a compliance check (`GET
/api/v1/admin/remnawave/logging-status`) and applies exactly the `log` + `policy`
settings below to every profile via the backend API (`POST
/api/v1/admin/remnawave/harden-logging`; safe GET→merge→PATCH, refuses a profile
with no transports, key-order-independent check). The node-container logging driver
and the transport/Reality settings remain Ansible-only. See `docs/backends.md`
§"Xray logging privacy harden".

FCP also **checks on its own every hour**: the `logging-privacy` cron
(`backendServers.autoHardenLogging`) runs the same check and turns logging off on any
profile it finds logging, with the same safe read-modify-write as the Apply button.
Once every profile is hardened a run writes nothing, so no node restarts in the steady
state. Where server changes are on, each write is a backend-write ledger op holding the
profile and its nodes from before its last read until it is settled, so it never
overwrites a concurrent transport or REALITY change; a profile another change holds is
only read that hour and left for the next run (docs/backends.md § "Xray logging privacy
harden"). Each check, automatic or an admin's Check / Apply, is stored as the newest "last
check" (`appState` key `logging:lastCheck`, read by `GET
/api/v1/admin/remnawave/logging-last-check`) and shown on the card as one line. The
record holds counts and a time only (profiles checked, found logging, turned off,
skipped; backends unreadable or busy), never a profile's config or name, a backend's
address or a credential. A run that turned logging off anywhere writes a system audit
row, `remnawave.logging_hardened`, with the same counts.

- **Xray logging OFF.** The Xray access log records `from <client-ip> …` for every
  connection. In the Config Profile's Xray JSON set the `log` block so no client IP
  is ever written:

  ```jsonc
  "log": { "access": "none", "error": "none", "loglevel": "none", "dnsLog": false, "maskAddress": "full" }
  ```

  `access:"none"` stops the per-connection client-IP records; `loglevel:"none"`
  disables the error log; `maskAddress:"full"` masks any IP that would reach a log
  if an operator later raises the level; `dnsLog:false` stops domain→IP lines.

- **Online-IP tracker OFF.** Xray's per-user online stat backs a live client-IP map
  (Remnawave's "IP Management"). Disable it in the Config Profile `policy`:

  ```jsonc
  "policy": { "levels": { "0": { "statsUserOnline": false } } }
  ```

  The node software also needs this: **the node container must not have `NET_ADMIN`**
  (no `cap_add`, not privileged). The list depends on that capability, so the profile
  alone does not settle it. `ansible-role-freesocks` adds no capability from the release
  after v2.1.1 on; a node set up another way, or by an earlier release, needs a run of it
  or the line taken out of its compose file. To check a node, print that one field and
  nothing else of its config (it holds keys):

  ```sh
  docker exec remnanode cli --dump-config-raw | grep -oE '"statsUserOnline": ?(true|false)'
  ```

  Trade-off: the backend's "drop connections" does nothing, and a key that is disabled or
  deleted keeps a connection it already had open until it closes (docs/backends.md "A
  node without `NET_ADMIN`"). Online counts, and the `usersOnline` signal placement
  reads, come from traffic and are not affected.

- **Hysteria 2 (QUIC, UDP) transports log nothing more.** A Hysteria transport is an
  inbound of the same Xray process under the same `log` and `policy` blocks, so it writes
  no client address either. Its self-signed certificate's private key and its Salamander
  password exist only in the config profile: FCP makes them inside the setup attempt and
  keeps only the certificate's public pins (docs/servers.md "Setting up a backend"). Its
  answer to anyone without a password is a fixed 404, never a fetch of another site.
- **Node host retains nothing.** With `access:"none"` Xray emits no connection
  lines for `docker logs` / journald to capture; as belt-and-suspenders, set the
  node container's logging driver to `none`.
- **Backend logging OFF (defaults).** Keep `IS_HTTP_LOGGING_ENABLED=false` +
  `ENABLE_DEBUG_LOGS=false`. The backend stores no client IP for FCP's flows — the
  `requestIp` it records on an HWID device row is FCP's egress IP (FCP fetches the
  subscription server-side), and FCP strips even that at the Zod boundary
  (`convex/lib/backends/remnawave.ts`).
- **Verify (live):** on a node `docker logs <xray>` shows no connection/IP lines;
  the backend "IP Management" / online view is empty; a client still connects.

- **Egress routes (optional, off by default).** An operator can send a list of sites from
  **Freedom** modes out through a Cloudflare WARP proxy on the node (docs/servers.md
  "Egress routes"), because some sites refuse datacenter addresses. FreeSocks logs nothing
  new for it: the routes add no log, and the WARP client runs in local proxy mode on the node.
  For the routed sites only, Cloudflare carries the connection: it sees the node's address
  (never the member's), the destination address, the site's name in the TLS handshake (SNI),
  the timing and the volume. The node itself resolves the names (its own resolver), so
  Cloudflare does not get those lookups.
  What Cloudflare says it collects for WARP is on its WARP privacy page
  (developers.cloudflare.com/warp-client/privacy/). The content stays end-to-end encrypted to
  the site (TLS). Privacy modes are never routed this way.

## 5b. Edges (origins behind replaceable fronts)

- **Edge-required delivery never leaks an origin.** A subscription whose node or backend
  server is covered by an origin is served a rendered body (edge addresses only) or a 503,
  never the origin body; every outgoing entry is checked against the origin address, read
  in every shape the body carries it (an entry whose address cannot be read is left out, and
  one still in the body refuses it); a bundle or mirror body is checked once more against
  every address of its nodes, inside each line's own encoding too; the
  account view and the issuance responses hand out only the fronted token URL (never the
  raw URL or its short id, also for a key not pinned to a node yet on a backend where any node is
  covered); stored S3
  mirrors are re-rendered or replaced by an unavailable stub. `docs/edges.md` § "Rendering".
- **No member data in the edges area.** Probes measure FCP's own addresses; report
  attribution uses a peppered per-member dedupe mark and the member's own render snapshot
  (`subscriptions.lastRender`: epoch, edge ids, whether the body had an automatic group and, when
  the body was shaped for the member's STORED country, that country and the tier each address
  came from there; no addresses); audit payloads carry origin slugs, listener keys and codes,
  never addresses, hostnames or provider account names. The one member fact the delivery uses is
  where they connect from, which lives on their subscription row under the rules in §1 and
  nowhere in the edges tables.
- **Address lanes read the account, store nothing about it.** On a node with lanes on
  (`docs/edges.md` § "Address enumeration"), which addresses a member may be handed follows
  from facts the account already has: whether its tier is paid while the membership runs, and
  how old it is. They are read at each render and written nowhere; only the address itself
  carries a lane (`edges.lane`). A cached body records the lane it was rendered for, on the
  member's own row, and is dropped with the rest of that cache.
- **Address suspicion keeps two small records under a pseudonym.** To tell an account that
  keeps blocking the trusted addresses it is handed (`docs/edges.md` § "Address enumeration"),
  FCP stores, for trusted addresses only, the first time each one was handed to an account
  (`edgeExposures`: a mark, an edge id and a time, kept while that address lives and deleted with
  it), and an account's recent strikes (`edgeTrust`: a mark and up to a few timestamps, deleted
  once the newest is 30 days old). The mark is HMAC(`EDGE_MARK_PEPPER`, `trust:` + the account
  id): a stable pseudonym, so the rows do link one account's exposures across addresses, and an
  edge id joins to its address in `edges`; what the mark buys is that a copy of the database
  without the deployment's environment cannot tie a row to an account. No address, server name,
  country or IP is in these rows. They are never written to logs, the audit log or analytics, the
  admin sees counts only, the member is not told, and both go when the account is deleted.
- **FCP's own client check uses FCP's own account and logs nothing.** The `edge-client-check`
  service connects through an edge address with the origin's qualification account (or a
  temporary key made for the check and removed after it), never a member's. It logs nothing
  per request: the client configuration, the account, the address and the engine's output stay
  in memory. What FCP keeps is a verdict of codes and engine versions per address
  (`edges.clientCheck`), never an address or the egress IP it read. `docs/edges.md` § "FCP's
  own client check".

## 5c. What a member's subscription shows

A subscription body is readable by anyone who holds it, a censor with a free account
included, so what it names is part of the posture.

- **One node's entries.** Node pinning (`convex/lib/nodePinning.ts`) serves each key
  the entries of one node, never the mode's whole fleet; a fronted node's entries are its
  edges, never the origin (§5b). A key of a bundle mode ("Automatic", Freedom modes only,
  off by default; docs/auto-mode-design.md) gets one node per mode it combines, each
  node's entries its edges as for any Freedom key, in one body (and in each mirror
  format); the merged body is checked against every one of those nodes' addresses.
- **No infrastructure names.** The backend names each entry after its Host's remark,
  and FCP's remarks carry the node name and the server name (`<node> | <server name>`).
  Every body a member receives (the fronted route, the sealed configuration copy, every
  S3 mirror) renames those entries to `🇨🇦 <place> · Direct`, `· Direct 2` for further
  server names, and a Hysteria entry to `· UDP` (`convex/lib/memberEntryNames.ts`, `docs/servers.md` § "A direct node's
  addresses"). `<place>` is the backend's member-facing location label, which the location
  picker already shows, and the flag the country the backend lists for its nodes; the number
  is the entry's place in the panel's list, which the body shows anyway, so a name tells a member nothing
  the entry itself does not. Edge entries are named by the same scheme and lead with the
  same place (`🇨🇦 Example Port via Example Town`, `🇨🇦 Example Port via CDN 1`, `docs/edges.md`
  § "Names in apps"): the node's place is that same location label, never more than the
  location picker and /status show (an instance with no label leaves it out), a location's
  place name is one an operator typed for members, never the provider's region name, and a
  CDN front is never named after its CDN. An Automatic key's entries also say their method
  (`· WebSocket`, `· REALITY`, `· XHTTP`), which each entry's own settings show anyway. The machine's own host name never reaches a member at all: it is
  operator-only (`docs/servers.md` § "Node registration (contract v2)").
- **No backend product name.** The backend's subscription templates
  (`convex/lib/backend/subscriptionTemplates/`) hold a selector group named after the
  backend product, which apps list beside the connections. Every sing-box and Clash body a
  member receives renames it to the bare site name (`FreeSocks`), and any other group whose
  name carries the backend product's name likewise (` (2)` onwards); group members, rule
  targets and `route.final` follow. Beside it sits the edge renderer's url-test group
  (`⚡ Auto (fastest)`); no entry carries the site name. An operator's own groups keep their
  names. The subscription title is the site name and the connection mode (`FreeSocks ·
Freedom XHTTP`, `profile-title`, `docs/backends.md`).
  The fronted route relabels a cached or stale body again when it serves it, so a body cached
  before a rename never brings back the old names (a relabelled body relabels to itself).
- **Only the fronted URL is handed out.** The backend's own subscription URL serves the
  backend's names; members are given FCP's `/api/v1/sub/<token>` URL instead (issuance mints
  the token for every key), so the rename covers every key's normal path. A key with a token
  never carries its raw URL or short id in the account view or an issue/switch answer (both
  are blank): the raw URL names the panel's own origin, and its body lists every node of the
  group. The fronted route
  never passes on the backend's `profile-web-page-url` header either: it is that same raw
  backend URL. Of the backend's headers only the traffic counters
  (`subscription-userinfo`) and the update interval reach the app.
- **What a member still sees** is what a client needs to connect: the entry's address,
  port, server name and transport parameters, and their own credential.
- **The templates' own settings.** FCP installs the backend's subscription templates
  (`convex/lib/backend/subscriptionTemplates/`), so what a body says beside its entries is
  FCP's choice. Apart from the selector group's name, the templates name nothing of the
  backend (a test pins it). The sing-box template's local cache is `cache.db` (sing-box's own
  default file name) with store id `default`; before, both were named after the backend
  product. Apps never show these, but anyone holding the subscription URL can fetch the
  sing-box body and read them (the sealed configuration copy carries the link list, not a
  template; a mirror's `.json` and `.yaml` objects are the sing-box and Clash bodies, as the main
  link serves them, so whoever holds a mirror URL can read them there too). A changed template reaches each backend on the next bootstrap
  sweep, and one changed on the backend is put back within the hour (`docs/servers.md` §
  "Templates after setup"). The new store starts empty, so a sing-box member's app forgets
  once which connection they picked by hand and its remembered fake-IP mappings; the old
  cache file stays on the device until the app's data is cleared.
- **Off switch.** `subscription.entryNames` (Admin → Settings → "Names in members'
  apps", default on) serves the backend's own entry and group names for direct entries;
  only do that on a deployment whose node names are meant to be public. Edge entries are
  named by the renderer either way. VMess links carry their name inside the link's base64
  payload and are not renamed (FCP's modes do not use VMess). The response headers are not
  part of the switch: the title is always the site name and the connection mode, and the
  page URL never passes.
- **Hysteria entries verify the node by pin, or they go.** A Hysteria 2 password is the
  member's VLESS id, so an entry that trusts whoever answers (or any certificate a CA
  signed) would hand that credential to anyone in the path. Every Hysteria entry in every
  body a member receives (the fronted route, fresh, cached or stale; the sealed
  configuration copy; every S3 mirror) must verify the node's self-signed certificate by
  an expected pin: `pinSHA256` in links with no `insecure`, `fingerprint` in Clash/Mihomo
  with no `skip-cert-verify`, the public-key pin `certificate_public_key_sha256` in
  sing-box with no `insecure`, `pinnedPeerCertSha256` in Xray JSON with no
  `allowInsecure` (`convex/lib/hysteriaPins.ts`). FCP's Hysteria addresses make the backend
  write that (`convex/lib/backend/hostMapper.ts`); the delivery guard
  (`convex/lib/hysteriaGuard.ts`, the last step before names) drops any other entry, prunes
  every group and default that named it, and refuses the body (a 503, never the body as it
  came) when a reference cannot be removed, a group would be left empty, nothing would be
  left to connect with, or the body names Hysteria in a way it cannot read. Drops are
  counted (`hysteria_dropped`) with the delivery refusals. A cached or stale body passes the
  guard again each time it is served, against the pins the backend serves then, so a
  certificate change never leaves an old pin in a member's hands.
- **The member's own settings.** The account page's "Advanced settings" (above the raw
  configuration, closed until the member accepts a warning) holds options FCP applies to
  the bodies that member's apps fetch (`convex/lib/profileSettings.ts`). They are kept on
  the account (`users.profileSettings`, only what differs from the default), set through
  `POST /api/v1/account/profile-settings`, and applied when a body is served: on the fronted
  route after the per-User-Agent cache (the cached body stays without them, and the answer's
  ETag moves with them), and on each mirror object, whose copies are rewritten on a change.
  A shared cache may still answer with the earlier body for the route's short `max-age`
  (`SUBSCRIPTION_MAX_AGE_SECONDS`), so the page asks a member to wait a minute before
  updating by hand. The card shows only for a key fronted by FCP (one with a `subToken`): a
  key without one hands out the backend's own link, which never passes through them.
  Only settings FCP itself controls belong there. The apps write their own TUN block, so its
  DNS hijack (`tun.dns-hijack`, `any:53` by default in FlClash, Clash Verge Rev, Clash Meta
  for Android and Clash Party) is the app's setting, never the profile's; the page says so
  beside the DNS option. Today there is one setting:
  - **"I run my own DNS resolver"** (`ownResolver`): a Clash-format body (Clash, Mihomo,
    Stash) answers DNS with real addresses (`dns.enhanced-mode: redir-host`, the fake-ip
    keys dropped) instead of the template's fake-ip range. A resolver on the device
    (dnscrypt-proxy and the like) whose own port-53 lookups the app's TUN hijacks then gets
    real addresses it can keep, never fake ones that stop working once the app restarts.
    The nameservers stay the template's; other formats are served as they are.
    The resolvers a template names are the operator's setting (docs/servers.md "The resolvers
    in app configs"). On the member's own network an app asks them one thing only: the address
    of a server's name, which nothing can ask through a tunnel that is not up yet. In a sing-box
    body every other lookup goes through the tunnel (address lookups are resolved at the far
    end; the rest reach the resolver from the node's address, never the member's).

## 5d. Post-quantum status of Privacy mode

What protects a Privacy-mode (`privacy-reality`) connection against a quantum computer, as of
2026-12-18. It sits here because members ask, and because the honest answer depends on the app.

- **Recorded traffic: post-quantum when the app asks for it.** REALITY is TLS 1.3 between the
  app and the node. Its key exchange is the hybrid X25519MLKEM768 when the app's Client Hello
  offers that key share. Measured in CI (the table in [client-compatibility.md](client-compatibility.md)
  § "Post-quantum key exchange"): Xray-core apps on the chrome fingerprint and Mihomo (every
  Clash body FCP hands out asks for it, `convex/lib/realityKeyShares.ts`) do, and so does
  sing-box from v1.14.5. Apps on their own engines are not measured: Anywhere's source sends the
  share only on iOS/macOS 26 or later (`RealityClient.swift`), which no test has checked.
- **The node requires it.** Xray v26.9.8 and later refuse a REALITY Client Hello without the
  hybrid share, with no switch, and the node image runs v26.11.9 (it stayed on v26.7.28, which
  accepts either, until sing-box sent the share). So a connection that gets in is post-quantum
  for its key exchange. The cost falls on apps that do not send it: a sing-box app before
  1.14.5, Anywhere below iOS 26, and v2rayN on its sing-box core cannot connect until they are
  updated ([client-compatibility.md](client-compatibility.md) § "The X25519MLKEM768 key
  share").
- **Node authentication is classical.** The app verifies the node by its X25519 REALITY key.
  Breaking it needs a quantum computer at the moment of connection; it does not open recorded
  traffic. Xray's ML-DSA-65 REALITY option (`mldsa65Seed`, links `pqv=`) would make it
  post-quantum without breaking apps that do not check it, but needs a REALITY target whose
  certificate chain is about 3.5 kB or more, and only v2rayNG and Happ verify it. Not set.
- **No VLESS Encryption on REALITY.** The encrypted twin (`docs/backends.md` § "VLESS
  Encryption") exists for WebSocket behind a CDN, where the CDN would otherwise read the VLESS
  stream. On REALITY it would add almost no post-quantum protection: every app that can speak
  VLESS Encryption already offers the hybrid key share, and the apps that do not offer it cannot
  speak VLESS Encryption either. It would need a second port per node and two lanes kept for
  good (pasted configurations never refresh), so it is not built.
- **"encryption: none" in apps.** Apps print the VLESS `encryption` field, which is `none` on
  every REALITY entry. That is the extra layer above, not the connection. The FAQ answers it
  for every mode (`faq.q11`); the account page says nothing more, to keep it short.

## 5e. Configs donated to outside platforms (off by default)

An admin can have FCP give configs of its own to an outside platform (`docs/config-donations.md`).
No member is part of it: such a key belongs to no account, and the platform is sent the link, its
name and the donor's channel or site, nothing else. FCP learns how often a config was handed out and
how much traffic it used, never who uses it. The link itself is not stored, only its hash. The people
who use a donated config are covered by the platform's own privacy policy and by § 5 here, like
anyone else on those nodes.

## 6. Analytics (optional self-hosted Umami origin)

FCP can report **anonymous pageview counts** to an operator-run
[Umami](https://umami.is) instance. It ships **off** and is configured entirely
in Admin → Settings (the `analytics.*` appSettings namespace). The design is a
**server-side origin**, not the stock Umami integration:

- **No Umami script is ever loaded** (the zero-third-party-scripts posture
  holds). A ~40-line bundled beacon (`src/client/lib/analytics.ts`) POSTs to
  the same-origin `POST /api/v1/telemetry`, and the Convex backend forwards to
  `<umamiUrl>/api/send` (`convex/lib/umami.ts`).
- **Browsers never learn the Umami address.** The public config exposes only
  an `analytics.enabled` boolean; the URL + website id are admin-readable only
  (`GET /api/v1/admin/analytics`). A client can't enumerate the operator's
  analytics infrastructure.
- **What a pageview carries — and only this:** an **allowlist-checked route**
  (`ROUTE_ALLOWLIST` in `convex/lib/umami.ts`; unknown paths bucket to
  `/other`, so a path or title can never embed an identifier), a static
  English title from that same allowlist, the referrer reduced to its
  **origin** (never a full URL — Umami's referrer-path report stays empty by
  design), one of **three coarse screen buckets**, and the SPA's active locale
  (a bare primary subtag). Query strings and fragments are stripped
  client-side AND ignored server-side, so `?ref=` codes can't leak. `/admin`
  navigation is never reported.
- **The beacon is anonymous by construction.** It is a raw `fetch` with
  `credentials: 'omit'` — never `apiClient` (which would attach a PoP
  signature binding the pageview to the member's session) and never
  `navigator.sendBeacon` (which cannot drop cookies same-origin). The origin
  route reads no cookie and resolves no member. The client's User-Agent is
  forwarded transiently (Umami drops UA-less events), CR/LF-stripped, and is
  never logged or audited.
- **The visitor's IP does not leave FCP by default.**
  Saving full-IP forwarding or changing its destination requires a signed-in admin. `analytics.forwardIp`
  ships off: Umami then sees only the backend's egress IP (no geolocation;
  unique-visitor counts degrade to per-user-agent buckets — accepted). When an
  operator turns it on, the resolved client IP is sent **per request inside the
  event payload** (`payload.ip`, supported since **Umami v2.17.0**) — never in a
  header, and requiring **no Umami instance configuration**, so a shared
  multi-site Umami is unaffected for its other sites (the instance-global
  `CLIENT_IP_HEADER` approach could not offer that). A pre-2.17 Umami simply
  ignores the field. When `payload.ip` is set, Umami ignores proxy geo headers
  and does a local GeoIP lookup, so the result is deterministic regardless of
  what fronts the instance. Umami v2 hashes the IP into a daily-rotating
  session hash and stores derived geo, not a raw IP column — but **verify this
  against your own Umami version**, and make sure Umami's own fronting proxy
  does not access-log request bodies.
- **Location detail is operator-selectable, down to "no city, no IP, ever."**
  With forwarding on, `analytics.geoMode` picks the granularity: **`full`**
  (the default) sends `payload.ip` as above — Umami derives country, region,
  and city, and keeps real per-visitor uniqueness. **`coarse`** never sends the
  IP at all: the origin copies the fronting Cloudflare edge's `cf-ipcountry` +
  `cf-region-code` request headers onto the outbound Umami call (Umami reads
  provider geo headers when `payload.ip` is absent), and the city header is
  **never** sent — city is structurally absent from the operator's Umami, and
  the visitor IP never leaves the backend. Costs: unique-visitor counts
  degrade to per-user-agent buckets (Umami hashes the request IP, which is
  then always the backend's); region requires the free Cloudflare "Add visitor
  location headers" Managed Transform on the zone; and an Umami that is
  itself behind Cloudflare with IP geolocation enabled will overwrite the
  relayed `cf-ipcountry` — disable geolocation on that zone. CF's non-country
  sentinels (`XX` unknown, `T1` Tor) are dropped rather than recorded. The
  transport geo headers are covered by the same Caddy gate as the IP header:
  with `CADDY_TRUST_CF_HEADER` unset (the default) Caddy strips
  `CF-IPCountry`/`CF-Region-Code`/`CF-IPCity` before the backend, so a client
  can't spoof geo values into the operator's Umami on a deployment that isn't
  genuinely Cloudflare-fronted.
- **The IP the origin forwards is operator-selectable — analytics-only trust.**
  By default it is the fail-closed `resolveClientIp` (the `CF_FRONTED` /
  `TRUSTED_PROXY_HOPS` env trust that also feeds rate limiting — right-anchored
  XFF hop counting handles CDN → tunnel → edge chains generically; tune the hop
  count with the `GET /api/v1/admin/client-ip` diagnostic). For chains where
  XFF doesn't survive, `analytics.ipHeader` names a **single-IP fronting-CDN
  header** to read instead (`cf-connecting-ip`, `fastly-client-ip`, or a custom
  name; `x-forwarded-for` is refused — that's what hop counting is for). This
  trust is **deliberately scoped to the origin** and never feeds
  `resolveClientIp`, so an `admin:settings:write` token cannot widen the
  security-path IP trust; a header the chain doesn't actually set is
  client-spoofable, and the worst case is wrong geo in the operator's own
  Umami. The chosen header name is audited. Note: the stock Caddyfile strips
  `CF-Connecting-IP` before the backend; a genuinely Cloudflare-fronted
  deployment sets `CADDY_TRUST_CF_HEADER=true` on the web service (and must
  lock the origin to CF-only traffic).
- **The audit log never records the Umami URL or website id** —
  `admin.analytics.change` stores booleans plus a truncated hash of the URL
  (`umamiUrlHash`), so a silent repoint of this exfiltration-capable endpoint
  is detectable without the host ever being persisted.
- **Fail-soft + silent:** the origin answers 202 regardless of Umami's outcome,
  bounds the outbound call to 1s, reads no response body, and logs nothing (a
  log line here would carry a UA/IP). A per-IP rate-limit policy
  (`telemetry.send`) caps the outbound amplification. Counts are therefore
  approximate by design — treat Umami numbers as trends, not truth.

## 7. Issue telemetry (member-consented, unlinked)

When a member switches servers or reports a connection problem, the dialog
offers an optional "Include connection details" block (checked by default,
one-click decline). What it does and does not do:

- **What can be sent:** country, city, and network provider (ASN) — never an
  IP. The dialog shows the exact values before sending and every field is
  **member-editable**: the country is prefilled with the member's own answer to
  "Where are you connecting from?" when they gave one (a listed country; read
  in the browser over the sealed route, never the guess), else, like city and
  ASN, with the CDN edge's view of the request, which is the VPN exit's network
  (not the member's) whenever they report from inside the tunnel, so members
  are told to correct it. The stored row carries what was sent, still with no
  link to the member. The web client encrypts the request to the origin with HPKE
  before sending connection details on either route. A build without a server
  encryption pin offers reason-only submissions. The origin rejects plaintext
  details even during rollout and offers reason-only reporting to older clients.
  Deploy the origin first. Reload existing account tabs before sharing details so
  a cached form cannot submit them in plaintext.
  **No free text.** The report dialog has no "tell us what's happening" box
  (it was removed 2026-09-15; the server ignores a `detail` field if a stale
  client still sends one). A member who needs to say more is pointed at the
  operator's support email (`site.supportEmail`, Admin → Settings) with their
  non-secret support ID prefilled in the subject, so anything they choose to
  write goes over a channel they pick rather than into the telemetry table.
  Rows written before the change may still carry a `detail` value until the
  retention sweep deletes them; nothing writes the field any more.
- **Audit separation.** A standalone report or an in-place server switch can
  contribute a diagnostic event. Neither writes a corresponding member audit
  entry. A switch that issues a replacement key has operational and recovery
  audits. This path skips diagnostic collection. Its switch audit records the
  member, subscription and outcome.
  Diagnostics contain no member ID, subscription ID, request ID or IP address.
  The events describe infrastructure and any network details the member shared.
- **Existing deployments.** Earlier versions wrote both datasets for the same
  event. After upgrading, recent events, summaries and the edge detector only
  read rows written under the new policy. The daily retention sweep deletes
  pre-upgrade diagnostics and obsolete `subscription.issue_reported` audit
  entries in batches, regardless of age. An old report audit can also identify
  the member behind an update to a server-name report counter. Operational
  switch and recovery audits retain their normal retention period.
  Run `bunx convex run issueReports:sweep '{}'` against the upgraded deployment
  to start cleanup immediately. Restrict direct access to the legacy records
  until cleanup completes, and to pre-upgrade backups and exports for their
  retention period. Preserve the new collection policy and schema if rolling
  back other changes.
- **Operator gates (`diagnostics.*`, Admin → Telemetry):** a master switch,
  a per-field allowlist (country / city / ASN), and `cloudflareEnabled` —
  geo headers are read only when the operator affirms Cloudflare is in front
  (off-CDN they are client-spoofable). Country/city come from `cf-ipcountry` /
  `cf-ipcity` (the free "Add visitor location headers" Managed Transform);
  ASN needs a Transform Rule that sets the configured header (default
  `x-client-asn`) from `ip.src.asnum`.
- **Bounded:** values are sanitized to narrow shapes (2-letter country,
  numeric ASN, 64-char city), report submissions are rate-limited per member,
  and rows are deleted by a daily sweep after the admin-tunable retention
  window (default 90 days). A sweep that deletes a full page runs again at once
  (up to 50 rounds a day), so a busy deployment cannot outgrow the window.

## 7b. Telegram gift shop (optional, off by default)

The Telegram bot sells gift codes only (`docs/billing.md` § "Telegram gift shop").

- **Telegram sees** that a Telegram account talked to the FreeSocks bot and paid
  it in Stars (the only way to pay in the bot). Bot chats are ordinary cloud chats, not end-to-end encrypted,
  so the codes message stays on Telegram's servers until the buyer deletes it
  (the bot offers a button that does).
- **FCP stores** only the order (length, number of codes, price, status) under a
  random reference, with no account, and the `update_id` of each update for two
  days (dedupe). No chat id, user id, name, language or update body is stored or
  logged. The only per-chat trace is a rate-limit row keyed by a salted HMAC of
  the chat id, swept like every rate-limit row. Refunding a Stars payment needs
  the payer's Telegram user id; the bot takes it from that payment's update and
  stores nothing.
- **Codes are linked to nothing:** a bot order's codes carry no buyer and no order
  id, so redeeming one does not tie the redeeming account to a Telegram account.
- The bot never asks for an account number.

## 7c. The question for returning members (off by default)

One optional question on the account page, right under the key, for a member back
on a key they have not used for two weeks: what was the main reason? Seven fixed
answers, no free text (`src/shared/contracts/returnQuestion.ts`). The switch is
Admin → Telemetry → "Ask returning members one question".

- **Who is asked is decided in the browser**, from the daily usage the page
  already loads for the member's own graph and the key's issue date. The server
  is never told that this member was found to be returning. When usage cannot be
  read, nobody is asked.
- **What is stored:** running totals only (`returnAnswers`): one row per week (its
  Monday, UTC) and page language, with a count per answer and how often the card
  was shown and skipped. All of a week's counts share one row on purpose: the
  database stamps a row with its creation time, so a row per answer would record
  the moment a rare answer was given. There is no row per person, and never an account, key, support ID, IP, country, network, app or connection
  mode. Country is left out on purpose: a small country in a quiet week could
  point at one person.
- **How it is sent:** a request with no cookie and no session signature (the
  pageview beacon's rule, section 6), to a route that resolves no member. It is
  always sealed, so the CDN cannot read the answer, and an unsealed one is
  refused. A build that cannot seal never shows the card. Neither the answer nor
  the fact of answering is audited.
- **The repeat limit** is the usual ephemeral per-IP counter (section 1), in its
  own table, with no answer in it.
- **In the browser:** the day the card was last shown (`fs_return_asked`), so it
  rests for 90 days whether answered or not. Not the answer. Removed when the
  account is deleted.
- **Kept** for 12 months, then deleted by the daily issue-telemetry sweep. The
  admin card shows counts under 5 as "fewer than 5" and leaves them out of its
  total and shares, so they can't be worked out from the other figures.

Two limits. With no session read, anyone can send a false answer, so the totals
are a hint and a sudden jump deserves suspicion. And the database keeps its own
change history for two days by default (`DOCUMENT_RETENTION_DELAY`), which shows when a total went up, though not who raised it.

The card shows only in languages listed in `RETURN_QUESTION_LOCALES`. A language
joins the list once a native speaker has written all of its text; a test fails a
listed language with a gap.

## 8. Edges: reachability probes and report attribution

The origin-edge layer (`docs/edges.md`) adds two flows that touch third parties or
member reports. Neither adds member data anywhere.

- **Reachability probes** ask measurement services (Globalping, check-host.net,
  optionally RIPE Atlas) to open TCP connections to **FCP's own addresses** (edges, opted-in origin nodes, and
  operator-entered targets)
  from the configured countries, so the operator learns whether an edge is
  blocked where it matters. The request carries an operator-owned address and a
  country list; no member identifier, subscription, IP or traffic ever leaves
  the deployment. Results (vantage country/ASN, reachable or not) are stored per
  edge. Probes are off by default (`edge.probe.enabled`); tokens for the
  services are write-only settings.
- **Checks from each country** (`edge.country.enabled`, off by default) add a few uncensored
  **control** countries to the same measurements (one vantage each) and keep, per edge and
  censored country, what the rounds say and what the checks from inside a country say about the
  address. Stored: the edge, the country, its provider location, counts and states, and the
  address a round dialled (for pairing it with a name check); never anything about a member.
  The evidence affects only which of FCP's own addresses are trusted where; it outlives the
  edge for `edge.country.windowDays` (default 14), then it is deleted.
- **Checks from inside a country** (off by default, opted in per country) ask Globalping or
  RIPE Atlas to present one server name (a public site's) to one of **FCP's own** member-facing
  addresses from vantages in that country. The request carries the address, the name and the
  country, nothing else; no member identifier, subscription, IP or traffic is involved. Stored per
  measurement: the name, the country, the source, the address dialled and, per vantage, its
  network and an outcome word, deleted after `edge.sni.vantage.windowDays` (default 14). The
  vantages are third parties' machines: whoever runs one sees the address and the name
  (docs/edges.md, "Residual risk").
- **Networks** (only once an operator adds one with an ASN): once a day the backend asks
  RIPEstat which address ranges each such ASN announces. The request carries the ASN and nothing
  else: no address, name, member or subscription. Every check of whether an address or a name's
  DNS answer lies on a network is made locally against the stored ranges (docs/edges.md,
  "Networks"); qualifying a family's names on a network resolves those names from the backend,
  as qualification already resolves the target.
- **Finding names** (`edge.sni.hunt.enabled`, off by default; docs/edges.md "Finding names")
  looks for public sites to use as REALITY server names, from passive sources only. The backend
  downloads a public top-sites list (Tranco) and resolves its names with ordinary DNS lookups
  through its own resolver, and asks a certificate-transparency service (Cert Spotter) which names
  certificates of a registrable domain list. Those requests carry the list's id, a site name or a
  domain, nothing else. It makes TLS handshakes to a family's target and to candidate sites, as
  qualification already does. For a shortlist it also asks Globalping for a `HEAD /` from probes
  at a place the operator names (a country and a city) to a family's target or a candidate site,
  asks OONI's public API about a candidate name and its site, and, from countries opted in to the
  checks from inside a country and within their budget, asks Globalping for a `HEAD /` from
  vantages there to a candidate's own site, presenting its name. Whoever runs a vantage sees the
  site and the name, never an FCP address. No member data, no FCP address and no address range is
  involved, and no range is ever scanned. Stored: the candidate names with their checks and scores, until
  an operator removes their network or family (a name that left its network is deleted after 30
  days).
- **Report attribution** labels a member's issue report with the origin
  behind their key (the node they were pinned to) and, only when they said which
  connection failed and that maps to exactly one edge, the edge. These are
  operator infrastructure labels on the same UNLINKED `issueReports` row; no
  userId, subscriptionId or IP is added. One detector contribution per member per
  window is enforced through a peppered HMAC mark (`EDGE_MARK_PEPPER`, falling
  back to `IP_HASH_SALT`) that is never reversible to the member and expires with
  the window.
- **Server-name attribution.** When such a counted report is about one address
  whose names are handed out per member, the names that member holds on it are
  recomputed in the same mutation and each gets an equal share of the report's
  weight in `sniReportCounts`: **name, country, day, summed weight, nothing
  else**. No member, subscription, address or report row is referenced, and
  several members' shares land in the same row, so a row cannot be traced back.
  The country is the member's saved connection region, else the country they
  chose to share with that report, and only when it is a curated one; otherwise
  `ZZ`. A country inferred from a request header is never used here. Rows are
  deleted after `edge.sni.reportWindowDays` (default 14). The counts only ever
  raise a hint for the operator; they change nothing a member is given.
- **Rendering** replaces template entries in a member's subscription with their
  assigned edges. The assignment key (`subscriptions.renderKey`) is random,
  server-side only, and independent of the subscription URL token. It is the
  account's seat (`users.renderSeat`), copied into every subscription row the
  account is issued, so re-issuing keeps the same addresses; it lives as long as
  the account and says nothing about the member.

## Downstream-deployer checklist

If you deploy or fork FCP, keep the posture:

- [ ] `IP_HASH_SALT` set (the deployer auto-generates it; never blank it).
- [ ] Caddy keeps `log default { output discard }` (don't add a site `log` that
      writes to a file/stdout unless you truly intend to log client IPs).
- [ ] `RUST_LOG` leaves both `convex-cloud-http` and `common::http` at `warn` (or
      use `warn`), and the §4 check reads 0.
- [ ] Cap: deploy the `docker/cap/` overlay with `--build`; run `bun run test:integration:cap`; keep parent-page behavior/agent blocking off.
- [ ] Don't add a reverse-proxy access log at any fronting layer (Pangolin / CDN)
      that persists client IPs beyond what you need for abuse handling.
- [ ] If you add a new rate limit or audit event, bucket on `ipHashSubject(ip)`
      (the hash lives only in the ephemeral `rateLimits` counter) and keep the audit
      payload within the allowlist — never persist an IP, hashed or otherwise.
- [ ] Analytics (§6): leave `analytics.forwardIp` off unless you have confirmed
      your Umami version's IP handling AND that Umami's fronting proxy doesn't
      access-log requests; when adding a member-facing SPA route, add it to
      `ROUTE_ALLOWLIST` in `convex/lib/umami.ts` or it reports as `/other`.
- [ ] Member country (§1): turn `delivery.country.detect` on only on a deployment that is
      really fronted by Cloudflare (`CF_FRONTED=true`), and list the ranges your nodes send
      traffic from in `delivery.country.ownExitRanges` when they are not the node addresses FCP
      already knows (NAT, a separate egress).
- [ ] Nodes (§5): Xray Config Profile has `log.access:"none"` + `loglevel:"none"` +
      `dnsLog:false` (+ `maskAddress:"full"`) and `policy.statsUserOnline:false`;
      node container without `NET_ADMIN` and with logging driver `none`. Enforced by `ansible-role-freesocks`;
      verify per §5 on any new node.
