# Config donations

FCP can give proxy configs to outside platforms that pass them on to their own users. The first one
is [MahsaServer](https://www.mahsaserver.com), the pool behind the MahsaNG and MahsaVPN apps. Not to
be confused with money donations (`docs/billing.md`).

Admin → Services → **Config donations**. Off until an admin saves a token, picks nodes and switches
the platform on. No env vars.

## What an admin sets

| Setting                      | What it does                                                                                                             |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| API token                    | From the donor account on the platform. Write-only. "Test connection" tries one without saving it                        |
| Link shown with your configs | The donor's channel or site, shown in the app beside the config (`t.me/name`, no scheme, no `@`)                         |
| Tier                         | The limits each config gets. Any active Remnawave tier, a paid one included: no order, payment or membership is recorded |
| Nodes                        | Where donated configs may run. Empty at first                                                                            |
| Configs to keep live         | FCP makes, replaces and withdraws configs to stay at this number (at most 200)                                           |
| New configs a day, at most   | Bounds how fast it makes them, replacements included                                                                     |

Many people share one config, so a tier with a traffic cap can run out fast. For an amount of its
own, make a tier for donations. The free tier's cap counts without the bonus money donations fund.

## A donated config is public

The platform hands it to anyone who asks, a censor included. So:

- It is only made on nodes an admin allowed. The page says which of them also serve members, and
  which would put their own address in the link.
- It draws only from a node's **open** addresses, whatever its tier (`docs/edges.md` § "Address
  enumeration"), and never from a country's own addresses. Ones known blocked where the platform's
  users are go last.
- A node an edge is meant to stand in front of gives nothing until an edge is live there.
- To keep donated configs apart from members altogether, put a node on a location of its own and
  limit that location to the donation tier (the backend server's allowed tiers).

Open addresses are shared with new free members, so one can still be blocked because of a donated
config. That is what the open lane is for.

## How it works

A donated config is a `donatedConfigs` row and one backend user. It has **no `users` or
`subscriptions` row**: nobody can sign in to it, it is in no member figure, and no member job
(idle accounts, relocation, bonus, mirrors) touches it. The render rules are still the members' own:
`edgeRender.decideForSubject` takes a key without a subscription row.

`convex/configDonations.ts` runs every ten minutes, after a change of settings and on "Check now",
one run at a time per platform. Each kind of work gets a share of the run, and a backend that stops
answering is left alone for the rest of it, so its configs hold up nothing else:

1. **Plan** (`convex/lib/configDonations/plan.ts`, pure): make what is missing, on the emptiest
   allowed node first; withdraw what is too much, the least used first; replace a config that two
   hourly checks found out of the pool, only as fast as the daily limit allows. First, so a lowered
   number never waits behind other work.
2. **Withdraw** what the plan, an admin or a retiring node asked for: the platform's entry, then the
   backend user. The user goes even when the platform does not answer; its entry is tried again for
   more than a day.
3. **Update links.** The platform keeps the link it was given and never fetches it again, so FCP
   renders it again when the node's delivery changed (`edgeRender.epochFor`) and at least hourly, and
   sends an update only when the link is a different one. When nothing can be rendered, the platform
   keeps the last link and FCP tries again after 5 to 30 minutes. Both are well inside the time an
   old address keeps answering.
4. **Check** hourly what each key used and what the platform says about each config, then plan again.
   A tier's changed limits reach the keys here.
5. **Make and send** the new ones.

A config that is **out of traffic** keeps its place until its cap refills. Replacing it would hand
out a fresh cap each time and the tier's limit would mean nothing. On a tier whose cap never refills
it is replaced.

**Three configs in a row** that never got into the pool stop donations from their node until an admin
presses "Check now". A refused token stops every call until a new one is saved (and alerts the
operator); the platform's limit for a donor stops new configs for a day.

Every step that makes something writes down first that it is about to. An answer that never came is
settled by looking: the backend user by its name, the platform's entry by the config's name.

Removing a backend server, retiring a node and deleting a tier wait for their donated configs.

## What is kept and sent

- The share link is never stored, logged, audited or shown, only its hash. The platform's token is
  never returned. What a platform answers is reduced to a code: it can echo a link back.
- The platform is sent the link, the config's name, and the donor's channel or site. Nothing about
  any member. It tells FCP how often a config was handed out, never who has it.

## MahsaServer

- Takes one share link per config (`vless`, `trojan`, `ss` and others), never a subscription link. A
  name after the `#` is required.
- Tests every config from outside Iran (Germany, by their guide) before handing it out, so a node must
  be reachable from there.
- FCP sends pool `mahsa` with mux and fragment off, as their guide advises.
- Its published list schema has no `id`: FCP keeps the one the create answers with, and falls back to
  the hash.

Untested until a real account is used: whether an update makes them test a config again, their limit
for new donors, and which connection modes pass their test.

Not donated yet: Hysteria nodes (the app must check the certificate's pin, and FCP cannot tell which
app will use the config), the Automatic mode (one config is one link), and Outline tiers.

## Adding a platform

1. Its id in `DONATION_PLATFORM_IDS` and its name in `DONATION_LABELS`
   (`src/shared/contracts/configDonations.ts`).
2. An adapter in `convex/lib/configDonations/` that implements `DonationAdapter` (`types.ts`): check,
   create, update, remove, list and find by name, with every failure as one of its codes.
3. An entry in `registry.ts`. The page, the job and the routes need no change.

## API

Scopes `admin:donations:read` and `admin:donations:write`, held by no older token.

| Route                                                 | What it does                                            |
| ----------------------------------------------------- | ------------------------------------------------------- |
| `GET /api/v1/admin/config-donations`                  | Settings, nodes that can be picked, and every config    |
| `PATCH /api/v1/admin/config-donations/{platform}`     | Save settings (sealed). An absent field keeps its value |
| `POST /api/v1/admin/config-donations/test-connection` | `{platform, token?}` (sealed)                           |
| `POST /api/v1/admin/config-donations/check-now`       | `{platform}`                                            |
| `POST /api/v1/admin/config-donations/withdraw`        | `{platform, id}`, or `{platform, all: true}`            |
