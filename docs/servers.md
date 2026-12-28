# Server management

Admin -> Servers shows and manages what lives on a proxy backend: its **nodes**, the
**config profiles** and **transports** they run, the **Hosts** members are handed and the
**mode groups** that grant them. It is built the way [edges](edges.md) is: a pure library
(`convex/lib/backend/`), isolate queries and mutations that are the only writers of their tables,
one bounded provider call per action, one HTTP prefix with a dispatcher, contracts in
`src/shared/contracts/servers.ts`.

**Request bodies are the contract's words.** Every write route parses its body with the shared
zod write schema (`AddressWrite`, `AddressPatch`, `ModeGroupWrite`, `ModeGroupPatch`,
`ProfilePatchPreviewRequest`, `ProfilePatchApply`, `PortChangeAcknowledge`, `DirectTestConfirm`,
`NodeRegistration`, …)
and maps it onto the internal mutations' stored names at the HTTP boundary (`transportUuid` →
`inboundUuid`, `transportTag` → `inboundTag`). A field the API renamed (`inboundUuid`,
`inboundUuids`, `inboundTag`, also inside `ops[]` and `binding`) is refused by name with a 400
BEFORE parsing (`convex/lib/legacyFields.ts`), because a zod object would otherwise drop it
silently. Responses are mapped back the same way (the profile preview answers `transportUuids`
and `changes[].transportTag`; the direct test link answers `binding.transportUuid`, and `links[]`
(one per server name) next to `link`).

**It ships dormant.** Reading a backend and changing it are separate switches, both off. Today
the writes cover **Hosts**, **internal mode groups**, **nodes** and four typed edits of a
**config profile** (REALITY server names and target, a transport's port, a transport added from
a template).

Backends: a type takes part when its provider implements `observePanel` and declares the
`panelObservation` capability (`convex/lib/backends/capabilities.ts`). Remnawave 3.x does;
Outline has nothing to observe and answers `servers.unsupported_backend`.

## Switches

`servers.manage.*` rows in `appSettings` (`convex/lib/serverConfig.ts`), both **off** by default:

| Key                      | Off (default)                                               | On                                                                            |
| ------------------------ | ----------------------------------------------------------- | ----------------------------------------------------------------------------- |
| `servers.manage.observe` | FCP makes no additional backend call.                       | Each capable backend is read at the tail of the backend healthcheck (10 min). |
| `servers.manage.enabled` | Every management write refuses (`servers.manage_disabled`). | Writes are accepted, subject to the gates under § Writes.                     |

Turning either off never hands ownership of anything back to another writer. Both are
Backends lines of Settings' Common lines ("Refresh every ten minutes", "Allow changes
from here"); Nodes and the Egress routes tab say when one is off, with a link there.

## Observation

`convex/backendObserve.ts` is the only writer of the cache tables. One look is five kinds of
read: `GET /api/nodes`, `GET /api/hosts`, `GET /api/internal-squads`, `GET /api/config-profiles`
and then **each profile by uuid** (the list row is never trusted to be complete). It runs in its
own best-effort slot of the healthcheck, like fleet stats: a failing look keeps the last
snapshot, stores the code word `servers.observe_failed` on `panelObserveState` (never the
backend's text) and **never marks the instance unhealthy**. `POST {slug}/refresh` does the same
look on demand and reports a failure to the caller as `502 backend.panel_read_failed`.

| Table               | One row per         | Holds                                                                                                    |
| ------------------- | ------------------- | -------------------------------------------------------------------------------------------------------- |
| `panelNodes`        | node                | name, address, port, country, online, disabled, users online, profile uuid, served transports, tags      |
| `panelProfiles`     | config profile      | name, the transport projection, `shapeHash`, `changeToken` + `digestKeyId`, `tokenChangedAt`             |
| `panelHosts`        | Host                | remark, address, port, SNI, Host header, path, ALPN, fingerprint, flags, transport binding, pinned nodes |
| `panelSquads`       | internal mode group | name, transport uuids, member count                                                                      |
| `panelObserveState` | instance            | when it was last looked at, whether that worked, a code word, counts                                     |

A row the backend stopped listing is deleted. These tables are kept apart from
`backendNodeInventory` (the edges node picker and block detector) so neither writer can clobber
the other.

### Nothing secret is read into FCP's database

A config profile holds the REALITY **private key**, the **short ids**, the **client list**,
certificate material and, for a transport running VLESS Encryption, its **server string**
(`settings.decryption`, [backends.md](backends.md) § "VLESS Encryption"). None of it is stored,
returned or logged:

- A transport is the same **allowlist projection** discovery uses (`projectXrayTransport`): tag,
  protocol, port, transport, security, server names, target, paths. The backend's derived
  `rawInbound` (the complete transport JSON) is stripped at the schema boundary.
- Every config-profile call is made `sensitive` ([backends.md](backends.md) § Sensitive data):
  an error is status and path only.
- The raw config exists only inside `observeConfigProfile`, which returns the projection plus
  three digests (`convex/lib/backend/digest.ts`):

| Digest              | Over                                                             | Answers                                                                                              |
| ------------------- | ---------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- |
| `shapeHash`         | the **redacted** config, SHA-256                                 | "Does this profile look different?" Safe to show. Blind to a change that touches only secrets.       |
| `changeToken`       | the **complete** config, keyed HMAC                              | "Did anything change?", a key or short-id rotation included. What a write will be conditioned on.    |
| `realityAuthDigest` | key pair, short ids, client version and clock bounds, keyed HMAC | "Would a client that connected yesterday still connect?" Server names and target are not part of it. |

A VLESS transport that runs VLESS Encryption gets one more, `vlessEncryptionAuthDigest`: a keyed
HMAC over the client string its members' entries carry, stored with that string (`encryption`:
public by nature, like a REALITY public key, since every share link carries it), how the
handshake looks (`mode`) and what the node is verified by (`auth`) as the transport's
`vlessEncryption`. A plain
transport has none. The server string itself is redacted like a key, with one exception: the
plain value `none` is a fact and stays visible, so a profile without the layer hashes exactly as
it did before the layer existed (pinned by a test).

The REALITY **public** key is derived from the private one and _is_ shown: it is public by
nature (every share link carries it). A stored `publicKey` that does not belong to the private
key is flagged (`realityPublicKeyMismatch`): clients holding it cannot connect.

The backend normalises a config on write (it trims each server name and clears
`settings.clients`; it neither lowercases nor de-duplicates). `normalizeForToken` applies exactly
that, so a token computed from what FCP sends equals the token of what the backend stores.

**The digest key** is derived, with a fixed label, from `ACCOUNT_ID_PEPPER`: the one deployment
secret that is set once and never rotated ([secrets.md](secrets.md)). It must be stable because
the authentication digest is meant to join an operator's endpoint confirmation, and a key that
rotated would stale every confirmation at once. `digestKeyId` names the key without revealing
it; a token made with a different key (a database restored onto a new deployment) is a new
baseline, never a "change".

`tokenChangedAt` records that a profile's token moved between two looks. _Who_ moved it is a
question for the operations ledger that comes with the write routes, not for this cache.

## What a node does with a profile (measured)

`bun run test:integration:remnawave-node` (needs Docker) stands up the test backend **plus a real
backend-managed node** (`remnawave/node:3.4.1`), a TLS 1.3 target that serves any name, and a
client that is the node image's own Xray, then opens **authenticated REALITY sessions** through
the node (`convex/lib/backends/remnawave.node-integration.test.ts`,
`docker-compose.remnawave-node-test.yml`). Two networks separate backend-to-node from
client-to-node traffic, so the node can be cut off from the backend while clients still reach it.
Every write route that touches a profile is designed around what this run shows:

| Question                                                          | Measured                                                                                                                                                                                                                             |
| ----------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Does a server name work as soon as the **backend** stores it?     | **No.** With the node held off the backend: the backend lists the name, a plain TLS 1.3 handshake with that name **completes** (REALITY forwards an unauthenticated handshake to the target), and **no member can connect with it**. |
| So what does a TLS probe of a node prove?                         | That the target answers for that name. **Never** that the node accepts it. Only an authenticated session proves acceptance.                                                                                                          |
| An unlisted name                                                  | Falls through to the target; the client's own REALITY verification fails.                                                                                                                                                            |
| When does the held-back name start working?                       | About 4 s after the node can reach the backend again: the backend re-delivers the profile on reconnect.                                                                                                                              |
| How long until a **connected** node serves a changed name list?   | 1 to 3 s from the `PATCH` (the `PATCH` itself answers in 10 to 20 ms: application is asynchronous).                                                                                                                                  |
| How many server names does production Xray take on one transport? | 64, 256, 512 and **1024** all work: first, middle and last name authenticate, a name beyond the list does not.                                                                                                                       |
| Is `xrayUptime` evidence that Xray (re)started?                   | **No.** It read `0` or `2` on every read, before and after every change.                                                                                                                                                             |
| Is `isConnected` evidence that a node applied a change?           | **No.** It stayed `true` for a node that was cut off (only `isConnecting` flipped). `lastStatusChange` moves on each application, but it is the backend's own clock about the backend's own view.                                    |
| A transport moved to a port the node's firewall drops             | It serves nobody: the old port is gone seconds after the `PATCH`, the new one is dropped. Let in, the same client connects about 1 s later with nothing else changed. The transport keeps its uuid.                                  |
| A transport added to the profile                                  | The node re-applies the profile and keeps exactly its own transports: nothing listens on the new one until a node is assigned to it.                                                                                                 |

One harness detail worth knowing when building on it: current Xray refuses to proxy to private
addresses, so the test's data network deliberately uses a non-private subnet; the REALITY
handshake succeeds on a private one but nothing comes back through the tunnel.

## Writes: the operations ledger

A write to a backend goes wrong in ways a request/response call hides: the answer is lost while
the backend did the work, a gateway answers an error while upstream commits, the backend queues
node work behind a write and answers before it runs. `convex/backendLedger.ts` (the only writer of
`panelOps` and `panelClaims`) and the pure rules in `convex/lib/backend/ops.ts` exist for that.

**Gates**, checked in the claiming transaction: `servers.manage.enabled` is on
(`servers.manage_disabled`), the backend type can be managed, and FCP has set this backend up or
adopted it (`servers.not_set_up`, see § Setting up a backend). A write needs the
scope **`admin:servers:manage`**. That is deliberately not `admin:servers:write`: the node
role's token holds that one and must not gain the power to change a backend here. (A signed-in
admin is not scope-limited; scopes confine tokens.)

The same split holds on the backend-server rows themselves (`/api/v1/admin/backend-servers`).
A token holding `admin:servers:write` but not `admin:servers:manage` (the role's fleet token)
may create a row, which starts **off** until an admin turns it on, and on an existing row change
only its name, location and key cap: an identical re-send passes, anything else is refused
`auth.forbidden` (403). Where a backend is (its URL, credential, Outline WebSocket domain),
turning it on or off, its priority, its plans, `PATCH`/`DELETE` by id and `DELETE` by slug, and
binding mode pools (`PATCH /api/v1/admin/backends/{backend}/mode-placements`) need
`admin:servers:manage` or a signed-in admin. Otherwise a leaked fleet token could point a panel,
and every member's subscription fetch on it, at a host of its choosing.

**Token lifetime.** A token holding any scope but `admin:edges:register` (a node's bounded token)
stops working while the admin who minted it is deactivated; deactivating an admin also ends their
open sessions for good (reactivation does not revive them). A node enroll code made by an admin
since deactivated is refused at the exchange. A token with an admin scope other than
`admin:edges:register` minted on the Tokens page needs an expiry of at most a year (the
headless `adminApi:mintAutomationToken` still allows none: it needs the instance admin key). A
node's own token from the one-line installer expires a year after it is minted and each role run
renews it (§ The node's token).

**One op, one attempt.** A `request*` mutation validates against what FCP knows and inserts the
op **and all its claims** in one transaction, before anything is sent; a claimed key refuses the
whole op. `run` then looks first, records the one attempt (`markSent` refuses a second), sends
it, and looks again. Three facts are recorded separately and never folded into one flag:

| Fact          | Values                                               | Meaning                                                                                                                                                                                                                  |
| ------------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `request`     | `rejected_pre_mutation`, `acknowledged`, `uncertain` | What happened to the HTTP exchange. **Only** "never sent", 401 and 403 prove nothing changed. Every 5xx, every other status and every timeout is `uncertain` (measured: the backend answers an invalid config with 500). |
| `panelState`  | `observed`, `unobserved`                             | Whether the intended result was **seen** on a read made afterwards. A delete needs two consecutive reads without the object.                                                                                             |
| `asyncEffect` | `none`, `pending`, `complete`                        | Whether node work the backend queued behind the write has run.                                                                                                                                                           |

**Claims are released only when** the request was provably rejected before any change, or the
result was observed **and** the queued work is done. There is no timed release, no re-send, no
re-assert and no "abandon": stable reads of the old state do not prove a delayed attempt is
finished, and releasing early is how a late write overwrites a newer one. While an attempt's
outcome is unknown, another write to the same item is refused (`servers.op_uncertain`). With one
outstanding attempt whose intended result differs from the state before, seeing the result
means that attempt landed and is over.

**Creates are never repeated.** The backend enforces no uniqueness on Hosts (an identical create
is a second Host, measured). A create reserves an identity (Host: remark + transport + address +
port; mode group: name) and looks for it **before** sending: one match is adopted and nothing is
sent, several are refused (`servers.duplicate_object`). After a lost answer the same look
settles it.

**Who a write is by.** Each settled op is audited as `servers.<kind>.<verb>`: by the admin who
asked, or, when no admin did, as `system` with the FCP run that made it as the actor id
(`<kind>:<id>`: `node:<intent>` for a node's own address reconcile, `retirement:<id>`,
`activation:<run>`). An activation's writes are by the admin who approved it. Admin, Recent
changes and the audit log fold identical neighbours into one line ("Tried 40 times, never
sent"); an open op keeps its own line.

**Writes outside the ledger.** Edges change Hosts they own straight through the provider (an
origin's Host, a rotation's repoint, a hide). Each such write re-reads the instance's Hosts into
the cache right after, when Servers observes the instance, so "Addresses members get" follows
the flip at once instead of at the next read.

**What queues node work.** Changing a mode group's transports, and deleting a mode group, make the backend
re-apply the affected config profiles to their nodes; creating or renaming a mode group and every
Host write do not. The first kind also claims those **profiles and nodes** and holds the claims
until each node's `lastStatusChange` has moved past its value read just before the call. A node
the backend cannot reach stays pending (the backend delivers on reconnect, measured). Reading the
changed mode group row never releases those claims. `isConnected` and `xrayUptime` are not read:
neither says anything about application (measured).

**Recovery of an unknown outcome.** If the result is never seen, the op stays fenced until a
recorded recovery: an operator attests to **each** of: the credentials that attempt used are
revoked (not merely replaced), nothing in flight can still execute it, and the backend's queued
and stalled jobs have finished or were cancelled; a fresh read is taken first and may simply
settle the op. "The backend was restarted" is not a condition: queued work survives a restart.

**Interruption.** `backend-reconcile` (every 5 min) never sends an attempt again. An op that
never recorded an attempt sent nothing and is released (`servers.never_sent`); one that recorded
an attempt but no outcome becomes `uncertain`; everything open is looked at again. The same pass
admits a staged port change whose nodes all confirmed (§ Firewall acknowledgement), which sends
its ONE attempt, and resumes a parked node rename (§ Renaming a node).

**Other workflows** call `assertNoPanelClaim` and refuse while a key is claimed. An op's own
follow-up work passes the same guard by **ownership**, never by a bypass flag: every required
key must have a claim row held by that op at that generation, so a missing claim fails.

### Editing a config profile

The backend takes a profile's config **wholesale** and offers **no conditional update** (measured:
stale preconditions are ignored). An edit is therefore a read-modify-write, in two calls:

1. `POST {slug}/profiles/{uuid}/preview {ops}` reads the live profile, applies the edit in
   memory and answers the non-secret before/after, the nodes the backend will re-apply it to, the
   origins whose listeners are bound to the touched transports, and two tokens: the profile as it
   is, and as it would be. It writes nothing.
2. `POST {slug}/profiles/{uuid}/apply` takes that answer back verbatim. The write is
   conditioned on the profile **still having the previewed token**: FCP re-reads immediately
   before the `PATCH`, and a profile someone else changed in between is refused
   (`servers.profile_changed`) with nothing sent. The result is confirmed by reading the
   profile back: its token must equal the predicted one, which means the edit landed **and
   nothing else moved**, key material included.

The edit itself is `convex/lib/backend/patchOps.ts`: a **closed set** of operations
(`setRealityServerNames`, `setRealityTarget`, `setInboundPort`, `addInboundFromTemplate`), no raw
JSON. It refuses a config that is not an object, an empty `inbounds` (writing that back would
strip the nodes), a missing or duplicated tag, a non-REALITY transport for a names or target
edit. Everything it does not name is carried over by reference, the private key and short ids
included; they exist only inside the provider call. It never changes a transport's tag, protocol
or position, because the backend keeps a transport's uuid only while tag and protocol hold
(measured, a port change included) and listener bindings, Hosts and mode groups hang off that
uuid; a new transport is appended. A uuid that moved anyway is flagged
(`servers.inbound_uuid_changed`). A port change and a new transport are each made on their own
(one op per edit).

- **`setInboundPort`** moves one transport to another port. Every node serving it listens there
  seconds after the write, so it is **staged** until each of those nodes has confirmed its
  firewall lets the port in (§ Firewall acknowledgement); the apply route refuses it
  (`servers.port_change_staged`). The backend checks neither the range nor collisions (measured:
  it stores 70000, and two transports on one port), so FCP refuses a port out of range, a port a
  node on the transport already uses for another of its transports or for its own API
  (`servers.port_taken`; the node's API port as FCP will set it and its own proxy's public port
  count too), a loopback transport (`servers.port_loopback`: it sits behind the
  node's own proxy, whose route to it is a node setting), a port range (`servers.port_not_single`)
  and a transport an origin forwards to (`servers.port_edge_bound`: the edges dial its port).
- **`addInboundFromTemplate`** adds a transport built exactly as setup builds a mode's
  (`lib/backend/profileTemplate.ts`: REALITY, XHTTP under REALITY, or a loopback WebSocket), with
  the tag and port asked for. A REALITY template names a server-name family; the preview answers
  it with the family's target and the names usable today (a family that is turned off gives none:
  `servers.family_missing`), and the apply takes that back verbatim. Its **key pair is made inside the claimed attempt** and never stored, logged or
  returned, so no preview can predict the token the profile will have: the preview answers
  `expectedToken: null`, and the attempt records the token it computed from its own fresh read
  immediately before the `PATCH` (`markSent`), which is what the look then settles on and what
  tells the observer the edit was FCP's. A WebSocket or REALITY template marked `encrypted` gets a
  VLESS Encryption server string made in the same attempt, under the same rules
  ([backends.md](backends.md) § "VLESS Encryption"); without it in hand the edit holds a
  placeholder and is never sent, so an encrypted transport is never built plain. Add a transport
  offers it for a WebSocket transport ("Encrypt inside the connection"); it is added beside a
  mode's plain transport, never in its place (§ "A mode's encrypted twin"). A tag another
  transport of the backend has is refused
  (`servers.tag_taken`; the backend answers 409). **No node serves a new transport** until it is
  assigned to it (measured: the backend re-applies the profile to its nodes, and each keeps
  exactly its own transports), so the add opens no port and closes no node. Setting the backend
  up again with a mode whose group name gives this tag adopts it (§ Setting up a backend).

The residual race is stated plainly: between FCP's last read and its `PATCH`, another writer's
change would be overwritten and cannot be detected afterwards. That is why every FCP writer of
a profile takes the same claim, why the node role may not `PATCH` a managed profile, and why a
token that moves without an FCP op is recorded (`tokenChangedAt`).

**Claims.** One edit claims the profile, every enabled node on it and every affected origin
together, and holds them until each node's `lastStatusChange` has moved (the `PATCH` answers in
tens of milliseconds while application is asynchronous, measured). Rotations, restores and
admin listener writes (`applyRegistration`) on a claimed origin refuse with `edge.panel_op_running`
(`assertNoRelayPanelClaim`). An origin that is rotating, restoring, quarantined or mid-setup is
left alone instead: the edit is refused.

**The origin listeners follow, under the op's own claims** (ownership with exact coverage, in
the same transaction that records the observation):

- a new **target** is written to the bound listeners and their `revision` moves, so every L4
  endpoint confirmation on them is due a retest;
- new **server names are not activated** on any listener. The backend listing a name does not
  mean a node accepts it (measured), so a name reaches members only through a path that proves
  acceptance per node;
- a name a bound listener still hands out, or that is still inside its drain, **may not be
  removed** (`servers.name_in_use`): retire it on the origin first.

### An edit made somewhere else

The backend has no conditional update, so an edit that lands between FCP's read and its write is
overwritten, and one made at any other time is simply there. FCP cannot prevent either; it can
notice. Every look compares each profile's keyed token with the last one. When it moved, and
**no change made from FCP expected that token** (the `expectedToken` of the instance's recent
profile ops), the profile is flagged `foreignEditAt`: the backend UI, the node role, another tool.
The token covers the complete config, so this catches what no redacted view shows, such as a
short id or a private key.

The flag is a warning at the top of the Servers page and stays, across looks, until an operator
says they have seen it (`POST {slug}/profiles/{uuid}/acknowledge`, audited as
`servers.profile.foreign_edit_seen` with the profile name only). It writes nothing, and what to
do about an edit is a judgement, but it decides how the next check of an enrolled node (adopted
or not) reads the moved token: while the flag stands, the move is somebody else's edit and closes
a live node under drift (`servers.foreign_profile_edit`); once seen, the move is re-stamped like
FCP's own and the node stays live (a moved REALITY key still closes it). A ready node is checked
only when something reconciles it (a rename, a port change, maintenance, a country change), so the
notice says to look and press Seen it before that. A token made with another digest key is a new
baseline, never a flag, and so is the logging harden, which is FCP's own edit outside the
ledger and re-reads the backend as a baseline when it changed something.

### Node writes

FCP writes the backend **row** of a node: its name, address, port, country, the profile it runs
and which of that profile's transports it serves. It never installs a node and never asks the
backend for a node's secret; that stays the node role's job, against the backend directly.

| Action                             | What is sent                                                                                                                                              | When it is done                                                                                                                                                                     |
| ---------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Create                             | One `POST`. Never a second one: a lost answer is looked up by name and adopted.                                                                           | The row is seen.                                                                                                                                                                    |
| Country                            | One `PATCH`.                                                                                                                                              | The row shows the fields. The backend queues no node work for this.                                                                                                                 |
| Rename                             | A workflow of its own (§ Renaming a node): one `PATCH` of the row, then the Host remarks FCP wrote, each its own op.                                      | Every reference moved; the backend queues no node work for any of it.                                                                                                               |
| Address, port, profile, transports | One `PATCH`. Profile and transports travel together.                                                                                                      | The row shows the fields **and** the node's `lastStatusChange` has moved since the call.                                                                                            |
| Enable, disable                    | The action, only when the node is not already in that state (`servers.already`): a repeat makes the backend queue work for nothing.                       | Enable waits for the node's clock like an address change. Disable is done when the row says so.                                                                                     |
| Restart                            | The action with `forceRestart: true` (a node otherwise skips a restart when its config hashes match). Refused on a node that is off (`servers.node_off`). | Only when `lastStatusChange` moves. The backend answers 202 on queue insertion, the row names nothing that changed, and `xrayUptime` and `isConnected` are not evidence (measured). |
| Stop and remove                    | `DELETE`, and only on a node that is **already off** (`servers.node_still_on`). Disable it first, as its own op.                                          | The uuid is absent on two looks.                                                                                                                                                    |
| Remove from backend                | `DELETE ...?removeOnly=1`, on a node in any state.                                                                                                        | The uuid is absent on two looks. **The node process may still be running and serving**: the backend removes its row before it tries to stop Xray.                                   |

While an op that restarts a node is open it holds `node:<uuid>`, so a second lifecycle change
to the same node is refused (`servers.op_running`) rather than queued behind it.

| Refusal                        | When                                                                                                                                                                             |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `servers.node_relay_origin`    | An origin stands in front of this node: its address, port, profile and transports are what the origin forwards to, and it is not disabled or removed here. A restart is allowed. |
| `servers.node_rename_separate` | A name is changed only by a rename (§ Renaming a node): `PATCH` refuses it, because the name is an identifier origins, delivery requirements, pins and the node role refer to.   |
| `servers.node_name_taken`      | As named. Node names are how a lost create is found again.                                                                                                                       |
| `servers.unknown_inbound`      | A transport that is not part of the profile being assigned.                                                                                                                      |

### A direct node's addresses

A direct node gets one address (a backend Host) per server name its transport lists, and FCP
writes each with the remark `<node> | <server name>` (`lib/backend/hostRemark.ts`). The backend
caps a remark at 40 characters, so a pair that does not fit carries a 7-character tag derived from
the server name instead (`<node> | <tag>`); the address itself carries the full name in its `sni`.
FCP finds its own addresses by the uuids it recorded, and the remark only has to be unique per node.
An address it wrote but has not recorded yet (a lost create) is found again only on the node's own
transport and only under the remark FCP gives one of the transport's server names: an operator's
Host whose remark merely starts with `<node> | `, or that sits on another transport, is never the
node's, so a reconcile or a retirement never deletes it (`nodeIntents.ts` `addressesOf`). An
ADOPTED node's addresses are the ones it was adopted with (§ Adopting a backend): a reconcile
neither adds one per server name nor removes, re-remarks or re-addresses one, whatever remark
the operator gave it (except that a settled port change moves the ones that named the
transport's old port, § Firewall acknowledgement), and a Host added later under FCP's remark
form is the operator's, never claimed.

The backend names every entry of a subscription body after its Host's remark, and the remark is
how FCP reads which node an entry belongs to: node pinning (`lib/nodePinning.ts`
`splitPanelRemark`, which also reads the older role-written `<node>-reality`, `<node>-ws[-<hash>]`
and an origin's `<node>-relay-<key>`) keeps each member on one node's entries, and the edge
render matches the entries it replaces by it. A `|` remark is FCP's only when what follows the
separator is the server name the entry itself serves (a link's `sni`, sing-box
`tls.server_name`, Clash `servername`) or that name's tag; an operator's own Host remark such as
`Region | VLESS` is never read as a node.

**Members never see these remarks.** After pinning and rendering, every body a member receives
(the fronted subscription route, the sealed configuration copy, every mirror upload) renames each
entry that names a node (`lib/memberEntryNames.ts`):

| Entries left | Name in the member's app                                      |
| ------------ | ------------------------------------------------------------- |
| One          | `<flag> <place> · Direct`                                     |
| Several      | `<flag> <place> · Direct`, then `· Direct 2`, `· Direct 3`, … |
| A UDP entry  | `<flag> <place> · UDP`, then `· UDP 2`, … (numbered apart)    |

- The scheme is the one every connection mode uses (`docs/edges.md` § "Names in apps",
  `src/shared/entryNames.ts`). `<place>` is the backend's member-facing location label up to its
  first comma (at most 24 characters); `<flag>` the country every node of the backend reports in its node list
  (`backendNodeInventory.countryCode`; none when they disagree or report a code that is not an
  assigned ISO 3166-1 country, such as the panel's unset `XX`). Either is left out when unknown; with neither, the site name leads
  (`FreeSocks · Direct`), so no entry reads as an app's own no-proxy outbound.
- The same place and flag lead the node's entries through an edge (`<flag> <place> via <front>`,
  `docs/edges.md` § "Names in apps"), so a node reads the same whichever way a member reaches it.
- The numbers follow the order the panel lists the entries in (its Host order; owner's choice,
  2026-11-04), so an app shows `Direct`, `Direct 2`, `Direct 3` top to bottom. The same body gets
  the same names on every refresh and under a node rename. A server name that comes or goes
  renumbers the entries after it, and a panel that shuffles its Hosts on each fetch (Remnawave's
  subscription setting "randomize hosts") moves the numbers on every fetch: keep it off. The four-
  and six-character codes these numbers replaced never moved, but read to members as noise. The
  same server name under two nodes shares a number and the later one gets a ` (2)`.
- References follow the rename: sing-box selector/urltest members, `default`, `route.final`,
  rule `outbound`s and `detour`s; Clash proxy-group members and rule targets. Covered formats are
  link lists (base64-wrapped or not), sing-box JSON, Clash / Mihomo YAML and Xray JSON config
  lists; a body none of them reads is served as it is (like the pinner, the step never emits a
  broken config).
- Entries that name no node keep their names: an edge's rendered entries (named by the renderer
  with the same scheme, docs/edges.md § "Names in apps"), the backend's placeholders, groups other
  than the backend's own (which takes the bare site name, `docs/privacy.md` §5c).
- `subscription.entryNames` (default on, Admin → Settings → "Names in members' apps") turns it
  off. Turning it off, or changing the site name, reaches a member at their next refresh past the
  content cache, and every mirror at its next sweep.

### Renaming a node

A node's name is an identifier well beyond the backend row: origins and their delivery
bindings, the node role's routes and token boundary, members' pins, holds, port requirements and
the remarks of the Hosts FCP writes all carry it. `POST {slug}/nodes/{uuid}/rename {name}` starts
a resumable workflow (`convex/backendNodeRenames.ts`, `panelNodeRenames`), one step at a time,
every backend write through the ledger:

1. **The backend row.** One node op renames the row. In the transaction that SEES the new name
   (`applyLook` → `bridgeNodeRename`, `lib/backend/nodeRename.ts`), every FCP row keyed by the name
   moves with it: the enrolled node (`name`, the old one kept in `formerNames`), the origins in
   front of it (`nodeName`), their listeners' remarks (`matchRule`, the Host's intended remark;
   the old remark kept in `formerRemarks`, which the renderer still matches), the delivery
   binding (its `policyVersion` moves, so nothing rendered under the old name is served under the
   new one), guided setup runs, holds, port requirements, ownership (`lookup` gains the new name),
   the read caches, and the node role's token boundary (gains the new name, keeps the old, but only
   for a token bounded to this backend alone: a boundary pairs every backend with every name, so a
   token spanning several backends would also reach another backend's node of the new name; such
   a token keeps acting for the node under its old name, through the alias). The old name becomes
   an alias (`panelNodeAliases`), and every earlier alias of the node is pointed straight at the
   new name, so any former name resolves in one step however often the node was renamed.
2. **The Host remarks.** The backend's Host listing is READ, and every Host whose remark is one of
   FCP's forms for the old name (a direct node's `<node> | <name>`, rebuilt from the Host's own
   server name; an origin listener's `<node>-relay[-<key>]`) is re-remarked in place, one op at a
   time. Nothing else about a Host changes and none is created or deleted, so nothing a member
   holds stops working, and a remark FCP's records missed is still found. A remark write the
   backend refuses before any change is not sent again on its own: the rename holds at this step
   (`servers.rename_host_refused`, the node page names the address, its old remark still matched)
   until an operator fixes what refused it and retries (`POST {slug}/renames/{id}/retry`).
3. **Members' pins.** The backend's subscriptions are walked a page at a time and a pin (or the
   node a key is kept off) under the old name moves to the new one.

While it runs, the node's origins are fenced (`relays.renaming`: rotations, restores, setup runs
and admin listener writes answer `edge.panel_op_running`), no new origin or
guided setup run is admitted for the node under either name (`edge.panel_op_running`), its
retirement is refused (`servers.node_rename_running`, by the role and by an admin), and the node's
own reconcile waits; it is reconciled under the new name when the rename finishes. A step whose write
has an unknown outcome parks, and `backend-reconcile` resumes it once a look settled the write
(or a recorded recovery and a fresh read decided it). A write refused before any change ends the
rename with nothing moved.

**The old name keeps answering.** A lookup by a name that is no longer current resolves through
the alias: the node's origin and delivery binding (`relayForBackendNode`, `deliveryBindingFor`),
its gate (`nodeGateFor`), the role's `…/nodes/by-name/{old name}` routes (an enroll under it
reports observations for the same node), and the pin exclusion of gated nodes (a body whose Hosts
still carry the old remark). A former name stays reserved: no node may take it. The origin DNS
record's marker keeps the name the node was enrolled with, so FCP's own record never reads as
somebody else's.

Refused before anything is sent: a name a node has or had, or that another running rename is
giving its node (`servers.node_name_taken`, checked again right before the backend write), or one
removed on purpose (`servers.tombstoned`); a node retiring, with its own work in flight, or
already being renamed (`servers.node_rename_running`); an adopted node with an address whose
remark is not one of FCP's forms (`servers.node_rename_foreign_hosts`: the rename would leave it
naming the old name, and the remark is the operator's); an origin in front of it that is rotating,
restoring, quarantined or mid-setup, whose Hosts the operator writes or adopted
(`servers.node_rename_foreign_hosts`: those remarks are theirs), for which the name is not a DNS
label (`servers.node_name_origin`: origins keep it as one) or would make a Host remark longer
than the backend allows (`servers.node_name_too_long`). Audited as
`servers.node.rename_started`, `servers.node.renamed`, `servers.node.rename_failed`,
`servers.node.rename_retried` (the two names only).

On a body that carries several nodes, the pin is a rendezvous hash over node names, so members of
a renamed node may be pinned anew there; each lands on a node that serves. With one node per mode
group (the usual topology) nothing moves.

### What is refused

| Refusal                                                 | When                                                                                                                             |
| ------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `servers.host_edge_owned`                               | The Host is an origin listener's Host, an adopted legacy Host, or in the direct-Host hide ledger. It is changed from its origin. |
| `servers.relay_remark`                                  | Creating or renaming to `<node>-relay[-key]`: remarks the edges machinery owns.                                                  |
| `servers.unknown_inbound`                               | The transport is not on this backend as last read.                                                                               |
| `servers.squad_in_placement`                            | Deleting, or emptying, a mode group members are issued into (a connection mode's pool).                                          |
| `servers.squad_has_members`, `servers.squad_name_taken` | As named.                                                                                                                        |
| `servers.tombstoned`                                    | Recreating something that was removed on purpose, by any identity it ever had. `restore: true` says it is wanted back.           |

Ownership is durable (`panelOwnership`): a settled create is `owned`, a settled delete leaves a
`tombstoned` row keeping every identity the object had. It is independent of both switches and
of FCP being reachable.

### The node role

One contract: the role bootstraps the **machine** of a NEW node and reports (below, "Node
lifecycle"); FCP writes the backend and releases to members. Nothing the role sends is a write
to the backend, and FCP never waits on the role for anything on it. A backend that already has
nodes is **adopted** (below), never re-bootstrapped by FCP on its own: the role is refused for
an adopted node's machine until an admin **hands that node to the node role** (§ Handing an
adopted node to the node role), which keeps its record and its backend node.

The one thing FCP waits on the role for is a **firewall**: a port change is not sent until the
role (or, for a node no role runs, an admin) has confirmed the new port is let in (§ Firewall
acknowledgement).

### Firewall acknowledgement

A node must not be told to listen on a port its firewall drops (it would serve nobody, measured
on a real node with the port dropped), and members must not be given a port before it is
reachable. `convex/backendPortChanges.ts` (the only writer of `panelPortChanges` and
`panelPortRequirements`) stages a port change instead of sending it:

1. **Stage.** `POST {slug}/profiles/{uuid}/port-change` takes what the preview answered (the
   preview of a port change lists the nodes and who confirms each; the addresses that move to
   the new port with their node, `movedAddresses`: an enrolled node's own, and an adopted
   node's recorded ones that name the old port; and the addresses on the transport FCP does
   not own, `otherAddresses`: those keep the port they name, since a forwarder in front of a
   node may map it, so they are listed and never moved). It records the edit and **one
   requirement per node serving the transport**: an enrolled node the role runs is confirmed by
   the role (`role`); a node FCP does not manage, or an adopted one (no role runs its machine),
   by an admin (`operator`). The change and each requirement record the IP protocol the moved
   transport listens on (`udp` for a QUIC transport such as Hysteria 2, `tcp` otherwise; absent
   on older rows = `tcp`), and the port-clash check compares (port, protocol): a UDP transport
   may share a port number with a TCP one, and the node's API port and its own proxy are TCP.
   Nothing is claimed and nothing is sent: members keep the old port.
   Nodes FCP does not manage need the usual treatment (`unmanaged: hold | acknowledge`), and one
   port change per profile is open at a time (`servers.port_change_waiting`).
2. **Confirm.** The role reads the pending port in its node's view and reports it in its applied
   report (below); an admin confirms an `operator` node by name (`POST {slug}/port-changes/{id}/
acknowledge {nodeNames}`, refused for a `role` node: `servers.firewall_role_confirms`). Each
   confirmation is audited (`servers.port_change.confirmed`, `by: role | operator`).
3. **Apply.** The last confirmation admits the edit through the ledger in ONE transaction with
   the change (`admit`, then `run`): the claim is owned by that change (`portChangeId`; a port
   op without it is refused), every refusal of the claim is checked BEFORE the maintenance
   transition (so a change that is not admitted leaves no node closed and no hold behind), the
   transition closes every node on the transport before the write (§ A shared change), and the
   one attempt is sent and looked at like every profile edit. Admission re-reads who serves the
   transport: a node that started serving it since staging gets a requirement of its own and the
   change keeps waiting (`servers.firewall_unconfirmed`); a node that stopped serving it (turned
   off, removed, moved) is no longer waited for. A busy profile (`servers.op_running`,
   `servers.op_uncertain`) or the switch turned off leaves it waiting; the `backend-reconcile`
   sweep looks at every waiting change again and sends what is ready. Any other refusal ends it
   as `refused` with the code. A profile edited between the preview and the send is refused with
   nothing sent (`servers.profile_changed`), as for every profile edit. The transport a change
   names must be the one its tag names on the profile as last read (`servers.unknown_inbound`
   otherwise, for every profile edit): the backend is edited by tag, the nodes are found by uuid.
4. **Settle.** Once the moved transport is SEEN, the setup row's record of the mode's transport
   follows (the review and the node's addresses read their port from it) and every enrolled node
   on it is reconciled at once, so its own addresses move to the new port while it is still
   closed (a reconcile already running is fenced by a new generation and runs again); it comes
   back through its own verification (the direct test link dials the new port) and approval. An
   adopted node's addresses are the ones it was adopted with: the move is recorded on the node
   (`adopted.portMoves`, from the port the transport had when the edit was requested, kept until
   its reconcile sees the addresses moved), and its reconcile moves each recorded address that
   named the old port. One naming any other port is a forwarder's mapping and keeps it. A
   transport whose uuid moved anyway (`servers.inbound_uuid_changed`) is not bridged: nothing is
   re-pointed at the old uuid. The change's outcome is its op's (`applying`, `applied` only once
   the edit was SEEN, `refused`), or `recovered` when a recorded recovery settled it: that says
   nothing about whether the port moved, and the page says so.

`POST {slug}/port-changes/{id}/cancel` withdraws a change that still waits (nothing was sent; a
node that already opened the port keeps it open). `GET {slug}/port-changes` lists the open ones
and the last few settled; the Servers page shows them as "Port changes", with each node's wait
in words.

#### What the node role does (contract v2, firewall)

The role repository implements this; FCP only describes it.

- **Read the ports.** The node's view (`GET {slug}/nodes/by-name/{name}`) and the bootstrap
  answer carry `firewall.ports: [{port, protocol, reason}]`: every port the node's firewall must
  let in. `protocol` is `tcp` or `udp`: TCP and UDP are separate port spaces, so a QUIC
  transport (Hysteria 2) on `443/udp` and a REALITY one on `443/tcp` are two entries.
  `serving`: a transport the node serves listens there (loopback ones excepted), or its own
  proxy's public port (a WebSocket node's Caddy, TCP). `pending`: a staged change waits for this
  node; it stays listed after the role confirmed it, until the change is sent and settled,
  cancelled or refused. The node's API port (`node.port`, the backend's channel to the node) is
  the role's own business and is not listed.
- **Open them.** On every run, let every listed port in for its protocol (from anywhere) before
  reporting. The role MAY close a port it opened for FCP earlier that is no longer listed; it
  never closes SSH or the node API port on that basis.
- **Report them.** `POST …/applied` gains `firewall: {ports: [{port, protocol}]}`: the ports the
  firewall lets in for FCP after this run, each with the protocol it was opened for (a port
  without `protocol` is TCP). FCP confirms every pending requirement of THIS node whose
  **(port, protocol)** is listed: `443/tcp` never confirms `443/udp`, so a role that only opens
  TCP keeps a UDP requirement waiting. The report's `appliedRevision` must be the node's current
  `machineRevision`, as for every applied report (an older one is refused
  `servers.revision_stale`, a newer one `servers.revision_unknown`, before anything is
  confirmed); a run that only opened a port reports the same revision again, which is
  idempotent. A report without `firewall`
  confirms nothing, so a role that predates this keeps a port change waiting (the Servers page
  says which node), and nothing else changes for it.
- **Gate on it.** A `pending` port in the view means a change waits for this node: run the role
  again after opening it if the report was missed.
- **A renamed node.** The by-name routes answer under the old name too, and the token boundary
  gains the new one; the view's `name` is the current one. Switch the inventory's node name to it
  when convenient.

## Set up FCP

`/admin/setup` (`src/client/routes/admin/servers/setup/`): the first-run flow, a step dialog that
is the whole page (no admin header or menu behind it, `StepDialog` `page`) with five steps on its
progress menu. It opens on its own after sign-in while no backend exists (once per tab,
`setupAutoOpen.svelte.ts`). Overview, empty Nodes and empty Backends link here. With an
existing backend, Add a backend keeps the shorter connection dialog. **Continue setup** on
Nodes and Backends opens `/admin/setup?backend=<slug>` for an unfinished backend. Backends
keeps global logging and egress settings under **Show logging and egress settings for all
backends** until an active Remnawave backend is set up. A closed tab keeps its place. The
step and step 2's picks are in the URL (`?step=&backend=&part=&modes=&list=&dns=&zone=&adopt=`).
Add a node uses `?nodeStep=&server=&mode=&name=`. With no step the
flow opens on the first one not done (`setupModel.ts` `resumeStep`: no backend -> 1, not set up ->
2, set-up running or stopped -> 3, no node -> 4, else 5).

1. **Connect your backend.** Choose Remnawave or Outline and test the connection. The test
   saves nothing. Review the host, name and access for new keys, then choose **Add backend**.
   Back keeps the inputs and requires another test. Advanced includes the name and slug
   (both default to `remnawave-primary` or `outline-primary`), place, map, priority, key cap and tiers. Outline
   goes straight to Done without changing the default mode. The shared connection step (`setup/ConnectStep.svelte`) offers
   **Let FCP manage backends** only on first run with Remnawave. It starts checked.
   Saving with consent calls `POST {slug}/manage-consent`, which turns on
   `servers.manage.observe` and `servers.manage.enabled` across supported backends,
   writes only what was off and is audited as
   `servers.manage.consented {backendSlug, changedKeys}`. Leaving it unchecked preserves
   both settings. A failed read or consent request leaves the backend saved.
   Adoption is separate. Confirm the slug before continuing with an existing fleet.
   If the backend requires adoption at setup time, a typed confirmation is also available there.
2. **How members connect.** Choose one or more routes. Direct uses `privacy-reality`, a CDN
   uses `freedom-ws` and a load balancer uses `freedom-reality` or `freedom-xhttp` under **More
   modes**. Each route shows its current catalog name. Choosing routes makes no writes.
   Requirements stay inside step 2, with names before DNS when both are needed.
   - **Server names** (`part=names`). For REALITY, choose an enabled SNI list or enter a cover
     site. There is no default site or name. Selecting a list shows its checks. If checks are
     off, **Enable checks** turns on `edge.sni.enabled` for all lists. New lists show a review
     before saving, including any switch changes (`PATCH edges/sni/config`). Pasted names and
     the list are saved together (`POST edges/sni/start-list`), then checked immediately.
     **Find names** offers to enable discovery if needed, save a list and read its site's
     certificate. A failed search leaves the saved list available. Review selected candidates
     before adding them. At least one active name must pass before continuing.
   - **DNS zone** (`part=dns`). WebSocket nodes need a DNS account and zone for their
     hostnames. Add an account if needed. **Refresh zones** requests an updated catalog.
     The selected account and zone stay in `?dns=&zone=` and become the run's `originDns`.
3. **Review and set up.** Review the backend, profile, modes, SNI lists and any DNS zone.
   **Allow changes** turns on management writes if needed. **Set up** sends
   `POST {slug}/setup`. The current step, progress and any reason for stopping appear
   together (`SetupProgress.svelte`). A bare resume retries the saved setup, including custom
   modes and their individual lists. Closing the wizard lets the run continue.
4. **Add your first node.** Add a node (`components/AddNodeDialog.svelte`) inside this rail: its
   `frame` prop puts Set up FCP's title and steps on the rail and its own place as the note on
   step 4 ("Name, 2 of 4"); Online ends on Continue instead of Close.
5. **Provider addresses** (optional). Choose **Skip for now** to finish, or add a provider
   account and front a node through the same dialogs as Overview and Nodes.

**Done.** For Remnawave, review the default mode and choose **Apply default** or **Skip**.
Only **Apply default** calls `POST /api/v1/admin/connection-modes/served-default` (`setupFlow.finish`, settings
scope): the default becomes the first mode, in catalog order, that members can get and that a
read says a node serves (`lib/setupFlow.ts` `pickServedDefault` over
`lib/remnawavePlacement.ts` `servedNodeCounts`). An unread pool never counts (availability lets
it serve so a fresh deployment is not locked out; a default must rest on a read), the admin's own
pick stays while it is served, and with no served mode nothing changes. A change is audited as
`admin.connection_mode.default_picked {mode, previous}`. Links: Overview, Connection modes.

## Connection modes

`/admin/connection-modes` (`AdminConnectionModes.svelte`) shows the effective default alongside
the configured choice when they differ. A member's own backend can narrow the choices further.
Edit a group at its heading or a mode in its row. The row shows availability, the pool link
and the default action. Expand it for backend details, delivery, order, backup and removal.
Suggested modes by country are below the groups (each country's exit locations show there read
only, linked to its Preferences tab under Servers -> Countries). The group default selects a mode within that
group only. Disabling a group hides its modes without changing their individual switches.

## Setting up a backend

`convex/backendSetup.ts`. One durable workflow per backend server (`panelSetups`), started from
Admin -> Servers ("Set up this backend") with names, shapes and family slugs only: never a
secret. Each step is idempotent and re-enterable; an interrupted attempt is resumed by the
`backend-bootstrap-sweep` cron once its lease has expired.

**Modes.** A backend is set up for a list of modes (`BackendSetupInput.modes`, pre-filled from
`DEFAULT_MODE_SETUP`; editable, a table, not a fixed set). Each names the connection mode it
feeds (`slug`, which must exist in the catalog), the group on the backend (`name`, 2 to 20 plain
characters; the transport tag is that name upper-cased), a **shape** and, for REALITY transports,
the **server-name family** whose target and names the transport carries (named by its slug; a
list renamed since still resolves by the slug the setup was saved with, docs/edges.md "Renaming a
list"):

| Mode (default)     | Shape                       | Transport                                           | Members reach it        |
| ------------------ | --------------------------- | --------------------------------------------------- | ----------------------- |
| `privacy-reality`  | `reality` / `direct`        | VLESS + REALITY on 443                              | at the node's addresses |
| `freedom-reality`  | `reality` / `edge-l4`       | VLESS + REALITY on 443                              | through an L4 edge      |
| `freedom-xhttp`    | `xhttp-reality` / `edge-l4` | VLESS over XHTTP under REALITY on 443 (no sing-box) | through an L4 edge      |
| `freedom-ws`       | `ws` / `edge-l7`            | VLESS over WebSocket on loopback behind Caddy       | through an L7 edge      |
| `privacy-hysteria` | `hysteria` / `direct`       | Hysteria 2 (QUIC) on UDP 443, pinned certificate    | at the node's addresses |

Every REALITY transport listens on TCP 443: a node serves ONE REALITY mode, so they never
collide. A **Hysteria 2** transport (`hysteria` / `direct`, for the `privacy-hysteria` mode) takes
no family: its mode carries `hysteria: {serverName, salamander}`, the one name its certificate is
made for (and apps present) and whether Salamander obfuscation wraps the packets (off by default:
plain QUIC looks like ordinary HTTP/3). Its inbound is Xray's `hysteria` (version 2) on UDP 443
under TLS with ALPN `h3`, BBR congestion control (never Brutal) and a plain 404 for anyone without
a password. The certificate is a self-signed ECDSA P-256 one for about ten years
(`lib/backend/hysteriaCert.ts`), made inside the claimed attempt like a REALITY key: its private
key and the Salamander password exist only in the profile. Members verify the node **only by
pin**: FCP reads the certificate's two pins back from the observed profile
(`panelProfiles.inbounds[].hysteriaAuth`: `pinHex`, the SHA-256 of the certificate DER that Xray,
Hysteria and Mihomo pin; `spkiB64`, the SHA-256 of the public key that sing-box pins; plus a keyed
`digest` that also moves on a new Salamander password). A backend type that cannot serve UDP
(`udpTransports` in `lib/backends/capabilities.ts`) is refused `servers.unsupported_transport`.
UDP 443 never collides with REALITY's TCP 443 (firewall ports carry a protocol, § Firewall
acknowledgement). A mode
named by a node is the only thing the role needs to know about it (`node_mode`); the machine
shape (Caddy or not, ingress, what an edge dials) follows from the mode's shape. A node FCP does
not manage (an operator's node, protected by Edges) may serve two modes on two ports, such as
`freedom-reality` on 443 and `freedom-xhttp` on another port added with Add a transport and
turned on for the node in the panel: each mode's group still carries exactly its own transport,
and FCP's check account sits in both groups (docs/edges.md "Protecting a node FCP does not
manage").

While freedom modes are only served through edges (`edge.freedom.edgesOnly`, docs/edges.md
"Freedom modes only through edges"), a mode of the freedom family is never given the shape
`direct`: `start` refuses `servers.freedom_mode_direct:<slug>` before any write, for a fresh setup
and for a mode a change adds. A mode the backend already carries direct is kept (its shape cannot
change); its nodes are withheld from its members while no edge covers them.

| Step       | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| observe    | A fresh look at the backend; everything below reads the cache. On a backend FCP does not write yet (below), a look that finds nodes or addresses stops the run with `servers.adopt_required` unless the request adopted it, which the row then records (`adopted`): `start` judged from what FCP had read before, which for a backend it never read is nothing.                                                                                                                                                                                                                                                                                                                                                                                  |
| families   | Every REALITY mode's family must exist, be on, and have a usable (qualified, active) name today: `servers.family_missing`, `servers.family_empty`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| profile    | The profile by name: adopted when compatible (`lib/backend/profileCompat.ts`: per mode the transport found under the mode's tag or a tag an earlier setup gave it, checked for protocol, network, security, listen, port, path, names, target and a usable key; keys and short ids never touched; an adopted tag is kept, since a backend keys transports by tag), otherwise created from the template (`lib/backend/profileTemplate.ts`: one transport per mode, born with the privacy posture, each REALITY transport with its family's target and usable names and its own key pair generated inside the claimed attempt). `servers.profile_incompatible:<tag>:<field>`.                                                                      |
| bind       | On an ADOPTED backend, the group guard of the next step runs first, so a stop for it leaves no family bound. Each REALITY transport is bound to its family (`sniFamilies.bind`, by the transport's own uuid, since a tag is unique per profile and not per backend): the family is the one authoritative allowlist from then on, and later name changes are rollouts (docs/edges.md). An adopted transport forwarding elsewhere than the family's target is `servers.family_target_mismatch`; one already bound to a DIFFERENT family is `servers.family_bound_elsewhere:<slug>` (that family's rollouts own its names, so an admin unbinds it or the mode names that family).                                                                   |
| groups     | Each mode's group, found under its name, or under a name an earlier setup gave the same mode (`FreeSocks-Reality` → `Privacy-Reality`, `FreeSocks-Relay` → `Freedom-Reality`, `FreeSocks-Fronted`/`FreeSocks-Fastly` → `Freedom-WebSocket`) and **renamed in place** through the ledger (its id and every member assignment survive; audited `servers.setup.group_renamed`), else created; carrying EXACTLY the mode's transport (a transport an earlier release left in the group is removed: a mode grants one way in). On an ADOPTED backend a group with members never loses a transport an enabled Host serves: before any family is bound or group written the run stops with `servers.adopt_group_narrows:<slug>`, every group as it was. |
| placements | Each group into its mode's pool (`addSquadUuids`). A mode that does not exist is recorded `skipped` and blocks activation of its nodes.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| templates  | The four subscription templates (`lib/backend/subscriptionTemplates/`, YAML byte-exact) reconciled on drift; a refused write (401/403) blocks activation unless the live template already matches. Kept current afterwards by the sweep ("Templates after setup").                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |

A ready row that still records a blocker (a drifted or refused template, a skipped placement, an
unbound family, drifted privacy) is re-run on the next request so the blocker can clear. The
setup row also carries the backend-wide **delivery gate version** (below).

**Templates after setup.** FCP owns the subscription templates, so a release (or a
resolver setting, below) that changes one must reach every backend already set up, and a change made on the backend (an edit, an upgrade
that resets one) must be put back. The `backend-bootstrap-sweep` cron (every 5 minutes,
`backendSetup.resyncTemplates`) runs the templates step alone on each ready backend whose
recorded templates are not all `matched` at the hash of what FCP ships now, and on every ready
backend whose live templates were last looked at an hour ago or more (`templatesCheckedAt`).
After a deploy that changed a template, that is one re-sync per backend; each run writes only
the templates that differ. It holds the setup's lease meanwhile (a setup request answers
`servers.setup_running`), the row stays ready, and nothing else of the setup runs. Server
changes switched off: nothing is written, and the switch is read again before every write. A
refused or failed write is recorded as during setup and tried again on every sweep;
`servers.setup.templates_installed` is audited when something was written or the outcome moved.
Before writing, the claim records a template FCP now ships differently under its new hash, not
matched: the review hash (`awaiting_approval`, below) moves and activation holds
(`servers.template_drifted`) until the outcome is recorded, so no node is approved or goes live
against the old template while the write is in flight. A node approved but not yet live parks
until it is approved again (`servers.review_stale`); live nodes are untouched. Members get the
new body on their app's next subscription refresh.

**The resolvers in app configs.** The templates never name a resolver for the member's own
network. The one lookup an app has to make there, the address of a server's name (the tunnel
is not up yet), uses the device's own DNS: Mihomo and Stash `proxy-server-nameserver: [system]`,
sing-box a `local` server (`route.default_domain_resolver`), and the legacy Clash body has no
`dns` section at all. Whatever the member set up (their network's resolver, Private DNS,
dnscrypt) answers it.

The one setting is the **tunnel resolver** (`convex/templateDns.ts`, the `templates.dns.tunnel`
row of `appSettings`; the rules in `lib/backend/subscriptionTemplates/dns.ts`), edited on Admin,
Settings, "DNS in app configs" (`GET` / `PATCH /api/v1/admin/template-dns`,
`admin:settings:read` / `write`; a body `{tunnel}` or `{reset: true}`; audited
`admin.template_dns.change`). Default `1.1.1.1`. It is asked through the tunnel, so the query
leaves from the node, for what an app cannot answer with a made-up address: sing-box over DNS
over TLS (`tunnel-dns`, the first server and so the default, with `detour` to the template's
group; it needs a certificate for its own address), Mihomo and Stash in plain DNS inside the
tunnel (`nameserver`, below).

A backend whose nodes answer DNS themselves (§ The node-local DNS resolver: On, and the block
seen on its profile) names **`192.0.2.53`** instead (`NODE_RESOLVER_PLACEHOLDER`, RFC 5737
TEST-NET-1, nothing behind it), and sing-box asks it in plain DNS (`type: udp`; DNS over TLS
is not DNS to Xray and would pass the node's rule by). The node's port-53 rule catches the
query whatever address it was sent to; anywhere that rule is missing the query reaches
nothing, so tunnel DNS fails instead of going to a public resolver. Each backend's templates
are judged and installed with its own DNS (`templateDns.templateDnsFor`), so its hashes differ
from the other backends' while it is on, and a change of its state re-syncs them at once.

The value is a public IPv4 address. A write that holds anything else (a name, a private or
reserved address, an IPv6 literal, a port) is refused with `validation`, and a stored row that
is not usable reads as the default, so a bad value never reaches a member's config. Not in the
generic settings route on purpose: a value here lands in every member's app. The retired
on-device list (`templates.dns.direct`) is read by nothing: a stored row changes no config.

**What the device's own DNS means per app.** sing-box's `local` server uses the system resolver.
Mihomo's `system` reads the system's resolver addresses itself (`/etc/resolv.conf`, or the
network adapters on Windows) and sends them plain DNS over UDP, straight from the device. With
`dns.enable: true` a `system` entry that finds no addresses fails the lookup; Mihomo's built-in
fallback resolvers belong only to its resolver for a config with DNS off.

Android has no `/etc/resolv.conf`, so the app hands the addresses over. FlClash and Clash Meta
for Android both take the DNS servers of the active non-VPN network (Wi-Fi or mobile data) from
Android and pass them to the core: FlClash's Go fork and Clash Meta for Android through
`dns.UpdateSystemDNS` (an Android-only build of `dns/patch_android.go`), FlClash 0.9.6 and later
through its Rust core's `network.update`. With no servers handed over the lookup fails; it never
falls back. These are the network's own servers, asked in plain DNS: a phone's Private DNS
setting does not apply to the server-name lookup. An Android Mihomo that hands nothing over (a
root module running the bare core) finds no `resolv.conf` unless one was written, and then
cannot look the server up.

**The known limit: a resolver that itself goes through the tunnel.** On a computer running the
app in TUN mode, the device's resolver can be a local program whose own upstream queries the TUN
captures: dnscrypt-proxy, systemd-resolved with DNS over TLS, or systemd-resolved forwarding to
a public resolver on Linux. Looking up the server's name then needs the tunnel, which needs the
server's address, so after a restart the app cannot connect until the member excludes that
resolver's traffic from the TUN (by process or address) or points it at their local network.
Where the device lists the network's own DNS servers (the usual case on Android, Windows and
macOS) the app asks them itself, from a socket that bypasses the TUN, and nothing loops. The old
templates avoided it by naming public resolvers, which is the choice these templates no longer
make for the member. A server given as an address in the config needs no lookup at all.

A changed setting is a changed template: its hash moves, so the re-sync above carries it to
every ready backend, and the save starts that re-sync at once instead of waiting for the sweep.
The claim hands the action the settings it staged the hashes under, so what is written is what
was recorded. Members get it the next time their app refreshes.

Address lookups in a sing-box body get a fake address and are resolved at the far end. Before
this, the other query types (the HTTPS records a browser asks for beside an address, TXT, SRV)
left the device directly for the resolver: a sing-box DNS server with no `detour` is dialled
from the device, not through the default outbound as the older server format did. They now
travel with the traffic they belong to. The renderer keeps the reference whole: a renamed
group takes the `detour` with it, and a removed one is pruned like every other reference
(`lib/edges/render/refs.ts`).

**DNS in the Clash-family templates.** Mihomo asks every listed resolver at once for every
lookup, A and AAAA both, and keeps an answer only as long as its TTL; it has no minimum. Each
template names one resolver in each list.

- **Mihomo** sets `respect-rules: true`: the queries for `nameserver` follow the rules like any
  traffic, and with one rule that sends everything to the proxy, they go through the tunnel.
  That covers what fake-ip does not answer itself (other query types, and the names on
  `fake-ip-filter`) and every lookup in `redir-host` mode (a member's own resolver,
  `lib/profileSettings.ts`). Mihomo refuses `respect-rules` without `proxy-server-nameserver`,
  which is `system`: server names are looked up with the device's own DNS, the one lookup that
  has to happen there.
- **Stash** does the same with `follow-rule: true` (its name for it) and
  `proxy-server-nameserver: [system]`. Its docs name the option without saying where it goes; published
  Stash configs put it directly under `dns:`. Stash is closed source and not in the
  compatibility suite.
- **The legacy Clash core** has neither key, so its body has no `dns` section and uses the
  device's own DNS (those apps get the app notice anyway, see `docs/client-compatibility.md`).
- No template has `default-nameserver`: it only looks up resolvers given by name, and none is.
- Mihomo's `fake-ip-filter` is `*.lan`, `*.msftconnecttest.com` and `*.msftncsi.com`: local names, and the
  Windows connectivity check, which compares the real answer and reports no internet otherwise.
  The stock list it replaced named consoles, NTP pools and services the templates have no reason
  to resolve for real (every connection goes through the proxy whatever its answer).

**Where a template sends traffic.** Every template sends what no rule claims to its proxy
group: the Clash, Mihomo and Stash ones route by rule (`mode: rule`; global mode ignores
`rules:` and routes through the engine's built-in GLOBAL group, which is DIRECT, so a member's
traffic would leave unproxied while the app looks connected) and end in `MATCH,<group>`; the
sing-box one's default outbound (its first, no `route.final`) is the selector, and its clash API
starts in rule mode. `defaultRouteFaults` (`lib/backend/subscriptionTemplates/defaultRoute.ts`)
pins it on every template, on rendered and renamed member bodies, and in the compatibility
suite, where real engines run what the panel serves from these templates
(`docs/client-compatibility.md`).

**What goes around the tunnel: only the member's own network.** Every template sends traffic
to private, loopback, link-local and multicast addresses (IPv4 and IPv6) and the IPv4
broadcast address direct, and nothing else. Through the proxy those would reach the node,
which drops private destinations, so a member could not reach their router, printer or NAS.
sing-box does it with one `ip_is_private` rule; the Clash, Mihomo and Stash templates list
the same ranges as `IP-CIDR` / `IP-CIDR6` rules, first, each with `no-resolve` so a rule on a
name never looks it up and names always go to the proxy (`lib/backend/subscriptionTemplates/localNetwork.ts`;
no `GEOIP,LAN`, which would make Mihomo download a GeoIP database on first start). The stock
Stash template's other DIRECT rules (download managers and torrent clients, other proxy apps,
Cloudflare WARP, Apple push and location services) are gone: each sent that traffic out from
the member's own address. Stash keeps refusing QUIC (UDP 443); apps retry over TCP, through
the tunnel. The sing-box template's dashboard (Yacd, downloaded once by apps that serve
`clash_api`) comes through the proxy group too: with `external_ui_download_detour: direct` the
first start looked GitHub up with the device's own DNS and fetched it outside the tunnel. A
test holds every template to this, and for sing-box checks every `detour` and `outbound` in
the config. Apps that import links decide their own routing: a link carries no rules.

**Who can use the app's local proxy.** Only the member's device: the Clash and Mihomo templates
set `allow-lan: false` (their mixed, SOCKS and redirect ports answer on loopback only; open to
the LAN they would be an unauthenticated proxy anyone on a shared network could use or
fingerprint), their controller listens on `127.0.0.1`, and the sing-box template's mixed
inbound listens on `127.0.0.1`. A test pins it for every template.

### Changing a backend's setup

Once FCP writes a backend, a new setup request is a **change** of its setup, never a fresh
setup. FCP writes a backend when its setup row has been ready (`readyAt`, stamped on the first
ready; a ready row older than the field counts too) or an admin adopted it (`fcpWrites` in
`convex/backendSetup.ts`; the view says `established`). Its nodes and addresses then are FCP's
own (enrolled, added from Servers) or are handled one node at a time (Adopt as an enrolled node,
holds), and no setup step touches a node or an address, so a change asks for no adoption. A row
that never got to ready proves nothing: what is on the backend may be anybody's, and
`servers.adopt_required` still applies.

Admin -> Servers -> Nodes shows **Backend setup** (the modes, the generation, the zone for
origin names) with **Change setup** while the backend is ready. The sheet opens filled in with
the current setup and says what the change does before it runs (a confirmation). What may
change (`checkChange`), anything else refused before a write:

| Change                         | What happens                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The zone for origin names only | Recorded **in place** at a new generation; the row stays ready and nothing runs, since no setup step reads it: no backend read or write, and no node that serves members or is fronted is touched. A WebSocket node enrolled while there was no zone (blocked on `servers.origin_hostname_missing`) takes its managed name (below), and on a move to another zone a node whose managed name nothing relies on follows it: a new machine revision for the role to apply. Audited `servers.setup.changed`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| A mode added                   | The setup **runs again** at a new generation. The new mode's transport must already be in the profile (Add a transport, on a node's page), checked against the last look at the backend (`servers.setup_transport_missing:<tag>:<field>`) and again by the run. Every mode already set up keeps what was found for it while the run looks again, and is **only looked at**: the run never writes its group or placement (on a backend FCP writes, `readyAt` set), and stops with `servers.setup_mode_drifted:<slug>` when its group no longer carries exactly its transport (refused before the start when the last look already shows it). The new mode gets its group and placement. Until the run is done no node can enroll or be approved; a node reconciled meanwhile lets its claim go and waits `pending` (`servers.setup_running`), and is reconciled once the setup is ready (`nodeIntents.afterSetupReady`, from `finish`). Delivery to members is untouched (the gate reads its own version, and edges keep dialing a front node by the same name). |
| Nothing (modes reordered)      | Nothing: the same generation.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |

Refused, because nodes and members rely on them: another profile name
(`servers.setup_profile_kept`); a set-up mode removed, or its group name, shape, family, PROXY
protocol, WebSocket path or port changed (`servers.setup_mode_kept:<slug>`; add a new mode
instead; a mode a stopped run never set up may be changed or taken out again); another zone, or none, while any node that is not retired has a managed origin name in
the current one that something relies on (`servers.origin_zone_in_use`): it was ever live, an
Edges origin (a protection) dials it, it was adopted, or it is being retired (`originNameHeld` in
`convex/lib/backend/originDns.ts`). A node with a managed name that served nobody does not hold
the zone: it follows the move in a new machine revision for its new name, made in the same
transaction that records the new zone (`moveUnheldOriginNames` in `convex/backendSetup.ts`, on
the in-place path and on a change that also adds a mode alike), and its reconcile withdraws the
old record through its own obligation before it writes the new one. Until every such record is
withdrawn, the old zone's DNS account cannot be removed (`edge.account_referenced`): its records
are reached only through it, since a withdrawal falls back only to an account of the setup's
current zone. With no zone any more it waits for a hostname again
(`servers.origin_hostname_missing`, its record withdrawn first). Another account holding the SAME
zone is always fine: every name stays, and FCP finds its records again by name and marker. Any
number of backends may use the same zone: each name is its node's own label.

### A mode's encrypted twin

A WebSocket mode behind a CDN is not end to end: the CDN holds the VLESS stream in the clear
([backends.md](backends.md) § "VLESS Encryption"). Its nodes can serve the same mode a second
time, with VLESS Encryption inside the stream, on another loopback port and path behind the same
front server, so the same fronts reach it. A transport that runs the layer refuses every app
that does not speak it, so the mode's own transport is never switched: the twin is a **second
transport of the profile**, and the mode keeps both.

1. **Add the transport.** Add a transport, WebSocket, another port and path, "Encrypt inside the
   connection" (`addInboundFromTemplate` with `encrypted`). Its server key is made in the
   attempt and lives on the backend only. No node serves it yet.
2. **Make it the mode's.** `POST {slug}/modes/{mode}/encrypted-twin {action: "attach",
transportTag}` (`convex/backendTwins.ts`). The transport is checked against the last look at
   the backend (`lib/backend/modeTwin.ts`), the mode's group is rewritten through the ledger to
   carry both transports, and the setup records the twin (`panelSetups.modes[].twin`: tag,
   transport, loopback port and path; never a key). `{action: "detach"}` takes it out of the
   group and off the setup; the transport stays on the profile.

Both steps are on Nodes, below the table, under **Encryption behind a CDN**
(`ModeTwinsCard.svelte`), one row per WebSocket mode behind a CDN. A mode with no encrypted
transport to take is offered "Add an encrypted transport", which opens Add a transport filled
in (the mode's tag with `_E`, its port plus one, its path with an `e`; `twinPreset`). On
screen a twin is named after its mode with ", encrypted" ("VLESS WebSocket CDN, encrypted",
`src/client/lib/transportName.ts`), never "... E". The setup
view lists the transports a mode could take (`twinCandidates`: the rule the attach applies, and
none a node already serves or an address already uses), so the row offers only those. A mode
with a twin says how many of its nodes serve it, once the node list is read; each node is
turned on from its own page (§ "A node serving the encrypted twin"). A twin whose group change
did not land (`twin.attached` false: recorded, but the mode's group does not carry it) is
shown as that, with the same attach to ask again.

| Refused                               | When                                                                                                                                                        |
| ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `servers.twin_unsupported`            | The mode is not a WebSocket mode behind L7 fronts (a REALITY mode is end to end already).                                                                   |
| `servers.twin_present`                | The mode already has another twin.                                                                                                                          |
| `servers.twin_transport_unknown`      | The setup's profile, as last observed, has no transport with that tag.                                                                                      |
| `servers.twin_transport_taken`        | The transport is a mode's own, or another mode's twin.                                                                                                      |
| `servers.twin_not_websocket`          | It is not a loopback VLESS WebSocket transport with a port and a path.                                                                                      |
| `servers.twin_not_encrypted`          | It runs no VLESS Encryption.                                                                                                                                |
| `servers.twin_encryption_unreadable`  | FCP cannot read its VLESS Encryption on the profile.                                                                                                        |
| `servers.twin_encryption_unsupported` | FCP's own sessions cannot speak it (the `random` appearance, several keys), so it could not be proved.                                                      |
| `servers.twin_same_route`             | It shares the mode's port or path: the node's front server tells the two apart by them.                                                                     |
| `servers.twin_already_served`         | A node already serves the transport, or an address already uses it: in the group it would go live to members unproved.                                      |
| `servers.setup_mode_drifted:<slug>`   | The mode's group holds something else than the mode's transport (and its twin). Attach and detach both refuse: a rewrite would drop whatever else it holds. |
| `servers.twin_in_use` (detach)        | A node still serves the twin.                                                                                                                               |
| `servers.twin_absent` (detach)        | The mode has no twin.                                                                                                                                       |

**When a change does not land.** The twin is recorded with the attach request, so after an op
the backend refused, asking again only claims the group again. A detach keeps the record
(`twin.detaching`) until the group is seen without the twin (`backendTwins.settle` after the
op, or the next ask): the setup never forgets a transport its group still carries. A failed
send is an unknown outcome to the ledger like any other (§ Writes: the operations ledger) and
is settled there before the same thing can be asked again.

A mode's group carries **exactly** the mode's transport and its twin (`groupCarriesMode`): that
is what a change of the setup checks a set-up mode against, so a mode with a twin is not read as
drifted, and one whose group holds anything else still is. Putting the twin into the group gives
members nothing new by itself: no node serves the transport and no address names it. Turning it
on for a node is its own step (§ "A node serving the encrypted twin"). Audit:
`admin.servers.mode_twin.attach|detach` (backend, mode, tag, port, what the node is verified by;
never a key or a client string).

### A node serving the encrypted twin

A mode's twin does nothing until a node serves it. That is switched on per node
(`POST {slug}/nodes/intents/{id}/encrypted-twin {action: "add" | "remove"}`: the node page's
"Encrypted twin" card turns it on, its row under Transports shows its stage and stops it;
`convex/nodeTwins.ts`, `panelNodeIntents.twin`). The twin has a lifecycle
and evidence of its own: nothing in it touches the node's own transport, its address, its
machine revision or its approval, and closing the twin leaves the plain path exactly as it was.

| Stage        | What holds                                                                                                                                                                                                                                                                                                                                       |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `activating` | The node reconcile turns the twin's transport on for the node (its active set is its own transports plus the twin: the node's connections restart once). The node's front server is handed the twin's route. FCP writes the twin's address **switched off**, names it to the renderer, and checks the twin's path through every published front. |
| `serving`    | The address is on. The twin is handed out through the fronts that passed and no other. Each front is checked again before its check is an hour old.                                                                                                                                                                                              |
| `removing`   | No front counted, the address off and then deleted, the renderer forgets it, and the transport is dropped from the node.                                                                                                                                                                                                                         |

**An adopted node.** It may serve the twin like any other: what counts is that FCP runs its
front today (its listener, the address FCP keeps for it, and published fronts of FCP's), not how
it was adopted. A node adopted while an earlier tool fronted it keeps "Its edge was made outside
FCP" (`adopted.externallyFronted`) after FCP's own edges take its front over; that switch says
how the node reopens after a maintenance and nothing about the twin.

**The route.** The node's front server must send the twin's path to its loopback port. A node
the role runs reads it with its other routes: the bootstrap answer's `ingress.routes` carries
the twin's route beside the node's own whenever the node's mode has a twin on the backend (not
only while the node activates or serves it), so a new node's first role run already sets it up
and switching the twin on or off needs no further run. A node whose role last ran before its
mode got the twin needs one more run. FCP records the routes each run was handed
(`panelNodeIntents.servedRoutes`), so the node page says whether the twin's route reached the
role (`routeServed`), and which routes the node's front server still has that FCP no longer
hands out (a twin taken off the mode since, `staleRoutes`): until the role runs there again, no
new transport may take such a route's path or port (`servers.route_still_served`), since that
path would reach it. Until the twin's transport is on for the node, the path has
nothing behind it and its front server answers it as a dead upstream (a 502). It is not a
machine setting, so no machine revision moves and nothing is approved again. On a node no role
runs (an adopted one), an operator adds the route by hand; the node page shows it. Nobody
confirms the route: the check through each front is what proves it, and it is made again every
few minutes until it passes.

**The address.** One address per node, named like any address of the node's listener with the
twin's key in place of the listener's (`<node>-relay-<twin key>`,
`lib/edges/listenerEncryption.ts`), bound to the twin's transport, at the target of the
listener's own address (`lib/backend/nodeTwin.ts` `desiredTwinHost`). It writes no path: the
path is the twin transport's own. It follows the listener's address when a front is replaced,
without being closed for it, since the renderer rewrites both per front. It goes through the
ledger like every write; FCP's own run is the one writer there that may use a remark of that
form.

On the node's page the twin's transport is listed as "encrypted inside" (`TransportView.encrypted`)
and marked as a twin: its one address is FCP's (`AddressView.fcpOwned`, by the uuid recorded or
its remark form on a twin's transport), shown as "one of this node's addresses above, encrypted
inside the connection" like the listener's own, and no address is added to it by hand.

**The check.** One session per published front (`frontQualifyOps.runTwin`): the front's own
name, the listener's transport and FCP's test account, at the twin's path, spoken with the
twin's client string. That one session proves the route, the transport and the front together.
Nothing is recorded on the edge; the listener keeps the fronts that passed
(`relayListeners.encryptedTwin.edges`), and the renderer hands the twin out through those
fronts only. A front published later gets the plain entry alone until its own check passes,
and a check three hours old no longer counts (`matcherOf`), so a run that stopped withholds the
twin instead of handing it out on old evidence. With no front passing, the address stays off.

**Only where bodies are rendered.** A node serves a twin only while its members are served
through its fronts: the origin holds the node's delivery binding, and it is not deferred
(`servers.node_twin_not_rendered`). Without it members get the backend's body as it comes, and
the twin's entry would reach every app raw, past the per-app rule and the per-front limit. It
is refused up front, and a serving twin closes when the binding goes.

**What closes it.** The checks are bound to the twin's transport, what its node is verified by,
its port, its path, the listener and the listener's revision (`twinRevision`; a material change
of the listener in place moves it, as it does its fronts' own proofs): a change of any of them switches the
address off and counts no front until every front is checked again
(`servers.node_twin_drifted`). So does the transport going off on the node, the node going
offline, the listener losing its address, and the node leaving its fronts (a restore to
direct, a removal): the twin's address goes off first, so it never outlives the listener that
makes its entry a template. While a front is being replaced or the origin is quarantined,
nothing of the twin is written or checked; what it is handed out through stays as it was.

**A node behind fronts.** The ledger refuses any change that restarts a node an origin stands in
front of. Turning a twin on or off is the one exception, and it is checked, not trusted
(`backendWrites.requestNodeUpdate` `twinToggle`, `onlyTogglesTwin`): same address, port and
profile, and every transport that comes or goes is some mode's twin on the backend's setup.

| Refused / reported                | When                                                                                                                                              |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `servers.twin_absent`             | The node's mode has no twin on this backend (or it is being taken away).                                                                          |
| `servers.node_twin_present`       | The node already serves it.                                                                                                                       |
| `servers.node_twin_absent`        | Remove, on a node that does not serve it.                                                                                                         |
| `servers.node_twin_no_front`      | FCP runs no front for the node's own transport (no origin, an address FCP does not own, or none).                                                 |
| `servers.node_twin_not_rendered`  | The node's members are not served through its fronts (no active delivery binding, or a deferred one).                                             |
| `servers.twin_listen`             | The twin's transport listens on another address than `127.0.0.1`.                                                                                 |
| `servers.node_twin_remark_long`   | The twin's remark is longer than the listener's own and past 40 characters (it may be as long as the listener's, which the backend already took). |
| `servers.node_twin_transport_off` | The transport is not on for the node yet (the node reconcile turns it on).                                                                        |
| `servers.node_twin_front_busy`    | A front is being replaced, or the origin is quarantined.                                                                                          |
| `servers.node_twin_check_failed`  | No published front carried the twin.                                                                                                              |
| `servers.node_twin_drifted`       | Something its checks were made under moved.                                                                                                       |

A twin listens on `127.0.0.1` (`servers.twin_listen`; a mode takes no other transport as its
twin): the node's front server is given a path and a port and proxies to that one address. A
twin taken away and asked for again is recreated on purpose, past the mark its removal left on
the address's name. A rename waits out the twin's run and the twin's run waits out a rename;
the rename's length check counts the twin's key with the listener's own.

A retiring node's twin address is removed with its other addresses (by the uuid recorded, or,
after a create that landed while its run stopped, on the twin's transport under the node's
origin remark form). The mode's twin cannot be
taken off the backend while a node serves it (`servers.twin_in_use`). Audit:
`admin.servers.node_twin.add|remove`, `servers.node.twin_serving` (how many fronts),
`servers.node.twin_closed`, `servers.node.twin_check_failed` and `servers.node.twin_front_failed`
(a code word; said once, not on every look), `servers.node.twin_removed`. Never a front's name,
a path, a key or a client string.

### Adopting a backend

A backend that already has nodes or addresses, and that FCP does not write yet (above), is never
quietly set up: `start` refuses with `servers.adopt_required` until the request carries
`adopt: true` (the sheet's typed confirmation). `start` reads what FCP last saw of the backend;
the run's own first look reads the backend itself, and stops with the same code when it finds
nodes or addresses on a backend FCP never read. Adopting means FCP becomes the backend's writer
as it is: the profile is adopted under its existing tags, groups an earlier setup named are
renamed in place, and no member loses a way in: a group with members that grants a transport an
enabled Host serves, beside its mode's, stops the run before any family is bound or group
written (`servers.adopt_group_narrows:<slug>`; the operator takes that transport out of the group, or
moves those members to a group of their own, and sets up again). What does change for members is
their app's configuration: the templates step installs FCP's four subscription templates in
place of the backend's (`mode: rule`, `allow-lan: false`, FCP's cache names), which members' apps
take at their next refresh; some apps pick their server again once. Nothing about how they
connect moves. The setup row records `adopted`; a change of the setup later never sets it.

**Adopting a node** (`POST {slug}/nodes/adopt {nodeUuid, mode, externallyFronted?, hostUuids?}`,
`nodeIntents.adoptNode`): a backend node that already serves members becomes an enrolled node
that is **live at once**: its row must run the mode's transport; evidence and approval are
synthesized as `adopted`. A direct node's addresses on that transport become its committed set:
the ones the admin names (`hostUuids`; the adopt dialog lists the transport's addresses to tick),
else every one whose remark carries its name (FCP's `<node> | ` form, or the node role's
contract v1 `<node>-reality`, `<node>-ws[-<hex>]`, `<node>-xhttp[-<hex>]`, the forms node
pinning reads) or whose address is the row's. Only a Host turned on counts (one turned off
is not live, and a re-approval would turn it back on as a candidate), never one another node
recorded. A direct node with none is refused (`servers.adopt_addresses_missing`: nothing would
tell its members' Hosts from anybody else's), and so is a named address that is off, not on
the transport or another node's (`servers.adopt_address_unknown`). A node is adopted as the mode its
members reach it on: when the addresses turned on under its name (FCP's form or the role's v1 remark) are all on
another transport it runs and none is named, it is refused (`servers.adopt_mode_mismatch:<tag>`, naming the set-up
mode of that transport, or saying to add one with Change setup). Under the wrong mode a maintenance whose checks
never pass, or a retirement (which removes its row), would take the node from those members, and it could never be
adopted as their mode. Where its members reach it is read from those Hosts (the
test link, one per address with the endpoint it dials; the review's address tuples; its public
address, or, for a Host that dials a name, its origin address, which edges dial once Edges
protects it), never from the row, which may hold a private management address. A fronted node whose edge FCP does not run yet (an earlier
tool made it) is `externallyFronted`: it needs no standbys until Edges protects it, one node
at a time, through the normal flow; after maintenance its approval commits in its own
transaction (nothing of FCP's publishes for it, so nothing would wake a run waiting at
publish), or is refused with nothing changed. A WebSocket node is adopted with its **origin
name** (`originHostname`; the dialog's "Origin name"), required
(`servers.adopt_origin_name_required`): the name its CDN fronts dial, the one its Caddy's
certificate is for. Edges dials the same name once it protects the node (the node's origin and
ingress, `enrolledOriginOf`). It is a DNS name (an address is refused, `validation`), on a
WebSocket mode only, and no other node's (`servers.origin_name_in_use`, checked as well when a
node's settings give it an explicit hostname).
It is taken here because an adopted node's machine settings never change afterwards: a
change that moves its machine revision (a hostname, an address override, IPv6, the node port)
is refused (`servers.node_adopted`), since the role never runs there to apply it and the node
would stay closed for good. Its country, which the backend row carries, still changes. The role is never run for an adopted
machine, which is also why its retirement is closed by an admin rather than by a report
(below): a role `PUT`, `bootstrap` (the node secret is never read for it) or `applied` under its
name is refused (`servers.node_adopted`), unless an admin handed the node to the role (§ Handing
an adopted node to the node role).

A node Edges already protect while FCP does not manage it (docs/edges.md § "Protecting a node
FCP does not manage") keeps what its members hold. Each L4 address of its origin whose
confirmation is current when it is adopted (in use or a spare) keeps it: the confirmation was
taken with no REALITY authentication component, enrolling the node adds one
(`panelNodeIntents.authRevision`), and the render gate would otherwise withhold each of those
addresses from members until it was tested again. Adoption changes nothing on the node (its key,
transport and edges are what they were tested with), so each such record is bound to the auth
revision the node is adopted with, keeping who confirmed it, how and when (`carryConfirmations`;
the result's and the audit's `carried`). From then on a key change stales it as for any enrolled
node (`reality_key_changed`). A record that was not current stays as it is. The adoption also
keeps the address its edges dial: an L4-fronted node has no address of its own to read (no Host
dials it, and the row may hold a private management address), so the origin's address becomes
the node's (its public IPv4, or `originAddressOverride` for anything else); a protection made
again later plans from it, never from the management address. What "Its edge was made outside
FCP" (`externallyFronted`) decides for such a node is how it reopens after a maintenance (or a
drift) closed it. Either way Approve reopens it on the addresses it has and buys nothing. Off, as
for an enrolled node (§ A fronted node's activation, "Approve on the addresses it has"), the
approval first checks that every transport keeps an address whose check is current, so a key
change refuses it until the addresses are tried again; with none left, **Front again** (a
fresh address on every listener members are served through, tested, the old ones drained) is
the way back, since a fresh protection is refused (`edge.node_already_bound`). On, the approval
needs no standbys and checks nothing; the render gate still holds each address whose check went
stale (a key change) back from members until it is tested again.

A node is not adopted while the profile carries a change made on the backend outside FCP that
nobody has seen (`servers.foreign_profile_edit`): its first reconcile would close it as drift.
Press **Seen it** on Servers first.

An adopted node is **reconciled as it was adopted**, so the reconciles a rename, a settled port
change, Finish maintenance or a settings change schedule leave what members hold alone: its row
keeps the port it talks to the backend on and every transport it served when adopted
(`adopted.activeInboundUuids`; members of other groups may reach the node on them), and its
recorded addresses are authoritative: none is created per server name, none deleted, re-remarked
or re-addressed for not matching FCP's remark scheme, so a remark the operator chose is never
drift (a settled port change moves the ones on the old port, above). A revision that moves under
its evidence (the REALITY material, a foreign profile edit) still closes it as drift. A rename
moves only FCP's remark forms, so an adopted node with an address under any other remark, or
with a Host the node role's contract v1 remarked for it (`<node>-reality`, a front node's
`<node>-ws-<hex>`, recorded or not), is not renamed (`servers.node_rename_foreign_hosts`): the
rename would leave it naming the old name. A re-approval (after maintenance) turns on only the
recorded addresses that are off, and a failed or superseded run turns off only those (§ Node
lifecycle, `activating`): the address members held stays on.

Before the admin adopts, the dialog says whether the mode's transport on that node lets every
client in: the tree carries each node's Xray version (`xrayVersion`, from the panel's node row)
and, per transport it serves, `realityRefusal`, judged from the transport's `minClientVer` /
`maxClientVer` as the last look read them (`src/shared/contracts/realityClients.ts`; docs/edges.md
§ "Protecting a node FCP does not manage"). A REALITY transport with no `minClientVer` on Xray
v26.7.11 to v26.7.28 refuses every sing-box and Mihomo client; adopting puts members on it at once, so the dialog
names the families, each reason and its fix (`"minClientVer": "1.8.1"` in its `realitySettings`,
for the first). A warning: Adopt still works.

### Handing an adopted node to the node role

An adopted node can be handed to the node role, so the role runs its machine like any node it
set up (the same machine setup, the role's firewall, front server and kernel settings, and
egress routes, § Egress routes, which an adopted node never gets) while FCP keeps the node's
record (`panelNodeIntents`) and its backend node. Nothing members hold changes
(`convex/nodeTakeover.ts`; the node page's **Hand this node to the node role**).

1. **An admin asks** (`POST {slug}/nodes/{intentId}/hand-to-role {machineName}`,
   `admin:servers:manage`, audited `servers.node.takeover_requested` without the machine name):
   `takeover = {state: 'awaiting_role', requestedAt, machineName, actorAdminId}`.
   `machineName` is the inventory host the role will run on. Refused with server changes off
   (`servers.manage_disabled`), for a node that is not adopted (`servers.node_not_adopted`), is
   being retired (`servers.node_retiring`), or that a server change holds right now (a
   backend-write op claiming its row, `servers.op_running`; a rename,
   `servers.node_rename_running`). `DELETE` on the same path cancels while it is
   `awaiting_role` (`servers.takeover_not_pending` otherwise; audited
   `servers.node.takeover_cancelled`); the node stays adopted.
2. **The role enrolls** (`PUT {slug}/nodes/by-name/{name}`). An adopted node's registration is
   accepted only while `awaiting_role`, and only from the same machine, so the takeover itself
   moves nothing (`nodeIntents.takeoverMismatch`): the run's `machineName` is the one the
   admin gave (required; host names compare case-insensitively), the same `mode`, the management address the
   backend dials the node at, and the public IPv4 FCP has for it when it has one (an adopted
   node's is read from its addresses, so it may have none). Anything else is refused with
   `servers.takeover_mismatch`, naming what differed; without a takeover the old
   `servers.node_adopted` refusal stands. The page shows the run's command with FCP's values
   (`-e node_machine_name=… -e node_management_address=… [-e node_public_address=…]`). Accepted, `adopted` moves to
   `takenOver` (with `takenOverAt`) and the takeover is `enrolled` (audited
   `servers.node.taken_over`). The intent, its `nodeUuid`, its backend node, machine revision,
   evidence, approval and delivery stay as they are: no second backend node, no close, no
   re-approval. The node port becomes the backend row's own if they ever differed. When the
   first public IPv4 the role reports would move what edges dial (`originAddressOf`: an
   L4-fronted node with no address of its own dialed its management address), that address is
   kept as the node's `originAddressOverride` (the audit's `originPinned`). Whose report confirms the node's
   firewall moves to the role: its extra modes' `firewall.confirmedBy` and every waiting
   `panelPortRequirements` row of the node go from `operator` to `role` (the audit's
   `firewallHandedOver` counts those still waiting), so the role's first applied report
   confirms them. The report is never
   an endpoint move (§ Node registration): nothing it is reached at moved.
3. **Bootstrap** serves the node like any enrolled node: the node secret, `node.port` (its
   backend row's port), its `ingress`, `origin`, `firewall` and `egress` (a Freedom node of a
   backend with egress routes provisioned gets `egress.warp`).
4. **The first applied report** completes it (`takeover.state = 'done'`, audited
   `servers.node.takeover_done`). An adopted node's `appliedRevision` already equals its
   machine revision, so the report takes the same-revision path: no stage moves. Its
   `egressWarp` counts for egress readiness like any role-run node's.

**What the node came with still rules it.** An adopted node's record carries two facts
(`lib/backend/adoption.ts`). Who runs the machine is read from `adopted` itself, so after the
takeover the role's routes, a machine-settings change, the firewall confirmation of a port
change or an extra mode (now the role's report), the twin's route and egress treat it as a
role-run node. What it came with is read through `adoptionOf` (`adopted`, else `takenOver`), so
a reconcile keeps every transport it served (`activeInboundUuids`), its recorded addresses under
the operator's remarks (never one per server name, none deleted), their port moves
(`portMoves`), and an edge FCP does not run (`externallyFronted`); the test link and the review
still test the addresses members dial, a rename still refuses foreign remarks, and its origin
name is still held across a zone move.

The role's first run recreates the node container (open sessions drop once) and rewrites the
machine's firewall, front server and kernel settings: the dialog says so. On the Egress routes
card, the nodes the role does not run are named, not only counted.

### Moving to modes

The release that introduced modes carried a one-shot mutation, `backendSetup:migrateContractV2`,
that cleared the rows of the shape before it (the v1 handoff rows, v1 reservations on
`panelOwnership`, and `panelSetups` / `panelNodeIntents` rows without modes). No deployment holds
such rows any more, so the mutation and the TRANSITIONAL schema fields that accepted them are
gone. A deployment that still holds them (one that skipped that release) must deploy a release
that has the migration and run it first: Convex validates every stored document on each push, so
this schema refuses those rows.

### Egress routes

Some sites refuse datacenter addresses (Google among them: Gemini fails from a node's own
address). Egress routes send an admin-chosen list of sites from **Freedom** transports out
through a local **Cloudflare WARP** proxy on each node instead (`convex/egress.ts`,
`lib/backend/egressRoute.ts`, `lib/egressConfig.ts`; tab: Settings -> Backends ->
**Egress routes**). Everything ships dormant. Privacy modes never use it: only modes whose
catalog family is `freedom` are ever routed or provisioned, as an invariant of the code.

**The sites** (`egress.rules`) are Xray domain rules, `domain:` (the site and everything
under it) or `full:` (that name only), at most 128. The default is all of Google, YouTube
included. A bare top-level domain is accepted only for a company's own one
(`domain:google`); `geosite:` lists are refused until the exact category is shown to parse on
every node image. `egress.dropQuic` (default on) drops QUIC (UDP) to the sites, whether or not
WARP is up, so apps fall back to TCP: WARP's local proxy carries TCP only. The drop needs Xray
to read the site's name in the QUIC handshake: it did for Chromium on beta (2026-12-02; Google
and YouTube fell back to TCP, the front page about 0.8 s slower), not for a non-browser client
(Python `aioquic`), whose QUIC then goes out directly.

**Stages, one backend at a time** (`egress.backend.<id>`):

| Stage                      | What happens                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Off                        | Nothing.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| Install WARP (`provision`) | The bootstrap answer of the backend's role-run Freedom nodes (a node whose mode is a Freedom mode, or whose panel node serves a Freedom transport on the profile: the same test the readiness count uses) carries `egress: { warp: { port: 40000 } }`; the node role installs the official `cloudflare-warp` client (MASQUE, local proxy mode, one free registration per node) on its next run and reports `egressWarp: { ready, port }` in its applied report. The report is a record of that run (`panelNodeIntents.egressWarp`, bound to the revision it applied), not live health; a later report without it clears it. |
| Route sites (`active`)     | Refused (`egress.not_ready`) until every role-run node serving a Freedom transport on the profile reported WARP ready on port 40000 at its current machine revision. Nodes no role runs (adopted, or not enrolled) cannot report: activation names them and needs `acknowledgeUnverified` (the card asks). Then the backend's profile gets FCP's egress block.                                                                                                                                                                                                                                                              |

Back down: **Route sites -> Install WARP** marks the backend's profiles `removing` and strips
the block; **-> Off** is refused (`egress.still_routed`) while any profile still carries it, so
WARP never goes before the routes that use it. The port is fixed at 40000 in this version.

**The block FCP owns** in the profile (the rest of the config is never touched):

- outbounds `fcpwarp`, `fcpsocks` and `fcpdrop`. `fcpwarp` is a **freedom** outbound that
  dials through `fcpsocks` (socks to `127.0.0.1:40000`) by `sockopt.dialerProxy`: freedom
  resolves a hostname target on the node and refuses a private or loopback result (Xray's
  default), so a routed name that resolves to 127.0.0.1 can never reach the node's own
  services through the proxy. `fcpsocks` is written flat (`settings: { address, port }`); see
  "The proxy outbound's form" below. `fcpdrop` is a blackhole. Xray matches balancer and observatory
  selectors by tag **prefix**, so no owned tag starts with another, and a profile carrying any
  other tag those selectors would catch is refused (`tag_collision`). A profile that already
  has a piece under one of our names while `egressProfiles` has no record of FCP writing the
  block there is refused too, and a strip leaves such a piece alone: FCP never adopts,
  replaces or deletes an operator's own outbound;
- balancer `fcp-egress`: selector `fcpwarp`, strategy `leastPing` (WARP is chosen only after a
  healthy observation, so a node without WARP never sends a site to it), `fallbackTag` = the
  profile's own freedom outbound;
- `burstObservatory` on `fcpwarp`, fetching `egress.probeUrl` through WARP (interval 10 s,
  timeout 5 s, 2 samples). A profile with its own observatory is refused, and so is one whose
  routing is a `script` (it takes over outbound selection, so the rules might never run);
- three rules, scoped to the Freedom transports (their encrypted twins included), inserted
  right after the profile's last rule to a blackhole so an operator's deny rules keep
  precedence: `fcp-egress-private` (the sites given as a private, loopback or link-local
  address -> drop; hostnames are covered by `fcpwarp` itself), `fcp-egress-quic` (UDP -> drop,
  when `dropQuic`), `fcp-egress` (TCP -> the balancer).

**Beside a cover-site router** (docs/edges.md "A list with a site per name"): the egress
block and every router keep one order whichever was written first
(`lib/backend/ownedBlocks.ts`), egress never falls back to a router's freedom outbound, and
its rules never name the router inbound, so cover traffic never goes through WARP.

**What the fallback guarantees:** Xray runs a burst-observatory cycle every interval x
sampling (20 s) and marks an outbound failed after one or two failed cycles, so NEW
connections to the sites go out directly within about a minute of WARP failing. An open
session, or a dial that fails before then, does not move. Measured on beta (2026-12-02): new
connections went out directly 20 to 33 s after the tunnel was lost and returned to WARP 5 to
9 s after it came back. `warp-svc` closes its proxy listener whenever its tunnel is down, so
"listener up, tunnel dead" does not last.

**Writes** go only through the backend-write ledger, in the same op as the logging posture
(`backendWrites.requestLoggingPatch` with `egress: { desired, owned, revision }`; one send,
one node restart), so they need server changes on and a backend FCP set up. Every settings or
stage change bumps `egress.revision`; an op carries the revision it was planned at and is
never sent once it moved, so an older enable can never land after a disable. Before a write
that puts the block in, its profile is recorded `pending` in `egressProfiles`, so the strip is
owed even if the write lands while routing is being turned off and the run never records its
outcome. The logging run passes no egress and leaves the block as it is. The hourly
`egress-routes` cron (and a run scheduled at once after each change) strips the block
wherever it is no longer wanted, a backend that is no longer active included. A strip works
on a profile whose `inbounds` list is empty (it takes out only FCP's pieces); a config with no
`inbounds` list is never written. A Freedom transport whose sniffing does not read both TLS
and HTTP (or is metadata-only) is reported: domain rules cannot match its traffic.

**The proxy outbound's form:** Xray 26.12.22 removed the nested `settings.servers` list from
`socks` outbounds and refuses the whole config over one, so the node's core does not start. FCP
used to write that form and now writes `settings: { address, port }`. Tested on 26.11.9 and
26.12.22 (2026-12-27, local): both start on it and carry a routed site through the proxy. A block in the old form is still FCP's own (it goes by the tags and the `egressProfiles`
record, never by the shape), so a strip takes it out whole and the `egress-routes` run replaces
it: nothing to set, no revision moves. After the update that carries this, the hourly run
rewrites each profile that routes sites once, and `egress:run '{}'` through the deployer does it
at a time you pick. Like any profile write it restarts Xray on every node running the profile,
so members on them reconnect briefly. **Before a node image with Xray 26.12.22 or later goes on
any node**, run it until every row says `unchanged`. A profile is left in the old form while server
changes are off (`skipped`), the backend's setup is not ready (no row at all), another change
holds it (`held`), or it refuses the block (`refused`). Going back to an FCP release from before
this puts the old form back within the hour, so don't once a node runs such an image.

**Nodes that join later:** while a backend routes sites, a Freedom node on its profile that
has not reported WARP, or one no role runs that was not among the nodes acknowledged at
activation (`egress.ack.<id>`), is listed on the card as needing attention. Under leastPing
such a node keeps sending the sites out directly until WARP answers there.

Routes: `GET /api/v1/admin/servers/config/egress` (`admin:servers:read`), `PATCH …/config/egress`
(`rules`, `dropQuic`, `probeUrl`) and `PATCH …/config/egress/backends/{id}` (`state`,
`acknowledgeUnverified`) (`admin:servers:manage`). Audited as `admin.egress.change`
(changed keys and revision, never the sites) and `admin.egress.backend` (from, to).

### The node-local DNS resolver

Members' DNS, and Freedom's own lookups, can be answered by a resolver on each node instead of by
a public resolver a member or FCP picked (`convex/nodeResolver.ts`,
`lib/backend/resolverRoute.ts`, `lib/resolverConfig.ts`; tab: Settings -> Backends -> **Node
DNS**). The node role runs it on every node: unbound on loopback only (`127.0.0.1:53` and
`[::1]:53`), resolving from the root servers itself, validating DNSSEC, with no query log, and
dropping answers that point at loopback, private, link-local or overlay addresses (the role's
README, "Node-local DNS resolver"). Every role run reports it in the applied report,
`nodeResolver: {ready, port}`, kept as a record of that run (`panelNodeIntents.nodeResolver`,
bound to the revision it applied); a later report without it clears it. Everything ships
dormant: a backend's profile changes only when an admin turns it on.

**One backend at a time** (`resolver.backend.<id>`): **Off** or **On** (`active`). On is
refused (`resolver.not_ready`) until every enabled node on the backend's profile reported the
resolver ready on port 53 at its current machine revision. A node no role runs (adopted, or not
enrolled) refuses it outright (`resolver.unverified_nodes`): unlike egress there is no
acknowledgement, because a node without a resolver would answer no DNS at all, where a node
without WARP only sends its sites out directly. Hand such a node to the role first.

**The templates follow** (§ The resolvers in app configs): a backend's app configs name the
placeholder `192.0.2.53` only while it is On, its profile is seen carrying the block
(`resolverProfiles` `carried`, `applied` or `pending`), the ledger op that wrote it has finished
the work it queued on the nodes (`asyncEffect` `complete`: the nodes run the new profile, not
only the panel stores it), and every enabled node of the backend runs that profile (the
templates are backend-wide; On is refused with `resolver.other_profiles` while a node runs
another one). So no app is told to send DNS where nothing answers it. Every state change, and every recorded outcome that moves that answer,
re-syncs the templates at once.

**Off drains first** wherever the block was on a profile: apps refresh their config on their
own schedule, and one still naming the placeholder would lose its DNS the moment the rule went.
So Off sets `{"state": "draining", "until": <now + 7 days>}` (`RESOLVER_DRAIN_MS`): the
templates go back to the tunnel resolver at once, the block stays (and so does the
verification gate), and past `until` the state reads as off and the next run strips it. On
during a drain is On again at once; **Take it out now** (`immediately: true`) ends a drain, or
skips it, and marks the profiles `removing`. A backend whose profile never carried the block
goes straight to off. Drained or not, the block is stripped only once the backend's templates
are confirmed back on the tunnel resolver (every family `matched` under the setting's hash): a
template write the backend refuses keeps the block, and the nodes answering, until it lands.

**The block FCP owns** in the profile (the rest of the config is never touched):

- outbound `fcpdns`: a DNS outbound sending every query to `127.0.0.1:53` whole
  (`rules: [{action: "direct"}]`). Without that rule Xray answers A and AAAA from its own
  resolver and returns an empty answer for every other type (HTTPS, TXT);
- rule `fcp-dns`: port 53, TCP and UDP, to `fcpdns`, whatever address the member's app asked.
  It stands first among the profile's rules (after the cover-site routers' own, which only see
  their inbounds), so no rule of the profile or of egress (a private-address block, say)
  catches a DNS query before it. The order holds whichever block was written first
  (`lib/backend/ownedBlocks.ts`);
- `dns`: Xray's built-in DNS on `127.0.0.1:53`, so Freedom's `UseIPv4v6` lookups ask the
  same resolver.

A profile that already has its own `dns` section is refused (`foreign_dns`), and so is one with
a piece under one of these names that `resolverProfiles` has no record of FCP writing
(`tag_collision`), one whose routing is a `script`, or one with no outbound at all (the DNS
outbound would become the first one, which Xray sends unmatched traffic to). A `dns` section
is FCP's only while it is exactly the one FCP writes (compared canonically); a strip leaves any
other alone. DNS over TLS (853) or HTTPS (443) is not DNS to Xray and passes like any other
traffic.

**Writes** go through the backend-write ledger in the same op as the logging posture and egress
(`backendWrites.requestLoggingPatch` with `resolver: {desired, owned, revision}`), so they need
server changes on and a backend FCP set up. Every state change bumps `resolver.revision`; an op
is never sent once the revision it was planned at moved. A profile is recorded `pending` in
`resolverProfiles` before a write that puts the block in, so the strip is owed whatever happens
to the run. The logging and egress runs pass no resolver and leave the block as it is. The
hourly `node-resolver` cron (and a run scheduled at once after each change) keeps every active
backend's profile carrying it and strips it wherever it is no longer wanted.

**Nodes that join later:** while a backend is on (or draining), a node that has not reported the resolver
ready at its current revision never passes machine verification (`servers.resolver_not_ready`),
so it never goes live with DNS that answers nothing; the card lists it. A node already live
whose next report says not ready is listed too.

Routes: `GET /api/v1/admin/servers/config/resolver` (`admin:servers:read`) and
`PATCH …/config/resolver/backends/{id}` (`state`, `immediately`) (`admin:servers:manage`).
Audited as `admin.resolver.backend` (from, to, revision, and `drainUntil` for a drain).

### Removing a backend server

Removing a backend server (Admin -> Servers -> Backends, or the slug route automation uses)
takes FCP's server-management record of it along (`adminApi.ts`
`removeBackendServer`). Refused, with nothing removed, while keys still point at it
(`server.in_use`), while FCP manages a node on it that is not retired (`server.has_nodes`:
retire each from its page first, since its addresses, origin and members' delivery are the
retirement's to undo), while Edges still protect an origin on it (`server.has_origins`: a
whole-server origin has no node, and its edges are provider resources only removing its
protection tears down), while a temporary key FCP made there (a test link's, a
qualification's, or a removed origin's whose scheduled cleanup has not run) is not removed yet
(`server.keys_pending`: only the backend can remove it),
while its setup or a rename runs now (`server.setup_running`,
`server.rename_running`), or while a backend write is still open (`server.op_running`)
(`serverAdmin.removalBlocker`). Once it goes, everything else FCP kept about it goes in batches
(`serverAdmin.purgeRemovedBackend`): the setup, the retired nodes with their activation runs,
retirements, renames and aliases, port changes and their requirements, holds, ownership, the
ledger and obligations, the caches of what it had, the guided setup runs, delivery bindings and direct-Host hides
its removed origins left, and the server-name binding of its transports with its rollouts, their acceptance receipts and
name history (a family rollout reads every binding it has).
Audited as `admin.backend_server.purge` (counts only).

A release before this one removed the backend row alone. `serverAdmin:removedBackends` (read to
the end of every table, a page at a time) names the
backends whose rows are left; `serverAdmin:purgeRemovedBackend '{"backendServerId":"<id>"}'`
reports what it would remove and changes nothing; with `"dryRun":false` it removes it, a batch
at a time until nothing is left. It refuses a backend that is still there
(`server.still_there`). Run both through the deployer (docs/beta-deploy.md "One-off functions").

## Node lifecycle

The bootstrap contract v2 (`convex/nodeIntents.ts`, `nodeActivation.ts`, `nodeRetirement.ts`):
the node role bootstraps the **machine** and reports; FCP owns the machine settings, the backend
row, the direct Host, the origin DNS record and the release to members. Nothing about a node
reaches a member before its **delivery commit**.

```
registered → bootstrap_available → machine_applied → machine_ready → candidates_verified
          → awaiting_approval → activating → live
```

| Stage | Evidence (each row bound to the revisions it was taken for) |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `registered` | The intent exists; the node row is created or brought in line through the ledger; a direct node's Host is created **disabled**; a front node's origin record is written (obligations, below). |
| `bootstrap_available` | `POST …/bootstrap` served the machine configuration and the backend's node secret. The secret is read from the backend on the call and returned to the caller; FCP never persists, audits or logs it (the machine holds it in its compose file). |
| `machine_applied` | The role reported `appliedRevision == machineRevision`. Idempotent; a lower revision is `servers.revision_stale` (run the role again), a higher one `servers.revision_unknown`; a report never regresses a stage. |
| `machine_ready` | The node op that applied the current profile and transport is done by its own ledger evidence, the node is online, the profile token has not moved, its resolver is reported ready where the backend sends DNS to it (§ The node-local DNS resolver); a front node's origin name resolves to the intended addresses, presents a publicly valid certificate naming it, proxies the WebSocket path and answers a foreign Host header. A managed name's resolution is proved earlier, before the applied report (§ Origin names); the rest once the role has reported, never while a role run is under way (§ Node registration). |
| `candidates_verified` | Direct: **FCP's app check** (`convex/nodeAppCheck.ts`, verdict `lib/backend/directAppCheck.ts`): real client engines (the client-check service) connect through the isolated **direct test links** and must come out of the node (an engine the node's own REALITY transport is predicted to refuse, from its client bounds and Xray version read from the panel at check time, is excused); a pass records `direct_confirmed` with no tick. It starts by itself at `machine_ready`, once per machine and config revision, again when a change takes `direct_confirmed` away (the old check is dropped with it), and on `POST app-check` (the node page's "Check now" / "Check again"); its outcome (`passed`, `failed` with a session code, `unchecked` when it could not say) is kept as codes on `intent.appCheck` and audited as `servers.node.app_check`. The operator's **hand test** is the fallback: a tick counts only where the check cannot say (no service, or `unchecked`, which includes a running check past its 3-minute lease), never over a failed or running check. Either way the links are one per server name the transport serves (the node's own test credential, the transport's live parameters), confirmed together against a **binding** recomputed from live rows: endpoint, machine, config and authentication revisions, the parameters tested, the full name set the links cover, the credential. A moved endpoint or a name set that differs from the live one refuses (`servers.confirmation_stale`); after a family adds a name, the re-tick covers it. Fronted: every listener of the open Autopilot run (the one waiting at publish for this approval) has a live, verified standby (L7 proof; L4 confirmation); with no run, a node that was live is approved on the addresses it already has, when their checks are current (§ A fronted node's activation, "Approve on the addresses it has"); recorded as `standbys_verified` evidence at approval, refused as `servers.standbys_missing` / `servers.standbys_unverified` until then. |
| `awaiting_approval` | The review card hashes the delivery **shape** (mode, ingress, profile revision, every listener with its provider account, location + template, subscription templates, the Host tuple), never individual addresses. |
| `activating` | Approval creates one run with an **immutable candidate snapshot** (`panelActivationRuns`); older runs are superseded. A direct run enables the addresses as **candidate resources**, rehearses the backend's real bodies in every client family (`lib/backend/rehearsal.ts`), and commits. The rehearsal reads EVERY address the run would commit, each with the server name it is there to serve (links `sni`, sing-box `tls.server_name`, Clash `servername`) and the expected REALITY key: one entry proves nothing about the others, and the detail records `<family>:<name>:absent                                                                                                                                                                                                                                   | key | sni`. A run that fails its rehearsal, blocks, throws, is refused by its commit or is superseded turns off again what it turned on and releases nothing: each address it enables is recorded on the run before the write (`enabledHostUuids`), and an address that was on before the run (a live or adopted node's) stays on. A run owns an address until its rollback has turned it off (one the backend refused to turn off, or with a write to it still open, stays owned); an approval takes over what an older run still owns, whatever the cache shows (an enable in flight may still land; the older run gives it up), so an address an operator turned on again after a rollback is never turned off by a later run. A run superseded mid-way leaves that to the newer run. A run that blocks or fails **parks** the node at `awaiting_approval` with no current run (`staged` again unless it was live): the next approval supersedes it and starts a fresh run. |
| `live` | `nodeActivation.commit`: one mutation that re-validates the approval, the evidence, the rehearsal and open obligations, then **promotes the snapshot** (`intent.approved`, the committed resources), opens the gate, bumps the gate version. A fronted node's Autopilot go-live calls the same promotion inside its own mutation; no independent go-live exists while an activation is unapproved, blocked or superseded. |

Three revision sets: `desired` (what the next review approves), `committed` (`intent.approved`,
what members are served; moves only at a commit) and, per run, the candidate. `patchSettings`
classifies a change (`lib/backend/activation.ts` `classifyChange`): one that only adds a path is
prepared beside the committed one; one that rewrites the running path (a port or path rewrite, a
re-address, a profile edit) is applied in place and needs an explicit **maintenance transition**,
which closes the node (`unavailable`) until it is verified and approved again. The previous
configuration is not claimed to remain served in that case. A country alone moves no revision
and needs no maintenance: it is stored and the node is reconciled at once, which writes it to
the backend row (a cleared country is written as the backend's own "no country", `XX`).

**Observed drift** is the same transition without anyone asking for it. When a reconcile finds
the REALITY material moved, or the profile token moved by somebody else's edit
(`foreignEditAt`), under evidence already taken, or a direct node's endpoint moved under one of
its addresses (`nodeIntents.observeRevisions`), the invalidated evidence goes, running
activations are superseded, and a live node closes under a maintenance transition (reason
`drift`, audited as `servers.node.drift`) until it is re-verified and approved again; the
existing addresses are brought to the new endpoint meanwhile (a name that arrived is a new
address, a name that left is removed). A name a family ROLLOUT added to a live node is neither
drift nor a delivery change: the committed addresses keep serving (the node stays `live`, the
gate stays open), the new address is created disabled as a candidate, and the node's own
verification is dropped so it asks for the isolated tick and a fresh approval, which then commits
the whole set. A token FCP's own ledger moved (a family rollout, a
hardening) is not drift: evidence and approval are re-stamped to the new revision, since what
members hold still works, and a run in flight is superseded for a fresh approval. A lost DNS
answer is settled by discovery on the next run (an absent record confirms a delete and fails a
create, so the ladder never waits forever), and a record FCP owns for an address family no
longer desired is withdrawn. Every resumed workflow re-reads `servers.manage.enabled` before a
provider write outside the ledger (the profile create, the subscription templates, origin DNS)
and parks while it is off.

**A shared change** (a typed profile edit through `requestProfilePatch`; never a rollout, whose
names reach members by per-node receipts) is applied in place under every node running the
touched transports, so the maintenance transition comes BEFORE the write is admitted
(`nodeIntents.closeForSharedChange`): every affected enrolled node closes under one transition
(reason `profile`; it reopens only through its own re-verification and commit), and every
affected node FCP does not manage needs a treatment from the operator, `hold` (closed by name in
`panelMaintenanceHolds` until an admin releases it: nothing re-verifies an unmanaged node) or
`acknowledge` (it changes in place). "No intent means open" never bypasses this. Audited as
`servers.profile.transition` / `servers.profile.transition_released` (counts only).

**The delivery gate** (`lib/backend/deliveryGate.ts`, enforced in `edgeRender.deliveryPolicyFor`,
the pinner's exclusion list, the subscription route, the mirror refresh): closed for an enrolled
node that is not live, under maintenance or retiring; open for an unmanaged node unless an open
maintenance hold names it (the place's cache token then carries the gate too, so a body cached
before the hold is not served from the cache). While freedom modes are only served through edges,
an open node no delivery binding covers is withheld from freedom-family keys the same way, on
the same paths, whether FCP enrolls it or not (`node_unprotected`; the pinner picks a covered
node while the body has one; docs/edges.md "Freedom modes only through edges"). Its
**candidate set** is every resource of every activation run that never committed (running,
blocked, under review, superseded, failed), minus what the committed set holds: a superseded or
blocked run's candidate stays isolated until a later commit takes it over. Every render carries
the gate token (`<gate version>:<committed Host count>:<committed edge count>:<hash of the
candidate set>`; the full cache token is in `docs/edges.md` "Rendering"); the route and the
mirror refresh re-read it after rendering and never attach content rendered under an older
policy to a newer token. **Publication** is admitted by `edgeRotations` only under a node's
committed approval or as a candidate of its one activating run (below), for manual, reconcile
and setup publishes alike.

### A fronted node's activation

A node behind edges is taken live by its guided setup run (docs/edges.md "Guided setup runs")
and its approval, all in one place, the Front a node dialog (its Run step): **Start** (from the ready node), **Try
it** (one tick per new L4 address; an L7 front is proven by its own session) and **Approve
go-live** (the review card, `NodeApprovalCard`; the Servers node page shows the same card as a
mirror). FCP never starts a run by itself.

- **Planned from the intent.** An enrolled node's plan and transport discovery read the node from
  its intent (`nodeIntents.enrolledOriginOf`): the origin FCP gives the role (the origin name of a
  WebSocket node, else its public address; never the management address) and the declared ingress,
  so a loopback WebSocket behind Caddy is frontable at L7. Whether the ingress answers a foreign
  Host header is taken from what `machine_ready` verified (`ingress_verified`), not re-derived by
  the origin probe. A Host dialling the node's public address counts as direct when the origin is
  a name. Enrollment refreshes the backend node list as soon as it creates the node, so the node
  can be protected at once.
- **Try it on an enrolled node.** No Host exists on a fronted node's transport before its first
  publication, so the L4 test link is built from the transport's live REALITY parameters and the
  origin's own credential (as the direct test link is), then rendered for the candidate edge. The
  origin's credential is minted in the node's own mode, so its body carries this node's transport.
- **Parked at publish, never failed.** The run's publish step checks the node's approval in the
  same transaction as the publish start (`edgeRotations.publicationApproval`). Without one the run
  waits (`needs_you`, `node_not_approved`, the detail is the node's stage, event `publish_held`)
  with nothing published; a refusal the start itself reports for the node's own reasons parks the
  same way.
- **Ownership is stable; the generation is an attempt fence.** The approval binds the activation
  run (`setupRunId`) and the setup run (`activationRunId`) to each other; neither changes when the
  run is retried or resumed (those bump the setup run's generation). A newer approval of the same
  node supersedes the old activation run and rebinds the open setup run.
- **The approval wakes exactly that run.** `approve` (fronted) is allowed from `machine_ready`,
  `candidates_verified`, `awaiting_approval` and, for a re-approval, `live`, when every listener
  of the open setup run (with none, see "Approve on the addresses it has" below) has a verified
  standby whose L4 tick is still current: an L4 tick binds to
  the node's REALITY authentication revision too (docs/edges.md "Publication"), so a key, short-id
  or clock-bound change since the ticks refuses `servers.standbys_unverified` (the review card
  says the key moved) until each address is tried again with the new key. On a live node the same
  change is drift and closes it under maintenance first, as before. It records
  `standbys_verified`, seeds the new run's
  candidates with those standbys (minus anything already committed) and schedules
  `edgeSetupRuns.wakeForApproval {setupRunId, activationRunId, generation}`. The wake acts only
  while the setup run is still at that generation, waiting for this approval, bound to this
  activation, and the activation is the node's current one; it re-enters the run (a new
  generation). A run past its publish goes back to the rehearsal with the old rehearsal dropped,
  and the rehearsal vector names the activation candidate: a new approval is never satisfied by an
  old rehearsal.
- **A stale candidate parks for a fresh approval.** Go-live promotes the run's snapshot in its own
  mutation (`promoteCandidate`, which compares the machine, config, authentication AND delivery
  revisions); on `servers.review_stale`, `servers.standbys_unverified` or `servers.revision_moved`
  the activation is blocked (`blockActivation`: the node parks at `awaiting_approval`, a live node
  keeping its committed delivery) and the setup run waits at `node_not_approved` for the next
  approval. Every terminal writer of a setup run (a failure, a cancel, an unbound finish) calls
  `onSetupRunEnded` with the generation it ends, read before any increment: the bound activation is
  blocked only when both links agree, it is still the node's current run, and the generation is
  the run's current one, so a late hook of an older attempt or another run does nothing.
- **Candidates are isolated, rehearsals render them.** `edgeRender.publishedEdgesOf` takes a
  required selection context: `member` (the subscription route, mirrors, previews) drops every
  candidate edge; `activation` (internal, the setup run's rehearsal only) selects exactly that
  activation run's candidates, after checking it is the node's current, running one, and writes
  nothing (no binding, cache, mirror, pin or render snapshot). A live node's replacement therefore
  rehearses on the edges its commit promotes while members keep the committed ones; after the
  commit the replacement joins what members get.
- **Admission compares the publication with the approval** (`nodeActivation.publicationAdmission`,
  the publish pre-check and the rotation start gate): `candidate` when the node's running
  activation approved this listener with this account, location and template; `committed` when
  the node is live with no activation running, its revisions are the committed ones and the
  publication fits the committed review (a replacement ADDRESS in the same location reuses the
  approval); refused otherwise (another account, location, template, listener or revision needs
  a review; maintenance and retirement refuse). `publicationFits` needs one approved entry equal
  on all four; an entry that names an account but no location never fits (it fails closed). The review lists every required listener
  with its account, location and template (`shape.listeners`; the card names the location),
  never one representative edge. With a provider set the shape is the union of what members
  are served from (every published address, not only the template edge) and the run's targets,
  one entry per (listener, account, location, template). Approving a fronted node is refused
  while edges are frozen (docs/edges.md "Maintenance switch and reset drain").
- **A node approved without a per-listener review** (an adopted node, or a review stored before
  the per-listener shape) has no stored shape: it is read from what its members are served
  through now, every published address of each transport. Read alone, that shape forgets a
  location the moment its last address leaves, and nothing, by hand or automatic, could put an
  address in use there again (no page offers the review the refusal asks for). So for such a
  node a location an operator **assigned** to it also fits
  (`nodeActivation.assignedLocationFits`, the rule of docs/edges.md "Replacing a blocked address
  without a spare": one of the node's picks, or a location trusted by hand; never one switched
  off or untrusted by hand). Everything else must be what the node already serves: the same
  transport and the same account as an address in use, the same certificate by the review's own
  rule, and the same template. The template is the same when the new address is built with what
  its location builds for the node now, from the same template as that address in use, and that
  address is itself built with what its own location builds now; only the location's own
  regional values may differ. After a template edit, with options other than the pick's, in
  another account, or for a transport with nothing in use, it still needs a review. Maintenance,
  retirement, a running activation and the revision compare apply as before. A node with a
  stored per-listener review keeps exactly the shape that review names. Every caller of the gate
  reads the same rule: putting a spare in use by hand, a provision that goes in use, upkeep's
  refill and a replace.
- **The delivery snapshot.** Before its rehearsal, an enrolled setup run records on its
  activation what members will get after the commit (`delivery.edgeIds`: the committed
  addresses go-live keeps plus the candidates; a `replace_all` keeps only those on transports
  it does not touch). The rehearsal renders exactly that set (an `add` run rehearses every
  cohort against its real future pool), and the commit promotes exactly it into
  `approved.committed.edgeIds`, refusing `servers.delivery_changed` when a kept address stopped
  serving (the run rehearses a new snapshot). `resources` is left as the run's own: the gate and
  cancel keep reading it. A run without a snapshot (a direct node, an older row) commits as
  before. A re-protect of a live node within its approved shape reaches
  go-live and binds without a new approval; outside it, it parks for the review.
- **Front again from the node page.** A live node is fronted again by its own run kind
  (`POST /api/v1/admin/edges/relays/{id}/reprotect`, a `reprotect` setup run, docs/edges.md
  "Guided setup runs"): new candidate addresses on the listeners members are served through, a
  test link for each, then the admission above (no new approval within the approved shape; the
  review card otherwise). Members keep what they have until go-live: the committed edges, the
  binding and the open gate, and a candidate reaches them only when go-live commits it. At
  go-live the new addresses take the old ones' places (the old ones drain, as after a Replace).
  Cancel drops only the run's new addresses (an unpublished one is destroyed, a published one
  drains; the bound activation is blocked as for any cancel). A failure leaves the node live and
  hands the origin back to upkeep and the detector; retry claims it again. One run has one
  provider account: a node served through several is refused (`edge.reprotect_mixed_accounts`).
- **Approve on the addresses it has.** A maintenance closes a node and its finish clears the
  committed approval, but its addresses stay published and their checks stay where they were. So
  a fronted node FCP protects (not an adopted node whose edge was made outside FCP) that was live
  (`exposure.everLive`), is not live now, and has no setup run, is approved on what its members
  would be served the moment its gate opens, with nothing bought (`nodeActivation.keptAddressesOf`).
  Its origin must be its own, switched on, bound to it (the delivery binding names it), and
  neither being removed, restored nor owned by a run. Every transport with a published, active
  address that is not a candidate of an activation needs at least one address whose check is
  current, exactly as the member render reads it: an L4 confirmation for the listener's revision,
  the edge's configuration and the node's REALITY authentication revision (docs/edges.md
  "Publication"); an L7 front's proof. Those addresses are the approval's standbys
  (`standbys_verified` is recorded, the review card lists them and says nothing new is bought;
  the review's `display.atOnce` is `kept`, `external` for an adopted node whose edge FCP does not
  run, and the Servers node page shows the approval card for either while no protection is open,
  in place of "Front again");
  an address on the same transport whose check went stale stays published and is not served
  until it is tried again, as on a live node. Nothing publishes, so no run waits at publish: the
  approval commits in its own transaction through `promoteCandidate`, or is refused with nothing
  changed. A transport with no current address refuses `servers.standbys_unverified`: the review
  card says `:key_changed` when only the key moved (a key, short-id or clock-bound change still
  needs every address tried again, on the node in Edges, or Front again) and `:retest`
  otherwise (an address or its transport changed since its test). With no published address, an
  origin that is not bound, or a live node, it stays `servers.standbys_missing`: Front again is
  the way back. The audit row of the approval carries `kept`, the number of addresses reused. An
  address a run of the node committed counts as served even when an older run, superseded before
  a retry that committed it, still lists it among its candidates (the finish of the maintenance
  cleared the committed set the gate subtracts).
- **Candidate Hosts on a live node.** A direct node's body reaches members as the backend serves
  it, so an address a candidate would enable cannot be kept out of it; a fronted listener without
  a committed template edge would get a new Host or a moved Host pointer. Either needs the gate
  closed first: the review shows `servers.maintenance_required`. When that is its only blocker,
  the approval closes the gate itself (`POST approve {reviewHash, closeGate: true}`, what the
  review card's Approve sends): in one transaction it checks the review the admin read, closes
  the node and finishes the transition exactly as Start and Finish maintenance do (audited as
  both, reason `go_live`), and approves; the commit opens the gate again, so members are held
  off the node only from the approval to the go-live (about a minute; those who refresh
  meanwhile are given another node of the group while one is open, or keep their
  configuration). Without `closeGate` the approval refuses it as before; the explicit route
  (`POST …/maintenance {start: true}`, then Finish maintenance and a fresh activation) stays
  for every other reason to close a node.
- **Keep members on the direct address** does not exist for an enrolled fronted node: refused as
  `edge.keep_direct_enrolled` when a run is created and when it resumes (the plan reports
  `enrolled`, and the sheet hides the choice). Removing protection stays the restore workflow's job.
- **The mirror barrier.** An S3 mirror upload takes real time and the delivery token can move
  while it is in flight, which a check before the upload cannot see. Every upload (a first mirror
  as well as a refresh) opens a `mirrorUploads` obligation with the token its body was rendered
  under BEFORE the object is written, and settles it only when the token read after a successful
  upload is unchanged. An open obligation past its in-flight grace is repaired by the
  `mirror-barrier-repair` cron (`storage.repairMirrorUploads`, every 5 min, started by a V8 gate only when an obligation is due): the subscription's
  mirror is re-rendered and re-uploaded under the current policy (the unavailable stub when its
  place is gated or edge-required with nothing to render), or a copy no subscription references
  is withdrawn. Which row a copy belongs to is asked of every live row of the key's account (a
  re-issue carries the object path to a new row; a record left on the old one repairs the new
  row's object, never deletes it). A record that keeps failing backs off (two retries at the
  grace, then doubling up to six hours), and a superseding upload inherits its attempts. A delete
  that failed (a cleared mirror, a torn-down key) is a `withdraw` record the pass retries until
  it goes through. Rows hold a subscription id, the object path, provider names and the token.
  The rest of the mirror path is `docs/mirrors.md`.

**Authorization decision.** A staged node serves a shared transport: an existing credential could
authenticate on it if someone learned its address. That is accepted (REALITY keys are per transport
by design); what approval gates is exposure. Backend subscription URLs are not a member-facing
surface; the direct Host is enabled only during the run's rehearsal and what the run enabled is
disabled again on failure. The node's test credential (like an edge's test link and a
qualification or rehearsal credential) is FCP's own temporary, capped key pinned to the node's
backend: it is issued there even while the backend is out of the issuance pool (switched off on
Backends), which only member keys skip, so a node is taken live again on a backend that issues
no keys.

### A node serving an extra mode

A direct node may serve a mode BESIDE its own (`convex/nodeExtraModes.ts`,
`lib/backend/extraModes.ts`): today one kind, a Hysteria 2 transport (`hysteria` / `direct`, UDP 443) on a direct REALITY node (TCP 443), for `privacy-hysteria`. Each mode's group still holds
exactly its own transport; the node's active transport set is its own plus the extra ones; and
the extra mode has its own stage, evidence and address, so nothing about it ever closes the
node's own mode.

`POST {slug}/nodes/intents/{id}/extra-mode {mode, action: add | firewall-confirmed | remove}`
(the node page's "Also serves" card adds one; once its transport is on the node, its row under
Transports shows its stage and has the firewall confirmation and Stop). `add` is refused when the mode is not a direct Hysteria one
the backend is set up for (`servers.extra_mode_unsupported`, `servers.mode_unknown`), when the
node is not direct (`servers.extra_mode_node_not_direct`), when it is the node's own mode or
already served (`servers.extra_mode_present`), when the mode's backup mode
(`connectionModes.fallbackModeSlug`) is not the node's own (`servers.extra_mode_fallback_missing`),
when FCP cannot read the transport's certificate (`servers.extra_mode_certificate`), when both
transports listen on the same (port, protocol) (`servers.port_taken`), and when the Hysteria
server name is one of the REALITY names (`servers.extra_mode_name_collision`: both addresses are
remarked `<node> | <server name>`).

| Stage              | What happens                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `waiting_firewall` | The (port, protocol) is listed for the node's firewall (`firewall.ports`, `pending`) and nothing else changes. The node role's applied report confirms it only by naming exactly that (port, protocol): `443/tcp` never confirms `443/udp`, so a role that predates protocols keeps it waiting. A node no role runs (adopted) is confirmed by an admin (`firewall-confirmed`). Audit `servers.node.extra_mode_firewall`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| `activating`       | The node reconcile turns the transport on for the node. The run writes the node's address for it DISABLED (`<node> \| <server name>`, the origin address, the transport's port, ALPN `h3`, security TLS, `pinnedPeerCertSha256` = the observed certificate pin, and the `mapper` of `lib/backend/hostMapper.ts` that makes every format verify by pin), places the mode's test credential, restarts the node ONCE for the transport (`loadedFor`: a running node takes an inbound added beside its own without loading it, because its config check sees nothing new while the inbound has no users, and adding a user then fails on a handler the core never made; code `servers.extra_mode_loading`, audit `servers.node.extra_mode_restarted`; the node's own mode is cut for a second or two; the restart's op is kept on the entry (`restartOp`) so a later run looks at it instead of sending another; only a restart the backend took, or may have taken, counts, and a refused one is sent again (`servers.extra_mode_restart_failed`); `loadedFor` is cleared when the mode waits for its firewall again, since that takes the transport off the node), enables it, and rehearses: the backend's bodies for the mode's OWN test credential (in the extra mode's group, never the node's own) must carry the address, pinned, in links, sing-box and Clash (`lib/hysteriaPins.ts`); where the client check service is configured, a real sing-box client must connect through it with the stored public-key pin. A failure turns the address off again (`servers.rehearsal_failed`; `servers.extra_mode_client_failed` when the bodies carried it and the real client ran but could not connect; a check that could not run keeps `servers.rehearsal_failed`). |
| `serving`          | The address is on, bound to `evidence.revision`: the transport, the certificate identity (`hysteriaAuth.digest`: certificate, server name, ALPN, Salamander and its password) and the address fields. Any change of them closes ONLY this mode (address off, back to `activating`, `servers.extra_mode_drifted`, audit `servers.node.extra_mode_closed`) until a new rehearsal passes. A lost transport or certificate closes it the same way.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| `removing`         | Address off, then deleted, then the transport is dropped from the node. A retirement removes the extra addresses with the node's own.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |

One run per mode at a time (a lease on the entry); a kick while one runs asks for another when
it ends. Every node reconcile kicks the runs when it ends. The extra address is never in the
node's `addressUuids`, so the node's own address handling never touches it. Audit:
`admin.servers.extra_mode.add|remove`, `servers.node.extra_mode_serving|closed|rehearsal_failed|restarted|removed`
(mode slug, port and protocol, a code word; never an address or a pin).

### Node registration (contract v2)

Routes on `{slug}/nodes/by-name/{name}` (`convex/httpServers.ts`; a former name resolves through
the rename aliases). Scopes (`scopeFor`, `lib/adminHttp.ts` `registrationBoundaryOf`): a `GET`
takes `admin:servers:read`, `admin:servers:write`, `admin:edges:register` or
`admin:servers:manage`; every other verb `admin:servers:write`, `admin:edges:register` or
`admin:servers:manage`. Only `admin:servers:write` (and `admin:servers:read` on a `GET`) is
unbounded, and only while the Servers setting `nodes.fleetToken` is on (the default; Settings →
Common → "Node role token acts for every node", `servers.nodes.fleetToken`). Turned off, a
token acts only for the nodes its boundary names, so a leaked fleet token can no longer fetch
every node's `bootstrap` (the backend's node secret); role runs then use a per-node
`admin:edges:register` token, the kind the one-line installer mints. A signed-in admin is never
bounded. `admin:edges:register` and `admin:servers:manage` are confined to the token's
registration boundary (backend servers and, optionally, node names; none = nothing), so
backend-write automation never reaches a node's secret (`bootstrap`) on its own; outside the
boundary the answer is 403 `servers.registration_boundary`. Only `bootstrap` is throttled
(`admin.servers.panel-write`). Nothing under `/api/v1/admin/edges/` accepts
`admin:edges:register`.

| Route              | What                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `PUT`              | Enroll or report observations (`NodeRegistration`): `{roleContractVersion: 2, mode, label?, machineName?, observed: {management: {address, port}, publicIps: {v4?, v6?}, capabilities: {caddy, ipv6}}}`. `mode` and `label` are taken once; observations every run. `machineName` is the machine's own name (the role sends its inventory host name), shown to operators next to the node and matched by the Nodes filter; it is never member-facing (the node name stays in address remarks and subscription bodies), never part of the desired hash, kept when a run omits it, and ignored when it is not a plain host name. The role never sends FCP-owned settings. Answers the view. |
| `GET`              | The node's own view (`NodeRoleView`): `name` (the current one), `mode {slug, name, shape}`, `registration {state, code, generation}`, `stage`, `delivery`, `machineRevision`, `appliedRevision`, `node {uuid, port}`, `origin {hostname, dns}` (the hostname the bootstrap answer hands out: FCP's resolving record, else the name in the node's settings, such as an adopted front node's origin name; `null` for a node with no front), `retirement`, `firewall.ports`, `takeover {state, managementAddress, publicV4}` or null (an adopted node handed to the role, with the addresses its enrollment must report: § Handing an adopted node to the node role), `updatedAt`.           |
| `POST …/bootstrap` | The machine configuration and the node secret: `machineRevision`, `secretKey` (read from the backend per call, never stored, logged or audited), `node {port, name, mode}`, `ingress {hostname, externalPort, routes[{path, port, upstream?: 'h2c'}]}` or null (`upstream: 'h2c'` for a gRPC transport, proxied over HTTP/2 cleartext), `origin {hostname, dns}`, `firewall.ports`. `SEAL_BOTH`; bearer callers get plaintext over TLS as on every IaC route.                                                                                                                                                                                                                             |
| `POST …/applied`   | `NodeAppliedReport`: `{appliedRevision, caddy?: {certificateReady}, nodeStarted, firewall?: {ports: [{port, protocol?}]}, egressWarp?, nodeResolver?: {ready, port}, routerPortsFree?}` (at most 64 ports; `protocol` is `tcp` or `udp`, absent = `tcp`; `nodeResolver` § The node-local DNS resolver). `appliedRevision` must equal the current `machineRevision`; the same revision again is idempotent. The listed ports confirm this node's waiting port requirements for the protocol each names (§ Firewall acknowledgement).                                                                                                                                                       |
| `DELETE`           | A retirement request (below). Answers the view.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `POST …/wiped`     | The role's acknowledgement that the machine is cleaned up (`ready_to_wipe → retired`).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| `POST …/token`     | The node's own token renewing itself (§ The node's token): `{renewed: true, token, expiresAt}` or `{renewed: false, expiresAt}`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |

`firewall.ports` entries are `{port, protocol: 'tcp' | 'udp', reason: 'serving' | 'pending'}`
(`lib/backend/portRequirements.ts`): `serving` = the non-loopback ports of the transports the
node serves (its mode's transport before the backend node exists) plus the ingress external
port; `pending` = a staged change's port, listed until that change ends. The node API port is
never listed.

**The role waits on FCP only for what FCP can settle without the machine.** Between its `PUT`
and its applied report the role polls the view twice: for `registration.state` `ready` (the
backend row reconciled) and, on a front node, for `origin.dns` `resolves` (§ Origin names).
Neither waits on the machine the run is about to set up: a reconcile during a role run (the
`PUT` is newer than the last applied report, for at most 20 minutes) does not look at the
machine, so a run that repairs an unhealthy machine is not held at `servers.node_offline` or a
failed ingress check before it can start the node. An attempt that was already looking at the
machine when the `PUT` arrived is fenced (a new generation; its handover reconciles again), so
its failure is not recorded either. The applied report that ends the run brings the machine
check (`machine_ready`); for a run that never reports, the end of its 20 minutes does
(`nodeIntents.afterRoleRunWindow`, scheduled when the check was skipped, since a ready node is
not on the sweep).

**A report at another address is held for an admin.** A `PUT` whose management address, public
v4 or (when published) v6 differs from the last one never re-points the node: whoever holds the
node's token, or the fleet token, must not move where members go. The rest of the report is
taken; the new endpoint is kept as `pendingEndpoint` (audited `servers.node.endpoint_held`) and
written nowhere: not the panel's node address, not the origin record, not the addresses. The node
serves on where it was, and its page shows the reported address with **Approve the new address**
and **Reject**, listing every field the approval would change, old and new (`POST
{slug}/nodes/intents/{id}/endpoint {approve, expectedAt}`, `nodeIntents.decideEndpoint`;
`expectedAt` is the held report's time, so a report that replaced it since is never decided in
its place: `servers.endpoint_changed`;
audited `servers.node.endpoint_approved` / `_rejected`; nothing waiting is
`servers.no_pending_endpoint`). A report back at the old address drops what was held; a rejected
move that the role reports again is held again.

The held move is in the node's own view too (`GET`/`PUT {slug}/nodes/by-name/{name}`,
`pendingEndpoint`: the reported addresses, `current` where FCP has the node, `at`; null when
nothing waits), so the node role stops with "approve the move in Servers" instead of finishing
while the backend still dials the old address. The Servers Overview lists it under **Action
needed** (**New node address to approve**, linking to the node).

Approving is the endpoint move. What was proved at the old address no longer holds, so the node
gets a new machine revision (the role applies it, and the machine check runs again), and a node
that is `live` or `activating` closes in the decision's own transaction, before any reconcile
rewrites its origin record or its addresses (a live one under a maintenance transition, reason
`drift`, audited `servers.node.drift` with `kind: endpoint`). It reopens only through Finish
maintenance, the checks and a fresh approval.

A node's public addresses must be public: a `PUT` whose `publicIps.v4` or `publicIps.v6` is
private, loopback, link-local or CGNAT is refused (`validation`), since fronts and FCP's checks
dial them. (The management address may be private: panels reach nodes over a tailnet.)

**A retired node's own tokens are revoked** when it reaches `retired`: every token its role
reported with (kept on the node as `tokenIds`, the last 20, so a swept installer code does not
hide one) and the tokens its installer codes were traded for, each only when it acts for this
node alone (`admin:edges:register`, a boundary of this backend and this node's names: its name
and those it had before a rename, which a rename adds to the boundary). The fleet
token and a token shared with other nodes are left alone. The count is in the
`servers.node.retired` audit row (`tokensRevoked`). A token renewed from one of them
(`renewedToId`, below) is revoked with it, even before the node reports with it.

### The node's token

The token the one-line installer's code is traded for expires a year after it is minted
(`NODE_TOKEN_DAYS`, src/shared/tokenLifetime.ts) and renews itself (convex/nodeTokens.ts). Each
role run calls `POST {slug}/nodes/by-name/{name}/token` with it, before any other call:

- A token younger than 30 days answers `{renewed: false, expiresAt}` and nothing changes.
- An older one gets a successor with the same name, scope, boundary and maker, expiring a year
  from now: `{renewed: true, token, expiresAt}`. The role writes it to its state file (0600) and
  uses it from then on. Audited `admin.token.renew` (the name only).
- The old token keeps working until the successor's first use, then 24 more hours
  (`apiTokens.touchLastUsed` cuts its expiry and stamps `replacedAt`). A run that renews and dies
  before saving the new token leaves the node on the old one; its next renewal deletes the
  successor nobody holds, so at most one unused successor exists. Renewing a token already
  replaced is refused `409 servers.token_replaced`.
- Only a token acting for this node alone renews (`admin:edges:register`, a boundary of this
  backend and this node's names, a renamed node's former names included). The fleet token, a token for several nodes and a signed-in admin are
  refused `403 servers.token_not_renewable`. An expired or revoked token is `401`: make a new
  install code.
- The daily `nodeEnroll.sweep` deletes a replaced token 30 days after it was replaced.

A node token made on the Tokens page (kept in a vault, not in the role's state file) is not
renewed by the role; give it an expiry you will see coming or none. The Tokens page and the
operator alerts flag any token used in the last 30 days that expires within 30 days, so a node
whose role has not run in about eleven months is flagged before its token ends.

Refusals. `PUT`: `servers.manage_disabled`, `servers.contract_version`,
`servers.panel_not_set_up`, `servers.mode_unknown`, `servers.node_retiring`,
`servers.mode_change_needs_admin`, `servers.node_adopted` (the node was adopted: no role runs its
machine), `servers.takeover_mismatch` (an adopted node handed to the role, registered from
another machine, § Handing an adopted node to the node role), `servers.node_exists_unowned` (a backend node or Host of that
name no intent owns: an admin adopts first), `servers.tombstoned` (an admin restores),
`servers.origin_label_invalid`, `validation`. `bootstrap`: `servers.node_retiring`,
`servers.node_adopted` (before the backend is asked for the secret),
`servers.unsupported_backend`. `applied`: `servers.node_adopted`, `servers.revision_stale` (the
configuration moved on: run the role again), `servers.revision_unknown`. Every verb:
`servers.registration_boundary`.

A shared change (a profile edit, `POST {slug}/profiles/{uuid}/apply`) takes an `unmanaged`
treatment (`hold` | `acknowledge`) whenever nodes FCP does not manage run the touched transports
(`servers.unmanaged_nodes_affected` otherwise); `GET {slug}/nodes/intents` lists the open holds
and `POST {slug}/holds/{id}/release` ends one. `POST {slug}/nodes/adopt` adopts a node (above);
`POST` / `DELETE {slug}/nodes/{intentId}/hand-to-role` hands an adopted node to the node role or
cancels that (§ Handing an adopted node to the node role).

Admin routes on `{slug}/nodes/intents/{id}`: `GET review`, `POST app-check` (run FCP's app check
on a direct node again, § Node lifecycle), `POST test-link`, `POST confirm` (the hand test, refused
where the app check can say: `servers.app_check_first|running|failed`),
`POST approve {reviewHash, closeGate?}`, `POST settings {patch, maintenance}`, `POST maintenance {start:
true}` (close the node for maintenance) and `POST maintenance` (finish),
`POST retire [{disposition}]`, `POST reject-retirement` (turn down the node role's retirement
request; the node keeps serving), `POST wiped` (an ADOPTED node's machine confirmed gone by an
admin, since no role runs it; the role's own `POST {slug}/nodes/by-name/{name}/wiped` does this
for a machine FCP bootstrapped).

### Origin names

A front node's origin name is `<label>.<zone>` in the DNS zone chosen at setup (or an
explicit hostname the admin sets). A backend set up without a zone gets one with **Change
setup** (Admin -> Servers -> Nodes, Backend setup): pick a DNS account, then one of the zones it
reaches (`originDns: {accountId, zoneId}`; the zones are its catalog's and its own locations',
docs/edges.md § "Provider accounts and locations"). A zone that is not one the account reaches
is `servers.origin_zone_unknown`, one its provider lists as not active
`servers.origin_zone_inactive`, an account that is no switched-on DNS account
`servers.origin_account_unusable`; a request naming the account alone keeps the zone the setup
already has with it, else takes the account's only zone (`servers.origin_zone_required` when
it reaches several). It is recorded in place, touching no node ("Changing a backend's setup"); every
WebSocket node enrolled from then on gets a managed name, and one enrolled before, blocked on
`servers.origin_hostname_missing`, takes its managed name once the setup is ready
(`nodeIntents.afterSetupReady`: a new machine revision for the role to apply, then the usual
reconcile; a node with a hostname of its own, an adopted one, a retiring one and one that
was ever live are left alone). The zone stays while any node has a name in it: another account
holding the same zone may replace the account, another zone may not. The account cannot be
removed while a setup's origin names, or an origin-name record still being written, use it.

Records are **obligations** (`backendObligations`, kind `dns.record`) persisted before the call
with the account, zone, marker `fcp-origin:<slug>:<name>` and expected content; an uncertain
answer is discovered by name and marker before anything is sent again; a record FCP did not
write, or a CNAME at the name, is `servers.origin_name_taken`, never replaced; FCP's own record
with other content is replaced. Cleanup uses the obligation's own zone, through its own account
or, once that account is gone (another account holding the same zone replaced it, and it was
removed), through the account the setup uses for that zone now: the marker, not the account,
makes a record FCP's, so a retirement never waits forever on an account that no longer exists. A
node given a hostname of its own (`explicitHostname`) has its managed record withdrawn at its next
reconcile, a record whose write was never settled too (looked for by name and marker once the
attempt that sent it can no longer be running).

`created` and `resolves` are distinct, and the order is fixed: **FCP proves resolution before
the role applies.** The role waits for the view's `origin.dns` to say `resolves` (or `none`)
before it sets the machine up, since Caddy's ACME certificate needs the name, and reports
`applied` only after that. So once its records are written the reconcile asks public resolvers
for the name, by DNS alone (`nodeIntentOps.checkOriginResolves`), against the node's public v4
and, when published, its v6. A match records `resolves`; anything else parks the node pending
with `servers.origin_not_resolving`, tried again every 30 seconds while the role is in contact.
The proof holds while FCP's records stay as they were: a later reconcile that keeps them keeps
`resolves`, one that writes or withdraws a record asks again. The certificate, the WebSocket
path and the foreign Host are checked after the applied report (`machine_ready`). A name the
admin set explicitly is the admin's to publish: FCP looks at it only in that check.

### Obligations

External side effects of every workflow are rows persisted before the call
(`backendObligations`). An outstanding row blocks its identity whatever generation owns it
(`blocksIdentity` in `lib/backend/obligations.ts`); a superseded generation never releases an
unresolved one; a lease expiry resumes discovery of the same attempt, and the owning workflow
settles a late result by that discovery against what it wants now (the origin DNS record above,
by name and marker), never by rule.

### Retirement

`DELETE …/by-name/{name}` only records the request. Whenever the node was ever live or anything
of it is still out there, the retirement is `needs_admin` and **nothing else changes**: the node
keeps serving its members while it waits, so a wrong-host run or a leaked fleet token takes no
node away. The admin decides `keep-dark` ("Decide the retirement": the gate closes then, and its
members get the edge-required unavailable answer) or rejects the request ("Reject the request",
`POST {slug}/nodes/intents/{id}/reject-retirement`: the retirement ends `rejected`, the node is
free of it, audited `servers.node.retire_rejected`; the role may ask again). A request an earlier
release recorded had already closed the node, and is only decided. A role's request for a node
never live with nothing outstanding starts the ladder at once. An admin's own retire (the node
page's header More menu, "Retire node…", a typed-name confirm) IS that decision: it starts the
ladder keep-dark at once (`nodeRetirement.startIfPlain`), audited with the admin. Whenever the
ladder starts, the gate closes in the same transaction: members lose the node at once. The node
is the retirement's alone from then on: its generation moves and its lease goes, so an attempt
that read it before records nothing (`progress` and `loadForRun` refuse a retiring node), opens no
obligation, and the sweep resumes nothing for it. What such an attempt already sent is waited
for: a backend write for the node still open (a Host, the row itself) holds the ladder at
`addresses` until it settles, and what it made is removed with the rest (a row whose uuid was
never recorded is found by the node's name); a record write still outstanding is waited for while
its attempt could still run, then found by name and marker and withdrawn. Moving the members to another node is not
offered: a `migrate` disposition is refused with `servers.migration_not_built`. Never
`restore-direct`. The ladder: `draining` (the origin deleted keep-dark, credentials released,
the direct Host deleted, DNS withdrawn) → `panel_removed` (the row removed with `removeOnly`, the
name tombstoned) → `ready_to_wipe` → `retired` (events `wiped`, `retired`). The last step is
the role's `wiped` ack for a machine FCP bootstrapped, or an admin's confirmation that the machine
is gone ("The machine is gone" on the node, `POST {slug}/nodes/intents/{id}/wiped`, audited
`servers.node.retired` with `confirmedBy: admin`):

- An ADOPTED node, whose machine no role runs: at once (event `wiped_by_admin`).
- Any other node: only once the step has waited `WIPE_ACK_GRACE_MS` (30 minutes, from its
  `ready_to_wipe` event) without the role's ack. The role's wipe run polls for `ready_to_wipe`
  and acks within minutes, so the button (and the Nodes row's Action needed) appears only when
  that ack is overdue: the machine was destroyed before the role wiped it, or it was wiped by
  hand. FCP cannot check either, so the confirm says so and asks for the node's name typed, as
  Retire does; earlier the server refuses `servers.wipe_not_due`. Event `wiped_unchecked`, audit
  payload `unchecked: true`. A machine that in fact still runs keeps its node software until
  someone cleans it up; its row and addresses are already gone from the backend.

Without either the ladder would sit at `ready_to_wipe` forever.

The sweep (`backend-bootstrap-sweep`, every 5 minutes) pushes `draining` along and records where
it stopped (`panelRetirements.step`: `origin`, `credentials`, `addresses`, `dns`, `panel_row`)
and why (`code`); a wait it meets again on the next pass is one event, not one per pass. The
retirement's own deletes have their own codes while sent and not yet seen done
(`servers.retire_address_unconfirmed` for its addresses, `servers.retire_row_unconfirmed` for its
backend row): a later pass looks at that same delete again and never asks a second time (the
item's claim would refuse it). `servers.op_running` there means a different change, an attempt's
write the ladder waits for, and `servers.op_uncertain` an own delete whose outcome is unknown,
to settle under Recent changes. The
intents list projects `retirement {stage, code, step, requestedBy, requestedAt, since}` and the
node page words it as steps (`retirementSteps`): the one it is on and why it waits there. A
retiring node whose panel row is already gone stays listed on Servers (and its page stays
reachable) until it is retired.

## Installing a node with one line

On a fresh Debian 12 or 13 server, as root:

```
curl -fsSL https://<fcp>/install/node.sh | sudo sh -s -- FSE-XXXX-XXXX
```

FCP serves the script, the script runs a pinned release of the node role on the machine, and the
role trades the code for its own token before anything else. This section is the contract between
FCP (`convex/nodeEnroll.ts`, `convex/lib/nodeInstaller.ts`) and the node role
(ansible-role-freesocks, its local-run playbook).

**When FCP has a fixed origin to render the script for** (`FCP_NODE_API_ORIGIN`, else the first
`WEBAUTHN_ORIGIN`), the Add a node dialog shows a line that checks the script before running it:

```
curl -fsSL https://<fcp>/install/node.sh -o fcp-node.sh && echo '<sha256>  fcp-node.sh' | sha256sum -c - && sudo sh fcp-node.sh FSE-XXXX-XXXX
```

The hash comes in the code's mint answer (`installer: {url, sha256}`), so whatever serves the
script cannot swap what runs as root. The script's body sits in a function called on its last
line (a download cut short runs nothing), and FCP's origin in it must be `https://` (plain http
only on loopback).

**A node API origin apart from the member-facing one.** Where the member-facing origin sits
behind a CDN, set `FCP_NODE_API_ORIGIN` to a direct or tailnet name no CDN fronts, and serve it
with the Caddyfile's node site (commented example `{$NODE_API_ADDRESS}`, the name passed to the
`web` service as `NODE_API_ADDRESS`: only the installer, the exchange and the Servers routes, with
the `X-FCP-Node-Origin: 1` marker, which the member-facing site strips; nothing fronts that site,
so it sets `CF-Connecting-IP` to the TCP peer and drops the other client-IP headers a caller
sends, and the per-IP guard on install codes counts the real address). The script, the install line and the role's `fcp_api_url` then name the node
origin, and the installer and the exchange refuse any request that did not come through it
(`421 node_enroll.wrong_origin`), so a CDN can neither swap the script nor read the token the
exchange hands out. Role calls with the node token then go to the node origin too.

### The enrollment code

- **Shape.** `FSE-XXXX-XXXX`: 8 data characters of Crockford base32 (`0-9`, `A-Z` without `I`,
  `L`, `O`, `U`), 40 bits, the same alphabet as the referral (`FSR-`) and membership (`FSM-`)
  codes (`convex/lib/nodeEnrollCode.ts`). FCP reads it forgivingly: case, spaces and hyphens do
  not matter, `I` and `L` read as `1`, `O` as `0`, the `FSE` prefix is optional.
- **Single use, 30 minutes.** It works for one exchange and expires 30 minutes after it was made.
  Making a new code for the same backend and node name replaces the earlier unused one (that one
  then reads as unknown).
- **What it is tied to**: the backend, the mode, the node name, and optionally the ACME account
  email (WebSocket modes: the front server's certificate account) and the machine's public IPv4
  (a node behind NAT). It is also tied to the admin who made it: the token it turns into is
  minted in that admin's name.
- **Stored as a keyed hash only.** `nodeEnrollCodes.codeHash` = HMAC-SHA256(`ACCOUNT_ID_PEPPER`,
  `node-enroll:` + the normalized code). The plaintext is shown once, in the mint answer, and is
  never stored, logged or audited.

**Making one** (admin): `POST /api/v1/admin/servers/{slug}/nodes/enroll-codes`, scope
`admin:servers:write` and an admin session (a bare token is refused `auth.forbidden`, as on
Tokens: the token the code becomes needs an admin to be minted by). HPKE both legs, like the
other Servers POSTs. Body `{mode, name, acmeEmail?, publicAddress?}`; answer
`{id, code, expiresAt, installer}` (ISO time; `installer` is `{url, sha256}` of the script, or null
when FCP has no fixed origin). Refusals: `servers.manage_disabled`,
`servers.panel_not_set_up`, `servers.mode_unknown`, `validation` (name, email or address),
`node_enroll.unavailable` (no pepper set). `GET {slug}/nodes/enroll-codes/{id}`
(`admin:servers:read`) answers `{id, name, mode, state: 'waiting' | 'used' | 'expired',
expiresAt, usedAt}` for the dialog, never the code.

### The exchange: `POST /api/v1/node-enroll/exchange`

Public (the code is the credential), plaintext JSON over TLS (the role speaks no HPKE). Request:

```json
{ "code": "FSE-7Q4K-M2XD" }
```

Answer `200`, `Cache-Control: no-store`:

```json
{
  "enrollContractVersion": 1,
  "vars": {
    "fcp_api_url": "https://fcp.example.org",
    "fcp_api_token": "fsv1_...",
    "fcp_remnawave_panel_slug": "remnawave-primary",
    "node_mode": "privacy",
    "node_name": "sin-direct-2",
    "remnawave_caddy_email": "ops@example.org",
    "node_public_address": "203.0.113.7"
  }
}
```

The keys of `vars` are the role's own variable names. `remnawave_caddy_email` and
`node_public_address` are present only when the code carries them (absent, never null).
`fcp_api_url` is FCP's own origin (the first `WEBAUTHN_ORIGIN`, else the origin the request
reached). `fcp_api_token` is the same token "With Ansible" mints: `admin:edges:register` with the
registration boundary of this backend and this node name, no expiry, a service token named
`Node role: <name> on <backend> (installer)`, minted in the name of the admin who made the code.
It is listed on Tokens and audited `admin.token.mint` like every mint, and revoking it there cuts
the node role off as with any token.

Errors, body `{"error": {"code", "message", "details"?}}`. FCP checks in this order: unknown, used,
expired.

| Status | `error.code`              | When                                                                        |
| ------ | ------------------------- | --------------------------------------------------------------------------- |
| 400    | `validation`              | not JSON, or no `code` string                                               |
| 404    | `node_enroll.unknown`     | no such code: mistyped, replaced by a newer one, or its backend was removed |
| 409    | `node_enroll.used`        | the code was exchanged already                                              |
| 410    | `node_enroll.expired`     | more than 30 minutes old                                                    |
| 429    | `rate_limit.exceeded`     | the per-IP limit; `details.retryAfterMs` says when to try again             |
| 503    | `node_enroll.unavailable` | this FCP cannot check codes (no pepper set)                                 |

**Rate limit.** Per client IP, policy `node.enroll.exchange` (10 an hour, tunable like every
policy). Every request counts, a malformed one too. When FCP cannot resolve the client IP every
such request shares one bucket.

**Single use, also under a race.** Looking the code up, marking it used and inserting the token
are one Convex mutation (serializable): of two exchanges at once, exactly one gets `200` and the
other `409 node_enroll.used`.

**Audit.** `admin.node_enroll_code.mint` (`backendSlug`, `name`, `mode`, `withEmail`,
`withAddress`) and `admin.node_enroll_code.exchange` (`backendSlug`, `name`, `mode`). Never the
code, its hash or the token. **Retention**: a daily sweep (`nodeEnroll.sweep`) deletes codes 7
days after they expired, used or not.

### `install/node.sh`

`GET /install/node.sh`, public, per-IP policy `node.install.fetch`, served by FCP's HTTP actions
(Caddy sends `/install/node.sh` to the backend with `/api/*`; an auth proxy in front of FCP
must let it through the way it lets `/api/*` through, or a new machine gets the proxy's sign-in
page instead of the script), `text/x-shellscript`,
`Cache-Control: no-store`. FCP renders it (`convex/lib/nodeInstaller.ts`) with two things
compiled in: FCP's own origin, and the node role release pinned in ONE file,
`src/shared/nodeRoleRelease.ts` (`version`, `sha256`). `convex/lib/nodeInstaller.test.ts` pins the
script to that file. A POSIX `sh` script, `set -eu`, which:

1. takes exactly one argument, the code, and refuses any other shape;
2. stops with a plain sentence while no release is pinned ("This FCP has no node role release
   pinned yet. Use With Ansible in FCP.");
3. refuses anything but Debian 12 or 13 (`/etc/os-release`: `ID=debian`, `VERSION_ID` 12 or 13),
   and refuses unless it runs as root;
4. installs `ansible-core`, `python3-requests` (the role reads a Docker already on the machine through it), `ca-certificates`, `curl` and `tar` from Debian's own archive
   (`apt-get install --no-install-recommends`, non-interactive);
5. makes a root-only working directory (`mktemp -d`, mode 0700), removed on exit whatever happens;
6. downloads
   `https://github.com/unredacted/ansible-role-freesocks/releases/download/v<version>/ansible-role-freesocks-<version>.tar.gz`
   over HTTPS only (`--proto =https --tlsv1.2`), and stops before extracting unless its SHA-256
   equals the pinned one. No other download, no third-party CDN, nothing from Galaxy;
7. extracts it, writes `enroll.json` (mode 0600) with `fcp_enroll_code` and `fcp_api_url`, and
   runs
   `ansible-playbook -i localhost, -c local -e @enroll.json ansible-role-freesocks-<version>/local-run.yml`
   with `ANSIBLE_COLLECTIONS_PATH` set to the release's own `collections/`. The code is never on
   a command line or in the output;
8. removes the working directory (the role, its collections, `enroll.json`) and exits with the
   playbook's status. `ansible-core` stays installed.

### Operator steps

1. In Servers → Nodes, choose **Add a node** and **A new machine**. Select the backend
   and mode, then name the node. Give its public IPv4 if the server is behind NAT.
2. On **Install**, choose **On the machine**. A WebSocket node can supply a certificate email.
   Review the target and press **Create code**. Opening the step never creates a code.
3. On a fresh Debian 12 or 13 server with a public address, paste the command within 30 minutes.
   Leave out `sudo` if logged in as root. If the code expired unused, choose **Make a new code**
   and copy the new command. If the installer used it, wait for the machine to connect.
4. Choose **Track activation** or wait for the node to register. The activation step distinguishes
   registration, approval and member access. The node page shows progress after registration.
5. The token the code became is on **API tokens** as "Node role: <name> on <backend>
   (installer)". Revoking it cuts the node role off on that machine.

While no node role release is pinned, the tab is hidden and `/install/node.sh` stops with "This
FCP has no node role release pinned yet". To pin one, set `version` and `sha256` in
`src/shared/nodeRoleRelease.ts` to a tagged release and its tarball's checksum.
`convex/lib/nodeInstaller.test.ts` lists every key of the applied report (`NodeAppliedReport`)
with the first role release that sends it, and fails while the pinned release predates one: a
key FCP gates on, such as `nodeResolver` (role 2.1.0, `servers.resolver_not_ready`), would
otherwise stop every node installed with one line. A new report key goes in that list with its
release, and the pin follows once that release is tagged.

### What the node role does (PR 13)

- **The release.** Tag `v<version>` (`v2.x.y`) with the asset
  `ansible-role-freesocks-<version>.tar.gz` (version without the `v`): one top directory
  `ansible-role-freesocks-<version>/` holding the role, `local-run.yml` at its root, and every
  collection the role needs vendored under `collections/`. A `.sha256` file beside it. FCP bumps
  `src/shared/nodeRoleRelease.ts` to a tagged release; nothing else in FCP names a version.
- **`local-run.yml`**: `hosts: localhost`, `connection: local`, runs the role with
  `operation_mode=deploy`. It must run on the `ansible-core` each Debian ships (12: 2.14, 13:
  2.19).
- **Exchange first.** With `fcp_enroll_code` set, the exchange is the role's first call to FCP.
  It takes ONLY the keys listed under `vars` above (any other key is ignored) and uses them in
  place of its defaults. A newer `enrollContractVersion` than the role knows is a stop.
- **Persist the token root-only**, before any other FCP call: a file mode 0600 owned by root in a
  directory mode 0700, holding the token with the node name, panel slug, FCP URL and the SHA-256
  of the normalized code (to know a rerun of the same code), never the code itself. Later role
  runs on the machine read the token from there.
- **A rerun.** `409 node_enroll.used` with a persisted file whose code fingerprint matches: use the
  persisted token and go on. Every other refusal (`404`, `409` without a match, `410`, `429`,
  `503`) stops the run with one plain sentence; no retry loop on a 4xx.
- **Never log the code or the token**: `no_log: true` on the exchange, on the persist and on every
  task that holds either; no `debug` of them. A structural test guards it.
- **Then the normal v2 deploy** (§ Node registration (contract v2)) with the exchanged vars.

## Deploy a fronted node

From an empty machine to a member connecting through an edge, for an L4 mode
(`freedom-reality`, `freedom-xhttp`) or an L7 one (`freedom-ws`). Every switch below ships off.

1. **Switches, once per deployment.**
   - `servers.manage.observe` and `servers.manage.enabled` on (§ Switches).
   - The connection mode members are issued into enabled (Admin → Connection modes;
     `freedom-ws` ships enabled, `freedom-reality` and `freedom-xhttp` ship disabled).
   - For a REALITY mode, server names on (`edge.sni.enabled`) and a family with qualified,
     active names (`docs/edges.md` "Server-name families").
   - Edge rendering (`edge.render.enabled`) may stay off: the first go-live turns it on
     (audited `edge.render.enabled_by_setup`), and the protect plan says so first.
2. **The backend is set up for the mode** (§ Setting up a backend): Servers → Backends, "Set up
   this backend", with the mode's family and, for a front node, the origin DNS account and zone
   (§ Origin names). A backend already set up without them gets them with Change setup on
   Servers → Nodes (§ Changing a backend's setup); a mode it lacks is added there too, once its
   transport is in the profile.
3. **A provider account for the edge**: added and its credentials tested (in the protect
   sheet's account step, or on the Providers pages), with a daily
   allocation budget (0, no limit, is refused outside development). An L4 account is trusted by
   its first ticked endpoint, an L7 account by its first passing front proof.
4. **The role's token**: an `admin:edges:register` token bounded to the backend (and,
   optionally, the node name), minted in Admin → API tokens or with
   `adminApi:mintAutomationToken` (`docs/edges.md` "Node role contract"), or the fleet token
   (`admin:servers:write`).
5. **Run the role** with the node's name and `node_mode` (§ Node registration). It enrolls,
   fetches the bootstrap, lets every `firewall.ports` port in, waits for a front node's origin
   name to resolve (FCP proves it, § Origin names), starts Caddy (front node) and the node, and
   reports `applied` with the ports it opened. The node reaches `machine_ready` once its applied
   revision is current and the evidence in § Node lifecycle holds; its page (Servers → Nodes)
   words each step and what it waits for.
6. **Front it**: when the node was added with Add a node and **Behind fronts**, its Fronts step
   does this in the same flow (§ Add a node). Otherwise "Front this node" on the node's page (its
   header's More menu and its Addresses tab; also on the Overview and as attention
   `node_ready_to_protect`). Front a node (Node, Where,
   Review, Run; docs/edges.md "Admin section") preselects the node and a sole usable place;
   Front this node. The Autopilot run (`docs/edges.md` "Guided setup runs") creates
   the origin and provisions one edge per transport (at most 8: a node with more asks which).
7. **Try it** (L4): each new address shows a test link and a QR code. Import it into a client,
   connect, and tick "Works" per address; "Doesn't work" replaces just that address. An L7
   front is proven by FCP itself, with no tick.
8. **Approve go-live**: the run parks at publish, waiting for the node's approval
   (`node_not_approved`). The approval card (in the sheet and on the node page) shows the
   review; type the node's name and approve. The run hides the direct Hosts the plan named,
   rehearses delivery for every cohort and format, and goes live in one mutation: the
   activation commits, the gate opens, the delivery binding is claimed.
9. **A member connects**: a key issued into the mode is pinned to the node, and its
   subscription is the fronted URL (`/api/v1/sub/<token>`), whose body names only the edge,
   never the origin. The client imports it and connects through the edge.
10. **Afterwards**, as needed: automatic protection (`POST automation {on}`, offered on the
    run's Live card), probes and operator alerts (`docs/edges.md` "Operations safety").
    "Front again" on the node's page replaces every address of a live node; "Serve this node
    directly again" ends edge-required delivery and gives members the direct address.

## Node numbers

Each node in the tree (`GET {slug}/tree`, so both the node page and the Nodes list) carries
`numbers` and `checks` (`NodeNumbers` / `NodeChecks` in `src/shared/contracts/servers.ts`; built
by `convex/nodeNumbers.ts` from `convex/lib/nodeNumbers.ts`, whose Convex validators name the same
fields, and `nodeNumbers.forServer` returns them on their own under those validators). Every
figure is `null` when it is not known, and a page drops that line rather than show a zero.

| Number                    | Read from                                                                                                                                             | Fresh                                    |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------- |
| `keys` (total, per group) | the maintained `stats:nodeKeys` counter (`lib/nodeKeyCounts.ts`)                                                                                      | live; recounted daily and after a deploy |
| `online.now`              | the backend's `usersOnline` for the node, in `backendNodeInventory`                                                                                   | every 10 min (`backend-healthcheck`)     |
| `online.peak24h`, `line`  | the most online per half hour over the last day, folded into the same row at each read (`onlineSlots`)                                                | every 10 min                             |
| `trafficToday`            | `GET /api/bandwidth-stats/nodes?start=<today>&end=<today>` (UTC days, up and down together), kept through a cycle without an answer, shown only today | every 10 min                             |
| `cpu`                     | the node's `system.stats.loadAvg` (5 minutes) over `system.info.cpus` from `GET /api/nodes`; a panel before 2.7 has no figure                         | every 10 min                             |
| `checks`                  | the `checkHistory` series (below)                                                                                                                     | as each check lands                      |

**Keys on a node.** A key is on a node once its app fetched through FCP and the body was pinned to
that node (`subscriptions.pinnedNode`). A key that never fetched is on no node, so the node numbers
add up to fewer than the backend's keys. Only active keys count. The counter is kept per (backend,
mode group, node), so a node page can say how many keys each of its modes holds; it moves in the
same transaction as every write that moves a key's state, server, placement or pin (issue does
not: a new key has no pin), and the daily recount rebuilds it exactly with the protocol of
`lib/statusCounters.ts`. Before the first recount the number is unknown. "New today" is not kept.

**The panel numbers.** Both panel lines answer the usage route with the same shape
(`series[].{uuid,total}` as numbers; a node that moved nothing is left out and reads 0). Neither
reports a node's upload and download apart, nor a peak of users online: the peak is FCP's own,
from its 10-minute readings, so a burst between two readings is missed. The best-effort
`GET /api/bandwidth-stats/nodes/realtime` that node placement asks for has no handler since panel
2.7, so placement scores on users online alone there.

**Check bars.** The last 24 hours as 48 half-hour bars, oldest first. One row per SERIES in
`checkHistory`: FCP's own app check of one address (`edgeClientCheck.record`), or one country's
probe verdict of one address at one port (`probes.finishRun`: an edge, or the node's own origin
address; only the IPv4 or by-name path members are given, never the IPv6 side reading). Each
series keeps, per half hour, how many results were ok (`reachable`, `passed`), warn (`mixed`,
`passed_with_refusals`) and bad (`unreachable`, any other app check verdict); `unknown` is no
result. The node and the transport (the backend inbound tag of the address's listener; for an
origin address, the listener on that port, TCP first) are stamped on the row at each write, so a
node's series are one indexed read and nothing rescans a run.

A bar's mark sums the counts of every series under it, then:

- **none**: no result in that half hour;
- **ok**: every result ok;
- **bad**: at least half of the results bad;
- **warn**: anything else (a partial result, or a minority of failures).

So one network failing among several reads as a warning, and a bar turns red only when most of
what was checked in that half hour failed. `checks.bars` is the whole node; `transports[]` gives
each transport its app check bars and one row per country; `addresses[]` the same per address
(an edge is one address, the origin one per port). FCP's app check runs when an operator or a
replacement asks for it, not on a schedule, so its bars are mostly empty until it does.

**Retention.** A series keeps only the half hours inside the window. The daily
`retention-check-history` cron deletes a series nothing wrote to for 24.5 hours, and a removed
backend's series go with its other rows.

## Admin surface

`/api/v1/admin/servers/*` (`convex/httpServers.ts`), sealed by verb class like the edges
surface (`src/shared/crypto/envelope.ts`): the responses carry node and Host addresses.
`{slug}` is the backend server's slug.

| Route                                                                                                            | Scope                  | What                                                                                                                                                             |
| ---------------------------------------------------------------------------------------------------------------- | ---------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET summary`                                                                                                    | `admin:servers:read`   | Every instance: observable or not, last look, counts, the switches.                                                                                              |
| `GET {slug}/tree`                                                                                                | `admin:servers:read`   | One instance as a tree, from the cache (no backend call), with each node's numbers.                                                                              |
| `POST {slug}/refresh`                                                                                            | `admin:servers:read`   | Look now, then return the tree. Rate-limited (`admin.servers.panel-read`, shared with the profile preview and op observe, the other reads that reach a backend). |
| `POST {slug}/placements/validate`                                                                                | `admin:servers:read`   | Check the mode group pools in mode placements against the mode groups the backend has.                                                                           |
| `GET {slug}/setup`, `POST {slug}/setup`                                                                          | read / manage          | The backend's setup workflow (§ Setting up a backend): its view, and start / resume / adopt.                                                                     |
| `GET config`, `PATCH config`                                                                                     | `admin:settings:*`     | The switches. Audited as `servers.config.update {changedKeys}`.                                                                                                  |
| `POST {slug}/manage-consent`                                                                                     | `admin:settings:write` | Set up FCP's "Let FCP manage backends": both switches on, only what was off. Audited as `servers.manage.consented {backendSlug, changedKeys}`.                   |
| `POST {slug}/addresses`, `PATCH` / `DELETE {slug}/addresses/{uuid}`, `POST {slug}/addresses/reorder`             | `admin:servers:manage` | Address writes. Answer the op. Rate-limited (`admin.servers.panel-write`).                                                                                       |
| `POST {slug}/modeGroups`, `PATCH` / `DELETE {slug}/modeGroups/{uuid}`                                            | `admin:servers:manage` | Mode group writes.                                                                                                                                               |
| `POST {slug}/nodes`, `PATCH` / `DELETE {slug}/nodes/{uuid}`, `POST {slug}/nodes/{uuid}/enable\|disable\|restart` | `admin:servers:manage` | Node writes. `DELETE ...?removeOnly=1` is "remove from backend".                                                                                                 |
| `POST {slug}/nodes/{uuid}/rename`, `GET {slug}/renames`                                                          | manage / read          | Rename a node (§ Renaming a node), and the recent renames with the step each is at.                                                                              |
| `POST {slug}/modes/{mode}/encrypted-twin`                                                                        | `admin:servers:manage` | Give a mode its encrypted twin, or take it away (§ "A mode's encrypted twin"). Answers the group's op, or `{op: null}`.                                          |
| `POST {slug}/profiles/{uuid}/preview`                                                                            | `admin:servers:read`   | What a typed profile edit would do. Writes nothing.                                                                                                              |
| `POST {slug}/profiles/{uuid}/acknowledge`                                                                        | `admin:servers:manage` | An operator has seen that the profile was edited elsewhere.                                                                                                      |
| `POST {slug}/profiles/{uuid}/apply`                                                                              | `admin:servers:manage` | Apply a previewed edit, conditioned on the previewed token. A port change is refused here: it is staged.                                                         |
| `POST {slug}/profiles/{uuid}/port-change`                                                                        | `admin:servers:manage` | Stage a previewed port change until every node's firewall lets the port in (§ Firewall acknowledgement).                                                         |
| `GET {slug}/port-changes`                                                                                        | `admin:servers:read`   | The open port changes, each node's wait, and the last few settled.                                                                                               |
| `POST {slug}/port-changes/{id}/acknowledge`, `POST {slug}/port-changes/{id}/cancel`                              | `admin:servers:manage` | An admin confirms nodes no role reports for; withdraw a change that still waits.                                                                                 |
| `GET {slug}/ops`                                                                                                 | `admin:servers:read`   | The last 50 ops of an instance.                                                                                                                                  |
| `POST {slug}/ops/{id}/observe`                                                                                   | `admin:servers:read`   | Look at the backend again for an open op. Changes nothing on the backend.                                                                                        |
| `POST {slug}/ops/{id}/recover`                                                                                   | `admin:servers:manage` | The attested recovery of an unknown outcome.                                                                                                                     |

**The tree** is node -> the profile it runs -> the transports it **serves** -> the Hosts members
get for each transport (a Host pinned to nodes appears under those only) and the mode groups that
grant it. What hangs off no node is returned as `unattached`: a profile no node runs, a Host on
a transport no node serves. That is usually a leftover worth noticing.

**Placement validation** answers in counts and mode group names, never the pasted uuids (a pool is
write-only over HTTP). `unknownHere` is a count to look into, not a verdict: several instances
can share a backend type, and a uuid missing on this backend may live on another.
`withoutTransports` names mode groups that would issue keys connecting to nothing.

### The page

Admin -> **Servers** is a group in the one admin sidebar (`AdminLayout.svelte`), the same
sidebar every admin page has, with no second navigation of its own. Its entries are
`Overview | Nodes | Countries | SNIs | Providers | Settings | Backends` (`SERVERS_TABS`), every
page under `/admin/servers`; which entry a deep page lights (a node page lights Nodes, a provider
account Providers) is `tabOf` in `servers/lib/routes.ts`. The Nodes entry keeps the backend the
URL names and, from a node opened out of the Nodes results, goes back to those results
(`ServersSection.svelte` passes it to the layout as `nodesLink`). The pages stay one lazy chunk.
The paths are spelled only in `src/client/routes/admin/servers/lib/routes.ts` (the section's own
pages) and `src/client/routes/admin/edges/lib/routes.ts` (the pages that came from the old Edges
section, docs/edges.md "Admin section"):

| Tab       | Path                                                                                                                                                       | What                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Overview  | `/admin/servers`                                                                                                                                           | Below ("The Overview"): verdict, figures, ONE Action needed list, nodes, countries, Getting started (`?protect=1`: Front a node, `?run=<id>`: its Run step, `?account=new`: Add a provider account).                                                                                                                                                                                                                                                                                                                        |
| Nodes     | `/admin/servers/nodes[?backend=<slug>][&show=][&sort=][&columns=technical][&add=backend]`                                                                  | Below. Every node of every backend in one table, worst first, above the backend list. **Technical details** (View menu) is the old All origins. An origin's details are at `/admin/servers/origins/<slug>/details`.                                                                                                                                                                                                                                                                                                         |
| Countries | `/admin/servers/countries[/<CC>][?tab=]`, `/admin/servers/countries/reachability`, `/admin/servers/countries/lists`                                        | Sub-views Countries, Reachability and Country lists (below, "Countries and Reachability").                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| SNIs      | `/admin/servers/snis[?country=][&sni=]`, `/admin/servers/snis/lists[/<slug>]`                                                                              | **SNIs**: Action needed, then every SNI seen from one country as Preferred / Usable / Blocked, one pill each, a cell per censored country (`?sni=` opens one in a sheet). **SNI lists**: each list as a card with the transports using it, and one list's page. Over both: Find more SNIs (`?find=1[&list=\|&network=]`, a step dialog) (the SNI settings are a group of Settings). The old `/snis/ports`, `/snis/find[/<network>]`, `/snis/settings`, `/snis/checks` and `?settings=1` redirect. docs/edges.md "The page". |
| Providers | `/admin/servers/providers[/<id>]`, `/admin/servers/providers/templates`                                                                                    | Account cards (pill, In use with spares, this month against its limit; `?add=1` adds one, `?front=1&account=` makes a test address), one account (`?tab=overview                                                                                                                                                                                                                                                                                                                                                            | locations | settings`, docs/edges.md), and all templates (under More). |
| Settings  | `/admin/servers/settings[?group=][&q=][&changed=1][&field=]`, `/admin/servers/settings/backends[?tab=pools\|logging\|egress][&backend=<slug>][&mode=<id>]` | Two entries of the Servers group: Settings (the Common lines, then the topics, one search) and Backends (four tabs) (below, "Settings").                                                                                                                                                                                                                                                                                                                                                                                    |

#### The Overview

`/admin/servers` (`edges/simple/EdgesHome.svelte`) answers "is anything wrong, and what do I do?"
from what the other tabs already read. The pure parts are `servers/overview/fleetModel.ts` (the
hero, the Nodes card, the country cards, Getting started, the top bar) and
`servers/overview/overviewModel.ts` (the Action needed rows), both unit-tested. `servers/overview/dataAge.ts`
dates the contributing snapshots. Missing figures are marked unknown or left out.

- **First visit.** An empty fleet has one prompt to connect a backend or continue setup.
  Both lead to `/admin/setup` so a partially configured backend resumes at the right step.
  A failed backend read never triggers first-run guidance.
- **Fleet summary.** The headline gives nodes online and people connected. The oldest
  backend reading comes from the returned trees’ successful observations and any older
  contributing people or traffic samples. After an hour the summary shows last known
  figures with their timestamp. **Data sources** names each backend and distinguishes
  observations, failed attempts, provider account tests and cache reads. Inactive backends
  are excluded. **Reload overview** reads saved data. **Refresh backend** makes the
  rate-limited read of one active, observable backend with `admin:servers:read`.
  Incomplete reads mark affected figures partial or unknown and keep retries available.
  The country figure counts only countries with evidence. Planned restarts stay out of
  the outage count.
- **Needs attention.** Within each severity, delivery loss comes before maintenance.
  The Overview shows all critical groups or the first warning. Review opens the affected
  items and their next checks. A held replacement links to the node’s **Addresses** tab,
  where **Automatic replacement is held** contains **Resume**. Notes expand separately.
  Critical issues have a compact Fleet panel with links to Nodes and Countries, a common
  diagnosis when one applies and traffic today when available.
- **Nodes and country checks.** On a quiet fleet or with **24 h history** open, the
  two linked lists sit side by side on wide screens. The
  first five nodes show the most urgent cause and a short next step in place of routine
  metadata. Where every node needs a config profile or every node needs a transport,
  the fix appears once above the rows and each row identifies its backend. Healthy rows
  show the route, people online and load when known. “View all” opens Nodes. “Front a node” stays available on an already fronted fleet. Country status
  comes from the same `countriesWords.ts` model as the Countries tab. If no country has
  an address to check, the list explains that once. “24 h history” reveals the half-hour
  checks for both lists when readings exist.
- **Settings.** Automatic replacement and paused work link to their controls in Settings.

**A node's country.** No country (empty, null, or the backend's own "no country", `XX`) is
read by ONE test, `servers/ui/flags.ts` `realCountry`: `Flag` then draws an empty space of the
flag's size (names in a list stay in line), `countryLabel` gives no place, the node page header
shows no flag and its meta line no place, and Advanced -> Identity leaves the Country row out.
Never compare against `XX` in a page.

**An offline node: restarting or down.** One reading everywhere (Overview, Nodes, the node page,
Action needed), from `servers/lib/words.ts`: an offline node is restarting (amber, "Restarting
while a change is applied") only while the node role reported in the last 3 minutes, its
activation run is running, or a change waits on it (an open change, a pending state, settings not
applied yet) and the role's last report is under 20 minutes old (`intentRestarting`,
`nodeRestarting`). A node the backend has never reached since it was enrolled (never live and
never at `machine_ready`: `intentNeverReached`) counts only the role's fresh report ("Being set up
by the node role"); otherwise it is down (red, critical) and says which port to open and to check
its address. Past those windows any offline node is down.

**Optional fronting.** Once a node exists, “Use a provider address” follows the fleet until
a node is fronted. It offers the next task (choose countries, connect an account or front
a node), with the readiness checklist under “View requirements”.

**One problem count.** The Overview and the fleet chip on the other tabs count
the same critical and warning groups. Notes and “For later” are separate. The verdict highlights the
highest priority condition using the same `fleetModel.ts` `actionSummary`. Both the Overview and the
top bar build that list with `servers/lib/actionNeeded.svelte.ts` from the same cached queries
(each renders one `BackendFeed` per active observable backend), never a second way of counting; the chip's dots
are still one per node. With an empty queue, red or amber nodes still give
“Check nodes” and a matching severity on the Overview. An incomplete check reads “Not all read”. `fleetModel.test.ts` "one problem count" pins it.

**One node count.** The headline and offline verdict use `fleetModel.ts` `fleetNodeCounts`
over the Nodes card’s own rows (`buildNodeRows`). Every listed Overview row counts, an origin
added by hand included. A panel node is online when its panel says so (a switched-off node is
listed, never offline); an origin added by hand by its checks (green or amber online, red
offline); a failed read retains the dated snapshot if one exists, marked partial. Without a
snapshot its status is unknown. `nodesTable.test.ts` "one node
count" and the Overview test pin it.

**The top bar** (`components/ServersTopbar.svelte`, above the page on every Servers page; below
`lg` it sits beside the admin Menu button). Search (⌘K or Ctrl+K)
finds nodes, censored countries and addresses (`fleetModel.ts` `searchFleet`).
Outside Overview it sits beside a fleet chip, which opens
the Overview when something is listed, else Nodes. Its fleet is
`servers/lib/fleet.svelte.ts` (the Nodes table's rows).

#### Settings

The Servers group ends with two settings entries, **Settings** and **Backends**.

- **Settings** (`/admin/servers/settings`, `edges/EdgesSettings.svelte`) is ONE page for every
  knob: one search, then the **Common** lines, then the **Topics** list.
  - **Common** (`edges/settings/EverydaySettings.svelte`, drawn on the page): about fifteen
    switches and numbers, one line each (`SettingRow`: the name, one sentence, the control at the
    right; a number's range is its input's min / max and its message, never words) under small
    headings: Automation, Checks, What members get, Backends. Which lines are here is ONE list,
    `edges/settings/everyday.ts` `EVERYDAY` (the owner's pick; change it and nothing else). Each
    line saves on its own: a switch when flipped, a number on Enter or when the field is left.
    "Automatically replace blocked addresses" is the one automation switch (`POST
edges/automation`) and asks first when turned on; "Pause new address work" asks first (with an
    optional reason); "Monthly spending limit" reads the provider accounts' caps (`spendSummary`)
    and links to Providers, as each account sets its own.
  - **Topics** (`edges/settings/groups.ts`): each opens its editor at `?group=`. Only the selected
    editor mounts. For grouped edits the pending bar shows the scope and a preview. Review & save
    (Ctrl or Command + Enter) lists all changes before submission. A failed save leaves the draft
    in the editor. Leaving a dirty editor via a tab, link, Back or Forward offers Stay or Discard.
    Reload and close use the browser's native warning. Drafts stay in memory and the review never
    displays write-only values. Two groups came from other tabs: **Countries** (the
    censored-country list and Delivery, `settings/CensoredCountriesCard.svelte`,
    `settings/CountryDeliveryCard.svelte`) and **SNIs** (testing new SNIs with FCP's client check,
    lists with a site per SNI, Checks from inside, Finding SNIs and the numeric `edge.sni.*` knobs:
    `settings/SniSwitches.svelte`, `settings/CountryChecksCard.svelte`,
    `settings/NamesAdvanced.svelte`, `settings/SniSettings.svelte`; the SNI lists switch itself is a
    Common line). docs/edges.md "Admin section".
  - **Search** (`?q=`) and "Show changed only" (`?changed=1`) list matches from the Common lines
    first, then by topic, each linking to its control. `?field=<id>` opens what holds a knob: a
    Common line is scrolled to and marked (the Overview, Nodes, the Egress tab and alerts,
    `adminPaths.settings({ field })`, link there), any other knob opens its group's section,
    scrolled to and marked.
  - **Each knob shows once.** A Common line's knob is in no topic (`EVERYDAY_IDS`, including what a
    line `covers`: the automation line covers `edge.autoRotate`). Where two knobs look alike, the
    names say which is which: "Spare addresses per node" (Common, `standbyPerRelay`) and "Extra
    spares per transport" (Automatic work, `standbyPerListener`); "Retiring time of a replaced
    address" (Common, `drainMinutes`) and "Retiring time of a blocked address" (Replacement timing,
    `burnedDrainMinutes`). "Block detector" (Automatic work, `edge.enabled`) is set together with
    automatic replacement by the Common switch; on alone it only watches.
  - **Long minutes read as hours.** A knob stored in minutes whose stored value is 120 or more is
    shown and typed in hours (`edges/settings/minutes.ts`: 1440 min reads 24 h, up to two
    decimals); what is stored is unchanged, and the unit follows the stored value, never the text
    being typed. The pending changes and the "Changed, Default" notes speak the same way.
- **Backends** (`/admin/servers/settings/backends`, `servers/BackendsSettings.svelte`): four tabs,
  `?tab=` on the same page (`BACKENDS_TABS` in `servers/lib/routes.ts`):
  - **Backends** (`servers/BackendsPage.svelte`): one compact card per backend keys are issued on
    (`servers/components/BackendSettingsCard.svelte`, the shape of its card on Nodes; words
    `servers/lib/backendSettingsWords.ts`): its name with the health check's pill (Reached, Check
    is late, Not reached, Not checked yet, Switched off), one line (type, place, keys, priority,
    round trip), Edit, Its nodes and, for a Remnawave backend, its **Mode groups** opening under
    the card (the same card as on Nodes); Remove is under More. **Add a backend** is the step
    dialog Nodes opens. `?backend=<slug>` marks one card and brings it into view.
  - **Mode pools** (`?tab=pools`, `servers/PoolsPage.svelte`) shows group counts by backend.
    `?mode=<slug>` focuses a mode (Connection modes links there). Backend setup normally adds the
    groups. To replace a pool for future keys, choose groups from the backend inventory or paste
    UUIDs. Review all changed pools together. Blank fields keep existing assignments. Pool
    contents are write-only. The inventory and node load identify groups and link to backend
    settings and node transports, but cannot reveal the saved list for a mode. Removing Xray
    from a mode keeps the pool for reuse if Xray is selected again.
  - **Logging privacy** (`?tab=logging`, `servers/components/LoggingPrivacyCard.svelte`) and
    **Egress routes** (`?tab=egress`, `servers/components/EgressRoutesCard.svelte`): what holds for
    every backend.

#### Add a node

**Add a node** is one flow from nothing to members. It opens on a choice
(`components/NodeStartDialog.svelte`): **A node the backend already has** first whenever the
backend runs nodes FCP could adopt, then **A new machine**, then **An address I manage myself**.
Backend setup and permission links open in another tab. Return and choose **Check again**. A
manual origin works without a backend.

**A node the backend already has** names how many there are. With one, its **Adopt** review opens
at once (`components/AdoptNodeDialog.svelte`); with several, the dialog lists them and the one
picked opens. The review shows the mode, address selection and any fixed origin hostname before
confirmation. The node becomes live in FCP immediately. The admin still maintains the machine.

**A new machine** opens `components/AddNodeDialog.svelte`. Its order and words are pure and
tested in `servers/lib/addNodeWords.ts`; the checks, token, installer and stages in
`servers/lib/addNodeFlow.ts` and `servers/lib/handToRole.ts`. Its URL
(`?add=node&step=&server=&reach=&mode=&name=`, and `run=` on Fronts) resumes the step. Closing
during installation, activation or fronting also offers **Resume** on the same Nodes page. Only
these URL fields are kept. Enter any public address or certificate email again before
requesting another command. Changing backend or mode drops the displayed command and ignores
pending replies. Previously copied codes retain their original scope and expiry.

1. **How members reach it**: **Direct** (the node's own address), **Behind fronts** (provider
   addresses forward to the node, which stays hidden) or **Both**. A node serves one mode, and a
   direct mode's approval never covers fronted addresses (`edge.node_mode_direct`), so **Both** is
   two nodes: this flow sets up the direct one, and its done page starts the one behind fronts. An
   answer no placed mode backs is greyed with why. When the answer leaves more than one mode, the
   mode is asked; otherwise it is shown. Modes are named as Connection modes names them
   (`setup/setupNames.ts` `setupModeName`), never by the backend's own name.
2. In **Name**, use 3 to 30 lowercase letters and digits with single hyphens. Behind NAT,
   supply the machine's public IPv4 (`node_public_address`).
3. In **Install**, choose **With Ansible** or **On the machine**. For Ansible, create a token
   scoped to this backend and node name (`admin:edges:register`, no expiry, shown once) or
   select **Use my existing token**. The dialog shows the playbook variables
   (`fcp_api_url`, `fcp_api_token` from `vault_fcp_api_token`, `fcp_remnawave_panel_slug`, and
   `remnawave_caddy_email` for a WebSocket node), one inventory line and the exact
   `ansible-playbook ... -e operation_mode=deploy -e node_mode=... -e node_name=...` run.
   **On the machine** is the default when a node role release is pinned
   (`src/shared/nodeRoleRelease.ts`). Choose **Create code** to get a single-use command
   for this backend, mode and name with any public address and WebSocket certificate email
   supplied. The code stays out of the URL. The command disappears when used or expired.
4. **Activation** follows registration, configuration download, the machine check, the app
   check and member access. For a direct node, review and approve the addresses. A node behind
   fronts goes on with **Choose provider addresses** once its machine is ready.
5. **Fronts** (behind fronts only) is Front a node's Where, Review and Run
   (`edges/simple/FrontNodeDialog.svelte` with a `frame`) inside this flow's rail: the node is
   already picked, and when its plan says it can be fronted, Where opens at once. Anything the
   plan finds wrong stays on Node with its fix. **Back** returns to Activation; the run's id is
   kept in `run=`, and a run that ended well continues to Done.
6. **Done** says what members get, then the next steps: for a node behind fronts its Addresses
   tab, **Add a location** (the node's guided Add a location, `?tab=ways&wayAction=location`)
   and country preferences; for a direct node its page. After the direct node of **Both**, the
   first step is **Add the node behind fronts**, which starts this flow again on the same
   backend with **Behind fronts** chosen.

**Front a node** stays the way to front a node that already exists (Nodes, a node's page, the
alerts, Set up FCP): the same dialog, opening on its Node step. Set up FCP embeds Add a node for
its first node and stops it at Activation: its own **Provider addresses** step fronts the node.

**An address I manage myself** opens the same form as `?add=origin`. A manual origin requires
the operator to distribute client settings. The review shows the permanent slug, target and
optional listeners. Creating it publishes nothing. **Add a backend record** is separate, for a
machine already configured but missing from the backend.

#### Words

Every Servers screen uses ONE word for each thing, the technical pages included. Code keeps its
own names (`relay`, `edge`, `listener`, ...); only what an operator reads changes. Raw ids (a
transport's tag, a uuid, a code) show only on a node's Advanced tab, in mono.

| Concept                               | On screen                                                                                                                      | Never on screen                            |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------ |
| A Remnawave or Outline instance       | **Backend** ("Remnawave panel" only as the type when adding one)                                                               | instance, backend server, panel            |
| A proxy server                        | **Node**                                                                                                                       | origin, relay                              |
| An inbound or listener                | **Transport**                                                                                                                  | listener, inbound, tag, port (as its name) |
| A provider load balancer or CDN front | **Address**                                                                                                                    | edge                                       |
| A node behind provider addresses      | **Fronted**; the actions **Front a node** and **Stop fronting**                                                                | protected, protect                         |
| published / standby / draining        | **Published** (Addresses) / **Spare** / **Retiring**                                                                           |                                            |
| A rotation or burn                    | **Replace**; for a blocked one "Replace now, it's blocked"                                                                     | rotate, burn                               |
| Qualified, or a trust override        | **Trusted**; "Trust this account"                                                                                              | qualification                              |
| Quarantine                            | **Paused for safety**                                                                                                          | quarantine                                 |
| An SNI family                         | **SNI list**                                                                                                                   | family, names                              |
| A client family                       | **App** ("sing-box apps")                                                                                                      | family                                     |
| Probes                                | **Reachability** (checks from outside); **App check** (FCP's own client check); **Checks from inside** (in-country SNI checks) |                                            |
| A country's community lists           | **Country lists**, always with "Country"                                                                                       | lists (on its own)                         |

There is one set of words, not a plain one and a technical one: `src/client/lib/edgeCodes.ts` and
the words modules (`servers/lib/words.ts`, every `edges/**/*words.ts`, `edges/settings/fields.ts`)
say it directly, and an unknown code is humanised in the same words (`humanizeCode`: `edge_x` reads
"Address x"). `src/client/lib/adminCopy.test.ts` fails on a "never" word or an em-dash in any of
them, and on a `title` / `line` of more than one sentence. A provider's own product keeps its name
("DDoS protection", "EdgeOne").
The same test reads every Servers page (`.svelte` under `servers/` and `edges/`): the text in its
markup and the read attributes (`title`, `label`, `aria-label`, `placeholder`, `body`, `text`,
`description`, `confirmLabel`, `emptyText`, `alt`). No page shows a "never" word now, so
`src/client/lib/adminCopyBaseline.json` (a per-page ceiling) is empty: a page that needs one back
gets a ceiling there with a reason in its PR, and a change that removes it lowers the ceiling in
the same commit, so the count only goes down. A raw identifier a page must name (a compose
service, an env var) goes in `<code>` from a script constant, not in the copy.

Old addresses redirect through ONE table, `servers/lib/legacyRoutes.ts`, with a test for every
rule: the whole old `/admin/edges/...` tree, `/admin/backend-servers`, `/admin/remnawave`,
`/admin/telemetry/probes`, `/admin/servers/probes`, `/admin/servers/backends`,
`/admin/servers/pools`, a country's old `?section=` (now `?tab=`), and the old `?instance=` (now
`?backend=`). `/admin/servers?instance=X` (the root used to be Nodes) lands on
`/admin/servers/nodes?backend=X`. The SNIs tab's old views: `/admin/servers/snis/ports` lands on
SNI lists, `/admin/servers/snis/settings`, `/snis/checks` and `/snis?settings=1` on Settings'
SNIs group, `/admin/servers/countries?manage=1` on its Countries group,
`/admin/servers/snis/find[/<network>]` (and the older
`/admin/edges/find-names[/<network>]`) on Find more SNIs (`?find=1[&network=]`). The alerts' own
link to Find more (`convex/lib/alertMessages.ts` `adminPaths.findNames`) spells the new address.
Settings was two pages for a while (Everyday and Advanced): `/admin/servers/settings/advanced`
lands on `/admin/servers/settings` with the same query. An old `?section=` (the one-page Settings
before that) opens the group that holds it; `?group=maintenance` and `?section=maintenance` (the
old Maintenance card, and the alerts' Resume link sent before the move) land on the Common pause
line. `/admin/servers/settings/mode-pools` (and the older `/admin/servers/pools`,
`/admin/remnawave`) land on Backends `?tab=pools`; `?tools=global` (logging and egress once shown
under the backend list) lands on `?tab=logging`.

#### Countries and Reachability

The Countries page has three sub-views, a row of chips at its top
(`edges/countries/CountriesNav.svelte`): **Countries | Reachability | Country lists**.

- **Countries** (`edges/countries/CountriesPage.svelte`) opens on one list of the censored
  countries, worst first: each row's pill and ways-in line open the country page, and a
  second line (exit and address locations) opens its Preferences tab. A country page opens
  on Members get (the member sample, then the address evidence). Under the list, the
  comparison orders all listed countries by risk from the summary. Address evidence compares up to four at a time, or one in a narrow
  panel. Use the arrows or jump to a country. The URL keeps the selected country when
  opening history or returning from detail. The comparison sorts published addresses by
  the worst results in the visible countries. It shows eight rows initially and `?all=1`
  shows the rest. **Keys by country** includes keys that no listed country owns.
- **Counts and reads.** The full summary provides each country's published address totals
  (`totals.addresses`). Column counts use the results in the loaded view, which may be newer.
  The comparison requests `GET countries/{CC}` only for visible countries,
  using the same cache as the country page. Refresh reads the active views. Rapid paging
  can pause for the next read window so that summary and individual reads have room in the
  shared budget. Direct node addresses are excluded from the comparison. “Networks checked”
  is the most networks one check round reached over the published addresses. History bars
  come from `GET probes/history`. Counts are covered by
  `convex/edgeCountryView.test.ts` ("one count") and `edges/countries/countriesWords.test.ts`.
- **The censored-country list and Delivery** are the Countries group of Settings
  (`/admin/servers/settings?group=countries`): one line under the cards ("Which countries
  are censored, and how members there get keys. Settings") and the header's More menu lead there,
  as does every "edit the list" link elsewhere. The old `?manage=1` redirects.
- **One country** (`edges/countries/CountryPage.svelte`, `?tab=`): a header (flag, name, pill, one
  meta line, one sentence; **Check now** asks a probe round of its ways in; Mark an address), then
  tabs **Overview | Addresses | SNIs | Reachability**, and under **More**: Country lists, Checks
  from here, Exit. Overview: four tiles (ways in reachable, blocked here, networks checked, keys
  set to it), the country's 24-hour bars, **What fails here** (each blocked way in opens into why;
  a node with no working way in left; what is switched off; outside checks that fall short) and
  one line per other tab. Addresses: every address from here, ways in first and worst first, one
  pill each, opening into why and the evidence; then the provider locations set for it. Models:
  `edges/countries/countryWords.ts`, `countriesWords.ts`.
- **Reachability** (`edges/probes/ReachabilityPage.svelte`, the old Probes page): the checks from
  outside. **Sources** as master and detail (`?source=`); the **matrix** of every address FCP
  watches (ways in, nodes' own addresses, base domains, custom targets; grouped, worst first)
  against the checked countries, grouped as on Countries, with the **App check** (FCP's own connect check) last; tick rows
  and **Probe now**; a row's address opens its **Run history** (`?target=`: its bars per country,
  then its rounds, each naming the countries it was compared with), then **Results over time**
  (`?range=`; chip filters Failed by country / Reached and failed, tiles counted in networks, the
  failed share only when some network answered), Custom targets and Recent activity. Words:
  `edges/probes/reachWords.ts`. The country page's Reachability tab is the same matrix with one
  column, plus each row's 24-hour bars from there.

**Bars by country** (`GET /api/v1/admin/edges/probes/history`, `checkHistory.byCountry`, pure
fold `countryHistory` in `convex/lib/checkHistory.ts`): one indexed read of the series written in
the last day (`by_updated`, at most 2,500; `truncated` says when the cap was hit). Probe series
are summed per country (a card's bars) and per address and country across ports (a matrix row's
bars); app check series stand per address. Anything with no result in the window is left out, so
a page hides that line. The matrix rows carry `address` (an edge's name or IP, a node's own
address, a host) and `node`, so no page shows a raw id.

**Nodes** (`servers/ServersHome.svelte`, rows from `servers/lib/nodesTable.ts`, the page's
other words in `servers/lib/nodesPageWords.ts`) is ONE table across every backend: one row per
node, one per enrolled node whose panel row is gone while it retires, and one per origin that is
not a backend node row (**Added by hand**: a manual address or a whole server; also a backend node
no panel lists any more).

The header shows the number listed and, on wider screens, online nodes and people
connected (`fleetLine`). **Add a node** opens the
choice of starting points when a backend can accept a node. Otherwise the page offers the next
available step, such as **Set up backend**. **More** includes **Add a backend** when it is
not already on the page, **Front a node** (`?front=1[&backend=&node=]` and `?run=<id>` for
progress), **Add an origin by hand** (`?add=origin`) and **Read the backends now**. When
regular reading or changes are off, the page links to the corresponding settings. If a
backend query fails, retry it above the list while continuing to work with the available rows.

**All** and **Action needed** show counts for the current backend, layer and search.
**Filters** selects a backend (`?backend=`) and the other views (`?show=` for Fronted, Direct,
Retiring or Added by hand). Manual origins remain visible with a backend selected. Press
`/` to search by node name, machine name, origin slug or label and Escape to clear.
After opening a row, **Back to results**, the Nodes section link and browser Back return
to the original filters, sort, selected row and scroll position. The search stays in memory
for that history entry. Direct links and reloads have a plain **Nodes** link.
**View** can hide Checks, Online, Load, Modes or Ways in (kept in this browser only) or
reveal **Technical details** (`?columns=technical`).

The backend count expands **Backends** below the table and focuses its heading. Each row shows the backend's name,
type, node count, last read and number of nodes needing action when available. **Details**
opens the backend sheet (`BackendSheet.svelte`) with links to connection settings and affected
nodes, an option to filter the table, backend issues and any port changes. Expand **Setup
and activity** for setup, encrypted twins, mode groups and recent changes.

The default order puts the most urgent rows first, followed by work in progress, rows with
no alerts and healthy nodes. Within each group, rows needing action come first and retiring
nodes come last. The **Node**, **Status** and **Online** headers sort by name, urgency and
people connected respectively (`?sort=name|online`). As the table narrows it drops Checks,
Modes, Load and Ways in, in that order. When only a stacked list fits, the sort menu beside
the quick filters offers the same three orders.

Each row identifies the node, country, machine name and, when needed, its backend. **Status**
shows the most urgent issue from the node, its activation stage or the associated addresses.
Common problems include a suggested fix. The table also shows 24 hours of checks, people
online, load, modes and how members connect. Unknown figures stay blank. Select a node to open
its page or a manual origin to open `/admin/servers/origins/<slug>`. A live or stopped fronting
run offers **Show progress**. Eligible nodes offer **Adopt**.

Technical details show a labelled group below each node with its origin information (origin slug and kind, layers, pool, provider
check, qualification, delivery, detector, and a row menu with Technical details, Provision an edge
and Probe now) and its filters (Members dark, Quarantined, Nothing published and `?layer=` l4 / l7).
A pause still shows the warning and the confirmation to resume work. **View** links to the
fleet Overview and Countries → Reachability for summaries and charts.
`/admin/servers/origins` (and the older `/admin/edges/advanced/origins`) redirect here with the
technical details on (`?filter=` becomes `?show=`, `?new=1` becomes `?add=origin`), and
`/admin/edges` lands on the fronted nodes.

With no backend, Nodes is one empty state whose button opens Add a backend; with backends but no
node, one that adds a node (or sets a backend up first).

**Add a backend** (`servers/components/AddBackendDialog.svelte`, `?add=backend`) is a step dialog
(`servers/ui/StepDialog.svelte`) in three steps (`servers/lib/addBackendWords.ts`):

1. **Connect**: the backend type (Remnawave panel or Outline), a name, the address and
   its token (a Remnawave panel) or the Manager API URL (Outline). The slug (from the name until it
   is typed), the place members see and its code, the map position, priority, the key cap, tiers,
   Prometheus (Outline) and "Give out new keys from it" sit under **Advanced**, which says how many
   of them differ from a new backend's. The form's logic is the editor's under Settings, Backends
   (`servers/lib/backendForm.ts`: test body, payload, slug, what changed).
2. **Check**: FCP reaches it (`POST backend-servers/test-connection`; a Remnawave panel reports no
   key count, so none is shown). Review the connection and access, then **Add backend** saves it (`POST backend-servers`) and reads its
   nodes once (`POST {slug}/refresh`; a failed read leaves the backend saved).
3. **Set up modes** (a Remnawave panel only): the setup form (`servers/components/SetupForm.svelte`,
   the same form the setup sheet holds). Expand a mode to edit its group and shape. Choose
   **Review setup** to see the proposed changes before submitting. Adoption and changes to
   an established setup have separate confirmations.
   **Skip for now** leaves it to its card's Set up. Once set up, the step lists the profile and its
   modes and **Done** closes the dialog.

Closing never undoes anything: a backend once added stays, and a setup run keeps going. Settings ->
Backends opens this same dialog for Add a backend; its Edit is the editor with every field on one
form.

**Add a backend record** (with changes allowed and the backend set up) writes one node row
for a machine the operator already configured. Review its name, address, port, country, profile
and transports before confirming. The placement check shows the mode groups that list each
chosen transport, and what `placements/validate` says about every mode's pool (an empty pool, a
mode group this backend does not have, a mode group with no transport). The create is the
ledger's node create (`POST {slug}/nodes`, sent once).

Copy on these pages says one thing per line: a status, note or hint of more than one sentence
shows its first sentence and a small **More** (`edges/components/MoreText.svelte`, `splitLead`),
and an issue is an `IssueRow` whose why and what-to-do sit behind its chevron. On the node page the
held, paused and refused replacement cards are such rows, and Spread members is one too.

`/admin/servers/nodes/{uuid}` is the node's ONE page (`servers/NodePage.svelte`), on a shell it
shares with an origin added by hand (`servers/node/NodeShell.svelte`):

- **Header**. The badge reports the backend connection. A separate message explains member
  availability and links to the next step. A planned restart, maintenance, approval and retirement
  take priority over transport advice. **Check now** requests country checks on a fronted node and
  refreshes the backend. **More** keeps the existing node controls.
- **Tabs**. Overview, Addresses (`?tab=ways`, the old Ways in), Transports, Checks, Activity and Advanced use the same links
  under **Other sections** when space is limited. A missing `tab` opens Overview.
  On Overview a warning banner is never shown above the Action needed card that already lists it.
  Activity leads with this node's own events; the backend's changes (every node on it) and its
  audit link fold below under "Changes on the backend"
- **Overview** (`servers/node/OverviewTab.svelte`). Pending approvals, maintenance, retirement,
  active runs, replacements and other required work precede the address inventory. Published,
  spare and retiring counts describe inventory. The header reports whether subscriptions can
  deliver new configurations. Traffic, modes, recent events and a link to Checks follow.
  Machine and exit details are under Advanced, Identity.
- **Addresses** (`servers/node/WaysTab.svelte`) leads with what members can receive.
  `servers/lib/waysDelivery.ts` uses the delivery result from attention separately from the
  published count and the node's health. When the pool is empty, the server's publish offer
  identifies an eligible spare. Otherwise the tab offers a test or a cost review. If rendering
  is also off, the second step links to the rendering switch. A missing delivery result leaves
  delivery unknown. Administrators distribute settings themselves on manual nodes.
  **Published addresses** opens one address inline (`?address=`). Spare and retiring addresses
  expand separately. Each address keeps its test results, country checks and **All details**
  sheet (`?edge=`). **Address actions** holds replacement, retirement and removal. **Address
  settings** contains automatic replacement, locations and trusted addresses.
  **Routes by country** (`?seen=`) shows the direct path when applicable and published addresses,
  or spares when none are published. The tab count follows that diagram (`waysInCount`).
  **Add a location** (the guided flow, docs/edges.md "Adding a location, guided"), **Add a spare
  address**, import and go-live reviews use `?tab=ways&wayAction=location` (with `wayAccount`,
  `wayLocation`), `add`, `import` and `live` respectively. `?test=<edgeId>` opens a test. Current and failed runs link to progress
  under Overview. A direct node without a usable transport leads to Transports before "Front this
  node" (`?front=1`) in the card head. Front a node (docs/edges.md "Admin section": Node, Where,
  Review, Run) opens on this page with the node picked; a run it starts stays in the dialog as its
  Run step (`?front=1&run=<id>`), and closing the dialog leaves `?run=` so the Overview tab shows
  the same progress inline. Under 640 px the diagram is a list of the same ways in.
- **Transports** (`servers/node/TransportCards.svelte`, the rows from `lib/transportRows.ts`):
  each card shows the member impact, its port, status and 24 hours of checks. Addresses
  and server names expand separately. FCP's address templates cannot be edited by hand.
  **Change port** previews all affected nodes, firewall confirmations and address changes.
  Adding a transport changes the profile and requires a separate assignment before a node
  serves it. A transport without a group links directly to the selected backend's mode groups
  (`review=groups`). Removing that parameter returns to the same node and section. The same
  management switches and backend permissions apply. Profile previews list the restarting nodes
  before submission. Submitted, applying, verified, failed and unknown results are distinct.
  **Recheck** observes the same operation. Without an operation ID it refreshes the backend and
  lists recent changes without inferring success. A stale edit requires a new preview.
  Waiting port changes come first. Stop actions stay in the menu on the twin or
  extra mode, with the option to turn on another mode below the cards.
- **Checks** (`servers/node/ChecksTab.svelte`, `checkMatrix` in `waysWords.ts`): one matrix, a row
  per transport, worst first; a column for FCP's app check and one per country the node is
  checked from. Narrow panels and larger country sets use a list per transport. Each
  cell shows the newest verdict over its 24 h bars (an hour a bar, from "Node numbers"). The worst row
  opens by itself when it has a problem: the app check's bars, each country that is not
  reachable with the networks that failed, **What to do** with one button (open the blocked
  address under Addresses, Front this node, or Transports) and each address's bars (`checks.addresses`).
  The backend reading and direct app check show their own ages. The history shows an estimated
  age from the most recent nonempty half-hour bucket. Each transport becomes a block of results
  when the available content width falls below 760 px.
- **Activity** (`servers/node/ActivityTab.svelte`): the origin's timeline by day (Today,
  Yesterday, a weekday, a date) with filter chips (All, Problems, Addresses, Changes by people,
  Node role: `activityKinds`) and "Show older". A row opens its details
  (`edges/simple/ActivityEventSheet.svelte`). Backend nodes also link to the backend-scoped
  audit log with a return to the node's Activity tab.
- **Advanced** (`servers/node/AdvancedTab.svelte`, `?part=`): a menu grouped by identity,
  configuration and recovery. It includes Identity (ids, machine, exit and fronting details), Backend addresses (every Host
  of its transports, each with Edit unless FCP keeps it), Profile and groups (the origin's transport cards
  and Hosts plan, then each transport's raw fields), Replacements, What apps receive (delivery
  and the connection plan), Overrides (pool and detector), Logging and egress, and Pause or
  remove (`NodeActions` as a list, and Stop fronting). On a phone the current section opens
  the menu. Without a backend node, Ports and Hosts plan replaces Profile and groups and old
  links to backend-only sections explain where to look. The old origin page's parts are drawn by
  `edges/relay/TechnicalDetails.svelte` one `part` at a time.

An address's drawer (`?edge=<id>`) and a replacement's (`?rotation=<id>`) open on any tab
(`edges/relay/OriginDrawers.svelte`). A tab change names its tab in the address (Overview too),
so a drawer left open is never read as an old address.

**Old addresses** land on their tab before anything draws (`legacyRoutes.ts` applies
`nodeSearch`): `?section=summary` Overview, `addresses` Addresses, `transports|snis|modes`
Transports, `activity` Activity, `details` Advanced; the origin details tabs `edges` Addresses,
`listeners` Advanced › Transports raw, `rotations` Advanced › Replacements, `probes` Checks; a
bare `?edge=`, `?test=` or `?front=1` Addresses (a tab change drops the Addresses tab's `?address=` and `?seen=`), `?rotation=` Replacements, `?listener=`
Transports raw. Links built from old code (`edgesPaths.relay(slug, { tab })`, the alert links in
`convex/lib/alertMessages.ts`) keep working through these rules.

An origin added by hand (a manual address or a whole server) gets the same shell at
`/admin/servers/origins/<slug>` without Transports (`ORIGIN_TABS`); that address redirects to the
node page for a backend node. Its Addresses is the same tab without the node's own address; its
Checks matrix comes from its addresses' newest country checks (`addressMatrix`): FCP keeps no
history for it, so there are no bars and no app check column. The old origin details address
(`/admin/servers/origins/<slug>/details`, and before it `/admin/edges/relays/<slug>`) redirects
to the node page: `?tab=overview` lands on Overview, any other tab where it lives now, no tab on
Advanced (`detailsSearch`). Where the node lives depends on the origin's backend and node uuid
(or, for an origin made before uuids were recorded, its node name in the backend's tree), so this
redirect is done at runtime by the page component (`edges/RelayPage.svelte`), not by the pure
legacy table; a backend node whose page cannot be found keeps every part there. **Front again**
(an enrolled node live behind edges) starts a re-protect run ("A fronted node's activation") and
shows its progress on Overview.

On a transport: add, change or remove an address; edit a REALITY transport's names and target as
write -> preview -> apply, typed when more than one node restarts; **Change port** (write ->
preview -> stage: the nodes and who confirms each, then "Port changes" lists what waits on whom)
and, under the profile, **Add a transport** from a template. The Nodes tab lists mode groups
(add, rename, change transports, remove) and Recent changes ("Look again" on an open one,
"Settle by hand" on an unknown outcome, asking for each recovery condition by name).

The page hides what the server would refuse anyway; the server is what decides. All wording is
in `src/client/routes/admin/servers/lib/words.ts`, and tests pin the sentences and that every
`servers.*` refusal the server can answer has its own.

## Adding an observed backend

1. Implement `observePanel(config, digestKey)` on the provider and return `PanelObservation`
   (`convex/lib/backends/types.ts`). Reduce anything secret-bearing **inside** the provider.
2. Set `panelObservation: true` for the type in `capabilities.ts` (the consistency test pins the
   flag to the method).
3. Add a redaction test in the style of `remnawave.observe.test.ts`, and a live step to the
   backend's integration test.
