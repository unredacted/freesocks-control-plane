/**
 * Remnawave node-load placement (pure fns). At issuance FCP homes a new key to
 * the LEAST-LOADED node of the chosen mode's placement pool, using the per-
 * placement node-load snapshot the healthcheck cron caches in `remnawaveNodeStats`.
 *
 * "Placement" is the opaque handle the generic layer carries (a Remnawave
 * internal-mode group UUID); a placement maps to one or more nodes, and its load is
 * the aggregate `usersOnline` (+ optional realtime bandwidth) of those nodes.
 * This module is Remnawave-local by design — the generic backend layer never
 * sees a mode group or a node; it reaches this code only through the placement-
 * resolver registry in lib/placement.ts.
 *
 * The per-mode mode group pool lives in the `modePlacements` table, one row per
 * (modeSlug, 'remnawave'), config = {"squadUuids":[...]}.
 */
import type { DatabaseReader } from '../_generated/server';
import { keyCountsOf } from './serverLoad';
import { serverAllowsTier } from './locationAccess';
import {
  BUNDLE_DELIVERY_READY,
  DEFAULT_CONNECTION_MODE,
  MIN_BUNDLE_MEMBERS,
  effectiveDefaultId,
  resolveModeCatalog,
  type ConnectionMode,
} from './connectionModes';

/** Fail-safe parse of a stored mode group pool: a JSON array of non-empty strings,
 *  de-duplicated in declaration order; anything else resolves to []. */
export function sanitizePool(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const entry of raw) {
    if (typeof entry === 'string' && entry.trim() && !out.includes(entry)) out.push(entry);
  }
  return out;
}

/** Fail-safe parse of a modePlacements row's config JSON → the mode group pool. */
export function poolFromConfig(configJson: string | null | undefined): string[] {
  if (!configJson) return [];
  try {
    const parsed: unknown = JSON.parse(configJson);
    if (!parsed || typeof parsed !== 'object') return [];
    return sanitizePool((parsed as { squadUuids?: unknown }).squadUuids);
  } catch {
    return [];
  }
}

/** The stored pool for ONE slug: its modePlacements row (missing row = unbound). */
async function readStoredPool(db: DatabaseReader, slug: string): Promise<string[]> {
  const row = await db
    .query('modePlacements')
    .withIndex('by_mode_backend', (q) => q.eq('modeSlug', slug).eq('backend', 'remnawave'))
    .unique();
  return row ? poolFromConfig(row.config) : [];
}

/** The panel was read and gives a key in this group no connection entry (Host) at all. */
const hasNoHosts = (row: { hostCount?: number } | null): boolean => row?.hostCount === 0;

const statsRowOf = (db: DatabaseReader, placement: string) =>
  db
    .query('remnawaveNodeStats')
    .withIndex('by_placement', (q) => q.eq('placement', placement))
    .unique();

/**
 * Whether a bound pool can serve a member: one of its mode groups has a node
 * and gives its keys at least one Host (a group of live nodes with no Host
 * hands out a key that names no server).
 * The signal is the panel's own count of the nodes wired to each group (the
 * healthcheck cron's `remnawaveNodeStats.nodeCount`: live nodes and nodes still
 * being brought up alike). A group never observed is UNKNOWN, not empty (bring-
 * up, a group made since the last read, or one whose membership has never
 * been read successfully): it counts as able to serve, so a fresh deploy is
 * never locked out. The same holds for a Host count never read. Only a pool
 * whose every group was seen with zero nodes or zero Hosts is dead.
 */
async function poolHasNode(db: DatabaseReader, pool: readonly string[]): Promise<boolean> {
  for (const placement of pool) {
    const row = await statsRowOf(db, placement);
    if (hasNoHosts(row)) continue;
    if (!row || row.nodeCountUnknown || row.nodeCount > 0) return true;
  }
  return false;
}

/**
 * Whether every group of a pool was read with no Host, in a read no older than
 * `since`. A node that went live after the read may have brought the first
 * Host with it, so the read proves nothing about it.
 */
async function poolHasNoHosts(
  db: DatabaseReader,
  pool: readonly string[],
  since: number,
): Promise<boolean> {
  for (const placement of pool) {
    const row = await statsRowOf(db, placement);
    if (!hasNoHosts(row) || (row?.hostCountReadAt ?? 0) < since) return false;
  }
  return pool.length > 0;
}

/** Modes an FCP-enrolled node serves LIVE, with when the latest of them went
 *  live: the panel's group count may lag a go-live by one healthcheck, the
 *  node's own delivery disposition does not. */
async function liveNodeModes(db: DatabaseReader): Promise<Map<string, number>> {
  const ready = await db
    .query('panelNodeIntents')
    .withIndex('by_state', (q) => q.eq('state', 'ready'))
    .collect();
  const live = new Map<string, number>();
  for (const i of ready)
    if (i.delivery.disposition === 'live')
      live.set(i.mode, Math.max(live.get(i.mode) ?? 0, i.delivery.lastLiveAt ?? 0));
  return live;
}

/** How many nodes serve a mode, as far as FCP has read (`servedNodeCounts`). */
export interface ServedNodes {
  /** Nodes seen in the mode's pool, or live enrolled nodes serving it, whichever is more. */
  nodes: number;
  /** A group of its pool was never read: there may be more than `nodes`. */
  unknown: boolean;
}

/**
 * Pure: the nodes each mode is served by, from its pool's groups (the panel's
 * own node count per group, `remnawaveNodeStats`) and the live enrolled nodes
 * serving it. A group never read counts as `unknown`, never as nodes: unlike
 * availability (`poolHasNode`, which lets an unread group serve so a fresh
 * deploy is never locked out), a count shown to the operator or a default
 * picked from it must rest on a read.
 */
export function countServedNodes(
  pools: ReadonlyArray<{ modeSlug: string; pool: readonly string[] }>,
  stats: ReadonlyMap<string, { nodeCount: number; nodeCountUnknown?: boolean }>,
  liveByMode: ReadonlyMap<string, number>,
): Map<string, ServedNodes> {
  const out = new Map<string, ServedNodes>();
  for (const { modeSlug, pool } of pools) {
    let nodes = 0;
    let unknown = false;
    for (const group of pool) {
      const s = stats.get(group);
      if (!s || s.nodeCountUnknown) unknown = true;
      else nodes += s.nodeCount;
    }
    const prev = out.get(modeSlug);
    out.set(modeSlug, {
      nodes: (prev?.nodes ?? 0) + nodes,
      unknown: (prev?.unknown ?? false) || unknown,
    });
  }
  for (const [modeSlug, live] of liveByMode) {
    const prev = out.get(modeSlug) ?? { nodes: 0, unknown: false };
    out.set(modeSlug, { ...prev, nodes: Math.max(prev.nodes, live) });
  }
  return out;
}

/** The nodes each mode is served by on Remnawave (`countServedNodes` over stored rows). */
export async function servedNodeCounts(db: DatabaseReader): Promise<Map<string, ServedNodes>> {
  const rows = await db
    .query('modePlacements')
    .withIndex('by_backend', (q) => q.eq('backend', 'remnawave'))
    .collect();
  const pools = rows.map((r) => ({ modeSlug: r.modeSlug, pool: poolFromConfig(r.config) }));
  const stats = new Map<string, { nodeCount: number; nodeCountUnknown?: boolean }>();
  for (const group of new Set(pools.flatMap((p) => p.pool))) {
    const row = await db
      .query('remnawaveNodeStats')
      .withIndex('by_placement', (q) => q.eq('placement', group))
      .unique();
    if (row) stats.set(group, row);
  }
  const live = new Map<string, number>();
  for (const i of await db
    .query('panelNodeIntents')
    .withIndex('by_state', (q) => q.eq('state', 'ready'))
    .collect())
    if (i.delivery.disposition === 'live') live.set(i.mode, (live.get(i.mode) ?? 0) + 1);
  return countServedNodes(pools, stats, live);
}

/**
 * The mode slugs a member can actually be served on, on Remnawave: a bound pool
 * AND a node with a Host in it (`poolHasNode`), or a live enrolled node serving
 * the mode (unless a read since it went live found no Host in the whole pool).
 * A subset of `resolveBoundModeIds`; feeds per-backend availability, so an
 * enabled, bound mode whose pool has no node or no Host is never offered or
 * suggested (it would hand every new member a key with no server).
 */
export async function resolveServedModeIds(db: DatabaseReader): Promise<Set<string>> {
  const served = new Set<string>();
  const rows = await db
    .query('modePlacements')
    .withIndex('by_backend', (q) => q.eq('backend', 'remnawave'))
    .collect();
  let live: Map<string, number> | null = null;
  for (const r of rows) {
    const pool = poolFromConfig(r.config);
    if (pool.length === 0) continue;
    live ??= await liveNodeModes(db);
    const liveAt = live.get(r.modeSlug);
    if (
      (liveAt !== undefined && !(await poolHasNoHosts(db, pool, liveAt))) ||
      (await poolHasNode(db, pool))
    )
      served.add(r.modeSlug);
  }
  return served;
}

/** The mode whose POOL a key with no explicit choice issues into: the
 *  configured default while it can be served here, else the next servable mode
 *  (`effectiveDefaultId`). A bundle has no pool, so it is never this slug: a
 *  bundle default is issued by connectionModes.resolveIssueTarget, and the
 *  re-issue gate judges it by its members (`remnawaveUsable`). */
async function resolveIssueDefaultSlug(db: DatabaseReader): Promise<string> {
  const { modes } = await resolveModeCatalog(db);
  const served = await resolveServedModeIds(db);
  return (
    effectiveDefaultId(
      modes,
      (m) => m.enabled && m.backends.includes('remnawave') && served.has(m.id),
    ) ?? DEFAULT_CONNECTION_MODE
  );
}

/** The mode group pool a mode issues into. When the member has made no explicit
 *  choice (id null/unknown), resolves the DEFAULT mode's pool — a new member
 *  follows the default, and never a default whose pool has no node while
 *  another mode's has one (`resolveIssueDefaultSlug`). Returns [] when the
 *  resolved mode has no pool bound; callers that must never issue a mode
 *  group-less key use `resolvePlacementPool` (which then falls back across
 *  modes). `resolveBoundModeIds` intentionally reads raw per-slug pools so the
 *  public availability stays truthful. */
export async function resolveModeSquadPool(
  db: DatabaseReader,
  modeId: string | null | undefined,
): Promise<string[]> {
  const { modes } = await resolveModeCatalog(db);
  const known = new Set(modes.map((m) => m.id));
  const slug = modeId && known.has(modeId) ? modeId : await resolveIssueDefaultSlug(db);
  return readStoredPool(db, slug);
}

/**
 * The pool a key is ACTUALLY issued into — the anti-mode group-less invariant.
 * Falls back so a bound-somewhere deploy never mints a key with no transports:
 *   the mode's own pool → the DEFAULT mode's pool → ANY bound pool (catalog
 *   order) → [].
 * Only returns [] when NO mode has a pool bound anywhere (a fresh/misconfigured
 * deploy — the caller issues mode group-less + audits). All three issuance sites and
 * the tier-push preserve path resolve through this; `resolveModeSquadPool` and
 * `resolveBoundModeIds` stay raw so per-mode availability is reported honestly.
 */
export async function resolvePlacementPool(
  db: DatabaseReader,
  modeId: string | null | undefined,
): Promise<string[]> {
  const own = await resolveModeSquadPool(db, modeId);
  if (own.length) return own;
  const viaDefault = await resolveModeSquadPool(db, null);
  if (viaDefault.length) return viaDefault;
  // Last resort: any bound pool, one with a node first — but never one
  // belonging to an admin-DISABLED mode. An operator who turns a mode off must
  // not have keys land on its nodes by way of the fallback ladder.
  const { modes } = await resolveModeCatalog(db);
  const served = await resolveServedModeIds(db);
  let anyBound: string[] = [];
  for (const m of modes) {
    if (!m.enabled) continue;
    const pool = await readStoredPool(db, m.id);
    if (pool.length && served.has(m.id)) return pool;
    if (pool.length && anyBound.length === 0) anyBound = pool;
  }
  return anyBound;
}

/** Per-mode bound-mode group COUNTS (non-secret — pool sizes only, never the UUIDs).
 *  Feeds the admin placement editor's "N mode groups bound" feedback so a typo'd or
 *  half-pasted pool is visible immediately, not as a silently dead node. Raw
 *  per-mode reads (no cross-mode fallback), like `resolveBoundModeIds`. */
export async function resolveBoundModeCounts(db: DatabaseReader): Promise<Record<string, number>> {
  const { modes } = await resolveModeCatalog(db);
  const counts: Record<string, number> = {};
  // A bundle has no pool of its own (lib/connectionModes.ts).
  for (const m of modes) {
    if (m.bundleModeSlugs.length > 0) continue;
    counts[m.id] = (await readStoredPool(db, m.id)).length;
  }
  return counts;
}

/** The set of mode slugs with ≥1 mode group bound on Remnawave — feeds per-backend
 *  availability. One index scan over `modePlacements`. */
export async function resolveBoundModeIds(db: DatabaseReader): Promise<Set<string>> {
  const bound = new Set<string>();
  const rows = await db
    .query('modePlacements')
    .withIndex('by_backend', (q) => q.eq('backend', 'remnawave'))
    .collect();
  for (const r of rows) {
    if (poolFromConfig(r.config).length > 0) bound.add(r.modeSlug);
  }
  return bound;
}

/**
 * Re-issue gate for the member's EFFECTIVE mode (regenerate / switch-backend).
 * The cross-mode placement fallback keeps a key from going mode group-less, but
 * applied blindly it silently DOWNGRADES a member whose stored mode's pool was
 * unbound by an admin (e.g. a 'privacy-reality' key re-issued into the
 * CDN-fronted 'freedom-ws' pool while the UI still says Privacy Mode). `blocked`
 * is true exactly when the effective mode is unusable AND some other mode is
 * usable — the caller then refuses with an actionable error. When NO mode is
 * usable anywhere (bring-up), blocked is false and issuance proceeds mode group-less
 * + audited. "Unusable" covers admin-DISABLED and unbound as well as a pool
 * with no node in it.
 */
export async function remnawaveEffectiveGate(
  db: DatabaseReader,
  modeId: string | null,
): Promise<{ blocked: boolean }> {
  const { modes } = await resolveModeCatalog(db);
  // Usable = enabled AND bound with a node in the pool: a pool that lost its
  // last node is as unusable as an unbound one. A bundle by its members.
  const usable = remnawaveUsable(modes, await resolveServedModeIds(db));

  const effective =
    modeId ?? effectiveDefaultId(modes, (m) => usable(m.id)) ?? DEFAULT_CONNECTION_MODE;
  if (usable(effective)) return { blocked: false };
  // Some OTHER mode is usable → refuse rather than downgrade.
  const alternativeExists = modes.some((m) => m.id !== effective && usable(m.id));
  return { blocked: alternativeExists };
}

/**
 * Which modes a key can issue into on Remnawave (pure). A plain mode: enabled
 * and served (`resolveServedModeIds`). A bundle has no pool, so no
 * `modePlacements` row and never a served slug of its own: it is usable when
 * it is enabled and at least MIN_BUNDLE_MEMBERS of its member modes are (the
 * availability rule, lib/placement.ts `bundleBackends`), and never while
 * BUNDLE_DELIVERY_READY is off.
 */
export function remnawaveUsable(
  modes: readonly Pick<ConnectionMode, 'id' | 'enabled' | 'backends' | 'bundleModeSlugs'>[],
  served: ReadonlySet<string>,
  ready: boolean = BUNDLE_DELIVERY_READY,
): (id: string) => boolean {
  const byId = new Map(modes.map((m) => [m.id, m]));
  const single = (id: string) => {
    const m = byId.get(id);
    return (
      !!m &&
      m.bundleModeSlugs.length === 0 &&
      m.enabled &&
      m.backends.includes('remnawave') &&
      served.has(id)
    );
  };
  return (id) => {
    const m = byId.get(id);
    if (!m) return false;
    if (m.bundleModeSlugs.length === 0) return single(id);
    return (
      ready &&
      m.enabled &&
      m.backends.includes('remnawave') &&
      m.bundleModeSlugs.filter(single).length >= MIN_BUNDLE_MEMBERS
    );
  };
}

// Same UUID shape the admin placement editor enforces client-side
// (AdminRemnawave.svelte UUID_RE) — the server-side guard covers headless
// callers (the Ansible role) that have no UI validation.
const SQUAD_UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function requireStringList(raw: unknown, field: string): string[] {
  if (!Array.isArray(raw) || raw.some((s) => typeof s !== 'string' || !s.trim())) {
    throw new Error(`${field} must be an array of non-empty strings`);
  }
  return (raw as string[]).map((s) => s.trim());
}

function requireUuidList(raw: unknown, field: string): string[] {
  const list = requireStringList(raw, field);
  const bad = list.filter((s) => !SQUAD_UUID_RE.test(s));
  if (bad.length) throw new Error(`not a mode group UUID: ${bad.join(', ')}`);
  return list;
}

/**
 * One mode's placement-config patch → the JSON string to store. Three
 * composable ops (applied replace → add → remove), in the admin API's words:
 *   - `groupUuids`       full replace; `[]` clears the pool
 *   - `addGroupUuids`    union into the stored pool (deduped)
 *   - `removeGroupUuids` drop from the stored pool
 * The pre-rename names (`squadUuids`, `addSquadUuids`, `removeSquadUuids`) are
 * still accepted: node roles older than contract v2 send them headlessly. One
 * entry may not mix the two vocabularies (ambiguous, refused). The stored JSON
 * keeps its `squadUuids` key.
 * add/remove exist so a headless node deploy can append/detach ITSELF without
 * knowing the rest of the pool (the UUIDs are write-only — there is no GET).
 * Replace/add entries must be mode group UUIDs (server-side guard for UI-less
 * callers); remove accepts any non-empty string so a garbage entry that
 * predates the validation can still be purged. Returns null when the entry
 * carries none of the three ops (nothing to write). Throws on malformed input.
 */
export function applyRemnawaveConfigPatch(
  existingConfigJson: string | null,
  entry: unknown,
): string | null {
  if (!entry || typeof entry !== 'object') return null;
  const e = entry as Record<string, unknown>;
  const current = { replace: 'groupUuids', add: 'addGroupUuids', remove: 'removeGroupUuids' };
  const legacy = { replace: 'squadUuids', add: 'addSquadUuids', remove: 'removeSquadUuids' };
  const has = (names: typeof current) => Object.values(names).some((k) => e[k] !== undefined);
  if (has(current) && has(legacy))
    throw new Error('use groupUuids / addGroupUuids / removeGroupUuids, not both vocabularies');
  const names = has(legacy) ? legacy : current;
  const replace = e[names.replace];
  const add = e[names.add];
  const remove = e[names.remove];
  if (replace === undefined && add === undefined && remove === undefined) return null;
  let pool =
    replace !== undefined
      ? requireUuidList(replace, names.replace)
      : poolFromConfig(existingConfigJson);
  if (add !== undefined) pool = pool.concat(requireUuidList(add, names.add));
  if (remove !== undefined) {
    const drop = new Set(requireStringList(remove, names.remove));
    pool = pool.filter((s) => !drop.has(s));
  }
  return JSON.stringify({ squadUuids: sanitizePool(pool) });
}

/** Public-safe summary of one stored config (never the UUIDs). */
export function summarizeRemnawaveConfig(configJson: string | null): {
  bound: boolean;
  count: number;
} {
  const n = poolFromConfig(configJson).length;
  return { bound: n > 0, count: n };
}

// A node-load snapshot older than this is treated as unknown load (the
// healthcheck cron refreshes every 10 min; 30 min matches the instance pool's
// "fresh" window). Exported because the same bar decides whether a snapshot's
// `nodeCount` is trustworthy enough to promise a member a different server
// (account.switchServer) — one staleness rule, not two.
export const NODE_STATS_STALE_MS = 30 * 60_000;

const DEFAULT_USERS_ONLINE_WEIGHT = 1;
const DEFAULT_BANDWIDTH_WEIGHT = 0; // usersOnline-only until the realtime shape is pinned

/** Scoring weights (admin-tunable via appSettings; JSON-encoded numbers). */
async function placementWeights(
  db: DatabaseReader,
): Promise<{ usersOnline: number; bandwidth: number }> {
  const read = async (key: string, def: number): Promise<number> => {
    const row = await db
      .query('appSettings')
      .withIndex('by_key', (q) => q.eq('key', key))
      .unique();
    const n = row ? Number(JSON.parse(row.value)) : NaN;
    return Number.isFinite(n) ? n : def;
  };
  return {
    usersOnline: await read(
      'remnawave.nodePlacement.usersOnline_weight',
      DEFAULT_USERS_ONLINE_WEIGHT,
    ),
    bandwidth: await read('remnawave.nodePlacement.bandwidth_weight', DEFAULT_BANDWIDTH_WEIGHT),
  };
}

/**
 * The backend each of `placements` lives on, as far as FCP can tell: its
 * `remnawaveNodeStats` row (the healthcheck cron's, active instances only), else
 * the `panelSquads` row of the panel FCP observed it on (every instance FCP
 * reads, active or not). A group UUID exists on exactly one panel, so either
 * source is authoritative. Absent from the map = unknown (bring-up, a group
 * made since the last read): never proof of being foreign.
 */
export async function placementPanels(
  db: DatabaseReader,
  placements: readonly string[],
): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  const unknown: string[] = [];
  for (const placement of placements) {
    const row = await db
      .query('remnawaveNodeStats')
      .withIndex('by_placement', (q) => q.eq('placement', placement))
      .unique();
    if (row) out.set(placement, row.backendServerId as string);
    else unknown.push(placement);
  }
  if (unknown.length === 0) return out;
  // Operator-scale: one row per panel instance, one read per (panel, group).
  const panels = await db
    .query('backendServers')
    .withIndex('by_backend_active', (q) => q.eq('backend', 'remnawave'))
    .collect();
  for (const placement of unknown) {
    for (const panel of panels) {
      const seen = await db
        .query('panelSquads')
        .withIndex('by_server_uuid', (q) =>
          q.eq('backendServerId', panel._id).eq('squadUuid', placement),
        )
        .first();
      if (seen) {
        out.set(placement, panel._id as string);
        break;
      }
    }
  }
  return out;
}

/**
 * The groups of `pool` a fresh healthcheck read saw with no node at all, or
 * with no Host for a key to carry: the panel listed them, found none, and that
 * read (`nodeCountReadAt` / `hostCountReadAt`, not `lastStatsAt`, which a
 * failed read also moves) is under `NODE_STATS_STALE_MS` old. A key placed
 * there connects nowhere (a location set up to offer a mode no node of it
 * serves yet). Everything else
 * is NOT known empty: no row (bring-up, an instance not yet health-checked),
 * an unread membership, a row from before the read time was recorded, or a
 * stale zero (a node may have joined since).
 */
export async function knownEmptyGroups(
  db: DatabaseReader,
  pool: readonly string[],
  now: number = Date.now(),
): Promise<Set<string>> {
  const out = new Set<string>();
  for (const placement of pool) {
    const row = await statsRowOf(db, placement);
    if (!row) continue;
    const fresh = (at: number | undefined) => at != null && now - at < NODE_STATS_STALE_MS;
    const noNode = !row.nodeCountUnknown && row.nodeCount === 0 && fresh(row.nodeCountReadAt);
    if (noNode || (hasNoHosts(row) && fresh(row.hostCountReadAt))) out.add(placement);
  }
  return out;
}

/**
 * Whether a key's every group is known to serve nothing (`knownEmptyGroups`):
 * its subscription names no server, so no app can connect with it. One group
 * that serves, or was not read lately, is enough to say no.
 */
export async function keyHasNoServers(
  db: DatabaseReader,
  groups: readonly string[],
  now: number,
): Promise<boolean> {
  return groups.length > 0 && (await knownEmptyGroups(db, groups, now)).size === groups.length;
}

/**
 * The (placement, server) pair a NEW Remnawave key issues into — the multi-backend
 * generalization of `pickByNodeLoad`. A mode's mode group pool may span several
 * backends (one backend per location); the mode group UUID sent at issuance MUST exist on
 * the backend the user is created on, so the two are resolved TOGETHER: each pool
 * mode group is attributed to its backend via its `remnawaveNodeStats` row (stamped by
 * the healthcheck cron), the pool is narrowed to mode groups on eligible backends, and
 * the least-loaded survivor wins. `serverId` pins issuance to that backend.
 *
 * Eligibility filters, all FAIL-SOFT except `onlyServerId`:
 *  - `location`: keep backends whose `location` code matches (the member's picked
 *    location). No active backend matches / none of its mode groups are in the pool /
 *    every one of them is known empty (`knownEmptyGroups`) → the filter is dropped
 *    (issue anywhere) rather than blocking issuance; "Switch location" then
 *    refuses, since the pick is not at the location asked for.
 *  - `exitLocations` (only without `location`): the exit locations of a member's
 *    own country choice on Automatic (lib/countryExits.ts), tried in order the
 *    same way; the first code with an eligible backend and a pool mode group
 *    there wins, and none of them leaves today's choice over every backend.
 *  - capacity/health: at-capacity backends (maxKeys) are dropped the same way
 *    `pickCandidatesForIssue` drops them; if that empties the pool the filter
 *    is dropped (a degraded pool still issues — same posture as pickByNodeLoad).
 *  - `onlyServerId` (the in-place mode-switch path): HARD — the key already
 *    lives on that backend, so a placement on another backend is unusable. Returns
 *    `{placement:null}` when the target mode has no mode group there, or only
 *    known-empty ones; the caller falls back to a re-issue (which may move
 *    backends). With `includeInactive` (FCP's own checks) a known-empty group
 *    stays eligible: a check may run while a node is still joining it.
 *  - `excludePlacement` (the member's "switch server" action): skip the mode group the
 *    key is already on, so the pick must actually MOVE it. Fail-soft: dropped when
 *    it would empty the pool, and the caller compares the result against the
 *    current placement to tell "moved" from "nowhere else to go".
 *
 * A mode group with no stats row yet (bring-up: the cron hasn't observed it) can't be
 * attributed to a backend; when the constrained pool is empty we fall back to the
 * whole pool with `serverId:null`, which reproduces the historical single-backend
 * behavior (issueUser picks the instance independently).
 */
export async function resolvePlacementTarget(
  db: DatabaseReader,
  modeId: string | null | undefined,
  opts: {
    location?: string | null;
    exitLocations?: readonly string[];
    onlyServerId?: string | null;
    excludePlacement?: string | null;
    // Injected PRNG for the anti-herding pick (queries must stay deterministic —
    // callers on the issuance path mint this in the ACTION and thread it down).
    rand?: () => number;
    // With `onlyServerId`: the pinned instance counts even when it is out of
    // the issuance pool (inactive). Only FCP's own check credential (a test
    // link, a qualification, a rehearsal on a node being protected there) asks
    // for this; a member key never lands on an inactive instance.
    includeInactive?: boolean;
    // The member's tier: instances that do not allow it are out (HARD, unlike
    // `location`; lib/locationAccess.ts). Absent = no tier filter (FCP's own
    // checks, tier pushes).
    tierId?: string | null;
  } = {},
): Promise<{
  placement: string | null;
  serverId: string | null;
  unattributedMultiPanel?: boolean;
}> {
  const fullPool = await resolvePlacementPool(db, modeId);
  // Fail-soft exclusion: a one-mode group pool still issues (onto the same mode group), and
  // the caller decides what "didn't move" means.
  const pool =
    opts.excludePlacement && fullPool.some((p) => p !== opts.excludePlacement)
      ? fullPool.filter((p) => p !== opts.excludePlacement)
      : fullPool;
  if (pool.length === 0) return { placement: null, serverId: null };

  // Attribute each pool mode group to its backend (node stats, else the groups
  // FCP has observed on each panel: `placementPanels`).
  const statsByPlacement = new Map<string, { serverId: string }>();
  for (const [placement, serverId] of await placementPanels(db, pool))
    statsByPlacement.set(placement, { serverId });

  const activeServers = await db
    .query('backendServers')
    .withIndex('by_backend_active', (q) => q.eq('backend', 'remnawave').eq('isActive', true))
    .collect();
  // Tier access is HARD: an instance that does not take the member's tier is
  // never a target, not even as a degraded fallback. With none left the key
  // has nowhere to go (the caller answers backend.unavailable).
  const servers = activeServers.filter((s) => serverAllowsTier(s, opts.tierId));
  if (servers.length === 0 && activeServers.length > 0) return { placement: null, serverId: null };

  if (opts.onlyServerId) {
    // HARD pin: the in-place switch can only use mode groups on the key's own backend.
    // Capacity (maxKeys) deliberately does NOT apply — no new key is minted, the
    // existing one just moves mode groups on the same backend. A mode group no
    // backend can be tied to (no stats row, never observed on any panel) can't
    // be proven foreign, so it stays eligible (single-backend deploys and
    // bring-up have no attribution yet); if it does turn out to be another
    // backend's mode group, the PATCH fails and the caller falls back to a
    // re-issue. A group observed on ANOTHER panel is foreign: a mode pooled
    // across two locations whose second panel has no node stats (an inactive
    // instance) must never send that panel's group to this one.
    const ids = new Set(servers.map((s) => s._id as string));
    // FCP's own check may use an instance out of the issuance pool too.
    if (opts.includeInactive)
      for (const s of await db
        .query('backendServers')
        .withIndex('by_backend_active', (q) => q.eq('backend', 'remnawave').eq('isActive', false))
        .collect())
        ids.add(s._id as string);
    if (!ids.has(opts.onlyServerId)) return { placement: null, serverId: null };
    const onServer = pool.filter((p) => {
      const attributed = statsByPlacement.get(p);
      return !attributed || attributed.serverId === opts.onlyServerId;
    });
    // A member's key never moves into a group no node serves (an in-place mode
    // switch, an Automatic key's other modes): the caller re-issues or skips.
    const empty = opts.includeInactive ? new Set<string>() : await knownEmptyGroups(db, onServer);
    const constrained = onServer.filter((p) => !empty.has(p));
    if (constrained.length === 0) return { placement: null, serverId: null };
    const placement = await pickByNodeLoad(db, constrained, opts.rand);
    return { placement, serverId: placement ? opts.onlyServerId : null };
  }

  // Eligible backends for a NEW key: active instances, minus at-capacity ones.
  const keyCounts = await keyCountsOf(db, servers);
  let eligible = servers.filter(
    (s) => s.maxKeys == null || (keyCounts.get(s._id) ?? 0) < s.maxKeys,
  );
  if (eligible.length === 0) eligible = servers; // fail-soft: degraded > blocked

  // Soft location narrowing: prefer the member's picked location (else the exit
  // locations of their country choice, in order), drop the filter whenever
  // honoring it would block issuance.
  const attributedTo = (servers: typeof eligible) => {
    const ids = new Set(servers.map((s) => s._id as string));
    return pool.filter((p) => {
      const attributed = statsByPlacement.get(p);
      return attributed != null && ids.has(attributed.serverId);
    });
  };
  const narrowTo = opts.location ? [opts.location] : (opts.exitLocations ?? []);
  let constrained: string[] = [];
  for (const code of narrowTo) {
    const atLocation = eligible.filter((s) => s.location === code);
    if (atLocation.length === 0) continue;
    // A location set up for the mode whose groups no node serves is no place
    // for the key: try the next code, else fall through to every backend
    // (where an empty group only sorts last in pickByNodeLoad).
    const here = attributedTo(atLocation);
    const empty = await knownEmptyGroups(db, here);
    constrained = here.filter((p) => !empty.has(p));
    if (constrained.length > 0) break;
  }
  // No location asked for, or none of them has bound mode groups: any eligible backend.
  if (constrained.length === 0) constrained = attributedTo(eligible);
  if (constrained.length === 0) {
    // No mode group is attributable yet (the stats cron hasn't observed a node behind
    // any pool mode group — bring-up or a freshly-added backend). On a MULTI-backend
    // deploy the historical fail-soft is a dead-key factory: an unpinned pick
    // lets issueUser choose the instance independently, and the mode group UUID only
    // exists on ITS backend — a (mode group, wrong-backend) pair mints a key that can't
    // route. Signal the caller to FAIL LOUDLY instead (503, retryable); a
    // single-backend deploy keeps the fail-soft (the pair can't mismatch).
    // Counted over EVERY active backend, not the tier's: one allowed backend
    // among several still lets an unattributed group belong to another one.
    if (activeServers.length > 1)
      return { placement: null, serverId: null, unattributedMultiPanel: true };
    // UNKNOWN is not the same as KNOWN-UNUSABLE. The fail-soft below exists for
    // mode groups we could not attribute at all; a mode group we DID attribute, to a backend
    // that is inactive (or whose row has since been replaced), is proven to be
    // somewhere the key cannot be created. Passing it through would mint exactly
    // the (mode group, wrong-backend) dead key this branch warns about — issueUser would
    // pick the one active backend on its own — and switch-server would tombstone a
    // working key to do it. Offer only the genuinely unattributed ones.
    const unattributed = pool.filter((p) => !statsByPlacement.has(p));
    if (unattributed.length === 0) return { placement: null, serverId: null };
    return { placement: await pickByNodeLoad(db, unattributed, opts.rand), serverId: null };
  }
  const placement = await pickByNodeLoad(db, constrained, opts.rand);
  return {
    placement,
    serverId: placement ? (statsByPlacement.get(placement)?.serverId ?? null) : null,
  };
}

/**
 * A least-loaded placement of a pool, by cached node load. Fresh+online
 * placements win over stale/offline/unroutable ones; among all-unknown the
 * pool's declaration order decides, deterministically. A single-element (or
 * empty) pool short-circuits. Between cron refreshes the load can drift by a
 * few issuances — bounded + self-correcting.
 *
 * Load score = usersOnline_weight * usersOnline + bandwidth_weight * (realtime bytes).
 * A placement that is offline or maps to zero nodes is treated as unusable-load
 * (sorted after every usable one) but still selectable as a last resort, so a
 * bound-but-degraded pool still issues a key rather than falling through to null.
 *
 * Anti-herding (L5): with ≥2 usable candidates the pick is UNIFORM AT RANDOM
 * over the top 3 by score — a deterministic top-1 makes every concurrent
 * issuance between 10-minute stat refreshes pile onto the same node. The
 * randomness is INJECTED (`rand`): Convex queries/mutations must be
 * deterministic (the runtime may pin the PRNG, which would degenerate the
 * top-3 pick to a constant), so callers on the issuance path pass a float
 * minted in the ACTION. No rand → deterministic top-1 (tier pushes, tests).
 */
export async function pickByNodeLoad(
  db: DatabaseReader,
  pool: string[],
  rand?: () => number,
): Promise<string | null> {
  if (pool.length <= 1) return pool[0] ?? null;
  const now = Date.now();
  const w = await placementWeights(db);
  const scored: { placement: string; order: number; usable: boolean; score: number }[] = [];
  for (let order = 0; order < pool.length; order++) {
    const placement = pool[order]!;
    const row = await db
      .query('remnawaveNodeStats')
      .withIndex('by_placement', (q) => q.eq('placement', placement))
      .unique();
    const fresh = row != null && now - row.lastStatsAt < NODE_STATS_STALE_MS;
    // Usable = a fresh snapshot with ≥1 online node, and a Host for the key to
    // carry. Everything else (stale, offline, never-observed, unroutable, no
    // Host) sorts last but stays selectable.
    const usable = fresh && row.online && row.nodeCount > 0 && !hasNoHosts(row);
    const score = usable
      ? w.usersOnline * row.usersOnline + w.bandwidth * (row.trafficBytesRealtime ?? 0)
      : Number.POSITIVE_INFINITY;
    scored.push({ placement, order, usable, score });
  }
  scored.sort(
    (a, b) => Number(b.usable) - Number(a.usable) || a.score - b.score || a.order - b.order,
  );
  const usable = scored.filter((s) => s.usable);
  if (usable.length >= 2 && rand) {
    const top = usable.slice(0, 3);
    return top[Math.floor(rand() * top.length)]!.placement;
  }
  return scored[0]!.placement;
}
