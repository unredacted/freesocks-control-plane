/**
 * Mode pools and the mode groups behind them (pure; unit-tested in
 * modePools.test.ts). A connection mode issues new keys into a pool of mode
 * group uuids. The uuids a mode holds are write-only, so the client never
 * reads them back: names come from what it does know, the mode groups each
 * backend reports (`ServerTree.modeGroups`), the uuids typed in the editor,
 * the node load rows (by uuid) and each backend's pool check (counts and the
 * names of groups without transports).
 *
 * Exports:
 *   UUID_RE, parseGroupList(text)        the editor's input: one uuid per line (commas too), deduped
 *   indexModeGroups(trees)               lower-case uuid -> the backends' groups with that uuid
 *   canonicalUuid(uuid, index)           the uuid as a backend spells it (the server compares exactly)
 *   readPoolLines(text, index)           each typed line, with the group it names or why not
 *   poolSpread(modeId, checks, index?)   where a mode's bound groups were found, per backend,
 *                                        and how many are on none
 *   POOLS_HOW_SET                        the page's one line on how pools are set today
 */
import type { AdminConnectionMode } from '@shared/contracts/connectionModes';
import type { ServerTree } from '@shared/contracts/servers';

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** One uuid per line (commas also accepted); trims and dedupes. */
export function parseGroupList(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[\n,]/)) {
    const s = raw.trim();
    if (s && !out.includes(s)) out.push(s);
  }
  return out;
}

/** A mode group as one backend reports it. */
export interface GroupRef {
  uuid: string;
  name: string;
  backendSlug: string;
  backendName: string;
  membersCount: number | null;
  withoutTransport: boolean;
  nodes: {
    uuid: string;
    name: string;
    country: string | null;
    twin: boolean;
    transports: number;
  }[];
}

/** What indexing needs of a backend's tree (`ServerTree`). */
export interface TreeGroups {
  instance: { slug: string; name: string };
  modeGroups: ReadonlyArray<{
    groupUuid: string;
    name: string;
    membersCount: number | null;
    transportUuids?: readonly string[];
  }>;
  nodes?: ServerTree['nodes'];
}

export type GroupIndex = ReadonlyMap<string, readonly GroupRef[]>;

export function indexModeGroups(trees: readonly TreeGroups[]): GroupIndex {
  const out = new Map<string, GroupRef[]>();
  for (const t of trees) {
    // A group may grant several transports on one node. Keep a single link
    // to that node's full transport list, including any encrypted twin.
    const nodes = new Map<string, GroupRef['nodes']>();
    for (const node of t.nodes ?? []) {
      const linked = new Map<string, boolean>();
      for (const transport of node.transports) {
        for (const { groupUuid } of transport.modeGroups)
          linked.set(groupUuid, !!linked.get(groupUuid) || transport.twin);
      }
      for (const [uuid, twin] of linked) {
        const links = nodes.get(uuid) ?? [];
        links.push({
          uuid: node.nodeUuid,
          name: node.name,
          country: node.countryCode,
          twin,
          transports: node.transports.length,
        });
        nodes.set(uuid, links);
      }
    }
    for (const g of t.modeGroups) {
      const key = g.groupUuid.toLowerCase();
      const refs = out.get(key) ?? [];
      refs.push({
        uuid: g.groupUuid,
        name: g.name,
        backendSlug: t.instance.slug,
        backendName: t.instance.name,
        membersCount: g.membersCount,
        withoutTransport: g.transportUuids?.length === 0,
        nodes: nodes.get(g.groupUuid) ?? [],
      });
      out.set(key, refs);
    }
  }
  return out;
}

/**
 * The uuid as a backend reports it. The lookup ignores case but the server
 * compares uuids exactly, so a pasted uuid in other casing is saved the way the
 * backend spells it. A uuid no backend reports is kept as typed.
 */
export function canonicalUuid(uuid: string, index: GroupIndex): string {
  const refs = index.get(uuid.toLowerCase()) ?? [];
  if (refs.some((r) => r.uuid === uuid)) return uuid;
  return refs[0]?.uuid ?? uuid;
}

export type PoolLine =
  | { text: string; kind: 'group'; groups: readonly GroupRef[]; saved: string }
  | { text: string; kind: 'unknown' }
  | { text: string; kind: 'invalid' };

/** Each line typed in a pool editor, read against the backends' mode groups. */
export function readPoolLines(text: string, index: GroupIndex): PoolLine[] {
  return parseGroupList(text).map((t) => {
    if (!UUID_RE.test(t)) return { text: t, kind: 'invalid' };
    const saved = canonicalUuid(t, index);
    const groups = index.get(t.toLowerCase())?.filter((g) => g.uuid === saved);
    return groups && groups.length > 0
      ? { text: t, kind: 'group', groups, saved }
      : { text: t, kind: 'unknown' };
  });
}

/** One backend's pool check (`PlacementValidation`) with the backend it was made on. */
export interface PoolCheck {
  slug: string;
  name: string;
  modes: ReadonlyArray<{
    modeSlug: string;
    modeGroups: number;
    unknownHere: number;
    withoutTransports: readonly string[];
  }>;
}

export interface PoolSpread {
  /** How many groups the mode's pool holds (0 = none bound, or no backend checked it). */
  size: number;
  /** The backends holding some of them. */
  found: Array<{ slug: string; name: string; count: number }>;
  /** Groups surely found on no backend checked. */
  missing: number;
  /**
   * At most this many may be on no backend: a uuid on several backends counts
   * once per backend, and the checks say only how many each holds, never which
   * (the pool's uuids are write-only). Equal to `missing` when no uuid is
   * on two of the checked backends.
   */
  missingUpTo: number;
  /** Groups found but granting no transport, by name. */
  withoutTransports: Array<{ slug: string; name: string; group: string }>;
}

export function poolSpread(
  modeId: string,
  checks: readonly PoolCheck[],
  index: GroupIndex = new Map(),
): PoolSpread {
  let size = 0;
  const found: PoolSpread['found'] = [];
  const withoutTransports: PoolSpread['withoutTransports'] = [];
  for (const c of checks) {
    const m = c.modes.find((x) => x.modeSlug === modeId);
    if (!m) continue;
    size = Math.max(size, m.modeGroups);
    const here = m.modeGroups - m.unknownHere;
    if (here > 0) found.push({ slug: c.slug, name: c.name, count: here });
    for (const group of m.withoutTransports)
      withoutTransports.push({ slug: c.slug, name: c.name, group });
  }
  // Presence summed per backend counts a uuid held by k checked backends k times.
  const checked = new Set(found.map((f) => f.slug));
  let overcount = 0;
  for (const refs of index.values()) {
    const holders = new Set(refs.map((r) => r.backendSlug).filter((b) => checked.has(b)));
    if (holders.size > 1) overcount += holders.size - 1;
  }
  const summed = found.reduce((n, f) => n + f.count, 0);
  const most = found.reduce((n, f) => Math.max(n, f.count), 0);
  const distinctAtMost = Math.min(size, summed);
  const distinctAtLeast = Math.min(size, Math.max(most, summed - overcount));
  return {
    size,
    found,
    missing: size - distinctAtMost,
    missingUpTo: size - distinctAtLeast,
    withoutTransports,
  };
}

/**
 * How pools are set today, the one line at the top of Mode pools: Set up a
 * backend (convex/backendSetup.ts, its placements step) adds each mode's group
 * to that mode's pool, and a mode already set up keeps its pool.
 */
export const POOLS_HOW_SET =
  "Setting up a backend adds each mode's group to its mode's pool, so change these only to move new keys by hand.";

/** Build exactly what the batch review shows. Blank keeps a pool, and
 * separators alone must never turn an accidental paste into a clear. */
export function poolEdit(text: string, index: GroupIndex) {
  const seen = new Set<string>();
  const lines = readPoolLines(text, index).filter((line) => {
    const id = line.kind === 'group' ? line.saved : line.text;
    if (seen.has(id)) return false;
    seen.add(id);
    return true;
  });
  const uuids = [...seen];
  const duplicates = text.split(/[\n,]/).filter((s) => s.trim()).length - uuids.length;
  return {
    lines,
    uuids,
    duplicates,
    changed: !!text.trim(),
    invalid: !!text.trim() && (!lines.length || lines.some((l) => l.kind === 'invalid')),
  };
}

/** Deselecting a group removes every copy of that exact wire ID. Keep unrelated
 * expert input, including mistakes that still need correcting. */
export function togglePoolGroup(text: string, id: string, index: GroupIndex): string {
  const tokens = parseGroupList(text);
  const rest = tokens.filter((token) => canonicalUuid(token, index) !== id);
  return rest.length === tokens.length ? [...tokens, id].join('\n') : rest.join('\n');
}

export function groupChoices(index: GroupIndex, search: string) {
  const needle = search.trim().toLowerCase();
  const byBackend = new Map<string, GroupRef[]>();
  for (const refs of index.values()) {
    for (const group of refs) {
      if (
        needle &&
        ![
          group.name,
          group.backendName,
          group.backendSlug,
          ...group.nodes.flatMap((n) => [n.name, n.country]),
        ].some((value) => value?.toLowerCase().includes(needle))
      )
        continue;
      const list = byBackend.get(group.backendSlug) ?? [];
      list.push(group);
      byBackend.set(group.backendSlug, list);
    }
  }
  return [...byBackend]
    .map(([slug, groups]) => ({
      slug,
      name: groups[0]!.backendName,
      groups: groups.sort((a, b) => a.name.localeCompare(b.name)),
    }))
    .sort((a, b) => a.name.localeCompare(b.name));
}

export const groupCount = (n: number) => n + (n === 1 ? ' group' : ' groups');

/** The catalog is authoritative even when a cached node-stats count disagrees.
 * Older catalogs may only tell us that the pool is bound. */
export function poolSummary(mode: AdminConnectionMode, fallback = 0) {
  const pool = mode.placements.find((p) => p.backendId === 'remnawave');
  const bound = pool?.bound ?? (mode.bound || fallback > 0);
  const count = pool?.boundCount ?? fallback;
  return {
    bound,
    count,
    label: !bound ? 'Unassigned' : count ? groupCount(count) : 'Assigned · count unknown',
  };
}

export function defaultLabel(mode: AdminConnectionMode) {
  if (mode.isDefault && mode.enabled && mode.availableBackends.length)
    return mode.configuredDefault === false ? 'Default for now' : 'Default';
  return (mode.configuredDefault ?? mode.isDefault) ? 'Configured default' : null;
}
