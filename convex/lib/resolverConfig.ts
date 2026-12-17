/**
 * The node-local DNS resolver (`resolver.*` rows in `appSettings`;
 * docs/servers.md "The node-local DNS resolver"): per backend, whether its
 * profile sends members' DNS and Freedom's own lookups to the resolver the
 * node role runs on each node's loopback. Ships DORMANT: no backend is active
 * until an admin turns it on, one backend at a time.
 *
 *  - per backend, `resolver.backend.<id>`: `"active"`, `{"state":"draining",
 *    "until":<ms>}`, or absent (off). Draining: turned off, but the profile
 *    keeps sending DNS to the nodes until `until`, for apps still on a config
 *    that names the placeholder (they refresh on their own schedule); the
 *    templates are back on the configured resolver at once. Past `until` it
 *    reads as off and the block is stripped.
 *  - `revision`: bumped on EVERY change of any backend's state; a profile
 *    write carries the revision it was planned at and is never sent once it
 *    moved (an older enable can never re-apply after a disable).
 */
import type { DatabaseReader } from '../_generated/server';

export const RESOLVER_BACKEND_STATES = ['off', 'active', 'draining'] as const;
export type ResolverBackendState = (typeof RESOLVER_BACKEND_STATES)[number];

/** How long a backend turned off keeps the node rule, for apps that have not refreshed. */
export const RESOLVER_DRAIN_MS = 7 * 24 * 60 * 60 * 1000;

export interface ResolverBackend {
  state: Exclude<ResolverBackendState, 'off'>;
  /** Draining: when the block may be stripped. */
  until?: number;
}

/** A stored value, read fail-safe: anything unreadable, or a drain that ended, is off. */
function backendOf(v: unknown, now: number): ResolverBackend | null {
  if (v === 'active') return { state: 'active' };
  if (
    v &&
    typeof v === 'object' &&
    (v as { state?: unknown }).state === 'draining' &&
    typeof (v as { until?: unknown }).until === 'number' &&
    (v as { until: number }).until > now
  )
    return { state: 'draining', until: (v as { until: number }).until };
  return null;
}

export const RESOLVER_KEYS = { revision: 'resolver.revision' } as const;

const BACKEND_PREFIX = 'resolver.backend.';
/** The appSettings key of one backend's state. */
export const resolverBackendKey = (backendServerId: string): string =>
  `${BACKEND_PREFIX}${backendServerId}`;

async function readSetting(db: DatabaseReader, key: string): Promise<unknown> {
  const row = await db
    .query('appSettings')
    .withIndex('by_key', (q) => q.eq('key', key))
    .unique();
  if (!row) return undefined;
  try {
    return JSON.parse(row.value);
  } catch {
    return undefined;
  }
}

export async function resolveResolverRevision(db: DatabaseReader): Promise<number> {
  const v = await readSetting(db, RESOLVER_KEYS.revision);
  return typeof v === 'number' && Number.isInteger(v) && v >= 0 ? v : 0;
}

/** Every backend whose resolver route is not off (active, or draining until a time to come). */
export async function resolveResolverBackends(
  db: DatabaseReader,
  now: number,
): Promise<Map<string, ResolverBackend>> {
  const rows = await db
    .query('appSettings')
    .withIndex('by_key', (q) => q.gte('key', BACKEND_PREFIX).lt('key', `${BACKEND_PREFIX}\uffff`))
    .take(500);
  const out = new Map<string, ResolverBackend>();
  for (const r of rows) {
    let v: unknown;
    try {
      v = JSON.parse(r.value);
    } catch {
      continue;
    }
    const b = backendOf(v, now);
    if (b) out.set(r.key.slice(BACKEND_PREFIX.length), b);
  }
  return out;
}

export async function resolverBackend(
  db: DatabaseReader,
  backendServerId: string,
  now: number,
): Promise<ResolverBackend | null> {
  return backendOf(await readSetting(db, resolverBackendKey(backendServerId)), now);
}

export async function resolverBackendState(
  db: DatabaseReader,
  backendServerId: string,
  now: number,
): Promise<ResolverBackendState> {
  return (await resolverBackend(db, backendServerId, now))?.state ?? 'off';
}
