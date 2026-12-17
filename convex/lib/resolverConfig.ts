/**
 * The node-local DNS resolver (`resolver.*` rows in `appSettings`;
 * docs/servers.md "The node-local DNS resolver"): per backend, whether its
 * profile sends members' DNS and Freedom's own lookups to the resolver the
 * node role runs on each node's loopback. Ships DORMANT: no backend is active
 * until an admin turns it on, one backend at a time.
 *
 *  - per backend, `resolver.backend.<id>`: `active`, or absent (off).
 *  - `revision`: bumped on EVERY change of any backend's state; a profile
 *    write carries the revision it was planned at and is never sent once it
 *    moved (an older enable can never re-apply after a disable).
 */
import type { DatabaseReader } from '../_generated/server';

export const RESOLVER_BACKEND_STATES = ['off', 'active'] as const;
export type ResolverBackendState = (typeof RESOLVER_BACKEND_STATES)[number];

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

/** Every backend whose resolver route is active (an unreadable value reads as off). */
export async function resolveActiveResolverBackends(db: DatabaseReader): Promise<Set<string>> {
  const rows = await db
    .query('appSettings')
    .withIndex('by_key', (q) => q.gte('key', BACKEND_PREFIX).lt('key', `${BACKEND_PREFIX}￿`))
    .take(500);
  const out = new Set<string>();
  for (const r of rows) {
    try {
      if (JSON.parse(r.value) === 'active') out.add(r.key.slice(BACKEND_PREFIX.length));
    } catch {
      // unreadable: off
    }
  }
  return out;
}

export async function resolverBackendState(
  db: DatabaseReader,
  backendServerId: string,
): Promise<ResolverBackendState> {
  return (await readSetting(db, resolverBackendKey(backendServerId))) === 'active'
    ? 'active'
    : 'off';
}
