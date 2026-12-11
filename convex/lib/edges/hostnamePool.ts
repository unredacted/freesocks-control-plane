/**
 * The hostname POOL of a provider whose fronts cannot be named by FCP
 * (capability `hostnameSource: 'pool'`, docs/edges.md § "Google Project
 * Shield"): the provider has no API to add a hostname, so an operator adds
 * names to it by hand and lists them on the account (`settings.hostnames`).
 * A new front takes the first name of the list that
 *  - sits directly under the location's zone (one label, like every front), and
 *  - was never taken before (`edgeProviderAccounts.hostnamesTaken`).
 *
 * A name is taken ONCE: a front that was replaced because its name was blocked
 * must never get that name back, and FCP cannot tell that from any other
 * reason a front went away. Removing a name from the list forgets that it was
 * taken, so listing it again later offers it again (the operator's call).
 *
 * Pure and isolate-safe.
 */
import { isFirstLevelUnder, isValidHostname } from './hostname';

/** The most names one account lists. */
export const HOSTNAME_POOL_MAX = 200;

const clean = (h: string) => h.trim().toLowerCase().replace(/\.$/, '');

/**
 * What the account form sends for the pool, as a list: an array as it is, or
 * one string of names separated by commas, spaces or line breaks. Names are
 * lower-cased and a trailing dot dropped; anything else is left for the
 * schema to refuse.
 */
export function normalizePoolInput(raw: unknown): unknown {
  if (raw === undefined || raw === null) return undefined;
  const parts =
    typeof raw === 'string'
      ? raw.split(/[\s,;]+/)
      : Array.isArray(raw)
        ? raw.map((x) => (typeof x === 'string' ? x : String(x)))
        : null;
  if (parts === null) return raw;
  const out = parts.map(clean).filter((x) => x.length > 0);
  return out.length > 0 ? out : undefined;
}

/** The pool a stored settings object lists (anything unusable is dropped). */
export function hostnamePoolOf(settings: Record<string, unknown> | null | undefined): string[] {
  const raw = settings?.hostnames;
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const x of raw) {
    if (typeof x !== 'string') continue;
    const h = clean(x);
    if (isValidHostname(h) && !out.includes(h)) out.push(h);
  }
  return out;
}

/** The taken names a stored row lists, normalised. */
export function takenHostnamesOf(taken: readonly string[] | null | undefined): string[] {
  return (taken ?? []).map(clean).filter((h) => h.length > 0);
}

/** Whether `hostname` may still be handed to a new front in `zoneName`. */
export function poolHostnameFree(
  hostname: string,
  pool: readonly string[],
  zoneName: string,
  taken: readonly string[],
): boolean {
  const h = clean(hostname);
  return pool.includes(h) && isFirstLevelUnder(h, zoneName) && !taken.includes(h);
}

/** The name the next front in `zoneName` takes, or null when none is left. */
export function nextPoolHostname(
  pool: readonly string[],
  zoneName: string | null | undefined,
  taken: readonly string[],
): string | null {
  if (!zoneName) return null;
  return pool.find((h) => poolHostnameFree(h, pool, zoneName, taken)) ?? null;
}

/**
 * The pool's state for the account page: each name with whether it can still
 * be taken, and why not (`taken`, or `other_zone`: it is not one label under
 * any of the account's zones).
 */
export function poolView(
  pool: readonly string[],
  zoneNames: readonly string[],
  taken: readonly string[],
): Array<{ hostname: string; state: 'free' | 'taken' | 'other_zone' }> {
  return pool.map((hostname) => ({
    hostname,
    state: taken.includes(hostname)
      ? ('taken' as const)
      : zoneNames.some((z) => isFirstLevelUnder(hostname, z))
        ? ('free' as const)
        : ('other_zone' as const),
  }));
}

/** The taken list after the pool changed: a name no longer listed is forgotten. */
export function takenAfterPoolChange(
  taken: readonly string[],
  nextPool: readonly string[],
): string[] {
  return taken.filter((h) => nextPool.includes(h));
}
