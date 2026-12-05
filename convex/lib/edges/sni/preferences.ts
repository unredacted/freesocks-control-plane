/**
 * An operator's order of server names per country (pure; unit-tested).
 * docs/edges.md "Names for the member's country".
 *
 * The order lives in `sniPreferences` and is copied onto listener names as
 * `preferredIn: [{cc, rank, band}]` (lib/edges/sni/marks.ts). Selection
 * (`rankSniHrwTiered`, lib/edges/assignment.ts) reads only that copy:
 *
 *  - On one endpoint, the member's country's order applies when at least one
 *    name it ranks is usable there; otherwise Everywhere's (`*`). A member
 *    with no country gets Everywhere's.
 *  - Ranked names come first, band by band (`band` = (rank - 1) / spread,
 *    rounded down), each member's own stable order inside a band. Then the
 *    unranked names in the usual tiers (proven > listed > unjudged).
 *  - A name blocked where the member is is never offered, ranked or not.
 */

import type { NameDeliveryView } from './delivery';
import type { SniPreferenceState } from '../../../../src/shared/contracts/sniPreferences';

/** The country code that stands for Everywhere. */
export const EVERYWHERE = '*';

/** Names a rollout starts draining at most, to make room for preferred ones. */
export const DISPLACE_PER_ROLLOUT = 8;

/** A rank's band under `spread` (both clamped to at least 1). */
export function preferenceBand(rank: number, spread: number): number {
  return Math.floor((Math.max(1, Math.floor(rank)) - 1) / Math.max(1, Math.floor(spread)));
}

export interface PreferenceMark {
  cc: string;
  rank: number;
  band: number;
}

/** The mark of one order on a name, if it is ranked there. */
export function markIn(
  preferredIn: readonly PreferenceMark[] | undefined,
  cc: string,
): PreferenceMark | undefined {
  return preferredIn?.find((p) => p.cc === cc);
}

/**
 * Which order applies on one endpoint: the member's country's when any of the
 * endpoint's usable names is ranked there, else Everywhere's when any is
 * ranked there, else none. `usable` = the names left after the blocked ones.
 */
export function orderFor(
  usable: readonly { preferredIn?: readonly PreferenceMark[] }[],
  country: string | null,
): string | null {
  if (country && usable.some((n) => markIn(n.preferredIn, country))) return country;
  return usable.some((n) => markIn(n.preferredIn, EVERYWHERE)) ? EVERYWHERE : null;
}

/** A country code as an order is keyed: `XX` upper case, or `*`. Null when it is neither. */
export function preferenceCountry(raw: string): string | null {
  const c = raw.trim().toUpperCase();
  return c === EVERYWHERE || /^[A-Z]{2}$/.test(c) ? c : null;
}

/**
 * The best rank each name has in any order (a name ranked 2 in one country
 * and 9 in another is 2): how a transport's allowlist ranks preferred names
 * when it fills its free slots.
 */
export function bestRanks(rows: readonly { name: string; rank: number }[]): Map<string, number> {
  const out = new Map<string, number>();
  for (const r of rows) {
    const had = out.get(r.name);
    if (had === undefined || r.rank < had) out.set(r.name, r.rank);
  }
  return out;
}

/**
 * A usable, bound preferred name that no node hands out yet and that fits on
 * its transports: the step still missing, from its way to members
 * (`nameDelivery`, combined over its transports).
 *
 *  - on the backend in a confirmed rollout, a node still to prove it: a test;
 *  - not on the backend yet, or listed outside any confirmed rollout: a send;
 *  - on the backend with no fronted node behind the port: nobody to hand it to;
 *  - handed out somewhere after all: offered;
 *  - anything else (no transport, not qualified): unusable.
 */
export function preferenceStateOfDelivery(d: NameDeliveryView): SniPreferenceState {
  switch (d.state) {
    case 'in_use':
      return 'active';
    case 'waiting_test':
      return 'waiting_test';
    case 'to_send':
      return 'to_send';
    case 'idle':
      if (!d.onNode) return 'unusable';
      return d.nodes === 0 ? 'no_fronted_node' : 'to_send';
    default:
      return 'unusable';
  }
}
