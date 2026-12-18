/**
 * Where a key of a BUNDLE mode ("Automatic", docs/auto-mode-design.md) issues:
 * one group per available member mode, all on ONE backend server, so the
 * member's subscription carries every member mode's entries.
 *
 *  - The main group (`placement`) is the first member mode, in the member's
 *    country order (`delivery.country.modes`), that has a group anywhere the
 *    key may go; the usual node-load pick and location rules choose it.
 *  - Every other available member mode adds its group on THAT backend server
 *    (`extraPlacements`): a key lives on one backend. A member mode with no
 *    group there is left out, never a refusal.
 *
 * While bundle delivery is not ready (`BUNDLE_DELIVERY_READY`), a bundle key
 * gets its main group alone: delivery would serve only one mode's node.
 */
import type { DatabaseReader } from '../_generated/server';
import type { BackendId } from './backendIds';
import { BUNDLE_DELIVERY_READY } from './connectionModes';
import { resolveCatalogWithAvailability } from './placement';
import { resolvePlacementTarget } from './remnawavePlacement';

export interface BundleTarget {
  placement: string | null;
  serverId: string | null;
  extraPlacements: string[];
  /** The member mode of each group, the main one first (same order as the groups). */
  modes: string[];
  unattributedMultiPanel?: boolean;
}

/**
 * The member modes in the order they are tried: the country's preferred modes
 * first (in its order), then the rest in the bundle's own order.
 */
export function orderBundle(
  members: readonly string[],
  preferred: readonly string[] | null | undefined,
): string[] {
  const first = (preferred ?? []).filter((m) => members.includes(m));
  return [...new Set([...first, ...members])];
}

export async function resolveBundleTarget(
  db: DatabaseReader,
  backend: BackendId,
  members: readonly string[],
  opts: {
    location?: string | null;
    exitLocations?: readonly string[];
    onlyServerId?: string | null;
    excludePlacement?: string | null;
    rand?: () => number;
    tierId?: string | null;
    /** The member's country order (lib/countryModes.ts), if any. */
    preferred?: readonly string[] | null;
    /**
     * The member modes left out in the member's country (`delivery.auto.leaveOut`).
     * Never every one: a list that would leave none is not applied.
     */
    leaveOut?: readonly string[];
  },
  ready: boolean = BUNDLE_DELIVERY_READY,
): Promise<BundleTarget> {
  const { modes } = await resolveCatalogWithAvailability(db);
  const available = members.filter((slug) =>
    modes.some(
      (m) =>
        m.id === slug && m.bundleModeSlugs.length === 0 && m.availableBackends.includes(backend),
    ),
  );
  const kept = available.filter((m) => !(opts.leaveOut ?? []).includes(m));
  const order = orderBundle(kept.length > 0 ? kept : available, opts.preferred);
  const none: BundleTarget = { placement: null, serverId: null, extraPlacements: [], modes: [] };

  for (const main of order) {
    const t = await resolvePlacementTarget(db, main, {
      location: opts.location ?? null,
      ...(opts.exitLocations?.length ? { exitLocations: opts.exitLocations } : {}),
      onlyServerId: opts.onlyServerId ?? null,
      excludePlacement: opts.excludePlacement ?? null,
      rand: opts.rand,
      tierId: opts.tierId ?? null,
    });
    if (t.unattributedMultiPanel) return { ...none, unattributedMultiPanel: true };
    if (!t.placement) continue;
    const out: BundleTarget = {
      placement: t.placement,
      serverId: t.serverId,
      extraPlacements: [],
      modes: [main],
    };
    // Groups of other modes only on the same backend server; a key whose
    // backend is not known yet keeps its main group alone.
    if (!ready || !t.serverId) return out;
    for (const slug of order) {
      if (slug === main) continue;
      const e = await resolvePlacementTarget(db, slug, {
        onlyServerId: t.serverId,
        excludePlacement: opts.excludePlacement ?? null,
        rand: opts.rand,
        tierId: opts.tierId ?? null,
      });
      if (
        !e.placement ||
        e.placement === out.placement ||
        out.extraPlacements.includes(e.placement)
      )
        continue;
      out.extraPlacements.push(e.placement);
      out.modes.push(slug);
    }
    return out;
  }
  return none;
}
