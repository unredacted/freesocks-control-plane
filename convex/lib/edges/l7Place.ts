/**
 * Where an L7 edge planned in a location lives, and whether a new one can be
 * planned there (docs/edges.md § "Provider accounts and locations"): the
 * location's zone, the DNS account its records go through and its TLS
 * configuration, with the zone facts its last check observed. Shared by the
 * setup plan, selection and the provider-set reads, so all three judge a
 * zone the same way (`placeProblemOf` adds what an L4 place can lack: a
 * Scaleway project). Reads the database, no provider call.
 */
import type { Doc, Id } from '../../_generated/dataModel';
import type { DatabaseReader } from '../../_generated/server';
import { intentPlaceOf, parseObservedSettings, type IntentPlace } from './intent';
import { EDGE_OBSERVED_PLACEMENT } from './accountSettings';
import {
  EDGE_PROVIDER_CAPABILITIES,
  edgeLayerOf,
  hostnameFromPool,
  zoneModeGovernsOrigin,
} from './providers/capabilities';
import { hostnamePoolOf, nextPoolHostname, takenHostnamesOf } from './hostnamePool';

type Account = Doc<'edgeProviderAccounts'>;
type Location = Doc<'edgeLocations'>;

/**
 * Where an L7 edge planned in this location lives: the location's zone, DNS
 * account and TLS configuration, with the zone facts its last check observed.
 * An account the L7 locations migration has not moved yet still names its zone
 * (or its DNS account, whose settings name the zone) in its own settings: that
 * legacy shape is read as the fallback until the cleanup removes it.
 */
export async function l7PlaceOf(
  db: DatabaseReader,
  account: Pick<Account, 'settings' | 'observedSettings'>,
  location: Pick<Location, 'placement' | 'observed'> | null,
): Promise<IntentPlace> {
  const place = location ? intentPlaceOf(location.placement, location.observed) : {};
  if (place.zoneId) return place;
  const legacy = account.settings as {
    zoneId?: string;
    zoneName?: string;
    dnsAccountId?: string;
    tlsConfigurationId?: string;
  };
  if (legacy.zoneId)
    return {
      zoneId: legacy.zoneId,
      zoneName: legacy.zoneName,
      observed: parseObservedSettings(account.observedSettings),
    };
  if (legacy.dnsAccountId) {
    const dns = await db.get(legacy.dnsAccountId as Id<'edgeProviderAccounts'>);
    const zone = dns?.settings as { zoneId?: string; zoneName?: string } | undefined;
    return {
      dnsAccountId: legacy.dnsAccountId,
      ...(zone?.zoneId ? { zoneId: zone.zoneId, zoneName: zone.zoneName } : {}),
      ...(legacy.tlsConfigurationId ? { tlsConfigurationId: legacy.tlsConfigurationId } : {}),
      // What the DNS account's own test read of that zone (its plan).
      observed: parseObservedSettings(dns?.observedSettings),
    };
  }
  return place;
}

/**
 * The hostname the next front planned in this place takes from the account's
 * pool (a provider whose fronts are named from one, `hostnameSource: 'pool'`),
 * or null when none is left there. Null for every other provider too: ask
 * `hostnameFromPool` first.
 */
export function poolHostnameFor(
  account: Pick<Account, 'provider' | 'settings'> & Partial<Pick<Account, 'hostnamesTaken'>>,
  place: Pick<IntentPlace, 'zoneName'>,
): string | null {
  if (!hostnameFromPool(account.provider)) return null;
  return nextPoolHostname(
    hostnamePoolOf(account.settings as Record<string, unknown>),
    place.zoneName,
    takenHostnamesOf(account.hostnamesTaken),
  );
}

/**
 * Why no new L7 edge can be planned in this location, or null: it names no
 * zone (`dns_zone_missing`), its last check refused the zone for anything but
 * the default certificate's CAA records (`location_check_failed`), the DNS account its records go through is gone or
 * switched off, or the zone's encryption mode was never observed for a front
 * that is the zone's own proxy (`zone_mode_unknown`). An L4 location has none.
 * A hostname pool with no name left is not one (`hostnamePoolProblemOf`).
 */
export async function l7PlaceProblemOf(
  db: DatabaseReader,
  account: Pick<Account, 'provider' | 'settings' | 'observedSettings'> &
    Partial<Pick<Account, 'hostnamesTaken'>>,
  location: Pick<Location, 'placement' | 'observed' | 'checkError'>,
): Promise<string | null> {
  if (edgeLayerOf(account.provider) !== 'l7') return null;
  const place = await l7PlaceOf(db, account, location);
  if (!place.zoneId || !place.zoneName) return 'dns_zone_missing';
  // A CAA refusal answered for the account's default certificate only: it is
  // a certificate refusal of the picks on that one (certificateRefusalFor).
  if (location.checkError && location.checkError !== 'caa_forbids_ca')
    return 'location_check_failed';
  if (
    EDGE_PROVIDER_CAPABILITIES[account.provider].needsDnsAccount ||
    (EDGE_PROVIDER_CAPABILITIES[account.provider].optionalDnsAccount && place.dnsAccountId)
  ) {
    const dns = place.dnsAccountId
      ? await db.get(place.dnsAccountId as Id<'edgeProviderAccounts'>)
      : null;
    if (!dns) return 'dns_account_missing';
    if (!dns.enabled) return 'dns_account_disabled';
  }
  if (zoneModeGovernsOrigin(account.provider) && !place.observed?.zoneSslMode)
    return 'zone_mode_unknown';
  return null;
}

/**
 * Why no NEW front can be named in this location, or null: the account's
 * hostname pool has no name left under the zone (`hostname_pool_empty`, a
 * provider whose fronts are named from one).
 *
 * Deliberately not a place problem (`placeProblemOf`): the place itself is
 * fine, and the fronts it holds keep fronting. A place problem takes a
 * location out of a node's coverage requirement (`setPicksOf` `usable`), which
 * for a list that is simply used up would shrink what the node asks for and
 * let a rebalance drop a healthy front as surplus. Like an account at its
 * spend cap, this holds back only what would need another name: the pick, the
 * setup plan and upkeep ask it on their own.
 */
export async function hostnamePoolProblemOf(
  db: DatabaseReader,
  account: Pick<Account, 'provider' | 'settings' | 'observedSettings'> &
    Partial<Pick<Account, 'hostnamesTaken'>>,
  location: Pick<Location, 'placement' | 'observed'>,
): Promise<'hostname_pool_empty' | null> {
  if (!hostnameFromPool(account.provider)) return null;
  const place = await l7PlaceOf(db, account, location);
  return poolHostnameFor(account, place) ? null : 'hostname_pool_empty';
}

/**
 * Why no new edge can be planned in this location, or null: a placement value
 * the location left empty that the account's credential test could not observe
 * either (`EDGE_OBSERVED_PLACEMENT`: a Scaleway location with no Project id
 * whose API key's default project is unknown reads `project_unresolved`), an
 * L4 location whose last check refused it (`location_check_failed`), then an
 * L7 place's own problems (`l7PlaceProblemOf`).
 */
export async function placeProblemOf(
  db: DatabaseReader,
  account: Pick<Account, 'provider' | 'settings' | 'observedSettings'> &
    Partial<Pick<Account, 'hostnamesTaken'>>,
  location: Pick<Location, 'placement' | 'observed' | 'checkError'>,
): Promise<string | null> {
  const defaults = Object.entries(EDGE_OBSERVED_PLACEMENT[account.provider]);
  if (defaults.length > 0) {
    const placed = (location.placement ?? {}) as Record<string, unknown>;
    const observed = parseObservedSettings(account.observedSettings);
    for (const [key, { fact, missing }] of defaults)
      if (!placed[key] && !observed[fact]) return missing;
  }
  // An L4 location whose provider checks it (a Spectrum zone): a refused
  // check is a refused place, as on a CDN (a zone on the Free plan). A CAA
  // refusal stays the certificate's, as `l7PlaceProblemOf` reads it.
  if (
    edgeLayerOf(account.provider) === 'l4' &&
    location.checkError &&
    location.checkError !== 'caa_forbids_ca'
  )
    return 'location_check_failed';
  return l7PlaceProblemOf(db, account, location);
}
