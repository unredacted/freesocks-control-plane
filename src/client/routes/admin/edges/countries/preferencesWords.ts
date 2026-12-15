/**
 * Words and draft rules for Country preferences (docs/edges.md "Country
 * preferences"): one country's exit locations and the edge locations meant for
 * it. Pure, so the sentences and the draft rules are tested.
 *
 * Exports:
 *   closeSlots(slots)                 exit slots closed up: no gaps, no repeats
 *   sameSet(a, b)                     two id lists hold the same ids
 *   lockWords(lock, name)             why a location's box cannot change
 *   locationMeta(loc, nameOf)         the small line under a location
 *   groupByAccount(locations)         locations under their account, in order
 *   preferenceEstimateLines(e, name)  what saving the edge locations would move
 *   savedWords(r)                     the toast after a save
 *   exitSummary / edgeSummary         the Countries page's short lines
 */
import type {
  CountryPreferenceLocation,
  CountryPreferencesEstimate,
  CountryPreferencesSaveResponse,
  CountryPreferencesSummary,
} from '../../../../../shared/contracts/edges';

type NameOf = (code: string) => string;

/** The exit codes a set of slots stands for: in order, blanks and repeats dropped. */
export function closeSlots(slots: readonly string[]): string[] {
  const out: string[] = [];
  for (const s of slots) if (s && !out.includes(s)) out.push(s);
  return out;
}

export function sameSet(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((x) => b.includes(x));
}

export function lockWords(lock: CountryPreferenceLocation['locked'], name: string): string | null {
  switch (lock) {
    case 'only_last':
      return `Only for ${name}. Turn that off on the location first.`;
    case 'full':
      return 'Already set for 8 countries.';
    case 'unlisted':
      return `Add ${name} to the censored-country list first.`;
    default:
      return null;
  }
}

export function locationMeta(loc: CountryPreferenceLocation, nameOf: NameOf): string {
  const parts = [loc.inUse === 0 ? 'Nothing in use' : `${loc.inUse} in use`];
  if (loc.others.length > 0) parts.push(`Also for ${loc.others.map(nameOf).join(', ')}`);
  if (loc.only) parts.push('Only for its countries');
  if (!loc.enabled) parts.push('Off');
  return parts.join(' · ');
}

export function groupByAccount(
  locations: readonly CountryPreferenceLocation[],
): Array<{ accountId: string; accountName: string; locations: CountryPreferenceLocation[] }> {
  const out: Array<{
    accountId: string;
    accountName: string;
    locations: CountryPreferenceLocation[];
  }> = [];
  for (const l of locations) {
    const g = out.find((x) => x.accountId === l.accountId);
    if (g) g.locations.push(l);
    else out.push({ accountId: l.accountId, accountName: l.accountName, locations: [l] });
  }
  return out;
}

const pct = (moved: number, sampled: number) =>
  sampled === 0 ? 0 : Math.round((moved / sampled) * 100);

/** One line per node, or one line saying why nothing moves. Null: nothing changed. */
export function preferenceEstimateLines(
  e: CountryPreferencesEstimate | undefined,
  name: string,
): string[] | null {
  if (!e || e.changed === 0) return null;
  if (!e.steering) return ['Delivery by country is off, so nobody moves until it is on.'];
  if (!e.listed) return [`${name} is not on the censored-country list, so nobody moves.`];
  if (e.nodes.length === 0) return ['No node has an address in use at these locations yet.'];
  return e.nodes.map(
    (n) =>
      `About ${pct(n.moved, n.sampled)}% of members in ${name} on ${n.label ?? n.relaySlug} get a different first address.`,
  );
}

export function savedWords(r: CountryPreferencesSaveResponse, name: string): string {
  if (!r.exitsChanged && r.locationsChanged === 0) return 'Nothing changed';
  const parts: string[] = [];
  if (r.exitsChanged) parts.push('exit locations');
  if (r.locationsChanged > 0) parts.push('address locations');
  const what = parts.join(' and ');
  return `Saved ${what} for ${name}`;
}

type SummaryRow = CountryPreferencesSummary['countries'][number];

export function exitSummary(row: SummaryRow): string {
  return row.exits.length === 0 ? 'Least loaded' : row.exits.map((e) => e.label).join(', then ');
}

export function edgeSummary(row: SummaryRow): string {
  return row.edgeLocations.length === 0
    ? 'No preference'
    : row.edgeLocations.map((l) => `${l.label} (${l.accountName})`).join(', ');
}
