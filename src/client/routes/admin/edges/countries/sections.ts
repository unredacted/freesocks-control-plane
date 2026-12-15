/**
 * The country page's tabs and the Overview's one-line digests (pure;
 * unit-tested). The page shows one tab at a time, picked by `?tab=`
 * (Overview when it is missing or unknown): five tabs, and two more under
 * "More". The old Exit tab (`?tab=exit`) opens Preferences, which holds the
 * exit locations now. Old addresses spelled `?section=`; `countrySearch` maps them
 * (../../servers/lib/legacyRoutes.ts applies it).
 *
 * Exports:
 *   COUNTRY_TABS / COUNTRY_MORE / CountryTab   the tabs, in bar order, with their labels
 *   countryTabOf(raw)                      `?tab=` -> a tab (Overview by default)
 *   countrySearch(search)                  an old `?section=` query as `?tab=`
 *   markableAddresses(origins, marks, cc)  the addresses that can be marked for this country
 *   addressesDigest / snisDigest / checksDigest / exitDigest / preferencesDigest
 *                                          one line per tab for the Overview
 */
import type {
  CountryMarkRow,
  CountryViewMeantFor,
  CountryViewOrigin,
  CountryViewTotals,
} from '../../../../../shared/contracts/edges';
import { protocolLine } from '../lib/format';

export const COUNTRY_TABS = [
  // `overview` (no `?tab=`): what a member here gets, then the evidence.
  { id: 'overview', label: 'Members get' },
  { id: 'addresses', label: 'Addresses' },
  { id: 'snis', label: 'SNIs' },
  { id: 'reachability', label: 'Reachability' },
  { id: 'preferences', label: 'Preferences' },
] as const;
/** Under the tab bar's "More". */
export const COUNTRY_MORE = [
  { id: 'lists', label: 'Country lists' },
  { id: 'checks', label: 'Checks from here' },
] as const;
export type CountryTab = (typeof COUNTRY_TABS)[number]['id'] | (typeof COUNTRY_MORE)[number]['id'];

const ALL_TABS: readonly { id: CountryTab; label: string }[] = [...COUNTRY_TABS, ...COUNTRY_MORE];

export function countryTabOf(raw: string | null | undefined): CountryTab {
  if (raw === 'exit') return 'preferences';
  return ALL_TABS.find((t) => t.id === raw)?.id ?? 'overview';
}

export const countryTabLabel = (id: CountryTab): string =>
  ALL_TABS.find((t) => t.id === id)?.label ?? id;

/** The old sections and the tab each became (Summary is the Overview: no `tab`). */
const SECTION_TO_TAB: Record<string, CountryTab | null> = {
  summary: null,
  addresses: 'addresses',
  snis: 'snis',
  lists: 'lists',
  probes: 'reachability',
  checks: 'checks',
  exit: 'preferences',
};

/**
 * An old country query with `section` made `tab` (in its place). A `tab`
 * already there wins; Summary and an unknown section are dropped, which
 * opens the Overview. Other params are kept, in order.
 */
export function countrySearch(search: string): string {
  const params = new URLSearchParams(search);
  if (!params.has('section')) return search;
  const tab = SECTION_TO_TAB[params.get('section') ?? ''] ?? null;
  const out = new URLSearchParams();
  for (const [k, v] of params) {
    if (k !== 'section') out.append(k, v);
    else if (tab && !params.has('tab')) out.append('tab', tab);
  }
  const s = out.toString();
  return s ? `?${s}` : '';
}

export interface MarkableAddress {
  edgeId: string;
  address: string;
  /** "<node> · <transport>", for the picker. */
  where: string;
  /** This address's own mark for this country (null: none). */
  mark: 'proven' | 'blocked' | null;
}

/**
 * Every edge address on the page, once each (an address can serve several
 * transports of its node), in page order. The node itself is never marked here:
 * a mark is an operator's word about an edge or a location.
 */
export function markableAddresses(
  origins: readonly CountryViewOrigin[],
  marks: readonly CountryMarkRow[],
  country: string,
): MarkableAddress[] {
  const out: MarkableAddress[] = [];
  const seen = new Set<string>();
  for (const o of origins) {
    const node = o.label ?? o.nodeName ?? o.slug;
    for (const l of o.listeners) {
      for (const a of l.addresses) {
        if (!a.edgeId || a.kind !== 'edge' || seen.has(a.edgeId)) continue;
        seen.add(a.edgeId);
        const own = marks.find(
          (m) => m.scope === 'edge' && m.edgeId === a.edgeId && m.country === country,
        );
        out.push({
          edgeId: a.edgeId,
          address: a.address,
          where: `${node} · ${protocolLine(l)}`,
          mark: own?.state ?? null,
        });
      }
    }
  }
  return out;
}

const plural = (n: number, one: string, many: string) => (n === 1 ? one : many);

export function addressesDigest(
  totals: CountryViewTotals,
  meantFor: readonly CountryViewMeantFor[],
): string {
  const parts: string[] = [];
  const atRisk = totals.originsAtRisk;
  if (atRisk > 0)
    parts.push(
      atRisk === 1
        ? 'One node has no working address here.'
        : `${atRisk} nodes have no working address here.`,
    );
  const blocked = meantFor.filter((l) => l.blocked).length;
  if (meantFor.length === 0) parts.push('No location is set for this country.');
  else if (blocked > 0)
    parts.push(
      `${blocked} of ${meantFor.length} ${plural(meantFor.length, 'location', 'locations')} set for it ${plural(blocked, 'is', 'are')} blocked here.`,
    );
  else
    parts.push(
      `${meantFor.length} ${plural(meantFor.length, 'location is', 'locations are')} set for it.`,
    );
  return parts.join(' ');
}

export function snisDigest(totals: CountryViewTotals): string {
  const n = totals.names;
  const all = n.proven + n.blocked + n.unknown;
  if (all === 0) return 'No SNI in use.';
  return `${n.proven} ${n.proven === 1 ? 'works' : 'work'} here, ${n.blocked} blocked, ${n.unknown} not judged.`;
}

export function checksDigest(
  listed: { checkEdges: boolean; checkNamesInside: boolean; nameChecksRun?: boolean } | null,
): string {
  if (!listed) return 'Not on the censored-country list, so nothing is checked from here.';
  const edges = listed.checkEdges
    ? 'Addresses are checked from here.'
    : 'Addresses are not checked from here.';
  const snis = !listed.checkNamesInside
    ? 'SNIs are not checked from inside.'
    : listed.nameChecksRun === false
      ? 'SNI checks from inside are on, but none runs now.'
      : 'SNIs are checked from inside.';
  return `${edges} ${snis}`;
}

export function exitDigest(labels: readonly string[], steering: boolean): string {
  if (labels.length === 0) return 'Least-loaded location.';
  const list = labels.join(', then ');
  return steering ? `${list}.` : `${list} (not used: ordering by country is off).`;
}

/**
 * The Overview's line for Preferences: where new keys go and which edge
 * locations members here get first.
 */
export function preferencesDigest(
  exitLabels: readonly string[],
  edgeLabels: readonly string[],
  steering: boolean,
): string {
  const exit = exitLabels.length === 0 ? 'least loaded' : exitLabels.join(', then ');
  const edges = edgeLabels.length === 0 ? 'none set' : edgeLabels.join(', ');
  const line = `Exit: ${exit}. Address locations: ${edges}.`;
  return steering || (exitLabels.length === 0 && edgeLabels.length === 0)
    ? line
    : `${line} Not used: delivery by country is off.`;
}
