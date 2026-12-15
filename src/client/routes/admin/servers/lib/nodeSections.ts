/**
 * The tabs of a node's page (pure; unit-tested in nodeSections.test.ts).
 *
 * A backend node (`/admin/servers/nodes/:uuid`) and an origin added by hand
 * (`/admin/servers/origins/:slug`) share one shell (servers/node/NodeShell.svelte):
 * a header, then the tabs
 *
 *   Overview | Addresses (id `ways`) | Transports | Checks | Activity | Advanced
 *
 * An origin added by hand has no Transports (it serves no transport of its own).
 *
 * URL state: `?tab=` (overview | ways | transports | checks | activity |
 * advanced; none is Overview), `?part=` the Advanced menu entry. Drawers open
 * on any tab: `?edge=<id>` (an address), `?rotation=<id>` (a replacement);
 * `?listener=<key>` rings one transport in Advanced, Transports raw;
 * `?test=<edgeId>` the test card on Ways in; `?run=<id>` a fronting run's
 * progress on Overview; `?front=1` the Front a node sheet.
 *
 * Older addresses land on the right tab through `nodeSearch` (legacyRoutes.ts
 * applies it before anything renders):
 *
 *   ?section=summary             -> Overview
 *   ?section=addresses           -> Ways in
 *   ?section=transports|snis|modes -> Transports
 *   ?section=activity            -> Activity
 *   ?section=details[&tab=T]     -> Advanced, or T's new home (below)
 *   the old origin details tabs  (?tab=edges|listeners|rotations|probes):
 *     edges -> Ways in, listeners -> Advanced / Transports raw,
 *     rotations -> Advanced / Replacements, probes -> Checks,
 *     overview (inside the details fold) -> Advanced
 *   no tab, with ?edge= or ?test= or ?front=1 -> Ways in; ?rotation= -> Advanced /
 *     Replacements; ?listener= -> Advanced / Transports raw
 *
 * The old origin details address (`/admin/servers/origins/:slug/details`)
 * needs the node lookup to know where to go, so its page component redirects
 * (../../edges/RelayPage.svelte) with `detailsSearch`: its Overview tab lands
 * on Overview, any other tab where `nodeSearch` puts it, no tab on Advanced.
 */
import { RELAY_TABS, type RelayTab } from '../../edges/lib/routes';

export const NODE_TABS = [
  'overview',
  'ways',
  'transports',
  'checks',
  'activity',
  'advanced',
] as const;
export type NodeTab = (typeof NODE_TABS)[number];

export const TAB_LABELS: Record<NodeTab, string> = {
  overview: 'Overview',
  ways: 'Addresses',
  transports: 'Transports',
  checks: 'Checks',
  activity: 'Activity',
  advanced: 'Advanced',
};

/** The tabs an origin added by hand has (it serves no transport of its own). */
export const ORIGIN_TABS: readonly NodeTab[] = [
  'overview',
  'ways',
  'checks',
  'activity',
  'advanced',
];

export const ADVANCED_PARTS = [
  'identity',
  'hosts',
  'transports',
  'replacements',
  'apps',
  'overrides',
  'logging',
  'remove',
] as const;
export type AdvancedPart = (typeof ADVANCED_PARTS)[number];

export const PART_LABELS: Record<AdvancedPart, string> = {
  identity: 'Identity',
  hosts: 'Backend addresses',
  transports: 'Profile and groups',
  replacements: 'Replacements',
  apps: 'What apps receive',
  overrides: 'Overrides',
  logging: 'Logging and egress',
  remove: 'Pause or remove',
};

/** The tab `raw` names among `allowed`, else Overview. */
export function parseTab(
  raw: string | null | undefined,
  allowed: readonly NodeTab[] = NODE_TABS,
): NodeTab {
  return (allowed as readonly string[]).includes(raw ?? '') ? (raw as NodeTab) : 'overview';
}

export const parsePart = (raw: string | null | undefined): AdvancedPart =>
  (ADVANCED_PARTS as readonly string[]).includes(raw ?? '') ? (raw as AdvancedPart) : 'identity';

type Place = { tab: NodeTab; part?: AdvancedPart };

/** Where each tab of the old origin details lives now. */
const RELAY_TAB_HOME: Record<RelayTab, Place> = {
  overview: { tab: 'advanced' },
  edges: { tab: 'ways' },
  listeners: { tab: 'advanced', part: 'transports' },
  rotations: { tab: 'advanced', part: 'replacements' },
  probes: { tab: 'checks' },
};

/** Where each section of the old one-scroll page lives now. */
const SECTION_HOME: Record<string, Place> = {
  summary: { tab: 'overview' },
  addresses: { tab: 'ways' },
  transports: { tab: 'transports' },
  snis: { tab: 'transports' },
  modes: { tab: 'transports' },
  activity: { tab: 'activity' },
  details: { tab: 'advanced' },
};

const isRelayTab = (v: string | null): v is RelayTab =>
  !!v && (RELAY_TABS as readonly string[]).includes(v);
const isNodeTab = (v: string | null): v is NodeTab =>
  !!v && (NODE_TABS as readonly string[]).includes(v);

/** The place an old query names, or null when it is already the tabs' own. */
function oldPlace(params: URLSearchParams): Place | null {
  const section = params.get('section');
  const tab = params.get('tab');
  if (section !== null) {
    if (section === 'details' && isRelayTab(tab)) return RELAY_TAB_HOME[tab];
    return SECTION_HOME[section] ?? (isNodeTab(tab) ? { tab } : { tab: 'overview' });
  }
  // `overview` is a tab of both: as a node tab it stays.
  if (isRelayTab(tab) && tab !== 'overview') return RELAY_TAB_HOME[tab];
  if (isNodeTab(tab)) return null;
  // No tab (or one nobody knows): a drawer or card the old page opened says where.
  if (
    params.get('edge') ||
    params.get('test') ||
    params.get('wayAction') ||
    params.get('front') === '1'
  )
    return { tab: 'ways' };
  if (params.get('rotation')) return { tab: 'advanced', part: 'replacements' };
  if (params.get('listener')) return { tab: 'advanced', part: 'transports' };
  return tab !== null ? { tab: 'overview' } : null;
}

/**
 * A node page query in the tabs' own terms, or null when it already is one.
 * `section` goes, `tab` (and `part` in Advanced) say where; every other param
 * is kept, in order. Overview is no `tab` at all.
 */
export function nodeSearch(search: string): string | null {
  const params = new URLSearchParams(search);
  const place = oldPlace(params);
  if (!place) return null;
  const out = new URLSearchParams();
  for (const [k, v] of params) {
    if (k === 'section' || k === 'tab') continue;
    if (k === 'part' && (place.part || place.tab !== 'advanced')) continue;
    out.append(k, v);
  }
  if (place.tab !== 'overview') out.set('tab', place.tab);
  if (place.part) out.set('part', place.part);
  const s = out.toString();
  return s ? `?${s}` : '';
}

/**
 * The old origin details query as the node page's: `tab=overview` lands on
 * Overview, any other known tab where `nodeSearch` puts it, no tab (or an
 * unknown one) on Advanced. `edge`, `rotation`, `listener`, `test` and
 * anything else are kept, in order.
 */
export function detailsSearch(search: string): string {
  const params = new URLSearchParams(search);
  const tab = params.get('tab');
  const rest = new URLSearchParams();
  for (const [k, v] of params) if (k !== 'tab' && k !== 'section') rest.append(k, v);
  if (tab === 'overview') {
    const s = rest.toString();
    return s ? `?${s}` : '';
  }
  const old = new URLSearchParams([['section', 'details']]);
  if (isRelayTab(tab)) old.set('tab', tab);
  for (const [k, v] of rest) old.append(k, v);
  return nodeSearch(`?${old.toString()}`) ?? '';
}

/** `path` with `search` (a `?a=b` string, or empty) joined onto any query it already has. */
export function joinSearch(path: string, search: string): string {
  const extra = search.replace(/^\?/, '');
  if (!extra) return path;
  return `${path}${path.includes('?') ? '&' : '?'}${extra}`;
}

/** `path` with `search` changed by `patch` (a value sets, null removes); other params kept, in order. */
export function patchSearch(
  path: string,
  search: string,
  patch: Record<string, string | null>,
): string {
  const params = new URLSearchParams(search);
  for (const [k, v] of Object.entries(patch)) {
    if (v === null || v === '') params.delete(k);
    else params.set(k, v);
  }
  const qs = params.toString();
  return qs ? `${path}?${qs}` : path;
}

/**
 * The params a tab change drops: what belongs to the tab being left (Advanced's
 * part, a ringed transport, a test card, Ways in's open address and country). Drawers (`edge`, `rotation`) and a
 * run stay open across tabs, so the tab is always named, Overview too: a bare
 * `?edge=` is an old address and would land on Ways in.
 */
export function tabPatch(to: NodeTab): Record<string, string | null> {
  return {
    tab: to,
    part: null,
    listener: null,
    test: null,
    wayAction: null,
    address: null,
    seen: null,
  };
}
