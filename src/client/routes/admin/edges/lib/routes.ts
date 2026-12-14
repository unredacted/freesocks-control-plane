/**
 * The pages that came from the old Admin -> Edges section (pure; unit-tested).
 * They live under `/admin/servers` with the Servers section's own pages
 * (../../servers/lib/routes.ts) and share its tab bar. The ONLY place these
 * paths are spelled: pages and shared components build links through
 * `edgesPaths`, the section resolves a pathname through `resolveEdgesRoute`.
 *
 *   /admin/servers                                  Overview (today: the fronted nodes and the action needed)
 *   /admin/servers/nodes?columns=technical          All origins: the Nodes table with its technical columns
 *                                                   (`edgesPaths.overview`; `?add=origin` opens "Add an origin by hand").
 *                                                   The old `/admin/servers/origins` redirects there.
 *   /admin/servers/origins/:slug                    an origin: a backend node redirects to its node page,
 *                                                   any other origin shows its edges panel here
 *   /admin/servers/origins/:slug/details            an origin's technical details (`?tab=`)
 *   /admin/servers/countries                        Countries: a card per censored country, then every address
 *                                                   against every country (`?all=1` shows every row)
 *   /admin/servers/countries/:CC[?tab=]             one country: Overview | Addresses | SNIs | Reachability,
 *                                                   and under More: Country lists | Checks from inside | Exit
 *                                                   (the old `?section=` is mapped by legacyRoutes.ts)
 *   /admin/servers/countries/reachability           Countries -> Reachability: the outside checks (sources,
 *                                                   the country x address matrix, run history, Probe now;
 *                                                   `?source=` a source, `?target=` a target's runs, `?range=`)
 *   /admin/servers/countries/lists[/:id]            Countries -> Country lists
 *   /admin/servers/snis                             SNIs: every SNI as Preferred / Usable / Blocked, seen
 *                                                   from one country (`?country=`, `?sni=` opens one in a
 *                                                   sheet). `?find=1` opens Find more SNIs over it
 *                                                   (`&list=` or `&network=` picks where)
 *   /admin/servers/snis/lists                       SNIs -> SNI lists: each list and the transports using it
 *   /admin/servers/snis/lists/:slug                 one SNI list
 *   (the old `/snis/ports`, `/snis/find[/:slug]`, `/snis/settings`, `/snis/checks` and
 *   `?settings=1` redirect)
 *   /admin/servers/providers[/:id]                  Providers (`?add=1`), one account (`?tab=`)
 *   /admin/servers/providers/templates              Providers -> All templates
 *   /admin/servers/settings                         Settings -> Everyday: about fifteen switches, one line
 *                                                   each (`?field=` marks one)
 *   /admin/servers/settings/advanced                Settings -> Advanced: every other knob, in folded
 *                                                   groups (`?group=`, `?q=`, `?changed=1`, `?field=`),
 *                                                   with Countries and SNIs among them
 *
 * The old `/admin/edges/...` addresses redirect (../../servers/lib/legacyRoutes.ts).
 *
 * Exports:
 *   EDGES_ROUTES                     pattern -> page id, in match order
 *   resolveEdgesRoute(pathname)      -> EdgesRoute (page 'not-found' when nothing matches)
 *   edgesPaths                       link builders (slug / id URL-encoded, optional search params)
 *   setupStepTarget(step, slug)      where a readiness step is done now
 *   RELAY_TABS / RelayTab            the `?tab` values of an origin's details
 */
import { matchRoute } from '../../../../lib/matchRoute';
import type { SetupStepId } from '../../../../../shared/contracts/edgeCodes';
import {
  groupOfSection,
  type LegacySettingsSection,
  type SettingsGroupId,
} from '../settings/groups';
import { isEverydayField } from '../settings/everyday';

export const RELAY_TABS = ['overview', 'edges', 'listeners', 'rotations', 'probes'] as const;
export type RelayTab = (typeof RELAY_TABS)[number];

export type EdgesRoute =
  | { page: 'home' }
  | { page: 'node'; slug: string }
  | { page: 'relay'; slug: string }
  | { page: 'providers' }
  | { page: 'provider'; id: string }
  | { page: 'templates' }
  | { page: 'reachability' }
  | { page: 'settings' }
  | { page: 'settingsAdvanced' }
  | { page: 'names' }
  | { page: 'family'; slug: string }
  | { page: 'sniLists' }
  | { page: 'countries' }
  | { page: 'country'; code: string }
  | { page: 'lists' }
  | { page: 'list'; id: string }
  | { page: 'not-found' };

const R = '/admin/servers';

export const EDGES_ROUTES = [
  [R, 'home'],
  [`${R}/origins/:slug`, 'node'],
  [`${R}/origins/:slug/details`, 'relay'],
  [`${R}/providers`, 'providers'],
  // Before `:id`: "templates" is no account.
  [`${R}/providers/templates`, 'templates'],
  [`${R}/providers/:id`, 'provider'],
  [`${R}/settings`, 'settings'],
  [`${R}/settings/advanced`, 'settingsAdvanced'],
  [`${R}/snis`, 'names'],
  [`${R}/snis/lists`, 'sniLists'],
  [`${R}/snis/lists/:slug`, 'family'],
  [`${R}/countries`, 'countries'],
  // Before `:code`: "lists" and "reachability" are no country.
  [`${R}/countries/reachability`, 'reachability'],
  [`${R}/countries/lists`, 'lists'],
  [`${R}/countries/lists/:id`, 'list'],
  [`${R}/countries/:code`, 'country'],
] as const;

export function resolveEdgesRoute(pathname: string): EdgesRoute {
  for (const [pattern, page] of EDGES_ROUTES) {
    const m = matchRoute(pattern, pathname);
    if (!m) continue;
    if (page === 'relay' || page === 'node' || page === 'family')
      return { page, slug: m.params.slug ?? '' };
    if (page === 'provider' || page === 'list') return { page, id: m.params.id ?? '' };
    if (page === 'country') {
      // An ISO 3166-1 alpha-2 code; anything else is not a country page.
      const code = (m.params.code ?? '').toUpperCase();
      return /^[A-Z]{2}$/.test(code) ? { page, code } : { page: 'not-found' };
    }
    return { page };
  }
  return { page: 'not-found' };
}

type Params = Record<string, string | null | undefined>;
function withSearch(path: string, params?: Params): string {
  if (!params) return path;
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== null && v !== undefined && v !== '') qs.set(k, v);
  }
  const s = qs.toString();
  return s ? `${path}?${s}` : path;
}

const enc = encodeURIComponent;
export const edgesPaths = {
  /**
   * The Overview tab, the section root (`?protect=1` opens the Protect-a-node sheet,
   * `?run=<id>` its progress). With `protect`, `server` (a backend's slug or id) and
   * `node` (its node uuid) preselect the node, as the Servers page links to it.
   */
  home: (params?: {
    protect?: string | null;
    run?: string | null;
    server?: string | null;
    node?: string | null;
  }) => withSearch(R, params),
  /** An origin's page (`?test=<edgeId>` opens the test card for that address). */
  node: (slug: string, params?: { test?: string | null }) =>
    withSearch(`${R}/origins/${enc(slug)}`, params),
  /**
   * A node's "Add a location" (Ways in), started on one provider account and,
   * when given, one of its locations: the account page's "Use on a node".
   */
  addLocation: (slug: string, account: string, location?: string | null) =>
    withSearch(`${R}/origins/${enc(slug)}`, {
      tab: 'ways',
      wayAction: 'location',
      wayAccount: account,
      wayLocation: location,
    }),
  /**
   * All origins: the Nodes table with its technical columns (`filter` and
   * `layer` as All origins spelled them; `new: '1'` opens "Add an origin by hand").
   */
  overview: (params?: { filter?: string; layer?: string; new?: string | null }) =>
    `${R}/nodes${originsToNodesSearch(withSearch('', params))}`,
  relay: (
    slug: string,
    params?: {
      tab?: RelayTab;
      edge?: string | null;
      rotation?: string | null;
      listener?: string | null;
    },
  ) => withSearch(`${R}/origins/${enc(slug)}/details`, params),
  /** `add: '1'` opens the add-account flow; `provider` preselects one in it. */
  providers: (params?: { add?: string | null; provider?: string | null }) =>
    withSearch(`${R}/providers`, params),
  /**
   * One account; `tab` is one of its tabs (providers/accountList.ts), `part` a
   * part of its Settings tab past the basics, `template` opens one.
   */
  provider: (id: string, params?: { tab?: string; part?: string; template?: string }) =>
    withSearch(`${R}/providers/${enc(id)}`, params),
  /** All templates, under Providers. */
  templates: (params?: { template?: string; provider?: string }) =>
    withSearch(`${R}/providers/templates`, params),
  /**
   * Countries -> Reachability (the old Probes page): `source` opens one source,
   * `target` one target's runs, `range` the outcome chart's range.
   */
  reachability: (params?: { source?: string; target?: string; range?: string }) =>
    withSearch(`${R}/countries/reachability`, params),
  /**
   * Settings. Everyday (`/settings`) without params or with a `field` that is one of
   * its rows (settings/everyday.ts); otherwise Advanced (`/settings/advanced`): one
   * `group` open, a `field` to scroll to, or a search `q`. An old card name
   * (`section`) opens the group that holds it now.
   */
  settings: (params?: {
    group?: SettingsGroupId;
    field?: string;
    q?: string;
    section?: LegacySettingsSection;
  }) => {
    const group = params?.group ?? groupOfSection(params?.section);
    const field = params?.field;
    if (!group && !params?.q && (!field || isEverydayField(field)))
      return withSearch(`${R}/settings`, { field });
    return withSearch(`${R}/settings/advanced`, { group, field, q: params?.q });
  },
  /** Settings -> Advanced, every group folded. */
  advancedSettings: () => `${R}/settings/advanced`,
  /** The SNIs tab: every SNI from one country (`country`), one open in its sheet (`sni`). */
  names: (params?: { country?: string | null; sni?: string | null }) =>
    withSearch(`${R}/snis`, params),
  /** SNIs -> SNI lists: each list and the transports using it. */
  sniLists: () => `${R}/snis/lists`,
  /** One SNI list. */
  family: (slug: string) => `${R}/snis/lists/${enc(slug)}`,
  /**
   * Find more SNIs, the guided dialog over the SNIs tab: for one SNI list
   * (`list`) or one network (`network`), or asking where first.
   */
  findNames: (params?: { list?: string | null; network?: string | null }) =>
    withSearch(`${R}/snis`, { find: '1', ...params }),
  /**
   * The Countries tab: a card per censored country and every address against
   * every country (`all: '1'` shows every row), and one country in full (`tab`
   * picks one of its tabs, ../countries/sections.ts; Overview when left out). The
   * censored-country list and Delivery are under Settings -> Advanced -> Countries.
   */
  countries: (params?: { all?: string | null }) => withSearch(`${R}/countries`, params),
  country: (code: string, params?: { tab?: string | null }) =>
    withSearch(`${R}/countries/${enc(code.toUpperCase())}`, params),
  /** Country lists: every list FCP follows, and one list. */
  lists: () => `${R}/countries/lists`,
  list: (id: string) => `${R}/countries/lists/${enc(id)}`,
};

/** Old All origins `?filter=` values and the Nodes `?show=` each became. */
const ORIGIN_FILTERS: Record<string, string> = {
  attention: 'attention',
  dark: 'dark',
  quarantined: 'quarantined',
  unpublished: 'unpublished',
};

/**
 * The old All origins query (`/admin/servers/origins`, before that
 * `/admin/edges/advanced/origins`) as the Nodes query: the technical columns
 * on, `filter` as `show` (`all` and unknown values dropped), `layer` kept
 * when it is l4 or l7, `new=1` ("New origin") as `add=origin`. Any other
 * param is kept, in order.
 */
export function originsToNodesSearch(search: string): string {
  const out = new URLSearchParams();
  out.set('columns', 'technical');
  for (const [k, v] of new URLSearchParams(search)) {
    if (k === 'columns') continue;
    if (k === 'filter') {
      const show = ORIGIN_FILTERS[v];
      if (show) out.set('show', show);
    } else if (k === 'new') {
      if (v === '1') out.set('add', 'origin');
    } else if (k === 'layer') {
      if (v === 'l4' || v === 'l7') out.set('layer', v);
    } else out.append(k, v);
  }
  return `?${out.toString()}`;
}

/**
 * Where a readiness step (`setup-status`) is done now that the step-by-step
 * wizard is gone: the origin's own page (its tabs), Providers, Templates or a
 * Settings section. Without an origin, the origin steps open "New origin".
 */
export function setupStepTarget(step: SetupStepId, slug: string | null): string {
  switch (step) {
    case 'origin':
      return slug ? edgesPaths.relay(slug) : edgesPaths.overview({ new: '1' });
    case 'relay':
      return slug
        ? edgesPaths.relay(slug, { tab: 'listeners' })
        : edgesPaths.overview({ new: '1' });
    case 'account':
      return edgesPaths.providers();
    case 'template':
      return edgesPaths.templates();
    case 'edge':
    case 'qualification':
    case 'publish':
      return slug ? edgesPaths.relay(slug, { tab: 'edges' }) : edgesPaths.overview();
    case 'rendering':
      return edgesPaths.settings({ group: 'subscriptions' });
    case 'automation':
      return edgesPaths.settings({ group: 'replacement' });
  }
}
