/**
 * Every moved Servers address and where it lives now (pure; unit-tested in
 * legacyRoutes.test.ts, one test per rule). AdminRouter replaces a moved
 * address with its new one before anything renders. The search string is kept
 * unless a rule says otherwise. The server builds admin links only in alerts
 * (convex/lib/alertMessages.ts `adminPaths`), which spell the new addresses;
 * an alert sent before the move lands here and is redirected.
 *
 *   /admin/servers?instance=X              -> /admin/servers/nodes?backend=X (the root is Overview now)
 *   /admin/servers/nodes/:uuid?instance=X  -> the same page, ?backend=X
 *   /admin/servers/backends, /admin/backend-servers -> /admin/servers/settings/backends
 *   /admin/servers/settings/backends?tools=global   -> the same page, ?tab=logging (logging and egress are tabs now)
 *   /admin/servers/pools, /admin/remnawave, /admin/servers/settings/mode-pools
 *                                          -> /admin/servers/settings/backends?tab=pools (a tab of Backends now)
 *   /admin/telemetry/probes, /admin/servers/probes, /admin/edges/probes
 *                                          -> /admin/servers/countries/reachability (Probes is a
 *                                             sub-view of Countries now, called Reachability)
 *   /admin/servers/countries/:CC?section=S -> the same page, ?tab=<S's tab> (`countrySearch`: summary
 *                                             is the Overview, probes is Reachability)
 *   /admin/servers/origins (All origins)   -> /admin/servers/nodes?columns=technical (`originsToNodesSearch`:
 *                                             ?filter= -> ?show=, ?layer= kept, ?new=1 -> ?add=origin)
 *   /admin/edges                           -> /admin/servers/nodes?show=fronted (the old Edges home listed the fronted nodes);
 *                                             ?protect=1[&server=&node=] -> /admin/servers/nodes?front=1[&backend=&node=],
 *                                             ?run=ID -> /admin/servers/nodes?run=ID
 *   /admin/edges/nodes/:slug               -> /admin/servers/origins/:slug
 *   /admin/edges/advanced                  -> /admin/servers
 *   /admin/edges/advanced/origins, /admin/edges/advanced/relays -> as /admin/servers/origins
 *   /admin/edges/setup[?relay=S]           -> S's details, else as /admin/servers/origins
 *   /admin/edges/relays/:slug              -> /admin/servers/origins/:slug/details
 *   /admin/edges/providers[/:id]           -> /admin/servers/providers[/:id]
 *   /admin/{edges,servers}/providers?edit=new -> /admin/servers/providers?add=1 (the add-account flow)
 *   /admin/edges/templates                 -> /admin/servers/providers/templates (with ?provider=P
 *                                             that page lands on P's first account, Templates tab)
 *   /admin/edges/settings, /admin/servers/settings/advanced (Everyday and Advanced were two pages)
 *                                          -> /admin/servers/settings (same query: one page holds both now)
 *   .../settings?section=S                 -> /admin/servers/settings?group=<S's group> (an unknown
 *                                             S is dropped)
 *   .../settings?group=maintenance | ?section=maintenance
 *                                          -> /admin/servers/settings?field=maintenance.pause (a Common line)
 *   /admin/servers/snis/settings, /admin/servers/snis/checks, /admin/servers/snis?settings=1
 *                                          -> /admin/servers/settings?group=snis
 *   /admin/servers/countries?manage=1      -> /admin/servers/settings?group=countries
 *   /admin/servers/snis/ports              -> /admin/servers/snis/lists (SNI lists, each with its transports)
 *   /admin/servers/snis/find[/:slug], /admin/edges/find-names[/:slug]
 *                                          -> /admin/servers/snis?find=1[&network=:slug] (Find more SNIs,
 *                                             a guided dialog now)
 *   /admin/edges/names                     -> /admin/servers/snis
 *   /admin/edges/names/:slug               -> /admin/servers/snis/lists/:slug
 *   /admin/edges/countries[/...]           -> /admin/servers/countries[/...] (a country's ?section= as above)
 *   /admin/servers/nodes/:uuid, /admin/servers/origins/:slug with the old one-scroll
 *     query (?section=, the origin details ?tab=edges|listeners|rotations|probes, or a
 *     bare ?edge= / ?rotation= / ?listener= / ?test= / ?front=1)
 *                                          -> the same page at its tab (nodeSections.ts `nodeSearch`)
 *   /admin/servers/providers/:id?tab=countries|templates|inventory|credentials
 *                                          -> the same page at Locations or Settings (+ ?part=templates|inventory;
 *                                             accountList.ts `accountSearch`), also after the /admin/edges move
 */
import { edgesPaths, originsToNodesSearch } from '../../edges/lib/routes';
import { accountSearch } from '../../edges/providers/accountList';
import { countrySearch } from '../../edges/countries/sections';
import { groupOfSection } from '../../edges/settings/groups';
import { nodeSearch } from './nodeSections';
import { serversPaths } from './routes';

/** `search` with `from` renamed to `to` (other params kept, in order). */
function renameParam(search: string, from: string, to: string): string {
  const params = new URLSearchParams(search);
  if (!params.has(from)) return search;
  const out = new URLSearchParams();
  for (const [k, v] of params) out.append(k === from ? to : k, v);
  const s = out.toString();
  return s ? `?${s}` : '';
}

/** The add-account flow was `?edit=new`; it is `?add=1` now (other params kept, in order). */
function editNewToAdd(search: string): string {
  const params = new URLSearchParams(search);
  if (params.get('edit') !== 'new') return search;
  const out = new URLSearchParams();
  for (const [k, v] of params) {
    if (k === 'edit') out.append('add', '1');
    else out.append(k, v);
  }
  return `?${out.toString()}`;
}

/**
 * The old Edges home listed the fronted nodes and held the protect sheet: the
 * Nodes tab does both now. `?protect=1` opens the sheet there (`server` becomes
 * `backend`, `node` stays), `?run=` a run's progress; plain, the fronted nodes.
 */
function edgesHomeRedirect(search: string): string {
  const params = new URLSearchParams(search);
  const run = params.get('run');
  if (run) return serversPaths.nodes({ run });
  if (params.get('protect') === '1')
    return serversPaths.nodes({
      front: '1',
      backend: params.get('server') ?? undefined,
      node: params.get('node') ?? undefined,
    });
  return serversPaths.nodes({ show: 'fronted' });
}

/**
 * `search` with the old Settings card (`section`) made the group that holds it
 * now (`group`, in its place). A `group` already there wins; an unknown card
 * is dropped, which shows every group.
 */
function sectionToGroup(search: string): string {
  const params = new URLSearchParams(search);
  const section = params.get('section');
  const group = groupOfSection(section);
  const out = new URLSearchParams();
  for (const [k, v] of params) {
    if (k !== 'section') out.append(k, v);
    else if (group && !params.has('group')) out.append('group', group);
  }
  const s = out.toString();
  return s ? `?${s}` : '';
}

/**
 * Settings is one page (the Everyday and Advanced pages before it, the
 * one-page Settings with its cards before those): an old `section` opens the
 * group that holds it, the old Maintenance card is the pause line. Null when
 * the address needs no change.
 */
function settingsRedirect(search: string, always: boolean): string | null {
  let mapped = sectionToGroup(search);
  const p = new URLSearchParams(mapped);
  // The old Maintenance card (and alerts sent before the move) is Everyday's pause line now.
  if (
    p.get('group') === 'maintenance' ||
    new URLSearchParams(search).get('section') === 'maintenance'
  ) {
    p.delete('group');
    p.set('field', 'maintenance.pause');
    mapped = `?${p.toString()}`;
  }
  return always || mapped !== search ? `${edgesPaths.settings()}${mapped}` : null;
}

/** `search` without `drop`, with `group` set (an old view that is a Settings group now). */
function toSettingsGroup(search: string, drop: string, group: string): string {
  const params = new URLSearchParams(search);
  params.delete(drop);
  params.set('group', group);
  return `${edgesPaths.settings()}?${params.toString()}`;
}

/** One country's page (a two-letter code; `lists` and `reachability` are no country). */
const COUNTRY_PAGE = /^\/admin\/servers\/countries\/[A-Za-z]{2}$/;

/** `search` with these params set (after the ones it has, which they replace). */
function withParams(search: string, set: Record<string, string>): string {
  const params = new URLSearchParams(search);
  for (const [k, v] of Object.entries(set)) params.set(k, v);
  return `?${params.toString()}`;
}

/**
 * Find more was a page (every network) with a page per network; it is a
 * dialog over the SNIs tab now, the network picked when the address named one.
 */
function findRedirect(rest: string, search: string): string | null {
  const m = /^(?:\/([^/]+))?$/.exec(rest);
  if (!m) return null;
  const network = m[1] ? decodeURIComponent(m[1]) : null;
  return `${edgesPaths.names()}${withParams(search, network ? { find: '1', network } : { find: '1' })}`;
}

/** Old Edges prefixes that only changed their prefix: old -> new, most specific first. */
const PREFIXES: ReadonlyArray<readonly [string, string]> = [
  ['/admin/edges/names', '/admin/servers/snis'],
  ['/admin/edges/countries', '/admin/servers/countries'],
  ['/admin/edges/providers', '/admin/servers/providers'],
  ['/admin/edges/nodes', '/admin/servers/origins'],
];

const NODE_PAGE = /^\/admin\/servers\/(nodes|origins)\/[^/?]+$/;
/** One provider account's page (not All templates, which shares the prefix). */
const ACCOUNT_PAGE = /^\/admin\/servers\/providers\/(?!templates$)[^/?]+$/;

/** The new address of a moved page, or null when `pathname` did not move. */
export function legacyRedirect(pathname: string, search = ''): string | null {
  const to = movedTo(pathname, search);
  if (!to) return null;
  // A page that moved onto a node page lands on its tab in the same move (no chains).
  const q = to.indexOf('?');
  const path = q === -1 ? to : to.slice(0, q);
  if (ACCOUNT_PAGE.test(path) && q !== -1) {
    const tabbed = accountSearch(to.slice(q));
    return tabbed === null ? to : `${path}${tabbed}`;
  }
  if (!NODE_PAGE.test(path) || q === -1) return to;
  const tabbed = nodeSearch(to.slice(q));
  return tabbed === null ? to : `${path}${tabbed}`;
}

function movedTo(pathname: string, search: string): string | null {
  const path = pathname.replace(/\/+$/, '') || '/';

  // The Servers section's own moves.
  if (path === '/admin/servers' && new URLSearchParams(search).has('instance'))
    return `${serversPaths.nodes()}${renameParam(search, 'instance', 'backend')}`;
  // A node's page: `?instance=` is `?backend=`, and the old one-scroll query lands on a tab.
  if (/^\/admin\/servers\/(nodes|origins)\/[^/]+$/.test(path)) {
    const renamed = path.startsWith('/admin/servers/nodes/')
      ? renameParam(search, 'instance', 'backend')
      : search;
    const tabbed = nodeSearch(renamed);
    if (tabbed !== null) return `${path}${tabbed}`;
    if (renamed !== search) return `${path}${renamed}`;
  }
  // A provider account's page: its old six tabs are three now.
  if (ACCOUNT_PAGE.test(path)) {
    const tabbed = accountSearch(search);
    if (tabbed !== null) return `${path}${tabbed}`;
  }
  if (path === '/admin/servers/backends' || path === '/admin/backend-servers')
    return `${serversPaths.backends()}${search}`;
  if (
    path === '/admin/servers/pools' ||
    path === '/admin/remnawave' ||
    path === '/admin/servers/settings/mode-pools'
  )
    return `${serversPaths.backends()}${withParams(search, { tab: 'pools' })}`;
  // Logging and egress were shown under the backend list on demand; they are tabs now.
  if (
    path === '/admin/servers/settings/backends' &&
    new URLSearchParams(search).get('tools') === 'global'
  ) {
    const params = new URLSearchParams(search);
    params.delete('tools');
    if (!params.has('tab')) params.set('tab', 'logging');
    return `${serversPaths.backends()}?${params.toString()}`;
  }
  if (
    path === '/admin/telemetry/probes' ||
    path === '/admin/servers/probes' ||
    path === '/admin/edges/probes'
  )
    return `${edgesPaths.reachability()}${search}`;
  // A country's old sections are its tabs now.
  if (COUNTRY_PAGE.test(path) && new URLSearchParams(search).has('section'))
    return `${path}${countrySearch(search)}`;
  if (path === '/admin/servers/providers' && new URLSearchParams(search).get('edit') === 'new')
    return `${edgesPaths.providers()}${editNewToAdd(search)}`;
  // All origins is the Nodes table with its technical columns now.
  if (path === '/admin/servers/origins')
    return `${serversPaths.nodes()}${originsToNodesSearch(search)}`;
  if (path === '/admin/servers/snis/checks' || path === '/admin/servers/snis/settings')
    return toSettingsGroup(search, 'settings', 'snis');
  // The SNI settings sheet and the censored-country editor are Settings groups now.
  if (path === '/admin/servers/snis' && new URLSearchParams(search).get('settings') === '1')
    return toSettingsGroup(search, 'settings', 'snis');
  if (path === '/admin/servers/countries' && new URLSearchParams(search).get('manage') === '1')
    return toSettingsGroup(search, 'manage', 'countries');
  if (path === '/admin/servers/snis/ports') return `${edgesPaths.sniLists()}${search}`;
  if (path === '/admin/servers/snis/find' || path.startsWith('/admin/servers/snis/find/'))
    return findRedirect(path.slice('/admin/servers/snis/find'.length), search);
  if (path === '/admin/servers/settings') return settingsRedirect(search, false);
  if (path === '/admin/servers/settings/advanced') return settingsRedirect(search, true);

  // The old Edges section, page by page.
  if (path !== '/admin/edges' && !path.startsWith('/admin/edges/')) return null;
  if (path === '/admin/edges') return edgesHomeRedirect(search);
  if (path === '/admin/edges/advanced') return `${edgesPaths.home()}${search}`;
  if (path === '/admin/edges/advanced/origins' || path === '/admin/edges/advanced/relays')
    return `${serversPaths.nodes()}${originsToNodesSearch(search)}`;
  if (path === '/admin/edges/setup') {
    const relay = new URLSearchParams(search).get('relay');
    return relay ? edgesPaths.relay(relay) : edgesPaths.overview();
  }
  const relay = /^\/admin\/edges\/relays\/([^/]+)$/.exec(path);
  if (relay) return `/admin/servers/origins/${relay[1]}/details${search}`;
  if (path === '/admin/edges/providers') return `${edgesPaths.providers()}${editNewToAdd(search)}`;
  if (path === '/admin/edges/templates') return `${edgesPaths.templates()}${search}`;
  if (path === '/admin/edges/settings') return settingsRedirect(search, true);
  if (path === '/admin/edges/find-names' || path.startsWith('/admin/edges/find-names/'))
    return findRedirect(path.slice('/admin/edges/find-names'.length), search);
  // One SNI list: its own namespace now, so a list called "find" stays a list.
  const list = /^\/admin\/edges\/names\/([^/]+)$/.exec(path);
  if (list) return `/admin/servers/snis/lists/${list[1]}${search}`;
  for (const [from, to] of PREFIXES) {
    if (path === from || path.startsWith(`${from}/`)) {
      const moved = `${to}${path.slice(from.length)}`;
      // No chains: an old country address lands on its tab at once.
      return `${moved}${COUNTRY_PAGE.test(moved) ? countrySearch(search) : search}`;
    }
  }
  return null;
}
