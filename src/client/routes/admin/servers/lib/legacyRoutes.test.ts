import { describe, expect, test } from 'vitest';
import { legacyRedirect } from './legacyRoutes';
import { resolveSectionRoute } from './routes';

/** Each old address, its search string, and where it must land. */
const RULES: ReadonlyArray<readonly [string, string, string]> = [
  // The Servers section's own moves.
  ['/admin/servers', '?instance=panel-a', '/admin/servers/nodes?backend=panel-a'],
  ['/admin/servers', '?instance=a&x=1', '/admin/servers/nodes?backend=a&x=1'],
  [
    '/admin/servers/nodes/u1',
    '?instance=p&test=e1',
    '/admin/servers/nodes/u1?backend=p&test=e1&tab=ways',
  ],
  ['/admin/servers/backends', '', '/admin/servers/settings/backends'],
  ['/admin/servers/pools', '?a=b', '/admin/servers/settings/backends?a=b&tab=pools'],
  // Mode pools, Logging privacy and Egress routes are tabs of Settings -> Backends.
  [
    '/admin/servers/settings/mode-pools',
    '?mode=m1',
    '/admin/servers/settings/backends?mode=m1&tab=pools',
  ],
  [
    '/admin/servers/settings/backends',
    '?backend=a&tools=global',
    '/admin/servers/settings/backends?backend=a&tab=logging',
  ],
  ['/admin/backend-servers', '', '/admin/servers/settings/backends'],
  ['/admin/backend-servers/', '?x=1', '/admin/servers/settings/backends?x=1'],
  ['/admin/remnawave', '', '/admin/servers/settings/backends?tab=pools'],
  ['/admin/telemetry/probes', '?range=7d', '/admin/servers/countries/reachability?range=7d'],
  // Probes is Countries -> Reachability now.
  ['/admin/servers/probes', '', '/admin/servers/countries/reachability'],
  [
    '/admin/servers/probes',
    '?target=edge:e1',
    '/admin/servers/countries/reachability?target=edge:e1',
  ],
  // A country's old sections are its tabs.
  [
    '/admin/servers/countries/IR',
    '?section=probes',
    '/admin/servers/countries/IR?tab=reachability',
  ],
  [
    '/admin/servers/countries/IR',
    '?section=addresses',
    '/admin/servers/countries/IR?tab=addresses',
  ],
  ['/admin/servers/countries/IR', '?section=snis', '/admin/servers/countries/IR?tab=snis'],
  ['/admin/servers/countries/IR', '?section=lists', '/admin/servers/countries/IR?tab=lists'],
  ['/admin/servers/countries/IR', '?section=checks', '/admin/servers/countries/IR?tab=checks'],
  ['/admin/servers/countries/IR', '?section=exit', '/admin/servers/countries/IR?tab=preferences'],
  ['/admin/servers/countries/IR', '?section=summary', '/admin/servers/countries/IR'],
  ['/admin/servers/origins', '', '/admin/servers/nodes?columns=technical'],
  [
    '/admin/servers/origins',
    '?filter=attention&layer=l7',
    '/admin/servers/nodes?columns=technical&show=attention&layer=l7',
  ],
  ['/admin/servers/origins', '?filter=all&layer=all', '/admin/servers/nodes?columns=technical'],
  ['/admin/servers/origins', '?filter=dark', '/admin/servers/nodes?columns=technical&show=dark'],
  ['/admin/servers/origins', '?new=1', '/admin/servers/nodes?columns=technical&add=origin'],
  ['/admin/servers/origins/', '?x=1', '/admin/servers/nodes?columns=technical&x=1'],
  // Settings: each old card opens the group that holds it now.
  ['/admin/servers/settings', '?section=basics', '/admin/servers/settings?group=automatic'],
  ['/admin/servers/settings', '?section=rotation', '/admin/servers/settings?group=replacement'],
  ['/admin/servers/settings', '?section=rendering', '/admin/servers/settings?group=subscriptions'],
  ['/admin/servers/settings', '?section=detector', '/admin/servers/settings?group=detection'],
  ['/admin/servers/settings', '?section=probes', '/admin/servers/settings?group=probes'],
  ['/admin/servers/settings', '?section=l7', '/admin/servers/settings?group=cdn-fronts'],
  ['/admin/servers/settings', '?section=names', '/admin/servers/settings?group=address-hostnames'],
  ['/admin/servers/settings', '?section=lists', '/admin/servers/settings?group=country-lists'],
  [
    '/admin/servers/settings',
    '?section=maintenance',
    '/admin/servers/settings?field=maintenance.pause',
  ],
  ['/admin/servers/settings', '?section=freedom', '/admin/servers/settings?group=delivery'],
  ['/admin/servers/settings', '?section=delivery', '/admin/servers/settings?group=delivery'],
  ['/admin/servers/settings', '?section=nope&q=drain', '/admin/servers/settings?q=drain'],
  [
    '/admin/servers/settings',
    '?group=probes&section=basics',
    '/admin/servers/settings?group=probes',
  ],
  // The old Edges section.
  ['/admin/edges', '', '/admin/servers/nodes?show=fronted'],
  ['/admin/edges/', '?protect=1&server=p&node=u', '/admin/servers/nodes?backend=p&front=1&node=u'],
  ['/admin/edges', '?protect=1', '/admin/servers/nodes?front=1'],
  ['/admin/edges', '?run=r1', '/admin/servers/nodes?run=r1'],
  ['/admin/edges/nodes/node-a', '?test=e1', '/admin/servers/origins/node-a?test=e1&tab=ways'],
  ['/admin/edges/advanced', '', '/admin/servers'],
  [
    '/admin/edges/advanced/origins',
    '?filter=x&layer=l7',
    '/admin/servers/nodes?columns=technical&layer=l7',
  ],
  [
    '/admin/edges/advanced/origins',
    '?filter=quarantined',
    '/admin/servers/nodes?columns=technical&show=quarantined',
  ],
  ['/admin/edges/advanced/origins', '?new=1', '/admin/servers/nodes?columns=technical&add=origin'],
  ['/admin/edges/advanced/relays', '', '/admin/servers/nodes?columns=technical'],
  ['/admin/edges/setup', '', '/admin/servers/nodes?columns=technical'],
  ['/admin/edges/setup', '?relay=r a', '/admin/servers/origins/r%20a/details'],
  ['/admin/edges/relays/relay-a', '', '/admin/servers/origins/relay-a/details'],
  [
    '/admin/edges/relays/relay-a',
    '?tab=edges&edge=e1',
    '/admin/servers/origins/relay-a/details?tab=edges&edge=e1',
  ],
  ['/admin/edges/providers', '?edit=new&provider=p', '/admin/servers/providers?add=1&provider=p'],
  ['/admin/edges/providers', '', '/admin/servers/providers'],
  ['/admin/servers/providers', '?edit=new', '/admin/servers/providers?add=1'],
  ['/admin/servers/providers', '?provider=p&edit=new', '/admin/servers/providers?provider=p&add=1'],
  // An account page's old six tabs are Overview | Locations | Settings now.
  [
    '/admin/edges/providers/acc1',
    '?tab=inventory',
    '/admin/servers/providers/acc1?tab=settings&part=inventory',
  ],
  [
    '/admin/servers/providers/acc1',
    '?tab=countries',
    '/admin/servers/providers/acc1?tab=locations',
  ],
  [
    '/admin/servers/providers/acc1',
    '?tab=credentials',
    '/admin/servers/providers/acc1?tab=settings',
  ],
  [
    '/admin/servers/providers/acc1',
    '?tab=templates&template=t1',
    '/admin/servers/providers/acc1?tab=settings&template=t1&part=templates',
  ],
  ['/admin/edges/providers/acc1', '', '/admin/servers/providers/acc1'],
  ['/admin/edges/templates', '?template=t1', '/admin/servers/providers/templates?template=t1'],
  // The templates page itself lands a provider on its account's Templates tab (templates/list.ts).
  [
    '/admin/edges/templates',
    '?provider=p&template=t1',
    '/admin/servers/providers/templates?provider=p&template=t1',
  ],
  ['/admin/edges/probes', '?target=t', '/admin/servers/countries/reachability?target=t'],
  ['/admin/edges/settings', '', '/admin/servers/settings'],
  ['/admin/edges/settings', '?section=delivery', '/admin/servers/settings?group=delivery'],
  ['/admin/edges/settings', '?section=rotation', '/admin/servers/settings?group=replacement'],
  // The SNIs tab's Settings view is a sheet now; Ports is SNI lists; Find more is a dialog.
  ['/admin/servers/snis/checks', '', '/admin/servers/settings?group=snis'],
  ['/admin/servers/snis/settings', '', '/admin/servers/settings?group=snis'],
  ['/admin/servers/snis/settings', '?country=IR', '/admin/servers/settings?country=IR&group=snis'],
  // Everyday and Advanced were two pages; Settings is one page again, with the same query.
  ['/admin/servers/settings/advanced', '', '/admin/servers/settings'],
  ['/admin/servers/settings/advanced', '?group=probes', '/admin/servers/settings?group=probes'],
  ['/admin/servers/settings/advanced', '?changed=1', '/admin/servers/settings?changed=1'],
  [
    '/admin/servers/settings/advanced',
    '?field=burnedDrainMinutes',
    '/admin/servers/settings?field=burnedDrainMinutes',
  ],
  [
    '/admin/servers/settings/advanced',
    '?section=rotation',
    '/admin/servers/settings?group=replacement',
  ],
  [
    '/admin/servers/settings',
    '?group=maintenance',
    '/admin/servers/settings?field=maintenance.pause',
  ],
  [
    '/admin/edges/settings',
    '?field=manage.observe',
    '/admin/servers/settings?field=manage.observe',
  ],
  [
    '/admin/edges/settings',
    '?section=maintenance',
    '/admin/servers/settings?field=maintenance.pause',
  ],
  // The SNI settings sheet and the censored-country editor are Settings groups.
  ['/admin/servers/snis', '?settings=1', '/admin/servers/settings?group=snis'],
  [
    '/admin/servers/snis',
    '?country=IR&settings=1',
    '/admin/servers/settings?country=IR&group=snis',
  ],
  ['/admin/servers/countries', '?manage=1', '/admin/servers/settings?group=countries'],
  ['/admin/servers/snis/ports', '', '/admin/servers/snis/lists'],
  ['/admin/servers/snis/find', '', '/admin/servers/snis?find=1'],
  ['/admin/servers/snis/find/net-a', '', '/admin/servers/snis?find=1&network=net-a'],
  ['/admin/servers/snis/find/net%20b', '', '/admin/servers/snis?find=1&network=net+b'],
  ['/admin/edges/names', '', '/admin/servers/snis'],
  ['/admin/edges/names/fam-a', '', '/admin/servers/snis/lists/fam-a'],
  // An SNI list may be called "find": it never lands on Find more.
  ['/admin/edges/names/find', '', '/admin/servers/snis/lists/find'],
  ['/admin/edges/find-names', '', '/admin/servers/snis?find=1'],
  ['/admin/edges/find-names/net-a', '', '/admin/servers/snis?find=1&network=net-a'],
  ['/admin/edges/countries', '', '/admin/servers/countries'],
  ['/admin/edges/countries/IR', '', '/admin/servers/countries/IR'],
  ['/admin/edges/countries/IR', '?section=probes', '/admin/servers/countries/IR?tab=reachability'],
  ['/admin/edges/countries/lists', '', '/admin/servers/countries/lists'],
  ['/admin/edges/countries/lists/l1', '', '/admin/servers/countries/lists/l1'],
];

describe('every moved address lands on its new page', () => {
  test.each(RULES)('%s%s -> %s', (path, search, to) => {
    expect(legacyRedirect(path, search)).toBe(to);
  });

  test('every target is a real page of the section', () => {
    for (const [path, search] of RULES) {
      const to = legacyRedirect(path, search)!;
      const r = resolveSectionRoute(to.split('?')[0]!);
      expect(r.route.page, to).not.toBe('not-found');
      // A target is never itself moved (no chains, no loops).
      const [p, q = ''] = to.split('?');
      expect(legacyRedirect(p!, q ? `?${q}` : ''), to).toBeNull();
    }
  });
});

describe('addresses that did not move', () => {
  test.each([
    ['/admin/servers', ''],
    ['/admin/servers', '?protect=1'],
    ['/admin/servers/nodes', '?backend=a'],
    ['/admin/servers/nodes/u1', '?backend=a'],
    ['/admin/servers/providers', '?add=1&provider=p'],
    ['/admin/servers/providers', '?edit=other'],
    ['/admin/servers/providers/acc1', '?tab=locations'],
    ['/admin/servers/providers/acc1', '?tab=settings&part=templates'],
    ['/admin/servers/providers/templates', '?tab=templates'],
    ['/admin/servers/nodes', '?columns=technical'],
    ['/admin/servers/origins/o1', ''],
    ['/admin/servers/origins/o1/details', '?tab=edges'],
    ['/admin/servers/settings', ''],
    ['/admin/servers/settings', '?group=probes'],
    ['/admin/servers/settings', '?changed=1'],
    ['/admin/servers/settings', '?q=drain'],
    ['/admin/servers/settings', '?field=burnedDrainMinutes'],
    ['/admin/servers/settings/backends', '?tab=pools&mode=m1'],
    ['/admin/servers/settings', '?field=manage.enabled'],
    ['/admin/servers/snis', '?find=1'],
    ['/admin/servers/countries', '?all=1'],
    ['/admin/servers/countries', ''],
    ['/admin/servers/countries/IR', '?tab=snis'],
    ['/admin/servers/countries/reachability', '?source=globalping'],
    ['/admin/servers/countries/lists', '?section=x'],
    ['/admin/servers/settings', '?field=drainMinutes'],
    ['/admin/connection-modes', ''],
    ['/admin/settings', ''],
    ['/admin', ''],
    ['/admin/edgesx', ''],
    // Not a page the old section had: not found, not guessed.
    ['/admin/edges/nope', ''],
  ])('%s%s stays', (path, search) => {
    expect(legacyRedirect(path, search)).toBeNull();
  });
});
