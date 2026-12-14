import { describe, expect, test } from 'vitest';
import {
  ADVANCED_PARTS,
  NODE_TABS,
  ORIGIN_TABS,
  PART_LABELS,
  TAB_LABELS,
  detailsSearch,
  joinSearch,
  nodeSearch,
  parsePart,
  parseTab,
  patchSearch,
  tabPatch,
} from './nodeSections';
import { legacyRedirect } from './legacyRoutes';

describe('node page tabs', () => {
  test('the tabs, in order, and the shorter set of an origin added by hand', () => {
    expect(NODE_TABS.map((t) => TAB_LABELS[t])).toEqual([
      'Overview',
      'Addresses',
      'Transports',
      'Checks',
      'Activity',
      'Advanced',
    ]);
    expect(ORIGIN_TABS).toEqual(['overview', 'ways', 'checks', 'activity', 'advanced']);
  });

  test('the Advanced menu, in order', () => {
    expect(ADVANCED_PARTS.map((p) => PART_LABELS[p])).toEqual([
      'Identity',
      'Backend addresses',
      'Profile and groups',
      'Replacements',
      'What apps receive',
      'Overrides',
      'Logging and egress',
      'Pause or remove',
    ]);
  });

  test('parseTab keeps known tabs, else Overview; an origin has no Transports', () => {
    expect(parseTab('ways')).toBe('ways');
    expect(parseTab('advanced')).toBe('advanced');
    expect(parseTab('nope')).toBe('overview');
    expect(parseTab(null)).toBe('overview');
    expect(parseTab('transports', ORIGIN_TABS)).toBe('overview');
    expect(parseTab('checks', ORIGIN_TABS)).toBe('checks');
  });

  test('parsePart keeps known parts, else Identity', () => {
    expect(parsePart('hosts')).toBe('hosts');
    expect(parsePart('remove')).toBe('remove');
    expect(parsePart('x')).toBe('identity');
    expect(parsePart(undefined)).toBe('identity');
  });

  test('a tab change names the tab (Overview too) and drops what belonged to the old one', () => {
    expect(tabPatch('overview')).toEqual({
      tab: 'overview',
      part: null,
      listener: null,
      test: null,
      wayAction: null,
      address: null,
      seen: null,
    });
    expect(tabPatch('activity').tab).toBe('activity');
    expect(patchSearch('/n', '?tab=ways&address=e2&seen=IR', tabPatch('checks'))).toBe(
      '/n?tab=checks',
    );
    // A drawer stays open: the named tab keeps it from reading as an old address.
    const href = patchSearch('/n', '?backend=kc&edge=e1&tab=ways', tabPatch('overview'));
    expect(href).toBe('/n?backend=kc&edge=e1&tab=overview');
    expect(nodeSearch(href.slice(2))).toBeNull();
  });
});

describe('old node page addresses land on a tab (nodeSearch)', () => {
  test("the tabs' own queries are left alone", () => {
    expect(nodeSearch('')).toBeNull();
    expect(nodeSearch('?backend=kc')).toBeNull();
    expect(nodeSearch('?backend=kc&tab=transports')).toBeNull();
    expect(nodeSearch('?tab=overview&edge=e1')).toBeNull();
    expect(nodeSearch('?tab=advanced&part=hosts')).toBeNull();
    expect(nodeSearch('?run=r1')).toBeNull();
  });

  test('each old section', () => {
    expect(nodeSearch('?backend=kc&section=summary')).toBe('?backend=kc');
    expect(nodeSearch('?backend=kc&section=addresses')).toBe('?backend=kc&tab=ways');
    expect(nodeSearch('?section=transports')).toBe('?tab=transports');
    expect(nodeSearch('?section=snis')).toBe('?tab=transports');
    expect(nodeSearch('?section=modes')).toBe('?tab=transports');
    expect(nodeSearch('?section=activity')).toBe('?tab=activity');
    expect(nodeSearch('?section=details')).toBe('?tab=advanced');
    expect(nodeSearch('?section=nope')).toBe('');
  });

  test('the details fold at one of its tabs', () => {
    expect(nodeSearch('?section=details&tab=overview')).toBe('?tab=advanced');
    expect(nodeSearch('?section=details&tab=edges&edge=e1')).toBe('?edge=e1&tab=ways');
    expect(nodeSearch('?section=details&tab=listeners&listener=a')).toBe(
      '?listener=a&tab=advanced&part=transports',
    );
    expect(nodeSearch('?section=details&tab=rotations&rotation=r9')).toBe(
      '?rotation=r9&tab=advanced&part=replacements',
    );
    expect(nodeSearch('?section=details&tab=probes')).toBe('?tab=checks');
  });

  test('an origin details tab without a section', () => {
    expect(nodeSearch('?tab=edges')).toBe('?tab=ways');
    expect(nodeSearch('?tab=listeners')).toBe('?tab=advanced&part=transports');
    expect(nodeSearch('?tab=rotations&rotation=r1')).toBe(
      '?rotation=r1&tab=advanced&part=replacements',
    );
    expect(nodeSearch('?tab=probes')).toBe('?tab=checks');
    expect(nodeSearch('?tab=bogus')).toBe('');
  });

  test('a bare drawer, test card or front sheet opens on its tab', () => {
    expect(nodeSearch('?wayAction=import')).toBe('?wayAction=import&tab=ways');
    expect(nodeSearch('?edge=e1')).toBe('?edge=e1&tab=ways');
    expect(nodeSearch('?backend=kc&test=e2')).toBe('?backend=kc&test=e2&tab=ways');
    expect(nodeSearch('?backend=kc&front=1')).toBe('?backend=kc&front=1&tab=ways');
    expect(nodeSearch('?rotation=r1')).toBe('?rotation=r1&tab=advanced&part=replacements');
    expect(nodeSearch('?listener=a')).toBe('?listener=a&tab=advanced&part=transports');
  });

  test('a part outside Advanced is dropped', () => {
    expect(nodeSearch('?section=addresses&part=hosts')).toBe('?tab=ways');
    expect(nodeSearch('?section=details&part=hosts')).toBe('?part=hosts&tab=advanced');
  });
});

describe('the old origin details address (detailsSearch)', () => {
  test('its Overview lands on Overview, other tabs where they live, none on Advanced', () => {
    expect(detailsSearch('?tab=overview')).toBe('');
    expect(detailsSearch('?tab=overview&edge=e1')).toBe('?edge=e1');
    expect(detailsSearch('?tab=edges&edge=e1')).toBe('?edge=e1&tab=ways');
    expect(detailsSearch('?tab=rotations&rotation=r1')).toBe(
      '?rotation=r1&tab=advanced&part=replacements',
    );
    expect(detailsSearch('?tab=probes')).toBe('?tab=checks');
    expect(detailsSearch('')).toBe('?tab=advanced');
    expect(detailsSearch('?tab=nope')).toBe('?tab=advanced');
  });
});

describe('legacyRedirect on a node page', () => {
  test('a backend node: the old section and ?instance= in one move', () => {
    expect(legacyRedirect('/admin/servers/nodes/u1', '?instance=kc&section=snis')).toBe(
      '/admin/servers/nodes/u1?backend=kc&tab=transports',
    );
    expect(legacyRedirect('/admin/servers/nodes/u1', '?instance=kc')).toBe(
      '/admin/servers/nodes/u1?backend=kc',
    );
    expect(
      legacyRedirect('/admin/servers/nodes/u1', '?backend=kc&section=details&tab=rotations'),
    ).toBe('/admin/servers/nodes/u1?backend=kc&tab=advanced&part=replacements');
    expect(legacyRedirect('/admin/servers/nodes/u1', '?backend=kc&tab=activity')).toBeNull();
  });

  test('an origin added by hand', () => {
    expect(legacyRedirect('/admin/servers/origins/m1', '?section=addresses')).toBe(
      '/admin/servers/origins/m1?tab=ways',
    );
    expect(legacyRedirect('/admin/servers/origins/m1', '?edge=e1')).toBe(
      '/admin/servers/origins/m1?edge=e1&tab=ways',
    );
    expect(legacyRedirect('/admin/servers/origins/m1', '?tab=checks')).toBeNull();
    // Its details address is RelayPage's (it needs the node lookup).
    expect(legacyRedirect('/admin/servers/origins/m1/details', '?tab=edges')).toBeNull();
  });
});

describe('joinSearch / patchSearch', () => {
  test('joinSearch adds a query to a path that may already have one', () => {
    expect(joinSearch('/a', '')).toBe('/a');
    expect(joinSearch('/a', '?x=1')).toBe('/a?x=1');
    expect(joinSearch('/a?b=2', '?x=1')).toBe('/a?b=2&x=1');
  });

  test('patchSearch sets and removes, keeping the rest in order', () => {
    expect(patchSearch('/p', '?a=1&b=2', { b: null, c: '3' })).toBe('/p?a=1&c=3');
    expect(patchSearch('/p', '?a=1', { a: '' })).toBe('/p');
  });
});
