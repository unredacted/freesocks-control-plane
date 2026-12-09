import { describe, expect, test } from 'vitest';
import type { CheckMark, NodeView } from '@shared/contracts/servers';
import { NODE_NUMBERS_UNKNOWN } from '@shared/contracts/servers';
import type { NodeRow } from '../lib/nodesTable';
import type { AttentionItem } from '../../edges/lib/attention';
import { groupRows, mergeAttention, splitLater } from './overviewModel';
import { countryPill as countriesPill, waysLine } from '../../edges/countries/countriesWords';
import {
  actionSummary,
  countryCards,
  fleetChipWords,
  fleetTones,
  gettingStarted,
  heroStats,
  mergeBars,
  nodeKey,
  nodeLines,
  overviewHeadline,
  overviewVerdict,
  peopleOnline,
  searchFleet,
  sortNodeLines,
  trafficToday,
  waysInChip,
  type CountryCardInput,
  type VerdictInput,
} from './fleetModel';

const verdict = (v: Partial<VerdictInput>) =>
  overviewVerdict({
    nodes: { online: 9, total: 9 },
    severities: [],
    incomplete: false,
    nodesUnread: false,
    anyBackend: true,
    ...v,
  });

describe('overviewVerdict', () => {
  test('works, or works with the Action needed count', () => {
    expect(verdict({})).toEqual({ tone: 'ok', label: 'Works' });
    expect(verdict({ severities: ['warning'] })).toEqual({
      tone: 'warn',
      label: 'Works, 1 to look at',
    });
    // Notes count like any line (the badge and the chip count them), in the note colour.
    expect(verdict({ severities: ['warning', 'warning', 'info'] }).label).toBe(
      'Works, 3 to look at',
    );
    expect(verdict({ severities: ['info'] })).toEqual({
      tone: 'info',
      label: 'Works, 1 to look at',
    });
  });

  test('critical first, then nodes offline', () => {
    expect(verdict({ severities: ['critical', 'warning', 'warning'] })).toEqual({
      tone: 'bad',
      label: '3 to look at, 1 critical',
    });
    expect(verdict({ nodes: { online: 8, total: 9 }, severities: ['warning'] })).toEqual({
      tone: 'warn',
      label: 'Works, 1 node offline, 1 to look at',
    });
    expect(verdict({ nodes: { online: 8, total: 9 } })).toEqual({
      tone: 'warn',
      label: 'Works, 1 node offline',
    });
    expect(verdict({ nodes: { online: 0, total: 3 }, severities: ['critical'] })).toEqual({
      tone: 'bad',
      label: 'Down, no node online, 1 to look at',
    });
  });

  test('never "Works" when a source could not be read', () => {
    expect(verdict({ incomplete: true })).toEqual({
      tone: 'warn',
      label: 'Works, some checks could not be read',
    });
    expect(verdict({ nodesUnread: true }).tone).toBe('warn');
  });

  test('a first run: nothing set up, or no nodes yet', () => {
    expect(verdict({ nodes: null, anyBackend: false })).toEqual({
      tone: 'muted',
      label: 'Not set up yet',
    });
    expect(verdict({ nodes: { online: 0, total: 0 } })).toEqual({
      tone: 'muted',
      label: 'No nodes yet',
    });
  });
});

describe('overviewHeadline', () => {
  test('nodes online and people connected', () => {
    expect(
      overviewHeadline({ nodes: { online: 9, total: 9 }, people: 1284, nodesUnread: false }),
    ).toEqual({ lead: '9 nodes online', people: '1,284 people connected' });
    expect(
      overviewHeadline({ nodes: { online: 8, total: 9 }, people: 1, nodesUnread: false }),
    ).toEqual({ lead: '8 of 9 nodes online', people: '1 person connected' });
  });

  test('no people line when not known or no node', () => {
    expect(
      overviewHeadline({ nodes: { online: 1, total: 1 }, people: null, nodesUnread: false }).people,
    ).toBeNull();
    expect(overviewHeadline({ nodes: null, people: 5, nodesUnread: false })).toEqual({
      lead: 'No nodes yet',
      people: null,
    });
    expect(overviewHeadline({ nodes: null, people: null, nodesUnread: true }).lead).toBe(
      'Node status could not be read',
    );
  });
});

const view = (o: Partial<NodeView> = {}): NodeView =>
  ({
    nodeUuid: 'u1',
    name: 'n1',
    address: null,
    port: null,
    countryCode: null,
    online: true,
    isDisabled: false,
    usersOnline: 10,
    tags: [],
    xrayVersion: null,
    frontKeys: null,
    numbers: NODE_NUMBERS_UNKNOWN,
    checks: null,
    profile: null,
    transports: [],
    ...o,
  }) as NodeView;

describe('people and traffic', () => {
  test('people from the numbers, else the backend count of an online node', () => {
    expect(
      peopleOnline([
        view({
          numbers: {
            ...NODE_NUMBERS_UNKNOWN,
            online: { now: 7, peak24h: null, peakAt: null, line: [] },
          },
        }),
        view({ usersOnline: 3 }),
        view({ usersOnline: 50, online: false }),
        view({ usersOnline: 99, isDisabled: true }),
      ]),
    ).toBe(10);
    expect(peopleOnline([])).toBeNull();
  });

  test('traffic only from nodes that report it; null when none does', () => {
    const t = (bytes: number) => ({
      ...NODE_NUMBERS_UNKNOWN,
      trafficToday: { bytes, day: '2026-12-07', at: '' },
    });
    expect(trafficToday([view({ numbers: t(5) }), view(), view({ numbers: t(7) })])).toBe(12);
    expect(trafficToday([view()])).toBeNull();
  });
});

const country = (
  code: string,
  a: Partial<CountryCardInput['totals']['addresses']> = {},
  extra: Partial<CountryCardInput['totals']> = {},
): CountryCardInput => ({
  country: code,
  totals: {
    addresses: { proven: 3, blocked: 0, unknown: 0, ...a },
    names: { proven: 2, blocked: 0, unknown: 0 },
    originsAtRisk: 0,
    ...extra,
  },
});

describe('heroStats', () => {
  test('three stats; a number not known leaves its stat out', () => {
    const stats = heroStats({
      nodes: { online: 9, total: 9 },
      fronted: 3,
      trafficToday: 3.1 * 1024 ** 4,
      countries: [country('IR', { blocked: 1 }), country('RU'), country('CN'), country('TR')],
    });
    expect(stats).toEqual([
      { label: 'Nodes online', value: 9, unit: 'of 9', sub: '3 fronted' },
      { label: 'Traffic today', value: '3.1', unit: 'TB', sub: 'since 00:00 UTC' },
      { label: 'Countries with a block', value: 1, unit: 'of 4', sub: 'Iran' },
    ]);
    expect(heroStats({ nodes: null, fronted: null, trafficToday: null, countries: [] })).toEqual(
      [],
    );
    expect(
      heroStats({
        nodes: { online: 1, total: 2 },
        fronted: null,
        trafficToday: null,
        countries: null,
      }),
    ).toEqual([{ label: 'Nodes online', value: 1, unit: 'of 2', sub: undefined }]);
  });

  test('names at most two blocking countries', () => {
    const s = heroStats({
      nodes: null,
      fronted: null,
      trafficToday: null,
      countries: [
        country('IR', { blocked: 1 }),
        country('RU', {}, { originsAtRisk: 1 }),
        country('CN', { blocked: 2 }),
      ],
    });
    expect(s[0]?.sub).toBe('Iran, Russia and 1 more');
  });
});

const row = (o: Partial<NodeRow>): NodeRow => ({
  key: 'k',
  kind: 'node',
  byHand: false,
  name: 'n',
  machine: null,
  backend: { slug: 'kc', name: 'KC' },
  nodeUuid: 'u1',
  countryCode: 'DE',
  modes: [],
  usersOnline: 4,
  online: true,
  bars: null,
  load: null,
  origin: null,
  status: null,
  dot: 'green',
  sentence: '',
  attention: false,
  retiring: false,
  adoptable: false,
  runId: null,
  ...o,
});
const origin = (published: number) =>
  ({
    relay: { slug: 'o', publishedCount: published },
    standbys: 0,
  }) as unknown as NodeRow['origin'];

describe('the Nodes card', () => {
  test('sorted worst first, then by people online, then by name', () => {
    const lines = sortNodeLines([
      { name: 'b', dot: 'green', attention: false, online: 5 },
      { name: 'a', dot: 'green', attention: false, online: 5 },
      { name: 'c', dot: 'amber', attention: true, online: 1 },
      { name: 'd', dot: 'red', attention: true, online: 0 },
      { name: 'e', dot: 'green', attention: false, online: 400 },
      { name: 'f', dot: 'blue', attention: false, online: null },
      { name: 'g', dot: 'amber', attention: false, online: 9 },
    ] as const);
    expect(lines.map((l) => l.name)).toEqual(['d', 'c', 'g', 'f', 'e', 'a', 'b']);
  });

  test('ways in: fronted with its addresses, direct, or by hand', () => {
    expect(waysInChip(row({ origin: origin(3) }))).toEqual({
      label: 'Fronted · 3',
      tone: 'accent',
    });
    expect(waysInChip(row({ origin: origin(0) }))).toEqual({
      label: 'Fronted · none yet',
      tone: 'muted',
    });
    expect(waysInChip(row({}))).toEqual({ label: 'Direct', tone: 'muted' });
    expect(waysInChip(row({ byHand: true, origin: origin(1) })).label).toBe('Added by hand');
  });

  test('a row takes its numbers and bars from its node view', () => {
    const bars: CheckMark[] = Array(48).fill('ok');
    const v = view({
      numbers: {
        ...NODE_NUMBERS_UNKNOWN,
        online: { now: 214, peak24h: null, peakAt: null, line: [] },
        cpu: { load5: 1, cores: 4, percent: 25 },
      },
      checks: { from: '', bars, transports: [], addresses: [] },
    });
    const [line] = nodeLines([row({ dot: 'amber' })], new Map([[nodeKey('kc', 'u1'), v]]));
    expect(line).toMatchObject({
      online: 214,
      load: 0.25,
      bars,
      place: 'Germany',
      pill: { kind: 'warn', label: 'Warning' },
      href: '/admin/servers/nodes/u1?backend=kc',
    });
    // Without a view: the backend's count, no bars, no load.
    const [bare] = nodeLines([row({})], new Map());
    expect(bare).toMatchObject({ online: 4, bars: null, load: null });
  });
});

describe('mergeBars', () => {
  test('the worst mark per half hour, aligned at the newest end', () => {
    expect(mergeBars([['ok', 'ok', 'none'], ['warn', 'ok'], null])).toEqual(['ok', 'warn', 'ok']);
    expect(
      mergeBars([
        ['bad', 'ok'],
        ['warn', 'none'],
      ]),
    ).toEqual(['bad', 'ok']);
    expect(mergeBars([null, []])).toBeNull();
  });
});

describe('countryCards', () => {
  test('a pill, a line and the bars of every node seen from there; worst first', () => {
    const nodes = [
      {
        checks: {
          from: '',
          bars: null,
          transports: [
            {
              tag: 't',
              app: null,
              countries: [{ country: 'IR', bars: ['ok', 'bad'] as CheckMark[] }],
            },
          ],
          addresses: [
            {
              targetKind: 'edge' as const,
              targetRef: 'e',
              port: 443,
              tag: null,
              app: null,
              countries: [{ country: 'ir', bars: ['warn', 'ok'] as CheckMark[] }],
            },
          ],
        },
      },
      { checks: null },
    ];
    const cards = countryCards(
      [
        country('RU'),
        country('IR', { proven: 8, blocked: 1 }),
        country('CN', { proven: 4, unknown: 2 }),
        country('TR', { proven: 0 }),
        country('KZ', { proven: 0, unknown: 2 }),
        country('BY', {}, { originsAtRisk: 2 }),
      ],
      nodes,
    );
    expect(cards.map((c) => [c.code, c.pill.label, c.summary])).toEqual([
      // The Countries tab's own pill and phrase (countriesWords countryCard), then what the rest are.
      ['BY', '2 nodes at risk', '3 of 3 ways in reachable'],
      ['IR', '1 blocked', '8 of 9 ways in reachable, 1 blocked'],
      ['CN', '2 not known', '4 of 6 ways in reachable, 2 not known'],
      ['KZ', 'Not known yet', '0 of 2 ways in reachable, 2 not known'],
      ['TR', 'No ways in', 'No address checked from there yet'],
      ['RU', 'Reachable', '3 of 3 ways in reachable'],
    ]);
    expect(cards.find((c) => c.code === 'IR')?.bars).toEqual(['warn', 'bad']);
    expect(cards.find((c) => c.code === 'RU')?.bars).toBeNull();
    expect(cards[0]?.href).toBe('/admin/servers/countries/BY');
  });
});

describe('one country, one reading', () => {
  // The Overview's country card and the Countries tab's card read the same totals with the
  // same rule (countriesWords countryCard): a country never reads "0 of 13 reachable" on one
  // page and "6 of 13" on the other, nor "Reachable" beside "7 not known".
  test.each([
    ['all reachable', { proven: 9, blocked: 0, unknown: 0 }, 0],
    ['some not known', { proven: 6, blocked: 0, unknown: 7 }, 0],
    ['none known', { proven: 0, blocked: 0, unknown: 13 }, 0],
    ['blocked', { proven: 8, blocked: 1, unknown: 0 }, 0],
    ['blocked, a node at risk', { proven: 2, blocked: 3, unknown: 1 }, 1],
    ['a node at risk, nothing blocked', { proven: 4, blocked: 0, unknown: 2 }, 2],
    ['no way in', { proven: 0, blocked: 0, unknown: 0 }, 0],
  ])('%s', (_, addresses, originsAtRisk) => {
    const totals = {
      addresses,
      names: { proven: 0, blocked: 0, unknown: 0 },
      originsAtRisk,
      servedOverV6: 0,
      lastEvidenceAt: null,
    };
    const [card] = countryCards([{ country: 'MM', totals }], []);
    expect(card!.pill).toEqual(countriesPill(totals));
    const ways = waysLine(totals, null);
    if (ways) expect(card!.summary.startsWith(ways)).toBe(true);
    else expect(card!.summary).toBe('No address checked from there yet');
  });
});

describe('gettingStarted', () => {
  const empty = { backends: 0, nodes: 0, countries: 0, providerAccounts: 0, fronted: 0 };

  test('the first step not done is current; done steps count', () => {
    const g = gettingStarted(empty);
    expect(g.show).toBe(true);
    expect(g.done).toBe(0);
    expect(g.steps.map((s) => [s.id, s.state])).toEqual([
      ['backend', 'current'],
      ['node', 'upcoming'],
      ['countries', 'upcoming'],
      ['provider', 'upcoming'],
      ['front', 'upcoming'],
    ]);
    const later = gettingStarted({ ...empty, backends: 1, nodes: 3, providerAccounts: 1 });
    expect(later.done).toBe(3);
    expect(later.steps.map((s) => s.state)).toEqual([
      'done',
      'done',
      'current',
      'done',
      'upcoming',
    ]);
  });

  test('a backend and a first node go through Set up FCP', () => {
    const g = gettingStarted(empty);
    expect(g.steps[0]!.action).toEqual({ kind: 'link', label: 'Set up FCP', href: '/admin/setup' });
    expect(g.steps[1]!.action).toEqual({
      kind: 'link',
      label: 'Add a node',
      href: '/admin/setup?step=node',
    });
  });

  test('a provider account is added right there, in its own dialog', () => {
    const g = gettingStarted({ ...empty, backends: 1, nodes: 1, countries: 2 });
    const step = g.steps.find((s) => s.id === 'provider')!;
    expect(step.state).toBe('current');
    expect(step.action).toEqual({ kind: 'account', label: 'Connect an account' });
  });

  test('the last step opens the Front a node dialog', () => {
    const g = gettingStarted({
      backends: 1,
      nodes: 1,
      countries: 2,
      providerAccounts: 1,
      fronted: 0,
    });
    expect(g.steps.at(-1)).toMatchObject({
      id: 'front',
      state: 'current',
      action: { kind: 'front' },
    });
  });

  test('hidden once a node is fronted, and while that is not read', () => {
    expect(gettingStarted({ ...empty, fronted: 1 }).show).toBe(false);
    expect(gettingStarted({ ...empty, fronted: null }).show).toBe(false);
  });
});

describe('one problem count', () => {
  const edge = (id: string, severity: AttentionItem['severity'], kind = 'block_suspected') =>
    ({
      id,
      kind,
      severity,
      relaySlug: `node-${id}`,
      relayId: id,
      edgeId: null,
      listenerKey: null,
      listenerTag: null,
      accountId: null,
      rotationId: null,
      code: null,
      facts: {},
      action: 'open_relay',
      since: null,
    }) as AttentionItem;
  const country = (code: string, atRisk: number, blocked: number) => ({
    country: code,
    totals: { originsAtRisk: atRisk, addresses: { blocked: 0 }, names: { blocked: 0 } },
    meantFor: { locations: blocked, blocked },
  });

  test('the verdict, the Action needed badge and the fleet chip all count the lines Action needed lists', () => {
    // The Overview's list, built as the page builds it (lib/actionNeeded.svelte.ts).
    const rows = mergeAttention({
      edge: [
        edge('a', 'warning'),
        edge('b', 'warning'), // same kind: one line with two items
        edge('c', 'info', 'spare_untested'),
      ],
      backends: [],
      countries: [country('XA', 1, 0), country('XB', 0, 2)],
      providers: [],
      now: Date.now(),
    });
    const lines = groupRows(splitLater(rows).now);
    const a = actionSummary(lines.map((g) => g.severity));
    const n = lines.length;

    expect(rows.length).toBe(5);
    expect(n).toBe(4);
    expect(a).toEqual({ total: n, critical: 1, warnings: 2, notes: 1, tone: 'bad' });

    const v = verdict({ severities: lines.map((g) => g.severity) });
    const chip = fleetChipWords(a, ['ok', 'ok', 'bad'], false);
    // Each says the same number: the lines the list draws, not its items, not the nodes.
    expect(v.label).toBe(`${n} to look at, 1 critical`);
    expect(chip).toEqual({ label: `${n} to look at`, tone: 'bad' });
  });

  test('nothing listed: the chip says what the dots say, never a count', () => {
    const none = actionSummary([]);
    expect(fleetChipWords(none, ['ok', 'warn'], false)).toEqual({
      label: 'All working',
      tone: 'ok',
    });
    expect(fleetChipWords(none, ['ok'], true).label).toBe('Not all read');
    expect(fleetChipWords(none, ['muted'], false).label).toBe('Not checked yet');
    expect(fleetChipWords(none, [], false).label).toBe('No nodes');
    expect(verdict({ severities: [] }).label).toBe('Works');
  });
});

describe('the top bar', () => {
  test('one tone per node', () => {
    expect(
      fleetTones([{ dot: 'green' }, { dot: 'amber' }, { dot: 'red' }, { dot: 'grey' }]),
    ).toEqual(['ok', 'warn', 'bad', 'muted']);
  });

  test('search finds nodes, countries and addresses', () => {
    const rows = [
      row({ key: 'a', name: 'ams-front-2', countryCode: 'NL', nodeUuid: 'u1' }),
      row({ key: 'b', name: 'hel-direct-1', countryCode: 'FI', nodeUuid: 'u2' }),
    ];
    const nodes = new Map([
      [nodeKey('kc', 'u1'), view({ address: '203.0.113.14' })],
      [nodeKey('kc', 'u2'), view({ address: '198.51.100.7' })],
    ]);
    const input = { rows, nodes, countries: ['IR', 'RU'] };
    expect(searchFleet('', input)).toEqual([]);
    expect(searchFleet('AMS', input).map((h) => [h.kind, h.label])).toEqual([
      ['node', 'ams-front-2'],
    ]);
    expect(searchFleet('iran', input).map((h) => [h.kind, h.label, h.href])).toEqual([
      ['country', 'Iran', '/admin/servers/countries/IR'],
    ]);
    expect(searchFleet('203.0', input).map((h) => [h.kind, h.label, h.hint])).toEqual([
      ['address', '203.0.113.14', 'ams-front-2'],
    ]);
    expect(searchFleet('ru', input).map((h) => h.kind)).toEqual(['country']);
  });
});
