import { describe, expect, test } from 'vitest';
import { OriginAdmin, OriginStatus } from '../../../../../shared/contracts/edges';
import {
  NODE_NUMBERS_UNKNOWN,
  type NodeIntentView,
  type NodeView,
} from '../../../../../shared/contracts/servers';
import {
  fleetNodeCounts,
  nodeKey,
  nodeLines,
  overviewHeadline,
  overviewVerdict,
} from '../overview/fleetModel';
import {
  ROW_PILL,
  addressesWords,
  buildNodeRows,
  filterCounts,
  filterNodeRows,
  fleetLine,
  parseHiddenColumns,
  parseLayer,
  parseShow,
  parseSort,
  pickStatus,
  sortNodeRows,
  waysIn,
  rowHref,
  rowMatches,
  searchMatches,
  setupsStopped,
  tableState,
  waitsForWipe,
  type BackendInput,
  type OriginRow,
} from './nodesTable';
import { backendOf, serversPaths } from './routes';

const NOW = '2026-11-09T00:00:00.000Z';

const node = (over: Partial<NodeView> = {}): NodeView =>
  ({
    nodeUuid: 'n-1',
    name: 'node-one',
    address: null,
    port: null,
    countryCode: 'NL',
    online: true,
    isDisabled: false,
    usersOnline: 4,
    tags: [],
    xrayVersion: null,
    frontKeys: null,
    numbers: NODE_NUMBERS_UNKNOWN,
    checks: null,
    profile: { profileUuid: 'p', name: 'Default', transportCount: 1, changedAt: null },
    transports: [{ modeGroups: [{ groupUuid: 'g', name: 'free' }] }],
    ...over,
  }) as unknown as NodeView;

const intent = (over: Partial<NodeIntentView> = {}): NodeIntentView =>
  ({
    id: 'i-1',
    name: 'node-one',
    machineName: null,
    mode: { slug: 'freedom', name: 'Freedom', shape: { transport: 'reality', fronting: 'direct' } },
    modeEnabled: true,
    state: 'ready',
    code: null,
    stage: 'live',
    disposition: 'live',
    machineRevision: 1,
    appliedRevision: 1,
    roleSeenAt: null,
    nodeUuid: 'n-1',
    addressUuids: [],
    adopted: false,
    origin: { hostname: null, dns: 'none' },
    maintenance: false,
    run: null,
    protection: null,
    retirement: null,
    extraModes: [],
    registeredAt: NOW,
    updatedAt: NOW,
    ...over,
  }) as unknown as NodeIntentView;

function origin(slug: string, over: Record<string, unknown> = {}, rowOver = {}): OriginRow {
  return {
    relay: OriginAdmin.parse({
      id: `id-${slug}`,
      slug,
      origin: { kind: 'manual' },
      originAddress: '198.51.100.10',
      locationCode: null,
      hostMode: 'none',
      delivery: 'edge-required',
      enabled: true,
      autoRotate: false,
      providerPreference: null,
      desiredPublished: 2,
      wantedPublished: 2,
      standbyPerRelay: 0,
      cooldownMinutes: 120,
      maxRotationsPerDay: 3,
      drainMinutes: 60,
      publicationEpoch: 1,
      publishedEdgeIds: [],
      publishedCount: 0,
      standbyEdgeIds: [],
      activeRotationId: null,
      cooldownUntil: null,
      rotationsToday: 0,
      lastRotatedAt: null,
      quarantine: null,
      deleting: false,
      suspicion: null,
      updatedAt: NOW,
      ...over,
    }),
    pool: [],
    standbys: 0,
    draining: 0,
    needsOperator: 0,
    rotation: null,
    ...rowOver,
  };
}
const panelNode = (nodeUuid: string | null, nodeName = 'node-one') => ({
  origin: { kind: 'panel-node', backendServerId: 'b-1', nodeName, nodeUuid },
});

const status = (over: Partial<OriginStatus> = {}): OriginStatus =>
  OriginStatus.parse({
    kind: 'protected',
    dot: 'green',
    code: null,
    runId: null,
    runKind: null,
    step: null,
    published: 3,
    standbys: 1,
    offline: 0,
    worstHealth: 'online',
    layers: ['l4'],
    attention: false,
    delivery: { kind: 'serving', code: null },
    failedRunId: null,
    fronted: true,
    ...over,
  });

const backend = (over: Partial<BackendInput> = {}): BackendInput => ({
  instance: { id: 'b-1', slug: 'panel-a', name: 'Panel A' },
  nodes: [node()],
  intents: [intent()],
  ...over,
});

describe('params', () => {
  test('show and layer: unknown values fall back, technical filters need the columns', () => {
    expect(parseShow('fronted', false)).toBe('fronted');
    expect(parseShow('by-hand', false)).toBe('by-hand');
    expect(parseShow('nope', false)).toBe('all');
    expect(parseShow(null, false)).toBe('all');
    expect(parseShow('dark', false)).toBe('all');
    expect(parseShow('dark', true)).toBe('dark');
    expect(parseLayer('l7', true)).toBe('l7');
    expect(parseLayer('l7', false)).toBe('all');
    expect(parseLayer('l9', true)).toBe('all');
  });

  test('the Backend chip only keeps a backend that exists', () => {
    const list = [{ slug: 'a' }, { slug: 'b' }];
    expect(backendOf('?backend=b', list)).toBe('b');
    expect(backendOf('?backend=gone', list)).toBeNull();
    expect(backendOf('', list)).toBeNull();
  });

  test('the Nodes path spells its params in a fixed order, encoded', () => {
    expect(serversPaths.nodes({ show: 'fronted' })).toBe('/admin/servers/nodes?show=fronted');
    expect(serversPaths.nodes({ front: '1', backend: 'a b', node: 'u' })).toBe(
      '/admin/servers/nodes?backend=a%20b&front=1&node=u',
    );
    expect(serversPaths.nodes({ columns: 'technical', add: 'origin' })).toBe(
      '/admin/servers/nodes?columns=technical&add=origin',
    );
    expect(serversPaths.nodes({ run: 'r1', show: '' })).toBe('/admin/servers/nodes?run=r1');
  });
});

describe('addressesWords', () => {
  test('direct, none yet, fronted with spares and offline ones', () => {
    expect(addressesWords(null, null)).toBe('Direct');
    expect(addressesWords(origin('a'), status({ published: 0, standbys: 0 }))).toBe('None yet');
    expect(addressesWords(origin('a'), status())).toBe('3 fronted, 1 spare');
    expect(addressesWords(origin('a'), status({ standbys: 2 }))).toBe('3 fronted, 2 spares');
    expect(addressesWords(origin('a'), status({ published: 2, standbys: 0, offline: 1 }))).toBe(
      '2 fronted, 1 offline',
    );
    // While the server's status loads, the summary's own counts speak.
    expect(addressesWords(origin('a', { publishedCount: 2 }, { standbys: 1 }), null)).toBe(
      '2 fronted, 1 spare',
    );
  });
});

describe('pickStatus', () => {
  test('the worst dot wins, the earlier one on a tie', () => {
    expect(
      pickStatus([
        { dot: 'green', sentence: 'a' },
        { dot: 'amber', sentence: 'b' },
        { dot: 'red', sentence: 'c' },
      ]).sentence,
    ).toBe('c');
    expect(
      pickStatus([null, { dot: 'amber', sentence: 'first' }, { dot: 'amber', sentence: 'second' }])
        .sentence,
    ).toBe('first');
    expect(pickStatus([{ dot: 'green', sentence: 'ok' }]).sentence).toBe('ok');
    expect(pickStatus([]).dot).toBe('grey');
  });
});

describe('buildNodeRows', () => {
  test('a direct node: its mode, machine name, users online and its own sentence', () => {
    const [row] = buildNodeRows({
      backends: [backend({ intents: [intent({ machineName: 'vm-a1' })] })],
      origins: [],
      statuses: new Map(),
    });
    expect(row).toMatchObject({
      kind: 'node',
      name: 'node-one',
      machine: 'vm-a1',
      backend: { slug: 'panel-a', name: 'Panel A' },
      modes: ['Freedom'],
      usersOnline: 4,
      origin: null,
      dot: 'green',
      sentence: 'Online, 4 people connected.',
      attention: false,
      adoptable: false,
    });
    expect(rowHref(row!)).toBe('/admin/servers/nodes/n-1?backend=panel-a');
  });

  test('a node without an enrolled node: its mode groups, and it can be adopted', () => {
    const [row] = buildNodeRows({
      backends: [backend({ intents: [] })],
      origins: [],
      statuses: new Map(),
    });
    expect(row!.modes).toEqual(['free']);
    expect(row!.adoptable).toBe(true);
  });

  test('a fronted node joins its origin by uuid; the origin says what is wrong', () => {
    const o = origin('node-one', panelNode('n-1'));
    const [row, ...rest] = buildNodeRows({
      backends: [backend()],
      origins: [o],
      statuses: new Map([
        ['node-one', status({ kind: 'needs-you', dot: 'amber', code: 'offline', offline: 1 })],
      ]),
    });
    expect(rest).toHaveLength(0);
    expect(row!.origin?.relay.slug).toBe('node-one');
    expect(row!.dot).toBe('amber');
    expect(row!.sentence).toBe('1 address is offline.');
    expect(row!.guidance).toBeUndefined();
    expect(row!.attention).toBe(true);
    expect(rowMatches(row!, 'fronted')).toBe(true);
    expect(rowMatches(row!, 'direct')).toBe(false);
  });

  test('personal acknowledgment leaves the warning dot and independent node work intact', () => {
    const slug = 'node-one';
    const code = 'reality_refuses_clients';
    const input = {
      backends: [backend()],
      origins: [origin(slug, panelNode('n-1'))],
      statuses: new Map([
        [slug, status({ kind: 'needs-you', dot: 'amber', code, attention: true })],
      ]),
      acknowledged: new Map([[slug, new Set([code])]]),
    };
    const [row] = buildNodeRows(input);
    expect(row).toMatchObject({ dot: 'amber', attention: false });
    expect(rowMatches(row!, 'attention')).toBe(false);
    expect(
      buildNodeRows({ ...input, backends: [backend({ nodes: [node({ online: false })] })] })[0],
    ).toMatchObject({ dot: 'red', attention: true });
    expect(buildNodeRows({ ...input, acknowledged: new Map() })[0]?.attention).toBe(true);
    input.statuses.set(
      slug,
      status({ kind: 'needs-you', dot: 'red', code: 'offline', offline: 1 }),
    );
    expect(buildNodeRows(input)[0]?.attention).toBe(true);
  });

  test('an origin made before node uuids were recorded joins by name', () => {
    const rows = buildNodeRows({
      backends: [backend()],
      origins: [origin('old', panelNode(null, 'node-one'))],
      statuses: new Map(),
    });
    expect(rows).toHaveLength(1);
    expect(rows[0]!.origin?.relay.slug).toBe('old');
  });

  test('an offline node outranks a fronted green origin; a stage that waits outranks a green node', () => {
    const [offline] = buildNodeRows({
      backends: [backend({ nodes: [node({ online: false })] })],
      origins: [origin('node-one', panelNode('n-1'))],
      statuses: new Map([['node-one', status()]]),
    });
    expect(offline!.dot).toBe('red');
    expect(offline!.guidance?.label).toBe('Unreachable');
    expect(offline!.sentence).toBe('The backend cannot reach this node.');
    const [waiting] = buildNodeRows({
      backends: [backend({ intents: [intent({ stage: 'awaiting_approval' })] })],
      origins: [],
      statuses: new Map(),
    });
    expect(waiting!.sentence).toBe('Waiting for your approval.');
    expect(waiting!.attention).toBe(true);
    expect(waiting!.guidance).toBeUndefined();
  });

  test('a restart is not an outage', () => {
    const [row] = buildNodeRows({
      backends: [backend({ nodes: [node({ online: false })], restarting: () => true })],
      origins: [],
      statuses: new Map(),
    });
    expect(row!.dot).toBe('amber');
    expect(row!.sentence).toMatch(/Restarting/);
    expect(row!.guidance).toBeUndefined();
  });

  test("the backend's Action needed marks its node", () => {
    const [row] = buildNodeRows({
      backends: [backend({ attentionNodes: new Set(['n-1']) })],
      origins: [],
      statuses: new Map(),
    });
    expect(row!.attention).toBe(true);
  });

  test('a node whose panel row is gone while it retires stays listed', () => {
    const rows = buildNodeRows({
      backends: [
        backend({
          nodes: [],
          intents: [intent({ retirement: { stage: 'draining' } as NodeIntentView['retirement'] })],
        }),
      ],
      origins: [],
      statuses: new Map(),
    });
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ kind: 'retiring', retiring: true, usersOnline: null });
    expect(rowMatches(rows[0]!, 'retiring')).toBe(true);
    // Retired is done: no row.
    const done = buildNodeRows({
      backends: [
        backend({
          nodes: [],
          intents: [intent({ retirement: { stage: 'retired' } as NodeIntentView['retirement'] })],
        }),
      ],
      origins: [],
      statuses: new Map(),
    });
    expect(done).toHaveLength(0);
  });

  test('origins added by hand, and a node origin no tree lists, get rows of their own', () => {
    const rows = buildNodeRows({
      backends: [backend()],
      origins: [
        origin('manual-a', { label: 'Office box' }),
        origin('gone', panelNode('n-gone', 'node-gone')),
      ],
      statuses: new Map([
        ['manual-a', status({ runId: 'run-1', kind: 'setting-up', dot: 'blue' })],
      ]),
    });
    expect(rows).toHaveLength(3);
    const manual = rows.find((r) => r.origin?.relay.slug === 'manual-a')!;
    expect(manual).toMatchObject({
      kind: 'origin',
      byHand: true,
      name: 'Office box',
      runId: 'run-1',
    });
    expect(rowHref(manual)).toBe('/admin/servers/origins/manual-a');
    expect(rowMatches(manual, 'by-hand')).toBe(true);
    expect(rowMatches(manual, 'fronted')).toBe(false);
    const gone = rows.find((r) => r.origin?.relay.slug === 'gone')!;
    expect(gone).toMatchObject({ byHand: false, name: 'node-gone', backend: { slug: 'panel-a' } });
    expect(rowHref(gone)).toBe('/admin/servers/origins/gone');
  });

  test('a stopped first fronting keeps its run reachable', () => {
    const [row] = buildNodeRows({
      backends: [],
      origins: [origin('m')],
      statuses: new Map([
        [
          'm',
          status({
            kind: 'needs-you',
            dot: 'amber',
            code: 'setup_run_failed',
            failedRunId: 'run-9',
          }),
        ],
      ]),
    });
    expect(row!.runId).toBe('run-9');
  });

  test('a stopped run stays reachable when another problem outranks it', () => {
    const [row] = buildNodeRows({
      backends: [],
      origins: [origin('m')],
      statuses: new Map([
        [
          'm',
          status({
            kind: 'needs-you',
            dot: 'amber',
            code: 'node_awaiting_approval',
            failedRunId: 'run-9',
          }),
        ],
      ]),
    });
    expect(row!.runId).toBe('run-9');
  });
});

describe('filters', () => {
  const rows = buildNodeRows({
    backends: [
      backend({ nodes: [node(), node({ nodeUuid: 'n-2', name: 'node-two', countryCode: null })] }),
      backend({
        instance: { id: 'b-2', slug: 'panel-b', name: 'Panel B' },
        nodes: [node({ nodeUuid: 'n-3', name: 'node-three' })],
        intents: [],
      }),
    ],
    origins: [
      origin('node-two', {
        ...panelNode('n-2', 'node-two'),
        quarantine: { rotationId: 'r', since: NOW, reason: 'x' },
      }),
      origin('manual-a', { label: 'Office box' }),
    ],
    statuses: new Map([
      [
        'node-two',
        status({ layers: ['l7'], delivery: { kind: 'dark', code: null }, published: 0 }),
      ],
      ['manual-a', status({ layers: ['l4'] })],
    ]),
  });

  test('chips, layers and the technical filters', () => {
    const names = (f: Parameters<typeof filterNodeRows>[1]) =>
      filterNodeRows(rows, f).map((r) => r.name);
    expect(names({ show: 'all' })).toEqual(['node-one', 'node-two', 'node-three', 'Office box']);
    expect(names({ show: 'fronted' })).toEqual(['node-two']);
    expect(names({ show: 'direct' })).toEqual(['node-one', 'node-three']);
    expect(names({ show: 'by-hand' })).toEqual(['Office box']);
    expect(names({ show: 'dark' })).toEqual(['node-two']);
    expect(names({ show: 'quarantined' })).toEqual(['node-two']);
    expect(names({ show: 'unpublished' })).toEqual(['node-two']);
    expect(names({ show: 'all', layer: 'l4' })).toEqual(['Office box']);
    expect(names({ show: 'all', layer: 'l7' })).toEqual(['node-two']);
  });

  test('the Backend chip keeps one backend, and rows of no backend', () => {
    expect(filterNodeRows(rows, { show: 'all', backend: 'panel-b' }).map((r) => r.name)).toEqual([
      'node-three',
      'Office box',
    ]);
  });

  test('search: name, machine name, origin slug or label', () => {
    expect(searchMatches(rows[0]!, '')).toBe(true);
    expect(searchMatches(rows[0]!, 'ONE')).toBe(true);
    expect(filterNodeRows(rows, { show: 'all', query: 'office' }).map((r) => r.name)).toEqual([
      'Office box',
    ]);
    expect(filterNodeRows(rows, { show: 'all', query: 'manual-a' })).toHaveLength(1);
    expect(filterNodeRows(rows, { show: 'all', query: 'zzz' })).toHaveLength(0);
  });

  test('counts per chip', () => {
    const c = filterCounts(rows);
    expect(c.all).toBe(4);
    expect(c.fronted).toBe(1);
    expect(c.direct).toBe(2);
    expect(c['by-hand']).toBe(1);
    expect(c.retiring).toBe(0);
  });
});

describe('review fixes', () => {
  test('an adopted node waiting at the wipe needs the admin, with or without its panel row', () => {
    const retirement = {
      stage: 'ready_to_wipe',
      since: new Date().toISOString(),
    } as NodeIntentView['retirement'];
    expect(waitsForWipe(intent({ adopted: true, retirement }))).toBe(true);
    // A role-run node: the role may still ack, until that is 30 minutes overdue.
    expect(waitsForWipe(intent({ adopted: false, retirement }))).toBe(false);
    expect(waitsForWipe(intent({ adopted: false, retirement }), Date.now() + 31 * 60_000)).toBe(
      true,
    );
    expect(waitsForWipe(null)).toBe(false);
    const [withRow] = buildNodeRows({
      backends: [backend({ intents: [intent({ adopted: true, retirement })] })],
      origins: [],
      statuses: new Map(),
    });
    expect(withRow!.dot).toBe('grey');
    expect(withRow!.attention).toBe(true);
    expect(rowMatches(withRow!, 'attention')).toBe(true);
    const [rowless] = buildNodeRows({
      backends: [backend({ nodes: [], intents: [intent({ adopted: true, retirement })] })],
      origins: [],
      statuses: new Map(),
    });
    expect(rowless!.kind).toBe('retiring');
    expect(rowless!.attention).toBe(true);
    // The role wipes a machine it runs: nothing waits for the admin.
    const [byRole] = buildNodeRows({
      backends: [backend({ nodes: [], intents: [intent({ adopted: false, retirement })] })],
      origins: [],
      statuses: new Map(),
    });
    expect(byRole!.attention).toBe(false);
  });

  test("a hidden backend's node origins are left out, not listed as stray origins", () => {
    const rows = buildNodeRows({
      backends: [backend()],
      origins: [
        origin('elsewhere', {
          origin: { kind: 'panel-node', backendServerId: 'b-2', nodeName: 'x', nodeUuid: 'n-9' },
        }),
        origin('manual-a'),
      ],
      statuses: new Map(),
      hiddenBackendIds: new Set(['b-2']),
    });
    expect(rows.map((r) => r.origin?.relay.slug ?? r.name)).toEqual(['node-one', 'manual-a']);
  });

  test('tableState: an error wins and names its query, then loading, then ready', () => {
    const ok = { isPending: false, isError: false };
    const pending = { isPending: true, isError: false };
    const failed = { isPending: false, isError: true };
    expect(
      tableState([
        ['edges', ok],
        ['attention', ok],
      ]),
    ).toEqual({ kind: 'ready' });
    expect(
      tableState([
        ['edges', pending],
        ['attention', ok],
      ]),
    ).toEqual({ kind: 'loading' });
    expect(
      tableState([
        ['edges', pending],
        ['attention', failed],
      ]),
    ).toEqual({
      kind: 'error',
      failed: 'attention',
    });
  });

  test('setupsStopped: each backend whose run stopped, even while another still runs', () => {
    const before = new Map([
      ['a', true],
      ['b', true],
      ['c', false],
    ]);
    const now = new Map([
      ['a', false],
      ['b', true],
      ['c', false],
    ]);
    expect(setupsStopped(before, now)).toEqual(['a']);
    expect(setupsStopped(before, new Map([['b', true]]))).toEqual(['a']);
    expect(setupsStopped(new Map(), new Map([['a', false]]))).toEqual([]);
  });
});

describe('Overview node guidance', () => {
  test('the winning status carries its own fix even if a profile is also missing', () => {
    const rows = buildNodeRows({
      backends: [
        backend({ nodes: [node({ profile: null })], intents: [intent({ maintenance: true })] }),
      ],
      origins: [],
      statuses: new Map(),
    });
    expect(rows[0]?.hint).toMatchObject({ label: 'Maintenance' });
    expect(rows[0]?.hint?.common).toBeUndefined();
  });
  test('a delivery failure explains what to check on an origin added by hand', () => {
    const rows = buildNodeRows({
      backends: [],
      origins: [origin('manual')],
      statuses: new Map([
        ['manual', status({ kind: 'needs-you', code: 'members_dark', dot: 'red' })],
      ]),
    });
    expect(rows[0]?.hint).toEqual({
      label: 'No address for members',
      next: 'Check addresses and rendering',
    });
  });
  test('a planned restart is neither online nor a confirmed outage', () => {
    const offline = node({ online: false });
    const rows = buildNodeRows({
      backends: [backend({ nodes: [offline], restarting: () => true })],
      origins: [],
      statuses: new Map(),
    });
    expect(rows[0]?.hint?.label).toBe('Restarting');
    expect(fleetNodeCounts(rows, new Map([[nodeKey('panel-a', 'n-1'), offline]]))).toEqual({
      total: 1,
      online: 0,
      offline: 0,
    });
  });
});

describe('status pill words', () => {
  // A row's colour comes from several kinds of state (a safety pause or a
  // critical attention item is red too; a disabled or retiring node is grey),
  // so the pill names the urgency only and never claims a state.
  test('say how urgent, never which state', () => {
    const labels = Object.values(ROW_PILL).map((p) => p.label);
    expect(labels).toEqual(['OK', 'Warning', 'Critical', 'In progress', 'No alerts']);
    for (const l of labels) {
      expect(l).not.toMatch(/down|offline|online|working|checked|setting up/i);
    }
  });
});

describe('the numbers on a row', () => {
  const build = (n: NodeView) =>
    buildNodeRows({
      backends: [{ instance: { id: 'b', slug: 'panel-a', name: 'A' }, nodes: [n], intents: [] }],
      origins: [],
      statuses: new Map(),
    })[0]!;

  test('people online, load and the check bars come from the node numbers', () => {
    const bars = Array.from({ length: 48 }, (_, i) => (i === 47 ? 'bad' : 'ok') as 'ok' | 'bad');
    const row = build(
      node({
        usersOnline: 4,
        numbers: {
          ...NODE_NUMBERS_UNKNOWN,
          online: { now: 9, peak24h: 12, peakAt: NOW, line: [] },
          cpu: { load5: 1.2, cores: 2, percent: 60 },
        },
        checks: { from: NOW, bars, transports: [], addresses: [] },
      } as Partial<NodeView>),
    );
    expect(row.usersOnline).toBe(9);
    expect(row.load).toBeCloseTo(0.6);
    expect(row.bars).toEqual(bars);
    expect(row.online).toBe(true);
  });

  test('unknown numbers stay null, so the cells stay empty', () => {
    const row = build(node());
    expect(row.load).toBeNull();
    expect(row.bars).toBeNull();
    // The backend's own figure stands in for people online.
    expect(row.usersOnline).toBe(4);
  });

  test('a disabled node is not online', () => {
    expect(build(node({ isDisabled: true })).online).toBe(false);
  });
});

describe('sortNodeRows', () => {
  const rows = buildNodeRows({
    backends: [
      {
        instance: { id: 'b', slug: 'panel-a', name: 'A' },
        nodes: [
          node({ nodeUuid: 'a', name: 'b-fine', usersOnline: 50 }),
          node({ nodeUuid: 'b', name: 'a-fine', usersOnline: 5 }),
          node({ nodeUuid: 'c', name: 'z-down', online: false, usersOnline: 0 }),
          node({ nodeUuid: 'd', name: 'm-noprofile', profile: null, usersOnline: 20 }),
        ],
        intents: [],
      },
    ],
    origins: [],
    statuses: new Map(),
  });

  test('worst first by default, then by name', () => {
    const sorted = sortNodeRows(rows);
    expect(sorted.map((r) => r.dot)).toEqual(
      [...sorted.map((r) => r.dot)].sort(
        (a, b) =>
          ['red', 'amber', 'blue', 'grey', 'green'].indexOf(a) -
          ['red', 'amber', 'blue', 'grey', 'green'].indexOf(b),
      ),
    );
    expect(sorted[0]!.name).toBe('z-down');
    const fine = sorted.filter((r) => r.dot === 'green').map((r) => r.name);
    expect(fine).toEqual([...fine].sort());
  });

  test('by name, and by people online (most first)', () => {
    expect(sortNodeRows(rows, 'name').map((r) => r.name)).toEqual([
      'a-fine',
      'b-fine',
      'm-noprofile',
      'z-down',
    ]);
    expect(sortNodeRows(rows, 'online').map((r) => r.name)).toEqual([
      'b-fine',
      'm-noprofile',
      'a-fine',
      'z-down',
    ]);
  });

  test('a tie on the dot puts the row that waits for someone first, a retiring one last', () => {
    const r = rows.find((x) => x.name === 'a-fine')!;
    const a = { ...r, key: '1', name: 'a', attention: false, retiring: true };
    const b = { ...r, key: '2', name: 'b', attention: false, retiring: false };
    const c = { ...r, key: '3', name: 'c', attention: true, retiring: false };
    expect(sortNodeRows([a, b, c]).map((x) => x.name)).toEqual(['c', 'b', 'a']);
  });

  test('leaves its input as it is', () => {
    const before = rows.map((r) => r.key);
    sortNodeRows(rows, 'name');
    expect(rows.map((r) => r.key)).toEqual(before);
  });

  test('parseSort falls back to worst', () => {
    expect(parseSort('online')).toBe('online');
    expect(parseSort('name')).toBe('name');
    expect(parseSort('bogus')).toBe('worst');
    expect(parseSort(null)).toBe('worst');
  });
});

describe('waysIn', () => {
  test('Direct without an origin; Fronted with how many addresses members get', () => {
    expect(waysIn({ origin: null, status: null })).toMatchObject({
      label: 'Direct',
      tone: 'muted',
    });
    const o = origin('s', { publishedCount: 2 }, { standbys: 1 });
    expect(waysIn({ origin: o, status: null })).toEqual({
      label: 'Fronted · 2',
      tone: 'accent',
      title: '2 fronted, 1 spare',
    });
    const none = origin('s');
    expect(waysIn({ origin: none, status: null })).toMatchObject({
      label: 'Fronted · 0',
      tone: 'warn',
    });
  });
});

describe('fleetLine', () => {
  test('nodes online and the people on them; origins do not count', () => {
    expect(
      fleetLine([
        { online: true, usersOnline: 1000 },
        { online: true, usersOnline: 284 },
        { online: false, usersOnline: 7 },
        { online: null, usersOnline: null },
      ]),
    ).toBe('2 online · 1,284 people');
    expect(fleetLine([{ online: true, usersOnline: 1 }])).toBe('1 online · 1 person');
    expect(fleetLine([{ online: null, usersOnline: null }])).toBeNull();
    expect(fleetLine([])).toBeNull();
  });
});

describe('parseHiddenColumns', () => {
  test('keeps known columns, in order, and survives junk', () => {
    expect(parseHiddenColumns('["load","bogus","checks"]')).toEqual(['checks', 'load']);
    expect(parseHiddenColumns('nope')).toEqual([]);
    expect(parseHiddenColumns('{"a":1}')).toEqual([]);
    expect(parseHiddenColumns(null)).toEqual([]);
  });
});

describe('one node count', () => {
  // The hero ("N nodes online", "Nodes online N of M") and the Nodes card ("Nodes N",
  // "All N nodes") count the same rows: an origin added by hand is a node in both.
  const withNumbers = (n: NodeView): NodeView =>
    ({ ...n, numbers: NODE_NUMBERS_UNKNOWN, checks: null }) as unknown as NodeView;
  const nodes = Array.from({ length: 7 }, (_, i) =>
    withNumbers(node({ nodeUuid: `n-${i}`, name: `node-${i}` })),
  );
  const index = new Map(nodes.map((n) => [nodeKey('panel-a', n.nodeUuid), n] as const));
  const countsOf = (extra: { nodes?: NodeView[]; origins?: OriginRow[]; dot?: string }) => {
    const all = [...nodes, ...(extra.nodes ?? [])];
    const idx = new Map(index);
    for (const n of extra.nodes ?? []) idx.set(nodeKey('panel-a', n.nodeUuid), n);
    const rows = buildNodeRows({
      backends: [backend({ nodes: all, intents: [] })],
      origins: extra.origins ?? [],
      statuses: new Map(
        (extra.origins ?? []).map((o) => [
          o.relay.slug,
          status({ dot: (extra.dot ?? 'green') as OriginStatus['dot'] }),
        ]),
      ),
    });
    return { rows, lines: nodeLines(rows, idx), counts: fleetNodeCounts(rows, idx) };
  };

  test('seven panel nodes and one origin added by hand: 8 in the hero and in the card', () => {
    const { lines, counts } = countsOf({ origins: [origin('manual-one')] });
    expect(lines).toHaveLength(8);
    expect(counts).toEqual({ total: 8, online: 8, offline: 0 });
    expect(counts!.total).toBe(lines.length);
    expect(overviewHeadline({ nodes: counts, people: null, nodesUnread: false })).toEqual([
      { label: 'Nodes online', value: 8, unit: 'of 8' },
    ]);
  });

  test('a red origin is offline, a switched-off node is listed but not offline', () => {
    const red = countsOf({ origins: [origin('manual-one')], dot: 'red' });
    expect(red.counts).toEqual({ total: 8, online: 7, offline: 1 });
    expect(red.counts!.total).toBe(red.lines.length);
    const off = countsOf({
      nodes: [withNumbers(node({ nodeUuid: 'n-off', name: 'node-off', isDisabled: true }))],
    });
    expect(off.counts).toEqual({ total: 8, online: 7, offline: 0 });
    expect(off.counts!.total).toBe(off.lines.length);
    expect(
      overviewVerdict({
        nodes: off.counts,
        severities: [],
        incomplete: false,
        nodesUnread: false,
        anyBackend: true,
      }).label,
    ).toBe('All working');
  });

  test('no row, no count', () => {
    expect(fleetNodeCounts([], new Map())).toBeNull();
  });
});

describe('one node count, a panel not read', () => {
  test('its origins are listed but not counted as online; nothing known is no count', () => {
    const rows = buildNodeRows({
      backends: [],
      origins: [origin('fronted-one', panelNode('n-1'))],
      statuses: new Map([['fronted-one', status()]]),
    });
    expect(rows).toHaveLength(1);
    expect(fleetNodeCounts(rows, new Map())).toBeNull();
    const withHand = buildNodeRows({
      backends: [],
      origins: [origin('fronted-one', panelNode('n-1')), origin('manual-one')],
      statuses: new Map([['manual-one', status()]]),
    });
    expect(fleetNodeCounts(withHand, new Map())).toEqual({ total: 2, online: 1, offline: 0 });
  });
});
