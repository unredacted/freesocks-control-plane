import { describe, expect, test } from 'vitest';
import type { AttentionItem } from '@shared/contracts/edges';
import {
  frontedCount,
  evidenceLink,
  groupScope,
  oldestRead,
  heldMoves,
  unadoptedNodes,
  groupRows,
  groupSubjects,
  mergeAttention,
  splitLater,
  type BackendInput,
  type CountryInput,
  type OverviewRow,
  type ProviderInput,
} from './overviewModel';
import type { SniTransport, SniTransportsView } from '@shared/contracts/sni';
import { LATER_WORDS, namesNeedsYou } from '../../edges/names/lib/transportWords';

const NOW = Date.parse('2026-11-09T12:00:00Z');

const edge = (id: string, severity: AttentionItem['severity']): AttentionItem => ({
  id,
  kind: 'block_suspected',
  severity,
  relaySlug: 'node-a',
  relayId: 'r1',
  edgeId: null,
  listenerKey: null,
  listenerTag: null,
  accountId: null,
  rotationId: null,
  code: null,
  facts: {},
  action: 'open_relay',
  since: null,
});

const backend = (over: Partial<BackendInput> = {}): BackendInput => ({
  slug: 'main',
  name: 'Main panel',
  canWrite: true,
  manageOn: true,
  setUp: true,
  setupRow: null,
  holds: [],
  needs: [],
  names: [],
  portChanges: [],
  ops: [],
  unadopted: [],
  readFailed: false,
  ...over,
});

const country = (code: string, over: Partial<CountryInput['totals']> = {}, blockedFor = 0) =>
  ({
    country: code,
    totals: { originsAtRisk: 0, addresses: { blocked: 0 }, names: { blocked: 0 }, ...over },
    meantFor: { locations: blockedFor, blocked: blockedFor },
  }) satisfies CountryInput;

const provider = (over: Partial<ProviderInput> = {}, spend = 0, cap: number | null = 90) =>
  ({
    id: 'acc1',
    name: 'Account B',
    enabled: true,
    cost: {
      currency: 'EUR',
      monthlyCap: cap,
      spend: {
        totals: spend > 0 ? [{ currency: 'EUR', monthly: spend }] : [],
        unpriced: 0,
        monthly: spend,
        atCap: cap !== null && spend >= cap,
      },
    },
    ...over,
  }) satisfies ProviderInput;

const merge = (over: Partial<Parameters<typeof mergeAttention>[0]> = {}) =>
  mergeAttention({ edge: [], backends: [], countries: [], providers: [], now: NOW, ...over });

const plain = (rows: OverviewRow[]) =>
  rows.map((r) => (r.source === 'edge' ? `edge:${r.item.id}` : r.key));

describe('mergeAttention', () => {
  test('nothing to do is an empty list', () => {
    expect(merge()).toEqual([]);
    expect(merge({ backends: [backend()], countries: [country('XA')] })).toEqual([]);
  });

  test('ranks by severity and keeps the server order of edge attention within one', () => {
    const rows = merge({
      edge: [edge('e1', 'warning'), edge('e2', 'critical'), edge('e3', 'warning')],
      backends: [
        backend({
          needs: [
            { key: 'key:n1:tag', text: 'Key mismatch.', nodeUuid: 'n1' },
            { key: 'unattached-addresses', text: 'Points at nothing.' },
          ],
        }),
      ],
      countries: [country('XB', { originsAtRisk: 2 })],
      providers: [provider({}, 85)],
    });
    expect(plain(rows)).toEqual([
      'country:XB:at-risk',
      'edge:e2',
      'main:key:n1:tag',
      'edge:e1',
      'edge:e3',
      'main:unattached-addresses',
      'provider:acc1:near-cap',
    ]);
  });

  test('delivery loss precedes maintenance, distinct fixes stay separate and scope counts nodes', () => {
    const held = { ...edge('held', 'critical'), kind: 'auto_replace_held' as const };
    const rows = merge({
      edge: [
        held,
        { ...held, id: 'second', listenerKey: 'ws' },
        { ...held, id: 'third', relaySlug: 'node b', action: 'open_node' },
        { ...held, id: 'brake', kind: 'fleet_brake', action: 'open_settings' },
        { ...edge('loss', 'critical'), kind: 'members_dark', action: 'open_setup' },
        { ...edge('warn', 'warning'), kind: 'members_dark' },
      ],
    });
    const groups = groupRows(rows);
    expect(groups.map((g) => g.rows.map((r) => r.key))).toEqual([
      ['edge:loss'],
      ['edge:held', 'edge:second', 'edge:third'],
      ['edge:brake'],
      ['edge:warn'],
    ]);
    expect(groupScope(groups[1]!)).toBe('2 affected nodes');
    expect(groups[1]!.rows.map((r) => r.source === 'edge' && evidenceLink(r.item)?.href)).toEqual([
      '/admin/servers/origins/node-a?tab=ways',
      '/admin/servers/origins/node-a?tab=ways',
      '/admin/servers/origins/node%20b?tab=ways',
    ]);
    expect(evidenceLink({ ...held, action: 'rotate' })).toBeNull();
    expect(
      evidenceLink({
        ...held,
        action: 'protect_node',
        kind: 'node_ready_to_protect',
        relaySlug: null,
        facts: { node: 'name only' },
      })?.href,
    ).toBeNull();
    expect(evidenceLink({ ...held, action: 'open_node', kind: 'block_suspected' })).toEqual({
      href: '/admin/servers/origins/node-a?tab=checks',
      label: 'View checks',
    });
  });

  test('a hold can be released only when changes are allowed', () => {
    const hold = { id: 'h1', heldNodeNames: ['node-a'], since: '2026-11-09T11:00:00Z' };
    const [row] = merge({ backends: [backend({ holds: [hold] })] });
    expect(row).toMatchObject({
      source: 'servers',
      severity: 'warning',
      action: { kind: 'release', slug: 'main', holdId: 'h1' },
    });
    expect(row).toMatchObject({
      title: 'Node held closed',
      text: 'node-a is held closed since a profile change 1 hour ago.',
      detail: 'Check it yourself, then release the hold.',
    });
    const [readOnly] = merge({ backends: [backend({ holds: [hold], canWrite: false })] });
    expect(readOnly).toMatchObject({
      action: { kind: 'link', href: '/admin/servers/nodes?backend=main' },
    });
  });

  test('an edit made on the backend offers Seen it', () => {
    const [row] = merge({
      backends: [backend({ needs: [{ key: 'edit:p1', text: 'Profile was edited.' }] })],
    });
    expect(row).toMatchObject({
      severity: 'warning',
      action: { kind: 'seen', label: 'Seen it', slug: 'main', profileUuid: 'p1' },
    });
  });

  test('setup rows only while changes are on', () => {
    expect(merge({ backends: [backend({ setupRow: 'Not set up.', manageOn: false })] })).toEqual(
      [],
    );
    expect(plain(merge({ backends: [backend({ setupRow: 'Not set up.' })] }))).toEqual([
      'main:setup',
    ]);
    expect(plain(merge({ backends: [backend({ setUp: false })] }))).toEqual(['main:not-set-up']);
  });

  test('a change of unknown outcome is critical; settled changes are not listed', () => {
    const rows = merge({
      backends: [
        backend({
          ops: [
            {
              id: 'o1',
              kind: 'node',
              verb: 'restart',
              label: 'node-a',
              state: 'outcome_unknown',
              errorCode: null,
            },
            {
              id: 'o2',
              kind: 'node',
              verb: 'restart',
              label: 'node-b',
              state: 'done',
              errorCode: null,
            },
          ],
        }),
      ],
    });
    expect(plain(rows)).toEqual(['main:op:o1']);
    expect(rows[0]).toMatchObject({ severity: 'critical', action: { label: 'Settle it' } });
  });

  test('port changes: waiting on you, or settled badly in the last day', () => {
    const base = {
      transportTag: 'VLESS_REALITY',
      fromPort: 443,
      toPort: 8443,
      code: null,
      updatedAt: '2026-11-09T10:00:00Z',
    };
    const rows = merge({
      backends: [
        backend({
          portChanges: [
            {
              ...base,
              id: 'p1',
              state: 'waiting',
              nodes: [
                { name: 'a', confirmedBy: 'operator', state: 'waiting' },
                { name: 'b', confirmedBy: 'role', state: 'waiting' },
              ],
            },
            {
              ...base,
              id: 'p2',
              state: 'waiting',
              nodes: [{ name: 'b', confirmedBy: 'role', state: 'waiting' }],
            },
            { ...base, id: 'p3', state: 'recovered', nodes: [] },
            { ...base, id: 'p4', state: 'refused', nodes: [], updatedAt: '2026-11-07T10:00:00Z' },
          ],
        }),
      ],
    });
    expect(plain(rows)).toEqual(['main:port:p1', 'main:port:p3']);
    expect(rows[0]?.source !== 'edge' && rows[0]?.text).toBe(
      'Move VLESS_REALITY from port 443 to 8443: open the port on 1 node no role reports for, then confirm it.',
    );
  });

  test('SNI rows lead to the node or the SNI list', () => {
    const rows = merge({
      backends: [
        backend({
          names: [
            {
              key: 'names-suggest:t1',
              transport: 'T',
              text: 'T: 2 suggested SNIs to add.',
              nodeUuid: 'n1',
            },
            {
              key: 'names-failing:t1',
              transport: 'T',
              text: 'T: 1 SNI no longer served.',
              family: 'list-a',
            },
          ],
        }),
      ],
    });
    expect(rows).toMatchObject([
      {
        key: 'main:names-failing:t1',
        source: 'snis',
        severity: 'warning',
        title: 'SNIs no longer served',
        chip: { kind: 'sni', label: 'T' },
        text: '1 SNI no longer served.',
        action: { label: 'Open the SNI list', href: '/admin/servers/snis/lists/list-a' },
      },
      {
        key: 'main:names-suggest:t1',
        severity: 'info',
        title: 'Suggested SNIs',
        text: '2 suggested SNIs to add.',
        action: { label: 'Open node', href: '/admin/servers/nodes/n1?backend=main' },
      },
    ]);
  });

  test('a held node move asks for a decision on the node page', () => {
    const moves = heldMoves([
      {
        name: 'n1',
        nodeUuid: 'u1',
        state: 'ready',
        pendingEndpoint: { at: '2026-11-09T11:00:00Z' },
      },
      { name: 'n2', nodeUuid: 'u2', state: 'ready', pendingEndpoint: null },
      {
        name: 'n3',
        nodeUuid: 'u3',
        state: 'retiring',
        pendingEndpoint: { at: '2026-11-09T11:00:00Z' },
      },
      {
        name: 'n4',
        nodeUuid: null,
        state: 'ready',
        pendingEndpoint: { at: '2026-11-09T10:00:00Z' },
      },
    ]);
    expect(moves.map((m) => m.name)).toEqual(['n1', 'n4']);
    const rows = merge({ backends: [backend({ heldMoves: moves })] });
    expect(rows).toHaveLength(2);
    expect(rows.find((r) => r.key === 'main:moved:n1')).toMatchObject({
      severity: 'warning',
      title: 'New node address to approve',
      text: 'The node role reports n1 at a new address.',
      action: { label: 'Open node', href: '/admin/servers/nodes/u1?backend=main' },
    });
    // No panel node yet: the row opens the backend's nodes.
    expect(rows.find((r) => r.key === 'main:moved:n4')).toMatchObject({
      action: { href: '/admin/servers/nodes?backend=main' },
    });
  });

  test('a backend chip shows only with more than one backend', () => {
    const one = merge({ backends: [backend({ unadopted: ['n1', 'n2'] })] });
    expect(one[0]).toMatchObject({
      chip: null,
      action: { href: '/admin/servers/nodes?backend=main' },
    });
    expect(one[0]).toMatchObject({
      title: 'Nodes not enrolled',
      text: '2 nodes serve members without being enrolled.',
      detail: 'Adopt them so FCP can look after them.',
    });
    const two = merge({
      backends: [backend({ unadopted: ['n1'] }), backend({ slug: 'second', name: 'Second' })],
    });
    expect(two[0]).toMatchObject({
      chip: { kind: 'backend', label: 'Main panel' },
      action: { href: '/admin/servers/nodes?backend=main' },
    });
  });

  test('countries: no working address is critical, a blocked location for it a warning', () => {
    const rows = merge({
      countries: [
        country('XA', { originsAtRisk: 1 }, 1),
        country('XB', {}, 2),
        country('XC', { addresses: { blocked: 3 } }),
      ],
    });
    expect(rows).toMatchObject([
      {
        key: 'country:XA:at-risk',
        severity: 'critical',
        text: 'One node has no working address there.',
        action: { href: '/admin/servers/countries/XA' },
      },
      {
        key: 'country:XB:location',
        severity: 'warning',
        text: '2 locations set for it are blocked there.',
      },
    ]);
  });

  test('providers: at the cap, close to it, or neither', () => {
    expect(merge({ providers: [provider({}, 50)] })).toEqual([]);
    expect(merge({ providers: [provider({}, 95, null)] })).toEqual([]);
    expect(merge({ providers: [provider({ enabled: false }, 95)] })).toEqual([]);
    expect(merge({ providers: [provider({}, 90)] })).toMatchObject([
      {
        key: 'provider:acc1:cap',
        severity: 'warning',
        title: 'Provider at its cost cap',
        chip: { kind: 'provider', label: 'Account B' },
        text: 'No new address until the cap is raised.',
        detail: 'It spends about €90.00 a month of its €90.00 cap.',
        action: { label: 'Open account', href: '/admin/servers/providers/acc1' },
      },
    ]);
    expect(merge({ providers: [provider({}, 81)] })).toMatchObject([
      {
        severity: 'info',
        title: 'Provider near its cost cap',
        text: 'It spends about €81.00 a month of its €90.00 cap.',
      },
    ]);
  });
});

describe('For later', () => {
  const switches: SniTransportsView['switches'] = {
    names: true,
    findNames: true,
    backendChanges: true,
    backendSetUp: true,
    autoTest: 'off',
  };
  /** A port with SNIs to send, suggestions and SNIs the cover site dropped; `fronted`: a node serves members behind it. */
  const port = (fronted: boolean): SniTransport => ({
    transportUuid: 't1',
    tag: 'VLESS_REALITY',
    profileUuid: 'p1',
    profileName: 'Main',
    port: 443,
    coverSite: null,
    listed: 3,
    profileNodes: [{ nodeUuid: 'n1', name: 'node-a' }],
    list: {
      slug: 'list-a',
      label: 'List A',
      enabled: true,
      bindingId: 'b1',
      counts: { inUse: 0, waitingTest: 0, toSend: 2, idle: 0, checking: 0, failing: 1, off: 0 },
      suggestions: 3,
    },
    send: null,
    nodes: fronted
      ? [
          {
            relaySlug: 'node-a',
            nodeUuid: 'n1',
            nodeName: 'node-a',
            serving: true,
            inUse: 0,
            waitingTest: 0,
            pending: [],
            testable: [],
            autoTest: null,
          },
        ]
      : [],
    sameCoverSite: [],
  });
  const rowsFor = (fronted: boolean) =>
    merge({
      edge: [edge('e1', 'warning')],
      backends: [backend({ names: namesNeedsYou({ switches, transports: [port(fronted)] }) })],
    });
  const keys = (rows: OverviewRow[]) =>
    rows.map((r) => (r.source === 'edge' ? `edge:${r.item.id}` : r.key));

  test('no fronted node behind the port: sending and suggestions wait for later', () => {
    const { now, later } = splitLater(rowsFor(false));
    expect(keys(now)).toEqual(['edge:e1', 'main:names-failing:t1']);
    expect(keys(later)).toEqual(['main:names-send:t1', 'main:names-suggest:t1']);
    expect(later).toMatchObject([
      {
        title: 'SNIs to send',
        later: true,
        detail: expect.stringMatching(/no member would get them\.$/),
      },
      { title: 'Suggested SNIs', later: true },
    ]);
    expect(LATER_WORDS).toMatch(/no member would get them\.$/);
  });

  test('a fronted node behind the port brings them back to Action needed', () => {
    const { now, later } = splitLater(rowsFor(true));
    expect(later).toEqual([]);
    expect(keys(now)).toEqual([
      'edge:e1',
      'main:names-failing:t1',
      'main:names-send:t1',
      'main:names-suggest:t1',
    ]);
  });

  test('the actions needed count leaves "For later" out', () => {
    const count = (fronted: boolean) => groupRows(splitLater(rowsFor(fronted)).now).length;
    expect(count(false)).toBe(2);
    expect(count(true)).toBe(4);
    // Only "For later" left: nothing is needed.
    const rows = merge({
      backends: [
        backend({
          names: namesNeedsYou({
            switches,
            transports: [
              {
                ...port(false),
                list: { ...port(false).list!, counts: { ...port(false).list!.counts, failing: 0 } },
              },
            ],
          }),
        }),
      ],
    });
    expect(groupRows(splitLater(rows).now)).toHaveLength(0);
    expect(splitLater(rows).later.length).toBeGreaterThan(0);
  });
});

describe('groupRows', () => {
  const edgeItem = (id: string, slug: string, kind = 'block_suspected') => ({
    id,
    kind,
    severity: 'warning' as const,
    relaySlug: slug,
    relayId: `r-${slug}`,
    edgeId: null,
    listenerKey: null,
    listenerTag: null,
    accountId: null,
    rotationId: null,
    code: null,
    facts: {},
    action: 'open_relay' as const,
    since: null,
  });

  test('rows of one kind and severity are one group, in first-row order', () => {
    const rows = merge({
      edge: [
        edgeItem('a', 'node-a'),
        edgeItem('b', 'node-b'),
        edgeItem('c', 'node-a', 'address_unreachable'),
      ] as never,
      backends: [backend({ unadopted: ['n1', 'n2'] })],
    });
    const groups = groupRows(rows);
    expect(groups.map((g) => [g.title, g.rows.length])).toEqual([
      ['Block suspected', 2],
      ['Address unreachable', 1],
      ['Nodes not enrolled', 1],
    ]);
    expect(groupSubjects(groups[0]!)).toBe('node-a, node-b');
  });

  test('a kind in two severities stays two groups', () => {
    const rows = merge({
      countries: [country('XA', { originsAtRisk: 1 }, 1), country('XB', { originsAtRisk: 2 }, 0)],
    });
    const groups = groupRows(rows);
    expect(groups).toHaveLength(1);
    expect(groups[0]).toMatchObject({
      severity: 'critical',
      title: 'No working address in a country',
    });
    expect(groups[0]!.rows).toHaveLength(2);
  });

  test('names the first few subjects and counts the rest', () => {
    const rows = merge({
      edge: ['a', 'b', 'c', 'd', 'e'].map((n) => edgeItem(n, `node-${n}`)) as never,
    });
    expect(groupSubjects(groupRows(rows)[0]!)).toBe('node-a, node-b, node-c and 2 more');
  });
});

describe('per-source helpers', () => {
  test('a failed panel read is critical in Action needed', () => {
    const [row] = merge({ backends: [backend({ readFailed: true })] });
    expect(row).toMatchObject({
      key: 'main:read-failed',
      severity: 'critical',
      text: 'The backend could not be read, so its node status may be out of date.',
      action: { href: '/admin/servers/nodes?backend=main' },
    });
  });

  test('nodes not enrolled leave out disabled ones and match intents by uuid or name', () => {
    const nodes = [
      { nodeUuid: 'n1', name: 'a', isDisabled: false },
      { nodeUuid: 'n2', name: 'b', isDisabled: false },
      { nodeUuid: 'n3', name: 'c', isDisabled: true },
      { nodeUuid: 'n4', name: 'd', isDisabled: false },
    ];
    expect(
      unadoptedNodes(nodes, [
        { nodeUuid: 'n1', name: 'x' },
        { nodeUuid: null, name: 'b' },
      ]),
    ).toEqual(['n4']);
  });

  test('a fronted node with a warning is still fronted', () => {
    expect(
      frontedCount([
        { status: { kind: 'protected', published: 2 } },
        { status: { kind: 'needs-you', published: 1 } },
        { status: { kind: 'needs-you', published: 0 } },
        { status: { kind: 'removing', published: 1 } },
        { status: { kind: 'off', published: 1 } },
      ]),
    ).toBe(2);
  });

  test('the oldest read of the sources that have data', () => {
    expect(oldestRead([0, 0])).toBe(0);
    expect(oldestRead([3000, 0, 1000, 2000])).toBe(1000);
  });
});
