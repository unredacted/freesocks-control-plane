import { describe, expect, test } from 'vitest';
import {
  NODE_NUMBERS_UNKNOWN,
  type CheckMark,
  type NodeNumbers,
  type NodeView,
} from '../../../../../shared/contracts/servers';
import {
  activityKinds,
  activityTone,
  agoWords,
  bytesParts,
  checkCountries,
  checkRows,
  dayGroups,
  dayLabel,
  shortWhen,
  whenLabel,
  lastVerdict,
  loadWords,
  machineRows,
  matchesFilter,
  modesServed,
  peopleStats,
  sparkPath,
  waysStrip,
  worstBars,
  type WayEdge,
  type WaysInput,
} from './nodeOverview';

const marks = (s: string): CheckMark[] =>
  [...s].map((c) => ({ g: 'ok', w: 'warn', b: 'bad', n: 'none' })[c] as CheckMark);

const edge = (o: Partial<WayEdge> = {}): WayEdge => ({
  layer: 'l4',
  publication: 'published',
  status: 'active',
  health: 'online',
  addresses: { v4: '198.51.100.22', v6: null, hostname: null },
  ...o,
});

const ways = (o: Partial<WaysInput> = {}): WaysInput => ({
  node: { address: '203.0.113.14', online: true, isDisabled: false },
  direct: ['Maximum privacy · REALITY'],
  fronted: true,
  edges: [],
  warp: null,
  ...o,
});

describe('the ways-in strip', () => {
  test('four cells, in order', () => {
    expect(waysStrip(ways()).map((c) => c.title)).toEqual([
      'Direct',
      'Load balancer',
      'CDN',
      'Exit',
    ]);
  });

  test('direct: the address in mono, the modes members reach it by', () => {
    const [d] = waysStrip(ways());
    expect(d).toMatchObject({
      tone: 'ok',
      value: '203.0.113.14',
      mono: true,
      sub: 'Maximum privacy · REALITY',
    });
  });

  test('direct with no mode handing it out is muted; an offline node is bad', () => {
    expect(waysStrip(ways({ direct: [] }))[0]).toMatchObject({
      tone: 'muted',
      sub: 'Members do not get it',
    });
    expect(
      waysStrip(ways({ node: { address: '1.2.3.4', online: false, isDisabled: false } }))[0]!.tone,
    ).toBe('bad');
    expect(waysStrip(ways({ node: null }))[0]).toMatchObject({ value: 'No address', mono: false });
  });

  test('a load balancer in use: its address; spares and retiring in the sub-line', () => {
    const l4 = waysStrip(
      ways({
        edges: [
          edge(),
          edge({
            publication: 'unpublished',
            addresses: { v4: '198.51.100.31', v6: null, hostname: null },
          }),
          edge({ publication: 'draining' }),
          edge({ status: 'destroyed' }),
        ],
      }),
    )[1]!;
    expect(l4).toMatchObject({
      tone: 'ok',
      value: '198.51.100.22',
      mono: true,
      sub: 'Published 1, Spare 1, Retiring 1',
    });
  });

  test('several in use: a count; the worst health wins', () => {
    const l4 = waysStrip(ways({ edges: [edge(), edge({ health: 'degraded' })] }))[1]!;
    expect(l4).toMatchObject({
      value: '2 addresses',
      mono: false,
      tone: 'warn',
      sub: 'Published 2',
    });
  });

  test('a CDN name; spares only is grey: none in use', () => {
    const cdn = waysStrip(
      ways({
        edges: [
          edge({
            layer: 'l7',
            addresses: { v4: null, v6: null, hostname: 'quiet-river.example.net' },
          }),
        ],
      }),
    )[2]!;
    expect(cdn).toMatchObject({ value: 'quiet-river.example.net', mono: true });
    const spare = waysStrip(ways({ edges: [edge({ publication: 'unpublished' })] }))[1]!;
    expect(spare).toMatchObject({ tone: 'muted', state: 'Not in use', value: 'Spare only' });
  });

  test("the Ways in tab's colours: in use and reachable is ok, some blocked amber, none grey", () => {
    // What the prod walk saw: addresses in use whose provider reports no health, reachable
    // from every checked country, drawn grey ("not in use") beside "3 in use".
    const unknown = (o: Partial<WayEdge> = {}) => edge({ health: 'unknown', ...o });
    const cdn = (o: Partial<WayEdge> = {}) =>
      unknown({ layer: 'l7', addresses: { v4: null, v6: null, hostname: 'a.cdn.example' }, ...o });
    const [, l4, l7] = waysStrip(
      ways({ edges: [unknown({ seen: 'ok' }), unknown({ seen: 'ok' }), cdn({ seen: 'ok' })] }),
    );
    expect(l4).toMatchObject({ tone: 'ok', state: 'Reachable', sub: 'Published 2' });
    expect(l7).toMatchObject({ tone: 'ok', state: 'Reachable', sub: 'Published 1' });
    // Not checked yet is not a problem either.
    expect(waysStrip(ways({ edges: [unknown()] }))[1]).toMatchObject({ tone: 'ok' });
    // Blocked from some country: amber.
    expect(
      waysStrip(ways({ edges: [unknown({ seen: 'ok' }), unknown({ seen: 'bad' })] }))[1],
    ).toMatchObject({ tone: 'warn', state: 'Some blocked' });
    expect(waysStrip(ways({ edges: [unknown({ seen: 'warn' })] }))[1]!.tone).toBe('warn');
    // Offline at the provider: not reachable when every one is, amber when some are.
    expect(waysStrip(ways({ edges: [edge({ health: 'offline' })] }))[1]).toMatchObject({
      tone: 'bad',
      state: 'Not reachable',
    });
    expect(waysStrip(ways({ edges: [edge({ health: 'offline' }), edge()] }))[1]!.tone).toBe('warn');
    // A spare or a retiring one never colours the cell.
    expect(
      waysStrip(
        ways({ edges: [edge({ seen: 'ok' }), edge({ publication: 'draining', seen: 'bad' })] }),
      )[1]!.tone,
    ).toBe('ok');
  });

  test('direct: blocked from some country is amber, as on the Ways in tab', () => {
    expect(waysStrip(ways({ directSeen: 'bad' }))[0]).toMatchObject({
      tone: 'warn',
      state: 'Some blocked',
    });
    expect(waysStrip(ways({ directSeen: 'ok' }))[0]).toMatchObject({
      tone: 'ok',
      state: 'Reachable',
    });
    expect(waysStrip(ways({ direct: [] }))[0]!.state).toBe('Not in use');
  });

  test('not fronted, and not known yet', () => {
    expect(waysStrip(ways({ fronted: false }))[1]).toMatchObject({
      tone: 'muted',
      value: 'None',
      sub: 'The node is not fronted',
    });
    expect(waysStrip(ways({ fronted: true }))[2]).toMatchObject({
      value: 'None',
      sub: 'This node has no address of this kind',
    });
    // Still reading the addresses: loading, never a state.
    expect(waysStrip(ways({ fronted: null }))[1]).toMatchObject({
      value: 'Loading…',
      state: 'Loading',
    });
  });

  test('exit: direct, WARP ready, WARP getting ready, WARP not confirmed', () => {
    expect(waysStrip(ways())[3]).toMatchObject({ value: 'Direct', tone: 'ok' });
    expect(
      waysStrip(ways({ warp: { backend: 'active', node: 'ready', rules: 72 } }))[3],
    ).toMatchObject({
      value: 'Direct + WARP',
      sub: '72 rules through WARP',
    });
    expect(
      waysStrip(ways({ warp: { backend: 'provision', node: 'waiting', rules: 0 } }))[3],
    ).toMatchObject({
      value: 'Direct',
      tone: 'info',
      sub: 'WARP getting ready',
    });
    expect(
      waysStrip(ways({ warp: { backend: 'active', node: 'unverified', rules: 3 } }))[3],
    ).toMatchObject({
      tone: 'warn',
    });
    expect(waysStrip(ways({ warp: { backend: 'off', node: null, rules: 0 } }))[3]!.value).toBe(
      'Direct',
    );
  });
});

describe('checks', () => {
  test('lastVerdict reads the newest check that ran', () => {
    expect(lastVerdict(marks('gggb'))).toEqual({ tone: 'bad', word: 'blocked' });
    expect(lastVerdict(marks('gwnn'))).toEqual({ tone: 'warn', word: 'some networks' });
    expect(lastVerdict(marks('nnn'))).toBeNull();
    expect(lastVerdict(null)).toBeNull();
  });

  test('worstBars takes the worst of each half hour, aligned on the newest end', () => {
    expect(worstBars([marks('ggg'), marks('gbn')])).toEqual(marks('gbg'));
    expect(worstBars([marks('gggg'), marks('wb')])).toEqual(marks('ggwb'));
    expect(worstBars([])).toEqual([]);
  });

  const node = {
    transports: [
      { tag: 'R', port: 443, listen: '0.0.0.0', network: 'raw' },
      { tag: 'W', port: 8443, listen: '127.0.0.1', network: 'ws' },
      { tag: 'H', port: 443, listen: null, network: 'hysteria' },
    ],
    checks: {
      from: '2026-12-07T00:00:00Z',
      bars: null,
      transports: [
        {
          tag: 'R',
          app: marks('nng'),
          countries: [
            { country: 'IR', bars: marks('ggb') },
            { country: 'RU', bars: marks('ggg') },
          ],
        },
        {
          tag: 'W',
          app: marks('nnn'),
          countries: [
            { country: 'CN', bars: marks('gwg') },
            { country: 'IR', bars: marks('ggn') },
          ],
        },
      ],
      addresses: [],
    },
  } as unknown as Pick<NodeView, 'checks' | 'transports'>;

  test('one row per transport: where it listens, the app check, each country', () => {
    const rows = checkRows(node, (t) => `name ${t}`);
    expect(rows.map((r) => [r.name, r.where])).toEqual([
      ['name R', 'tcp/443'],
      ['name W', 'port 8443 behind the front server'],
      ['name H', 'udp/443'],
    ]);
    expect(rows[0]!.app).toEqual({ tone: 'ok', word: 'OK' });
    expect(rows[0]!.bars).toEqual(marks('nng'));
    expect(rows[0]!.countries).toEqual({
      IR: { tone: 'bad', word: 'blocked' },
      RU: { tone: 'ok', word: 'OK' },
    });
    // No app check ran: the bars are the worst of its countries.
    expect(rows[1]!.app).toBeNull();
    expect(rows[1]!.bars).toEqual(marks('gwg'));
    expect(rows[2]).toMatchObject({ app: null, bars: [], countries: {} });
  });

  test('the country columns, first seen first, and capped', () => {
    const rows = checkRows(node, (t) => t);
    expect(checkCountries(rows)).toEqual(['IR', 'RU', 'CN']);
    expect(checkCountries(rows, 2)).toEqual(['IR', 'RU']);
  });
});

describe('people and traffic', () => {
  const numbers: NodeNumbers = {
    keys: {
      total: 2031,
      byGroup: [
        { groupUuid: 'a', keys: 629 },
        { groupUuid: 'b', keys: 1402 },
      ],
      countedAt: null,
    },
    online: { now: 214, peak24h: 388, peakAt: null, line: [] },
    trafficToday: { bytes: 412e9, day: '2026-12-07', at: '2026-12-07T10:00:00Z' },
    cpu: { load5: 0.88, cores: 4, percent: 22 },
    statsAt: null,
  };

  test('three numbers, each with its line', () => {
    expect(peopleStats(numbers)).toEqual([
      { label: 'Online now', value: '214', sub: 'peak 388' },
      { label: 'Traffic today', value: '412', unit: 'GB', sub: 'up and down together' },
      { label: 'Keys on this node', value: '2,031', sub: 'apps that fetched' },
    ]);
  });

  test('a number the server did not send is left out, never shown as 0', () => {
    expect(peopleStats(NODE_NUMBERS_UNKNOWN)).toEqual([]);
    expect(peopleStats({ ...numbers, trafficToday: null }).map((s) => s.label)).toEqual([
      'Online now',
      'Keys on this node',
    ]);
    expect(peopleStats({ ...numbers, online: { ...numbers.online!, peak24h: null } })[0]).toEqual({
      label: 'Online now',
      value: '214',
    });
  });

  test('bytes in short units', () => {
    expect(bytesParts(412e9)).toEqual({ value: '412', unit: 'GB' });
    expect(bytesParts(8.43e9)).toEqual({ value: '8.4', unit: 'GB' });
    expect(bytesParts(640e6)).toEqual({ value: '640', unit: 'MB' });
    expect(bytesParts(12)).toEqual({ value: '12', unit: 'B' });
  });

  test('the 24 h line', () => {
    expect(sparkPath([5])).toBeNull();
    const p = sparkPath([0, 10], 100, 20)!;
    expect(p.line).toBe('M0.0 17.0 L100.0 3.0');
    expect(p.area).toBe('M0.0 17.0 L100.0 3.0 L100 20 L0 20Z');
  });
});

describe('modes it serves and the machine', () => {
  const t = (o: Record<string, unknown>) => ({
    transportUuid: 'x',
    security: 'reality',
    network: 'raw',
    protocol: 'vless',
    modeGroups: [],
    ...o,
  });
  const node = {
    transports: [
      t({ transportUuid: 'r', modeGroups: [{ groupUuid: 'p', name: 'Maximum privacy' }] }),
      t({
        transportUuid: 'w',
        security: 'none',
        network: 'ws',
        modeGroups: [{ groupUuid: 'c', name: 'Beat censorship' }],
      }),
      t({ transportUuid: 'r2', modeGroups: [{ groupUuid: 'p', name: 'Maximum privacy' }] }),
    ],
    numbers: {
      ...NODE_NUMBERS_UNKNOWN,
      keys: {
        total: 9,
        byGroup: [
          { groupUuid: 'c', keys: 7 },
          { groupUuid: 'p', keys: 2 },
        ],
        countedAt: null,
      },
    },
  } as unknown as Pick<NodeView, 'transports' | 'numbers'>;
  const reach = (u: string) => (u === 'w' ? 'through the CDN' : 'direct');

  test('one line per mode group, the most keys first, with how it is served', () => {
    expect(modesServed(node, reach)).toEqual([
      { name: 'Beat censorship', hint: 'WebSocket, through the CDN', keys: 7 },
      { name: 'Maximum privacy', hint: 'REALITY, direct', keys: 2 },
    ]);
  });

  test('keys not counted yet: the groups still list, with no number', () => {
    const out = modesServed({ ...node, numbers: NODE_NUMBERS_UNKNOWN }, reach);
    expect(out.map((m) => m.keys)).toEqual([null, null]);
  });

  test('the machine: CPU, Xray, who set it up; no reading, no line', () => {
    const now = Date.parse('2026-12-07T12:00:00Z');
    const rows = machineRows({
      numbers: { ...NODE_NUMBERS_UNKNOWN, cpu: { load5: 0.88, cores: 4, percent: 22 } },
      xrayVersion: '26.7.28',
      intent: { adopted: false, roleSeenAt: '2026-12-04T12:00:00Z', machineName: null },
      machineName: null,
      now,
    });
    expect(rows).toEqual([
      { key: 'cpu', label: 'CPU', value: '22% · load 0.88 on 4 cores', fraction: 0.22 },
      { key: 'xray', label: 'Xray', value: '26.7.28' },
      { key: 'setup', label: 'Set up by', value: 'Node role, 3 days ago' },
    ]);
    expect(
      machineRows({
        numbers: NODE_NUMBERS_UNKNOWN,
        xrayVersion: null,
        intent: null,
        machineName: null,
        now,
      }),
    ).toEqual([{ key: 'setup', label: 'Set up by', value: 'By hand' }]);
    expect(
      machineRows({
        numbers: NODE_NUMBERS_UNKNOWN,
        xrayVersion: null,
        intent: { adopted: true, roleSeenAt: null, machineName: null },
        machineName: 'vm-17',
        now,
      }).map((r) => r.value),
    ).toEqual(['vm-17', 'Adopted, by hand']);
  });

  test('load words and ages', () => {
    expect(loadWords(NODE_NUMBERS_UNKNOWN)).toBeNull();
    expect(loadWords({ ...NODE_NUMBERS_UNKNOWN, cpu: { load5: 1, cores: 4, percent: 22 } })).toBe(
      'Load low',
    );
    expect(loadWords({ ...NODE_NUMBERS_UNKNOWN, cpu: { load5: 3, cores: 4, percent: 80 } })).toBe(
      'Load high',
    );
    const now = Date.parse('2026-12-07T12:00:00Z');
    expect(agoWords('2026-12-07T11:59:40Z', now)).toBe('just now');
    expect(agoWords('2026-12-07T11:48:00Z', now)).toBe('12 min ago');
    expect(agoWords('2026-12-07T09:00:00Z', now)).toBe('3 h ago');
  });
});

describe('activity', () => {
  const e = (action: string, actorType = 'system', createdAt = '2026-12-07T09:40:00') => ({
    action,
    actorType,
    createdAt,
  });

  test('which filter chips an event belongs to', () => {
    expect(activityKinds(e('edge.block_suspected'))).toEqual(['problems', 'addresses']);
    expect(activityKinds(e('edge.published'))).toEqual(['addresses']);
    expect(activityKinds(e('relay.update', 'admin'))).toEqual(['people']);
    expect(activityKinds(e('relay.registered', 'webhook'))).toEqual(['role']);
    expect(matchesFilter(e('relay.update', 'admin'), 'all')).toBe(true);
    expect(matchesFilter(e('relay.update', 'admin'), 'problems')).toBe(false);
  });

  test("an event's dot", () => {
    expect(activityTone(e('edge.rotation_failed'))).toBe('bad');
    expect(activityTone(e('edge.block_suspected'))).toBe('warn');
    expect(activityTone(e('relay.update', 'admin'))).toBe('info');
    expect(activityTone(e('edge.published'))).toBe('ok');
  });

  test('days: Today, Yesterday, a weekday, then a date', () => {
    const now = new Date(2026, 11, 7, 12).getTime(); // a Monday
    expect(dayLabel(new Date(2026, 11, 7, 1).toISOString(), now)).toBe('Today');
    expect(dayLabel(new Date(2026, 11, 6, 23).toISOString(), now)).toBe('Yesterday');
    expect(dayLabel(new Date(2026, 11, 3, 9).toISOString(), now)).toBe('Thursday');
    expect(dayLabel(new Date(2026, 10, 20, 9).toISOString(), now)).toBe('20 November');
  });

  test("a short list's time column: at most six characters, never a cut word", () => {
    const now = new Date(2026, 11, 7, 12).getTime(); // a Monday
    const at = (...a: [number, number, number, number, number?]) => new Date(...a).toISOString();
    expect(shortWhen(at(2026, 11, 7, 9, 40), now)).toBe('09:40');
    // Yesterday read "Yes" when the column cut "Yesterday" to three letters.
    expect(shortWhen(at(2026, 11, 6, 23), now)).toBe('Sun');
    expect(shortWhen(at(2026, 11, 3, 9), now)).toBe('Thu');
    // A date read "20 " the same way.
    expect(shortWhen(at(2026, 10, 20, 9), now)).toBe('20 Nov');
    for (let d = 0; d < 40; d++)
      expect(shortWhen(at(2026, 11, 7 - d, 8), now).length).toBeLessThanOrEqual(6);
    expect(whenLabel(at(2026, 11, 6, 23, 5), now)).toBe('Yesterday, 23:05');
  });

  test('events grouped under their day, in order', () => {
    const now = new Date(2026, 11, 7, 12).getTime();
    const rows = [
      e('a', 'system', new Date(2026, 11, 7, 9).toISOString()),
      e('b', 'system', new Date(2026, 11, 7, 7).toISOString()),
      e('c', 'system', new Date(2026, 11, 5, 22).toISOString()),
    ];
    expect(dayGroups(rows, now).map((g) => [g.label, g.entries.map((x) => x.action)])).toEqual([
      ['Today', ['a', 'b']],
      ['Saturday', ['c']],
    ]);
  });
});

describe('the node’s own Action needed rows', () => {
  test('down first, then key mismatches, then notes; a healthy node has none', async () => {
    const { nodeProblems, warningCount } = await import('./nodeOverview');
    expect(
      nodeProblems({ status: { dot: 'green', sentence: 'Online.' }, needs: [], notes: [] }),
    ).toEqual([]);
    expect(
      nodeProblems({ status: { dot: 'grey', sentence: 'Turned off.' }, needs: [], notes: [] }),
    ).toEqual([]);
    const rows = nodeProblems({
      status: { dot: 'red', sentence: 'The backend cannot reach this node.' },
      needs: [{ key: 'key:u1:R', text: 'Key mismatch.' }],
      notes: ['R has no address for members.'],
    });
    expect(rows.map((r) => [r.severity, r.title])).toEqual([
      ['critical', 'Node is down'],
      ['critical', 'Key does not match'],
      ['info', 'Transport setup incomplete'],
    ]);
    expect(warningCount(rows.map((r) => r.severity))).toBe(2);
    // Each row links to where it is fixed: the machine, or its transports.
    expect(rows.map((r) => r.tab)).toEqual(['advanced', 'transports', 'transports']);
    expect(
      nodeProblems({
        status: { dot: 'amber', sentence: 'No profile.' },
        needs: [],
        notes: ['x'],
      }).map((r) => r.severity),
    ).toEqual(['warning', 'info']);
  });
});
