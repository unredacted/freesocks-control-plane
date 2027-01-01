import { describe, expect, test } from 'vitest';
import type { CheckMark } from '@shared/contracts/servers';
import type { CountryLineWords } from '../../edges/lib/statusWords';
import {
  addressMatrix,
  checkMatrix,
  checkTodo,
  countriesOf,
  drawnAddresses,
  fillSeen,
  shownAddresses,
  testedLine,
  waysInCount,
  curve,
  entryTone,
  hourly,
  matrixRank,
  networksWords,
  saysFailed,
  orderEntries,
  replacingEdgeIds,
  seenRows,
  shortAge,
  sinceWords,
  spread,
  stateLine,
  toneOfCountry,
  verdictOfTone,
  wayKind,
  wayState,
  wayTitle,
  worstAddress,
  worstTone,
  type SinceEdge,
  type WayEntry,
} from './waysWords';

const H = 3_600_000;
const NOW = Date.parse('2026-12-07T12:00:00Z');

describe('one state per address', () => {
  test('in use, spare, replacing, retiring', () => {
    const none = new Set<string>();
    expect(wayState({ id: 'a', publication: 'published', status: 'active' }, none)).toBe('in_use');
    expect(wayState({ id: 'a', publication: 'unpublished', status: 'active' }, none)).toBe('spare');
    expect(wayState({ id: 'a', publication: 'draining', status: 'active' }, none)).toBe('retiring');
    // Being deleted at the provider counts as retiring, whatever its publication says.
    expect(wayState({ id: 'a', publication: 'unpublished', status: 'destroying' }, none)).toBe(
      'retiring',
    );
    expect(wayState({ id: 'a', publication: 'published', status: 'active' }, new Set(['a']))).toBe(
      'replacing',
    );
  });

  test('only a replacement still running marks its address', () => {
    expect([
      ...replacingEdgeIds([
        { kind: 'replace', terminal: false, targetEdgeId: 'a' },
        { kind: 'replace', terminal: true, targetEdgeId: 'b' },
        { kind: 'provision', terminal: false, targetEdgeId: 'c' },
        { kind: 'replace', terminal: false, targetEdgeId: null },
      ]),
    ]).toEqual(['a']);
  });
});

describe('what an address is called', () => {
  test('CDN or load balancer, with its place when it has one', () => {
    expect(wayKind('l7')).toBe('CDN');
    expect(wayKind('l4')).toBe('Load balancer');
    expect(wayTitle('Load balancer', 'Frankfurt')).toBe('Load balancer · Frankfurt');
    expect(wayTitle('CDN', null)).toBe('CDN');
  });
});

describe('how a country sees it', () => {
  test('tones map onto the four line colours', () => {
    expect(toneOfCountry('success')).toBe('ok');
    expect(toneOfCountry('warning')).toBe('warn');
    expect(toneOfCountry('danger')).toBe('bad');
    expect(toneOfCountry('muted')).toBe('idle');
    expect(worstTone(['ok', 'warn', 'idle'])).toBe('warn');
    expect(worstTone([])).toBe('idle');
  });

  test('the networks line comes from the newest round, else the reason', () => {
    expect(networksWords({ ok: 2, fail: 3, networks: 5 })).toBe(
      '3 of 5 checks failed · 5 networks',
    );
    expect(networksWords({ ok: 4, fail: 0, networks: 4 })).toBe('4 checks passed · 4 networks');
    // Several checks from one network: checks are never counted "of" the networks.
    expect(networksWords({ ok: 3, fail: 0, networks: 1 })).toBe('3 checks passed · 1 network');
    expect(networksWords({ ok: 3, fail: 1, networks: 3 })).toBe(
      '1 of 4 checks failed · 3 networks',
    );
    expect(networksWords({ ok: 1, fail: 0, networks: 1 })).toBe('1 check passed · 1 network');
    expect(saysFailed(networksWords({ ok: 3, fail: 1, networks: 3 }))).toBe(true);
    expect(saysFailed(networksWords({ ok: 3, fail: 0, networks: 1 }))).toBe(false);
    expect(saysFailed(null)).toBe(false);
    expect(networksWords({ ok: 0, fail: 0, networks: 0 })).toBeNull();
    expect(networksWords(null)).toBeNull();
    const rows = seenRows([
      {
        words: {
          country: 'IR',
          label: 'Works',
          tone: 'success',
          reason: null,
          from: 'From its own checks',
          checked: null,
          conflict: null,
        },
        round: { ok: 5, fail: 0, networks: 5 },
      },
      {
        words: {
          country: 'CN',
          label: 'Blocked for 3 h',
          tone: 'danger',
          reason: 'The handshake fails.',
          from: 'From its own checks',
          checked: null,
          conflict: null,
        },
        round: null,
      },
    ]);
    expect(rows).toEqual([
      { country: 'IR', tone: 'ok', label: 'Reachable', detail: '5 checks passed · 5 networks' },
      { country: 'CN', tone: 'bad', label: 'Blocked for 3 h', detail: 'The handshake fails.' },
    ]);
  });

  test('a country that is not decided says why beside the counts', () => {
    const words = (over: Partial<CountryLineWords>): CountryLineWords => ({
      country: 'TR',
      label: 'Not known',
      tone: 'muted',
      reason: 'Too few vantages or networks there answered to decide.',
      from: null,
      checked: null,
      conflict: null,
      ...over,
    });
    const round = { ok: 2, fail: 0, networks: 2 };
    const detail = (over: Partial<CountryLineWords>, r: typeof round | null = round) =>
      seenRows([{ words: words(over), round: r }])[0]!.detail;
    // Every check passed and it is still not known: the counts alone read as a contradiction.
    expect(detail({})).toBe(
      '2 checks passed · 2 networks. Too few vantages or networks there answered to decide.',
    );
    expect(detail({}, null)).toBe('Too few vantages or networks there answered to decide.');
    expect(detail({ reason: null })).toBe('2 checks passed · 2 networks');
    // Decided: the counts alone, as before.
    expect(
      detail({
        label: 'Blocked for 3 h',
        tone: 'danger',
        reason: 'The handshake fails.',
        from: 'From its own checks',
      }),
    ).toBe('2 checks passed · 2 networks');
  });
});

describe('ages', () => {
  test('short ages and what the table says', () => {
    expect(shortAge(40 * 60_000)).toBe('40 min');
    expect(shortAge(7 * H)).toBe('7 h');
    expect(shortAge(12 * 24 * H)).toBe('12 d');
    const e = {
      status: 'draining',
      publishedAt: new Date(NOW - 6 * 24 * H).toISOString(),
      createdAt: new Date(NOW - 7 * H).toISOString(),
      statusChangedAt: new Date(NOW - 2 * H).toISOString(),
      drainUntil: new Date(NOW + 3 * H).toISOString(),
    };
    expect(sinceWords('in_use', e, NOW)).toBe('6 d');
    expect(sinceWords('spare', e, NOW)).toBe('7 h');
    expect(stateLine('in_use', e, NOW)).toBe('Published for 6 d');
  });

  test('a retiring address says what is true of it now, never "soon"', () => {
    const e: SinceEdge = {
      status: 'draining',
      publishedAt: null,
      createdAt: new Date(NOW - 9 * 24 * H).toISOString(),
      statusChangedAt: new Date(NOW - 5 * H).toISOString(),
      drainUntil: new Date(NOW + 3 * H).toISOString(),
    };
    const say = (o: Partial<SinceEdge>) => [
      sinceWords('retiring', { ...e, ...o }, NOW),
      stateLine('retiring', { ...e, ...o }, NOW),
    ];
    // Its retiring time runs.
    expect(say({})).toEqual(['ends in 3 h', 'Retiring, deleted in 3 h']);
    // Its time is up, the deletion not started.
    expect(say({ drainUntil: new Date(NOW - 2 * H).toISOString() })).toEqual([
      'ended 2 h ago',
      'Retiring time ended 2 h ago, deleted next',
    ]);
    // Its deletion gave up (what the prod walk saw: "soon" for hours).
    expect(
      say({ status: 'needs_operator', drainUntil: new Date(NOW - 2 * H).toISOString() }),
    ).toEqual(['stuck 5 h', 'Retiring, deletion stuck for 5 h']);
    // The provider deletes it.
    expect(
      say({ status: 'destroying', statusChangedAt: new Date(NOW - 4 * 60_000).toISOString() }),
    ).toEqual(['deleting 4 min', 'Being deleted for 4 min']);
    // No retiring time on record: how long it has been retiring.
    expect(say({ drainUntil: null })).toEqual(['5 h', 'Retiring for 5 h']);
    for (const o of [{}, { drainUntil: null }, { status: 'needs_operator' }])
      expect(say(o).join(' ')).not.toMatch(/soon/);
  });
});

describe('the diagram', () => {
  const entry = (id: string, over: Partial<WayEntry>): WayEntry => ({
    id,
    kind: 'address',
    title: id,
    address: id,
    state: 'in_use',
    seen: [],
    ...over,
  });

  test('direct first, then in use (replacing first), spares, retiring; worst first inside', () => {
    const order = orderEntries([
      entry('spare', { state: 'spare' }),
      entry('fine', { seen: [{ country: 'IR', tone: 'ok', label: '', detail: null }] }),
      entry('blocked', { seen: [{ country: 'IR', tone: 'bad', label: '', detail: null }] }),
      entry('retiring', { state: 'retiring' }),
      entry('replacing', { state: 'replacing' }),
      entry('direct', { kind: 'direct', state: null }),
    ]).map((e) => e.id);
    expect(order).toEqual(['direct', 'replacing', 'blocked', 'fine', 'spare', 'retiring']);
  });

  test('a box takes the picked country, else the worst', () => {
    const e = entry('a', {
      seen: [
        { country: 'IR', tone: 'bad', label: '', detail: null },
        { country: 'RU', tone: 'ok', label: '', detail: null },
      ],
    });
    expect(entryTone(e, null)).toBe('bad');
    expect(entryTone(e, 'RU')).toBe('ok');
    expect(entryTone(e, 'CN')).toBe('idle');
  });

  test('positions spread evenly; a line bends halfway', () => {
    expect(spread(4)).toEqual([125, 375, 625, 875]);
    expect(spread(1)).toEqual([500]);
    expect(curve(100, 50, 500, 160)).toBe('M100 50 C100 105 500 105 500 160');
  });
});

describe('the Checks matrix', () => {
  const bars = (...m: CheckMark[]) => m;

  test('48 half hours become 24 hours, the worst of each pair', () => {
    expect(hourly(bars('ok', 'bad', 'none', 'none', 'warn', 'ok'))).toEqual([
      'bad',
      'none',
      'warn',
    ]);
    // An odd count keeps the newest half hour in a pair.
    expect(hourly(bars('ok', 'warn', 'ok'))).toEqual(['ok', 'warn']);
  });

  test('rows worst first, with their addresses, networks and what to do', () => {
    const rows = checkMatrix({
      node: {
        checks: {
          transports: [
            {
              tag: 'reality',
              app: bars('ok', 'ok'),
              countries: [{ country: 'IR', bars: bars('ok') }],
            },
            { tag: 'ws', app: bars('ok'), countries: [{ country: 'IR', bars: bars('ok', 'bad') }] },
          ],
          addresses: [
            {
              targetKind: 'edge',
              targetRef: 'e1',
              port: null,
              tag: 'ws',
              app: null,
              countries: [{ country: 'IR', bars: bars('bad') }],
            },
            {
              targetKind: 'edge',
              targetRef: 'gone',
              port: null,
              tag: 'ws',
              app: null,
              countries: [],
            },
            {
              targetKind: 'relay',
              targetRef: 'r',
              port: 443,
              tag: 'reality',
              app: bars('ok'),
              countries: [],
            },
          ],
        },
      },
      rows: [
        {
          tag: 'reality',
          name: 'REALITY',
          where: 'tcp/443',
          bars: [],
          app: { tone: 'ok', word: 'OK' },
          countries: { IR: { tone: 'ok', word: 'OK' } },
        },
        {
          tag: 'ws',
          name: 'WebSocket',
          where: 'port 8443',
          bars: [],
          app: { tone: 'ok', word: 'OK' },
          countries: { IR: { tone: 'bad', word: 'blocked' } },
        },
      ],
      edgeLabel: (id) => (id === 'e1' ? 'quiet-river.example.net' : null),
      networks: (tag, cc) =>
        tag === 'ws' && cc === 'IR' ? '3 of 5 checks failed · 5 networks' : null,
      frontedOf: (tag) => tag === 'ws',
      auto: true,
    });
    expect(rows.map((r) => r.tag)).toEqual(['ws', 'reality']);
    const ws = rows[0]!;
    expect(ws.countries.IR!.verdict).toEqual({ tone: 'bad', word: 'blocked' });
    expect(ws.networks.IR).toBe('3 of 5 checks failed · 5 networks');
    // An address that is no longer the node's is left out.
    expect(ws.addresses.map((a) => a.label)).toEqual(['quiet-river.example.net']);
    expect(ws.todo.action).toBe('replace');
    expect(worstAddress(ws)).toBe('e1');
    expect(matrixRank(ws)).toBe(3);
    expect(rows[1]!.addresses.map((a) => a.label)).toEqual(['Direct · port 443']);
    expect(rows[1]!.todo.title).toBe('Nothing to do');
  });

  test("an address cell says FCP's decided state, as Ways in does", () => {
    const matrix = (decided?: (e: string, cc: string) => 'blocked' | 'proven' | null) =>
      checkMatrix({
        node: {
          checks: {
            transports: [
              { tag: 'ws', app: null, countries: [{ country: 'RU', bars: bars('warn') }] },
            ],
            addresses: [
              {
                targetKind: 'edge',
                targetRef: 'e1',
                port: null,
                tag: 'ws',
                app: null,
                countries: [{ country: 'RU', bars: bars('ok', 'warn') }],
              },
            ],
          },
        },
        rows: [{ tag: 'ws', name: 'WebSocket', where: '', bars: [], app: null, countries: {} }],
        edgeLabel: () => 'a.example.net',
        networks: () => null,
        frontedOf: () => true,
        auto: true,
        decided,
      })[0]!.addresses[0]!.countries.RU!;
    // The newest round alone: some networks.
    expect(matrix().verdict).toEqual({ tone: 'warn', word: 'some networks' });
    // FCP decided it is blocked there: the cell says so; the bars keep the rounds.
    const cell = matrix((e, cc) => (e === 'e1' && cc === 'RU' ? 'blocked' : null));
    expect(cell.verdict).toEqual({ tone: 'bad', word: 'blocked' });
    expect(cell.bars).toEqual(['ok', 'warn']);
  });

  test('what to do: replace a fronted address, front a direct node, look at a failing transport', () => {
    expect(
      checkTodo({ app: null, blockedIn: ['IR'], someIn: [], fronted: true, auto: false }).body,
    ).toContain('Automatic replacement is off');
    expect(
      checkTodo({ app: null, blockedIn: ['IR'], someIn: [], fronted: false, auto: true }).action,
    ).toBe('front');
    // Not knowing whether it is fronted: no button.
    expect(
      checkTodo({ app: null, blockedIn: ['IR'], someIn: [], fronted: null, auto: true }).action,
    ).toBeNull();
    expect(
      checkTodo({
        app: { tone: 'bad', word: 'blocked' },
        blockedIn: [],
        someIn: [],
        fronted: true,
        auto: true,
      }).action,
    ).toBe('transport');
  });

  test('what to do never promises a replacement that keeps failing', () => {
    const blocked = { app: null, blockedIn: ['IR'], someIn: [], fronted: true, auto: true };
    expect(checkTodo(blocked).body).toContain('FCP replaces it on its own');
    const failed = checkTodo({ ...blocked, failed: 'front_unqualified' });
    expect(failed.body).toContain('the last try failed: Front not proven');
    expect(failed.body).not.toContain('on its own');
    expect(failed.action).toBe('replace');
    // No reason from the server: still said, without one.
    expect(checkTodo({ ...blocked, failed: '' }).body).toContain('the last try failed.');
    // Automatic replacement off: that is the reason, whatever failed before.
    expect(checkTodo({ ...blocked, auto: false, failed: 'x' }).body).toContain(
      'Automatic replacement is off',
    );
  });

  test('a node added by hand: its addresses newest checks, no bars, no app check', () => {
    expect(verdictOfTone('idle')).toBeNull();
    const rows = addressMatrix({
      auto: true,
      transports: [
        {
          key: 'l1',
          name: 'REALITY',
          where: 'tcp/443',
          edges: [
            {
              id: 'e1',
              label: '198.51.100.22',
              seen: [{ country: 'CN', tone: 'warn', label: 'Some networks', detail: null }],
              rounds: { CN: { ok: 2, fail: 1, networks: 3 } },
            },
            {
              id: 'e2',
              label: '198.51.100.31',
              seen: [{ country: 'CN', tone: 'ok', label: 'Reachable', detail: null }],
              rounds: { CN: null },
            },
          ],
        },
      ],
    });
    expect(rows[0]!.countries.CN).toEqual({
      verdict: { tone: 'warn', word: 'some networks' },
      bars: [],
    });
    expect(rows[0]!.networks.CN).toBe('1 of 3 checks failed · 3 networks');
    expect(rows[0]!.app.verdict).toBeNull();
    expect(rows[0]!.todo.action).toBe('replace');
  });
});

describe('review fixes (round 2)', () => {
  const e = (id: string, publication: string, status = 'active', listenerId = 'l1') => ({
    id,
    publication,
    status,
    listenerId,
  });

  test('the tab and the diagram count the same ways in', () => {
    const live = new Set(['l1']);
    const edges = [
      e('a', 'published'),
      e('b', 'published'),
      e('s', 'unpublished'),
      e('r', 'draining'),
      e('gone', 'published', 'destroyed'),
      e('old', 'published', 'active', 'retired-listener'),
    ];
    const shown = shownAddresses(edges, live);
    expect(shown.map((x) => x.id)).toEqual(['a', 'b', 's', 'r']);
    // The node's own address plus the two in use: 3, never the 4 addresses listed.
    expect(waysInCount({ direct: true, edges: shown })).toBe(3);
    expect(waysInCount({ direct: false, edges: [e('s', 'unpublished')] })).toBe(1);
    expect(
      drawnAddresses([{ state: 'spare' as const }, { state: 'retiring' as const }]),
    ).toHaveLength(1);
  });

  test('every way in lists every country, unchecked ones as Not checked yet', () => {
    const rows = fillSeen(
      [{ country: 'RU', tone: 'ok', label: 'Reachable', detail: null }],
      ['IR', 'RU'],
    );
    expect(rows.map((r) => [r.country, r.label])).toEqual([
      ['IR', 'Not checked yet'],
      ['RU', 'Reachable'],
    ]);
    expect(countriesOf(['IR', 'RU'], ['RU', 'TR'])).toEqual(['IR', 'RU', 'TR']);
  });

  test('Tested says when, or is left out with no time', () => {
    const v = (over: Record<string, unknown>) => ({
      verification: { required: true, current: true, stale: false, record: null, ...over },
    });
    const at = new Date(NOW - 7 * 60_000).toISOString();
    expect(testedLine(v({ record: { at, method: 'test_link' } }), false, NOW)).toEqual({
      text: '7 min ago',
      warn: false,
    });
    expect(testedLine(v({ record: { at, method: 'client_check' } }), false, NOW)?.text).toBe(
      "7 min ago by FCP's app",
    );
    expect(testedLine(v({}), false, NOW)).toBeNull();
    expect(testedLine(v({ current: false }), false, NOW)).toEqual({
      text: 'Not tested yet',
      warn: true,
    });
    expect(testedLine(v({ current: false, stale: true }), false, NOW)?.text).toBe('Retest needed');
    expect(testedLine(v({ record: { at, method: 'test_link' } }), true, NOW)).toBeNull();
  });
});

test('a broken app connection needs inspection before changing addresses for a country', () => {
  expect(
    checkTodo({
      app: { tone: 'bad', word: 'blocked' },
      blockedIn: ['CA'],
      someIn: [],
      fronted: true,
      auto: false,
    }).action,
  ).toBe('transport');
});
