import { describe, expect, test } from 'vitest';
import type {
  SniFamilyDetail,
  SniNameRow,
  SniTransport,
} from '../../../../../../shared/contracts/sni';
import type { SniPreferenceView } from '../../../../../../shared/contracts/sniPreferences';
import {
  fixLabel,
  listCard,
  listPill,
  usedFirst,
  listProblems,
  listView,
  mergeWorst,
  notUsablePill,
  ordinal,
  preferredPill,
  ranksOf,
  sniProblems,
  snisView,
  transportBars,
  transportPill,
  portLines,
  portTally,
  usablePill,
  usedByWords,
} from './snisModel';
import { nameOutcome, orderRule, orderSaved } from './nameOutcome';
import { pageNames } from './sniPageWords';

const row = (name: string, over: Partial<SniNameRow> = {}): SniNameRow => ({
  name,
  seq: 1,
  status: 'active',
  qualification: 'ok',
  code: null,
  tlsVersion: null,
  alpn: null,
  checkedAt: null,
  offNetwork: false,
  useAnyway: null,
  blockedIn: [],
  provenIn: [],
  operatorProvenIn: [],
  suspectIn: [],
  probeMarkedIn: [],
  vantage: [],
  onLists: [],
  preferredIn: [],
  delivery: { state: 'in_use', inUseOn: 1, nodes: 1, onNode: true },
  site: null,
  ...over,
});

const detail = (
  slug: string,
  names: SniNameRow[],
  over: Partial<SniFamilyDetail['family']> = {},
  bindings = 1,
): SniFamilyDetail => ({
  family: {
    id: `f-${slug}`,
    slug,
    formerSlugs: [],
    label: `List ${slug}`,
    target: { kind: 'static', address: 'cover.example', port: 443 },
    enabled: true,
    requireH2: false,
    network: null,
    bindings,
    counts: { total: 0, ready: 0, waiting: 0, failing: 0, suspended: 0, retired: 0, burned: 0 },
    delivery: { inUse: 0, waitingTest: 0, toSend: 0, idle: 0, checking: 0, failing: 0, off: 0 },
    suggestions: 0,
    ...over,
  },
  curatedCountries: ['IR', 'CN'],
  vantage: { enabled: false, countries: [], autoApply: false, sources: [] },
  names,
  bindings: Array.from({ length: bindings }, (_, i) => ({
    id: `b-${slug}-${i}`,
    backendSlug: 'kc',
    profileUuid: 'p',
    inboundTag: 'VLESS_REALITY',
    generation: 1,
    panelConfirmedGeneration: 1,
    rolloutId: null,
  })),
  suggestions: 0,
});

const order = (country: string, names: string[], state = 'active'): SniPreferenceView => ({
  country,
  spread: 3,
  names: names.map((name, i) => ({ name, rank: i + 1, state: state as 'active' })),
});

const CURATED = ['IR', 'CN'];

describe('pills: one per SNI', () => {
  test('a usable SNI says where it stands on its way to members', () => {
    expect(usablePill(row('a'))).toEqual({ kind: 'ok', label: 'In use' });
    const at = (state: SniNameRow['delivery']['state'], onNode = false) =>
      usablePill(row('a', { delivery: { state, inUseOn: 0, nodes: 1, onNode } })).label;
    expect(at('waiting_test')).toBe('Testing');
    expect(at('to_send')).toBe('Not sent to nodes yet');
    expect(at('idle')).toBe('Ready');
    expect(at('idle', true)).toBe('On node');
    expect(at('failing')).toBe('Failing');
  });

  // Each transport of the list answers for itself; the combined state names one missing step.
  const port = (
    state: SniNameRow['delivery']['state'],
    over: Partial<NonNullable<SniNameRow['delivery']['ports']>[number]> = {},
  ) => ({
    bindingId: `b-${state}-${over.tag ?? 'x'}`,
    backendSlug: 'kc',
    tag: 'VLESS_REALITY',
    state,
    inUseOn: state === 'in_use' ? 1 : 0,
    nodes: 1,
    needsRouter: false,
    ...over,
  });
  const across = (
    state: SniNameRow['delivery']['state'],
    ports: NonNullable<SniNameRow['delivery']['ports']>,
  ) => row('a', { delivery: { state, inUseOn: 1, nodes: ports.length, onNode: true, ports } });

  test('in use on one transport while another lacks it: it says in use, and on how many', () => {
    const mixed = across('to_send', [port('in_use'), port('to_send'), port('to_send')]);
    expect(usablePill(mixed)).toEqual({ kind: 'ok', label: 'In use on 1 of 3 transports' });
    expect(usablePill(across('waiting_test', [port('in_use'), port('waiting_test')])).label).toBe(
      'In use on 1 of 2 transports',
    );
    // On none yet: the missing step, as before.
    expect(usablePill(across('to_send', [port('to_send')])).label).toBe('Not sent to nodes yet');
    expect(usablePill(across('in_use', [port('in_use'), port('in_use')])).label).toBe('In use');
  });

  test('every transport still to send to waits for its router: it says a router is needed', () => {
    const waits = across('to_send', [port('to_send', { needsRouter: true })]);
    expect(usablePill(waits)).toEqual({ kind: 'warn', label: 'Needs a router' });
    expect(portTally(waits.delivery)).toEqual({ ports: 1, inUse: 0, routerOnly: true });
    // One transport can take a send: a send is the next step.
    const some = across('to_send', [port('to_send', { needsRouter: true }), port('to_send')]);
    expect(usablePill(some).label).toBe('Not sent to nodes yet');
  });

  test('the sheet lists each transport with what it does with the SNI', () => {
    const lines = portLines(
      across('to_send', [
        port('in_use', { inUseOn: 2, nodes: 2 }),
        port('to_send', { needsRouter: true, tag: 'XHTTP' }),
        port('to_send', { tag: 'OTHER' }),
        port('idle', { nodes: 0, tag: 'BARE' }),
        port('waiting_test', { tag: 'TEST' }),
      ]),
    );
    expect(lines.map((l) => [l.tone, l.text])).toEqual([
      ['ok', 'Members get it here (2 of 2 nodes).'],
      ['wait', 'Not on the node. Turn this transport’s router on first.'],
      ['wait', 'Not on the node yet. The next send adds it.'],
      ['muted', 'No node here is fronted, so no member gets it.'],
      ['wait', 'On the node. Members get it after a test passes.'],
    ]);
    expect(lines[1]).toMatchObject({ tag: 'XHTTP', backendSlug: 'kc' });
    // A row read before the server sent transports: no lines, the old pill.
    expect(portLines(row('a'))).toEqual([]);
  });

  test("a preferred SNI's own state comes first", () => {
    expect(preferredPill('blocked_there', null)).toEqual({ kind: 'bad', label: 'Blocked here' });
    expect(preferredPill('waiting_room', null).label).toBe('No room');
    expect(preferredPill('active', null)).toEqual({ kind: 'bad', label: 'Unusable' });
  });

  test('a blocked SNI names why, and "blocked" names the country', () => {
    expect(notUsablePill('burned', 'IR')).toEqual({ kind: 'bad', label: 'Marked blocked' });
    expect(notUsablePill('blocked', 'IR').label).toBe('Blocked in IR');
    expect(notUsablePill('refused', 'IR').kind).toBe('warn');
    expect(notUsablePill('checking', 'IR').kind).toBe('busy');
  });
});

describe('the SNIs view', () => {
  const names = pageNames([
    detail('a', [
      row('one.example', { provenIn: ['IR'] }),
      row('two.example'),
      row('blocked.example', { blockedIn: ['IR'] }),
      row('gone.example', { status: 'burned' }),
      row('new.example', { qualification: 'pending' }),
      row('old.example', { status: 'retired' }),
    ]),
  ]);

  test('Preferred, Usable, Blocked and Not in use, with counts that are the rows', () => {
    const v = snisView(names, order('IR', ['two.example']), 'IR', CURATED, new Map());
    expect(v.rows.preferred.map((r) => r.name)).toEqual(['two.example']);
    expect(v.rows.usable.map((r) => r.name)).toEqual(['one.example']);
    expect(v.rows.blocked.map((r) => [r.name, r.pill.label])).toEqual([
      ['blocked.example', 'Blocked in IR'],
      ['gone.example', 'Marked blocked'],
    ]);
    expect(v.rows.idle.map((r) => r.name)).toEqual(['new.example', 'old.example']);
    for (const g of ['preferred', 'usable', 'blocked', 'idle'] as const)
      expect(v.counts[g]).toBe(v.rows[g].length);
    expect(v.total).toBe(6);
  });

  test('blocked in one country is usable everywhere else', () => {
    const v = snisView(names, null, '*', CURATED, new Map());
    expect(v.rows.usable.map((r) => r.name)).toContain('blocked.example');
    expect(v.rows.blocked.map((r) => r.name)).toEqual(['gone.example']);
  });

  test("a cell per censored country: what is known there, and its place in that country's order", () => {
    const ranks = ranksOf([order('CN', ['one.example', 'two.example'])]);
    const v = snisView(names, null, 'IR', CURATED, ranks);
    const one = v.rows.usable.find((r) => r.name === 'one.example')!;
    expect(one.cells).toEqual([
      { cc: 'IR', tone: 'ok', rank: null, label: 'Iran: works' },
      { cc: 'CN', tone: 'none', rank: 1, label: 'China: preferred 1st, not known' },
    ]);
    const blocked = v.rows.blocked.find((r) => r.name === 'blocked.example')!;
    expect(blocked.cells[0]!.tone).toBe('bad');
  });

  test('ordinals', () => {
    expect([1, 2, 3, 4, 11, 12, 13, 21, 22, 101, 111].map(ordinal)).toEqual([
      '1st',
      '2nd',
      '3rd',
      '4th',
      '11th',
      '12th',
      '13th',
      '21st',
      '22nd',
      '101st',
      '111th',
    ]);
  });
});

describe('problems', () => {
  const vantage = (country: string, decision: 'suggest' | 'conflict') => ({
    country,
    latest: 'failing' as const,
    suggestion: 'blocked' as const,
    reason: null,
    provenance: 'probe' as const,
    decision,
    okVantages: 0,
    okNetworks: 0,
    failVantages: 5,
    failNetworks: 3,
    pathFailures: 0,
    reportsAgree: true,
    lastAt: '2026-12-07T10:00:00.000Z',
    lastOkAt: null,
    lastRequestedAt: null,
  });
  const names = pageNames([
    detail('a', [
      row('ok.example'),
      row('pref.example', { blockedIn: ['IR'] }),
      row('stranded.example', {
        status: 'suspended',
        qualification: 'failed',
        operatorProvenIn: ['RU'],
        delivery: { state: 'failing', inUseOn: 0, nodes: 1, onNode: false },
      }),
      row('failing.example', {
        qualification: 'failed',
        code: 'q_cert',
        delivery: { state: 'failing', inUseOn: 2, nodes: 2, onNode: true },
      }),
      row('checked.example', { vantage: [vantage('CN', 'suggest')] }),
      row('mine.example', { vantage: [vantage('IR', 'conflict')] }),
      row('reported.example', { suspectIn: ['CN'] }),
      row('gone.example', {
        status: 'burned',
        delivery: { state: 'failing', inUseOn: 0, nodes: 1, onNode: false },
      }),
    ]),
  ]);

  test('one row per SNI and reason, worst first, every country order looked at', () => {
    const ps = sniProblems(names, [
      order('IR', ['pref.example'], 'blocked_there'),
      order('CN', ['nothing.example'], 'unusable'),
    ]);
    expect(ps.map((p) => [p.severity, p.subject, p.title])).toEqual([
      ['critical', 'failing.example', 'Its cover site stopped serving it'],
      ['warning', 'checked.example', 'Checks from inside China say it is blocked there'],
      ['warning', 'nothing.example', 'Preferred in China, but no transport can hand it out'],
      ['warning', 'pref.example', 'Preferred in Iran, but blocked there'],
      ['warning', 'stranded.example', 'Marked works in Russia, but no member gets it'],
      ['info', 'mine.example', 'Checks from inside Iran disagree with your mark'],
      ['info', 'reported.example', 'Members in China report trouble with it'],
    ]);
  });

  test('each problem opens into its fix', () => {
    const ps = sniProblems(names, [order('IR', ['pref.example'], 'blocked_there')]);
    const by = (s: string) => ps.find((p) => p.subject === s)!;
    expect(by('pref.example').fixes).toEqual(['unprefer', 'details']);
    expect(fixLabel(by('pref.example'), 'unprefer')).toBe('Stop preferring it in IR');
    expect(by('stranded.example').fixes).toEqual(['move', 'details']);
    expect(by('failing.example').fixes).toEqual(['recheck', 'retire', 'details']);
    expect(by('checked.example').fixes).toEqual(['apply_checks', 'details']);
    expect(fixLabel(by('checked.example'), 'apply_checks')).toBe('Mark it blocked in CN');
  });

  test('a list adds its own: off, and SNIs found for it', () => {
    const d = detail('a', [], { enabled: false });
    d.suggestions = 6;
    const ps = listProblems(d, [
      ...sniProblems(names, []),
      {
        id: 'x',
        severity: 'warning',
        title: 'Elsewhere',
        subject: 'b.example',
        fact: null,
        why: '',
        fixes: [],
        country: null,
        listSlug: 'b',
        since: null,
      },
    ]);
    expect(ps[0]!.title).toBe('This list is off');
    expect(ps[1]!.title).toBe('6 SNIs found for it');
    expect(ps.some((p) => p.listSlug === 'b')).toBe(false);
  });
});

describe('a list', () => {
  const d = detail('a', [
    row('a.example'),
    row('b.example', { blockedIn: ['CN'] }),
    row('gone.example', { status: 'burned', blockedIn: ['CN'] }),
    row('off.example', { offNetwork: true }),
    row('new.example', { qualification: 'pending' }),
  ]);

  test("its card's pill is the page's Unavailable count, and its countries count what works there", () => {
    const card = listCard(d, CURATED, new Map(), null);
    const view = listView(d, CURATED, new Map());
    expect(card.pill).toEqual({ kind: 'warn', label: `${view.counts.blocked} unavailable` });
    expect(view.counts.blocked).toBe(2);
    expect(card.countries).toEqual([
      { cc: 'IR', works: 2, blocked: 0, label: 'Iran: 2 work' },
      { cc: 'CN', works: 1, blocked: 1, label: 'China: 1 work, 1 blocked there' },
    ]);
  });

  test('Preferred on a list means preferred in any country', () => {
    const view = listView(d, CURATED, ranksOf([order('IR', ['a.example'])]));
    expect(view.rows.preferred.map((r) => r.name)).toEqual(['a.example']);
    expect(view.rows.preferred[0]!.cells[0]!.rank).toBe(1);
  });

  test('the pill: off first, then not used, then blocked, else how many work', () => {
    const clean = listView(detail('c', [row('a.example')]), CURATED, new Map());
    const blocked = listView(
      detail('b', [row('a.example', { status: 'burned' })]),
      CURATED,
      new Map(),
    );
    expect(listPill(false, 1, clean)).toEqual({ kind: 'muted', label: 'Off' });
    expect(listPill(true, 0, clean)).toEqual({ kind: 'muted', label: 'Not used' });
    expect(listPill(true, 0, blocked)).toEqual({ kind: 'muted', label: 'Not used' });
    expect(listPill(true, 1, blocked).kind).toBe('warn');
    expect(listPill(true, 1, clean)).toEqual({ kind: 'ok', label: '1 eligible' });
  });

  test('lists in use first, unused ones sink and keep their order', () => {
    const lists = [
      { slug: 'a', bindings: 0 },
      { slug: 'b', bindings: 2 },
      { slug: 'c', bindings: 0 },
      { slug: 'd', bindings: 1 },
    ];
    expect(usedFirst(lists, (l) => l.bindings).map((l) => l.slug)).toEqual(['b', 'd', 'a', 'c']);
  });

  test('which transports use it, on how many nodes', () => {
    expect(usedByWords(0, null)).toBe('No transport uses it yet');
    expect(usedByWords(2, null)).toBe('Used by 2 transports');
    expect(usedByWords(2, { transports: 3, nodes: 1 })).toBe('Used by 3 transports on 1 node');
  });
});

describe('a transport', () => {
  const t = (over: Partial<SniTransport> = {}): SniTransport => ({
    transportUuid: 't',
    tag: 'VLESS_REALITY',
    profileUuid: 'p',
    profileName: 'Main',
    port: 443,
    coverSite: null,
    listed: 3,
    profileNodes: [
      { nodeUuid: 'n1', name: 'a' },
      { nodeUuid: 'n2', name: 'b' },
    ],
    list: {
      slug: 'a',
      label: 'A',
      enabled: true,
      bindingId: 'b',
      counts: { inUse: 3, waitingTest: 0, toSend: 0, idle: 0, checking: 1, failing: 0, off: 0 },
      suggestions: 0,
    },
    send: null,
    nodes: [],
    sameCoverSite: [],
    ...over,
  });

  test('its pill follows its next step; a transport in use stays In use while SNIs are checked', () => {
    expect(transportPill({ kind: 'send' }, t())).toEqual({
      kind: 'info',
      label: 'Not sent to nodes yet',
    });
    expect(transportPill({ kind: 'checking', count: 1 }, t())).toEqual({
      kind: 'ok',
      label: 'In use',
    });
    expect(transportPill({ kind: 'list_off' }, t()).label).toBe('Off');
  });

  test("its 24 h bars: the worst of every node behind it, the app check and each country's", () => {
    const checks = (app: string[], ir: string[]) => ({
      from: '2026-12-07T00:00:00.000Z',
      bars: null,
      transports: [
        {
          tag: 'VLESS_REALITY',
          app: app as never,
          countries: [{ country: 'IR', bars: ir as never }],
        },
        { tag: 'OTHER', app: ['bad', 'bad'] as never, countries: [] },
      ],
      addresses: [],
    });
    const bars = transportBars(
      [
        { nodeUuid: 'n1', checks: checks(['ok', 'ok', 'warn'], ['ok', 'none', 'ok']) },
        { nodeUuid: 'n2', checks: checks(['ok', 'bad', 'ok'], ['none', 'ok', 'ok']) },
        { nodeUuid: 'elsewhere', checks: checks(['bad', 'bad', 'bad'], []) },
      ],
      t(),
    );
    expect(bars).toEqual(['ok', 'bad', 'warn']);
    expect(transportBars([{ nodeUuid: 'n1', checks: null }], t())).toBeNull();
  });

  test('mergeWorst aligns rows at the newest end', () => {
    expect(mergeWorst([['ok', 'ok', 'ok'], ['bad']])).toEqual(['ok', 'ok', 'bad']);
    expect(mergeWorst([['none', 'none']])).toBeNull();
    expect(mergeWorst([null, []])).toBeNull();
  });
});

describe('effective use and saved preference', () => {
  const page = (patch: Partial<SniNameRow> = {}) =>
    pageNames([detail('list', [row('a.example', patch)])])[0]!;
  test('a country block wins locally even with positive global use', () => {
    const p = page({ blockedIn: ['IR'] });
    expect(nameOutcome(p, 'IR', 'active').title).toBe('Blocked in Iran');
    expect(nameOutcome(p, 'CN').tone).toBe('available');
    expect(nameOutcome(p, '*').reason).toContain('Country blocks still apply');
  });
  test('a failed check can coexist with retained use, or no delivery at all', () => {
    const p = page({ qualification: 'failed', code: 'q_cert', operatorProvenIn: ['IR'] });
    expect(nameOutcome(p, 'IR', 'active').title).toContain('Still in use');
    p.row.delivery.inUseOn = 0;
    expect(nameOutcome(p, 'IR', 'unusable')).toMatchObject({ tone: 'unavailable', next: 'move' });
    p.list.router = true;
    expect(nameOutcome(p, 'IR').reason).toContain('Its own site');
    expect(nameOutcome(p, 'IR').next).toBe('check');
  });
  test('a partial rollout can deliver on some nodes, a check alone cannot', () => {
    const p = page({ delivery: { state: 'waiting_test', inUseOn: 1, nodes: 2, onNode: true } });
    expect(nameOutcome(p, 'IR').tone).toBe('available');
    p.row.delivery.inUseOn = 0;
    expect(nameOutcome(p, 'IR').tone).toBe('waiting');
    expect(nameOutcome(p, 'IR', 'waiting_room').reason).toContain('free slot');
    expect(nameOutcome(null, 'IR', 'unusable').tone).toBe('unavailable');
  });
  test('ties reflect the configured band size, and saves name the scope', () => {
    expect(orderRule(1)).toContain('own priority');
    expect(orderRule(4)).toContain('4 positions');
    expect(orderSaved('*')).toBe('Everywhere fallback saved.');
    expect(orderSaved('IR')).toBe('Order saved for Iran only.');
  });
});
