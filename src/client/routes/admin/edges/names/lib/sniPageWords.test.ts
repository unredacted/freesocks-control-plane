import { describe, expect, test } from 'vitest';
import type { SniFamilyDetail, SniNameRow } from '../../../../../../shared/contracts/sni';
import { SNI_PREFERENCE_STATES } from '../../../../../../shared/contracts/sniPreferences';
import {
  NOT_USABLE_WORD,
  PREFERENCE_STATE_WORDS,
  checkSentence,
  countryChips,
  countryStates,
  countryTab,
  countryTabs,
  coverKindWords,
  deliverySentence,
  deliveryStatus,
  groupNames,
  historyLines,
  listLine,
  movedTo,
  notUsableReason,
  notUsableSentence,
  notUsableSummary,
  offNetworkChip,
  siteSentence,
  pageNames,
  preferenceSavedWords,
  preferredStatus,
  withPreferred,
  withoutPreferred,
  type PageName,
} from './sniPageWords';

const NOW = Date.parse('2026-12-02T12:00:00Z');
const daysAgo = (d: number) => new Date(NOW - d * 86_400_000).toISOString();

function row(name: string, over: Partial<SniNameRow> = {}): SniNameRow {
  return {
    name,
    seq: 1,
    status: 'active',
    qualification: 'ok',
    code: null,
    tlsVersion: 'TLSv1.3',
    alpn: 'h2',
    checkedAt: daysAgo(1),
    offNetwork: false,
    useAnyway: null,
    blockedIn: [],
    provenIn: [],
    suspectIn: [],
    probeMarkedIn: [],
    vantage: [],
    onLists: [],
    preferredIn: [],
    operatorProvenIn: [],
    delivery: { state: 'in_use', inUseOn: 1, nodes: 1, onNode: true },
    site: null,
    ...over,
  };
}
const LIST = {
  slug: 'list-a',
  label: 'List A',
  enabled: true,
  ports: 1,
  cover: 'cover.example:443',
  network: null,
  router: false,
};
const page = (r: SniNameRow, list: Partial<PageName['list']> = {}): PageName => ({
  row: r,
  list: { ...LIST, ...list },
});

describe('pageNames', () => {
  test('every name of every list, with its list, by name', () => {
    const detail = (slug: string, names: SniNameRow[], ports: number): SniFamilyDetail =>
      ({
        family: {
          slug,
          label: slug.toUpperCase(),
          enabled: true,
          target: { kind: 'static', address: `${slug}.example`, port: 443 },
          network: slug === 'b' ? { slug: 'n', label: 'Net N', ranges: 1 } : null,
        },
        names,
        bindings: Array.from({ length: ports }, (_, i) => ({ id: `${slug}${i}` })),
      }) as unknown as SniFamilyDetail;
    const out = pageNames([detail('a', [row('z.example')], 2), detail('b', [row('a.example')], 0)]);
    expect(out.map((n) => n.row.name)).toEqual(['a.example', 'z.example']);
    expect(out[0]!.list).toEqual({
      slug: 'b',
      label: 'B',
      enabled: true,
      ports: 0,
      cover: 'b.example:443',
      network: 'Net N',
      router: false,
    });
    expect(out[1]!.list.ports).toBe(2);
  });
});

describe('the country bar', () => {
  test('Everywhere first, then the censored countries', () => {
    expect(countryTabs(['IR', 'CN', 'bad'])).toEqual(['*', 'IR', 'CN']);
    expect(countryTab('*')).toBe('Everywhere');
    expect(countryTab('IR')).toBe('IR');
  });
});

describe('notUsableReason', () => {
  test('a usable name has none', () => {
    expect(notUsableReason(page(row('a.example')), 'IR')).toBeNull();
  });
  test('one reason each, the first that applies', () => {
    expect(notUsableReason(page(row('a', { status: 'burned' })), '*')).toBe('burned');
    expect(notUsableReason(page(row('a', { status: 'retired' })), '*')).toBe('retired');
    expect(notUsableReason(page(row('a', { blockedIn: ['IR'] })), 'IR')).toBe('blocked');
    expect(notUsableReason(page(row('a', { offNetwork: true })), '*')).toBe('off_network');
    expect(notUsableReason(page(row('a', { qualification: 'pending' })), '*')).toBe('checking');
    expect(notUsableReason(page(row('a', { qualification: 'failed' })), '*')).toBe('refused');
    expect(notUsableReason(page(row('a', { status: 'suspended' })), '*')).toBe('refused');
    expect(notUsableReason(page(row('a'), { enabled: false }), '*')).toBe('list_off');
    expect(notUsableReason(page(row('a'), { ports: 0 }), '*')).toBe('no_port');
  });
  test('a router list SNI: off-network only when no front offers it, after its own checks', () => {
    const site = (offNetwork: number) => ({ networks: ['Net A'], fronts: 2, offNetwork });
    const router = { router: true };
    expect(notUsableReason(page(row('a', { site: site(1) }), router), '*')).toBeNull();
    expect(notUsableReason(page(row('a', { site: site(2) }), router), '*')).toBe('off_network');
    const allowed = { at: daysAgo(0), by: null, reason: null };
    expect(
      notUsableReason(page(row('a', { site: site(2), useAnyway: allowed }), router), '*'),
    ).toBeNull();
    // A real failure is said first, allowed off-network or not.
    for (const useAnyway of [null, allowed])
      expect(
        notUsableReason(
          page(
            row('a', { site: site(2), useAnyway, status: 'suspended', code: 'q_unreachable' }),
            router,
          ),
          '*',
        ),
      ).toBe('refused');
    const failing = page(
      row('a', { site: site(0), qualification: 'failed', code: 'q_unreachable' }),
      router,
    );
    expect(notUsableSentence('refused', failing, '*')).toMatch(
      /^Its own site does not serve it.*Its own site could not be reached\.$/,
    );
    expect(
      notUsableSentence('off_network', page(row('a', { site: site(2) }), router), '*'),
    ).toMatch(/Allow it off-network/);
  });
  test('a router list SNI: its checks and where its own site lives', () => {
    const r = (over: Partial<SniNameRow>) =>
      row('a', { site: { networks: ['Net A'], fronts: 3, offNetwork: 0 }, ...over });
    expect(checkSentence(r({}), NOW)).toMatch(/^Its own site serves it over TLS 1.3/);
    expect(checkSentence(r({ qualification: 'failed', code: 'q_cert' }), NOW)).toMatch(
      /^Its own site has no valid certificate/,
    );
    expect(siteSentence(r({}))).toBe(
      'Its own site is on Net A. Every front of its transport is on its network.',
    );
    expect(siteSentence(r({ site: { networks: ['Net A'], fronts: 3, offNetwork: 2 } }))).toBe(
      'Its own site is on Net A. 2 of 3 fronts of its transport are on another network, so those fronts do not offer it.',
    );
    expect(
      siteSentence(
        r({
          site: { networks: ['Net A'], fronts: 1, offNetwork: 1 },
          useAnyway: { at: daysAgo(0), by: null, reason: null },
        }),
      ),
    ).toBe(
      'Its own site is on Net A. Every front of its transport (1) is on another network, and it is allowed there.',
    );
    expect(siteSentence(r({ site: { networks: null, fronts: 1, offNetwork: 0 } }))).toMatch(
      /not known yet/,
    );
    expect(siteSentence(row('a'))).toBeNull();
    expect(offNetworkChip(r({ site: { networks: ['Net A'], fronts: 3, offNetwork: 2 } }))).toBe(
      'Off-network on 2 fronts',
    );
    expect(offNetworkChip(r({}))).toBeNull();
  });
  test('blocked counts only in that country, never Everywhere', () => {
    const r = page(row('a', { blockedIn: ['IR'] }));
    expect(notUsableReason(r, 'CN')).toBeNull();
    expect(notUsableReason(r, '*')).toBeNull();
  });
  test('an allowed off-network name is usable', () => {
    const r = row('a', { offNetwork: true, useAnyway: { at: daysAgo(0), by: 'Op', reason: null } });
    expect(notUsableReason(page(r), '*')).toBeNull();
  });
  test('every reason has one short word and a sentence', () => {
    for (const w of Object.values(NOT_USABLE_WORD))
      expect(w.split(' ').length).toBeLessThanOrEqual(2);
    expect(notUsableSentence('blocked', page(row('a')), 'IR')).toBe(
      'Blocked in IR. Members there never get it.',
    );
    expect(notUsableSentence('refused', page(row('a', { code: 'q_cert' })), '*')).toContain(
      'no valid certificate',
    );
    expect(notUsableSentence('no_port', page(row('a')), '*')).toBe(
      'No transport uses its list, List A, yet.',
    );
  });
});

describe('status words', () => {
  test('one word or two per delivery state', () => {
    const d = (state: SniNameRow['delivery']['state'], onNode = false) =>
      deliveryStatus(row('a', { delivery: { state, inUseOn: 0, nodes: 1, onNode } }));
    expect(d('in_use')).toEqual({ word: 'In use', dot: 'green' });
    expect(d('waiting_test')).toEqual({ word: 'Testing', dot: 'amber' });
    expect(d('to_send').word).toBe('Not sent to nodes yet');
    expect(d('idle').word).toBe('Ready');
    expect(d('idle', true).word).toBe('On node');
    expect(d('failing').dot).toBe('red');
  });
  test("a preferred name's own state comes first", () => {
    const p = page(row('a'));
    expect(preferredStatus('waiting_room', p)).toEqual({ word: 'No room', dot: 'amber' });
    expect(preferredStatus('blocked_there', p).word).toBe('Blocked');
    expect(preferredStatus('unusable', p).word).toBe('Unusable');
    expect(preferredStatus('active', null).word).toBe('Unusable');
    expect(preferredStatus('active', p).word).toBe('In use');
    // The step still missing: never "No room" unless it really does not fit.
    expect(preferredStatus('waiting_test', p)).toEqual({ word: 'Testing', dot: 'amber' });
    expect(preferredStatus('to_send', p)).toEqual({ word: 'Not sent to nodes yet', dot: 'amber' });
    expect(preferredStatus('no_fronted_node', p)).toEqual({ word: 'Not fronted', dot: 'grey' });
    expect(preferredStatus('no_fronted_node', null).word).toBe('Not fronted');
  });

  test("the sheet's two lines never contradict each other", () => {
    for (const state of SNI_PREFERENCE_STATES) {
      const words = PREFERENCE_STATE_WORDS[state];
      expect(words, state).not.toMatch(/[–—]/);
      if (state !== 'waiting_room') expect(words, state).not.toMatch(/full|room|drain/i);
    }
    // A name on the node with no fronted node on its transport.
    const r = row('a', { delivery: { state: 'idle', inUseOn: 0, nodes: 0, onNode: true } });
    expect(deliverySentence(r)).toBe(
      'On the node. No node on its transport is fronted yet, so no member gets it.',
    );
    expect(PREFERENCE_STATE_WORDS.no_fronted_node).toMatch(/no node on its transport is fronted/);
    const fronted = row('a', { delivery: { state: 'idle', inUseOn: 0, nodes: 2, onNode: true } });
    expect(deliverySentence(fronted)).toBe('On the node. No member gets it yet.');
  });
});

describe('chips', () => {
  test('one per country with something known, in the bar order', () => {
    const r = row('a', { provenIn: ['CN'], blockedIn: ['IR'], suspectIn: ['RU'] });
    expect(countryChips(r, ['IR', 'CN', 'RU', 'MM'])).toEqual([
      { cc: 'IR', tone: 'blocked', label: 'Blocked in IR' },
      { cc: 'CN', tone: 'works', label: 'Works in CN' },
      { cc: 'RU', tone: 'suspect', label: 'Reported in RU' },
    ]);
  });
  test('blocked wins over works in the same country', () => {
    expect(countryChips(row('a', { provenIn: ['IR'], blockedIn: ['IR'] }), ['IR'])).toEqual([
      { cc: 'IR', tone: 'blocked', label: 'Blocked in IR' },
    ]);
  });
  test('what the checks suggest shows as May work / May be blocked, not nothing', () => {
    const v = (
      country: string,
      suggestion: 'proven' | 'blocked',
      provenance: 'probe' | 'list',
    ) => ({
      country,
      latest: 'ok' as const,
      suggestion,
      reason: null,
      provenance,
      decision: 'suggest' as const,
      okVantages: 3,
      okNetworks: 2,
      failVantages: 0,
      failNetworks: 0,
      pathFailures: 0,
      reportsAgree: false,
      lastAt: null,
      lastOkAt: null,
      lastRequestedAt: null,
    });
    const r = row('a', { vantage: [v('IR', 'proven', 'probe'), v('CN', 'blocked', 'list')] });
    expect(countryChips(r, ['IR', 'CN'])).toEqual([
      { cc: 'IR', tone: 'suspect', label: 'May work in IR' },
      { cc: 'CN', tone: 'suspect', label: 'May be blocked in CN' },
    ]);
    expect(countryStates(r, ['IR', 'CN'], new Map(), NOW).map((x) => [x.word, x.by])).toEqual([
      ['May work', 'The checks'],
      ['May be blocked', 'A country list'],
    ]);
  });
  test('off-network: alone, with fronts, and allowed', () => {
    expect(offNetworkChip(row('a'))).toBeNull();
    expect(offNetworkChip(row('a', { offNetwork: true }))).toBe('Off-network');
    expect(offNetworkChip(row('a', { offNetwork: true }), 2)).toBe('Off-network on 2 fronts');
    expect(offNetworkChip(row('a', { offNetwork: true }), 1)).toBe('Off-network on 1 front');
    expect(
      offNetworkChip(row('a', { useAnyway: { at: daysAgo(0), by: null, reason: null } })),
    ).toBe('Allowed off-network');
  });
});

describe('groupNames', () => {
  const names = [
    page(row('a.example', { delivery: { state: 'to_send', inUseOn: 0, nodes: 1, onNode: false } })),
    page(
      row('b.example', {
        provenIn: ['IR'],
        delivery: { state: 'to_send', inUseOn: 0, nodes: 1, onNode: false },
      }),
    ),
    page(row('c.example')),
    page(row('d.example', { blockedIn: ['IR'] })),
    page(row('e.example', { status: 'burned' })),
    page(row('f.example', { qualification: 'failed' })),
  ];
  const prefs = {
    country: 'IR',
    spread: 3,
    names: [
      { name: 'gone.example', rank: 2, state: 'unusable' as const },
      { name: 'c.example', rank: 1, state: 'active' as const },
    ],
  };

  test('Preferred in rank order, the rest usable or not', () => {
    const g = groupNames(names, prefs, 'IR');
    expect(g.preferred.map((p) => [p.rank, p.name, p.status.word])).toEqual([
      [1, 'c.example', 'In use'],
      [2, 'gone.example', 'Unusable'],
    ]);
    expect(g.preferred[1]!.page).toBeNull();
    // Known to work there before the rest; c is preferred, so not here.
    expect(g.usable.map((u) => u.name)).toEqual(['b.example', 'a.example']);
    expect(g.notUsable.map((n) => [n.name, n.reason])).toEqual([
      ['d.example', 'blocked'],
      ['f.example', 'refused'],
      ['e.example', 'burned'],
    ]);
  });
  test('Everywhere: nothing is blocked, in use first', () => {
    const g = groupNames(names, null, '*');
    expect(g.preferred).toEqual([]);
    expect(g.usable.map((u) => u.name)).toEqual([
      'c.example',
      'd.example',
      'a.example',
      'b.example',
    ]);
  });
  test('the Not usable summary, most common first', () => {
    const g = groupNames(names, prefs, 'IR');
    expect(notUsableSummary(g.notUsable)).toBe('Blocked 1 · Refused 1 · Marked blocked 1');
    expect(notUsableSummary([...g.notUsable, g.notUsable[1]!])).toBe(
      'Refused 2 · Blocked 1 · Marked blocked 1',
    );
  });
});

describe('reordering', () => {
  test('a drop moves one name', () => {
    expect(movedTo(['a', 'b', 'c', 'd'], 0, 2)).toEqual(['b', 'c', 'a', 'd']);
    expect(movedTo(['a', 'b', 'c', 'd'], 3, 0)).toEqual(['d', 'a', 'b', 'c']);
    expect(movedTo(['a', 'b'], 0, 5)).toEqual(['a', 'b']);
  });
  test('add once, remove', () => {
    expect(withPreferred(['a'], 'b')).toEqual(['a', 'b']);
    expect(withPreferred(['a', 'b'], 'a')).toEqual(['a', 'b']);
    expect(withoutPreferred(['a', 'b'], 'a')).toEqual(['b']);
  });
  test('what a save did', () => {
    expect(preferenceSavedWords('IR', ['a'], ['a', 'b'])).toBe('Preferred in IR: b.');
    expect(preferenceSavedWords('*', ['a', 'b'], ['b'])).toBe('No longer preferred everywhere: a.');
    expect(preferenceSavedWords('IR', ['a', 'b'], ['b', 'a'])).toBe('Order for IR saved.');
  });
});

describe('the Ports tab', () => {
  test('what a list shows a stranger', () => {
    expect(coverKindWords('static')).toBe('One cover site');
    expect(coverKindWords('sni-router')).toBe('Each SNI’s own site');
  });
});

describe('the sheet', () => {
  test('the check against the cover site', () => {
    expect(checkSentence(row('a'), NOW)).toBe(
      'The cover site serves it over TLS 1.3 and HTTP/2. Checked yesterday.',
    );
    expect(checkSentence(row('a', { qualification: 'pending' }), NOW)).toBe(
      'Waiting for its first check against the cover site.',
    );
    expect(
      checkSentence(
        row('a', { qualification: 'failed', code: 'q_tls12', checkedAt: daysAgo(3) }),
        NOW,
      ),
    ).toBe('The cover site does not offer TLS 1.3 for this SNI. Checked 3 days ago.');
  });
  test('by country: the verdict, who said so, the evidence, the rank', () => {
    const r = row('a', {
      provenIn: ['IR'],
      blockedIn: ['CN'],
      probeMarkedIn: ['CN'],
      onLists: [{ cc: 'RU', regime: 'blocklist', label: 'Example list' }],
    });
    const s = countryStates(r, ['IR', 'CN', 'RU'], new Map([['IR', 2]]), NOW);
    expect(s.map((x) => [x.cc, x.word, x.by, x.rank])).toEqual([
      ['IR', 'Works', 'You', 2],
      ['CN', 'Blocked', 'The checks', null],
      ['RU', 'Not known', null, null],
    ]);
    expect(s[2]!.evidence).toEqual(['On Example list (blocked).']);
  });
  test('history, newest first', () => {
    const r = row('a', {
      checkedAt: daysAgo(2),
      useAnyway: { at: daysAgo(0), by: 'Op', reason: 'works there' },
    });
    expect(historyLines(r, NOW)).toEqual([
      'Allowed off-network by Op today: works there',
      'Checked against the cover site 2 days ago.',
    ]);
  });
});

test('the list under an SNI is marked as a list, its style in other words', () => {
  expect(listLine({ label: 'Site per SNI', router: true })).toBe(
    'List: Site per SNI · each SNI’s own site',
  );
  expect(listLine({ label: 'Example', router: false })).toBe('List: Example');
});

test('no em-dash in any of the page words', () => {
  const words = [
    ...Object.values(NOT_USABLE_WORD),
    notUsableSentence('off_network', page(row('a')), '*'),
    coverKindWords('sni-router'),
  ];
  for (const w of words) expect(w).not.toContain('—');
});
