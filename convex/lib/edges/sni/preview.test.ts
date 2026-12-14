/**
 * "What a member gets" (pure): the sample member through the real assignment
 * on one port, and why each other name of the list was not handed.
 */
import { describe, expect, test } from 'vitest';
import type { AssignableSni, PublishedEdge } from '../assignment';
import type { EffectiveRule } from '../render';
import {
  boundExplanations,
  reasonCounts,
  samplePort,
  whyNotHanded,
  type ListNameFacts,
  type PreviewPort,
  type PreviewSettings,
} from './preview';

const PROTO = { protocol: 'vless', streamTransport: 'raw', security: 'reality' } as const;
const KEY = 'a1b2c3d4'.repeat(8);

const active = (sni: string, over: Partial<AssignableSni> = {}): AssignableSni => ({
  sni,
  status: 'active',
  ...over,
});

function pub(over: Partial<PublishedEdge> & { edgeId: string; poolIndex: number }): PublishedEdge {
  return {
    provider: 'p1',
    listenerId: 'L',
    listenerKey: 'a',
    matchRule: { kind: 'remark', remark: 'a' },
    proto: PROTO,
    edgePort: 443,
    layer: 'l4',
    addresses: { v4: `198.51.100.${over.poolIndex + 1}` },
    serverNames: [],
    sniPick: 'hrw1',
    ...over,
  } as PublishedEdge;
}

const fact = (name: string, over: Partial<ListNameFacts> = {}): ListNameFacts => ({
  name,
  status: 'active',
  qualification: 'ok',
  code: null,
  blockedIn: [],
  ...over,
});

const SETTINGS: PreviewSettings = {
  key: KEY,
  country: 'AA',
  curated: ['AA', 'BB'],
  steer: true,
  namesByCountry: true,
  rule: { includeBackup: true, canEmitV6: true, namesPerEndpoint: 2, backupNames: 1 },
  preferDistinctProviders: true,
  minProvenForExclusive: 1,
  now: 1_800_000_000_000,
};

function port(names: AssignableSni[], over: Partial<PreviewPort> = {}): PreviewPort {
  return {
    listenerId: 'L',
    listenerKey: 'a',
    presentsNames: true,
    sniPick: 'hrw1',
    usable: true,
    names,
    overCap: new Set(),
    ...over,
  };
}

describe('whyNotHanded', () => {
  const where = { country: 'AA', curated: ['AA', 'BB'] };
  const p = port([active('on.example'), active('blocked.example', { blockedIn: ['AA'] })]);

  test('a handed name has no reason', () => {
    expect(whyNotHanded('on.example', fact('on.example'), p, new Set(['on.example']), where)).toBe(
      null,
    );
  });

  test('the list says first: retired, the cover site refuses it, still being checked', () => {
    const none = new Set<string>();
    expect(
      whyNotHanded('x.example', fact('x.example', { status: 'burned' }), p, none, where),
    ).toMatchObject({ reason: 'retired' });
    expect(
      whyNotHanded(
        'x.example',
        fact('x.example', { status: 'suspended', qualification: 'failed', code: 'q_unreachable' }),
        p,
        none,
        where,
      ),
    ).toEqual({ name: 'x.example', reason: 'cover_refuses', code: 'q_unreachable' });
    // A failed check alone (not suspended yet) already keeps it off.
    expect(
      whyNotHanded(
        'x.example',
        fact('x.example', { qualification: 'failed', code: 'q_cert' }),
        p,
        none,
        where,
      ),
    ).toMatchObject({ reason: 'cover_refuses', code: 'q_cert' });
    expect(
      whyNotHanded('x.example', fact('x.example', { qualification: 'pending' }), p, none, where),
    ).toMatchObject({ reason: 'checking' });
  });

  test('a mark there wins over where the name stands on the node', () => {
    const none = new Set<string>();
    // By the list's mark, before it reached the node.
    expect(
      whyNotHanded('new.example', fact('new.example', { blockedIn: ['AA'] }), p, none, where),
    ).toMatchObject({ reason: 'blocked' });
    // By the port's copy.
    expect(whyNotHanded('blocked.example', fact('blocked.example'), p, none, where)).toMatchObject({
      reason: 'blocked',
    });
    // Blocked elsewhere only: not a reason in AA.
    expect(
      whyNotHanded('on.example', fact('on.example', { blockedIn: ['BB'] }), p, none, where),
    ).toMatchObject({ reason: 'outside_slots' });
  });

  test('eligible but not on the node: over the cap, or not there yet', () => {
    const none = new Set<string>();
    const full = port([active('on.example')], { overCap: new Set(['late.example']) });
    expect(whyNotHanded('late.example', fact('late.example'), full, none, where)).toMatchObject({
      reason: 'over_cap',
    });
    expect(whyNotHanded('soon.example', fact('soon.example'), full, none, where)).toMatchObject({
      reason: 'not_on_node',
    });
  });

  test('on the node but offered by none of the member’s addresses: off-network', () => {
    const none = new Set<string>();
    const both = port([active('on.example'), active('far.example')]);
    // The router's render leaves an off-network name out of each address's names.
    const given = [
      pub({ edgeId: 'e1', poolIndex: 0, serverNames: [active('on.example')] }),
      pub({ edgeId: 'e2', poolIndex: 1, serverNames: [active('on.example')] }),
    ];
    expect(
      whyNotHanded('far.example', fact('far.example'), both, none, where, given),
    ).toMatchObject({ reason: 'off_network' });
    // One address offers it: just a slot.
    const one = [given[0]!, pub({ edgeId: 'e3', poolIndex: 2, serverNames: [...both.names] })];
    expect(whyNotHanded('far.example', fact('far.example'), both, none, where, one)).toMatchObject({
      reason: 'outside_slots',
    });
    // A mark there still wins.
    expect(
      whyNotHanded(
        'far.example',
        fact('far.example', { blockedIn: ['AA'] }),
        both,
        none,
        where,
        given,
      ),
    ).toMatchObject({ reason: 'blocked' });
    // An L7 front presents its own hostname: it says nothing about names.
    const front = [
      pub({ edgeId: 'e4', poolIndex: 3, layer: 'l7', addresses: { hostname: 'front.example' } }),
    ];
    expect(
      whyNotHanded('far.example', fact('far.example'), both, none, where, front),
    ).toMatchObject({ reason: 'outside_slots' });
  });

  test('samplePort names an off-network name for what it is', () => {
    const all = ['a.example', 'b.example', 'c.example', 'd.example'].map((n) => active(n));
    const offered = all.slice(0, 3);
    const pubd = [
      pub({ edgeId: 'e-near', poolIndex: 0, serverNames: offered, meantFor: ['AA'] }),
      pub({ edgeId: 'e-far', poolIndex: 1, provider: 'p2', serverNames: offered }),
    ];
    const list = new Map(all.map((n) => [n.sni, fact(n.sni)] as const));
    const s = samplePort({ published: pubd }, port(all), list, SETTINGS, new Map());
    expect(s.handed).not.toContain('d.example');
    expect(s.notHanded.find((r) => r.name === 'd.example')?.reason).toBe('off_network');
  });

  test('a country names are not judged in: a name blocked somewhere is the last resort', () => {
    const nowhere = { country: 'ZZ', curated: ['AA', 'BB'] };
    const both = port([active('fine.example'), active('some.example', { blockedIn: ['BB'] })]);
    expect(
      whyNotHanded('some.example', fact('some.example'), both, new Set(['fine.example']), nowhere),
    ).toMatchObject({ reason: 'blocked_elsewhere' });
    // Without a country context at all it is just a slot.
    expect(
      whyNotHanded('some.example', fact('some.example'), both, new Set(['fine.example']), null),
    ).toMatchObject({ reason: 'outside_slots' });
  });
});

describe('samplePort', () => {
  const names = ['a.example', 'b.example', 'c.example', 'd.example'].map((n) => active(n));
  const published = [
    pub({ edgeId: 'e-near', poolIndex: 0, serverNames: names, meantFor: ['AA'] }),
    pub({ edgeId: 'e-far', poolIndex: 1, provider: 'p2', serverNames: names }),
    // Another port of the same node: never handed on this one.
    pub({ edgeId: 'e-other', poolIndex: 2, listenerId: 'M', listenerKey: 'b', serverNames: names }),
  ];
  const locations = new Map([
    ['e-near', 'Place one'],
    ['e-far', 'Place two'],
  ]);
  const list = new Map(
    [
      fact('a.example'),
      fact('b.example'),
      fact('c.example'),
      fact('d.example'),
      fact('refused.example', {
        status: 'suspended',
        qualification: 'failed',
        code: 'q_unreachable',
      }),
    ].map((f) => [f.name, f] as const),
  );

  test('the front meant for the country comes first, then the backup, each with its names', () => {
    const s = samplePort({ published }, port(names), list, SETTINGS, locations);
    expect(s.skip).toBe(null);
    expect(s.endpoints.map((e) => [e.edgeId, e.role, e.first, e.location, e.meantFor])).toEqual([
      ['e-near', 'primary', true, 'Place one', true],
      ['e-far', 'backup', false, 'Place two', false],
    ]);
    expect(s.endpoints[0]!.names).toHaveLength(2);
    expect(s.endpoints[1]!.names).toHaveLength(1);
    // The backup avoids the primary's names while the list allows it.
    expect(new Set(s.handed).size).toBe(3);
    expect(s.endpoints.some((e) => e.edgeId === 'e-other')).toBe(false);
  });

  test('every name of the list not handed has exactly one reason', () => {
    const s = samplePort({ published }, port(names), list, SETTINGS, locations);
    const explained = new Map(s.notHanded.map((r) => [r.name, r]));
    expect(explained.get('refused.example')).toMatchObject({
      reason: 'cover_refuses',
      code: 'q_unreachable',
    });
    const spare = ['a.example', 'b.example', 'c.example', 'd.example'].filter(
      (n) => !s.handed.includes(n),
    );
    expect(spare).toHaveLength(1);
    expect(explained.get(spare[0]!)?.reason).toBe('outside_slots');
    expect(s.notHanded).toHaveLength(2);
    expect(reasonCounts(s.notHanded)).toEqual({ cover_refuses: 1, outside_slots: 1 });
  });

  test('the same key gives the same answer; another key may differ', () => {
    const one = samplePort({ published }, port(names), list, SETTINGS, locations);
    const again = samplePort({ published }, port(names), list, SETTINGS, locations);
    expect(again).toEqual(one);
  });

  test('a name blocked there is never handed, and says so', () => {
    const marked = names.map((n) => (n.sni === 'a.example' ? { ...n, blockedIn: ['AA'] } : n));
    const pool = published.map((e) => ({ ...e, serverNames: marked }));
    for (const key of ['1'.repeat(64), '2'.repeat(64), '3'.repeat(64)]) {
      const s = samplePort(
        { published: pool },
        port(marked),
        list,
        { ...SETTINGS, key },
        locations,
      );
      expect(s.handed).not.toContain('a.example');
      expect(s.notHanded.find((r) => r.name === 'a.example')?.reason).toBe('blocked');
    }
  });

  test('a port that is off or has no address hands nothing, and says why', () => {
    expect(
      samplePort({ published }, port(names, { usable: false }), list, SETTINGS, locations).skip,
    ).toBe('not_usable');
    const unpublished = published.map((e) => ({ ...e, eligible: false }));
    const s = samplePort({ published: unpublished }, port(names), list, SETTINGS, locations);
    expect(s.skip).toBe('no_address');
    expect(s.handed).toEqual([]);
  });

  test('without the steering switch the walk ignores the country for addresses', () => {
    const s = samplePort(
      { published },
      port(names),
      list,
      { ...SETTINGS, steer: false },
      locations,
    );
    expect(s.endpoints.every((e) => e.meantFor === false)).toBe(true);
  });

  test('another mode family is located nowhere: a name blocked somewhere is the last resort', () => {
    const marked = names.map((n) => (n.sni === 'a.example' ? { ...n, blockedIn: ['BB'] } : n));
    const pool = published.map((e) => ({ ...e, serverNames: marked }));
    const s = samplePort(
      { published: pool },
      port(marked),
      list,
      { ...SETTINGS, namesByCountry: false },
      locations,
    );
    expect(s.handed).not.toContain('a.example');
    expect(s.notHanded.find((r) => r.name === 'a.example')?.reason).toBe('blocked_elsewhere');
  });

  const RULE: EffectiveRule = {
    enabled: true,
    autoGroup: true,
    dropTemplateEntries: true,
    maxEntries: 0,
    order: 'primary-first',
    includeBackup: true,
    ipv6Mode: 'both',
    namesPerEndpoint: 2,
    backupNames: 1,
  };

  test('the body is cut as a render cuts it: a capped body carries no backup', () => {
    const uncut = samplePort(
      { published },
      port(names),
      list,
      { ...SETTINGS, body: { rule: RULE, autoGroup: true } },
      locations,
    );
    expect(uncut.endpoints.map((e) => e.role)).toEqual(['primary', 'backup']);
    expect(uncut.handed).toHaveLength(3);
    // One entry: the primary's first name alone (further names and the backup are cut first).
    const capped = samplePort(
      { published },
      port(names),
      list,
      { ...SETTINGS, body: { rule: { ...RULE, maxEntries: 1 }, autoGroup: true } },
      locations,
    );
    expect(capped.endpoints.map((e) => [e.role, e.names.length, e.first])).toEqual([
      ['primary', 1, true],
    ]);
    expect(capped.handed).toHaveLength(1);
    // A name the cap cut is explained, not shown as handed.
    expect(capped.notHanded.filter((r) => r.reason === 'outside_slots')).toHaveLength(3);
    // Backup first under a cap of one: the backup is the only address.
    const backupFirst = samplePort(
      { published },
      port(names),
      list,
      {
        ...SETTINGS,
        rule: { ...SETTINGS.rule, backupFirst: true },
        body: { rule: { ...RULE, maxEntries: 1, order: 'backup-first' }, autoGroup: true },
      },
      locations,
    );
    expect(backupFirst.endpoints.map((e) => [e.role, e.first])).toEqual([['backup', true]]);
  });

  test('rendering off for the app: no address and no SNI is handed, and the port says so', () => {
    const s = samplePort(
      { published },
      port(names),
      list,
      { ...SETTINGS, body: { rule: { ...RULE, enabled: false }, autoGroup: true } },
      locations,
    );
    expect(s).toMatchObject({ skip: 'render_off', endpoints: [], handed: [], notHanded: [] });
  });

  test('explanations: the most fixable first, cut per port and over the answer', () => {
    const s = samplePort({ published }, port(names), list, SETTINGS, locations);
    expect(s.notHanded[0]!.reason).toBe('cover_refuses');
    const many = (n: number) => ({
      notHanded: Array.from({ length: n }, (_, i) => ({
        name: `n${i}.example`,
        reason: 'outside_slots' as const,
        code: null,
      })),
      notHandedMore: 0,
    });
    const cut = boundExplanations([many(5), many(5), many(5)], 3, 7);
    expect(cut.map((p) => [p.notHanded.length, p.notHandedMore])).toEqual([
      [3, 2],
      [3, 2],
      [1, 4],
    ]);
  });
});
