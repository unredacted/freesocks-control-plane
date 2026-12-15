import { describe, expect, test } from 'vitest';
import {
  accountReadiness,
  taskHref,
  accountProblems,
  monthlyCost,
  credentialStatus,
  locationStatus,
  dailyUsage,
  addressOf,
  amount,
  capShare,
  headerLine,
  inUseWords,
  kindLine,
  locationFacts,
  locationPill,
  poolPill,
} from './providerWords';

const cost = (o: {
  cap?: number | null;
  monthly?: number;
  totals?: { currency: string; monthly: number }[];
  atCap?: boolean;
}) => ({
  monthlyCap: o.cap ?? null,
  currency: o.cap === undefined || o.cap === null ? null : 'EUR',
  spend: {
    totals: o.totals ?? [],
    unpriced: 0,
    edges: 2,
    monthly: o.monthly ?? 0,
    atCap: o.atCap ?? false,
  },
});

const acct = (o: Partial<Parameters<typeof accountReadiness>[0]> = {}) => ({
  provider: 'upcloud' as const,
  enabled: true,
  qualified: true,
  frontsTraffic: false,
  lastTestOkAt: '2026-12-08T00:00:00.000Z',
  lastTestError: null,
  locations: Array.from({ length: 4 }, (_, i) => ({
    id: String(i),
    enabled: true,
    qualified: o.qualified ?? true,
    checkError: null,
    label: 'Place ' + i,
  })),
  cost: null,
  ...o,
});

describe('accountReadiness: one pill, worst state first', () => {
  test.each([
    [{ enabled: false, lastTestError: 'edge.x' }, 'muted', 'Off'],
    [{ lastTestError: 'edge.auth' }, 'bad', "Can't connect"],
    [{ lastTestOkAt: null }, 'warn', 'Not tested'],
    [{ cost: cost({ cap: 10, monthly: 10, atCap: true }) }, 'warn', 'At its limit'],
    [{ qualified: false }, 'warn', 'Not trusted'],
    [{}, 'ok', 'Trusted'],
  ])('%o -> %s %s', (o, kind, label) => {
    expect(accountReadiness(acct(o as never)).pill).toEqual({ kind, label });
  });
  test('a DNS-only account is connected, never trusted or not', () => {
    expect(accountReadiness(acct({ provider: 'cloudflare', qualified: false })).pill).toEqual({
      kind: 'ok',
      label: 'Connected',
    });
    expect(accountReadiness(acct({ provider: 'cloudflare', qualified: false })).next).toBeNull();
  });
});

describe('next step', () => {
  test('distinguishes account checks from address checks', () => {
    expect(accountReadiness(acct({ qualified: false })).next).toEqual({
      action: 'address',
      button: 'Use on a node',
    });
    expect(accountReadiness(acct({ lastTestOkAt: null })).next?.action).toBe('credentials');
    expect(accountReadiness(acct({ lastTestError: 'edge.auth' })).next?.button).toBe('Test again');
    expect(accountReadiness(acct({ enabled: false })).next?.action).toBe('enable');
    expect(accountReadiness(acct()).next).toBeNull();
  });
  test('does not offer an address when there is nowhere to make it', () => {
    const loc = acct({ qualified: false }).locations[0]!;
    for (const locations of [
      [],
      [{ ...loc, enabled: false }],
      [{ ...loc, autoQualifyHold: true }],
      [{ ...loc, maxLiveEdges: 1, liveEdges: 1 }],
    ]) {
      expect(accountReadiness(acct({ locations })).next?.action).toBe('locations');
    }
    expect(
      accountReadiness(acct({ provider: 'projectShield', locations: [loc], hostnamePool: [] }))
        .next,
    ).toMatchObject({
      part: 'pool',
    });
    expect(
      accountReadiness(
        acct({
          provider: 'projectShield',
          hostnamePool: [{ state: 'taken' }, { state: 'other_zone' }],
        }),
      ).next,
    ).toMatchObject({ part: 'pool' });
    expect(
      accountReadiness(acct({ provider: 'projectShield', hostnamePool: [{ state: 'free' }] })).next,
    ).toBeNull();
    expect(accountReadiness(acct({ hostnamePool: [] })).next).toBeNull();
  });
  test('keeps working locations visible alongside the exact failing one', () => {
    const loc = acct().locations[0]!;
    const { pill, next } = accountReadiness(
      acct({ locations: [loc, { ...loc, id: 'x&y', checkError: 'zone_x' }] }),
    );
    expect(pill.label).toBe('Partial');
    expect(taskHref('sample', next!)).toBe(
      '/admin/servers/providers/sample?tab=locations&location=x%26y',
    );
  });
  test('daily, live and monthly limits have different fixes', () => {
    expect(
      accountReadiness(acct({ dailyAllocationBudget: 0, allocationsToday: 3 })).next,
    ).toBeNull();
    expect(
      accountReadiness(acct({ dailyAllocationBudget: 3, allocationsToday: 3 })).next,
    ).toMatchObject({ part: 'limits' });
    expect(
      accountReadiness(
        acct({ maxLiveEdges: 2, locations: [{ ...acct().locations[0]!, liveEdges: 2 }] }),
      ).next,
    ).toMatchObject({ part: 'limits' });
    const next = accountReadiness(
      acct({ cost: cost({ cap: 10, monthly: 10, atCap: true }), qualified: false }),
    ).next!;
    expect(taskHref('a', next)).toBe('/admin/servers/providers/a?tab=settings&part=cost');
    expect(monthlyCost(cost({})).limit).toBe('No monthly limit');
  });
});

describe('kindLine', () => {
  test('load balancers count locations, CDNs count zones', () => {
    expect(kindLine(acct())).toBe('Load balancers · 4 locations');
    expect(kindLine(acct({ locations: acct().locations.slice(0, 1) }))).toBe(
      'Load balancers · 1 location',
    );
    expect(kindLine(acct({ provider: 'fastly', locations: acct().locations.slice(0, 1) }))).toBe(
      'CDN names · 1 zone',
    );
    expect(kindLine(acct({ provider: 'cloudflare', frontsTraffic: true, locations: [] }))).toBe(
      'CDN names · no zone yet',
    );
    expect(
      kindLine(acct({ provider: 'cloudflare', locations: acct().locations.slice(0, 2) })),
    ).toBe('DNS records · 2 zones');
  });
});

describe('numbers', () => {
  test('in use shows spares beside it', () => {
    expect(inUseWords({ published: 5, standby: 2, draining: 1 })).toEqual({
      value: '5',
      unit: '+2 spare',
    });
    expect(inUseWords({ published: 2, standby: 0, draining: 0 })).toEqual({ value: '2' });
    expect(inUseWords(null)).toEqual({ value: 'Unknown' });
  });
  test('monthly estimates and limits keep cents', () => {
    expect(amount(41.3)).toBe('41.3');
    expect(amount(4.25)).toBe('4.25');
    expect(amount(0.01)).toBe('0.01');
    expect(amount(8)).toBe('8');
  });
  test('a missing projection, unpriced addresses and explicit zero are distinct', () => {
    expect(monthlyCost(null)).toMatchObject({ value: 'Unknown', limit: 'Monthly limit unknown' });
    const c = cost({ cap: 80, monthly: 0 });
    c.spend.unpriced = 2;
    expect(monthlyCost(c)).toMatchObject({
      value: 'Unknown',
      limit: 'Monthly limit 80 EUR',
      detail: '2 addresses have no price.',
    });
    c.spend.unpriced = 0;
    expect(monthlyCost(c).value).toBe('0');
    c.spend.edges = 0;
    expect(monthlyCost(c).detail).toBe('No managed addresses.');
  });
  test('known amounts retain every currency and traffic warning with a partial estimate', () => {
    const c = cost({
      cap: 80,
      monthly: 23,
      totals: [
        { currency: 'EUR', monthly: 23 },
        { currency: 'USD', monthly: 5 },
      ],
    });
    c.spend.edges = 3;
    c.spend.unpriced = 1;
    const priced = monthlyCost({ ...c, spend: { ...c.spend, plusTraffic: true } });
    expect(priced.value).toBe('Partially priced');
    expect(priced.detail).toBe(
      'Known cost 23 EUR + 5 USD. 1 address has no price. Traffic may cost extra.',
    );
    expect(headerLine([{ cost: c }])).toContain('1 unpriced address');
  });
  test('a failed credential test does not erase trust, or the daily limit', () => {
    const a = acct({ lastTestError: 'credentials_failed' });
    expect(credentialStatus(a)).toBe('Test failed');
    expect(locationStatus(a)).toBe('4 of 4 locations trusted with room');
    expect(locationStatus(acct({ locations: [] }))).toBe('No eligible location');
    expect(dailyUsage({ allocationsToday: 2, dailyAllocationBudget: 0 })).toBe(
      '2 · No daily limit',
    );
  });
  test('the bar is the share of the limit; near or at it changes its tone', () => {
    expect(capShare(cost({ cap: 80, monthly: 40 }))).toMatchObject({ share: 0.5, tone: 'ok' });
    expect(capShare(cost({ cap: 80, monthly: 70 }))?.tone).toBe('warn');
    expect(capShare(cost({ cap: 80, monthly: 80, atCap: true }))?.tone).toBe('bad');
    expect(capShare(cost({ totals: [{ currency: 'EUR', monthly: 23 }] }))).toBeNull();
  });
  test('the header sums every account per currency', () => {
    expect(
      headerLine([
        { cost: cost({ cap: 80, monthly: 41, totals: [{ currency: 'EUR', monthly: 41 }] }) },
        { cost: cost({ totals: [{ currency: 'EUR', monthly: 23 }] }) },
        { cost: null },
      ]),
    ).toBe('3 accounts · Known monthly cost · 64 EUR');
    expect(headerLine([{ cost: null }])).toBe('1 account');
  });
});

describe('account page', () => {
  test('problems: credentials, the limit, a failed location check (not one that is off)', () => {
    const p = accountProblems({
      ...acct({ lastTestError: 'edge.auth', cost: cost({ cap: 10, monthly: 10, atCap: true }) }),
      locations: [
        { id: 'l1', label: 'Frankfurt', enabled: true, qualified: true, checkError: 'zone_x' },
        { id: 'l2', label: 'Warsaw', enabled: false, qualified: false, checkError: 'zone_y' },
      ],
    });
    expect(p.map((x) => x.key)).toEqual(['credentials', 'limit', 'check-l1']);
    expect(p[2]!.locationId).toBe('l1');
  });
});

describe('locations and addresses', () => {
  const loc = { id: 'l', label: 'x', enabled: true, qualified: true, checkError: null };
  test('location pill', () => {
    expect(locationPill(loc).label).toBe('Trusted');
    expect(locationPill({ ...loc, enabled: false }).label).toBe('Off');
    expect(locationPill({ ...loc, checkError: 'x' }).label).toBe('Check failed');
    expect(locationPill({ ...loc, qualified: false, autoQualifyHold: true }).label).toBe(
      'Trust removed',
    );
    expect(locationPill({ ...loc, qualified: false }).label).toBe('Not trusted');
  });
  test('location facts are the account split, with its limit', () => {
    expect(locationFacts({ published: 2, standby: 1, draining: 0 }, 8)).toBe(
      '2 in use · 1 spare · limit 8',
    );
    expect(locationFacts({ published: 1, standby: 0, draining: 1 }, null)).toBe(
      '1 in use · 1 retiring',
    );
    expect(locationFacts(null, 4)).toBe('Usage unavailable · limit 4');
  });
  test('an address in use', () => {
    expect(poolPill({ health: 'online', unreachableIn: [] }).label).toBe('In use');
    expect(poolPill({ health: 'online', unreachableIn: ['IR'] }).label).toBe('Blocked in IR');
    expect(poolPill({ health: 'online', unreachableIn: ['IR', 'RU'] }).label).toBe(
      'Blocked in 2 countries',
    );
    expect(poolPill({ health: 'offline', unreachableIn: ['IR'] }).kind).toBe('bad');
    expect(addressOf({ hostname: null, v4: '192.0.2.1', v6: null })).toBe('192.0.2.1');
  });
});
