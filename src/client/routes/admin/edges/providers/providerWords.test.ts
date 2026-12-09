import { describe, expect, test } from 'vitest';
import {
  accountNext,
  accountPill,
  accountProblems,
  accountVerdict,
  addressOf,
  amount,
  capShare,
  headerLine,
  inUseWords,
  kindLine,
  locationFacts,
  locationPill,
  monthWords,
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

const acct = (o: Partial<Parameters<typeof accountPill>[0]> = {}) => ({
  provider: 'upcloud' as const,
  enabled: true,
  qualified: true,
  frontsTraffic: false,
  lastTestOkAt: '2026-12-08T00:00:00.000Z',
  lastTestError: null,
  locations: [{}, {}, {}, {}],
  cost: null,
  ...o,
});

describe('accountPill: one pill, worst state first', () => {
  test.each([
    [{ enabled: false, lastTestError: 'edge.x' }, 'muted', 'Off'],
    [{ lastTestError: 'edge.auth' }, 'bad', "Can't connect"],
    [{ lastTestOkAt: null }, 'warn', 'Not tested'],
    [{ cost: cost({ cap: 10, monthly: 10, atCap: true }) }, 'warn', 'At its limit'],
    [{ qualified: false }, 'warn', 'Not trusted'],
    [{}, 'ok', 'Trusted'],
  ])('%o -> %s %s', (o, kind, label) => {
    expect(accountPill(acct(o as never))).toEqual({ kind, label });
  });
  test('a DNS-only account is connected, never trusted or not', () => {
    expect(accountPill(acct({ provider: 'cloudflare', qualified: false }))).toEqual({
      kind: 'ok',
      label: 'Connected',
    });
    expect(accountNext(acct({ provider: 'cloudflare', qualified: false }))).toBeNull();
  });
});

describe('accountNext', () => {
  test('an untrusted account asks for one test address', () => {
    expect(accountNext(acct({ qualified: false }))).toEqual({
      line: 'Make one test address to trust it.',
      action: 'address',
      button: 'Test it',
    });
  });
  test('untested and failing ask for a credential test; off asks to turn on; trusted asks nothing', () => {
    expect(accountNext(acct({ lastTestOkAt: null }))?.action).toBe('credentials');
    expect(accountNext(acct({ lastTestError: 'edge.auth' }))?.button).toBe('Test again');
    expect(accountNext(acct({ enabled: false }))?.action).toBe('enable');
    expect(accountNext(acct())).toBeNull();
  });
});

describe('kindLine', () => {
  test('load balancers count locations, CDNs count zones', () => {
    expect(kindLine(acct())).toBe('Load balancers · 4 locations');
    expect(kindLine(acct({ locations: [{}] }))).toBe('Load balancers · 1 location');
    expect(kindLine(acct({ provider: 'fastly', locations: [{}] }))).toBe('CDN names · 1 zone');
    expect(kindLine(acct({ provider: 'cloudflare', frontsTraffic: true, locations: [] }))).toBe(
      'CDN names · no zone yet',
    );
    expect(kindLine(acct({ provider: 'cloudflare', locations: [{}, {}] }))).toBe(
      'DNS records · 2 zones',
    );
  });
});

describe('numbers', () => {
  test('in use shows spares beside it', () => {
    expect(inUseWords({ published: 5, standby: 2, draining: 1 })).toEqual({
      value: '5',
      unit: '+2 spare',
    });
    expect(inUseWords({ published: 2, standby: 0, draining: 0 })).toEqual({ value: '2' });
    expect(inUseWords(null)).toEqual({ value: '0' });
  });
  test('amount: whole from 10, one decimal below', () => {
    expect(amount(41.3)).toBe('41');
    expect(amount(4.25)).toBe('4.3');
    expect(amount(8)).toBe('8');
  });
  test('this month: against the limit, or the estimate alone', () => {
    expect(monthWords(cost({ cap: 80, monthly: 41 }))).toEqual({ value: '41', unit: 'of 80 EUR' });
    expect(monthWords(cost({ totals: [{ currency: 'EUR', monthly: 23 }] }))).toEqual({
      value: '23',
      unit: 'EUR',
    });
    expect(
      monthWords(
        cost({
          totals: [
            { currency: 'EUR', monthly: 23 },
            { currency: 'USD', monthly: 5 },
          ],
        }),
      )?.unit,
    ).toBe('EUR and more');
    expect(monthWords(cost({}))).toBeNull();
    expect(monthWords(null)).toBeNull();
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
    ).toBe('3 accounts · about 64 EUR this month');
    expect(headerLine([{ cost: null }])).toBe('1 account');
  });
});

describe('account page', () => {
  test('the verdict follows the pill', () => {
    expect(accountVerdict(acct(), { published: 5, standby: 2, draining: 0 })).toBe(
      'Works: 5 addresses in use across 4 locations.',
    );
    expect(accountVerdict(acct({ qualified: false }), null)).toMatch(/^Not trusted yet/);
    expect(accountVerdict(acct({ enabled: false }), null)).toMatch(/^Off/);
    expect(accountVerdict(acct({ cost: cost({ cap: 10, monthly: 10, atCap: true }) }), null)).toBe(
      'At its monthly limit, so it makes no new addresses.',
    );
  });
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
    expect(locationFacts(null, 4)).toBe('Nothing in use · limit 4');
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
