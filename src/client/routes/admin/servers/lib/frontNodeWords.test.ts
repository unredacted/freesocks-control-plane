import { describe, expect, test } from 'vitest';
import type { EdgeCostView } from '../../../../../shared/contracts/edges';
import {
  FRONT_STEPS,
  candidateRows,
  costHint,
  costSummary,
  countryHint,
  fitChip,
  frontSteps,
  loadHint,
  nodeSummary,
  placeKind,
  whereSummary,
  type CountryGrade,
  type LocationFacts,
  type PlanAccountLike,
} from './frontNodeWords';
import { accountNames, runPickLines, setWords } from '../../edges/simple/runWords';

const cost = (monthly: number | null, basis: EdgeCostView['basis'] = 'list'): EdgeCostView => ({
  monthly,
  currency: monthly === null ? null : 'EUR',
  basis,
  plusTraffic: false,
  listMonthly: null,
  listCurrency: null,
});
const grade = (country: string, label: string, tone: CountryGrade['tone']): CountryGrade => ({
  country,
  label,
  tone,
});
const works = (c: string) => grade(c, 'Works', 'success');
const partly = (c: string) => grade(c, 'Some addresses blocked', 'warning');
const blocked = (c: string) => grade(c, 'Blocked', 'danger');
const name = (cc: string) => ({ IR: 'Iran', RU: 'Russia', CN: 'China', TR: 'Türkiye' })[cc] ?? cc;

describe('the rail', () => {
  test('four steps in order, a summary only where one is given', () => {
    const steps = frontSteps({ node: 'hel-direct-1 · 2 transports', where: '' });
    expect(steps.map((s) => s.id)).toEqual([...FRONT_STEPS]);
    expect(steps.map((s) => s.title)).toEqual(['Node', 'Where', 'Review', 'Run']);
    expect(steps[0]!.summary).toBe('hel-direct-1 · 2 transports');
    expect(steps[1]!.summary).toBeUndefined();
  });

  test('summaries say what was chosen', () => {
    expect(nodeSummary('hel-direct-1', [])).toBe('hel-direct-1');
    expect(nodeSummary('hel-direct-1', ['VLESS · raw · REALITY, port 443'])).toBe(
      'hel-direct-1 · VLESS · raw · REALITY, port 443',
    );
    expect(nodeSummary('hel-direct-1', ['a', 'b'])).toBe('hel-direct-1 · 2 transports');
    expect(whereSummary([])).toBe('');
    expect(whereSummary([{ accountName: 'LB account A', label: 'Frankfurt' }])).toBe(
      'LB account A · Frankfurt',
    );
    // The rail counts the picks, the same number the summary box lists.
    expect(
      whereSummary([
        { accountName: 'A', label: 'x' },
        { accountName: 'B', label: 'y' },
      ]),
    ).toBe('2 places');
    expect(costSummary(null)).toBe('ready');
    expect(costSummary({ totals: [{ currency: 'EUR', monthly: 22 }], plusTraffic: false })).toBe(
      'about €22.00 a month',
    );
  });
});

describe('the three hints', () => {
  test('cost: short, never a range', () => {
    expect(costHint(cost(9))).toBe('about €9.00 a month');
    expect(costHint({ ...cost(9), plusTraffic: true })).toBe('about €9.00 a month plus traffic');
    expect(costHint(cost(null, 'unset'))).toBe('No price set');
    expect(costHint(cost(0, 'free'))).toBe('Free (credits)');
    expect(costHint(cost(null))).toBe('Price not read yet');
    expect(costHint(null)).toBe('Price not read yet');
  });

  test('load: addresses against the cap, with the meter share', () => {
    expect(loadHint(3, 4)).toEqual({ words: '3 of 4 in use', fraction: 0.75 });
    expect(loadHint(0, 8)).toEqual({ words: '0 of 8 in use', fraction: 0 });
    expect(loadHint(9, 4).fraction).toBe(1);
    expect(loadHint(2, null)).toEqual({ words: '2 addresses in use', fraction: null });
    expect(loadHint(null, 4)).toEqual({ words: 'Use not known', fraction: null });
  });

  test('countries: one dot each, the worst one named', () => {
    expect(countryHint([], name)).toEqual({
      dots: [],
      words: 'No country checks yet',
      tone: 'muted',
    });
    const all = countryHint([works('IR'), works('RU')], name);
    expect(all.words).toBe('Works everywhere checked');
    expect(all.dots.map((d) => d.tone)).toEqual(['ok', 'ok']);
    expect(all.dots[0]!.title).toBe('Iran: works');
    expect(countryHint([works('IR'), partly('CN')], name)).toMatchObject({
      words: 'Partly blocked in China',
      tone: 'warn',
    });
    expect(countryHint([blocked('IR'), partly('CN')], name)).toMatchObject({
      words: 'Blocked in Iran',
      tone: 'bad',
    });
    expect(countryHint([blocked('IR'), blocked('RU')], name).words).toBe('Blocked in 2 countries');
    expect(countryHint([works('IR'), grade('CN', 'Not checked yet', 'muted')], name).words).toBe(
      'Works in 1 of 2',
    );
    // A mark of the operator's wins over the checks.
    const marked = countryHint([{ ...works('IR'), markState: 'blocked' }], name);
    expect(marked).toMatchObject({ words: 'Blocked in Iran', tone: 'bad' });
    expect(marked.dots[0]!.title).toBe('Iran: blocked, your mark');
  });
});

describe('the candidates', () => {
  const loc = (
    id: string,
    o: Partial<PlanAccountLike['locations'][number]> = {},
  ): PlanAccountLike['locations'][number] => ({
    id,
    label: id,
    placeKey: id,
    isDefault: false,
    qualified: true,
    compatible: true,
    reasons: [],
    ...o,
  });
  const accounts: PlanAccountLike[] = [
    {
      id: 'a',
      name: 'LB account A',
      provider: 'upcloud',
      layer: 'l4',
      compatible: true,
      reasons: [],
      locations: [loc('frankfurt'), loc('warsaw', { qualified: false })],
    },
    {
      id: 'b',
      name: 'LB account B',
      provider: 'gcore',
      layer: 'l4',
      compatible: true,
      reasons: [],
      locations: [
        loc('stockholm'),
        loc('paris', { compatible: false, reasons: ['location_disabled'] }),
      ],
    },
    {
      id: 'c',
      name: 'Broken',
      provider: 'ovh',
      layer: 'l4',
      compatible: false,
      reasons: ['account_untested'],
      locations: [loc('gra')],
    },
  ];
  const facts: Record<string, LocationFacts> = {
    frankfurt: { country: 'DE', cost: cost(9), live: 2, max: 8 },
    stockholm: { country: 'SE', cost: cost(11), live: 1, max: 4 },
    warsaw: { country: 'PL', cost: cost(8), live: 0, max: 4 },
  };
  const grades: Record<string, CountryGrade[]> = {
    frankfurt: [works('IR'), partly('CN')],
    stockholm: [works('IR'), works('CN')],
    warsaw: [blocked('IR'), works('CN')],
  };
  const rows = candidateRows(
    accounts,
    (id) => facts[id] ?? null,
    (_a, placeKey) => grades[placeKey] ?? [],
  );

  test('the ones that fit first, then not trusted yet, then the ones that cannot be used', () => {
    expect(rows.map((r) => [r.locationId, r.fit])).toEqual([
      ['stockholm', 'best'],
      ['frankfurt', 'fits'],
      ['warsaw', 'untrusted'],
      ['gra', 'no'],
      ['paris', 'no'],
    ]);
  });

  test('a place that cannot be used carries its account reason, then its own', () => {
    expect(rows.find((r) => r.locationId === 'gra')!.reasons).toEqual(['account_untested']);
    expect(rows.find((r) => r.locationId === 'paris')!.reasons).toEqual(['location_disabled']);
  });

  test('each card has its three hints', () => {
    const s = rows[0]!;
    expect(s.country).toBe('SE');
    expect(costHint(s.cost)).toBe('about €11.00 a month');
    expect(loadHint(s.live, s.max).words).toBe('1 of 4 in use');
    expect(countryHint(s.grades, name).words).toBe('Works everywhere checked');
  });

  test('a place blocked somewhere is never "Fits best"', () => {
    const r = candidateRows(
      [accounts[0]!],
      (id) => facts[id] ?? null,
      () => [blocked('IR')],
    );
    expect(r.some((x) => x.fit === 'best')).toBe(false);
    expect(r[0]!.fit).toBe('fits');
  });

  test('among equals the emptier place, then the cheaper one, comes first', () => {
    const two: PlanAccountLike[] = [
      { ...accounts[0]!, locations: [loc('busy'), loc('quiet'), loc('cheap')] },
    ];
    const f: Record<string, LocationFacts> = {
      busy: { country: null, cost: cost(5), live: 4, max: 4 },
      quiet: { country: null, cost: cost(20), live: 0, max: 4 },
      cheap: { country: null, cost: cost(5), live: 0, max: 4 },
    };
    const r = candidateRows(
      two,
      (id) => f[id] ?? null,
      () => [],
    );
    expect(r.map((x) => x.locationId)).toEqual(['cheap', 'quiet', 'busy']);
  });

  test('the chip names the fit', () => {
    expect(fitChip({ fit: 'best' })).toEqual({ label: 'Fits best', tone: 'accent' });
    expect(fitChip({ fit: 'fits' }).label).toBe('Fits');
    expect(fitChip({ fit: 'untrusted' })).toEqual({ label: 'Not trusted yet', tone: 'warn' });
    expect(fitChip({ fit: 'no' }).label).toBe("Can't use");
    expect(placeKind('l4')).toBe('Load balancer');
    expect(placeKind('l7')).toBe('CDN');
  });
});

describe('account names agree on every step', () => {
  // Two accounts, each with one picked place. The run's picks carry their own
  // copy of a name (here stale for one and an id-like word for the other): the
  // steps must still name each place's account the same way.
  const planAccounts = [
    { id: 'acc-1', name: 'LB account A' },
    { id: 'acc-2', name: 'LB account B' },
  ];
  const set = {
    picks: [
      { locationId: 'loc-fra', accountId: 'acc-1', label: 'Frankfurt' },
      { locationId: 'loc-sto', accountId: 'acc-2', label: 'Stockholm' },
    ],
    targets: [
      { listenerKey: 'reality', locationId: 'loc-fra' },
      { listenerKey: 'ws', locationId: 'loc-sto' },
    ],
    reduced: [],
    uncovered: [],
    tooLarge: false,
  };
  const run = {
    picks: [
      {
        locationId: 'loc-fra',
        accountId: 'acc-1',
        accountName: 'old name',
        provider: 'x',
        label: 'Frankfurt',
      },
      {
        locationId: 'loc-sto',
        accountId: 'acc-2',
        accountName: 'acc-2',
        provider: 'y',
        label: 'Stockholm',
      },
    ],
    listeners: [
      { locationId: 'loc-fra', published: true },
      { locationId: 'loc-sto', published: false },
    ],
    plan: { accounts: planAccounts },
  } as unknown as Parameters<typeof runPickLines>[0];

  test('Where, Review, the rail and Run read one source', () => {
    const nameOf = accountNames(planAccounts);
    const where = candidateRows(
      planAccounts.map((a, i) => ({
        ...a,
        provider: 'upcloud',
        layer: 'l4' as const,
        compatible: true,
        reasons: [],
        locations: [
          {
            id: set.picks[i]!.locationId,
            label: set.picks[i]!.label,
            placeKey: `p${i}`,
            isDefault: false,
            qualified: true,
            compatible: true,
            reasons: [],
          },
        ],
      })),
      () => null,
      () => [],
    );
    const review = setWords(set, (k) => k, nameOf).lines.map((l) => l.text);
    const live = runPickLines(run, nameOf).map((l) => l.text);
    const fallback = runPickLines(run).map((l) => l.text);
    const rail = run.picks.map((p) =>
      whereSummary([{ accountName: nameOf(p.accountId, p.accountName), label: p.label ?? '' }]),
    );
    for (const [place, account] of [
      ['Frankfurt', 'LB account A'],
      ['Stockholm', 'LB account B'],
    ] as const) {
      const row = where.find((r) => r.label === place)!;
      expect(nameOf(row.accountId, row.accountName)).toBe(account);
      expect(review.find((t) => t.includes(place))).toContain(`(${account})`);
      expect(live.find((t) => t.includes(place))).toContain(`${place} (${account})`);
      expect(fallback.find((t) => t.includes(place))).toContain(`${place} (${account})`);
      expect(rail).toContain(`${account} · ${place}`);
    }
  });

  test('never a raw id: the plan name, else the carried name, else neutral words', () => {
    const nameOf = accountNames(planAccounts);
    expect(nameOf('acc-2', 'something else')).toBe('LB account B');
    expect(nameOf('acc-9', 'Carried name')).toBe('Carried name');
    expect(nameOf('acc-9', null)).toBe('An account');
    expect(nameOf(null, '  ')).toBe('An account');
    expect(nameOf('acc-9')).not.toContain('acc-9');
  });
});
