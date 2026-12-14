import { describe, expect, test } from 'vitest';
import {
  accountChoices,
  addLocationSteps,
  joinNames,
  onlyPlace,
  placeChoices,
  reviewWords,
  type AccountLike,
  type ViewLike,
} from './addLocationWords';

const acct = (over: Partial<AccountLike> = {}): AccountLike => ({
  id: 'a1',
  name: 'Balancer one',
  provider: 'gcore',
  enabled: true,
  lastTestOkAt: '2026-01-01T00:00:00.000Z',
  lastTestError: null,
  locations: [{ id: 'l1', label: 'Place one', qualified: true, enabled: true }],
  ...over,
});

const view = (over: Partial<ViewLike> = {}): ViewLike => ({
  websocketNode: false,
  picks: [],
  available: [],
  regions: [],
  ...over,
});

const avail = (accountId: string, locationId: string, label = locationId) => ({
  locationId,
  accountId,
  accountName: accountId,
  provider: 'gcore',
  label,
  qualified: false,
  carries: ['vless-xhttp'],
});

describe('accountChoices', () => {
  test('a load balancer cannot front a WebSocket node: greyed, last, with why', () => {
    const out = accountChoices(view({ websocketNode: true }), [
      acct({ id: 'lb', provider: 'gcore' }),
      acct({ id: 'cdn', name: 'Edge CDN', provider: 'fastly' }),
    ]);
    expect(out.map((c) => [c.id, c.pickable])).toEqual([
      ['cdn', true],
      ['lb', false],
    ]);
    expect(out[1]!.pill.label).toBe("Can't front this node");
    expect(out[1]!.line).toContain('WebSocket');
  });

  test('DNS-only and switched-off accounts are left out', () => {
    const out = accountChoices(view(), [
      acct({ id: 'off', enabled: false }),
      acct({ id: 'dns', provider: 'cloudflare' }),
      acct({ id: 'ok' }),
    ]);
    expect(out.map((c) => c.id)).toEqual(['ok']);
  });

  test('credentials that never passed and failed cannot be picked', () => {
    const [c] = accountChoices(view(), [acct({ lastTestOkAt: null, lastTestError: 'edge.auth' })]);
    expect(c!.pickable).toBe(false);
    expect(c!.pill).toEqual({ kind: 'bad', label: 'Credentials failed' });
  });

  test('says how many places it offers, what the node uses there, and trust', () => {
    const v = view({
      picks: [{ accountId: 'a1', label: 'Place one' } as ViewLike['picks'][number]],
      available: [avail('a1', 'l2')],
      regions: [
        {
          accountId: 'a1',
          accountName: 'Balancer one',
          provider: 'gcore',
          regionId: 'r1',
          label: 'Region one',
          carries: [],
        },
      ],
    });
    const [c] = accountChoices(v, [acct()]);
    expect(c!.places).toBe(2);
    expect(c!.line).toBe('Used here: Place one · 2 places to pick.');
    expect(c!.pill).toEqual({ kind: 'ok', label: 'Trusted' });
  });

  test('a new account: nothing yet, added next, not trusted yet', () => {
    const [lb] = accountChoices(view(), [acct({ locations: [] })]);
    expect(lb!.line).toBe('No location yet, so you add one next.');
    expect(lb!.pill.label).toBe('Not trusted yet');
    const [cdn] = accountChoices(view(), [acct({ provider: 'fastly', locations: [] })]);
    expect(cdn!.line).toBe('No zone yet, so you add one next.');
    expect(cdn!.kind).toBe('CDN');
  });
});

describe('placeChoices and onlyPlace', () => {
  test('only the account’s own places', () => {
    const v = view({ available: [avail('a1', 'l1'), avail('a2', 'l2')] });
    expect(placeChoices(v, 'a1').locations.map((l) => l.locationId)).toEqual(['l1']);
  });

  test('one location and no region is picked for you; anything more is not', () => {
    expect(onlyPlace(placeChoices(view({ available: [avail('a1', 'l1')] }), 'a1'))).toBe('l1');
    expect(
      onlyPlace(placeChoices(view({ available: [avail('a1', 'l1'), avail('a1', 'l2')] }), 'a1')),
    ).toBeNull();
  });
});

describe('reviewWords', () => {
  test('names the transports and the place, and what happens next', () => {
    const w = reviewWords(
      {
        label: 'Place one',
        accountName: 'Balancer one',
        provider: 'gcore',
        qualified: false,
        carries: ['a', 'b'],
      },
      (k) => k.toUpperCase(),
    );
    expect(w.makes).toBe('New addresses for A and B at Place one (Balancer one, Gcore).');
    expect(w.trust.label).toBe('Not trusted yet');
    expect(w.trust.line).toContain('you review it before members get it');
    expect(w.next).toContain('Members get them only after the tests pass');
  });

  test('a trusted place says so; a place just made names no transport', () => {
    const w = reviewWords({
      label: 'P',
      accountName: 'A',
      provider: 'gcore',
      qualified: true,
      carries: [],
    });
    expect(w.makes).toBe('New addresses at P (A, Gcore).');
    expect(w.trust.kind).toBe('ok');
  });
});

test('joinNames', () => {
  expect(joinNames([])).toBe('');
  expect(joinNames(['A'])).toBe('A');
  expect(joinNames(['A', 'B', 'C'])).toBe('A, B and C');
});

test('the rail keeps what was chosen', () => {
  const steps = addLocationSteps({ account: 'Balancer one', place: null });
  expect(steps.map((s) => s.title)).toEqual(['Account', 'Location', 'Review', 'Progress']);
  expect(steps[0]!.summary).toBe('Balancer one');
  expect(steps[1]!.summary).toBeUndefined();
});

test('no copy uses an em dash', async () => {
  const { ADD_LOCATION_WORDS } = await import('./addLocationWords');
  expect(JSON.stringify(ADD_LOCATION_WORDS)).not.toContain('—');
});
