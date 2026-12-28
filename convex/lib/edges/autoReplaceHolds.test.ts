import { describe, expect, test } from 'vitest';
import {
  CDN_REFUSED,
  FRESH_NAME_BLOCKED,
  TRANSPORT_BLOCKED,
  TRANSPORT_BLOCKED_HOLD_MS,
  TRANSPORT_BLOCKED_SHOWN_MS,
  countriesOfDetail,
  holdFor,
  holdLive,
  holdShown,
  transportBlockedIn,
  withCdnRefusedNote,
  withFreshNameHold,
  withTransportBlockedHold,
  withoutTransportBlocked,
  type AutoReplaceHold,
} from './autoReplaceHolds';

const whole: AutoReplaceHold = { listenerId: 'l1', code: 'replacement_reblocked', at: 1 };
const fresh: AutoReplaceHold = {
  listenerId: 'l1',
  code: FRESH_NAME_BLOCKED,
  at: 1,
  countries: ['IR'],
  until: 1_000,
};

describe('automatic replacement holds (pure)', () => {
  test('a whole-transport hold never ends; a fresh-name one ends at its time', () => {
    expect(holdLive(whole, 10 ** 15)).toBe(true);
    expect(holdLive(fresh, 999)).toBe(true);
    expect(holdLive(fresh, 1_000)).toBe(false);
  });

  test('a fresh-name hold covers a start only when every country it answers to is held', () => {
    expect(holdFor([fresh], 'l1', ['IR'], 10)).toBe(fresh);
    expect(holdFor([fresh], 'l1', ['IR', 'CN'], 10)).toBeNull();
    expect(holdFor([fresh], 'l1', ['CN'], 10)).toBeNull();
    // A reconcile run names no country: never paused by one.
    expect(holdFor([fresh], 'l1', [], 10)).toBeNull();
    // Another transport, or after its end.
    expect(holdFor([fresh], 'l2', ['IR'], 10)).toBeNull();
    expect(holdFor([fresh], 'l1', ['IR'], 1_000)).toBeNull();
  });

  test('a fresh-name hold covers only a replacement that would reuse its provider', () => {
    const cdn = { ...fresh, provider: 'cdn-a' };
    expect(holdFor([cdn], 'l1', ['IR'], 10, 'cdn-a')).toBe(cdn);
    expect(holdFor([cdn], 'l1', ['IR'], 10, 'cdn-b')).toBeNull();
    // Not known which provider: held.
    expect(holdFor([cdn], 'l1', ['IR'], 10, null)).toBe(cdn);
    expect(holdFor([cdn], 'l1', ['IR'], 10)).toBe(cdn);
    // A pause per provider: blocks on two CDNs make two rows.
    const two = withFreshNameHold([cdn], {
      listenerId: 'l1',
      countries: ['IR'],
      provider: 'cdn-b',
      at: 5,
      until: 900,
    });
    expect(two.map((h) => h.provider)).toEqual(['cdn-a', 'cdn-b']);
  });

  test('a whole-transport hold wins, whatever the countries', () => {
    expect(holdFor([fresh, whole], 'l1', ['IR'], 10)).toBe(whole);
    expect(holdFor([whole], 'l1', [], 10)).toBe(whole);
  });

  test('the countries of an outcome detail, deduplicated and sorted', () => {
    expect(countriesOfDetail('IR')).toEqual(['IR']);
    expect(countriesOfDetail('RU, IR,IR')).toEqual(['IR', 'RU']);
    expect(countriesOfDetail('no affected country')).toEqual([]);
    expect(countriesOfDetail(undefined)).toEqual([]);
  });

  test('a second fresh-name block widens the one row; ended rows are dropped', () => {
    const one = withFreshNameHold([whole], {
      listenerId: 'l1',
      countries: ['IR'],
      edgeId: 'e1',
      at: 100,
      until: 500,
    });
    expect(one).toEqual([
      whole,
      {
        listenerId: 'l1',
        code: FRESH_NAME_BLOCKED,
        at: 100,
        edgeId: 'e1',
        countries: ['IR'],
        until: 500,
      },
    ]);
    const two = withFreshNameHold(one, {
      listenerId: 'l1',
      countries: ['RU'],
      at: 200,
      until: 600,
    });
    expect(two).toHaveLength(2);
    expect(two[1]).toMatchObject({ at: 100, countries: ['IR', 'RU'], until: 600 });
    // Ended by the time of the next block: a new row from that time.
    const later = withFreshNameHold(two, {
      listenerId: 'l1',
      countries: ['CN'],
      at: 700,
      until: 900,
    });
    expect(later).toEqual([
      whole,
      expect.objectContaining({ at: 700, countries: ['CN'], until: 900 }),
    ]);
  });
});

describe('the CDN-refused note (pure)', () => {
  test('replaced each pass, first time kept, never a pause', () => {
    const one = withCdnRefusedNote([fresh], {
      listenerId: 'l1',
      countries: ['IR', 'CN'],
      provider: 'cdn-a',
      at: 10,
      until: 500,
    });
    expect(one[1]).toMatchObject({ code: CDN_REFUSED, at: 10, countries: ['CN', 'IR'] });
    const two = withCdnRefusedNote(one, {
      listenerId: 'l1',
      countries: ['IR'],
      provider: 'cdn-a',
      at: 20,
      until: 600,
    });
    expect(two).toHaveLength(2);
    expect(two[1]).toMatchObject({ at: 10, countries: ['IR'], until: 600 });
    // It never pauses a start, and a fresh-name block beside it is its own row.
    expect(holdFor(two.slice(1), 'l1', ['IR'], 30, 'cdn-a')).toBeNull();
    const widened = withFreshNameHold(two, {
      listenerId: 'l1',
      countries: ['RU'],
      provider: 'cdn-a',
      at: 30,
      until: 700,
    });
    expect(widened.map((h) => h.code)).toEqual([
      FRESH_NAME_BLOCKED,
      CDN_REFUSED,
      FRESH_NAME_BLOCKED,
    ]);
  });
});

describe('a transport blocked itself', () => {
  const day = TRANSPORT_BLOCKED_HOLD_MS;
  const add = (holds: AutoReplaceHold[], countries: string[], at: number) =>
    withTransportBlockedHold(holds, { listenerId: 'l1', countries, at });

  test('it waits a day, then stays shown while the next try runs', () => {
    const [h] = add([], ['IR'], 100);
    expect(h).toMatchObject({ code: TRANSPORT_BLOCKED, countries: ['IR'], until: 100 + day });
    expect(transportBlockedIn([h!], 100 + day - 1)).toEqual({ l1: ['IR'] });
    expect(transportBlockedIn([h!], 100 + day)).toEqual({});
    expect(holdShown(h!, 100 + day)).toBe(true);
    expect(holdShown(h!, 100 + day + TRANSPORT_BLOCKED_SHOWN_MS)).toBe(false);
    // A pause for a new name is shown only while it holds.
    expect(holdShown(fresh, 1_000)).toBe(false);
  });

  test('a further country joins without putting off the next try; blocked again after it, a new day', () => {
    const first = add([whole], ['IR'], 100);
    const joined = add(first, ['RU'], 5_000);
    expect(joined).toEqual([whole, expect.objectContaining({ countries: ['IR', 'RU'], at: 100 })]);
    expect(joined[1]!.until).toBe(100 + day);
    const again = add(joined, ['IR'], 200 + day);
    expect(again[1]).toMatchObject({ countries: ['IR'], at: 100, until: 200 + 2 * day });
  });

  test('a new address that works lifts it for the countries it answered to, on that transport', () => {
    const held = add([fresh], ['IR', 'RU'], 100);
    expect(withoutTransportBlocked(held, 'l2', ['IR', 'RU'])).toEqual(held);
    expect(withoutTransportBlocked(held, 'l1', ['IR'])[1]).toMatchObject({ countries: ['RU'] });
    expect(withoutTransportBlocked(held, 'l1', ['IR', 'RU'])).toEqual([fresh]);
  });
});
