import { describe, expect, test } from 'vitest';
import {
  HOSTNAME_POOL_MAX,
  hostnamePoolOf,
  nextPoolHostname,
  normalizePoolInput,
  poolHostnameFree,
  poolView,
  takenAfterPoolChange,
  takenHostnamesOf,
} from './hostnamePool';
import { EDGE_SETTINGS_SCHEMAS } from './accountSettings';

const ZONE = 'fronts.example.org';
const POOL = ['one.fronts.example.org', 'two.fronts.example.org', 'three.fronts.example.org'];

describe('hostname pool', () => {
  test('the form sends one string; an array is kept; names are cleaned', () => {
    expect(normalizePoolInput(' One.Example.org,\ntwo.example.org.  ;three.example.org ')).toEqual([
      'one.example.org',
      'two.example.org',
      'three.example.org',
    ]);
    expect(normalizePoolInput(['A.example.org.', ''])).toEqual(['a.example.org']);
    expect(normalizePoolInput('  ')).toBeUndefined();
    expect(normalizePoolInput(undefined)).toBeUndefined();
    expect(normalizePoolInput(7)).toBe(7);
  });

  test('the next front takes the first name under the zone that was never taken', () => {
    expect(nextPoolHostname(POOL, ZONE, [])).toBe(POOL[0]);
    expect(nextPoolHostname(POOL, ZONE, [POOL[0]!])).toBe(POOL[1]);
    expect(nextPoolHostname(POOL, ZONE, POOL)).toBeNull();
    expect(nextPoolHostname([], ZONE, [])).toBeNull();
    expect(nextPoolHostname(POOL, null, [])).toBeNull();
  });

  test('a name is offered only one label under the zone', () => {
    const pool = ['a.b.fronts.example.org', 'other.example.net', ZONE, 'ok.fronts.example.org'];
    expect(nextPoolHostname(pool, ZONE, [])).toBe('ok.fronts.example.org');
    expect(poolHostnameFree('other.example.net', pool, ZONE, [])).toBe(false);
    // Not listed is never free, whatever its shape.
    expect(poolHostnameFree('new.fronts.example.org', pool, ZONE, [])).toBe(false);
    expect(poolHostnameFree('OK.fronts.example.org.', pool, ZONE, [])).toBe(true);
  });

  test('a stored pool is read back cleaned; anything unusable is dropped', () => {
    expect(hostnamePoolOf({ hostnames: ['A.example.org', 'a.example.org', 5, '-bad-'] })).toEqual([
      'a.example.org',
    ]);
    expect(hostnamePoolOf({ hostnames: 'a.example.org' })).toEqual([]);
    expect(hostnamePoolOf(null)).toEqual([]);
    expect(takenHostnamesOf([' A.example.org. ', ''])).toEqual(['a.example.org']);
    expect(takenHostnamesOf(undefined)).toEqual([]);
  });

  test('removing a name from the list forgets that it was taken', () => {
    expect(takenAfterPoolChange([POOL[0]!, POOL[1]!], [POOL[1]!, POOL[2]!])).toEqual([POOL[1]]);
  });

  test('the account page sees each name with what it can still do', () => {
    expect(poolView([...POOL, 'other.example.net'], [ZONE], [POOL[1]!])).toEqual([
      { hostname: POOL[0], state: 'free' },
      { hostname: POOL[1], state: 'taken' },
      { hostname: POOL[2], state: 'free' },
      { hostname: 'other.example.net', state: 'other_zone' },
    ]);
    // No location yet: nothing can be taken.
    expect(poolView([POOL[0]!], [], [])).toEqual([{ hostname: POOL[0], state: 'other_zone' }]);
  });

  test('the settings schema takes the form string or a list, and refuses a bad or repeated name', () => {
    const parse = (hostnames: unknown) =>
      EDGE_SETTINGS_SCHEMAS.projectShield.safeParse({
        type: 'projectShield',
        siteId: '1234567890123456',
        hostnames,
      });
    const ok = parse('one.example.org, two.example.org');
    expect(ok.success && ok.data.hostnames).toEqual(['one.example.org', 'two.example.org']);
    expect(parse(['one.example.org']).success).toBe(true);
    const none = parse('');
    expect(none.success && none.data.hostnames).toBeUndefined();
    const absent = EDGE_SETTINGS_SCHEMAS.projectShield.safeParse({
      type: 'projectShield',
      siteId: '1234567890123456',
    });
    expect(absent.success).toBe(true);
    expect(parse('example.org').success).toBe(false);
    expect(parse('*.example.org').success).toBe(false);
    expect(parse('one.example.org one.example.org').success).toBe(false);
    expect(
      parse(Array.from({ length: HOSTNAME_POOL_MAX + 1 }, (_, i) => `h${i}.example.org`)).success,
    ).toBe(false);
  });
});
