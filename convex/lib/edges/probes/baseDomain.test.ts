import { describe, expect, test } from 'vitest';
import {
  baseDomainOf,
  classifyNameBlock,
  domainBlockedCountries,
  domainBlockedInAll,
  nameBlocksOf,
  namesByBaseDomain,
  zoneBaseDomainOf,
  type CountryVerdict,
} from './baseDomain';

const NOW = 1_800_000_000_000;
const STALE = 30 * 60_000;
const row = (
  country: string,
  verdict: CountryVerdict['verdict'],
  ageMs = 60_000,
): CountryVerdict => ({ country, verdict, lastAt: NOW - ageMs });

describe('baseDomainOf', () => {
  test('the registrable parent, by the public-suffix list', () => {
    expect(baseDomainOf('shiny-orchestra.example.org')).toBe('example.org');
    expect(baseDomainOf('a.b.example.org')).toBe('example.org');
    // A multi-label public suffix is not the base domain.
    expect(baseDomainOf('front.example.co.uk')).toBe('example.co.uk');
    expect(baseDomainOf('x.y.example.com.au')).toBe('example.com.au');
  });

  test('case and a trailing dot do not matter', () => {
    expect(baseDomainOf('Front.Example.ORG.')).toBe('example.org');
  });

  test('nothing to check apart', () => {
    // The name is its own registrable domain.
    expect(baseDomainOf('example.org')).toBeNull();
    expect(baseDomainOf('example.co.uk')).toBeNull();
    // A bare public suffix, an address, nothing.
    expect(baseDomainOf('co.uk')).toBeNull();
    expect(baseDomainOf('198.51.100.7')).toBeNull();
    expect(baseDomainOf('2001:db8::1')).toBeNull();
    expect(baseDomainOf('')).toBeNull();
    expect(baseDomainOf(null)).toBeNull();
    expect(baseDomainOf(undefined)).toBeNull();
  });
});

describe('zoneBaseDomainOf', () => {
  test('a zone at a registrable apex is its own base domain', () => {
    expect(zoneBaseDomainOf('example.org')).toBe('example.org');
    expect(zoneBaseDomainOf('example.co.uk')).toBe('example.co.uk');
  });
  test('a zone below the apex has the apex', () => {
    expect(zoneBaseDomainOf('cdn.example.org')).toBe('example.org');
  });
  test('it agrees with the base domain of a front minted in the zone', () => {
    for (const zone of ['example.org', 'cdn.example.org', 'example.co.uk'])
      expect(zoneBaseDomainOf(zone)).toBe(baseDomainOf(`label.${zone}`));
  });
  test('not a name', () => {
    expect(zoneBaseDomainOf('co.uk')).toBeNull();
    expect(zoneBaseDomainOf('198.51.100.7')).toBeNull();
    expect(zoneBaseDomainOf(undefined)).toBeNull();
  });
});

describe('namesByBaseDomain', () => {
  test('one entry per base domain, however many names share it', () => {
    const m = namesByBaseDomain([
      'b.example.org',
      'a.example.org',
      'A.example.org',
      'front.example.co.uk',
      'example.net',
      '198.51.100.7',
      null,
    ]);
    expect([...m.keys()]).toEqual(['example.co.uk', 'example.org']);
    expect(m.get('example.org')).toEqual(['a.example.org', 'b.example.org']);
    expect(m.get('example.co.uk')).toEqual(['front.example.co.uk']);
  });
  test('nothing to probe', () => {
    expect(namesByBaseDomain([]).size).toBe(0);
  });
});

describe('classifyNameBlock', () => {
  const name = [row('IR', 'unreachable'), row('RU', 'unreachable'), row('CN', 'reachable')];

  test('the name fails while its base domain gets through: only the name', () => {
    const base = [row('IR', 'reachable')];
    expect(classifyNameBlock(name, base, 'IR', NOW, STALE)).toBe('subdomain_blocked');
  });

  test('both fail while the base domain works elsewhere: the whole domain', () => {
    const base = [row('IR', 'unreachable'), row('CN', 'reachable')];
    expect(classifyNameBlock(name, base, 'IR', NOW, STALE)).toBe('domain_blocked');
  });

  test('a base domain nobody reaches is broken, not blocked', () => {
    const base = [row('IR', 'unreachable'), row('RU', 'unreachable'), row('CN', 'unreachable')];
    expect(classifyNameBlock(name, base, 'IR', NOW, STALE)).toBe('unknown');
  });

  test("FCP's own host never stands in for another country", () => {
    const base = [row('IR', 'unreachable'), row('XX', 'reachable')];
    expect(classifyNameBlock(name, base, 'IR', NOW, STALE)).toBe('unknown');
    expect(classifyNameBlock([row('XX', 'unreachable')], base, 'XX', NOW, STALE)).toBe('unknown');
  });

  test('a reached name is ok whatever its base domain says', () => {
    expect(classifyNameBlock(name, [row('CN', 'unreachable')], 'CN', NOW, STALE)).toBe('ok');
  });

  test('no fresh or no clear evidence is unknown', () => {
    // No base-domain evidence from there.
    expect(classifyNameBlock(name, [], 'IR', NOW, STALE)).toBe('unknown');
    // A mixed base domain.
    expect(classifyNameBlock(name, [row('IR', 'mixed')], 'IR', NOW, STALE)).toBe('unknown');
    // A mixed name.
    expect(
      classifyNameBlock([row('IR', 'mixed')], [row('IR', 'reachable')], 'IR', NOW, STALE),
    ).toBe('unknown');
    // Stale base-domain evidence.
    expect(classifyNameBlock(name, [row('IR', 'reachable', STALE + 1)], 'IR', NOW, STALE)).toBe(
      'unknown',
    );
    // Stale name evidence.
    expect(
      classifyNameBlock(
        [row('IR', 'unreachable', STALE + 1)],
        [row('IR', 'reachable')],
        'IR',
        NOW,
        STALE,
      ),
    ).toBe('unknown');
    // A country the name was never checked from.
    expect(classifyNameBlock(name, [row('TR', 'reachable')], 'TR', NOW, STALE)).toBe('unknown');
  });
});

describe('nameBlocksOf', () => {
  test('only the two block kinds, in country order', () => {
    const name = [
      row('RU', 'unreachable'),
      row('IR', 'unreachable'),
      row('CN', 'reachable'),
      row('TR', 'unreachable'),
      row('XX', 'unreachable'),
    ];
    const base = [
      row('RU', 'reachable'),
      row('IR', 'unreachable'),
      row('CN', 'reachable'),
      row('XX', 'unreachable'),
    ];
    expect(nameBlocksOf(name, base, NOW, STALE)).toEqual([
      { country: 'IR', block: 'domain_blocked' },
      { country: 'RU', block: 'subdomain_blocked' },
    ]);
  });
  test('no base-domain row: nothing to say', () => {
    expect(nameBlocksOf([row('IR', 'unreachable')], undefined, NOW, STALE)).toEqual([]);
  });
});

describe('domainBlockedCountries / domainBlockedInAll', () => {
  const base = [row('IR', 'unreachable'), row('RU', 'unreachable'), row('CN', 'reachable')];

  test('refused where it fails while another country reaches it', () => {
    expect(domainBlockedCountries(base, ['RU', 'IR', 'CN', 'TR'], NOW, STALE)).toEqual([
      'IR',
      'RU',
    ]);
  });

  test('every country must refuse it, and there must be one', () => {
    expect(domainBlockedInAll(base, ['IR', 'RU'], NOW, STALE)).toBe(true);
    expect(domainBlockedInAll(base, ['IR', 'IR'], NOW, STALE)).toBe(true);
    expect(domainBlockedInAll(base, ['IR', 'TR'], NOW, STALE)).toBe(false);
    expect(domainBlockedInAll(base, ['IR', 'CN'], NOW, STALE)).toBe(false);
    expect(domainBlockedInAll(base, [], NOW, STALE)).toBe(false);
  });

  test('stale evidence refuses nothing', () => {
    const old = base.map((r) => ({ ...r, lastAt: NOW - STALE - 1 }));
    expect(domainBlockedInAll(old, ['IR'], NOW, STALE)).toBe(false);
  });

  test('no evidence refuses nothing', () => {
    expect(domainBlockedInAll(undefined, ['IR'], NOW, STALE)).toBe(false);
  });
});
