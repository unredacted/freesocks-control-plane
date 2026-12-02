/**
 * An operator's order of names in the pick (docs/edges.md "Names for the
 * member's country"): ranked names first, band by band, each member's own
 * order inside a band; Everywhere fills in on an endpoint with none of the
 * country's names; a name blocked there is never offered.
 */
import { describe, expect, test } from 'vitest';
import { fnv1a32, rankSniHrw, type AssignableSni } from './assignment';
import { orderFor, preferenceBand, preferenceCountry } from './sni/preferences';

const CURATED = ['RU', 'IR', 'CN'];
const where = (country: string | null) => ({ country, curated: CURATED });
const keyOf = (i: number) =>
  (fnv1a32(`member:${i}`) >>> 0).toString(16).padStart(8, '0') + 'cd'.repeat(28);
const name = (sni: string, over: Partial<AssignableSni> = {}): AssignableSni => ({
  sni,
  status: 'active',
  ...over,
});
const PLAIN = 'abcdefghij'.split('').map((x) => name(`${x}.example`));
/** `order` ranked in `cc` with bands of `spread`. */
const ranked = (cc: string, order: string[], spread = 3, base = PLAIN) =>
  base.map((n) => {
    const i = order.indexOf(n.sni);
    if (i < 0) return n;
    const mark = { cc, rank: i + 1, band: preferenceBand(i + 1, spread) };
    return { ...n, preferredIn: [...(n.preferredIn ?? []), mark] };
  });

describe('bands and keys', () => {
  test('a rank falls in its band', () => {
    expect([1, 2, 3, 4, 6, 7].map((r) => preferenceBand(r, 3))).toEqual([0, 0, 0, 1, 1, 2]);
    expect(preferenceBand(5, 1)).toBe(4);
    // Nonsense clamps rather than throwing.
    expect(preferenceBand(0, 0)).toBe(0);
  });

  test('a country key is two letters or *', () => {
    expect(preferenceCountry(' ir ')).toBe('IR');
    expect(preferenceCountry('*')).toBe('*');
    expect(preferenceCountry('IRN')).toBeNull();
    expect(preferenceCountry('')).toBeNull();
  });
});

describe('the ranking', () => {
  const order = ['h.example', 'c.example', 'f.example', 'a.example', 'j.example'];

  test('a member there gets the top band first, in their own order, then the next band', () => {
    const names = ranked('IR', order);
    const seen = new Set<string>();
    for (let i = 0; i < 200; i++) {
      const r = rankSniHrw(keyOf(i), 'edge-1', names, where('IR'));
      expect(new Set(r.slice(0, 3))).toEqual(new Set(order.slice(0, 3)));
      expect(new Set(r.slice(3, 5))).toEqual(new Set(order.slice(3)));
      // Inside a band, the member's rendezvous order (the plain ranking's).
      const plain = rankSniHrw(keyOf(i), 'edge-1', PLAIN, where('IR'));
      expect(r.slice(0, 3)).toEqual(plain.filter((s) => order.slice(0, 3).includes(s)));
      expect(r.slice(5)).toEqual(plain.filter((s) => !order.includes(s)));
      seen.add(r[0]!);
    }
    // The band is shared out: every name of it is someone's first.
    expect(seen).toEqual(new Set(order.slice(0, 3)));
  });

  test('a spread of 1 is the strict order', () => {
    const names = ranked('IR', order, 1);
    for (let i = 0; i < 50; i++)
      expect(rankSniHrw(keyOf(i), 'edge-1', names, where('IR')).slice(0, 5)).toEqual(order);
  });

  test('ranked names come before proven ones; unranked keep their tiers', () => {
    const base = PLAIN.map((n) =>
      n.sni === 'b.example'
        ? { ...n, provenIn: ['IR'] }
        : n.sni === 'd.example'
          ? { ...n, listedIn: ['IR'] }
          : n,
    );
    const names = ranked('IR', ['j.example'], 3, base);
    for (let i = 0; i < 50; i++)
      expect(rankSniHrw(keyOf(i), 'edge-1', names, where('IR')).slice(0, 3)).toEqual([
        'j.example',
        'b.example',
        'd.example',
      ]);
  });

  test('a name blocked there is never offered, ranked or not', () => {
    const names = ranked('IR', order).map((n) =>
      n.sni === 'h.example' ? { ...n, blockedIn: ['IR'] } : n,
    );
    for (let i = 0; i < 100; i++) {
      const r = rankSniHrw(keyOf(i), 'edge-1', names, where('IR'));
      expect(r).not.toContain('h.example');
      // The band keeps its other two names first.
      expect(new Set(r.slice(0, 2))).toEqual(new Set(['c.example', 'f.example']));
    }
  });

  test('members elsewhere, with no country, and with no country logic do not move', () => {
    const names = ranked('IR', order);
    for (let i = 0; i < 100; i++)
      for (const w of [where('RU'), where(null), where('DE'), undefined])
        expect(rankSniHrw(keyOf(i), 'edge-1', names, w)).toEqual(
          rankSniHrw(keyOf(i), 'edge-1', PLAIN, w),
        );
  });
});

describe('Everywhere', () => {
  const everywhere = ['e.example', 'g.example'];

  test('a member with no country, or one in a country with no order, gets it', () => {
    const names = ranked('*', everywhere, 1);
    for (let i = 0; i < 50; i++)
      for (const w of [where(null), where('RU'), where('DE')])
        expect(rankSniHrw(keyOf(i), 'edge-1', names, w).slice(0, 2)).toEqual(everywhere);
  });

  test("a country's own order wins where it has a name usable on the endpoint", () => {
    const names = ranked('IR', ['b.example'], 1, ranked('*', everywhere, 1));
    for (let i = 0; i < 50; i++) {
      const r = rankSniHrw(keyOf(i), 'edge-1', names, where('IR'));
      expect(r[0]).toBe('b.example');
      // Everywhere's marks are not an order for this member.
      expect(r.slice(1)).toEqual(
        rankSniHrw(keyOf(i), 'edge-1', PLAIN, where('IR')).filter((s) => s !== 'b.example'),
      );
    }
  });

  test('it fills in per endpoint: none of the country names here, or all of them blocked', () => {
    // Edge 1 carries the IR name; edge 2 does not; edge 3 has it blocked there.
    const both = ranked('IR', ['b.example'], 1, ranked('*', everywhere, 1));
    const edge2 = both.filter((n) => n.sni !== 'b.example');
    const edge3 = both.map((n) => (n.sni === 'b.example' ? { ...n, blockedIn: ['IR'] } : n));
    for (let i = 0; i < 50; i++) {
      expect(rankSniHrw(keyOf(i), 'edge-1', both, where('IR'))[0]).toBe('b.example');
      expect(rankSniHrw(keyOf(i), 'edge-2', edge2, where('IR')).slice(0, 2)).toEqual(everywhere);
      expect(rankSniHrw(keyOf(i), 'edge-3', edge3, where('IR')).slice(0, 2)).toEqual(everywhere);
    }
  });

  test('a name ranked Everywhere but blocked in a curated country is no member-without-country pick', () => {
    const names = ranked('*', ['a.example'], 1).map((n) =>
      n.sni === 'a.example' ? { ...n, blockedIn: ['CN'] } : n,
    );
    for (let i = 0; i < 50; i++)
      expect(rankSniHrw(keyOf(i), 'edge-1', names, where(null))).not.toContain('a.example');
  });

  test('orderFor picks the country, then Everywhere, then none', () => {
    const ir = { preferredIn: [{ cc: 'IR', rank: 1, band: 0 }] };
    const all = { preferredIn: [{ cc: '*', rank: 1, band: 0 }] };
    expect(orderFor([ir, all], 'IR')).toBe('IR');
    expect(orderFor([all], 'IR')).toBe('*');
    expect(orderFor([ir], null)).toBeNull();
    expect(orderFor([{}], 'IR')).toBeNull();
  });
});
