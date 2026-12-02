/**
 * The base domain of a CDN front's name (docs/edges.md § "A front's base
 * domain"). A front is reached by name, and a censor may refuse that one name
 * or every name under its registrable domain. The probes tell the two apart by
 * checking the registrable parent beside the name, from the same countries:
 *
 *  - `subdomain_blocked`: the name fails from a country while its base domain
 *    is reached from there. Another name under the same domain may well work.
 *  - `domain_blocked`: both fail from that country, while the base domain is
 *    reached from ANOTHER country (a base domain nobody reaches is broken or
 *    serves nothing, not blocked). A new name under the same domain would fail
 *    the same way, so an automatic replacement never takes one there.
 *  - `ok`: the name is reached from there.
 *  - `unknown`: anything else (no fresh evidence, a mixed answer, a front that
 *    is its own registrable domain).
 *
 * The registrable domain follows the public-suffix list's ICANN section
 * (`tldts`, pinned exactly): `a.b.example.co.uk` has the base `example.co.uk`.
 * A private suffix (a provider's own shared domain) is not a boundary here: a
 * censor that refuses a provider's shared domain refuses every customer under
 * it, which is the domain-wide block this reads.
 *
 * FCP's own host (`XX`) is never a country here: one vantage outside every
 * censor, read on its own by the detector.
 *
 * Pure: convex/probes.ts probes the base domains, convex/probeDomains.ts keeps
 * one row per base domain, and the admin, the detector and the replacement
 * selection read these rules.
 */
import { getDomain } from 'tldts';
import { addressFamily } from '../ip';

export type NameBlock = 'subdomain_blocked' | 'domain_blocked' | 'ok' | 'unknown';

/** One country's verdict on a probed target (the stored summary's shape). */
export interface CountryVerdict {
  country: string;
  verdict: 'reachable' | 'unreachable' | 'mixed' | 'unknown';
  lastAt: number;
}

/** FCP's own host: never a country. */
const INTERNAL_COUNTRY = 'XX';

/**
 * The registrable parent of `hostname`, lowercased, or null when there is
 * none to check apart: an address literal, a name that is itself registrable
 * (or a bare public suffix), or something that is not a name.
 */
export function baseDomainOf(hostname: string | null | undefined): string | null {
  if (!hostname) return null;
  const name = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!name || addressFamily(name) !== null) return null;
  const base = getDomain(name, { allowPrivateDomains: false });
  if (!base || base === name) return null;
  return base;
}

/**
 * The base domain every front minted under `zoneName` has (`<label>.<zone>`,
 * lib/edges/hostname.ts): the zone's registrable domain, which is the zone
 * itself at a registrable apex. Null for something that is not a name.
 */
export function zoneBaseDomainOf(zoneName: string | null | undefined): string | null {
  if (!zoneName) return null;
  const zone = zoneName.trim().toLowerCase().replace(/\.$/, '');
  if (!zone || addressFamily(zone) !== null) return null;
  return getDomain(zone, { allowPrivateDomains: false }) ?? null;
}

/**
 * The base domains of `names`, each with the names under it (sorted, unique).
 * One base-domain check serves every name that shares it, so the probes ask
 * for each base domain once however many fronts sit under it.
 */
export function namesByBaseDomain(
  names: Iterable<string | null | undefined>,
): Map<string, string[]> {
  const out = new Map<string, Set<string>>();
  for (const raw of names) {
    const base = baseDomainOf(raw);
    if (!base) continue;
    const name = raw!.trim().toLowerCase().replace(/\.$/, '');
    if (!out.has(base)) out.set(base, new Set());
    out.get(base)!.add(name);
  }
  return new Map(
    [...out.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([b, s]) => [b, [...s].sort()]),
  );
}

function freshRows(
  rows: readonly CountryVerdict[] | undefined,
  now: number,
  staleAfterMs: number,
): CountryVerdict[] {
  return (rows ?? []).filter(
    (r) => r.country !== INTERNAL_COUNTRY && now - r.lastAt <= staleAfterMs,
  );
}

/**
 * The countries among `countries` where the base domain is refused: its fresh
 * verdict there is `unreachable` while some other country reaches it.
 */
export function domainBlockedCountries(
  base: readonly CountryVerdict[] | undefined,
  countries: readonly string[],
  now: number,
  staleAfterMs: number,
): string[] {
  const rows = freshRows(base, now, staleAfterMs);
  return [...new Set(countries)]
    .sort()
    .filter(
      (country) =>
        rows.some((r) => r.country === country && r.verdict === 'unreachable') &&
        rows.some((r) => r.country !== country && r.verdict === 'reachable'),
    );
}

/** Every one of `countries` refuses the base domain (and there is at least one). */
export function domainBlockedInAll(
  base: readonly CountryVerdict[] | undefined,
  countries: readonly string[],
  now: number,
  staleAfterMs: number,
): boolean {
  const want = new Set(countries);
  if (want.size === 0) return false;
  return domainBlockedCountries(base, [...want], now, staleAfterMs).length === want.size;
}

/** What one country's evidence says about a name and its base domain (the rules above). */
export function classifyNameBlock(
  name: readonly CountryVerdict[] | undefined,
  base: readonly CountryVerdict[] | undefined,
  country: string,
  now: number,
  staleAfterMs: number,
): NameBlock {
  if (country === INTERNAL_COUNTRY) return 'unknown';
  const own = freshRows(name, now, staleAfterMs).find((r) => r.country === country);
  if (own?.verdict === 'reachable') return 'ok';
  if (own?.verdict !== 'unreachable') return 'unknown';
  const parent = freshRows(base, now, staleAfterMs).find((r) => r.country === country);
  if (parent?.verdict === 'reachable') return 'subdomain_blocked';
  if (domainBlockedCountries(base, [country], now, staleAfterMs).length > 0)
    return 'domain_blocked';
  return 'unknown';
}

/**
 * Every country the name has fresh evidence from, with its classification,
 * in country order. Only the two block kinds are kept: `ok` and `unknown`
 * add nothing to what the name's own verdict already says.
 */
export function nameBlocksOf(
  name: readonly CountryVerdict[] | undefined,
  base: readonly CountryVerdict[] | undefined,
  now: number,
  staleAfterMs: number,
): Array<{ country: string; block: 'subdomain_blocked' | 'domain_blocked' }> {
  const countries = [...new Set(freshRows(name, now, staleAfterMs).map((r) => r.country))].sort();
  const out: Array<{ country: string; block: 'subdomain_blocked' | 'domain_blocked' }> = [];
  for (const country of countries) {
    const block = classifyNameBlock(name, base, country, now, staleAfterMs);
    if (block === 'subdomain_blocked' || block === 'domain_blocked') out.push({ country, block });
  }
  return out;
}
