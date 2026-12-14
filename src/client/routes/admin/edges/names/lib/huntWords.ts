/**
 * Wording for SNIs, Find more (docs/edges.md "Finding names"; pure, unit-tested).
 * A candidate is only ever shown: the page keeps apart what was checked here
 * (qualification's own verdict), what was measured (near the node, from
 * inside countries, OONI) and what adding does (the family's normal path).
 */
import {
  usableCandidate,
  type HuntListFact,
  type SniCandidateRow,
  type SniHuntCtRow,
  type SniHuntImported,
  type SniHuntOverview,
  type SniNameRow,
} from '../../../../../../shared/contracts/sni';
import { CHECK_WORDS, type Dot } from './words';

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const num = (n: number) => n.toLocaleString('en-US');

export const HUNT_SOURCE_WORDS: Record<SniCandidateRow['sources'][number], string> = {
  cert: 'target certificate',
  seed: 'seed file',
  pasted: 'pasted',
  toplist: 'top sites',
  ct: 'certificate logs',
  list: 'country list',
};

export const HUNT_FILTERS = ['usable', 'not_usable', 'all'] as const;
export type HuntFilter = (typeof HUNT_FILTERS)[number];
export const HUNT_FILTER_LABEL: Record<HuntFilter, string> = {
  usable: 'Usable',
  not_usable: 'Not usable',
  all: 'All',
};

/** The same rule as every count of found names (`usableCandidate`). */
const ready = (c: SniCandidateRow) => usableCandidate(c);

/** Which state's pages a filter reads (the rest is narrowed on the page). */
export const HUNT_FILTER_STATE: Record<HuntFilter, 'new' | 'failing' | 'all'> = {
  usable: 'new',
  // Read from the server by state, so the first page is all failing names
  // (a name that moved off its network is under All).
  not_usable: 'failing',
  all: 'all',
};

export function matchesHuntFilter(c: SniCandidateRow, f: HuntFilter): boolean {
  switch (f) {
    case 'usable':
      return ready(c);
    case 'not_usable':
      return c.state === 'failing';
    case 'all':
      return true;
  }
}

/** A candidate's state, as a dot and a sentence. */
export function candidateWords(c: SniCandidateRow): { dot: Dot; sentence: string } {
  if (c.state === 'added')
    return {
      dot: 'green',
      sentence: c.inFamily ? `In the SNI list ${c.inFamily.label}.` : 'In an SNI list.',
    };
  if (c.state === 'ignored') return { dot: 'grey', sentence: 'Ignored.' };
  if (c.state === 'gone') return { dot: 'grey', sentence: 'It now resolves outside its network.' };
  if (!c.check) return { dot: 'grey', sentence: 'Not checked yet.' };
  if (!ready(c))
    return {
      dot: 'red',
      sentence:
        (c.check.code && CHECK_WORDS[c.check.code]) ??
        'It fails the check an SNI list would run on it.',
    };
  return { dot: 'green', sentence: checkPassWords(c) };
}

function checkPassWords(c: SniCandidateRow): string {
  const tls = [
    c.check?.tlsVersion === 'TLSv1.3' ? 'TLS 1.3' : null,
    c.check?.alpn === 'h2' ? 'HTTP/2' : null,
  ]
    .filter(Boolean)
    .join(', ');
  return `It would pass${tls ? ` (${tls})` : ''}.`;
}

/** The two extra handshakes, in words; never part of the verdict. */
export function extraWords(c: SniCandidateRow): string | null {
  if (!c.extra) return null;
  const word = (v: boolean | null, what: string) =>
    v === null ? null : v ? `takes ${what}` : `refuses ${what}`;
  const parts = [
    word(c.extra.x25519, 'an X25519-only offer'),
    word(c.extra.mlkem, 'ML-KEM'),
  ].filter((x): x is string => !!x);
  if (c.extra.error && parts.length < 2) parts.push('one extra check did not get an answer');
  return parts.length > 0 ? `It ${parts.join(', ')}.` : null;
}

/** Near the node: the leg REALITY relays to, from the network's place. */
export function nearWords(c: SniCandidateRow, family: boolean): string {
  if (!c.timing) return 'Not measured from the node’s place yet.';
  const to = family ? 'the cover site' : 'its own address';
  const own = family && c.own ? ` Its own site answers there in about ${c.own.connectMs} ms.` : '';
  return `About ${c.timing.connectMs} ms from ${placeWords(c.timing.place)} to ${to}.${own}`;
}

function placeWords(place: string): string {
  const [country, city] = place.split('/');
  return city ? `${city} (${country})` : (country ?? place);
}

export const COUNTRY_READING_WORDS: Record<
  SniCandidateRow['countries'][number]['reading'],
  string
> = {
  ok: 'works there',
  interference: 'interfered with there',
  inconclusive: 'unclear there',
  path: 'nothing got through from there',
};

/** What the checks from inside countries and OONI say, one phrase per country. */
export function countryWords(c: SniCandidateRow): string[] {
  const out: string[] = [];
  for (const r of c.countries)
    out.push(`${r.cc}: ${COUNTRY_READING_WORDS[r.reading]} (${plural(r.vantages, 'vantage')})`);
  for (const o of c.ooni?.exact ?? []) {
    if (c.countries.some((r) => r.cc === o.cc)) continue;
    if (o.status === 'blocked' || o.status === 'likely_blocked')
      out.push(`${o.cc}: OONI sees it blocked`);
    else if (o.status === 'ok') out.push(`${o.cc}: OONI sees it working`);
  }
  out.push(...listWords(c.onLists));
  return out;
}

/**
 * What the country lists say, one phrase per country: about the name only.
 * Under a whitelist the address must be listed too, which these say nothing about.
 */
export function listWords(facts: readonly HuntListFact[]): string[] {
  const out: string[] = [];
  for (const cc of [...new Set(facts.map((f) => f.cc))].sort()) {
    const here = facts.filter((f) => f.cc === cc);
    const allow = here.filter((f) => f.regime === 'allowlist').map((f) => f.label);
    const block = here.filter((f) => f.regime === 'blocklist').map((f) => f.label);
    if (allow.length > 0 && block.length > 0)
      out.push(`${cc}: country lists disagree (${[...allow, ...block].join(', ')})`);
    else if (allow.length > 0) out.push(`${cc}: on a list of what works (${allow.join(', ')})`);
    else out.push(`${cc}: on a block list (${block.join(', ')})`);
  }
  return out;
}

/** One line about an SNI an allowlist puts first in a country; `doubt` = something speaks against it. */
export interface PreferLine {
  text: string;
  doubt: boolean;
}

/**
 * Where an allowlist that prefers its SNIs puts this one first (docs/edges.md
 * "Names on a country's allowlist"), one line per country: what members there
 * get, which mark decides instead, and what speaks against it (the checks
 * from inside, members' reports) and waits for a person.
 */
export function preferLines(
  n: Pick<SniNameRow, 'preferredIn' | 'blockedIn' | 'provenIn' | 'vantage' | 'suspectIn'>,
): PreferLine[] {
  return [...n.preferredIn].sort().map((cc) => {
    if (n.blockedIn.includes(cc))
      return {
        text: `${cc}: on a list that prefers its SNIs, but marked Blocked there. Members there never get it.`,
        doubt: false,
      };
    if (n.provenIn.includes(cc))
      return {
        text: `${cc}: on a list that prefers its SNIs, and marked Works there. The mark already puts it first.`,
        doubt: false,
      };
    const checks = n.vantage.find((v) => v.country === cc);
    if (checks?.suggestion === 'blocked' && checks.provenance === 'probe')
      return {
        text: `${cc}: on a list of what works there, but the checks from inside say blocked. Members there still get it first until it is marked Blocked there.`,
        doubt: true,
      };
    if (n.suspectIn.includes(cc))
      return {
        text: `${cc}: on a list of what works there, but members there report it more than other SNIs. Members there still get it first.`,
        doubt: true,
      };
    return {
      text: `${cc}: on a list of what works there that prefers its SNIs. Members there get it before SNIs nobody has judged.`,
      doubt: false,
    };
  });
}

/** OONI for the site (apex and www): context only, never scored for another name. */
export function siteOoniWords(c: SniCandidateRow): string | null {
  const blocked = (c.ooni?.site ?? [])
    .filter((o) => o.status === 'blocked' || o.status === 'likely_blocked')
    .map((o) => o.cc);
  return blocked.length > 0
    ? `OONI sees the site ${c.site} blocked in ${blocked.join(', ')}. That is its main hostname, not necessarily this SNI.`
    : null;
}

export function scoreWords(c: SniCandidateRow): string {
  if (!c.check) return 'No score until it is checked.';
  if (!ready(c) && c.state !== 'ignored' && c.state !== 'added')
    return 'No score: it would not pass its check.';
  return `Score ${Math.round(c.score)} of 100 (${Math.round(c.baseScore)} before measurements).`;
}

export function sourcesWords(c: SniCandidateRow): string {
  const parts = c.sources.map((s) => HUNT_SOURCE_WORDS[s]);
  if (c.rank) parts.push(`rank ${num(c.rank)}`);
  return parts.join(' · ');
}

// --- the sweep and certificate logs ---------------------------------------------------------------

export function sweepWords(s: SniHuntOverview['sweep']): string {
  if (!s) return 'No search has run yet.';
  const found = plural(s.hits, 'hostname');
  switch (s.state) {
    case 'downloading':
      return 'Downloading the top-sites list.';
    case 'running':
      return `Looking up the top-sites list: ${num(s.cursor)} of ${num(s.total)} hostnames, ${found} found on a network.`;
    case 'done':
      return `The last search looked up ${num(s.total)} hostnames and found ${found} on a network.`;
    case 'cancelled':
      return `The last search was stopped after ${num(s.cursor)} hostnames.`;
    case 'failed':
      return `The last search failed (${SWEEP_ERROR_WORDS[s.error ?? ''] ?? 'an error'}).`;
  }
}

export const SWEEP_ERROR_WORDS: Record<string, string> = {
  list_unavailable: 'the list service refused',
  list_unreachable: 'the list service could not be reached',
  list_bad_answer: 'the list was not readable',
  list_too_large: 'the list was too large',
  list_lost: 'the stored list was lost',
  store_failed: 'the list could not be stored',
  download_timeout: 'the download did not finish',
  no_network: 'no network was being searched any more',
};

export const CT_STATE_WORDS: Record<SniHuntCtRow['state'], string> = {
  partial: 'reading',
  complete: 'read in full',
  truncated: 'stopped at the page limit (ask again to read further)',
  rate_limited: 'waiting: the log service asked to slow down',
  error: 'failed, tried again later',
};

export function ctWords(r: SniHuntCtRow): string {
  return `${r.domain}: ${CT_STATE_WORDS[r.state]}, ${plural(r.pages, 'page')}, ${plural(r.names, 'hostname')} found.`;
}

/** What an import did. */
export function huntImportWords(r: SniHuntImported): string {
  return tallyWords(r, `${plural(r.added, 'SNI')} added`);
}

/** Discovery creates candidates only. A known candidate and an existing list member differ. */
export function discoveryWords(r: Omit<SniHuntImported, 'proposals'>): string {
  return tallyWords(r, r.added ? plural(r.added, 'new candidate') : 'No new candidates');
}

function tallyWords(r: Omit<SniHuntImported, 'proposals'>, first: string): string {
  const parts = [first];
  if (r.known) parts.push(`${r.known} already here`);
  if (r.inFamily) parts.push(`${r.inFamily} already in an SNI list`);
  if (r.ignored) parts.push(`${r.ignored} ignored before`);
  if (r.invalid) parts.push(`${r.invalid} not a hostname`);
  if (r.capped) parts.push(`${r.capped} over the limit`);
  return `${parts.join(', ')}.`;
}

/** A place typed as a country code and an optional city. */
export function parsePlace(
  country: string,
  city: string,
): { country: string; city?: string } | null {
  const cc = country.trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc)) return null;
  const c = city.trim().replace(/\s+/g, ' ');
  return c ? { country: cc, city: c } : { country: cc };
}

// --- the Find more page ----------------------------------------------------------------------------

/** Under the finding-names switch: what is true now. */
export function huntSwitchLine(on: boolean, sweepEveryDays: number): string {
  return on
    ? `On. FCP reads certificates and certificate logs when asked, and checks what it finds. The top-sites search runs when started, or every ${sweepEveryDays} days while a network is included.`
    : 'Off. Nothing is looked up, checked or measured. SNIs found before stay listed.';
}

/** What the top-sites search costs, said before it starts (AAAA lookups counted: the worst case). */
export function sweepCostWords(c: {
  depth: number;
  wwwDepth: number;
  lookupsPerSecond: number;
}): string {
  const lookups = (c.depth + Math.min(c.wwwDepth, c.depth)) * 2;
  // The pauses between steps add about a tenth.
  const hours = Math.max(1, Math.round((lookups / Math.max(1, c.lookupsPerSecond) / 3600) * 1.1));
  return `It looks up the ${num(c.depth)} most visited sites in DNS, up to ${num(lookups)} lookups over about ${plural(hours, 'hour')}. Most setups do not need it. Try the cover site's certificate and certificate logs first.`;
}

/** Where a network's nodes are, for timing names from there. */
export function placeLine(
  place: { country: string; city?: string } | null,
  placeFrom: 'node' | null,
): string {
  if (!place) return 'Not set. SNIs on it are not timed from near its nodes.';
  const where = place.city ? `${place.city} (${place.country})` : place.country;
  return `Timed from ${where}${placeFrom === 'node' ? ', taken from a node on it' : ''}.`;
}
