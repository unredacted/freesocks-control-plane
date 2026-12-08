/**
 * One country's page: its header and its Overview and Addresses tabs, as data
 * and words (pure; unit-tested in countryWords.test.ts). The counts are the
 * server's totals (countriesWords.ts explains the one count), so the header,
 * the tiles, the tab badge and the Addresses table agree.
 *
 * Exports:
 *   countryHeader(view, now)         pill, one meta line, the verdict sentence
 *   countryOverview(view, now)       the four tiles, what fails here, one line per other tab
 *   addressRows(view, now)           every address from here, ways in first, worst first
 *   ADDRESS_STATE                    a row's one pill per state
 */
import type { CountryViewAddress, CountryViewResponse } from '@shared/contracts/edges';
import type { PillKind, ProblemSeverity } from '../../servers/ui/parts';
import { protocolLine } from '../lib/format';
import { countryName } from '@client/lib/countries';
import { comparedWith } from '../probes/reachWords';
import { relativeTime } from '../lib/time';
import { countryPill, networksChecked, wayCell, wayCount, waysLine } from './countriesWords';
import { KEYS_NOT_COUNTED, KEYS_UNLISTED, keysLine } from './keyWords';
import { addressesDigest, checksDigest, exitDigest, snisDigest, type CountryTab } from './sections';
import {
  addressListsLine,
  addressWhy,
  coverageLines,
  coverageNote,
  gradeLine,
  handedShort,
  handshakeLine,
  markLine,
  pathLine,
  probesLine,
  roundLine,
  staleAnswersLine,
  switchNotes,
  untilLine,
} from './words';

const num = (n: number) => n.toLocaleString('en-US');

/** One tile (the shape StatTiles takes; a .ts file cannot import a type from a .svelte module). */
export interface Stat {
  label: string;
  value: string | number | null;
  unit?: string;
  sub?: string;
}

/** The header: the pill, "8 of 9 ways in reachable · 5 networks checked", and one sentence. */
export function countryHeader(
  v: CountryViewResponse,
  now: number,
): { pill: { kind: PillKind; label: string }; meta: string[]; verdict: string } {
  const t = v.totals;
  const meta: string[] = [];
  const ways = waysLine(t, networksChecked(v));
  if (ways) meta.push(ways);
  meta.push(
    t.lastEvidenceAt ? `Newest evidence ${relativeTime(t.lastEvidenceAt, now)}` : 'No evidence yet',
  );
  let verdict: string;
  if (!v.listed) verdict = 'Not on the censored-country list, so nothing is checked from here.';
  else if (wayCount(t) === 0)
    verdict = 'No way in is in use, so members here are handed nothing fronted.';
  else if (t.originsAtRisk > 0)
    verdict =
      t.originsAtRisk === 1
        ? 'One node has no working way in from here.'
        : `${t.originsAtRisk} nodes have no working way in from here.`;
  else if (t.addresses.blocked > 0)
    verdict =
      t.addresses.blocked === 1
        ? 'One way in is blocked here; members here are handed the others.'
        : `${t.addresses.blocked} ways in are blocked here; members here are handed the others.`;
  else if (t.addresses.proven === 0) verdict = 'Nothing is known from here yet.';
  else verdict = 'Members here can connect.';
  return { pill: countryPill(t), meta, verdict };
}

export interface CountryProblem {
  id: string;
  severity: ProblemSeverity;
  title: string;
  subject: string | null;
  fact: string | null;
  why: string[];
  tab: CountryTab | null;
  tabLabel: string;
}

export interface AboutRow {
  id: string;
  label: string;
  line: string;
  tab: CountryTab | null;
}

const nodeOf = (o: CountryViewResponse['origins'][number]) => o.label ?? o.nodeName ?? o.slug;

/** The Overview tab: four tiles, what fails here, one line per other tab. */
export function countryOverview(
  v: CountryViewResponse,
  now: number,
): { stats: Stat[]; problems: CountryProblem[]; about: AboutRow[] } {
  const t = v.totals;
  const total = wayCount(t);
  const networks = networksChecked(v);
  const keysTotal = v.keys.answered + v.keys.guessed;
  const stats: Stat[] = [
    {
      label: 'Ways in reachable',
      value: total > 0 ? num(t.addresses.proven) : null,
      unit: total > 0 ? `of ${num(total)}` : undefined,
      sub: total > 0 ? undefined : 'none in use',
    },
    {
      label: 'Blocked here',
      value: total > 0 ? num(t.addresses.blocked) : null,
      sub:
        t.servedOverV6 > 0
          ? `${num(t.servedOverV6)} more work over IPv6`
          : t.addresses.unknown > 0
            ? `${num(t.addresses.unknown)} not known`
            : undefined,
    },
    {
      label: 'Networks checked',
      value: networks,
      sub: networks ? 'in the newest round' : undefined,
    },
    {
      label: 'Keys set to it',
      value: v.listed && v.keys.counted ? num(keysTotal) : null,
      sub:
        v.listed && v.keys.counted && keysTotal > 0
          ? `${num(v.keys.answered)} answered, ${num(v.keys.guessed)} guessed`
          : !v.listed
            ? 'not on the list'
            : undefined,
    },
  ];

  const problems: CountryProblem[] = [];
  for (const o of v.origins) {
    if (o.atRisk)
      problems.push({
        id: `risk:${o.slug}`,
        severity: 'critical',
        title: 'No working way in left',
        subject: nodeOf(o),
        fact: 'Every address in use is blocked here',
        why: [
          'Members here on this node are handed blocked addresses until one is replaced or a new one works.',
        ],
        tab: 'addresses',
        tabLabel: 'See its addresses',
      });
    for (const l of o.listeners)
      for (const a of l.addresses) {
        if (a.kind !== 'edge' || a.publication !== 'published' || wayCell(a).state !== 'bad')
          continue;
        problems.push({
          id: `blocked:${a.edgeId ?? a.address}`,
          severity: 'warning',
          title: a.address,
          subject: nodeOf(o),
          fact: `Blocked here · ${protocolLine(l)}`,
          why: [addressWhy(a), untilLine(a.until, now)].filter((x): x is string => !!x),
          tab: 'addresses',
          tabLabel: 'See every address',
        });
      }
  }
  const coverage = coverageNote(v.probes, v.sources, v.switches.probes, now);
  if (coverage)
    problems.push({
      id: 'coverage',
      severity: 'info',
      title: 'Outside checks fall short',
      subject: null,
      fact: null,
      why: [coverage],
      tab: 'reachability',
      tabLabel: 'Open Reachability',
    });
  const off = [
    ...(v.listed
      ? []
      : ['This country is not on the censored-country list, so nothing is checked from here.']),
    ...switchNotes(v.switches, v.listed),
  ];
  if (off.length > 0)
    problems.push({
      id: 'off',
      severity: 'info',
      title:
        off.length === 1 ? 'Something is switched off' : `${off.length} things are switched off`,
      subject: null,
      fact: null,
      why: off,
      tab: v.listed ? 'checks' : null,
      tabLabel: 'Checks from here',
    });

  const reach = coverageLines(v.probes, v.sources, v.switches.probes, now)[0];
  const about: AboutRow[] = [
    { id: 'addresses', label: 'Addresses', line: addressesDigest(t, v.meantFor), tab: 'addresses' },
    { id: 'snis', label: 'SNIs', line: snisDigest(t), tab: 'snis' },
    {
      id: 'reachability',
      label: 'Reachability',
      line: reach ?? 'Checks from outside are off.',
      tab: 'reachability',
    },
    {
      id: 'keys',
      label: 'Keys',
      line: v.listed
        ? (keysLine(v.keys, v.keys.counted, 'this country') ?? KEYS_NOT_COUNTED)
        : KEYS_UNLISTED,
      tab: null,
    },
    {
      id: 'lists',
      label: 'Country lists',
      line: 'The community lists FCP follows for it.',
      tab: 'lists',
    },
    { id: 'checks', label: 'Checks from here', line: checksDigest(v.listed), tab: 'checks' },
    {
      id: 'exit',
      label: 'Exit',
      line: exitDigest(
        v.exits.map((e) => e.label),
        v.switches.steering,
      ),
      tab: 'exit',
    },
  ];
  if (v.controls.length > 0)
    about.push({
      id: 'controls',
      label: 'Compared with',
      line: `${comparedWith(v.controls, (c) => countryName(c, 'en')).replace(/^compared with /, '')}, to tell a block from an outage.`,
      tab: null,
    });
  return { stats, problems, about };
}

// --- the Addresses tab ---------------------------------------------------------------------------

/** One pill per row: what the address counts as from here. */
export const ADDRESS_STATE: Record<'ok' | 'warn' | 'bad' | 'none', PillKind> = {
  ok: 'ok',
  warn: 'warn',
  bad: 'bad',
  none: 'muted',
};

export interface AddressRow {
  id: string;
  address: string;
  /** Its IPv6 address beside an IPv4 one. */
  v6: string | null;
  node: string;
  nodeSlug: string;
  transport: string;
  /** A way in (in use) or not (spare, retiring, the node's own address). */
  inUse: boolean;
  use: string;
  pill: { kind: PillKind; label: string };
  /** One line: members here on it ("41% first, 8% as backup"). */
  handed: string | null;
  /** Why it counts as it does, then each piece of evidence, one line each. */
  why: string[];
  /** Newest check from here (ms). */
  lastAt: number | null;
}

const RANK: Record<PillKind, number> = { bad: 0, warn: 1, muted: 2, info: 2, busy: 2, ok: 3 };

function useOf(a: CountryViewAddress): string {
  if (a.kind === 'origin') return "The node's own address";
  if (a.publication === 'published') return 'In use';
  if (a.publication === 'draining') return 'Retiring';
  return 'Spare';
}

/** Every address from here: ways in first, then the rest; worst first inside each. */
export function addressRows(v: CountryViewResponse, now: number): AddressRow[] {
  const rows: AddressRow[] = [];
  const push = (
    a: CountryViewAddress,
    o: CountryViewResponse['origins'][number],
    transport: string,
  ) => {
    const cell = wayCell(a);
    const why = [
      addressWhy(a),
      untilLine(a.until, now),
      markLine(a, now),
      gradeLine(a, now),
      roundLine(a, now),
      handshakeLine(a, now),
      probesLine(a, now),
      staleAnswersLine(a, now),
      addressListsLine(a, now),
      pathLine(a, v.country),
    ].filter((x): x is string => !!x);
    rows.push({
      id: `${a.kind}:${a.edgeId ?? `${o.slug}:${a.address}`}:${transport}`,
      address: a.address,
      v6: a.v6?.address ?? null,
      node: nodeOf(o),
      nodeSlug: o.slug,
      transport,
      inUse: a.kind === 'edge' && a.publication === 'published',
      use: useOf(a),
      pill: { kind: ADDRESS_STATE[cell.state], label: cell.label },
      handed: handedShort(a.handed),
      why,
      lastAt: Math.max(a.evidence.probes?.lastAt ?? 0, a.evidence.round?.at ?? 0) || null,
    });
  };
  for (const o of v.origins) {
    for (const l of o.listeners) for (const a of l.addresses) push(a, o, protocolLine(l));
    if (o.direct) push(o.direct, o, 'Direct');
  }
  return rows.sort(
    (a, b) =>
      Number(b.inUse) - Number(a.inUse) ||
      RANK[a.pill.kind] - RANK[b.pill.kind] ||
      a.address.localeCompare(b.address),
  );
}
