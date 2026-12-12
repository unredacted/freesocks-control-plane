/**
 * One country's page: its header and its Overview and Addresses tabs, as data
 * and words (covered in CountryPage.svelte.test.ts). The counts are the
 * server's totals (countriesWords.ts explains the one count), so the header,
 * the tab badge and the Addresses table agree.
 *
 * Exports:
 *   countryHeader(view, now)         pill, one meta line, the verdict sentence
 *   countryOverview(view, now)       what fails here, one line per other tab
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

/** The header: the pill, "8 of 9 ways in reachable · 5 networks checked", and one sentence. */
export function countryHeader(
  v: CountryViewResponse,
  now: number,
): { pill: { kind: PillKind; label: string }; meta: string[]; verdict: string } {
  const t = v.totals;
  const meta: string[] = [];
  const ways = waysLine(t, networksChecked(v));
  if (ways) meta.push(ways);
  if (t.servedOverV6 > 0) meta.push(`${num(t.servedOverV6)} work over IPv6`);
  if (v.listed && v.keys.counted) {
    const n = v.keys.answered + v.keys.guessed;
    meta.push(`${num(n)} ${n === 1 ? 'key' : 'keys'} set to this country`);
  }
  meta.push(
    t.lastEvidenceAt ? `Newest evidence ${relativeTime(t.lastEvidenceAt, now)}` : 'No evidence yet',
  );
  let verdict: string;
  if (!v.listed) verdict = 'Not on the censored-country list, so nothing is checked from here.';
  else if (wayCount(t) === 0)
    verdict = 'No way in is in use, so members here are handed nothing fronted.';
  else if (!v.switches.render)
    verdict = 'Members receive no fronted addresses while rendering is off.';
  else if (t.originsAtRisk > 0)
    verdict =
      t.originsAtRisk === 1
        ? 'One node has no working way in from here.'
        : `${t.originsAtRisk} nodes have no working way in from here.`;
  else if (t.addresses.blocked && (!v.switches.steering || !v.switches.countryChecks))
    verdict = 'Members may receive blocked addresses because delivery by country is inactive.';
  else if (t.addresses.blocked)
    verdict = t.addresses.proven
      ? 'Some ways in are blocked. Check which addresses members receive.'
      : 'No alternative has been confirmed reachable from here.';
  else if (t.addresses.unknown)
    verdict = t.addresses.proven
      ? 'Some ways in still need evidence.'
      : 'Too little evidence to tell whether members can connect.';
  else verdict = 'All ways in are reachable from here.';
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
  target?: string;
}

export interface AboutRow {
  id: string;
  label: string;
  line: string;
  tab: CountryTab | null;
}

const nodeOf = (o: CountryViewResponse['origins'][number]) => o.label ?? o.nodeName ?? o.slug;

/** The Overview tab: what fails here, one line per other tab. */
export function countryOverview(
  v: CountryViewResponse,
  now: number,
): { problems: CountryProblem[]; about: AboutRow[] } {
  const t = v.totals;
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
          'Review the addresses on this node and replace a blocked address or add a working one.',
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
          target: a.edgeId ? `edge:${a.edgeId}` : undefined,
          subject: nodeOf(o),
          fact: `Blocked here · ${protocolLine(l)}`,

          why: [addressWhy(a), roundLine(a, now), untilLine(a.until, now)].filter(
            (x): x is string => !!x,
          ),
          tab: 'addresses',
          tabLabel: 'See every address',
        });
      }
  }
  const coverage = coverageNote(v.probes, v.sources, v.switches.probes, now);
  if (t.addresses.unknown > 0 && !coverage) {
    problems.push({
      id: 'unknown',
      severity: 'info',
      title:
        t.addresses.unknown === 1
          ? 'One way in needs evidence'
          : `${t.addresses.unknown} ways in need evidence`,
      subject: null,
      fact: 'Missing or inconclusive checks do not establish a block.',
      why: ['Review the latest results and check whether a source can measure from here.'],
      tab: 'reachability',
      tabLabel: 'Check results',
    });
  }
  if (coverage)
    problems.push({
      id: v.probes.asked ? 'coverage' : 'checks',
      severity: 'info',
      title: v.probes.asked ? 'Missing results from outside checks' : 'Address checks are off here',
      subject: null,
      fact: coverage,
      why: ['Check which sources have answered recently.'],
      tab: v.probes.asked ? 'reachability' : 'checks',
      tabLabel: v.probes.asked ? 'Open Reachability' : 'Checks from here',
    });
  // Inside checks are opt-in. An intentional opt-out is already in the Checks row.
  const off = switchNotes(v.switches, v.listed?.checkNamesInside ? v.listed : null);
  if (off.length && v.listed) {
    problems.push({
      id: 'off',
      severity: 'info',
      title: off[0]!,
      subject: null,
      fact: null,
      why:
        off.length > 1
          ? off.slice(1)
          : ['Review which checks run from this country before changing delivery.'],
      tab: 'checks',
      tabLabel: 'Checks from here',
    });
  }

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
  return { problems, about };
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
  target: string | null;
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
      target: a.edgeId ? `edge:${a.edgeId}` : null,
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
