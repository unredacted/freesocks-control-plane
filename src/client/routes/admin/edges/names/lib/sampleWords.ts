/**
 * "What a member gets" (docs/edges.md "What a member gets"; pure,
 * unit-tested): one sample member's ports, the address they try first and
 * the SNIs on it, and one short reason for each SNI they were not handed.
 */
import type {
  SniNotHandedReason,
  SniSample,
  SniSampleEndpoint,
  SniSamplePort,
} from '../../../../../../shared/contracts/sni';
import type { CountryViewOrigin } from '@shared/contracts/edges';
import { transportName } from '../../lib/format';
import { CHECK_WORDS } from './words';

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** One short label per reason (the page groups by it). */
export const NOT_HANDED_LABEL: Record<SniNotHandedReason, string> = {
  retired: 'Retired',
  cover_refuses: 'Failed cover check',
  checking: 'Checking',
  blocked: 'Blocked here',
  over_cap: 'Transport full',
  not_on_node: 'Pending on node',
  off_network: 'Off-network',
  blocked_elsewhere: 'Blocked in another country',
  outside_slots: 'Available alternatives',
};

/** The order reasons are listed in: what you can fix first, the harmless one last. */
export const NOT_HANDED_ORDER: readonly SniNotHandedReason[] = [
  'cover_refuses',
  'blocked',
  'over_cap',
  'not_on_node',
  'off_network',
  'checking',
  'blocked_elsewhere',
  'retired',
  'outside_slots',
];

/** The sentence under one reason. */
export function reasonWords(reason: SniNotHandedReason, code: string | null = null): string {
  switch (reason) {
    case 'retired':
      return 'Retired or marked blocked on purpose.';
    case 'cover_refuses':
      return `${(code && CHECK_WORDS[code]) || 'The list’s cover site does not serve it.'} Find a list whose cover site serves it.`;
    case 'checking':
      return 'Waiting for its first check against the cover site.';
    case 'blocked':
      return 'Marked blocked in this country, so it is never handed out here.';
    case 'over_cap':
      return 'Checked, but the transport’s list of SNIs is full.';
    case 'not_on_node':
      return 'Checked. It is still being sent to the node, or waits for a test there.';
    case 'off_network':
      return 'These sites use a different network. Allow off-network use to include them on these addresses.';
    case 'blocked_elsewhere':
      return 'Blocked in a country SNIs are judged in, so it is used only when nothing else is left.';
    case 'outside_slots':
      return 'The selection varies by member. These SNIs are also eligible.';
  }
}

/** Location next to the First / Backup label. A backup can be tried first. */
export function endpointWords(e: SniSampleEndpoint): string {
  return [
    e.location ?? 'Unknown location',
    e.meantFor && 'Country preference',
    e.front && 'Fronted',
  ]
    .filter(Boolean)
    .join(' · ');
}

/** Why a port hands this member nothing. */
export function skipWords(skip: SniSamplePort['skip']): string | null {
  switch (skip) {
    case 'not_usable':
      return 'This transport is off or awaiting deployment.';
    case 'no_names':
      return 'This transport presents no SNI.';
    case 'no_address':
      return 'No address is available for this member.';
    case 'render_off':
      return 'Configuration rendering is off for this app.';
    default:
      return null;
  }
}

/** Explain each cause once. Cover checks can fail in more than one way. */
export function groupNotHanded(p: Pick<SniSamplePort, 'notHanded'>) {
  return NOT_HANDED_ORDER.flatMap((reason) => {
    const rows = p.notHanded.filter((r) => r.reason === reason);
    if (!rows.length) return [];
    const causes = new Map<string, string[]>();
    for (const r of rows) {
      const why = reasonWords(reason, r.code);
      const names = causes.get(why) ?? [];
      names.push(r.name);
      causes.set(why, names);
    }
    return [
      {
        reason,
        label: NOT_HANDED_LABEL[reason],
        causes: [...causes].map(([why, names]) => ({ why, names })),
        count: rows.length,
      },
    ];
  });
}

/** One line over the sample: who the member is and what shaped their SNIs. */
export function sampleLine(
  s: Pick<SniSample, 'country' | 'namesByCountry' | 'steered'>,
): string | null {
  if (!s.country) return null;
  if (!s.namesByCountry) return 'This mode ignores the country.';
  return s.steered ? null : 'Only SNIs follow the country preference.';
}

/** A mode in the picker: one with no SNI to show here says so. */
export function modeOption(m: SniSample['modes'][number]): string {
  const name = m.label ?? m.slug;
  return m.ports ? name : `${name} (no SNIs)`;
}

/**
 * Under a port's title: how many keys of this mode sit on the node. With none
 * the sample is what a member WOULD get: nobody gets it now.
 */
export function portKeysWords(keys: number | null): string | null {
  if (keys === null) return null;
  if (keys === 0) return 'Preview only · no keys in this mode';
  return `${keys.toLocaleString('en')} ${keys === 1 ? 'key' : 'keys'} in this mode`;
}

/** Under the ports: what is not shown. */
export function sampleFootnote(
  s: Pick<SniSample, 'byMode' | 'truncated' | 'ports'> & Partial<Pick<SniSample, 'skippedDefault'>>,
): string[] {
  const out: string[] = [];
  if (s.skippedDefault)
    out.push(
      `Default mode skipped. ${s.skippedDefault.label ?? s.skippedDefault.slug} has no SNIs here.`,
    );
  if (!s.byMode) out.push('No known transports for this mode. Preview includes all transports.');
  if (s.truncated) out.push(`Only the first ${plural(s.ports.length, 'transport')} are shown.`);
  return out;
}

/** The port's title: the node, then the transport. */
export function portTitle(
  p: Pick<SniSamplePort, 'relayLabel' | 'relaySlug' | 'transportTag' | 'listenerKey'>,
  origins?: readonly CountryViewOrigin[],
): string {
  const node = origins?.find((o) => o.slug === p.relaySlug);
  const listener = node?.listeners.find((l) => l.key === p.listenerKey);
  const name = listener && transportName(listener);
  // Preserve the tag if this node has multiple transports with the same protocol.
  const transport =
    name && !node?.listeners.some((l) => l !== listener && transportName(l) === name)
      ? name
      : (p.transportTag ?? p.listenerKey);
  return `${p.relayLabel ?? node?.nodeName ?? p.relaySlug} · ${transport}`;
}

/**
 * When no port is shown: the mode's ports exist but no node behind them is
 * fronted (`unfronted` > 0), or there really is no such port.
 */
export function noPortsWords(forList: boolean, unfronted = 0): string {
  if (unfronted > 0)
    return "No node on this mode's transports is fronted yet, so members get the SNI set on the backend.";
  return forList
    ? 'No transport of this mode uses this list.'
    : 'No transport of this mode presents SNIs.';
}

/** The country page when the country is not one SNIs are judged in. */
export const SAMPLE_UNLISTED = 'Member previews are available for listed countries only.';

/** Under a port's list when some explanations were left out. */
export function moreWords(n: number): string | null {
  return n > 0 ? `${plural(n, 'more SNI')} not shown.` : null;
}
