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
import { CHECK_WORDS } from './words';

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** One short label per reason (the page groups by it). */
export const NOT_HANDED_LABEL: Record<SniNotHandedReason, string> = {
  retired: 'Retired',
  cover_refuses: 'Cover site refuses it',
  checking: 'Being checked',
  blocked: 'Blocked there',
  over_cap: 'Over the transport’s limit',
  not_on_node: 'Not on the node yet',
  off_network: 'Off-network for these addresses',
  blocked_elsewhere: 'Blocked in another country',
  outside_slots: 'Usable, not in this member’s slots',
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
      return 'On the node, but its own site is on another network than these addresses. Allow it off-network to hand it out through them.';
    case 'blocked_elsewhere':
      return 'Blocked in a country SNIs are judged in, so it is used only when nothing else is left.';
    case 'outside_slots':
      return 'Fine here. Each member gets a few SNIs, in an order of their own.';
  }
}

/** One endpoint as a line: which address, from where, and its SNIs. */
export function endpointWords(e: SniSampleEndpoint): string {
  const where = e.location ?? 'an address';
  const how = e.first ? 'First' : 'Backup';
  const meant = e.meantFor ? ' (set for this country)' : '';
  if (e.front) return `${how}: ${where}${meant}, through a front.`;
  return `${how}: ${where}${meant}.`;
}

/** Why a port hands this member nothing. */
export function skipWords(skip: SniSamplePort['skip']): string | null {
  switch (skip) {
    case 'not_usable':
      return 'This transport is turned off or not deployed, so it hands out nothing.';
    case 'no_names':
      return 'This transport presents no SNI.';
    case 'no_address':
      return 'No address on this transport can be handed to this member.';
    case 'render_off':
      return 'Rendering is off for this app, so a member here gets no configuration from this transport.';
    default:
      return null;
  }
}

/** The not-handed SNIs of a port, grouped by reason in `NOT_HANDED_ORDER`. */
export function groupNotHanded(
  p: Pick<SniSamplePort, 'notHanded'>,
): { reason: SniNotHandedReason; label: string; names: { name: string; why: string }[] }[] {
  return NOT_HANDED_ORDER.map((reason) => ({
    reason,
    label: NOT_HANDED_LABEL[reason],
    names: p.notHanded
      .filter((r) => r.reason === reason)
      .map((r) => ({ name: r.name, why: reasonWords(r.reason, r.code) })),
  })).filter((g) => g.names.length > 0);
}

/** One line over the sample: who the member is and what shaped their SNIs. */
export function sampleLine(
  s: Pick<SniSample, 'country' | 'namesByCountry' | 'steered' | 'mode'>,
): string {
  const mode = s.mode?.label ?? s.mode?.slug ?? 'the default mode';
  if (!s.country) return `A member of ${mode} with no country.`;
  if (!s.namesByCountry)
    return `A member of ${mode} in ${s.country}. This mode does not choose SNIs by country.`;
  return s.steered
    ? `A member of ${mode} in ${s.country}. Addresses and SNIs are chosen for ${s.country}.`
    : `A member of ${mode} in ${s.country}. SNIs are chosen for ${s.country}. Addresses are not ordered by country.`;
}

/** A mode in the picker: one with no SNI to show here says so. */
export function modeOption(m: SniSample['modes'][number]): string {
  const name = m.label ?? m.slug;
  return m.ports ? name : `${name} (hands out no SNIs)`;
}

/**
 * Under a port's title: how many keys of this mode sit on the node. With none
 * the sample is what a member WOULD get: nobody gets it now.
 */
export function portKeysWords(keys: number | null): string | null {
  if (keys === null) return null;
  if (keys === 0)
    return 'No member has a key of this mode on this node now. This is what one would get.';
  return `${keys.toLocaleString('en')} ${keys === 1 ? 'key' : 'keys'} of this mode on this node.`;
}

/** Under the ports: what is not shown. */
export function sampleFootnote(
  s: Pick<SniSample, 'byMode' | 'truncated' | 'ports'> & Partial<Pick<SniSample, 'skippedDefault'>>,
): string[] {
  const out: string[] = [];
  if (s.skippedDefault)
    out.push(
      `The default mode, ${s.skippedDefault.label ?? s.skippedDefault.slug}, hands out no SNIs here, so this shows another mode.`,
    );
  if (!s.byMode)
    out.push('This mode is not tied to any transport FCP has read, so every transport is shown.');
  if (s.truncated) out.push(`Only the first ${plural(s.ports.length, 'transport')} are shown.`);
  return out;
}

/** The port's title: the node, then the transport. */
export function portTitle(
  p: Pick<SniSamplePort, 'relayLabel' | 'relaySlug' | 'transportTag' | 'listenerKey'>,
): string {
  return `${p.relayLabel ?? p.relaySlug} · ${p.transportTag ?? p.listenerKey}`;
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
export const SAMPLE_UNLISTED =
  'This country is not on the censored-country list, so no member is sampled for it.';

/** Under a port's list when some explanations were left out. */
export function moreWords(n: number): string | null {
  return n > 0 ? `${plural(n, 'more SNI')} not shown.` : null;
}
