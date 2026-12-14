import type { SniPreferenceState } from '../../../../../../shared/contracts/sniPreferences';
import { SNI_PREFERENCE_EVERYWHERE as EVERYWHERE } from '../../../../../../shared/contracts/sniPreferences';
import { placeName } from './snisModel';
import { CHECK_WORDS } from './words';
import { deliverySentence, notUsableReason, type PageName } from './sniPageWords';

export function scopeName(cc: string) {
  return cc === EVERYWHERE ? 'Everywhere' : placeName(cc);
}

export function orderRule(spread: number) {
  return spread === 1
    ? 'Each position has its own priority.'
    : `Every ${spread} positions share one priority. Tied names can appear in a different order for each member.`;
}

export function orderSaved(cc: string) {
  return cc === EVERYWHERE
    ? 'Everywhere fallback saved.'
    : `Order saved for ${scopeName(cc)} only.`;
}

interface Outcome {
  title: string;
  reason: string;
  tone: 'available' | 'waiting' | 'unavailable';
  next: 'move' | 'check' | 'list' | 'none';
  retained?: boolean;
}

/** A country mark cannot qualify an SNI. Conversely a failed check need not mean
 * zero current use (a transport can retain its last name). Counts span all countries. */
export function nameOutcome(
  page: PageName | null,
  cc: string,
  state?: SniPreferenceState,
): Outcome {
  const global = cc === EVERYWHERE;
  const place = scopeName(cc);
  const unavailable = (title: string, reason: string, next: Outcome['next'] = 'list'): Outcome => ({
    title,
    reason,
    tone: 'unavailable',
    next,
  });
  if (!page)
    return unavailable(
      'No list holds this name',
      'A saved rank alone cannot deliver it. Remove the preference or review your lists.',
      'none',
    );
  const { row, list } = page;
  const blocked = !global && (row.blockedIn.includes(cc) || state === 'blocked_there');
  if (blocked && row.status !== 'burned' && row.status !== 'retired')
    return unavailable(
      `Blocked in ${place}`,
      'The country block takes priority over preferences. Unblock here to allow delivery if all other checks pass.',
      'none',
    );
  const reason = notUsableReason(page, EVERYWHERE);
  const site = list.router ? 'Its own site' : 'The cover site';
  const used = row.delivery.inUseOn > 0;
  const waiting = (why: string): Outcome => ({
    title: 'Not available yet',
    reason: why,
    tone: 'waiting',
    next: 'list',
  });
  switch (reason) {
    case 'burned':
      return unavailable('Permanently blocked', 'No list can use this name again.', 'none');
    case 'retired':
      return unavailable(
        'Retired in all countries',
        'Bring the name back and check it before using it again.',
        'none',
      );
    case 'refused': {
      const cert = row.code === 'q_cert';
      const why = cert
        ? `${site} has no valid certificate for this name.`
        : (CHECK_WORDS[row.code ?? '']?.replace(/^The cover site/, site) ??
          `${site} failed its last check.`);
      if (used)
        return {
          ...unavailable(
            'Still in use after a failed check',
            `${why} Some nodes still offer it. A preference cannot fix the check.`,
            'check',
          ),
          retained: true,
        };
      return unavailable(
        global ? 'Unavailable in every country' : `Unavailable in ${place}`,
        `${why} No node offers it.`,
        list.router || !cert ? 'check' : 'move',
      );
    }
    case 'off_network':
      return unavailable(
        'Outside the allowed network',
        row.site
          ? 'No front shares the network of this name’s site.'
          : 'The name resolves outside the network required by this list.',
        'check',
      );
    case 'checking':
      if (used)
        return {
          title: 'Still in use during checks',
          reason: 'Some nodes continue to offer this name while the check runs.',
          tone: 'waiting',
          next: 'none',
          retained: true,
        };
      return { ...waiting(`${site} must pass its first check.`), next: 'check' };
    case 'list_off':
      return unavailable(
        'List switched off',
        `Review ${list.label} before turning it back on for all countries.`,
      );
    case 'no_port':
      return unavailable(
        'No transport uses this list',
        'Connect a transport with the same cover site before members can receive this name.',
      );
  }
  if (state === 'waiting_room')
    return waiting('The transport needs a free slot before it can offer this name.');
  if (state === 'blocked_there' || state === 'unusable')
    return unavailable(
      'Preference unavailable',
      'No transport can currently offer this preference. Review the list and its checks.',
    );
  if (state === 'no_fronted_node') return waiting('No fronted node can deliver this name yet.');
  if (!used) {
    if (state === 'waiting_test') return waiting('A node test still needs to pass.');
    if (state === 'to_send')
      return waiting('The name has passed its checks and is waiting to be sent to nodes.');
    return waiting(deliverySentence(row));
  }
  return {
    title: global ? 'In use on eligible nodes' : `Members in ${place} can receive this name`,
    reason: global
      ? 'The Everywhere order fills in when a connection has no usable country preference. Country blocks still apply.'
      : state === 'active'
        ? 'This preference counts on nodes offering the name. Names with the same priority can appear in a different order.'
        : 'The name can be used on nodes that offer it. A preference changes its priority there.',
    tone: 'available',
    next: 'none',
  };
}
