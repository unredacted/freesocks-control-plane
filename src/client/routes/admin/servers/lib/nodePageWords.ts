/**
 * The words of a node page's shell and tabs (pure; nodePageWords.test.ts, and
 * the glossary scan in src/client/lib/adminCopy.test.ts). The status sentence
 * itself stays the server's (`nodeWords`, `originSentence`); this module only
 * names it in a pill and says what an empty card means. No em-dashes.
 *
 * Exports:
 *   headerPill(dot, problems)    the header's StatusPill: kind + one or two words
 *   NODE_PAGE_EMPTY              what an empty card or tab says
 *   CHECK_NOTE                   the line under the Checks card
 */
import type { PillKind } from '../ui/parts';
import type { Dot } from './words';

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/**
 * The header pill: "Healthy", "Works, 1 warning", "Down", "Setting up",
 * "Off". `problems` counts the Action needed rows; a green node with some says
 * how many, so the pill never contradicts the list under it.
 */
export function headerPill(dot: Dot | 'blue', problems: number): { kind: PillKind; label: string } {
  switch (dot) {
    case 'red':
      return { kind: 'bad', label: 'Down' };
    case 'amber':
      return {
        kind: 'warn',
        label: problems > 0 ? `Works, ${plural(problems, 'warning')}` : 'Needs a look',
      };
    case 'blue':
      return { kind: 'busy', label: 'Setting up' };
    case 'grey':
      return { kind: 'muted', label: 'Off' };
    default:
      return problems > 0
        ? { kind: 'warn', label: `Works, ${plural(problems, 'warning')}` }
        : { kind: 'ok', label: 'Healthy' };
  }
}

export const NODE_PAGE_EMPTY = {
  calm: 'Nothing needs you on this node.',
  noChecks: 'No check has run on this node in the last 24 hours.',
  noModes: 'This node serves no mode group, so no member gets it.',
  noActivity: 'Nothing has happened on this node yet.',
  noActivityFilter: 'Nothing of this kind in the recent activity.',
  directActivity:
    'A node nobody fronts has no address activity. Changes on its backend are in the audit log.',
  notFronted: 'Members reach this node directly.',
  notFrontedBody:
    'A fronted node gives members a provider address instead of its own, and FCP replaces it when it stops working.',
  noTransports: 'This node serves no transport.',
  advancedDirect:
    'Nothing fronts this node, so it has no replacements, overrides or delivery plan.',
} as const;

export const CHECK_NOTE =
  'App check connects like a member’s app. Countries come from Reachability, every 30 min.';

/** A transport card's state pill, from its row's dot (transportRows.ts). */
export function transportPill(dot: Dot | 'blue'): { kind: PillKind; label: string } {
  switch (dot) {
    case 'green':
      return { kind: 'ok', label: 'Running' };
    case 'amber':
      return { kind: 'warn', label: 'Needs a look' };
    case 'red':
      return { kind: 'bad', label: 'Down' };
    case 'blue':
      return { kind: 'busy', label: 'Setting up' };
    default:
      return { kind: 'muted', label: 'Not reached' };
  }
}

/** The SNI list fact of a transport card. */
export function sniFact(o: {
  reality: boolean;
  names: number;
  list: { label: string } | null | 'unknown';
}): { tone: 'ok' | 'muted'; text: string } {
  if (!o.reality && o.names === 0) return { tone: 'muted', text: 'Not used' };
  if (o.list === 'unknown') return { tone: 'muted', text: 'Not known yet' };
  if (o.list) return { tone: 'ok', text: o.list.label };
  if (o.names === 0) return { tone: 'muted', text: 'None yet' };
  return { tone: 'ok', text: `${plural(o.names, 'SNI')}, set by hand` };
}

/**
 * The Encryption fact of a transport card (VLESS Encryption, docs/backends.md).
 * The fact is about the layer inside the stream, so a REALITY transport without
 * it is never "Off": REALITY already runs from the app to the node, and a bare
 * "Off" there reads as traffic in the clear.
 */
export function encryptionFact(o: {
  encrypted: boolean;
  /** This transport is its mode's encrypted twin. */
  twin: boolean;
  /** Its mode has an encrypted twin on this node. */
  hasTwin: boolean;
  /** The transport runs under REALITY. */
  reality?: boolean;
}): { tone: 'ok' | 'warn' | 'muted'; text: string; hint?: string } {
  if (o.twin)
    return o.encrypted
      ? { tone: 'ok', text: 'Encrypted twin' }
      : { tone: 'warn', text: 'Twin, not encrypted' };
  if (o.encrypted) return { tone: 'ok', text: 'On' };
  if (o.hasTwin) return { tone: 'ok', text: 'Twin on, old apps plain' };
  if (o.reality)
    return {
      tone: 'ok',
      text: 'REALITY, end to end',
      hint: 'REALITY encrypts from the app to this node, so a front in between only passes it on. VLESS Encryption, the extra layer inside the stream, is off.',
    };
  return {
    tone: 'muted',
    text: 'Off',
    hint: 'No VLESS Encryption inside the stream. A front that ends the TLS, such as a CDN, can read what passes.',
  };
}
