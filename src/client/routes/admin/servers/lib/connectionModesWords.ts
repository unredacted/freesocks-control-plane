/**
 * The Connection modes page (`/admin/connection-modes`, ../../AdminConnectionModes.svelte),
 * its words (pure; unit-tested in connectionModesWords.test.ts):
 *
 *   servedPill(mode)       the one state pill per mode card: "Served by N nodes", or why not
 *   modeLine(mode)         one plain line per mode (its own description, else the built-in one)
 *   modesVerdict(modes, nameOf)  the page's one sentence: what a new member gets
 */
import type { PillKind } from '../ui/parts';

export interface ModeFacts {
  id: string;
  enabled: boolean;
  description?: string | null;
  isDefault: boolean;
  configuredDefault?: boolean;
  servedNodes: number;
  servedUnknown: boolean;
  /** Backends with no node placement (Outline): served by the backend itself. */
  placed: boolean;
  availableBackends?: readonly string[];
  placements?: readonly { backendId: string; bound: boolean; hasNode: boolean }[];
}

const plural = (n: number, one: string, many: string) =>
  `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

/** One pill per mode: color, glyph and word (StatusPill). */
export function servedPill(m: ModeFacts): { kind: PillKind; label: string } {
  if (!m.enabled) return { kind: 'muted', label: 'Off' };
  if (m.availableBackends?.length === 0) {
    const pool = m.placements?.find((p) => p.backendId === 'remnawave');
    if (pool && !pool.bound) return { kind: 'warn', label: 'No pool' };
    if (pool && !pool.hasNode)
      return m.servedUnknown
        ? { kind: 'info', label: 'Not read yet' }
        : // Nodes are there, so what is missing is a Host for a key to carry.
          { kind: 'warn', label: m.servedNodes > 0 ? 'No Host yet' : 'No node yet' };
    return { kind: 'warn', label: 'Unavailable' };
  }
  if (m.availableBackends?.length && !m.availableBackends.includes('remnawave'))
    return { kind: 'ok', label: 'Available' };
  if (!m.placed) return { kind: 'ok', label: 'Served by its backend' };
  if (m.servedNodes > 0)
    return { kind: 'ok', label: `Served by ${plural(m.servedNodes, 'node', 'nodes')}` };
  if (m.servedUnknown) return { kind: 'info', label: 'Not read yet' };
  return { kind: 'warn', label: 'No node yet' };
}

/** The built-in modes' one line (a mode's own description wins). */
export const MODE_LINES: Readonly<Record<string, string>> = {
  'freedom-ws': 'Through a CDN address, for censored networks.',
  'freedom-reality': 'Through a load balancer address, for censored networks.',
  'freedom-xhttp': 'XHTTP behind a load balancer. Fewer apps carry it.',
  'privacy-reality': "Straight to the node's own address, over REALITY.",
  'privacy-hysteria': 'Over QUIC, with REALITY as its backup.',
};

export function modeLine(m: Pick<ModeFacts, 'id' | 'description'>): string {
  const own = m.description?.trim();
  if (own) return own.split(/(?<=\.)\s/)[0]!;
  return MODE_LINES[m.id] ?? '';
}

/** The page's one sentence: the mode a new member gets, and why when it is not the pick. */
export function modesVerdict(
  modes: readonly ModeFacts[],
  nameOf: (id: string) => string,
): { line: string; warn: boolean } {
  const effective = modes.find((m) => m.isDefault) ?? null;
  const picked = modes.find((m) => m.configuredDefault) ?? null;
  if (!effective || !effective.enabled)
    return { line: 'Enable a mode in an active group to offer a default.', warn: true };
  if (effective.availableBackends?.length === 0)
    return {
      line: `${nameOf(effective.id)} is the default, but no mode is available yet.`,
      warn: true,
    };
  if (picked && picked.id !== effective.id)
    return {
      line: `New members start with ${nameOf(effective.id)} while ${nameOf(picked.id)} is unavailable.`,
      warn: true,
    };
  return { line: `New members start with ${nameOf(effective.id)} where available.`, warn: false };
}
