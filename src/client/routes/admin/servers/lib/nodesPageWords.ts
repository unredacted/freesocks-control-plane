/**
 * The words of the Nodes tab that are not a row's (pure; unit-tested in
 * nodesPageWords.test.ts): the backend cards above the table, the line shown
 * while changes from here are off, and the empty states.
 *
 * A backend card reads only the Servers summary (every backend's last read and
 * node count), so the strip never reads a backend the table does not show.
 * Its colour is the worst of its rows in the table when the table has them.
 *
 * Exports:
 *   backendTypeLabel(backend) -> "Remnawave" | "Outline"
 *   readAgo(ms) -> "read 2 min ago"
 *   backendCardWords(card, ctx) -> { tone, type, line, stale }
 *   CHANGES_OFF, READING_OFF, CONSENT_WORDS, EMPTY_WORDS
 */
import type { UiTone } from '../ui/parts';

/** Panels are read every ten minutes; an hour without a read is worth a look. */
export const STALE_READ_MS = 3_600_000;

const TYPE_LABELS: Record<string, string> = { remnawave: 'Remnawave', outline: 'Outline' };

/** The short type on a backend card ("Remnawave · 6 nodes"). */
export const backendTypeLabel = (backend: string): string => TYPE_LABELS[backend] ?? backend;

/** How long ago a backend was read, short ("read 2 min ago", "read 3 h ago"). */
export function readAgo(ms: number): string {
  const min = Math.round(Math.max(0, ms) / 60_000);
  if (min < 1) return 'read just now';
  if (min < 60) return `read ${min} min ago`;
  const h = Math.round(min / 60);
  if (h < 48) return `read ${h} h ago`;
  return `read ${Math.round(h / 24)} days ago`;
}

export interface BackendCardInput {
  name: string;
  backend: string;
  isActive: boolean;
  observable: boolean;
  writable: boolean;
  ok: boolean | null;
  observedAt: string | null;
  counts: { nodes: number } | null;
}

export interface BackendCardContext {
  observeOn: boolean;
  manageOn: boolean;
  /** The worst tone of its rows in the table; null when the table has none of them. */
  worst: UiTone | null;
  now: number;
}

/**
 * One backend card: its dot's tone, its type and node count, and one line
 * ("read 2 min ago · changes from here on", "switched off", "could not be read").
 * Changes from here being off is not repeated per card: the page says it once.
 * A read that has fallen behind while regular reading is on is a warning.
 */
export function backendCardWords(
  b: BackendCardInput,
  ctx: BackendCardContext,
): { tone: UiTone; type: string; line: string; stale: boolean } {
  const n = b.counts?.nodes ?? null;
  const type =
    n === null
      ? backendTypeLabel(b.backend)
      : `${backendTypeLabel(b.backend)} · ${n} ${n === 1 ? 'node' : 'nodes'}`;
  if (!b.isActive) return { tone: 'muted', type, line: 'switched off', stale: false };
  if (!b.observable) return { tone: 'muted', type, line: 'nothing to show here', stale: false };
  if (b.ok === false) return { tone: 'bad', type, line: 'could not be read', stale: false };
  if (!b.observedAt) return { tone: 'muted', type, line: 'not read yet', stale: false };
  const age = ctx.now - Date.parse(b.observedAt);
  const stale = ctx.observeOn && age > STALE_READ_MS;
  const parts = [readAgo(age)];
  // Both switches are said once for the page when off (CHANGES_OFF, READING_OFF), not per card.
  if (b.writable && ctx.manageOn) parts.push('changes from here on');
  const tone: UiTone = stale && ctx.worst !== 'bad' ? 'warn' : (ctx.worst ?? 'ok');
  return { tone, type, line: parts.join(' · '), stale };
}

/** The one line Nodes shows while changes from here are off. */
export const CHANGES_OFF = {
  line: 'Changes from here are off, so FCP only reads your backends.',
  link: 'Turn them on in Settings',
} as const;

/** The one line Nodes shows while regular reading is off. */
export const READING_OFF = {
  line: 'Backends are read only when you ask, so what you see can be old.',
  link: 'Turn on regular reading in Settings',
} as const;

/** Turning changes from here on where an action needs them (ChangesConsent). */
export const CONSENT_WORDS = {
  line: 'Changes from here are off: turning them on lets FCP set up modes, add nodes and change transports on your backends.',
  action: 'Turn on changes from here',
  done: 'Changes from here are on.',
} as const;

/** What Nodes shows with nothing to list yet. */
export const EMPTY_WORDS = {
  noBackend: {
    title: 'No backend yet',
    body: 'Add your Remnawave panel and FCP gives out keys from its nodes.',
    action: 'Add a backend',
  },
  noNodes: {
    title: 'No nodes yet',
    body: 'Nodes show here once FCP reads them from your backend, or once the node role adds one.',
    action: 'Add a node',
  },
  noMatch: { title: 'No node matches', action: 'Show all nodes' },
} as const;
