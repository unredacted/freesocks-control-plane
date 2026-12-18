/**
 * Settings -> Backends, the compact cards (pure; unit-tested in
 * backendSettingsWords.test.ts). A card reads like a Nodes backend card: a
 * dot, the name, its type at the right, and one muted line. The dot is the
 * health check FCP runs every ten minutes (fresh within 15 minutes, late
 * within the hour, else not reached).
 *
 * Exports:
 *   backendHealth(lastOkAt, isActive, now)   -> { tone, word }   the dot and its word
 *   backendFacts(s)                          -> the card's one line
 *   BACKENDS_PAGE                            the page's own words
 *   BACKENDS_TABS_WORDS                      Settings -> Backends' tabs: label and the line under the title
 *   LOGGING_ABOUT, EGRESS_ABOUT, EGRESS_SITES_HELP, EGRESS_QUIC_HELP, RESOLVER_ABOUT
 *                                            the "For every backend" cards' copy (one sentence
 *                                            shows, the rest is behind More)
 *   loggingStatus(lastCheck)                 -> { kind, label }   Node logging privacy's pill
 *   notSetUpLine(names)                      -> the one line for backends FCP has not set up
 */
import type { PillKind, UiTone } from '../ui/parts';

const FRESH_MS = 15 * 60_000;
const LATE_MS = 60 * 60_000;

export function backendHealth(
  lastOkAt: string | null,
  isActive: boolean,
  now: number,
): { tone: UiTone; word: string } {
  if (!isActive) return { tone: 'muted', word: 'Switched off' };
  if (!lastOkAt) return { tone: 'muted', word: 'Not checked yet' };
  const age = now - Date.parse(lastOkAt);
  if (age < FRESH_MS) return { tone: 'ok', word: 'Reached' };
  if (age < LATE_MS) return { tone: 'warn', word: 'Check is late' };
  return { tone: 'bad', word: 'Not reached' };
}

export interface BackendFactsInput {
  locationLabel?: string | null;
  location?: string | null;
  priority: number;
  keyCount: number;
  maxKeys?: number | null;
  lastHealthRttMs?: number | null;
}

const n = (x: number) => x.toLocaleString('en-US');

/** "Kansas City, MO · 1,204 keys · priority 1 · 84 ms": what an operator scans for. */
export function backendFacts(s: BackendFactsInput): string {
  const place = s.locationLabel ?? s.location ?? null;
  const keys =
    s.maxKeys != null
      ? `${n(s.keyCount)} of ${n(s.maxKeys)} keys${s.keyCount >= s.maxKeys ? ', full' : ''}`
      : `${n(s.keyCount)} ${s.keyCount === 1 ? 'key' : 'keys'}`;
  return [
    ...(place ? [place] : []),
    keys,
    `priority ${s.priority}`,
    ...(s.lastHealthRttMs != null ? [`${s.lastHealthRttMs} ms`] : []),
  ].join(' · ');
}

export const BACKENDS_PAGE = {
  title: 'Backends',
  meta: 'Use Edit to test a connection.',
  add: 'Add a backend',
  empty: {
    title: 'No backend yet',
    body: 'Connect a Remnawave panel or an Outline server to issue keys.',
  },
  modeGroups: 'Mode groups',
  hideModeGroups: 'Hide mode groups',
  nodes: 'Nodes & setup',
  edit: 'Edit',
  remove: 'Remove',
} as const;

/** Settings -> Backends' tabs (lib/routes.ts BACKENDS_TABS): the tab's name and the line under the title. */
export const BACKENDS_TABS_WORDS = {
  backends: { label: 'Backends', meta: 'Keys are issued on these backends.' },
  pools: {
    label: 'Mode pools',
    meta: 'Which Xray groups receive new keys. Existing keys stay on their nodes.',
  },
  logging: { label: 'Logging privacy', meta: 'Holds for every backend.' },
  egress: { label: 'Egress routes', meta: 'Holds for every backend.' },
  resolver: { label: 'Node DNS', meta: 'Turned on one backend at a time.' },
} as const;

export const LOGGING_ABOUT =
  'FCP checks Remnawave profiles hourly and disables IP logging. It turns off the Xray access and error logs and the per-user online-IP tracker (statsUserOnline), and keeps transports, REALITY keys and routing.';

export const EGRESS_ABOUT =
  'Only Freedom modes use Cloudflare WARP for these sites. Privacy modes never use it. If WARP stops answering on a node, new connections to these sites go out directly within about a minute, and connections already open stay where they are.';

export const RESOLVER_ABOUT =
  "Members' DNS is answered by a resolver on each node instead of a public one. The node role runs it on every node, on loopback only, with no query log. It looks names up from the root servers itself. Freedom's own lookups use it too. Turn it on once every node has reported it ready. App configs then name an address with nothing behind it, which only the nodes answer. Off keeps the nodes answering for a week, so apps that have not refreshed their config keep working.";

export const EGRESS_SITES_HELP =
  'Write domain:example.com for a site and everything under it. Write full:www.example.com for that name only.';

export const EGRESS_QUIC_HELP =
  'WARP here carries TCP only. With this on, QUIC to these sites is always dropped, even while WARP is down, and apps fall back to TCP.';

/** The newest logging check, as Node logging privacy's head pill. */
export function loggingStatus(
  c: {
    panels: number;
    panelsUnreadable: number;
    profilesLogging: number;
    profilesTurnedOff: number;
    profilesSkipped: number;
  } | null,
): { kind: PillKind; label: string } {
  if (!c) return { kind: 'muted', label: 'Not checked' };
  if (c.panels === 0) return { kind: 'muted', label: 'No backends' };
  if (c.profilesLogging - c.profilesTurnedOff > 0) return { kind: 'warn', label: 'Logging' };
  if (c.panelsUnreadable > 0 || c.profilesSkipped > 0)
    return { kind: 'warn', label: 'Partly checked' };
  return { kind: 'ok', label: 'No logging' };
}

/** `a`, `a and b`, `a, b and c`. */
function listOf(names: readonly string[]): string {
  return names.length < 2
    ? (names[0] ?? '')
    : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}

/** Every backend FCP has not set up, as one line (null when there is none). */
export function notSetUpLine(names: readonly string[]): string | null {
  if (names.length === 0) return null;
  if (names.length === 1) return `FCP has not set up ${names[0]}.`;
  return `FCP has not set up ${names.length} backends: ${listOf(names)}.`;
}
