/**
 * The Common lines of Settings (`/admin/servers/settings`, first on the page;
 * pure, unit-tested in everyday.test.ts): the switches and numbers an operator
 * changes from week to week, one line each, under small headings. Every other
 * knob is in a topic group (./groups.ts, ./fields.ts), which leaves these out:
 * each knob is shown once, and the page's one search finds both.
 *
 * Which rows are here is the owner's pick: change EVERYDAY and nothing else.
 * (The names say Everyday: the lines were a page of that name before.)
 *
 * Exports:
 *   COMMON_LABEL                          the group's name on the page and in search results
 *   EVERYDAY_HEADINGS / EverydayHeading   the small headings, in page order
 *   EVERYDAY / EverydayRow                the rows, in page order
 *   EVERYDAY_IDS                          the topic entry ids a row stands for (its own and `covers`)
 *   commonRowOf(id)                       the row that stands for a `?field=` id, else null
 *   isEverydayField(id)                   a `?field=` that opens a Common line
 *   everydayMatches(query)                the rows a search finds
 *   spendLimitWords(caps)                 the spending limit row's value
 */
import { entryMatches, normalizeQuery } from './search';
import { ENTRY_IDS, settingEntries } from './fields';

export const COMMON_LABEL = 'Common';

export const EVERYDAY_HEADINGS = [
  { id: 'automation', label: 'Automation' },
  { id: 'checks', label: 'Checks' },
  { id: 'members', label: 'What members get' },
  { id: 'backends', label: 'Backends' },
] as const;
export type EverydayHeading = (typeof EVERYDAY_HEADINGS)[number]['id'];

/** How a row reads and writes its value. */
export type EverydayControl =
  /** The one automation switch (`POST edges/automation`); turning it on asks first. */
  | { kind: 'automation' }
  /** One boolean of the edge config (`PATCH edges/config`), saved when flipped. */
  | { kind: 'edge-switch'; path: string }
  /** One number of the edge config, saved on Enter or when the field is left. */
  | { kind: 'edge-number'; path: string; unit: string }
  /** The provider accounts' monthly caps: read here, set on each account. */
  | { kind: 'spend' }
  /** Pause new address work (`edges/maintenance/freeze|thaw`); pausing asks first. */
  | { kind: 'pause' }
  /** One of the backend switches (`PATCH servers/config`). */
  | { kind: 'panel'; key: 'manage.observe' | 'manage.enabled' | 'nodes.fleetToken' }
  /** The SNI lists switch (`PATCH sni/config {enabled}`). */
  | { kind: 'sni'; key: 'enabled' };

export type EverydayRow = {
  /** The `?field=` id of the row (the topic entry id it stands for, when it has one). */
  id: string;
  heading: EverydayHeading;
  label: string;
  /** One sentence: what it does. */
  hint: string;
  /** Other topic entries this line sets, so no topic shows them a second time. */
  covers?: readonly string[];
} & EverydayControl;

export const EVERYDAY: readonly EverydayRow[] = [
  {
    id: ENTRY_IDS.pause,
    heading: 'automation',
    kind: 'pause',
    label: 'Pause new address work',
    hint: 'Running jobs finish, but new addresses and replacements wait.',
  },
  {
    id: 'automation',
    heading: 'automation',
    kind: 'automation',
    label: 'Automatically replace blocked addresses',
    hint: 'Uses a spare before creating an address.',
    // `POST edges/automation` sets `autoRotate` with the block detector (`enabled`),
    // which keeps its own line under Automatic work: on alone, it only watches.
    covers: ['autoRotate'],
  },
  {
    id: 'standbyPerRelay',
    heading: 'automation',
    kind: 'edge-number',
    path: 'standbyPerRelay',
    unit: 'addresses',
    label: 'Spare addresses per node',
    hint: 'Spare addresses cost extra and take over in about a minute.',
  },
  {
    id: 'clientCheck.enabled',
    heading: 'automation',
    kind: 'edge-switch',
    path: 'clientCheck.enabled',
    label: 'Test new addresses in the app',
    hint: 'Passing replacements need no spare.',
  },
  {
    id: 'spend',
    heading: 'automation',
    kind: 'spend',
    label: 'Monthly spending limit',
    hint: 'Stops new addresses at each account’s limit.',
  },
  {
    id: 'desiredPublishedDefault',
    heading: 'automation',
    kind: 'edge-number',
    path: 'desiredPublishedDefault',
    unit: 'per node',
    label: 'Published addresses',
    hint: 'Default for new nodes.',
  },
  {
    id: 'drainMinutes',
    heading: 'automation',
    kind: 'edge-number',
    path: 'drainMinutes',
    unit: 'min',
    label: 'Retiring time of a replaced address',
    hint: 'How long a replaced address still works.',
  },
  {
    id: 'l7.autoSelect',
    heading: 'automation',
    kind: 'edge-switch',
    path: 'l7.autoSelect',
    label: 'Include CDN fronts',
    hint: 'Applies to automatic replacements.',
  },
  {
    id: 'probe.enabled',
    heading: 'checks',
    kind: 'edge-switch',
    path: 'probe.enabled',
    label: 'Reachability checks',
    hint: 'Published addresses are checked from outside on a schedule.',
  },
  {
    id: 'country.enabled',
    heading: 'checks',
    kind: 'edge-switch',
    path: 'country.enabled',
    label: 'Country checks',
    hint: 'Check each address from each censored country.',
  },
  {
    id: 'render.enabled',
    heading: 'members',
    kind: 'edge-switch',
    path: 'render.enabled',
    label: 'Include fronted addresses',
    hint: 'When off, members on fronted-only nodes get no subscription.',
  },
  {
    id: ENTRY_IDS.sniLists,
    heading: 'members',
    kind: 'sni',
    key: 'enabled',
    label: 'SNI lists',
    hint: 'Check names and send them to nodes.',
  },
  {
    id: 'lists.enabled',
    heading: 'members',
    kind: 'edge-switch',
    path: 'lists.enabled',
    label: 'Country lists',
    hint: 'Use community lists as evidence of reachability.',
  },
  {
    id: ENTRY_IDS.panelRead,
    heading: 'backends',
    kind: 'panel',
    key: 'manage.observe',
    label: 'Refresh every ten minutes',
    hint: 'Read nodes, load and online counts.',
  },
  {
    id: ENTRY_IDS.panelChanges,
    heading: 'backends',
    kind: 'panel',
    key: 'manage.enabled',
    label: 'Allow changes from here',
    hint: 'Set up modes, add nodes, change transports.',
  },
  {
    id: ENTRY_IDS.fleetToken,
    heading: 'backends',
    kind: 'panel',
    key: 'nodes.fleetToken',
    label: 'Node role token acts for every node',
    hint: 'Off: each node needs its own token, as the installer makes.',
  },
];

/** The topic entries a row stands for: the topic groups leave them out. */
export const EVERYDAY_IDS: ReadonlySet<string> = new Set(
  EVERYDAY.flatMap((r) => [r.id, ...(r.covers ?? [])]),
);

/** The Common line that stands for a `?field=` id (`edge.` prefix allowed), else null. */
export function commonRowOf(id: string | null | undefined): EverydayRow | null {
  const bare = (id ?? '').replace(/^edge\./, '');
  if (!bare) return null;
  return EVERYDAY.find((r) => r.id === bare || r.covers?.includes(bare)) ?? null;
}

/** A `?field=` id that opens a Common line (else the topic group that holds it). */
export const isEverydayField = (id: string | null | undefined): boolean => commonRowOf(id) !== null;

/** The Common rows whose words hold every word of `query` (none for an empty query). */
export function everydayMatches(query: string): EverydayRow[] {
  const words = normalizeQuery(query).split(' ').filter(Boolean);
  if (words.length === 0) return [];
  const entries = settingEntries([]);
  return EVERYDAY.filter((r) => {
    const own = [r.id, ...(r.covers ?? [])];
    if (entries.some((e) => own.includes(e.id) && entryMatches(e, query))) return true;
    const hay = normalizeQuery(`${r.label} ${r.hint} ${r.id}`);
    return words.every((w) => hay.includes(w));
  });
}

/**
 * The spending limit row's value: the capped accounts' estimate against their
 * caps, per currency ("€38 of €90"), never added across currencies; "None set"
 * when no account has a cap. `money` formats an amount in a currency.
 */
export function spendLimitWords(
  caps: ReadonlyArray<{ currency: string; spend: number; cap: number }>,
  money: (n: number, currency: string) => string,
): string {
  if (caps.length === 0) return 'None set';
  return caps
    .map((c) => `${money(c.spend, c.currency)} of ${money(c.cap, c.currency)}`)
    .join(' + ');
}
