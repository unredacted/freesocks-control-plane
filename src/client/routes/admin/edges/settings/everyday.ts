/**
 * Settings -> Everyday (`/admin/servers/settings`; pure, unit-tested in
 * everyday.test.ts): the switches and numbers an operator changes from week to
 * week, one line each, under small headings. Everything else is under
 * Advanced (./groups.ts, ./fields.ts), which leaves these rows out and points
 * back here when a search finds one of them.
 *
 * Which rows are here is the owner's pick: change EVERYDAY and nothing else.
 *
 * Exports:
 *   EVERYDAY_HEADINGS / EverydayHeading   the small headings, in page order
 *   EVERYDAY / EverydayRow                the rows, in page order
 *   EVERYDAY_IDS                          the Advanced entry ids a row stands for
 *   isEverydayField(id)                   a `?field=` that opens on Everyday
 *   everydayMatches(query)                the rows a search over Advanced also finds
 *   spendLimitWords(caps)                 the spending limit row's value
 */
import { entryMatches, normalizeQuery } from './search';
import { ENTRY_IDS, settingEntries } from './fields';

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
  /** One of the two backend switches (`PATCH servers/config`). */
  | { kind: 'panel'; key: 'manage.observe' | 'manage.enabled' }
  /** The SNI lists switch (`PATCH sni/config {enabled}`). */
  | { kind: 'sni'; key: 'enabled' };

export type EverydayRow = {
  /** The `?field=` id of the row (the Advanced entry id it stands for, when it has one). */
  id: string;
  heading: EverydayHeading;
  label: string;
  /** One sentence: what it does. */
  hint: string;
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
    label: 'Replace blocked addresses on their own',
    hint: 'Uses a spare first, then makes a new one.',
  },
  {
    id: 'standbyPerRelay',
    heading: 'automation',
    kind: 'edge-number',
    path: 'standbyPerRelay',
    unit: 'per node',
    label: 'Spare addresses',
    hint: 'Each spare costs extra and takes over in about a minute.',
  },
  {
    id: 'clientCheck.enabled',
    heading: 'automation',
    kind: 'edge-switch',
    path: 'clientCheck.enabled',
    label: 'Test new addresses with the app check',
    hint: 'A pass counts as the test, so a replacement needs no spare.',
  },
  {
    id: 'spend',
    heading: 'automation',
    kind: 'spend',
    label: 'Monthly spending limit',
    hint: 'FCP stops creating addresses at each account’s limit.',
  },
  {
    id: 'desiredPublishedDefault',
    heading: 'automation',
    kind: 'edge-number',
    path: 'desiredPublishedDefault',
    unit: 'per node',
    label: 'Addresses in use',
    hint: 'Default for new nodes, adjustable per node.',
  },
  {
    id: 'drainMinutes',
    heading: 'automation',
    kind: 'edge-number',
    path: 'drainMinutes',
    unit: 'min',
    label: 'Retiring time',
    hint: 'How long a replaced address still works.',
  },
  {
    id: 'l7.autoSelect',
    heading: 'automation',
    kind: 'edge-switch',
    path: 'l7.autoSelect',
    label: 'Let automation use CDN fronts',
    hint: 'Replacements can also use a CDN front.',
  },
  {
    id: 'probe.enabled',
    heading: 'checks',
    kind: 'edge-switch',
    path: 'probe.enabled',
    label: 'Reachability checks',
    hint: 'Addresses in use are checked from outside on a schedule.',
  },
  {
    id: 'country.enabled',
    heading: 'checks',
    kind: 'edge-switch',
    path: 'country.enabled',
    label: 'Check addresses from each censored country',
    hint: 'Each address is judged on its own in every censored country.',
  },
  {
    id: 'render.enabled',
    heading: 'members',
    kind: 'edge-switch',
    path: 'render.enabled',
    label: 'Put fronted addresses into subscriptions',
    hint: 'When off, members on fronted-only nodes get no subscription.',
  },
  {
    id: ENTRY_IDS.sniLists,
    heading: 'members',
    kind: 'sni',
    key: 'enabled',
    label: 'SNI lists',
    hint: 'FCP checks the SNIs of every list and sends them to nodes.',
  },
  {
    id: 'lists.enabled',
    heading: 'members',
    kind: 'edge-switch',
    path: 'lists.enabled',
    label: 'Use country lists',
    hint: 'Community lists add evidence about what works in each country.',
  },
  {
    id: ENTRY_IDS.panelRead,
    heading: 'backends',
    kind: 'panel',
    key: 'manage.observe',
    label: 'Read the backends every ten minutes',
    hint: 'Nodes, load and who is online.',
  },
  {
    id: ENTRY_IDS.panelChanges,
    heading: 'backends',
    kind: 'panel',
    key: 'manage.enabled',
    label: 'Allow changes from here',
    hint: 'Set up modes, add nodes, change transports.',
  },
];

/** The Advanced entries a row stands for: Advanced leaves them out. */
export const EVERYDAY_IDS: ReadonlySet<string> = new Set(EVERYDAY.map((r) => r.id));

/** A `?field=` id that opens on Everyday (else it opens on Advanced). */
export const isEverydayField = (id: string | null | undefined): boolean =>
  !!id && EVERYDAY_IDS.has(id.replace(/^edge\./, ''));

/** The Everyday rows whose words hold every word of `query` (none for an empty query). */
export function everydayMatches(query: string): EverydayRow[] {
  const words = normalizeQuery(query).split(' ').filter(Boolean);
  if (words.length === 0) return [];
  const entries = settingEntries([]);
  return EVERYDAY.filter((r) => {
    const entry = entries.find((e) => e.id === r.id);
    if (entry && entryMatches(entry, query)) return true;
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
