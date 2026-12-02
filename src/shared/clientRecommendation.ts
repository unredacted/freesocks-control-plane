/**
 * Which catalogued apps FCP recommends, and why the others are not.
 *
 * FCP rotates edges and fronts when they are blocked and keeps an old one up
 * only until apps fetch the subscription again (docs/edges.md "How fast members
 * move"). An app that never refreshes on its own keeps dialing proxies that are
 * already gone, so only apps that refresh by themselves out of the box are
 * recommended. The rest are still listed, in a collapsed "Not recommended"
 * group, grouped by the reason below, each with an explanation the operator can
 * edit (Admin → Client apps; English defaults here, translated defaults in
 * messages/*.json under `setup.notRecommended.*`).
 *
 * Pure (no Convex, no Svelte): the SPA and the server sort both use it.
 */

/**
 * How an app refreshes an imported subscription, as verified from its own code
 * or official docs (docs/client-compatibility.md "Refresh behaviour"):
 * - `on`: it refetches on a schedule with no settings changed, by its own
 *   default or because it honours the `profile-update-interval` header FCP sends;
 * - `off`: it can, but only once the member turns it on;
 * - `never`: update by hand only.
 * Absent = not verified.
 */
export const AUTO_REFRESH_VALUES = ['on', 'off', 'never'] as const;
export type AutoRefresh = (typeof AUTO_REFRESH_VALUES)[number];

/** Why an app sits under "Not recommended", in display order. */
export const NOT_RECOMMENDED_REASONS = ['refreshOff', 'manualOnly', 'unverified'] as const;
export type NotRecommendedReason = (typeof NOT_RECOMMENDED_REASONS)[number];

/**
 * null = recommended (refreshes on its own by default).
 *
 * `refreshViaHeader` marks an `on` app that refreshes only because it follows
 * the `profile-update-interval` header FCP's own link sends (with no interval
 * of its own). A storage mirror cannot send that header (docs/mirrors.md
 * "What a format's object cannot say"), so for a member importing a mirror
 * (`noRefreshHeader`) such an app starts with refresh off, like `off`.
 */
export function notRecommendedReason(
  app: { autoRefresh?: AutoRefresh | null; refreshViaHeader?: boolean | null },
  opts: { noRefreshHeader?: boolean } = {},
): NotRecommendedReason | null {
  switch (app.autoRefresh) {
    case 'on':
      return opts.noRefreshHeader && app.refreshViaHeader ? 'refreshOff' : null;
    case 'off':
      return 'refreshOff';
    case 'never':
      return 'manualOnly';
    default:
      return 'unverified';
  }
}

/** Sort rank: recommended apps first, then by reason in display order. */
export function recommendationRank(app: { autoRefresh?: AutoRefresh | null }): number {
  const reason = notRecommendedReason(app);
  return reason === null ? 0 : 1 + NOT_RECOMMENDED_REASONS.indexOf(reason);
}

/**
 * The operator-editable copy of the "Not recommended" group: its heading, the
 * intro under it, and a title + explanation per reason. Stored as one
 * `clients.guidance` appSettings row; an unset (or blank) field falls back to
 * the member's translated default, a set one is shown verbatim in every locale
 * (the connection-mode label/description rule).
 */
export const CLIENT_GUIDANCE_FIELDS = [
  'title',
  'intro',
  'refreshOffTitle',
  'refreshOffBody',
  'manualOnlyTitle',
  'manualOnlyBody',
  'unverifiedTitle',
  'unverifiedBody',
] as const;
export type ClientGuidanceField = (typeof CLIENT_GUIDANCE_FIELDS)[number];
export type ClientGuidance = Partial<Record<ClientGuidanceField, string>>;

/** Longest accepted value of one field (characters). */
export const CLIENT_GUIDANCE_MAX = 600;

/**
 * The English defaults. They are word for word the `setup.notRecommended.*`
 * strings in messages/en.json (a test holds them equal); the admin page shows
 * them, members see their own locale's translation of them.
 */
export const CLIENT_GUIDANCE_DEFAULTS: Record<ClientGuidanceField, string> = {
  title: 'Not recommended',
  intro:
    "These apps don't pick up our new servers on their own. After we change servers they stop connecting until you refresh them.",
  refreshOffTitle: 'Work after you change one setting',
  refreshOffBody:
    "Turn on automatic subscription updates in the app's settings. Then it works like the apps above.",
  manualOnlyTitle: 'Need a manual refresh',
  manualOnlyBody: 'When it stops connecting, open the app and refresh your subscription.',
  unverifiedTitle: 'Not checked yet',
  unverifiedBody:
    "We haven't confirmed it picks up new servers on its own. When it stops connecting, refresh your subscription in the app.",
};

/** Keep only known fields, as trimmed, capped, non-empty strings. */
export function sanitizeClientGuidance(raw: unknown): ClientGuidance {
  const out: ClientGuidance = {};
  if (!raw || typeof raw !== 'object') return out;
  for (const field of CLIENT_GUIDANCE_FIELDS) {
    const value = (raw as Record<string, unknown>)[field];
    if (typeof value !== 'string') continue;
    const trimmed = value.trim().slice(0, CLIENT_GUIDANCE_MAX);
    if (trimmed) out[field] = trimmed;
  }
  return out;
}
