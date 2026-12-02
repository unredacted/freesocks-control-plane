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
    "We move to new server addresses often, so a block doesn't cut you off for long. Apps that update your key by themselves pick up the new addresses. The apps below don't, so after a move they keep trying servers that are already gone.",
  refreshOffTitle: 'Automatic updates start off',
  refreshOffBody:
    "These apps can update your key by themselves, but only after you turn it on in the app's subscription settings. Once it's on, they work as well as the apps above. Until then, when the app stops connecting, update the subscription by hand.",
  manualOnlyTitle: 'Updates only by hand',
  manualOnlyBody:
    'These apps never update your key by themselves. When we move to new servers, they keep trying the old ones. If you use one, update the subscription in the app whenever it stops connecting.',
  unverifiedTitle: 'Not checked',
  unverifiedBody:
    "We couldn't confirm that these apps update your key by themselves. If you use one, update the subscription in the app whenever it stops connecting.",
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
