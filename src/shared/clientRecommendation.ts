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
