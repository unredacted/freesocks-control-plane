/**
 * SNI rules shared by the backend and the admin UI (list slugs, usable found names). Kept apart from
 * `sni.ts` so the backend can use them without building that file's zod
 * schemas on every function call (docs/convex-self-hosting.md "Module weight").
 * No zod here.
 */

/**
 * Slugs no SNI list may take: an SNI list's page is `/admin/servers/snis/<slug>`,
 * and the SNIs tab's own views sit beside it (Find more, Checks from inside
 * countries, More settings). The server refuses them, and a list made from a
 * port's tag skips them.
 */
export const SNI_LIST_RESERVED_SLUGS = ['find', 'checks', 'settings'] as const;
export const isReservedSniListSlug = (slug: string): boolean =>
  (SNI_LIST_RESERVED_SLUGS as readonly string[]).includes(slug);

/** What an SNI list's slug looks like: lowercase letters, digits and dashes, up to 40. */
export const SNI_LIST_SLUG = /^[a-z0-9][a-z0-9-]{0,39}$/;

/**
 * The slug a piece of text gives (a list's name, or its cover site's host):
 * `Shared cover A` -> `shared-cover-a`, `www.site.example` -> `site-example`.
 * '' when the text has no letter or digit. The create dialog suggests a slug
 * with it, and a rename moves a list's slug with it (the list's page is
 * `/admin/servers/snis/lists/<slug>`).
 */
export function sniListSlugFor(text: string): string {
  return text
    .trim()
    .toLowerCase()
    .replace(/^www\./, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40)
    .replace(/-+$/, '');
}

/**
 * Usable: a found name still to decide (not ignored, added, gone or failing)
 * whose last check gave qualification's pass. The ONE definition every count,
 * filter and list of found names uses, on the server and on the page.
 */
export function usableCandidate(c: {
  state: string;
  check?: { code: string | null } | null;
}): boolean {
  return c.state === 'new' && !!c.check && c.check.code === null;
}
