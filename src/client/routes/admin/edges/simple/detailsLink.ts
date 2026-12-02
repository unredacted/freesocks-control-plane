/**
 * The link to a node's Technical details at one tab (pure, unit-tested in
 * detailsLink.test.ts). A node page hands its fold's address
 * (`?section=details`, other params kept); the Edges tab is where an address
 * is retired or deleted and a location removed.
 *
 * Exports:
 *   withTab(href, tab)   `href` with `tab=<tab>` set, its path and other params kept
 */
import type { RelayTab } from '../lib/routes';

export function withTab(href: string, tab: RelayTab): string {
  const q = href.indexOf('?');
  const path = q === -1 ? href : href.slice(0, q);
  const params = new URLSearchParams(q === -1 ? '' : href.slice(q + 1));
  params.set('tab', tab);
  return `${path}?${params.toString()}`;
}
