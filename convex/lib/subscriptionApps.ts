/**
 * Which app fetched a key's link, as a coarse app id, and what the account
 * page says about it: an app the client catalog marks as not refreshing its
 * subscription by itself as it ships (`autoRefresh` `off` or `never`) gets a line under the
 * "new connection details" notice telling the member to update it by hand
 * (docs/edges.md "Apps that do not refresh by themselves").
 *
 * What is kept (`subscriptions.appsSeen`, docs/privacy.md) is the id below and
 * a time, for at most a few apps a key was fetched by lately: never the
 * User-Agent, a version, a platform or an address. An app is told apart only
 * by the name its default User-Agent starts with (Everywhere, which passes for
 * other apps, by the `Everywhere/<version>` it appends), as the User-Agent
 * inventory (tests/compat/userAgents.ts) records it; a User-Agent any program may send
 * (`Go-http-client`, `ktor-client`, a bare `clash.meta/` core) is no app, and
 * no app means no line. `convex/subscriptionApps.test.ts` pins every
 * inventory User-Agent to its catalog app.
 */

export interface SubscriptionApp {
  /** What is stored: short, stable, never shown. */
  id: string;
  /**
   * The client catalog name it matches (case-insensitively): a default entry's
   * name, or the name an admin would give a row for an app the defaults leave
   * out, so such a row carries its flag too.
   */
  name: string;
  /** Tested against the User-Agent as received (trimmed). */
  re: RegExp;
}

/**
 * The apps, first match wins. `v2rayNG/` comes before `v2rayN/` only for
 * reading; the slash keeps them apart anyway.
 */
export const SUBSCRIPTION_APPS: readonly SubscriptionApp[] = [
  { id: 'hiddify', name: 'Hiddify', re: /^HiddifyNext\//i },
  { id: 'karing', name: 'Karing', re: /^Karing\//i },
  // Everywhere (left out of the default catalog): before 2.2 `Everywhere/<v> ...`;
  // from 2.2 each core passes for another app and appends `Everywhere/<v>`
  // (`SFI/<v> (sing-box <v>; Everywhere/<v>)`, `clash.meta/<v> ... Everywhere/<v>`).
  // Before the sing-box shells, which its sing-box core would match.
  { id: 'everywhere', name: 'Everywhere', re: /(?:^|\s)Everywhere\/\d/i },
  // The official shells (SFA, SFI, SFM, SFT, SFL, SFW) in both User-Agent forms.
  { id: 'singbox', name: 'sing-box', re: /^(?:SF[AIMTLW](?:\/|\s+\(sing-box\s)|sing-?box\/)/i },
  { id: 'v2rayng', name: 'v2rayNG', re: /^v2rayNG\//i },
  { id: 'v2rayn', name: 'v2rayN', re: /^v2rayN\//i },
  // FlClash in every name its platforms give it (lib/backends/remnawaveUserAgent.ts).
  {
    id: 'flclash',
    name: 'FlClash',
    re: /^(?:FlClash|clash|fl_clash)\/v?\d\S* clash-verge Platform\//i,
  },
  // Clash Verge Rev. Prizrak-Box with its device id switched off sends the
  // same; read as Clash Verge Rev.
  { id: 'clash-verge', name: 'Clash Verge Rev', re: /^clash-verge\//i },
  { id: 'clash-party', name: 'Clash Party', re: /^(?:mihomo|clash)\.party\//i },
  { id: 'cmfa', name: 'Clash Meta for Android', re: /^ClashMetaForAndroid\//i },
  { id: 'throne', name: 'Throne', re: /^Throne\//i },
  { id: 'shadowrocket', name: 'Shadowrocket', re: /^Shadowrocket\//i },
  { id: 'anywhere', name: 'Anywhere', re: /^Anywhere(?:\/|$)/i },
  // Apps the default catalog leaves out.
  { id: 'happ', name: 'Happ', re: /^Happ\//i },
  { id: 'streisand', name: 'Streisand', re: /^Streisand\//i },
  { id: 'v2raytun', name: 'v2RayTun', re: /^v2raytun\//i },
  { id: 'v2box', name: 'V2Box', re: /^V2Box\//i },
  { id: 'incy', name: 'INCY', re: /^INCY\//i },
  { id: 'husi', name: 'Husi', re: /^husi\//i },
  { id: 'nekobox', name: 'NekoBox', re: /^NekoBox\//i },
  { id: 'exclave', name: 'Exclave', re: /^Exclave\//i },
  { id: 'nyanpasu', name: 'Clash Nyanpasu', re: /^clash-nyanpasu\//i },
  { id: 'koala', name: 'Koala Clash', re: /^koala-clash\//i },
  { id: 'prizrak', name: 'Prizrak-Box', re: /^prizrak-box\//i },
  { id: 'clashx-meta', name: 'ClashX Meta', re: /^ClashX(?:%20| )Meta\//i },
  { id: 'stash', name: 'Stash', re: /^Stash\//i },
  { id: 'foxray', name: 'FoXray', re: /^FoXray\//i },
  { id: 'loon', name: 'Loon', re: /^Loon\//i },
  { id: 'quantumult-x', name: 'Quantumult X', re: /^Quantumult(?:%20| )X\//i },
  { id: 'surge', name: 'Surge', re: /^Surge\//i },
];

const BY_ID = new Map(SUBSCRIPTION_APPS.map((a) => [a.id, a]));

/** The app a User-Agent names, or undefined (any program, a browser, nothing). */
export function subscriptionAppOf(ua: string | null | undefined): SubscriptionApp | undefined {
  const t = (ua ?? '').trim();
  if (!t) return undefined;
  return SUBSCRIPTION_APPS.find((a) => a.re.test(t));
}

export function isSubscriptionAppId(id: string): boolean {
  return BY_ID.has(id);
}

/** A record of an app that fetched the key: its id and when it was last noted. */
export interface AppSeen {
  app: string;
  at: number;
}

/** How long an app counts as this key's: the account page's line follows it. */
export const APP_SEEN_WINDOW_MS = 14 * 24 * 60 * 60_000;
/** An app already noted is noted again at most this often, however often it polls. */
export const APP_SEEN_RESTAMP_MS = 12 * 60 * 60_000;
/** At most this many apps per key (the most recent). */
export const APP_SEEN_MAX = 4;

/** Whether this fetch writes the key's record (the route asks; the mutation asks again). */
export function appSeenDue(
  stored: readonly AppSeen[] | null | undefined,
  app: string,
  now: number,
): boolean {
  const mine = stored?.find((s) => s.app === app);
  return !mine || now - mine.at >= APP_SEEN_RESTAMP_MS;
}

/** The record after noting `app` now: within the window, newest first, capped. */
export function noteAppSeen(
  stored: readonly AppSeen[] | null | undefined,
  app: string,
  now: number,
): AppSeen[] {
  return [
    { app, at: now },
    ...(stored ?? []).filter(
      (s) => s.app !== app && now - s.at < APP_SEEN_WINDOW_MS && isSubscriptionAppId(s.app),
    ),
  ]
    .sort((a, b) => b.at - a.at)
    .slice(0, APP_SEEN_MAX);
}

/** How an app that does not refresh by itself refreshes: `off` = only once turned on, `never` = by hand. */
export type ManualRefresh = 'off' | 'never';

/**
 * An app that fetched this key within the window and that the catalog says
 * does not refresh by itself as it ships (`autoRefresh` `off` or `never`),
 * the most recent first: its catalog name and which. Null when none (unknown
 * apps, apps the catalog marks `on` or has not verified, and apps no row names
 * all count as none).
 */
export function manualRefreshAppOf(
  stored: readonly AppSeen[] | null | undefined,
  catalog: ReadonlyArray<{ name: string; autoRefresh?: string | null }>,
  now: number,
): { name: string; refresh: ManualRefresh } | null {
  const byName = new Map(catalog.map((c) => [c.name.toLowerCase(), c]));
  const recent = (stored ?? [])
    .filter((s) => now - s.at < APP_SEEN_WINDOW_MS)
    .sort((a, b) => b.at - a.at);
  for (const s of recent) {
    const app = BY_ID.get(s.app);
    const row = app ? byName.get(app.name.toLowerCase()) : undefined;
    if (row?.autoRefresh === 'off' || row?.autoRefresh === 'never')
      return { name: row.name, refresh: row.autoRefresh };
  }
  return null;
}
