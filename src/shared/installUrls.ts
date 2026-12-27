/**
 * Where a member installs an app, per platform. An app's `homepageUrl` is one
 * page for every platform; `installUrls` names a better one where there is one
 * (a store listing on a phone), and the homepage stays as the second way in.
 */
export const INSTALL_PLATFORMS = ['android', 'ios', 'windows', 'desktop'] as const;
export type InstallPlatform = (typeof INSTALL_PLATFORMS)[number];
export type InstallUrls = Partial<Record<InstallPlatform, string>>;

/**
 * The install link to show first on `platform`, and the other one to offer
 * when the first does not open there (stores and sites are blocked in some
 * countries). An iPhone installs from the App Store only, so it gets no second.
 */
export function installLinks(
  app: { homepageUrl: string; installUrls?: InstallUrls },
  platform: InstallPlatform,
): { url: string; other: string | null } {
  const url = app.installUrls?.[platform] ?? app.homepageUrl;
  return { url, other: platform !== 'ios' && url !== app.homepageUrl ? app.homepageUrl : null };
}
