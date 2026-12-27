/**
 * The apps the home page names ("You connect with a free app, such as …"): the
 * first ones the setup page would recommend on this device, for the key a new
 * visitor gets (the default backend and mode). Names only, from the catalog, so
 * the copy never drifts from Admin → Client apps.
 */
import { appFitsMode } from '../../shared/hysteriaModes';
import { notRecommendedReason } from '../../shared/clientRecommendation';
import type { PublicConfig } from '../../shared/contracts/auth';
import type { PlatformKey } from './platform';

export function suggestedApps(
  config: Pick<PublicConfig, 'clients' | 'backends' | 'connectionModes'> | undefined,
  platform: PlatformKey,
  max = 2,
): string[] {
  if (!config) return [];
  const mode = config.connectionModes.find((m) => m.isDefault)?.id;
  return config.clients
    .filter(
      (c) =>
        c.platforms.includes(platform) &&
        (c.backends as string[]).includes(config.backends.defaultBackend) &&
        appFitsMode(c, mode) &&
        notRecommendedReason(c) === null,
    )
    .slice(0, max)
    .map((c) => c.name);
}
