/**
 * Set up FCP names a mode the way Connection modes does: the catalogue's own
 * name with its group ("Privacy Mode · REALITY", adminModeFullName), so the two
 * screens never call one mode two things. An admin-renamed mode or group shows
 * its new name here too.
 *
 * Before the catalogue has loaded (or for a mode it does not have) the name is
 * the built-in one, the group being the seeded slug's first word
 * (`privacy-reality` is in `privacy`).
 */
import { adminModeFullName } from '@client/lib/connectionModeCopy';
import type { AdminConnectionModesResponse } from '@shared/contracts/connectionModes';

export function setupModeName(
  slug: string,
  catalog: Pick<AdminConnectionModesResponse, 'modes' | 'families'> | undefined,
): string {
  const m = catalog?.modes.find((x) => x.id === slug);
  if (m) return adminModeFullName(m, catalog!.families);
  return adminModeFullName({ id: slug, family: slug.split('-')[0] }, catalog?.families ?? []);
}
