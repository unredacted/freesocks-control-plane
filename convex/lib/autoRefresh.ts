/**
 * Convex validator for a client app's `autoRefresh` (how it refreshes an
 * imported subscription), derived from the shared value list in
 * src/shared/clientRecommendation.ts so the schema, the CMS writes and the
 * public projection never drift from the SPA.
 */
import { v } from 'convex/values';
import { AUTO_REFRESH_VALUES, type AutoRefresh } from '../../src/shared/clientRecommendation';

export { AUTO_REFRESH_VALUES };
export type { AutoRefresh };

export const autoRefreshValidator = v.union(
  v.literal(AUTO_REFRESH_VALUES[0]),
  v.literal(AUTO_REFRESH_VALUES[1]),
  v.literal(AUTO_REFRESH_VALUES[2]),
);
