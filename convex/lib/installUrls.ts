/** The stored shape of a client app's per-platform install links (src/shared/installUrls.ts). */
import { v } from 'convex/values';

export const installUrlsValidator = v.object({
  android: v.optional(v.string()),
  ios: v.optional(v.string()),
  windows: v.optional(v.string()),
  desktop: v.optional(v.string()),
});
