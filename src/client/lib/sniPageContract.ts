/**
 * The per-country preference order's wire shapes
 * (`/api/v1/admin/edges/sni/preferences`), pure so the page's wording can
 * import them in unit tests. Declared here until the shared contract lands
 * on main, then re-exported from there.
 */
import { z } from 'zod';

/** Everywhere: the order for a member with no country, and the fill-in per endpoint. */
export const EVERYWHERE = '*' as const;
/** Names one country's order may hold. */
export const MAX_PREFERRED = 64;

/**
 * Where a preferred name stands now: offered; usable but its port's list is
 * full (it goes on once a drain frees a slot); blocked in this country; or not
 * a name any port can hand out.
 */
export const PREFERENCE_STATES = ['active', 'waiting_room', 'blocked_there', 'unusable'] as const;
export type PreferenceState = (typeof PREFERENCE_STATES)[number];

export const SniPreferenceView = z.object({
  country: z.string(),
  /** Preferred names are shuffled within bands of this size. */
  spread: z.number().int().min(1),
  names: z.array(
    z.object({
      name: z.string(),
      rank: z.number().int().min(1),
      state: z.enum(PREFERENCE_STATES),
    }),
  ),
});
export type SniPreferenceView = z.infer<typeof SniPreferenceView>;
