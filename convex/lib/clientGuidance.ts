/**
 * The operator-edited copy of the member "Not recommended" app group
 * (src/shared/clientRecommendation.ts): one JSON object in the
 * `clients.guidance` appSettings row. Non-secret and member-facing, so it is
 * projected as-is through publicConfig.get. Only fields the operator set are
 * carried; an absent field means the member's translated default.
 */
import { v } from 'convex/values';
import type { DatabaseReader } from '../_generated/server';
import {
  CLIENT_GUIDANCE_FIELDS,
  sanitizeClientGuidance,
  type ClientGuidance,
  type ClientGuidanceField,
} from '../../src/shared/clientRecommendation';

export const CLIENT_GUIDANCE_SETTING_KEY = 'clients.guidance';

/** Every field optional: the publicConfig `returns` shape and the PATCH args. */
export const clientGuidanceValidator = v.object(
  Object.fromEntries(CLIENT_GUIDANCE_FIELDS.map((f) => [f, v.optional(v.string())])) as Record<
    ClientGuidanceField,
    ReturnType<typeof v.optional<ReturnType<typeof v.string>>>
  >,
);

/** The stored overrides, sanitized (fail-safe: a bad row reads as no overrides). */
export async function resolveClientGuidance(db: DatabaseReader): Promise<ClientGuidance> {
  const row = await db
    .query('appSettings')
    .withIndex('by_key', (q) => q.eq('key', CLIENT_GUIDANCE_SETTING_KEY))
    .unique();
  if (!row) return {};
  try {
    return sanitizeClientGuidance(JSON.parse(row.value));
  } catch {
    return {};
  }
}
