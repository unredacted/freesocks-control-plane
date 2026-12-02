/**
 * Wire shapes the SNIs page reads (pure: no query client, so the page's
 * wording can import them in unit tests). The preference order is
 * `/api/v1/admin/edges/sni/preferences`, the sample render `/sni/sample`.
 * They are declared here until the shared contracts land on main, then
 * re-exported from there.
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

/** Why a name of a port's list was not handed to the sample member, in the order judged. */
export const SAMPLE_REASONS = [
  'retired',
  'cover_refuses',
  'checking',
  'blocked',
  'over_cap',
  'not_on_node',
  'blocked_elsewhere',
  'outside_slots',
] as const;
export type SampleReason = (typeof SAMPLE_REASONS)[number];

export const SniSampleEndpoint = z.object({
  role: z.enum(['primary', 'backup']),
  /** The address the member's app tries first. */
  first: z.boolean(),
  edgeId: z.string(),
  location: z.string().nullable(),
  /** Its location is meant for the country. */
  meantFor: z.boolean(),
  names: z.array(z.string()),
  /** An L7 front: its hostname is the name. */
  front: z.string().nullable(),
});
export type SniSampleEndpoint = z.infer<typeof SniSampleEndpoint>;

/** `GET sni/sample?country=&seed=` (and `list`, `mode`, `client`): one sample member's names. */
export const SniSample = z.object({
  seed: z.string(),
  country: z.string().nullable(),
  /** More ports than one sample reads: the rest are left out. */
  truncated: z.boolean().default(false),
  ports: z.array(
    z.object({
      relaySlug: z.string(),
      relayLabel: z.string().nullable(),
      listenerKey: z.string(),
      transportTag: z.string().nullable(),
      list: z.object({ slug: z.string(), label: z.string() }).nullable(),
      /** Why the port hands nothing (`render_off`: rendering is off for the client). */
      skip: z.enum(['not_usable', 'no_names', 'no_address', 'render_off']).nullable(),
      endpoints: z.array(SniSampleEndpoint),
      /** Every name handed on the port, in order. */
      handed: z.array(z.string()),
      notHanded: z.array(
        z.object({
          name: z.string(),
          reason: z.enum(SAMPLE_REASONS),
          /** The cover site's refusal (a qualification code), when that is the reason. */
          code: z.string().nullable(),
        }),
      ),
      /** Names left out of `notHanded` (most fixable first, capped per port and per answer). */
      notHandedMore: z.number().default(0),
    }),
  ),
});
export type SniSample = z.infer<typeof SniSample>;

/** `POST sni/names/find-list {sni}`: the name against every enabled list's cover site. */
export const SniFindList = z.object({
  name: z.string(),
  lists: z.array(
    z.object({
      slug: z.string(),
      label: z.string(),
      /** The list that holds the name now. */
      holds: z.boolean(),
      ok: z.boolean(),
      code: z.string().nullable(),
    }),
  ),
});
export type SniFindList = z.infer<typeof SniFindList>;

/** `POST families/{slug}/names/move {snis, to}`. */
export const SniMoved = z.object({
  count: z.number(),
  skipped: z.number(),
  to: z.string(),
  relays: z
    .object({ listeners: z.number(), retired: z.number(), skipped: z.number(), kept: z.number() })
    .nullable(),
});
export type SniMoved = z.infer<typeof SniMoved>;
