/**
 * Wire contract for the per-country SNI preference order
 * (`/api/v1/admin/edges/sni/preferences`, convex/sniPreferences.ts,
 * docs/edges.md "Names for the member's country").
 *
 * An operator ranks names for one country (or for Everywhere, `*`). A member
 * in that country is handed the preferred names first, in bands of `spread`
 * (`edge.sni.preferSpread`), before the proven > listed > unjudged tiers. A
 * name blocked there is never handed out, preferred or not.
 */
import { z } from 'zod';

/** Everywhere: the order for a member with no country, and the fill-in per endpoint. */
export const SNI_PREFERENCE_EVERYWHERE = '*' as const;
/** Names one country's order may hold. */
export const MAX_SNI_PREFERENCES = 64;

/** A country code (`IR`) or `*` for Everywhere. */
export const SniPreferenceCountry = z
  .string()
  .regex(/^([A-Z]{2}|\*)$/, 'a two-letter country code or *');
export type SniPreferenceCountry = z.infer<typeof SniPreferenceCountry>;

/**
 * Where a preferred name stands now, in the order the page cares about:
 *  - `active`: a node hands it out, so it is offered.
 *  - `waiting_test`: on the node, in a confirmed send; a test on a node hands
 *    it to that node's members.
 *  - `to_send`: usable and bound, not on the node yet: the next send adds it.
 *  - `no_fronted_node`: on the node, but no node behind its port is fronted, so
 *    no member is handed it yet.
 *  - `waiting_room`: it does not fit: its port's list is full (it goes on once
 *    a drain frees a slot; names that are neither preferred nor proven are
 *    drained first), or it is being drained there for room.
 *  - `blocked_there`: known blocked in this country, so never offered there.
 *    (Never for `*`.)
 *  - `unusable`: not a name any port can hand out (unknown, retired, burned,
 *    suspended, not qualified against its list's cover site, or its list is
 *    off or tied to no port).
 */
export const SNI_PREFERENCE_STATES = [
  'active',
  'waiting_test',
  'to_send',
  'no_fronted_node',
  'waiting_room',
  'blocked_there',
  'unusable',
] as const;
export type SniPreferenceState = (typeof SNI_PREFERENCE_STATES)[number];

export const SniPreferenceEntry = z.object({
  name: z.string(),
  /** 1-based position in the order. */
  rank: z.number().int().min(1),
  state: z.enum(SNI_PREFERENCE_STATES),
});
export type SniPreferenceEntry = z.infer<typeof SniPreferenceEntry>;

/** GET `?country=XX|*` and the answer to a PUT. */
export const SniPreferenceView = z.object({
  country: SniPreferenceCountry,
  /** `edge.sni.preferSpread`: preferred names are shuffled within bands of this size. */
  spread: z.number().int().min(1),
  names: z.array(SniPreferenceEntry),
});
export type SniPreferenceView = z.infer<typeof SniPreferenceView>;

/**
 * PUT: the whole order for one country, best first. Replaces what was there;
 * an empty list clears it. Names are normalised (lower case, no trailing dot);
 * a repeat is an error.
 */
export const SniPreferencePut = z.object({
  country: SniPreferenceCountry,
  names: z.array(z.string().min(1).max(253)).max(MAX_SNI_PREFERENCES),
});
export type SniPreferencePut = z.infer<typeof SniPreferencePut>;
