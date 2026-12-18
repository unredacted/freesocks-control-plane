/**
 * Exit location by country (lib/countryExits.ts holds the rules; docs/edges.md
 * "Exit location by country", docs/privacy.md "Where a member connects from"):
 * the setting's read, the codes a new key narrows to, the account page's
 * one-time suggestion, the country view's line and the rollback helper.
 * Nothing here stores a country: the member's choice stays on their key.
 */
import { v } from 'convex/values';
import { internalMutation, internalQuery } from './_generated/server';
import type { DatabaseReader } from './_generated/server';
import type { Doc, Id } from './_generated/dataModel';
import { backendIdValidator } from './lib/backendIds';
import { capabilitiesOf } from './lib/backends/capabilities';
import { resolveCensoredCountries } from './lib/censoredCountries';
import { resolveModeCatalog } from './lib/connectionModes';
import {
  COUNTRY_EXITS_KEY,
  exitLocationsFor,
  parseCountryExits,
  type CountryExit,
} from './lib/countryExits';
import { locationOpenTo } from './lib/locationAccess';
import { resolveLocations } from './lib/locations';
import { liveChoice, liveGuess, type MemberFamily } from './lib/memberCountry';
import { AUTO_LEAVE_OUT_KEY, preferredModesFor } from './lib/countryModes';
import { resolveCountryModes } from './censoredCountries';
import { effectiveDefaultFor, resolveCatalogWithAvailability } from './lib/placement';
import { resolveMemberCountryConfig } from './memberCountry';
import { currentOrActiveSub } from './subscriptions';

export async function resolveCountryExits(db: DatabaseReader): Promise<CountryExit[]> {
  const row = await db
    .query('appSettings')
    .withIndex('by_key', (q) => q.eq('key', COUNTRY_EXITS_KEY))
    .unique();
  if (!row) return [];
  try {
    return parseCountryExits(JSON.parse(row.value));
  } catch {
    return [];
  }
}

/** The family of the mode a new key issues into (its own, else the effective default): fail closed. */
async function familyOfMode(
  db: DatabaseReader,
  backend: Doc<'subscriptions'>['backend'],
  modeId: string | null,
): Promise<MemberFamily> {
  const slug = modeId ?? effectiveDefaultFor(await resolveCatalogWithAvailability(db), backend);
  if (!slug) return 'none';
  const family = (await resolveModeCatalog(db)).modes.find((m) => m.id === slug)?.family;
  return family === 'freedom' ? 'freedom' : family === 'privacy' ? 'privacy' : 'none';
}

/** What the rules read for one member and the mode their new key issues into. */
async function exitsOf(
  db: DatabaseReader,
  user: Doc<'users'>,
  backend: Doc<'subscriptions'>['backend'],
  modeId: string | null,
  /**
   * The first key only (no key to read a choice from): the country the member
   * answered at sign-up, else the one their request came from. Used when it is
   * a listed country; never stored here.
   */
  choiceHint?: string | null,
): Promise<{ codes: string[]; choice: string | null; sub: Doc<'subscriptions'> | null }> {
  const sub = await currentOrActiveSub(db, user);
  if (!capabilitiesOf(backend).placement) return { codes: [], choice: null, sub };
  const exits = await resolveCountryExits(db);
  if (exits.length === 0) return { codes: [], choice: null, sub };
  const listed = (await resolveCensoredCountries(db)).codes;
  const hint = choiceHint ? choiceHint.trim().toUpperCase() : null;
  const choice = sub ? liveChoice(sub, listed) : hint && listed.includes(hint) ? hint : null;
  const codes = exitLocationsFor({
    exits,
    steer: (await resolveMemberCountryConfig(db)).steer,
    preferredLocation: user.preferredLocation ?? null,
    choice,
    family: await familyOfMode(db, backend, modeId),
  });
  return { codes, choice, sub };
}

/**
 * The location codes a NEW key of this member narrows to, in order ([] =
 * today's choice). Read from the key being replaced; the first key at sign-up
 * has none, so it reads `choiceHint` (the sign-up answer, else the request's
 * country) instead.
 */
export const forIssue = internalQuery({
  args: {
    userId: v.id('users'),
    backend: backendIdValidator,
    modeId: v.union(v.string(), v.null()),
    choiceHint: v.optional(v.string()),
  },
  handler: async (ctx, { userId, backend, modeId, choiceHint }): Promise<string[]> => {
    const user = await ctx.db.get(userId);
    if (!user) return [];
    return (await exitsOf(ctx.db, user, backend, modeId, choiceHint)).codes;
  },
});

/**
 * The member's country order of connection modes (`delivery.country.modes`,
 * lib/countryModes.ts) for a NEW key of a bundle mode: its first available
 * member mode becomes the key's main group (lib/bundleIssue.ts). With it, the
 * modes the bundle leaves out in that country (`delivery.auto.leaveOut`). The country
 * is the one delivery uses: the member's choice (the opt-out answers the
 * "Everywhere else" row), else the live guess, else, for the first key, the
 * sign-up hint when it is a listed country. Null: no row applies. Only ever
 * read for a bundle, which is a Freedom mode (a Privacy key keeps no country).
 */
export const modeOrderForIssue = internalQuery({
  args: {
    userId: v.id('users'),
    now: v.number(),
    choiceHint: v.optional(v.string()),
  },
  handler: (ctx, { userId, now, choiceHint }) =>
    countryModesForUser(ctx.db, userId, now, choiceHint),
});

/** `modeOrderForIssue` for a caller already in a query (connectionModes.resolveIssueTarget). */
export async function countryModesForUser(
  db: DatabaseReader,
  userId: Id<'users'>,
  now: number,
  choiceHint?: string,
): Promise<{ order: string[] | null; leaveOut: string[] }> {
  const none = { order: null, leaveOut: [] as string[] };
  const user = await db.get(userId);
  if (!user) return none;
  const [entries, leaveOuts] = await Promise.all([
    resolveCountryModes(db),
    resolveCountryModes(db, AUTO_LEAVE_OUT_KEY),
  ]);
  if (entries.length === 0 && leaveOuts.length === 0) return none;
  const sub = await currentOrActiveSub(db, user);
  const listed = (await resolveCensoredCountries(db)).codes;
  const hint = choiceHint ? choiceHint.trim().toUpperCase() : null;
  const country = sub
    ? (liveChoice(sub, listed) ??
      liveGuess(sub, await resolveMemberCountryConfig(db), listed, now)?.country ??
      null)
    : hint && listed.includes(hint)
      ? hint
      : null;
  return {
    order: preferredModesFor(entries, country),
    // The methods Automatic leaves out in that country (the same rows' rule).
    leaveOut: preferredModesFor(leaveOuts, country) ?? [],
  };
}

export interface MemberExit {
  /** The member's own country choice (shown back to them only). */
  country: string;
  /** The location a one-time move would land in (the first exit there is now). */
  code: string;
  label: string;
}

/**
 * The account page's one-time suggestion, or null: a member on Automatic
 * whose country choice has an exit location, while their key is known to be
 * somewhere else. The first exit location that is in the catalog and online is
 * offered.
 */
export async function memberExitOf(
  db: DatabaseReader,
  user: Doc<'users'>,
  backend: Doc<'subscriptions'>['backend'],
): Promise<MemberExit | null> {
  const { codes, choice, sub } = await exitsOf(db, user, backend, user.connectionModeId ?? null);
  if (codes.length === 0 || !choice || !sub) return null;
  // Where the key is now: its backend, else the one its mode group is attributed
  // to (an older key may carry no backend). Unknown offers nothing: a move could
  // re-issue it into the very location it is in.
  const serverId =
    sub.backendServerId ??
    (sub.backendPlacement
      ? (
          await db
            .query('remnawaveNodeStats')
            .withIndex('by_placement', (q) => q.eq('placement', sub.backendPlacement!))
            .unique()
        )?.backendServerId
      : undefined);
  const server = serverId ? await db.get(serverId) : null;
  if (!server?.location || codes.includes(server.location)) return null;
  const catalog = await resolveLocations(db);
  // Never offer a location the member's tier cannot be placed on.
  const tier = await db.get(user.tierId);
  for (const code of codes) {
    const at = catalog.find((l) => l.code === code);
    if (at?.online && (!tier || locationOpenTo(at, tier.slug)))
      return { country: choice, code, label: at.label };
  }
  return null;
}

export const memberExit = internalQuery({
  args: { userId: v.id('users') },
  handler: async (ctx, { userId }): Promise<MemberExit | null> => {
    const user = await ctx.db.get(userId);
    if (!user) return null;
    const tier = await ctx.db.get(user.tierId);
    if (!tier) return null;
    return memberExitOf(ctx.db, user, tier.backend);
  },
});

/** The country view's line: where new keys on Automatic of members who chose this country go. */
export async function countryExitLabels(
  db: DatabaseReader,
  country: string,
): Promise<Array<{ code: string; label: string }>> {
  const entry = (await resolveCountryExits(db)).find((e) => e.country === country);
  if (!entry) return [];
  const catalog = await resolveLocations(db);
  return entry.locations.map((code) => ({
    code,
    label: catalog.find((l) => l.code === code)?.label ?? code,
  }));
}

/**
 * Rollback (docs/edges.md "Exit location by country"): run before deploying a
 * build older than this one. Deletes the setting; keys already issued stay
 * where they are, and new keys on Automatic go least-loaded again.
 */
export const clearForRollback = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ cleared: boolean }> => {
    const row = await ctx.db
      .query('appSettings')
      .withIndex('by_key', (q) => q.eq('key', COUNTRY_EXITS_KEY))
      .unique();
    if (!row) return { cleared: false };
    await ctx.db.delete(row._id);
    return { cleared: true };
  },
});
