/**
 * An operator's order of server names per country (docs/edges.md "Names for
 * the member's country"). `sniPreferences` holds one row per (country, name)
 * with a dense 1-based rank; `*` is Everywhere.
 *
 * Members never read this table. Every write copies the order onto the
 * listener names (`preferredIn`, lib/edges/sni/marks.ts) through
 * `reconcileListenerMarks`, which moves the publication epoch of each origin
 * whose names change: a rank-only edit or a removal reaches the next body.
 *
 * A transport's allowlist gives preferred names its free slots first
 * (`planAllowlist`); when none is free, a rollout drains a few names that are
 * neither preferred nor proven (`displaceForRoom`), and the preferred ones
 * take their slots once the drain ends.
 */
import { ConvexError, v } from 'convex/values';
import {
  internalMutation,
  internalQuery,
  type MutationCtx,
  type QueryCtx,
} from './_generated/server';
import type { Doc, Id } from './_generated/dataModel';
import { writeAuditLog } from './lib/audit';
import { normalizeName } from './lib/edges/registration';
import { reconcileListenerMarks } from './lib/edges/sni/marks';
import { bumpEpochAndRefresh } from './lib/edges/relayGuards';
import { bestRanks, EVERYWHERE, preferenceCountry } from './lib/edges/sni/preferences';
import { resolveSniConfig } from './lib/sniConfig';
import { retireFamilyNames } from './relayListeners';
import { listenersOfTransport } from './lib/edges/networkScope';
import {
  MAX_SNI_PREFERENCES,
  type SniPreferenceState,
  type SniPreferenceView,
} from '../src/shared/contracts/sniPreferences';

const refuse = (code: string, message: string): never => {
  throw new ConvexError({ code, message });
};

/** `appState` key: operator "Works in" marks were turned into preferences (once). */
export const SEEDED_KEY = 'sni.preferences.seededFromMarks';

type Db = QueryCtx['db'];

/** One country's order, best first. */
async function orderOf(db: Db, country: string): Promise<Doc<'sniPreferences'>[]> {
  return db
    .query('sniPreferences')
    .withIndex('by_country_rank', (q) => q.eq('country', country))
    .collect();
}

/** A country an order may be kept for: Everywhere, or one on the censored-country list. */
async function checkCountry(db: Db, raw: string): Promise<string> {
  const country = preferenceCountry(raw);
  if (!country) return refuse('validation', 'A two-letter country code or * for Everywhere');
  if (country === EVERYWHERE) return country;
  const { curatedCountries } = await resolveSniConfig(db);
  if (!curatedCountries.includes(country))
    refuse('edge.sni.country_not_curated', 'That country is not on the censored-country list');
  return country;
}

/** Names an active listener of a live origin hands out now. */
async function handedOutNames(db: Db): Promise<Set<string>> {
  const out = new Set<string>();
  const origins = new Map<string, boolean>();
  for (const l of await db.query('relayListeners').collect()) {
    if (l.retired || !l.enabled || !l.deployed) continue;
    if (!origins.has(l.relayId))
      origins.set(l.relayId, (await db.get(l.relayId))?.enabled === true);
    if (!origins.get(l.relayId)) continue;
    for (const n of l.tlsNames ?? []) if (n.status === 'active') out.add(n.name);
  }
  return out;
}

/**
 * Where one preferred name stands in one country's order
 * (src/shared/contracts/sniPreferences.ts `SNI_PREFERENCE_STATES`).
 */
async function stateOf(
  db: Db,
  name: string,
  country: string,
  handedOut: ReadonlySet<string>,
): Promise<SniPreferenceState> {
  if (country !== EVERYWHERE) {
    const mark = await db
      .query('sniNameCountry')
      .withIndex('by_name_country', (q) => q.eq('name', name).eq('country', country))
      .unique();
    if (mark?.state === 'blocked') return 'blocked_there';
  }
  if (handedOut.has(name)) return 'active';
  const row = await db
    .query('sniNames')
    .withIndex('by_name', (q) => q.eq('name', name))
    .first();
  if (!row || row.status !== 'active' || row.qualification.state !== 'ok') return 'unusable';
  const family = await db.get(row.familyId);
  if (!family?.enabled) return 'unusable';
  const bound = await db
    .query('sniInboundBindings')
    .withIndex('by_family', (q) => q.eq('familyId', family._id))
    .first();
  // Usable, not handed out yet: no room on its transport, or its rollout and
  // proof are still to come.
  return bound ? 'waiting_room' : 'unusable';
}

async function viewOf(db: Db, country: string): Promise<SniPreferenceView> {
  const { preferSpread } = await resolveSniConfig(db);
  const rows = await orderOf(db, country);
  const handedOut = rows.length > 0 ? await handedOutNames(db) : new Set<string>();
  const names = [];
  for (const r of rows)
    names.push({
      name: r.name,
      rank: r.rank,
      state: await stateOf(db, r.name, country, handedOut),
    });
  return { country, spread: preferSpread, names };
}

/** `GET sni/preferences?country=XX|*`. */
export const view = internalQuery({
  args: { country: v.string() },
  handler: async (ctx, { country }): Promise<SniPreferenceView> =>
    viewOf(ctx.db, await checkCountry(ctx.db, country)),
});

/**
 * `PUT sni/preferences`: the whole order for one country, best first (an empty
 * list clears it). Only rows that really move are written; when any does, the
 * order is copied onto the listeners at once and their origins move on.
 */
export const put = internalMutation({
  args: {
    country: v.string(),
    names: v.array(v.string()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a): Promise<SniPreferenceView> => {
    const country = await checkCountry(ctx.db, a.country);
    if (a.names.length > MAX_SNI_PREFERENCES)
      refuse('validation', `At most ${MAX_SNI_PREFERENCES} names per country`);
    const wanted: string[] = [];
    for (const raw of a.names) {
      const name = normalizeName(raw);
      if (!name) return refuse('validation', 'Not a valid server name');
      if (wanted.includes(name)) refuse('validation', 'A name is listed twice');
      wanted.push(name);
    }
    // Only names FCP knows: a family's, or one a listener carries.
    const known = new Set<string>();
    for (const l of await ctx.db.query('relayListeners').collect())
      if (!l.retired) for (const n of l.tlsNames ?? []) known.add(n.name);
    for (const name of wanted) {
      if (known.has(name)) continue;
      const row = await ctx.db
        .query('sniNames')
        .withIndex('by_name', (q) => q.eq('name', name))
        .first();
      if (!row) refuse('not_found', 'A name is not on any SNI list or listener');
    }
    const now = Date.now();
    const before = await orderOf(ctx.db, country);
    const had = new Map(before.map((r) => [r.name, r]));
    let added = 0;
    let moved = 0;
    let removed = 0;
    for (const r of before)
      if (!wanted.includes(r.name)) {
        await ctx.db.delete(r._id);
        removed++;
      }
    for (const [i, name] of wanted.entries()) {
      const rank = i + 1;
      const row = had.get(name);
      if (!row) {
        await ctx.db.insert('sniPreferences', {
          country,
          name,
          rank,
          ...(a.actorAdminId ? { by: a.actorAdminId } : {}),
          updatedAt: now,
        });
        added++;
      } else if (row.rank !== rank) {
        await ctx.db.patch(row._id, {
          rank,
          ...(a.actorAdminId ? { by: a.actorAdminId } : {}),
          updatedAt: now,
        });
        moved++;
      }
    }
    if (added + moved + removed > 0) {
      const r = await reconcileListenerMarks(ctx);
      await writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: a.actorAdminId ?? undefined,
        action: 'admin.sni.preference.change',
        targetType: 'sni_preference',
        // Counts only: the names stay out of the log.
        payload: {
          country,
          count: wanted.length,
          added,
          moved,
          removed,
          listeners: r.changed,
        },
      });
    }
    return viewOf(ctx.db, country);
  },
});

// --- transports ----------------------------------------------------------------------------------

/**
 * The preference rows that can still reach a member: Everywhere's, and those
 * of a country still on the censored-country list (an order for a country
 * taken off it is kept, but no member is given it), less a country's row for
 * a name known blocked in that country (no member under that order can be
 * handed it). What a transport's allowlist ranks by.
 */
export async function effectivePreferences(db: Db): Promise<Doc<'sniPreferences'>[]> {
  // Small operator table: a few countries times at most `MAX_SNI_PREFERENCES`.
  const rows = await db.query('sniPreferences').collect();
  if (rows.length === 0) return rows;
  const curated = new Set((await resolveSniConfig(db)).curatedCountries);
  const out: Doc<'sniPreferences'>[] = [];
  for (const r of rows) {
    if (r.country !== EVERYWHERE) {
      if (!curated.has(r.country)) continue;
      const mark = await db
        .query('sniNameCountry')
        .withIndex('by_name_country', (q) => q.eq('name', r.name).eq('country', r.country))
        .unique();
      if (mark?.state === 'blocked') continue;
    }
    out.push(r);
  }
  return out;
}

/**
 * What `planAllowlist` needs about preferences for one family's transport:
 * each name's best rank in any order that can still reach a member, and which
 * retained family names are proven somewhere (those are never drained for
 * room). Nothing more is read when no name is preferred.
 */
export async function preferenceInputs(
  db: Db,
  family: readonly Doc<'sniNames'>[],
  retained: readonly string[],
): Promise<{ preferred: Map<string, number>; proven: Set<string> }> {
  const preferred = bestRanks(await effectivePreferences(db));
  const proven = new Set<string>();
  if (preferred.size === 0) return { preferred, proven };
  const mine = new Set(family.map((n) => n.name));
  for (const name of new Set(retained)) {
    if (!mine.has(name)) continue;
    const marks = await db
      .query('sniNameCountry')
      .withIndex('by_name', (q) => q.eq('name', name))
      .collect();
    if (marks.some((m) => m.state === 'proven')) proven.add(name);
  }
  return { preferred, proven };
}

/** Whether a rollout of this transport is draining the name for room. */
export function displacedOn(
  n: Pick<Doc<'sniNames'>, 'displacedOn'>,
  bindingId: Id<'sniInboundBindings'>,
): boolean {
  return (n.displacedOn ?? []).some((d) => d.bindingId === bindingId);
}

/** A family name this transport's new list leaves off is an ordinary name there again. */
export async function clearDisplaced(
  ctx: MutationCtx,
  familyId: Id<'sniFamilies'>,
  bindingId: Id<'sniInboundBindings'>,
  names: readonly string[],
): Promise<void> {
  const keep = new Set(names);
  const now = Date.now();
  for (const n of await ctx.db
    .query('sniNames')
    .withIndex('by_family_seq', (q) => q.eq('familyId', familyId))
    .collect()) {
    if (!displacedOn(n, bindingId) || keep.has(n.name)) continue;
    const rest = (n.displacedOn ?? []).filter((d) => d.bindingId !== bindingId);
    await ctx.db.patch(n._id, {
      displacedOn: rest.length > 0 ? rest : undefined,
      updatedAt: now,
    });
  }
}

/**
 * Start draining family names on ONE transport to make room for preferred
 * ones (the names come from that transport's plan). Each is marked for that
 * transport, so no receipt of its rollouts hands it out again, and leaves
 * that transport's listeners with the normal drain; a listener's last name
 * stays, and an origin that is busy is skipped. Either way the name is still
 * handed out there, so the next plan names it again and it is retried. The
 * family's other transports are untouched.
 */
export const displaceForRoom = internalMutation({
  args: {
    bindingId: v.id('sniInboundBindings'),
    names: v.array(v.string()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    const b = await ctx.db.get(a.bindingId);
    if (!b) return refuse('not_found', 'No such binding');
    const family = await ctx.db.get(b.familyId);
    const wanted = new Set(a.names);
    const now = Date.now();
    const names: string[] = [];
    for (const n of await ctx.db
      .query('sniNames')
      .withIndex('by_family_seq', (q) => q.eq('familyId', b.familyId))
      .collect()) {
      if (!wanted.has(n.name) || n.status !== 'active') continue;
      if (!displacedOn(n, b._id))
        await ctx.db.patch(n._id, {
          displacedOn: [...(n.displacedOn ?? []), { bindingId: b._id, at: now }],
          updatedAt: now,
        });
      names.push(n.name);
    }
    if (names.length === 0) return { count: 0, listeners: 0, skipped: 0 };
    const only = new Set(
      (await listenersOfTransport(ctx.db, b.backendServerId, b.inboundUuid)).map((l) => l._id),
    );
    const left = await retireFamilyNames(ctx, names, { keepLast: true, by: 'admin', only });
    await writeAuditLog(ctx, {
      ...(a.actorAdminId
        ? { actorType: 'admin' as const, actorId: a.actorAdminId }
        : { actorType: 'system' as const }),
      action: 'edge.sni.names.displaced',
      targetType: 'sni_family',
      targetId: b.familyId,
      payload: {
        slug: family?.slug ?? '',
        count: names.length,
        listeners: left.listeners,
        skipped: left.skipped,
      },
    });
    return { count: names.length, listeners: left.listeners, skipped: left.skipped };
  },
});

// --- seed ----------------------------------------------------------------------------------------

/**
 * Once per deployment (`seed:seedCutover`): each operator "Works in XX" mark
 * becomes a preferred name in XX, appended after any order already there,
 * oldest mark first. A flag in `appState` records that it ran, so a later
 * deploy never puts back a name an operator removed or reordered.
 */
export const seedFromMarks = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ seeded: boolean; added: number }> => {
    const flag = await ctx.db
      .query('appState')
      .withIndex('by_key', (q) => q.eq('key', SEEDED_KEY))
      .unique();
    if (flag) return { seeded: false, added: 0 };
    const now = Date.now();
    const { curatedCountries } = await resolveSniConfig(ctx.db);
    const marks = (await ctx.db.query('sniNameCountry').collect())
      .filter(
        (m) =>
          m.state === 'proven' && m.source === 'operator' && curatedCountries.includes(m.country),
      )
      .sort(
        (x, y) => x.updatedAt - y.updatedAt || (x.name < y.name ? -1 : x.name > y.name ? 1 : 0),
      );
    let added = 0;
    const orders = new Map<string, Doc<'sniPreferences'>[]>();
    for (const m of marks) {
      if (!orders.has(m.country)) orders.set(m.country, await orderOf(ctx.db, m.country));
      const order = orders.get(m.country)!;
      if (order.length >= MAX_SNI_PREFERENCES || order.some((r) => r.name === m.name)) continue;
      const rank = (order.at(-1)?.rank ?? 0) + 1;
      const id = await ctx.db.insert('sniPreferences', {
        country: m.country,
        name: m.name,
        rank,
        updatedAt: now,
      });
      order.push((await ctx.db.get(id))!);
      added++;
    }
    await ctx.db.insert('appState', { key: SEEDED_KEY, value: String(now), updatedAt: now });
    if (added > 0) {
      const r = await reconcileListenerMarks(ctx);
      await writeAuditLog(ctx, {
        actorType: 'system',
        action: 'admin.sni.preference.change',
        targetType: 'sni_preference',
        payload: {
          country: 'seed',
          count: added,
          added,
          moved: 0,
          removed: 0,
          listeners: r.changed,
        },
      });
    }
    return { seeded: true, added };
  },
});

// --- rollback ------------------------------------------------------------------------------------

/**
 * Before deploying a build from before the per-country order: its schema knows
 * neither `preferredIn` on a listener's names nor `displacedOn` on a family
 * name, so a row carrying one refuses the push. Strips both, moving each
 * origin that changes; members are back on the order without preferences at
 * their next refresh. The orders themselves (`sniPreferences`) are kept, and
 * the next deploy with this build copies them again (`seed:seedCutover`).
 * Run with no arguments; run it again if the push is still refused.
 */
export const clearForRollback = internalMutation({
  args: {},
  handler: async (ctx) => {
    const now = Date.now();
    const origins = new Set<Id<'relays'>>();
    let listeners = 0;
    for (const l of await ctx.db.query('relayListeners').collect()) {
      if (!(l.tlsNames ?? []).some((n) => n.preferredIn !== undefined)) continue;
      await ctx.db.patch(l._id, {
        tlsNames: (l.tlsNames ?? []).map(({ preferredIn: _r, ...rest }) => rest),
        namesRevision: (l.namesRevision ?? 0) + 1,
        updatedAt: now,
      });
      listeners++;
      if (!l.retired) origins.add(l.relayId);
    }
    for (const id of origins) {
      const relay = await ctx.db.get(id);
      if (relay) await bumpEpochAndRefresh(ctx, relay);
    }
    let names = 0;
    for (const n of await ctx.db.query('sniNames').collect()) {
      if (n.displacedOn === undefined) continue;
      await ctx.db.patch(n._id, { displacedOn: undefined, updatedAt: now });
      names++;
    }
    return { listeners, origins: origins.size, names };
  },
});
