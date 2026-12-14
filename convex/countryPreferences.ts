/**
 * Country preferences (docs/edges.md "Country preferences"): per country, the
 * exit locations new keys go to (`delivery.country.exits`, lib/countryExits.ts)
 * and the edge locations whose addresses members there get first (each
 * location's `forCountries`, docs/edges.md "Locations meant for a country"),
 * read and saved in one place. The rules stay where they were: this module
 * only reads both halves for one country and writes them in one transaction.
 *
 * HTTP: GET  /api/v1/admin/edges/countries/preferences            (every country, short)
 *       GET  /api/v1/admin/edges/countries/{CC}/preferences       (one country, to edit)
 *       POST /api/v1/admin/edges/countries/{CC}/preferences       {exits?, edgeLocationIds?}
 *       POST /api/v1/admin/edges/countries/{CC}/preferences/estimate {edgeLocationIds} (read only)
 */
import { ConvexError, v } from 'convex/values';
import { internalMutation, internalQuery } from './_generated/server';
import type { DatabaseReader } from './_generated/server';
import type { Doc, Id } from './_generated/dataModel';
import { writeAuditLog } from './lib/audit';
import { upsertSettingRow } from './appSettings';
import { resolveCensoredCountries } from './lib/censoredCountries';
import { COUNTRY_EXITS_KEY, MAX_EXIT_LOCATIONS, withCountryExit } from './lib/countryExits';
import { resolveCountryExits } from './countryExits';
import { resolveLocations } from './lib/locations';
import { ELSEWHERE } from './lib/memberCountry';
import { resolveMemberCountryConfig } from './memberCountry';
import { assertAdmission } from './lib/edges/maintenance';
import { ACCOUNT_EDGE_SCAN_LIMIT } from './lib/edges/pool';
import { MAX_MEANT_FOR } from './lib/edges/meantFor';
import { frontsAllowed } from './lib/edges/providers/capabilities';
import { locationChoice, locationEdits, sortChoices } from './lib/countryPreferences';
import {
  applyLocationCountries,
  bumpOrigins,
  firstMovesByCountry,
  memberPoolsAt,
  withMeantFor,
  type PoolEdit,
} from './edgeLocations';

const COUNTRY = /^[A-Z]{2}$/;

function countryOf(raw: string): string {
  const code = raw.trim().toUpperCase();
  if (!COUNTRY.test(code) || code === ELSEWHERE)
    throw new ConvexError({ code: 'validation', message: 'Not a country code' });
  return code;
}

/** Addresses in use at a location now (active and published), capped by the account scan. */
async function inUseAt(db: DatabaseReader, id: Id<'edgeLocations'>): Promise<number> {
  const rows = await db
    .query('edges')
    .withIndex('by_location_status', (q) => q.eq('locationId', id).eq('status', 'active'))
    .take(ACCOUNT_EDGE_SCAN_LIMIT);
  return rows.filter((e) => e.publication === 'published').length;
}

async function accountsById(db: DatabaseReader) {
  const out = new Map<string, Doc<'edgeProviderAccounts'>>();
  for (const a of await db.query('edgeProviderAccounts').collect()) out.set(a._id, a);
  return out;
}

/** One country, to edit: its exits, the member catalog to pick from, every edge location. */
export const view = internalQuery({
  args: { country: v.string() },
  handler: async (ctx, a) => {
    const country = countryOf(a.country);
    const [censored, member, exits, catalog, rows, accounts] = await Promise.all([
      resolveCensoredCountries(ctx.db),
      resolveMemberCountryConfig(ctx.db),
      resolveCountryExits(ctx.db),
      resolveLocations(ctx.db),
      ctx.db.query('edgeLocations').collect(),
      accountsById(ctx.db),
    ]);
    const listed = censored.codes.includes(country);
    const choices = [];
    for (const row of rows) {
      // A DNS-only account fronts nothing: its zones are not edge locations
      // (one still meant for the country is kept, so it can be cleared).
      const account = accounts.get(row.accountId) ?? null;
      if (!frontsAllowed(account) && !row.forCountries?.codes.includes(country)) continue;
      choices.push(locationChoice(row, account, country, listed, await inUseAt(ctx.db, row._id)));
    }
    return {
      country,
      listed,
      steering: member.steer,
      exits: exits.find((e) => e.country === country)?.locations ?? [],
      exitChoices: catalog.map((l) => ({ code: l.code, label: l.label, online: l.online })),
      maxExits: MAX_EXIT_LOCATIONS,
      maxMeantFor: MAX_MEANT_FOR,
      edgeLocations: sortChoices(choices),
    };
  },
});

/**
 * Every country that is listed or has a preference: its exits (named) and the
 * edge locations meant for it. For the Countries page's summary; no member count.
 */
export const summary = internalQuery({
  args: {},
  handler: async (ctx) => {
    const [censored, member, exits, catalog, rows, accounts] = await Promise.all([
      resolveCensoredCountries(ctx.db),
      resolveMemberCountryConfig(ctx.db),
      resolveCountryExits(ctx.db),
      resolveLocations(ctx.db),
      ctx.db.query('edgeLocations').collect(),
      accountsById(ctx.db),
    ]);
    const codes = [...censored.codes];
    const add = (c: string) => {
      if (!codes.includes(c)) codes.push(c);
    };
    for (const e of exits) add(e.country);
    for (const r of rows) for (const c of r.forCountries?.codes ?? []) add(c);
    const labelOf = (code: string) => catalog.find((l) => l.code === code)?.label ?? code;
    return {
      steering: member.steer,
      countries: codes.map((country) => ({
        country,
        listed: censored.codes.includes(country),
        exits: (exits.find((e) => e.country === country)?.locations ?? []).map((code) => ({
          code,
          label: labelOf(code),
        })),
        edgeLocations: rows
          .filter((r) => r.forCountries?.codes.includes(country))
          .map((r) => ({
            locationId: r._id as string,
            accountId: r.accountId as string,
            accountName: accounts.get(r.accountId)?.name ?? r.provider,
            label: r.label,
          }))
          .sort((x, y) => x.label.localeCompare(y.label)),
      })),
    };
  },
});

/**
 * Save one country's preferences in one transaction. `exits` (codes in order;
 * [] = least loaded) replaces its row of `delivery.country.exits`;
 * `edgeLocationIds` becomes exactly the set of locations meant for it (each
 * location's other countries untouched). Either may be left out. Each
 * location edit keeps its own rules and audit row (`edge.location.countries`);
 * the nodes they reach move their epochs once and the mirrors refresh once.
 */
export const save = internalMutation({
  args: {
    country: v.string(),
    exits: v.optional(v.array(v.string())),
    edgeLocationIds: v.optional(v.array(v.string())),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    const country = countryOf(a.country);
    let exitsChanged = false;
    if (a.exits !== undefined) {
      if (a.exits.length > MAX_EXIT_LOCATIONS)
        throw new ConvexError({
          code: 'validation',
          message: `At most ${MAX_EXIT_LOCATIONS} exit locations`,
        });
      const stored = await resolveCountryExits(ctx.db);
      const next = withCountryExit(stored, country, a.exits);
      const was = stored.find((e) => e.country === country)?.locations ?? [];
      const now = next.find((e) => e.country === country)?.locations ?? [];
      if (JSON.stringify(was) !== JSON.stringify(now)) {
        await upsertSettingRow(ctx, COUNTRY_EXITS_KEY, JSON.stringify(next), a.actorAdminId);
        // The settings PATCH's audit row: the key by name, never the value.
        await writeAuditLog(ctx, {
          actorType: 'admin',
          actorId: a.actorAdminId ?? undefined,
          action: 'admin.settings.change',
          targetType: 'app_setting',
          targetId: COUNTRY_EXITS_KEY,
          payload: { key: COUNTRY_EXITS_KEY },
        });
        exitsChanged = true;
      }
    }
    let locationsChanged = 0;
    const origins = new Map<string, Doc<'relays'>>();
    if (a.edgeLocationIds !== undefined) {
      const rows = await ctx.db.query('edgeLocations').collect();
      const plan = locationEdits(rows, country, a.edgeLocationIds);
      if (!plan.ok) throw new ConvexError({ code: 'not_found', message: 'Location not found' });
      if (plan.edits.length > 0) {
        await assertAdmission(ctx.db, 'provider.write');
        const listed = (await resolveCensoredCountries(ctx.db)).codes;
        for (const { row, codes } of plan.edits) {
          const r = await applyLocationCountries(ctx, row, codes, listed, a.actorAdminId);
          if (r.changed) locationsChanged++;
          for (const o of r.origins) origins.set(o._id, o);
        }
        await bumpOrigins(ctx, [...origins.values()]);
      }
    }
    return { ok: true as const, exitsChanged, locationsChanged, nodes: origins.size };
  },
});

/**
 * What making `edgeLocationIds` the locations meant for this country would
 * move, before it is saved: per node with an address in use at a changed
 * location, how many synthetic seats steered by this country get a different
 * first address. Nothing moves while steering is off or for an unlisted
 * country (nobody is steered by it); nothing here writes.
 */
export const estimate = internalQuery({
  args: { country: v.string(), edgeLocationIds: v.array(v.string()) },
  handler: async (ctx, a) => {
    const country = countryOf(a.country);
    const steering = (await resolveMemberCountryConfig(ctx.db)).steer;
    const listed = (await resolveCensoredCountries(ctx.db)).codes.includes(country);
    const rows = await ctx.db.query('edgeLocations').collect();
    const plan = locationEdits(rows, country, a.edgeLocationIds);
    if (!plan.ok) throw new ConvexError({ code: 'not_found', message: 'Location not found' });
    const changed = plan.edits.length;
    if (!steering || !listed || changed === 0) return { steering, listed, changed, nodes: [] };
    // Every node with an address in use at a changed location, with each such
    // address's new countries; one node may have addresses at several of them.
    const byNode = new Map<string, PoolEdit & { codesOf: Map<string, string[]> }>();
    for (const { row, codes } of plan.edits)
      for (const { origin, published, here } of await memberPoolsAt(ctx, row._id)) {
        const n = byNode.get(origin._id) ?? {
          origin,
          published,
          after: published,
          codesOf: new Map<string, string[]>(),
        };
        for (const e of here) n.codesOf.set(e.edgeId, codes);
        byNode.set(origin._id, n);
      }
    const perNode: PoolEdit[] = [...byNode.values()].map(({ origin, published, codesOf }) => ({
      origin,
      published,
      after: published.map((e) => {
        const codes = codesOf.get(e.edgeId);
        return codes ? withMeantFor(e, codes) : e;
      }),
    }));
    const [moves] = await firstMovesByCountry(ctx, perNode, [country]);
    return { steering, listed, changed, nodes: moves?.nodes ?? [] };
  },
});
