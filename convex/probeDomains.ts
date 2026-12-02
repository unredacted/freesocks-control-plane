/**
 * Base domains of CDN fronts' names, probed beside the names (docs/edges.md
 * § "A front's base domain"; the pure rules are lib/edges/probes/baseDomain.ts).
 *
 * One `probeDomains` row per registrable parent of a published front's name.
 * The probe cron keeps the rows (`sync`, before it plans) and probes each
 * wanted row once a round as a `domain` target (convex/probes.ts), so fronts
 * that share a base domain share its check: the Globalping budget grows by
 * one target per base domain, never per name. The admin's edge reads, the
 * detector's evidence and the replacement selection read the rows through
 * `readProbeDomains`.
 */
import { v } from 'convex/values';
import { internalMutation } from './_generated/server';
import { internal } from './_generated/api';
import type { QueryCtx } from './_generated/server';
import type { Doc, Id } from './_generated/dataModel';
import {
  baseDomainOf,
  nameBlocksOf,
  namesByBaseDomain,
  type NameBlock,
} from './lib/edges/probes/baseDomain';
import { resolveEdgeConfig } from './lib/edgeConfig';
import { probeStaleAfterMs } from './lib/edges/scoring';
import { edgeLayerOf } from './lib/edges/providers/capabilities';

/** A row no published front has named for this long is deleted with its rollups. */
export const DOMAIN_KEEP_DAYS = 14;
const DAY = 24 * 60 * 60_000;
/** The port a base domain is checked on (a site's HTTPS port; a front's own may differ). */
export const DOMAIN_PROBE_PORT = 443;

/** The fronted name an edge is reached by, when it is a CDN front with one. */
export function frontNameOf(
  edge: Pick<Doc<'edges'>, 'addresses' | 'layer' | 'provider'>,
): string | null {
  if ((edge.layer ?? edgeLayerOf(edge.provider)) !== 'l7') return null;
  return edge.addresses.hostname ?? null;
}

/** The base domain a front's name is checked against (null: none to check). */
export function frontBaseDomainOf(
  edge: Pick<Doc<'edges'>, 'addresses' | 'layer' | 'provider'>,
): string | null {
  return baseDomainOf(frontNameOf(edge));
}

/** Every base-domain row, by domain (operator-scale: one per zone in use). */
export async function readProbeDomains(
  db: QueryCtx['db'],
): Promise<Map<string, Doc<'probeDomains'>>> {
  const rows = await db.query('probeDomains').collect();
  return new Map(rows.map((r) => [r.domain, r]));
}

/** A front's base domain and the countries its name or its whole domain is blocked in. */
export interface NameBlockView {
  baseDomain: string | null;
  nameBlocks: Array<{ country: string; block: Exclude<NameBlock, 'ok' | 'unknown'> }>;
}

/**
 * Reads the base-domain rows once and classifies any number of edges against
 * them (lib/edges/probes/baseDomain.ts `nameBlocksOf`), on the same freshness
 * window as the detector: an L4 edge, or a front that is its own registrable
 * domain, has neither.
 */
export async function nameBlockReader(
  db: QueryCtx['db'],
  now = Date.now(),
): Promise<
  (edge: Pick<Doc<'edges'>, 'addresses' | 'layer' | 'provider' | 'reachability'>) => NameBlockView
> {
  const rows = await readProbeDomains(db);
  const staleAfterMs = probeStaleAfterMs((await resolveEdgeConfig(db)).probe);
  return (edge) => {
    const baseDomain = frontBaseDomainOf(edge);
    if (!baseDomain) return { baseDomain: null, nameBlocks: [] };
    return {
      baseDomain,
      nameBlocks: nameBlocksOf(
        edge.reachability?.byCountry,
        rows.get(baseDomain)?.reachability?.byCountry,
        now,
        staleAfterMs,
      ),
    };
  };
}

/** The names of every published, active front of an enabled origin. */
async function publishedFrontNames(db: QueryCtx['db']): Promise<string[]> {
  const relays = await db
    .query('relays')
    .withIndex('by_enabled', (q) => q.eq('enabled', true))
    .collect();
  const names: string[] = [];
  for (const relay of relays)
    for (const edgeId of relay.publishedEdgeIds) {
      if (!edgeId) continue;
      const edge = await db.get(edgeId as Id<'edges'>);
      if (!edge || edge.status !== 'active') continue;
      const name = frontNameOf(edge);
      if (name) names.push(name);
    }
  return names;
}

/**
 * Bring the rows in line with the published fronts: a base domain a front has
 * gets a row (or its count), one no front has any more is no longer probed
 * (`names: 0`) and, after `DOMAIN_KEEP_DAYS`, deleted with its rollups.
 */
export const sync = internalMutation({
  args: { now: v.optional(v.number()) },
  handler: async (ctx, { now: nowArg }) => {
    const now = nowArg ?? Date.now();
    const wanted = namesByBaseDomain(await publishedFrontNames(ctx.db));
    const rows = await readProbeDomains(ctx.db);
    let added = 0;
    let removed = 0;
    for (const [domain, names] of wanted) {
      const row = rows.get(domain);
      if (!row) {
        await ctx.db.insert('probeDomains', {
          domain,
          names: names.length,
          wantedAt: now,
          updatedAt: now,
        });
        added++;
      } else if (row.names !== names.length || now - row.wantedAt > 60 * 60_000) {
        // `wantedAt` moves at most hourly: the cron runs every few minutes.
        await ctx.db.patch(row._id, { names: names.length, wantedAt: now, updatedAt: now });
      }
    }
    for (const row of rows.values()) {
      if (wanted.has(row.domain)) continue;
      if (now - row.wantedAt > DOMAIN_KEEP_DAYS * DAY) {
        const rollups = await ctx.db
          .query('probeReachability')
          .withIndex('by_target_country', (q) =>
            q.eq('targetKind', 'domain').eq('targetRef', row._id as string),
          )
          .collect();
        for (const r of rollups) await ctx.db.delete(r._id);
        await ctx.db.delete(row._id);
        removed++;
      } else if (row.names !== 0) {
        await ctx.db.patch(row._id, { names: 0, updatedAt: now });
      }
    }
    return { domains: wanted.size, added, removed };
  },
});

/**
 * The base-domain rows of one origin's published fronts (its "Probe now"). A
 * front published since the last probe tick has no row yet: it is made here
 * (the next `sync` sets its count), so the manual round checks the base
 * domain beside the name at once.
 */
export const domainTargetsOf = internalMutation({
  args: { relayId: v.id('relays') },
  handler: async (ctx, { relayId }): Promise<string[]> => {
    const relay = await ctx.db.get(relayId);
    if (!relay) return [];
    const names: string[] = [];
    for (const edgeId of relay.publishedEdgeIds) {
      if (!edgeId) continue;
      const edge = await ctx.db.get(edgeId as Id<'edges'>);
      const name = edge && edge.status === 'active' ? frontNameOf(edge) : null;
      if (name) names.push(name);
    }
    const wanted = namesByBaseDomain(names);
    if (wanted.size === 0) return [];
    const rows = await readProbeDomains(ctx.db);
    const now = Date.now();
    const out: string[] = [];
    for (const [domain, under] of wanted) {
      const row = rows.get(domain);
      if (row) {
        if (row.names === 0) await ctx.db.patch(row._id, { names: under.length, wantedAt: now });
        out.push(row._id as string);
      } else
        out.push(
          (await ctx.db.insert('probeDomains', {
            domain,
            names: under.length,
            wantedAt: now,
            updatedAt: now,
          })) as string,
        );
    }
    return out;
  },
});

/**
 * Before deploying a build without base-domain checks: its schema has no
 * `domain` probe target and no `nameBlocked` / `domainBlocked` evidence, so
 * every row carrying them must go first. Bounded pages; schedules itself
 * until nothing is left (`done: true`).
 */
export const purgeForRollback = internalMutation({
  args: {},
  handler: async (ctx) => {
    const runs = await ctx.db
      .query('probeRuns')
      .withIndex('by_target_requested', (q) => q.eq('targetKind', 'domain'))
      .take(250);
    const rollups = await ctx.db
      .query('probeReachability')
      .withIndex('by_target_country', (q) => q.eq('targetKind', 'domain'))
      .take(250);
    const domains = await ctx.db.query('probeDomains').take(100);
    for (const r of [...runs, ...rollups, ...domains]) await ctx.db.delete(r._id);
    const deleted = runs.length + rollups.length + domains.length;
    if (deleted > 0) {
      await ctx.scheduler.runAfter(0, internal.probeDomains.purgeForRollback, {});
      return { deleted, done: false };
    }
    // The detector's evidence on each origin (operator-scale).
    let stripped = 0;
    for (const relay of await ctx.db.query('relays').collect()) {
      const s = relay.suspicion;
      if (!s || !s.edgeEvidence.some((e) => e.nameBlocked || e.domainBlocked)) continue;
      await ctx.db.patch(relay._id, {
        suspicion: {
          ...s,
          edgeEvidence: s.edgeEvidence.map(({ nameBlocked: _n, domainBlocked: _d, ...e }) => e),
        },
      });
      stripped++;
    }
    return { deleted: 0, stripped, done: true };
  },
});
