/**
 * The tunnel resolver named in the subscription templates, as stored
 * (docs/servers.md "The resolvers in app configs"): the `templates.dns.tunnel`
 * row of `appSettings`, read by everything that judges or installs a backend's
 * templates (convex/backendSetup.ts) and edited on Admin, Settings
 * (`GET` / `PATCH /api/v1/admin/template-dns`).
 *
 * Deliberately not in SETTINGS_DEFAULTS: a value here lands in every member's
 * app config, so a write is checked strictly here instead of passing through
 * the generic settings route. The pure rules are in
 * lib/backend/subscriptionTemplates/dns.ts.
 *
 * A backend whose nodes answer DNS themselves (Node DNS on) names the
 * placeholder instead (`templateDnsFor`); the setting is for every other one.
 *
 * A changed setting is a changed template. Saving one starts the template
 * re-sync at once; the five-minute sweep would also find it, since the hash a
 * backend's templates are recorded under no longer matches.
 */
import { ConvexError, v } from 'convex/values';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { internalMutation, internalQuery, type DatabaseReader } from './_generated/server';
import { upsertSettingRow } from './appSettings';
import { writeAuditLog } from './lib/audit';
import {
  TEMPLATE_DNS_DEFAULTS,
  TEMPLATE_DNS_KEYS,
  parseTemplateDns,
  sameTemplateDns,
  templateDnsFrom,
  viaNodeResolver,
  type TemplateDns,
} from './lib/backend/subscriptionTemplates/dns';
import { nodeResolverAnswers } from './nodeResolver';

/** The resolvers in force: what is stored, with the default for anything absent or unreadable. */
export async function resolveTemplateDns(db: DatabaseReader): Promise<TemplateDns> {
  const read = async (key: string): Promise<unknown> => {
    const row = await db
      .query('appSettings')
      .withIndex('by_key', (q) => q.eq('key', key))
      .unique();
    if (!row) return undefined;
    try {
      return JSON.parse(row.value);
    } catch {
      return undefined;
    }
  };
  return templateDnsFrom({ tunnel: await read(TEMPLATE_DNS_KEYS.tunnel) });
}

/**
 * One backend's template DNS: the placeholder where its nodes answer DNS
 * (Node DNS on and the block seen on its profile, convex/nodeResolver.ts),
 * the setting everywhere else.
 */
export async function templateDnsFor(
  db: DatabaseReader,
  backendServerId: Id<'backendServers'>,
): Promise<TemplateDns> {
  return (await nodeResolverAnswers(db, backendServerId))
    ? viaNodeResolver()
    : resolveTemplateDns(db);
}

/** One backend's template DNS, for a caller in an action. */
export const forBackend = internalQuery({
  args: { backendServerId: v.id('backendServers') },
  handler: (ctx, { backendServerId }): Promise<TemplateDns> =>
    templateDnsFor(ctx.db, backendServerId),
});

export interface TemplateDnsView extends TemplateDns {
  defaults: TemplateDns;
}

const view = (dns: TemplateDns): TemplateDnsView => ({
  ...dns,
  defaults: { tunnel: TEMPLATE_DNS_DEFAULTS.tunnel },
});

/** The resolvers in force, for a caller in an action. */
export const get = internalQuery({
  args: {},
  handler: (ctx): Promise<TemplateDns> => resolveTemplateDns(ctx.db),
});

/** The admin view: the resolvers in force and the defaults a reset goes back to. */
export const adminView = internalQuery({
  args: {},
  handler: async (ctx): Promise<TemplateDnsView> => view(await resolveTemplateDns(ctx.db)),
});

/**
 * Save the tunnel resolver, or with `reset` go back to the default. The input is
 * taken whole or refused (`validation`): nothing an app could not use is ever
 * stored. A save that changes something is audited and starts the re-sync.
 */
export const set = internalMutation({
  args: {
    tunnel: v.optional(v.string()),
    reset: v.optional(v.boolean()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { tunnel, reset, actorAdminId }): Promise<TemplateDnsView> => {
    const before = await resolveTemplateDns(ctx.db);
    const parsed =
      reset === true ? parseTemplateDns(TEMPLATE_DNS_DEFAULTS) : parseTemplateDns({ tunnel });
    if (!parsed.ok) throw new ConvexError({ code: 'validation', message: parsed.message });
    const next = parsed.value;
    const admin: Id<'adminUsers'> | undefined = actorAdminId;
    await upsertSettingRow(ctx, TEMPLATE_DNS_KEYS.tunnel, JSON.stringify(next.tunnel), admin);
    if (!sameTemplateDns(before, next)) {
      await writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: admin,
        action: 'admin.template_dns.change',
        targetType: 'settings',
        targetId: 'templates.dns',
        payload: { tunnel: next.tunnel, previousTunnel: before.tunnel },
      });
      await ctx.scheduler.runAfter(0, internal.backendSetup.resyncTemplates, {});
    }
    return view(next);
  },
});
