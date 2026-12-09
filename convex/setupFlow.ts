/**
 * Set up FCP (docs/servers.md "Set up FCP"): the two writes the first-run flow
 * makes that no other page makes the same way.
 *
 *   consent   "Let FCP manage this backend": turns on reading the backends
 *             (`servers.manage.observe`) and changes from here
 *             (`servers.manage.enabled`) in one audited write that names the
 *             backend the operator agreed for.
 *   finish    Done: the default mode becomes the first mode a node serves
 *             (lib/setupFlow.ts `pickServedDefault`), never one whose pool is
 *             empty or unread.
 *
 * Everything else the flow does goes through the routes the pages already use
 * (add a backend, set it up, add a node, make an SNI list).
 */
import { ConvexError, v } from 'convex/values';
import { internalMutation } from './_generated/server';
import { upsertSettingRow } from './appSettings';
import { writeAuditLog } from './lib/audit';
import { CONNECTION_MODE_DEFAULT_KEY } from './lib/connectionModes';
import { resolveCatalogWithAvailability } from './lib/placement';
import { servedNodeCounts } from './lib/remnawavePlacement';
import { resolveServerConfig, serverConfigWrites } from './lib/serverConfig';
import { pickServedDefault } from './lib/setupFlow';

export const consent = internalMutation({
  args: { backendSlug: v.string(), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { backendSlug, actorAdminId }) => {
    const server = await ctx.db
      .query('backendServers')
      .withIndex('by_slug', (q) => q.eq('slug', backendSlug))
      .unique();
    if (!server) throw new ConvexError({ code: 'not_found', message: 'Backend server not found' });
    const before = await resolveServerConfig(ctx.db);
    // Only what is off is written: a re-run changes nothing and says so.
    const { writes, changedKeys } = serverConfigWrites({
      ...(before.manage.observe ? {} : { 'manage.observe': true }),
      ...(before.manage.enabled ? {} : { 'manage.enabled': true }),
    });
    for (const w of writes) await upsertSettingRow(ctx, w.key, w.value, actorAdminId);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'servers.manage.consented',
      targetType: 'backend_server',
      targetId: server._id,
      payload: { backendSlug: server.slug, changedKeys },
    });
    return { changedKeys };
  },
});

export const finish = internalMutation({
  args: { actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { actorAdminId }) => {
    const catalog = await resolveCatalogWithAvailability(ctx.db);
    const served = await servedNodeCounts(ctx.db);
    const previous = catalog.configuredDefaultId;
    const pick = pickServedDefault(
      catalog.modes.map((m) => ({ id: m.id, available: m.availableBackends.length > 0 })),
      served,
      previous,
    );
    if (pick.mode && pick.changed) {
      await upsertSettingRow(
        ctx,
        CONNECTION_MODE_DEFAULT_KEY,
        JSON.stringify(pick.mode),
        actorAdminId,
      );
      await writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: actorAdminId ?? undefined,
        action: 'admin.connection_mode.default_picked',
        targetType: 'connection_mode',
        targetId: pick.mode,
        payload: { mode: pick.mode, previous },
      });
    }
    return {
      defaultMode: pick.mode ?? previous,
      changed: pick.changed,
      served: pick.mode !== null,
    };
  },
});
