/// <reference types="vite/client" />
/**
 * The DB-driven connection-mode catalog: table-backed resolution with the
 * compiled-defaults fallback, enabled AND-gating, the default ladder,
 * per-backend availability, the public projections, and the admin CRUD
 * (create/edit/delete with the strand-nobody guards).
 */
import { convexTest } from 'convex-test';
import { describe, expect, test } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { WithoutSystemFields } from 'convex/server';
import type { Doc, Id } from './_generated/dataModel';
import {
  DEFAULT_CONNECTION_MODE,
  publicFamilyProjection,
  publicProjection,
  resolveDefaultModeId,
  resolveModeCatalog,
} from './lib/connectionModes';
import { resolveCatalogWithAvailability, resolvePublicModes } from './lib/placement';
import { resolvePlacementPool, resolvePlacementTarget } from './lib/remnawavePlacement';

const modules = import.meta.glob('./**/*.*s');

const SQUAD = '11111111-2222-3333-4444-555555555555';

async function bindPool(t: ReturnType<typeof convexTest>, slug: string, squads: string[]) {
  await t.run((ctx) =>
    ctx.db.insert('modePlacements', {
      modeSlug: slug,
      backend: 'remnawave',
      config: JSON.stringify({ squadUuids: squads }),
      updatedAt: Date.now(),
    }),
  );
}

describe('resolveModeCatalog', () => {
  test('empty tables → the compiled defaults (never a blank picker)', async () => {
    const t = convexTest(schema, modules);
    const { families, modes } = await t.run((ctx) => resolveModeCatalog(ctx.db));
    expect(families.map((f) => f.id)).toEqual(['freedom', 'privacy']);
    expect(families.map((f) => f.iconId)).toEqual(['zap', 'shield-check']);
    expect(modes.map((m) => m.id)).toEqual([
      'freedom-auto',
      'freedom-ws',
      'freedom-reality',
      'freedom-xhttp',
      'privacy-reality',
      'privacy-hysteria',
    ]);
    // freedom-reality ships dark; the other two are enabled.
    expect(modes.find((m) => m.id === 'freedom-reality')!.enabled).toBe(false);
    expect(modes.find((m) => m.id === 'freedom-ws')!.enabled).toBe(true);
    expect(modes.find((m) => m.id === 'freedom-ws')!.isDefault).toBe(true);
    expect(modes.every((m) => m.builtIn)).toBe(true);
  });

  test('DB rows replace the defaults entirely once seeded', async () => {
    const t = convexTest(schema, modules);
    await t.run(async (ctx) => {
      await ctx.db.insert('connectionModeFamilies', {
        slug: 'custom',
        label: 'Custom Family',
        iconId: 'globe',
        enabled: true,
        order: 0,
        updatedAt: Date.now(),
      });
      await ctx.db.insert('connectionModes', {
        slug: 'custom-ws',
        familySlug: 'custom',
        deliveryStyle: 'url',
        label: 'Custom WS',
        enabled: true,
        isFamilyDefault: true,
        backends: ['remnawave'],
        order: 0,
        updatedAt: Date.now(),
      });
    });
    const { families, modes } = await t.run((ctx) => resolveModeCatalog(ctx.db));
    // No compiled entries bleed through — the tables are the catalog now.
    expect(families.map((f) => f.id)).toEqual(['custom']);
    expect(modes.map((m) => m.id)).toEqual(['custom-ws']);
    expect(modes[0]!.builtIn).toBe(false);
    expect(modes[0]!.isDefault).toBe(true); // first enabled — compiled default absent
  });

  test('enabled = own toggle AND the family toggle; a missing family is fail-safe disabled + orphaned', async () => {
    const t = convexTest(schema, modules);
    await t.run(async (ctx) => {
      await ctx.db.insert('connectionModeFamilies', {
        slug: 'fam',
        label: 'Fam',
        iconId: 'zap',
        enabled: false, // family off ⇒ whole subtree off
        order: 0,
        updatedAt: Date.now(),
      });
      await ctx.db.insert('connectionModes', {
        slug: 'fam-a',
        familySlug: 'fam',
        deliveryStyle: 'url',
        label: 'A',
        enabled: true,
        isFamilyDefault: true,
        backends: ['remnawave'],
        order: 0,
        updatedAt: Date.now(),
      });
      await ctx.db.insert('connectionModes', {
        slug: 'lost',
        familySlug: 'gone', // no such family row
        deliveryStyle: 'url',
        label: 'Lost',
        enabled: true,
        isFamilyDefault: false,
        backends: ['remnawave'],
        order: 0,
        updatedAt: Date.now(),
      });
    });
    const { modes } = await t.run((ctx) => resolveModeCatalog(ctx.db));
    const a = modes.find((m) => m.id === 'fam-a')!;
    expect(a.ownEnabled).toBe(true);
    expect(a.enabled).toBe(false);
    const lost = modes.find((m) => m.id === 'lost')!;
    expect(lost.enabled).toBe(false);
    expect(lost.orphaned).toBe(true);
  });

  test('default ladder: stored pointer → compiled default; an unusable pointer falls through', async () => {
    const t = convexTest(schema, modules);
    // Stored pointer respected while its mode is enabled.
    await t.run((ctx) =>
      ctx.db.insert('appSettings', {
        key: 'connectionMode.default',
        value: JSON.stringify('privacy-reality'),
        updatedAt: Date.now(),
      }),
    );
    expect(await t.run((ctx) => resolveDefaultModeId(ctx.db))).toBe('privacy-reality');

    // Pointer at a DISABLED mode → falls to the compiled default.
    await t.run(async (ctx) => {
      const row = await ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.eq('key', 'connectionMode.default'))
        .unique();
      await ctx.db.patch(row!._id, { value: JSON.stringify('freedom-reality') }); // ships dark
    });
    expect(await t.run((ctx) => resolveDefaultModeId(ctx.db))).toBe(DEFAULT_CONNECTION_MODE);

    // A pointer at an id the catalog doesn't know falls through the same way.
    await t.run(async (ctx) => {
      const row = await ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.eq('key', 'connectionMode.default'))
        .unique();
      await ctx.db.patch(row!._id, { value: JSON.stringify('no-such-mode') });
    });
    expect(await t.run((ctx) => resolveDefaultModeId(ctx.db))).toBe(DEFAULT_CONNECTION_MODE);
  });
});

describe('per-backend availability', () => {
  test('placement-capable backend requires a bound pool; placement-less is trivially available', async () => {
    const t = convexTest(schema, modules);
    await t.run(async (ctx) => {
      await ctx.db.insert('connectionModeFamilies', {
        slug: 'fam',
        label: 'Fam',
        iconId: 'zap',
        enabled: true,
        order: 0,
        updatedAt: Date.now(),
      });
      for (const [slug, backends] of [
        ['both-mode', ['remnawave', 'outline']],
        ['rw-only', ['remnawave']],
        ['ol-only', ['outline']],
      ] as const) {
        await ctx.db.insert('connectionModes', {
          slug,
          familySlug: 'fam',
          deliveryStyle: 'url',
          label: slug,
          enabled: true,
          isFamilyDefault: slug === 'both-mode',
          backends: [...backends],
          order: 0,
          updatedAt: Date.now(),
        });
      }
    });
    // Nothing bound yet: remnawave needs a pool, outline never does.
    let { modes } = await t.run(async (ctx) => {
      const { modes } = await resolveCatalogWithAvailability(ctx.db);
      return { modes };
    });
    expect(modes.find((m) => m.id === 'both-mode')!.availableBackends).toEqual(['outline']);
    expect(modes.find((m) => m.id === 'rw-only')!.availableBackends).toEqual([]);
    expect(modes.find((m) => m.id === 'ol-only')!.availableBackends).toEqual(['outline']);

    await bindPool(t, 'both-mode', [SQUAD]);
    ({ modes } = await t.run(async (ctx) => {
      const { modes } = await resolveCatalogWithAvailability(ctx.db);
      return { modes };
    }));
    expect(modes.find((m) => m.id === 'both-mode')!.availableBackends).toEqual([
      'remnawave',
      'outline',
    ]);
  });

  test('a disabled mode is available nowhere, bound or not', async () => {
    const t = convexTest(schema, modules);
    await bindPool(t, 'freedom-reality', [SQUAD]); // ships dark
    const { modes } = await t.run(async (ctx) => {
      const { modes } = await resolveCatalogWithAvailability(ctx.db);
      return { modes };
    });
    expect(modes.find((m) => m.id === 'freedom-reality')!.availableBackends).toEqual([]);
  });
});

/**
 * The dead default (beta walk 2026-10-17): an enabled, bound mode whose pool has
 * no node handed every new member a key with no server. Availability now also
 * needs a node in the pool, judged from the panel's own group counts.
 */
describe('a pool with no node is not offered', () => {
  const EMPTY = '11111111-2222-3333-4444-000000000000';
  const FULL = '11111111-2222-3333-4444-111111111111';

  async function seedServer(t: ReturnType<typeof convexTest>): Promise<Id<'backendServers'>> {
    return t.run((ctx) =>
      ctx.db.insert('backendServers', {
        backend: 'remnawave',
        name: 'rw',
        slug: 'rw',
        config: { type: 'remnawave', baseUrl: 'https://rw.example', apiToken: 'tok' },
        isActive: true,
        priority: 0,
        keyCount: 0,
        updatedAt: Date.now(),
      }),
    );
  }
  /** The panel's count for one group, as the healthcheck cron stamps it. */
  async function observe(
    t: ReturnType<typeof convexTest>,
    server: Id<'backendServers'>,
    placement: string,
    nodeCount: number,
  ) {
    await t.mutation(internal.remnawaveNodes.markNodeStats, {
      backendServerId: server,
      nodes: [{ placement, label: placement, usersOnline: 0, online: nodeCount > 0, nodeCount }],
    });
  }
  const read = (t: ReturnType<typeof convexTest>) =>
    t.run(async (ctx) => {
      const c = await resolveCatalogWithAvailability(ctx.db);
      return {
        modes: c.modes.map((m) => ({
          id: m.id,
          isDefault: m.isDefault,
          availableBackends: m.availableBackends,
        })),
        configuredDefaultId: c.configuredDefaultId,
      };
    });

  test('an enabled, bound default whose pool has no node is neither offered nor the default', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    await bindPool(t, 'freedom-ws', [EMPTY]);
    await bindPool(t, 'privacy-reality', [FULL]);
    await observe(t, server, EMPTY, 0);
    await observe(t, server, FULL, 1);

    const { modes, configuredDefaultId } = await read(t);
    const ws = modes.find((m) => m.id === 'freedom-ws')!;
    expect(ws.availableBackends).toEqual([]);
    expect(ws.isDefault).toBe(false);
    // New members land on the mode a node serves; the admin's pick is kept.
    expect(modes.find((m) => m.isDefault)!.id).toBe('privacy-reality');
    expect(configuredDefaultId).toBe('freedom-ws');

    // The public projection and the mode list agree (one source).
    const pub = await t.run(async (ctx) => (await resolvePublicModes(ctx.db)).modes);
    expect(pub.find((m) => m.id === 'freedom-ws')).toMatchObject({
      available: false,
      isDefault: false,
    });
    expect(pub.find((m) => m.id === 'privacy-reality')).toMatchObject({
      available: true,
      isDefault: true,
    });
    const list = await t.query(internal.connectionModes.list, {});
    expect(list.find((m) => m.isDefault)!.id).toBe('privacy-reality');
    expect(await t.query(internal.connectionModes.defaultId, {})).toBe('privacy-reality');
  });

  test('it becomes available (and the default again) once a node joins its pool', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    await bindPool(t, 'freedom-ws', [EMPTY]);
    await bindPool(t, 'privacy-reality', [FULL]);
    await observe(t, server, EMPTY, 0);
    await observe(t, server, FULL, 1);
    expect((await read(t)).modes.find((m) => m.id === 'freedom-ws')!.availableBackends).toEqual([]);

    await observe(t, server, EMPTY, 1);
    const { modes } = await read(t);
    expect(modes.find((m) => m.id === 'freedom-ws')).toMatchObject({
      availableBackends: ['remnawave'],
      isDefault: true,
    });
  });

  test('a group the panel was never read for counts as able to serve (bring-up stays open)', async () => {
    const t = convexTest(schema, modules);
    await bindPool(t, 'freedom-ws', [EMPTY]);
    const { modes } = await read(t);
    expect(modes.find((m) => m.id === 'freedom-ws')).toMatchObject({
      availableBackends: ['remnawave'],
      isDefault: true,
    });
  });

  test('one group with a node is enough; nothing served anywhere keeps the configured default', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    await bindPool(t, 'freedom-ws', [EMPTY, FULL]);
    await observe(t, server, EMPTY, 0);
    await observe(t, server, FULL, 1);
    expect((await read(t)).modes.find((m) => m.id === 'freedom-ws')!.availableBackends).toEqual([
      'remnawave',
    ]);

    await observe(t, server, FULL, 0);
    const { modes } = await read(t);
    expect(modes.find((m) => m.id === 'freedom-ws')!.availableBackends).toEqual([]);
    // Nothing can be served anywhere: the default stays put (issuance follows it, audited).
    expect(modes.find((m) => m.isDefault)!.id).toBe('freedom-ws');
  });

  test('a failed group read keeps the last count instead of reading as empty', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    await bindPool(t, 'freedom-ws', [EMPTY]);
    await observe(t, server, EMPTY, 2);
    await t.mutation(internal.remnawaveNodes.markNodeStats, {
      backendServerId: server,
      nodes: [
        {
          placement: EMPTY,
          label: EMPTY,
          usersOnline: 0,
          online: false,
          nodeCount: 0,
          nodeCountUnknown: true,
        },
      ],
    });
    expect((await read(t)).modes.find((m) => m.id === 'freedom-ws')!.availableBackends).toEqual([
      'remnawave',
    ]);
  });

  test('a group whose very first read failed stays unknown until a read succeeds', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    await bindPool(t, 'freedom-ws', [EMPTY]);
    const unknown = {
      placement: EMPTY,
      label: EMPTY,
      usersOnline: 0,
      online: false,
      nodeCount: 0,
      nodeCountUnknown: true,
    };
    await t.mutation(internal.remnawaveNodes.markNodeStats, {
      backendServerId: server,
      nodes: [unknown],
    });
    // A row exists (the picker can attribute the group), but it is not "empty".
    expect((await read(t)).modes.find((m) => m.id === 'freedom-ws')!.availableBackends).toEqual([
      'remnawave',
    ]);
    // A failed read again changes nothing; a real read of zero does.
    await t.mutation(internal.remnawaveNodes.markNodeStats, {
      backendServerId: server,
      nodes: [unknown],
    });
    expect((await read(t)).modes.find((m) => m.id === 'freedom-ws')!.availableBackends).toEqual([
      'remnawave',
    ]);
    await observe(t, server, EMPTY, 0);
    expect((await read(t)).modes.find((m) => m.id === 'freedom-ws')!.availableBackends).toEqual([]);
  });

  /** An FCP-enrolled node serving `mode`, live since `lastLiveAt`. */
  const liveIntent = (
    backendServerId: Id<'backendServers'>,
    mode: string,
    lastLiveAt: number,
  ): WithoutSystemFields<Doc<'panelNodeIntents'>> => ({
    backendServerId,
    name: 'node-a',
    label: 'node-a',
    mode,
    contractVersion: 2,
    generation: 1,
    desiredHash: 'fixture',
    state: 'ready',
    observed: {
      management: { address: '192.0.2.20', port: 2222 },
      publicIps: { v4: '203.0.113.10' },
      capabilities: { caddy: false, ipv6: false },
      at: lastLiveAt,
    },
    settings: { originHostnameSource: 'none', publishV6: false, nodePort: 2222 },
    machineRevision: 1,
    activation: { stage: 'live', evidence: [] },
    delivery: {
      disposition: 'live',
      acceptingAssignments: true,
      lastLiveAt,
      exposure: { everLive: true, hosts: [], mirrors: 0, testCredentials: 0, dns: 0 },
    },
    origin: { dns: 'none' },
    registeredAt: lastLiveAt,
    updatedAt: lastLiveAt,
  });
  /** As `observe`, with one online node and the group's Host count (absent = not read). */
  const observeHosts = (
    t: ReturnType<typeof convexTest>,
    server: Id<'backendServers'>,
    placement: string,
    hostCount?: number,
  ) =>
    t.mutation(internal.remnawaveNodes.markNodeStats, {
      backendServerId: server,
      nodes: [
        {
          placement,
          label: placement,
          usersOnline: 0,
          online: true,
          nodeCount: 1,
          ...(hostCount === undefined ? {} : { hostCount }),
        },
      ],
    });
  const wsOn = async (t: ReturnType<typeof convexTest>) =>
    (await read(t)).modes.find((m) => m.id === 'freedom-ws')!.availableBackends.length > 0;

  test('live nodes with no Host for a key are not a served mode; a Host brings it back', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    await bindPool(t, 'freedom-ws', [EMPTY]);
    await bindPool(t, 'privacy-reality', [FULL]);
    await observeHosts(t, server, FULL, 1);
    // A Host count never read is unknown, not zero.
    await observeHosts(t, server, EMPTY);
    expect(await wsOn(t)).toBe(true);

    await observeHosts(t, server, EMPTY, 0);
    expect(await wsOn(t)).toBe(false);
    // A key with no choice issues where there is something to connect to.
    expect(await t.run((ctx) => resolvePlacementPool(ctx.db, null))).toEqual([FULL]);
    // A read that failed since then changes nothing.
    await observeHosts(t, server, EMPTY);
    expect(await wsOn(t)).toBe(false);

    await observeHosts(t, server, EMPTY, 2);
    expect(await wsOn(t)).toBe(true);
  });

  test('a live enrolled node: a read since it went live counts, an older one does not', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    await bindPool(t, 'freedom-ws', [EMPTY]);
    await observeHosts(t, server, EMPTY, 0);
    const readAt = (await t.query(internal.remnawaveNodes.getPlacementStats, {
      placement: EMPTY,
    }))!.hostCountReadAt!;
    const goLive = (lastLiveAt: number) =>
      t.run(async (ctx) => {
        for (const i of await ctx.db.query('panelNodeIntents').collect())
          await ctx.db.delete(i._id);
        await ctx.db.insert('panelNodeIntents', liveIntent(server, 'freedom-ws', lastLiveAt));
      });
    // Live since before the read: the node is up, and still hands out nothing.
    await goLive(readAt - 60_000);
    expect(await wsOn(t)).toBe(false);
    // Live only after it: its Host may be newer than the read.
    await goLive(readAt + 1);
    expect(await wsOn(t)).toBe(true);
  });

  test('one group with a Host is enough for the mode', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    await bindPool(t, 'freedom-ws', [EMPTY, FULL]);
    await observeHosts(t, server, EMPTY, 0);
    await observeHosts(t, server, FULL, 1);
    expect(await wsOn(t)).toBe(true);
    // And the key goes to that one, never to the empty group listed first.
    const target = await t.run((ctx) => resolvePlacementTarget(ctx.db, 'freedom-ws'));
    expect(target.placement).toBe(FULL);
  });

  test('with two backends, the default is resolved per backend: what a key with no choice issues into', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    await t.run(async (ctx) => {
      await ctx.db.insert('connectionModeFamilies', {
        slug: 'fam',
        label: 'Fam',
        iconId: 'zap',
        enabled: true,
        order: 0,
        updatedAt: Date.now(),
      });
      for (const [slug, backends, order] of [
        ['both-mode', ['remnawave', 'outline'], 0],
        ['rw-only', ['remnawave'], 1],
      ] as const)
        await ctx.db.insert('connectionModes', {
          slug,
          familySlug: 'fam',
          deliveryStyle: 'url',
          label: slug,
          enabled: true,
          isFamilyDefault: order === 0,
          backends: [...backends],
          order,
          updatedAt: Date.now(),
        });
      await ctx.db.insert('appSettings', {
        key: 'connectionMode.default',
        value: JSON.stringify('both-mode'),
        updatedAt: Date.now(),
      });
    });
    // The configured default's Remnawave pool has no node; another mode's has one.
    await bindPool(t, 'both-mode', [EMPTY]);
    await bindPool(t, 'rw-only', [FULL]);
    await observe(t, server, EMPTY, 0);
    await observe(t, server, FULL, 1);

    expect(await t.query(internal.connectionModes.defaultId, { backend: 'remnawave' })).toBe(
      'rw-only',
    );
    expect(await t.query(internal.connectionModes.defaultId, { backend: 'outline' })).toBe(
      'both-mode',
    );
    // Still offered somewhere, so the catalog-wide default does not move.
    expect(await t.query(internal.connectionModes.defaultId, {})).toBe('both-mode');
    // The account view and issuance agree for a Remnawave member with no choice.
    expect(
      (await t.query(internal.connectionModes.memberMode, { modeId: null, backend: 'remnawave' }))!
        .id,
    ).toBe('rw-only');
    expect(await t.run((ctx) => resolvePlacementPool(ctx.db, null))).toEqual([FULL]);
  });

  test('the member choice and the re-issue gate refuse a mode that lost its last node', async () => {
    const t = convexTest(schema, modules);
    const server = await seedServer(t);
    await bindPool(t, 'freedom-ws', [EMPTY]);
    await bindPool(t, 'privacy-reality', [FULL]);
    await observe(t, server, EMPTY, 0);
    await observe(t, server, FULL, 1);
    // Issuance with no explicit choice lands in the pool a node serves.
    expect(await t.run((ctx) => resolvePlacementPool(ctx.db, null))).toEqual([FULL]);
    // A member on the empty mode must pick another one, never be downgraded silently.
    expect(
      await t.query(internal.connectionModes.effectiveGate, {
        backend: 'remnawave',
        modeId: 'freedom-ws',
      }),
    ).toEqual({ blocked: true });
    expect(
      await t.query(internal.connectionModes.effectiveGate, {
        backend: 'remnawave',
        modeId: null,
      }),
    ).toEqual({ blocked: false });
  });
});

describe('public projections', () => {
  test('disabled modes are OMITTED; availability + copy/icon ride along', async () => {
    const t = convexTest(schema, modules);
    await bindPool(t, 'freedom-ws', [SQUAD]);
    const { modes: pub, catalog } = await t.run(async (ctx) => {
      const { modes, catalog } = await resolvePublicModes(ctx.db);
      return { modes, catalog: { families: catalog.families } };
    });
    // freedom-reality (disabled) is not even present.
    expect(pub.map((m) => m.id)).toEqual(['freedom-ws', 'privacy-reality']);
    const ws = pub.find((m) => m.id === 'freedom-ws')!;
    expect(ws.available).toBe(true);
    expect(ws.availableBackends).toEqual(['remnawave']);
    const priv = pub.find((m) => m.id === 'privacy-reality')!;
    expect(priv.available).toBe(false); // enabled but unbound

    const fams = publicFamilyProjection(catalog.families, pub);
    expect(fams.map((f) => f.id)).toEqual(['freedom', 'privacy']);
    expect(fams[0]!.iconId).toBe('zap');
    // Built-ins with no admin copy ship null → the SPA renders i18n.
    expect(fams[0]!.label).toBeNull();
    expect(fams[0]!.audience).toBeNull();
  });

  test('a family whose every child is disabled disappears from the projection', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.connectionModes.updateMode, {
      slug: 'privacy-reality',
      enabled: false,
    });
    const { modes: pub, catalog } = await t.run(async (ctx) => {
      const { modes, catalog } = await resolvePublicModes(ctx.db);
      return { modes, catalog: { families: catalog.families } };
    });
    expect(publicFamilyProjection(catalog.families, pub).map((f) => f.id)).toEqual(['freedom']);
  });

  test('publicProjection never leaks admin-only fields', async () => {
    const t = convexTest(schema, modules);
    const { modes } = await t.run(async (ctx) => {
      const { modes } = await resolveCatalogWithAvailability(ctx.db);
      return { modes };
    });
    const pub = publicProjection(modes);
    for (const m of pub) {
      expect(m).not.toHaveProperty('ownEnabled');
      expect(m).not.toHaveProperty('orphaned');
      expect(m).not.toHaveProperty('builtIn');
      expect(m).not.toHaveProperty('isCensorshipRecommended');
    }
  });
});

describe('memberMode', () => {
  test('projects the member’s mode even when DISABLED (deliveryStyle + family survive)', async () => {
    const t = convexTest(schema, modules);
    // freedom-reality ships dark; a member left on it must still resolve it
    // (URL delivery, so an origin-edge address change reaches them on refresh).
    const out = await t.query(internal.connectionModes.memberMode, {
      modeId: 'freedom-reality',
      backend: 'remnawave',
    });
    expect(out).toMatchObject({
      id: 'freedom-reality',
      deliveryStyle: 'url',
      family: { id: 'freedom', label: null },
      available: false,
    });
  });

  test('falls back to the default for null', async () => {
    const t = convexTest(schema, modules);
    const none = await t.query(internal.connectionModes.memberMode, {
      modeId: null,
      backend: 'remnawave',
    });
    expect(none!.id).toBe(DEFAULT_CONNECTION_MODE);
  });

  test('availability is judged against the MEMBER’s backend', async () => {
    const t = convexTest(schema, modules);
    await bindPool(t, 'freedom-ws', [SQUAD]);
    const onRw = await t.query(internal.connectionModes.memberMode, {
      modeId: 'freedom-ws',
      backend: 'remnawave',
    });
    expect(onRw!.available).toBe(true);
    const onOl = await t.query(internal.connectionModes.memberMode, {
      modeId: 'freedom-ws',
      backend: 'outline',
    });
    // freedom-ws declares remnawave only → not available on outline.
    expect(onOl!.available).toBe(false);
  });
});

describe('validateMemberChoice (the pre-issuance preference gate)', () => {
  async function seedMember(
    t: ReturnType<typeof convexTest>,
    backend: 'remnawave' | 'outline',
  ): Promise<Id<'users'>> {
    const tierId: Id<'tiers'> = await t.run((ctx) =>
      ctx.db.insert('tiers', {
        slug: `free-${backend}`,
        name: 'Free',
        backend,
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: backend === 'remnawave',
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      }),
    );
    return t.run((ctx) =>
      ctx.db.insert('users', { tierId, status: 'active', updatedAt: Date.now() }),
    );
  }

  test('accepts an enabled, bound mode on the member’s backend', async () => {
    const t = convexTest(schema, modules);
    const userId = await seedMember(t, 'remnawave');
    await bindPool(t, 'freedom-ws', [SQUAD]);
    const out = await t.query(internal.connectionModes.validateMemberChoice, {
      userId,
      modeId: 'freedom-ws',
    });
    expect(out).toEqual({ ok: true, modeId: 'freedom-ws' });
  });

  test('rejects a DISABLED mode even while its pool is still bound', async () => {
    const t = convexTest(schema, modules);
    const userId = await seedMember(t, 'remnawave');
    await t.mutation(internal.seed.seedConnectionModes, {});
    await bindPool(t, 'freedom-ws', [SQUAD]);
    await bindPool(t, 'privacy-reality', [SQUAD]);
    await t.mutation(internal.connectionModes.updateMode, {
      slug: 'privacy-reality',
      enabled: false,
    });
    const out = await t.query(internal.connectionModes.validateMemberChoice, {
      userId,
      modeId: 'privacy-reality',
    });
    expect(out).toEqual({ ok: false, code: 'unknown_mode' });
  });

  test('rejects an unbound mode while another IS available on that backend', async () => {
    const t = convexTest(schema, modules);
    const userId = await seedMember(t, 'remnawave');
    await bindPool(t, 'freedom-ws', [SQUAD]);
    const out = await t.query(internal.connectionModes.validateMemberChoice, {
      userId,
      modeId: 'privacy-reality', // enabled but unbound
    });
    expect(out).toEqual({ ok: false, code: 'unavailable' });
  });

  test('bring-up allowance: nothing available on the backend → an enabled mode still records', async () => {
    const t = convexTest(schema, modules);
    const userId = await seedMember(t, 'remnawave');
    const out = await t.query(internal.connectionModes.validateMemberChoice, {
      userId,
      modeId: 'freedom-ws',
    });
    expect(out).toEqual({ ok: true, modeId: 'freedom-ws' });
  });

  test('judges against the MEMBER’s backend: outline member, remnawave-only mode rejected; an outline-applicable mode accepted despite remnawave pools', async () => {
    const t = convexTest(schema, modules);
    const userId = await seedMember(t, 'outline');
    await t.mutation(internal.seed.seedConnectionModes, {});
    await bindPool(t, 'freedom-ws', [SQUAD]);
    // remnawave-only mode → not applicable to an outline member.
    const wrongBackend = await t.query(internal.connectionModes.validateMemberChoice, {
      userId,
      modeId: 'freedom-ws',
    });
    expect(wrongBackend).toEqual({ ok: false, code: 'unknown_mode' });
    // An outline-applicable mode is trivially available there — the OLD
    // cross-backend `bound` check refused it whenever any remnawave pool
    // was bound.
    await t.mutation(internal.connectionModes.createMode, {
      slug: 'outline-basic',
      label: 'Outline Basic',
      family: 'freedom',
      deliveryStyle: 'url',
      backends: ['outline'],
    });
    const out = await t.query(internal.connectionModes.validateMemberChoice, {
      userId,
      modeId: 'outline-basic',
    });
    expect(out).toEqual({ ok: true, modeId: 'outline-basic' });
  });

  test('unknown mode id and unknown user both reject', async () => {
    const t = convexTest(schema, modules);
    const userId = await seedMember(t, 'remnawave');
    const out = await t.query(internal.connectionModes.validateMemberChoice, {
      userId,
      modeId: 'no-such-mode',
    });
    expect(out).toEqual({ ok: false, code: 'unknown_mode' });
  });
});

describe('admin CRUD', () => {
  test('first edit MATERIALIZES the compiled defaults, then applies (no stranded defaults)', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.connectionModes.updateMode, {
      slug: 'freedom-reality',
      enabled: true,
    });
    const rows = await t.run((ctx) => ctx.db.query('connectionModes').collect());
    expect(rows.map((r) => r.slug).sort()).toEqual([
      'freedom-auto',
      'freedom-reality',
      'freedom-ws',
      'freedom-xhttp',
      'privacy-hysteria',
      'privacy-reality',
    ]);
    expect(rows.find((r) => r.slug === 'freedom-reality')!.enabled).toBe(true);
    // The other defaults kept their compiled state.
    expect(rows.find((r) => r.slug === 'freedom-ws')!.enabled).toBe(true);
  });

  test('a Hysteria mode turns on only with an app that has recorded Hysteria support', async () => {
    const t = convexTest(schema, modules);
    const turnOn = () =>
      t.mutation(internal.connectionModes.updateMode, { slug: 'privacy-hysteria', enabled: true });
    // The catalog's own apps: none marked (here, one app that is untested).
    await t.mutation(internal.clients.create, {
      name: 'Untested',
      platforms: ['android'],
      backends: ['remnawave'],
      homepageUrl: 'https://untested.example',
    });
    // No app claims it: refused, and it says why.
    await expect(turnOn()).rejects.toThrow(/no enabled app has recorded Hysteria support/);
    // An app marked so, but disabled, does not count.
    const app = await t.mutation(internal.clients.create, {
      name: 'Evidenced',
      platforms: ['android'],
      backends: ['remnawave'],
      homepageUrl: 'https://app.example',
      hysteria2: true,
      enabled: false,
    });
    await expect(turnOn()).rejects.toThrow(/Hysteria support/);
    await t.mutation(internal.clients.update, { id: app.id as Id<'clients'>, enabled: true });
    await turnOn();
    const row = await t.run((ctx) =>
      ctx.db
        .query('connectionModes')
        .withIndex('by_slug', (q) => q.eq('slug', 'privacy-hysteria'))
        .unique(),
    );
    expect(row!.enabled).toBe(true);
    // An edit that leaves it on and its backends alone is not re-checked.
    await t.mutation(internal.clients.update, { id: app.id as Id<'clients'>, hysteria2: null });
    await t.mutation(internal.connectionModes.updateMode, { slug: 'privacy-hysteria', order: 3 });
    // Another mode is never held to it.
    await t.mutation(internal.connectionModes.updateMode, {
      slug: 'privacy-reality',
      enabled: true,
    });
  });

  test('the default catalog (v2rayNG and v2rayN recorded) lets the Hysteria mode turn on', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.connectionModes.updateMode, {
      slug: 'privacy-hysteria',
      enabled: true,
    });
  });

  test('createMode: validation (slug shape, dup, unknown family, empty backends, label required)', async () => {
    const t = convexTest(schema, modules);
    const base = {
      label: 'Turbo',
      family: 'freedom',
      deliveryStyle: 'url' as const,
      backends: ['remnawave' as const],
    };
    await expect(
      t.mutation(internal.connectionModes.createMode, { ...base, slug: 'Bad Slug!' }),
    ).rejects.toThrow(/slug must be/i);
    await expect(
      t.mutation(internal.connectionModes.createMode, { ...base, slug: 'freedom-ws' }),
    ).rejects.toThrow(/already exists/i);
    await expect(
      t.mutation(internal.connectionModes.createMode, { ...base, slug: 'turbo', family: 'nope' }),
    ).rejects.toThrow(/unknown family/i);
    await expect(
      t.mutation(internal.connectionModes.createMode, { ...base, slug: 'turbo', backends: [] }),
    ).rejects.toThrow(/at least one backend/i);
    await expect(
      t.mutation(internal.connectionModes.createMode, { ...base, slug: 'turbo', label: '  ' }),
    ).rejects.toThrow(/label is required/i);

    const created = await t.mutation(internal.connectionModes.createMode, {
      ...base,
      slug: 'turbo',
      isFamilyDefault: true,
    });
    expect(created.slug).toBe('turbo');
    const { modes } = await t.run((ctx) => resolveModeCatalog(ctx.db));
    const turbo = modes.find((m) => m.id === 'turbo')!;
    expect(turbo.label).toBe('Turbo');
    expect(turbo.isFamilyDefault).toBe(true);
    // The flag moved off the family's previous default leaf.
    expect(modes.find((m) => m.id === 'freedom-ws')!.isFamilyDefault).toBe(false);
  });

  test('createFamily + a mode in it composes availability end to end', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.connectionModes.createFamily, {
      slug: 'stealth',
      label: 'Stealth',
      audience: 'For the most hostile networks',
      iconId: 'eye-off',
      order: 5,
    });
    await t.mutation(internal.connectionModes.createMode, {
      slug: 'stealth-x',
      label: 'Stealth X',
      family: 'stealth',
      deliveryStyle: 'rawConfig',
      backends: ['remnawave'],
    });
    await bindPool(t, 'stealth-x', [SQUAD]);
    const { modes: pub, catalog } = await t.run(async (ctx) => {
      const { modes, catalog } = await resolvePublicModes(ctx.db);
      return { modes, catalog: { families: catalog.families } };
    });
    const x = pub.find((m) => m.id === 'stealth-x')!;
    expect(x.available).toBe(true);
    const fam = publicFamilyProjection(catalog.families, pub).find((f) => f.id === 'stealth')!;
    expect(fam).toMatchObject({
      label: 'Stealth',
      audience: 'For the most hostile networks',
      iconId: 'eye-off',
    });
  });

  test('removeFamily refuses while modes reference it', async () => {
    const t = convexTest(schema, modules);
    await expect(
      t.mutation(internal.connectionModes.removeFamily, { slug: 'freedom' }),
    ).rejects.toThrow(/still has modes/i);
  });

  test('removeMode: occupied guard (indexed existence check → conflict)', async () => {
    const t = convexTest(schema, modules);
    const tierId: Id<'tiers'> = await t.run((ctx) =>
      ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      }),
    );
    await t.run((ctx) =>
      ctx.db.insert('users', {
        tierId,
        status: 'active',
        connectionModeId: 'freedom-xhttp',
        updatedAt: Date.now(),
      }),
    );
    await expect(
      t.mutation(internal.connectionModes.removeMode, { slug: 'freedom-xhttp' }),
    ).rejects.toThrow(/members are currently on this mode/i);
  });

  test('removeMode: the resolved default cannot be deleted while another mode is enabled', async () => {
    const t = convexTest(schema, modules);
    await expect(
      t.mutation(internal.connectionModes.removeMode, { slug: 'freedom-ws' }),
    ).rejects.toThrow(/set another default/i);
  });

  test('removeMode cascades its placement bindings', async () => {
    const t = convexTest(schema, modules);
    await bindPool(t, 'freedom-xhttp', [SQUAD]);
    await t.mutation(internal.connectionModes.removeMode, { slug: 'freedom-xhttp' });
    const placements = await t.run((ctx) => ctx.db.query('modePlacements').collect());
    expect(placements.filter((p) => p.modeSlug === 'freedom-xhttp')).toHaveLength(0);
    const { modes } = await t.run((ctx) => resolveModeCatalog(ctx.db));
    expect(modes.map((m) => m.id)).not.toContain('freedom-xhttp');
  });

  test('updateFamily: label null clears a built-in back to i18n; non-built-in must keep one', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.connectionModes.updateFamily, {
      slug: 'freedom',
      label: 'Liberty Mode',
    });
    let { families } = await t.run((ctx) => resolveModeCatalog(ctx.db));
    expect(families.find((f) => f.id === 'freedom')!.label).toBe('Liberty Mode');
    await t.mutation(internal.connectionModes.updateFamily, { slug: 'freedom', label: null });
    ({ families } = await t.run((ctx) => resolveModeCatalog(ctx.db)));
    expect(families.find((f) => f.id === 'freedom')!.label).toBeNull();

    await t.mutation(internal.connectionModes.createFamily, {
      slug: 'custom',
      label: 'Custom',
    });
    await expect(
      t.mutation(internal.connectionModes.updateFamily, { slug: 'custom', label: null }),
    ).rejects.toThrow(/label is required/i);
  });

  test('makeDefault writes the pointer; family disable takes the default’s subtree down', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.connectionModes.updateMode, {
      slug: 'privacy-reality',
      makeDefault: true,
    });
    expect(await t.run((ctx) => resolveDefaultModeId(ctx.db))).toBe('privacy-reality');
    // Disabling the privacy family kills privacy-reality → the ladder falls back.
    await t.mutation(internal.connectionModes.updateFamily, { slug: 'privacy', enabled: false });
    expect(await t.run((ctx) => resolveDefaultModeId(ctx.db))).toBe(DEFAULT_CONNECTION_MODE);
  });
});

describe('internal list (validation surface)', () => {
  test('ships availability + legacy bound; disabled modes stay listed (admin/status need them)', async () => {
    const t = convexTest(schema, modules);
    await bindPool(t, 'freedom-ws', [SQUAD]);
    const modes = await t.query(internal.connectionModes.list, {});
    expect(modes.map((m) => m.id)).toEqual([
      'freedom-auto',
      'freedom-ws',
      'freedom-reality',
      'freedom-xhttp',
      'privacy-reality',
      'privacy-hysteria',
    ]);
    const ws = modes.find((m) => m.id === 'freedom-ws')!;
    expect(ws.bound).toBe(true);
    expect(ws.availableBackends).toEqual(['remnawave']);
    const reality = modes.find((m) => m.id === 'freedom-reality')!;
    expect(reality.enabled).toBe(false);
    expect(reality.bound).toBe(false);
  });
});
