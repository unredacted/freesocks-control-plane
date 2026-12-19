/// <reference types="vite/client" />
/**
 * The connection-mode seed (post-migration, deploy-2 shape): fresh-deploy
 * seeding, the idempotency guarantees (double-run = zero writes; admin edits
 * survive every later deploy), peer-group conversion, and the guarded one-shot
 * `cleanupLegacyModeSettings` that deletes the dead appSettings rows the
 * 2026-07-28 migration absorbed.
 */
import { convexTest } from 'convex-test';
import { describe, expect, test } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';

const modules = import.meta.glob('./**/*.*s');

async function putSetting(t: ReturnType<typeof convexTest>, key: string, value: unknown) {
  await t.run((ctx) =>
    ctx.db.insert('appSettings', { key, value: JSON.stringify(value), updatedAt: Date.now() }),
  );
}

async function seedUserWithMode(
  t: ReturnType<typeof convexTest>,
  modeId: string | undefined,
): Promise<Id<'users'>> {
  const tierId: Id<'tiers'> = await t.run(async (ctx) => {
    // (collect+find, not withIndex: t.run's ctx typing loses table indexes here)
    const existing = (await ctx.db.query('tiers').collect()).find((x) => x.slug === 'free');
    if (existing) return existing._id;
    return ctx.db.insert('tiers', {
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
    });
  });
  return t.run((ctx) =>
    ctx.db.insert('users', {
      tierId,
      status: 'active',
      connectionModeId: modeId,
      updatedAt: Date.now(),
    }),
  );
}

describe('seedConnectionModes: fresh deploy', () => {
  test('inserts the compiled defaults into empty tables', async () => {
    const t = convexTest(schema, modules);
    const out = await t.mutation(internal.seed.seedConnectionModes, {});
    expect(out).toMatchObject({ familiesInserted: 2, modesInserted: 6 });
    const fams = await t.run((ctx) => ctx.db.query('connectionModeFamilies').collect());
    const modes = await t.run((ctx) => ctx.db.query('connectionModes').collect());
    expect(fams.map((f) => f.slug).sort()).toEqual(['freedom', 'privacy']);
    expect(modes.map((m) => m.slug).sort()).toEqual([
      'freedom-auto',
      'freedom-reality',
      'freedom-ws',
      'freedom-xhttp',
      'privacy-hysteria',
      'privacy-reality',
    ]);
    expect(modes.find((m) => m.slug === 'freedom-xhttp')!.enabled).toBe(false); // ships dark
    // Fresh rows carry NO admin copy (null → the SPA's i18n).
    expect(fams.every((f) => f.label === undefined)).toBe(true);
    expect(modes.find((m) => m.slug === 'freedom-reality')!.enabled).toBe(false); // ships dark
    expect(modes.find((m) => m.slug === 'freedom-reality')!.isCensorshipRecommended).toBe(true);
  });

  test('double-run produces byte-identical state (zero new writes)', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedConnectionModes, {});
    const snapshot = await t.run(async (ctx) => ({
      fams: await ctx.db.query('connectionModeFamilies').collect(),
      modes: await ctx.db.query('connectionModes').collect(),
      pools: await ctx.db.query('modePlacements').collect(),
    }));
    const out2 = await t.mutation(internal.seed.seedConnectionModes, {});
    expect(out2).toMatchObject({ familiesInserted: 0, modesInserted: 0 });
    const snapshot2 = await t.run(async (ctx) => ({
      fams: await ctx.db.query('connectionModeFamilies').collect(),
      modes: await ctx.db.query('connectionModes').collect(),
      pools: await ctx.db.query('modePlacements').collect(),
    }));
    expect(snapshot2).toEqual(snapshot);
  });

  test('admin edits (and deliberate deletes) survive a re-deploy seed', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedConnectionModes, {});
    await t.mutation(internal.connectionModes.updateMode, {
      slug: 'freedom-ws',
      label: 'Tunnel Mode',
      enabled: false,
    });
    // The admin deletes a built-in outright (guards allow it: not default, unoccupied).
    await t.mutation(internal.connectionModes.removeMode, { slug: 'freedom-reality' });
    await t.mutation(internal.seed.seedConnectionModes, {});
    const modes = await t.run((ctx) => ctx.db.query('connectionModes').collect());
    // Not resurrected, not clobbered.
    expect(modes.map((m) => m.slug).sort()).toEqual([
      'freedom-auto',
      'freedom-ws',
      'freedom-xhttp',
      'privacy-hysteria',
      'privacy-reality',
    ]);
    // The deleted mode left the bundle with it.
    expect(modes.find((m) => m.slug === 'freedom-auto')!.bundleModeSlugs).toEqual([
      'freedom-ws',
      'freedom-xhttp',
    ]);
    expect(modes.find((m) => m.slug === 'freedom-ws')!.label).toBe('Tunnel Mode');
    expect(modes.find((m) => m.slug === 'freedom-ws')!.enabled).toBe(false);
  });

  // A deployment seeded before a built-in existed gets that ONE built-in, and
  // nothing it deleted on purpose from an earlier catalog comes back.
  test('a version bump adds only the built-in it introduced', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedConnectionModes, {});
    await t.mutation(internal.connectionModes.removeMode, { slug: 'freedom-auto' });
    await t.mutation(internal.connectionModes.removeMode, { slug: 'freedom-reality' });
    await t.mutation(internal.connectionModes.removeMode, { slug: 'freedom-xhttp' });
    // Back to what the catalog looked like at version 1.
    await t.run(async (ctx) => {
      const row = await ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.eq('key', 'connectionModes.builtInsVersion'))
        .unique();
      await ctx.db.patch(row!._id, { value: JSON.stringify(1) });
    });
    await t.mutation(internal.seed.seedConnectionModes, {});
    const modes = await t.run((ctx) => ctx.db.query('connectionModes').collect());
    // freedom-xhttp arrived with version 2, privacy-hysteria with 3 and
    // freedom-auto with 4; freedom-reality was a version 1 built-in the admin
    // removed, and stays removed.
    expect(modes.map((m) => m.slug).sort()).toEqual([
      'freedom-auto',
      'freedom-ws',
      'freedom-xhttp',
      'privacy-hysteria',
      'privacy-reality',
    ]);
    // The bundle lists only the modes this deployment still has.
    expect(modes.find((m) => m.slug === 'freedom-auto')).toMatchObject({
      enabled: false,
      bundleModeSlugs: ['freedom-ws', 'freedom-xhttp'],
    });
    const hysteria = modes.find((m) => m.slug === 'privacy-hysteria')!;
    expect(hysteria).toMatchObject({ enabled: false });
    // One transport per mode: no backup.
    expect(hysteria.fallbackModeSlug).toBeUndefined();
  });

  // Version 5: a deployment whose privacy-hysteria still has the backup it
  // shipped with loses it once, and the move of its keys is scheduled; a
  // deployment already at version 5 is never rewritten again. Both a
  // deployment that took Automatic's version 4 first and one jumping from 3
  // get there.
  test.each([3, 4])(
    'version 5 drops the backup privacy-hysteria shipped with, once (from %i)',
    async (from) => {
      const t = convexTest(schema, modules);
      await t.mutation(internal.seed.seedConnectionModes, {});
      const setVersion = (n: number) =>
        t.run(async (ctx) => {
          const row = await ctx.db
            .query('appSettings')
            .withIndex('by_key', (q) => q.eq('key', 'connectionModes.builtInsVersion'))
            .unique();
          await ctx.db.patch(row!._id, { value: JSON.stringify(n) });
        });
      const hysteria = () =>
        t.run((ctx) =>
          ctx.db
            .query('connectionModes')
            .withIndex('by_slug', (q) => q.eq('slug', 'privacy-hysteria'))
            .unique(),
        );
      const withBackup = () =>
        t.run(async (ctx) => {
          const row = await ctx.db
            .query('connectionModes')
            .withIndex('by_slug', (q) => q.eq('slug', 'privacy-hysteria'))
            .unique();
          await ctx.db.patch(row!._id, { fallbackModeSlug: 'privacy-reality' });
        });
      // As a deployment at `from` holds it.
      await withBackup();
      await setVersion(from);
      await t.mutation(internal.seed.seedConnectionModes, {});
      expect((await hysteria())!.fallbackModeSlug).toBeUndefined();
      const scheduled = await t.run((ctx) => ctx.db.system.query('_scheduled_functions').collect());
      expect(scheduled.map((f) => f.name)).toContain('connectionModes:dropBackupGroups');
      // An admin who gives it a backup again after version 5 keeps it.
      await withBackup();
      await t.mutation(internal.seed.seedConnectionModes, {});
      expect((await hysteria())!.fallbackModeSlug).toBe('privacy-reality');
    },
  );
});

describe('cleanupLegacyModeSettings', () => {
  test('deletes the absorbed namespaces, keeps the default pointer + unrelated keys; idempotent', async () => {
    const t = convexTest(schema, modules);
    await putSetting(t, 'connectionMode.privacy-reality.label', 'Max privacy');
    await putSetting(t, 'connectionMode.evade.label', 'Old Evade Label');
    await putSetting(t, 'connectionMode.freedom-reality.enabled', true);
    await putSetting(t, 'connectionModeFamily.freedom.label', 'Internet Freedom');
    await putSetting(t, 'remnawave.modePlacement.evade.squads', ['sq-legacy-ws']);
    await putSetting(t, 'remnawave.modePlacement.freedom-ws.squads', ['sq-ws']);
    // Survivors: the live default pointer + neighbors outside the namespaces.
    await putSetting(t, 'connectionMode.default', 'freedom-ws');
    await putSetting(t, 'remnawave.nodePlacement.usersOnline_weight', 1);
    await putSetting(t, 'site.bannerEnabled', false);
    // A migrated deployment: the pool already lives in the new store.
    await t.run((ctx) =>
      ctx.db.insert('modePlacements', {
        modeSlug: 'freedom-ws',
        backend: 'remnawave',
        config: JSON.stringify({ squadUuids: ['sq-ws'] }),
        updatedAt: Date.now(),
      }),
    );

    const out = await t.mutation(internal.seed.cleanupLegacyModeSettings, {});
    expect(out.deleted).toBe(6);

    const keys = await t.run(async (ctx) =>
      (await ctx.db.query('appSettings').collect()).map((r) => r.key).sort(),
    );
    expect(keys).toEqual([
      'connectionMode.default',
      'remnawave.nodePlacement.usersOnline_weight',
      'site.bannerEnabled',
    ]);

    // Idempotent: a re-run deletes nothing.
    expect((await t.mutation(internal.seed.cleanupLegacyModeSettings, {})).deleted).toBe(0);
  });

  test('refuses while any user still holds a pre-rename mode id', async () => {
    const t = convexTest(schema, modules);
    await putSetting(t, 'connectionMode.evade.label', 'Old Evade Label');
    const legacy = await seedUserWithMode(t, 'evade');
    await expect(t.mutation(internal.seed.cleanupLegacyModeSettings, {})).rejects.toThrow(
      /pre-rename mode id "evade"/,
    );
    // Nothing was deleted on the refused run.
    const rows = await t.run((ctx) => ctx.db.query('appSettings').collect());
    expect(rows).toHaveLength(1);
    // Once the user is off the legacy id, the cleanup proceeds.
    await t.run((ctx) => ctx.db.patch(legacy, { connectionModeId: 'freedom-ws' }));
    expect((await t.mutation(internal.seed.cleanupLegacyModeSettings, {})).deleted).toBe(1);
  });

  test('a current-id or unset user does not trip the guard', async () => {
    const t = convexTest(schema, modules);
    await seedUserWithMode(t, 'freedom-ws');
    await seedUserWithMode(t, undefined);
    expect((await t.mutation(internal.seed.cleanupLegacyModeSettings, {})).deleted).toBe(0);
  });

  test('refuses while a non-empty pool was never absorbed into modePlacements', async () => {
    const t = convexTest(schema, modules);
    // A pool under the LEGACY spelling whose successor mode is live (compiled
    // defaults count — this is exactly the skipped-deploy-1 disaster shape).
    await putSetting(t, 'remnawave.modePlacement.evade.squads', ['sq-only-copy']);
    await expect(t.mutation(internal.seed.cleanupLegacyModeSettings, {})).rejects.toThrow(
      /never absorbed/,
    );
    // Nothing deleted on the refused run.
    expect(await t.run((ctx) => ctx.db.query('appSettings').collect())).toHaveLength(1);
    // Once the pool exists in the new store, cleanup proceeds.
    await t.run((ctx) =>
      ctx.db.insert('modePlacements', {
        modeSlug: 'freedom-ws',
        backend: 'remnawave',
        config: JSON.stringify({ squadUuids: ['sq-only-copy'] }),
        updatedAt: Date.now(),
      }),
    );
    expect((await t.mutation(internal.seed.cleanupLegacyModeSettings, {})).deleted).toBe(1);
  });

  test('an empty pool, or one whose mode left the catalog, does not block', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedConnectionModes, {});
    // Empty pool: nothing to lose.
    await putSetting(t, 'remnawave.modePlacement.freedom-ws.squads', []);
    // Non-empty pool for a mode the admin deleted from the catalog: dead either way.
    // (Its Hysteria mode first: a mode never goes while another uses it as its backup.)
    await t.mutation(internal.connectionModes.removeMode, { slug: 'privacy-hysteria' });
    await t.mutation(internal.connectionModes.removeMode, { slug: 'privacy-reality' });
    await putSetting(t, 'remnawave.modePlacement.privacy.squads', ['sq-dead']);
    expect((await t.mutation(internal.seed.cleanupLegacyModeSettings, {})).deleted).toBe(2);
  });

  test('re-keys censorship-matrix cells still stored under a pre-rename id', async () => {
    const t = convexTest(schema, modules);
    await putSetting(t, 'status.censorship', {
      rows: [
        { countryCode: 'CN', label: 'China', cells: { evade: 'partial', privacy: 'blocked' } },
        // Canonical cell wins over the legacy copy.
        { countryCode: 'IR', cells: { evade: 'blocked', 'freedom-ws': 'available' } },
      ],
    });
    const out = await t.mutation(internal.seed.cleanupLegacyModeSettings, {});
    expect(out.matrixCellsRekeyed).toBe(3);
    const row = await t.run((ctx) =>
      ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.eq('key', 'status.censorship'))
        .unique(),
    );
    const parsed = JSON.parse(row!.value) as {
      rows: Array<{ countryCode: string; label?: string; cells: Record<string, string> }>;
    };
    const cn = parsed.rows.find((r) => r.countryCode === 'CN')!;
    expect(cn.cells).toEqual({ 'freedom-ws': 'partial', 'privacy-reality': 'blocked' });
    expect(cn.label).toBe('China');
    expect(parsed.rows.find((r) => r.countryCode === 'IR')!.cells).toEqual({
      'freedom-ws': 'available',
    });
    // Idempotent: nothing left to re-key.
    expect((await t.mutation(internal.seed.cleanupLegacyModeSettings, {})).matrixCellsRekeyed).toBe(
      0,
    );
  });

  test('a legacy spelling that IS a live catalog slug is never re-keyed', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedConnectionModes, {});
    // An admin re-created a mode literally slugged 'evade' and curated a cell.
    await t.run((ctx) =>
      ctx.db.insert('connectionModes', {
        slug: 'evade',
        familySlug: 'freedom',
        deliveryStyle: 'url',
        label: 'Evade (new)',
        enabled: true,
        isFamilyDefault: false,
        backends: ['remnawave'],
        order: 9,
        updatedAt: Date.now(),
      }),
    );
    await putSetting(t, 'status.censorship', {
      rows: [{ countryCode: 'RU', cells: { evade: 'available' } }],
    });
    const out = await t.mutation(internal.seed.cleanupLegacyModeSettings, {});
    expect(out.matrixCellsRekeyed).toBe(0);
    const row = await t.run((ctx) =>
      ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.eq('key', 'status.censorship'))
        .unique(),
    );
    const parsed = JSON.parse(row!.value) as { rows: Array<{ cells: Record<string, string> }> };
    expect(parsed.rows[0]!.cells).toEqual({ evade: 'available' });
  });
});

describe('seedPeerGroups', () => {
  test('groups legacy pairwise links symmetrically; idempotent; never touches an existing group', async () => {
    const t = convexTest(schema, modules);
    const mk = (slug: string, backend: 'remnawave' | 'outline') =>
      t.run((ctx) =>
        ctx.db.insert('tiers', {
          slug,
          name: slug,
          backend,
          monthlyTrafficGb: 0,
          deviceLimit: 0,
          hwidLimit: 0,
          hwidEnabled: false,
          trafficStrategy: 'NO_RESET',
          isDefaultFree: false,
          isActive: true,
          priority: 10,
          expirationDaysAfterMembershipLapse: 7,
          updatedAt: Date.now(),
        }),
      );
    const a = await mk('member', 'remnawave');
    const b = await mk('member-outline', 'outline');
    const c = await mk('vip', 'remnawave');
    await t.run(async (ctx) => {
      await ctx.db.patch(a, { peerTierId: b }); // one-directional legacy link
      await ctx.db.patch(c, { peerGroup: 'vip-group' }); // pre-set group: untouched
    });

    const out = await t.mutation(internal.seed.seedPeerGroups, {});
    expect(out.grouped).toBe(2);
    await t.run(async (ctx) => {
      const ta = (await ctx.db.get(a))!;
      const tb = (await ctx.db.get(b))!;
      expect(ta.peerGroup).toBeTruthy();
      expect(ta.peerGroup).toBe(tb.peerGroup);
      expect((await ctx.db.get(c))!.peerGroup).toBe('vip-group');
    });

    // Re-run converges: nothing left to group.
    expect((await t.mutation(internal.seed.seedPeerGroups, {})).grouped).toBe(0);
  });
});

describe('seedCutover integration', () => {
  test('one call seeds the catalog; a second deploy is zero work', async () => {
    const t = convexTest(schema, modules);
    const out = await t.action(internal.seed.seedCutover, {});
    expect(out.modesInserted).toBe(6);
    expect(out.modeFamiliesInserted).toBe(2);
    // Second deploy: fully converged, zero work.
    const out2 = await t.action(internal.seed.seedCutover, {});
    expect(out2.modesInserted).toBe(0);
    expect(out2.modeFamiliesInserted).toBe(0);
  });
});
