/// <reference types="vite/client" />
/**
 * Bundle modes ("Automatic", docs/auto-mode-design.md): the rules a bundle
 * must keep (Freedom only, at least two modes, never XHTTP only, never a
 * Privacy or Hysteria mode), the admin writes that could break one, and
 * availability, which stays off until bundle delivery is ready.
 */
import { convexTest } from 'convex-test';
import { describe, expect, test } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import {
  BUNDLE_DELIVERY_READY,
  bundleProblem,
  publicProjection,
  resolveModeCatalog,
  type BundleCheckMode,
} from './lib/connectionModes';
import { bundleBackends, resolveCatalogWithAvailability } from './lib/placement';
import { upsertSettingRow } from './appSettings';

const modules = import.meta.glob('./**/*.*s');

const mode = (slug: string, over: Partial<BundleCheckMode> = {}): BundleCheckMode => ({
  slug,
  family: slug.startsWith('privacy') ? 'privacy' : 'freedom',
  deliveryStyle: slug.startsWith('privacy') ? 'rawConfig' : 'url',
  backends: ['remnawave'],
  fallbackModeSlug: null,
  bundleModeSlugs: [],
  ...over,
});

const CATALOG = [
  mode('freedom-ws'),
  mode('freedom-reality'),
  mode('freedom-xhttp'),
  mode('privacy-reality'),
  mode('privacy-hysteria', { fallbackModeSlug: 'privacy-reality' }),
];
const AUTO = mode('freedom-auto');

describe('bundleProblem', () => {
  test('two or more Freedom modes make a bundle', () => {
    expect(bundleProblem(AUTO, ['freedom-ws', 'freedom-reality'], CATALOG)).toBeNull();
    expect(
      bundleProblem(AUTO, ['freedom-ws', 'freedom-reality', 'freedom-xhttp'], CATALOG),
    ).toBeNull();
    // XHTTP with another mode is fine: it is never the ONLY way in.
    expect(bundleProblem(AUTO, ['freedom-xhttp', 'freedom-ws'], CATALOG)).toBeNull();
  });

  test.each([
    [['freedom-ws'], /at least 2/],
    [['freedom-ws', 'freedom-ws'], /listed twice/],
    [['freedom-ws', 'privacy-reality'], /not a Freedom mode/],
    [['freedom-ws', 'freedom-auto'], /cannot list itself/],
    [['freedom-ws', 'nope'], /unknown mode/],
  ])('refuses %j', (members, why) => {
    expect(bundleProblem(AUTO, members, CATALOG)).toMatch(why);
  });

  test('a Hysteria mode or a mode with a backup never bundles', () => {
    const freedomHysteria = mode('privacy-hysteria', { family: 'freedom' });
    const others = CATALOG.filter((m) => m.slug !== 'privacy-hysteria');
    expect(
      bundleProblem(AUTO, ['freedom-ws', 'privacy-hysteria'], [...others, freedomHysteria]),
    ).toMatch(/Hysteria/);
    const withBackup = mode('freedom-reality', { fallbackModeSlug: 'freedom-ws' });
    const rest = CATALOG.filter((m) => m.slug !== 'freedom-reality');
    expect(bundleProblem(AUTO, ['freedom-ws', 'freedom-reality'], [...rest, withBackup])).toMatch(
      /backup mode/,
    );
  });

  test('the bundle itself: Freedom, by URL, no backup; members cover its backends', () => {
    const members = ['freedom-ws', 'freedom-reality'];
    expect(bundleProblem(mode('privacy-auto'), members, CATALOG)).toMatch(/only a Freedom/);
    expect(
      bundleProblem(mode('freedom-auto', { deliveryStyle: 'rawConfig' }), members, CATALOG),
    ).toMatch(/subscription URL/);
    expect(
      bundleProblem(mode('freedom-auto', { fallbackModeSlug: 'freedom-ws' }), members, CATALOG),
    ).toMatch(/backup mode/);
    expect(
      bundleProblem(mode('freedom-auto', { backends: ['remnawave', 'outline'] }), members, CATALOG),
    ).toMatch(/every backend/);
    const nested = mode('freedom-inner', { bundleModeSlugs: ['freedom-ws', 'freedom-reality'] });
    expect(bundleProblem(AUTO, ['freedom-ws', 'freedom-inner'], [...CATALOG, nested])).toMatch(
      /bundle itself/,
    );
  });
});

describe('bundleBackends', () => {
  const bundle = { enabled: true, backends: ['remnawave' as const] };
  test('available where at least two member modes are', () => {
    expect(bundleBackends(bundle, [['remnawave'], ['remnawave'], []], true)).toEqual(['remnawave']);
    expect(bundleBackends(bundle, [['remnawave'], [], []], true)).toEqual([]);
  });
  test('never while disabled or while bundle delivery is not ready', () => {
    expect(
      bundleBackends({ ...bundle, enabled: false }, [['remnawave'], ['remnawave']], true),
    ).toEqual([]);
    expect(bundleBackends(bundle, [['remnawave'], ['remnawave']], false)).toEqual([]);
  });
});

async function bindPool(t: ReturnType<typeof convexTest>, slug: string, squad: string) {
  await t.run((ctx) =>
    ctx.db.insert('modePlacements', {
      modeSlug: slug,
      backend: 'remnawave',
      config: JSON.stringify({ squadUuids: [squad] }),
      updatedAt: Date.now(),
    }),
  );
}

describe('the seeded Automatic mode', () => {
  test('ships dark, bundles the Freedom modes, and is never available before delivery is ready', async () => {
    expect(BUNDLE_DELIVERY_READY).toBe(false);
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedConnectionModes, {});
    await t.mutation(internal.connectionModes.updateMode, { slug: 'freedom-auto', enabled: true });
    await t.mutation(internal.connectionModes.updateMode, {
      slug: 'freedom-reality',
      enabled: true,
    });
    await bindPool(t, 'freedom-ws', '11111111-2222-3333-4444-555555555555');
    await bindPool(t, 'freedom-reality', '11111111-2222-3333-4444-666666666666');
    const modes = await t.run(async (ctx) => (await resolveCatalogWithAvailability(ctx.db)).modes);
    const auto = modes.find((m) => m.id === 'freedom-auto')!;
    expect(auto).toMatchObject({
      enabled: true,
      family: 'freedom',
      deliveryStyle: 'url',
      bundleModeSlugs: ['freedom-ws', 'freedom-reality', 'freedom-xhttp'],
      availableBackends: [],
    });
    // Its members are available on their own; the bundle is not, yet.
    expect(modes.find((m) => m.id === 'freedom-ws')!.availableBackends).toEqual(['remnawave']);
    const pub = publicProjection(modes);
    expect(pub.find((m) => m.id === 'freedom-auto')).toMatchObject({
      available: false,
      bundle: ['freedom-ws', 'freedom-reality', 'freedom-xhttp'],
    });
    // A plain mode carries no bundle field.
    expect(pub.find((m) => m.id === 'freedom-ws')).not.toHaveProperty('bundle');
  });

  test('a disabled bundle is not shipped to members at all', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedConnectionModes, {});
    const modes = await t.run(async (ctx) => (await resolveCatalogWithAvailability(ctx.db)).modes);
    expect(publicProjection(modes).some((m) => m.id === 'freedom-auto')).toBe(false);
  });
});

describe('admin writes keep every bundle valid', () => {
  async function seeded() {
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedConnectionModes, {});
    return t;
  }
  const bundleOf = async (t: Awaited<ReturnType<typeof seeded>>, slug: string) =>
    (
      await t.run((ctx) =>
        ctx.db
          .query('connectionModes')
          .withIndex('by_slug', (q) => q.eq('slug', slug))
          .unique(),
      )
    )?.bundleModeSlugs;

  test('create a bundle; a refused one is never written', async () => {
    const t = await seeded();
    await t.mutation(internal.connectionModes.createMode, {
      slug: 'freedom-auto-2',
      label: 'Auto 2',
      family: 'freedom',
      deliveryStyle: 'url',
      backends: ['remnawave'],
      bundleModeSlugs: ['freedom-ws', ' freedom-reality '],
    });
    expect(await bundleOf(t, 'freedom-auto-2')).toEqual(['freedom-ws', 'freedom-reality']);
    await expect(
      t.mutation(internal.connectionModes.createMode, {
        slug: 'privacy-auto',
        label: 'Privacy auto',
        family: 'privacy',
        deliveryStyle: 'rawConfig',
        backends: ['remnawave'],
        bundleModeSlugs: ['privacy-reality', 'privacy-hysteria'],
      }),
    ).rejects.toThrow(/only a Freedom mode/);
    await expect(
      t.mutation(internal.connectionModes.createMode, {
        slug: 'freedom-auto-3',
        label: 'Auto 3',
        family: 'freedom',
        deliveryStyle: 'url',
        backends: ['remnawave'],
        bundleModeSlugs: ['freedom-ws', 'privacy-reality'],
      }),
    ).rejects.toThrow(/not a Freedom mode/);
    expect(await bundleOf(t, 'freedom-auto-3')).toBeUndefined();
  });

  test('a member may not leave Freedom, drop a backend, gain a backup or become a bundle', async () => {
    const t = await seeded();
    await expect(
      t.mutation(internal.connectionModes.updateMode, { slug: 'freedom-ws', family: 'privacy' }),
    ).rejects.toThrow(/freedom-auto\W* bundles this mode/);
    await expect(
      t.mutation(internal.connectionModes.updateMode, {
        slug: 'freedom-reality',
        fallbackModeSlug: 'freedom-ws',
      }),
    ).rejects.toThrow(/freedom-auto\W* bundles this mode/);
    await expect(
      t.mutation(internal.connectionModes.updateMode, {
        slug: 'freedom-ws',
        bundleModeSlugs: ['freedom-reality', 'freedom-xhttp'],
      }),
    ).rejects.toThrow(/freedom-auto\W* bundles this mode/);
    // A bundle cannot be another mode's backup either.
    await expect(
      t.mutation(internal.connectionModes.updateMode, {
        slug: 'freedom-xhttp',
        fallbackModeSlug: 'freedom-auto',
      }),
    ).rejects.toThrow();
  });

  test('editing the bundle itself is checked; clearing it makes a plain mode', async () => {
    const t = await seeded();
    await expect(
      t.mutation(internal.connectionModes.updateMode, {
        slug: 'freedom-auto',
        bundleModeSlugs: ['freedom-xhttp'],
      }),
    ).rejects.toThrow(/at least 2/);
    await expect(
      t.mutation(internal.connectionModes.updateMode, {
        slug: 'freedom-auto',
        deliveryStyle: 'rawConfig',
      }),
    ).rejects.toThrow(/subscription URL/);
    await t.mutation(internal.connectionModes.updateMode, {
      slug: 'freedom-auto',
      bundleModeSlugs: ['freedom-reality', 'freedom-ws'],
    });
    expect(await bundleOf(t, 'freedom-auto')).toEqual(['freedom-reality', 'freedom-ws']);
    await t.mutation(internal.connectionModes.updateMode, {
      slug: 'freedom-auto',
      bundleModeSlugs: null,
    });
    expect(await bundleOf(t, 'freedom-auto')).toBeUndefined();
  });

  test('deleting a member drops it from the bundle, unless the bundle would break', async () => {
    const t = await seeded();
    await t.mutation(internal.connectionModes.removeMode, { slug: 'freedom-reality' });
    expect(await bundleOf(t, 'freedom-auto')).toEqual(['freedom-ws', 'freedom-xhttp']);
    // Without freedom-xhttp only one mode would be left: refused, nothing changes.
    await expect(
      t.mutation(internal.connectionModes.removeMode, { slug: 'freedom-xhttp' }),
    ).rejects.toThrow(/at least 2/);
    expect(await bundleOf(t, 'freedom-auto')).toEqual(['freedom-ws', 'freedom-xhttp']);
  });

  test('a bundle takes no pool of its own', async () => {
    const t = await seeded();
    await expect(
      t.mutation(internal.connectionModes.setModePlacements, {
        backend: 'remnawave',
        patch: {
          modes: { 'freedom-auto': { groupUuids: ['11111111-2222-3333-4444-555555555555'] } },
        },
      }),
    ).rejects.toThrow(/no recognized/);
    const rows = await t.run((ctx) => ctx.db.query('modePlacements').collect());
    expect(rows).toEqual([]);
  });

  test('a mode used as a backup cannot become a bundle', async () => {
    const t = await seeded();
    await t.mutation(internal.connectionModes.createMode, {
      slug: 'freedom-extra',
      label: 'Extra',
      family: 'freedom',
      deliveryStyle: 'url',
      backends: ['remnawave'],
      fallbackModeSlug: 'freedom-ws',
    });
    await expect(
      t.mutation(internal.connectionModes.updateMode, {
        slug: 'freedom-ws',
        bundleModeSlugs: ['freedom-reality', 'freedom-xhttp'],
      }),
    ).rejects.toThrow(/freedom-extra\W* uses this mode as its backup/);
  });
});

describe('a bundle before delivery is ready', () => {
  async function enabledAuto() {
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedConnectionModes, {});
    await t.mutation(internal.connectionModes.updateMode, { slug: 'freedom-auto', enabled: true });
    return t;
  }

  test('a member cannot pick it, even while no mode is available (bring-up)', async () => {
    const t = await enabledAuto();
    const userId = await t.run(async (ctx) => {
      const now = Date.now();
      const tierId = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: false,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: now,
      });
      return ctx.db.insert('users', { tierId, status: 'active', updatedAt: now });
    });
    expect(
      await t.query(internal.connectionModes.validateMemberChoice, {
        userId,
        modeId: 'freedom-auto',
      }),
    ).toEqual({ ok: false, code: 'unavailable' });
    // A plain mode is still accepted during bring-up.
    expect(
      await t.query(internal.connectionModes.validateMemberChoice, {
        userId,
        modeId: 'freedom-ws',
      }),
    ).toEqual({ ok: true, modeId: 'freedom-ws' });
  });

  test('it is never the default, and cannot be made one', async () => {
    const t = await enabledAuto();
    await expect(
      t.mutation(internal.connectionModes.updateMode, { slug: 'freedom-auto', makeDefault: true }),
    ).rejects.toThrow(/cannot be the default/);
    // Even a stored pointer, and with every plain mode off, never lands on it.
    await t.mutation(internal.connectionModes.updateMode, { slug: 'freedom-ws', enabled: false });
    await t.mutation(internal.connectionModes.updateMode, {
      slug: 'privacy-reality',
      enabled: false,
    });
    await t.run((ctx) =>
      upsertSettingRow(ctx, 'connectionMode.default', JSON.stringify('freedom-auto')),
    );
    const { modes } = await t.run((ctx) => resolveModeCatalog(ctx.db));
    expect(modes.find((m) => m.isDefault)?.id).not.toBe('freedom-auto');
  });
});
