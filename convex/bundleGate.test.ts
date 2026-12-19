/// <reference types="vite/client" />
/**
 * A bundle mode ("Automatic") has no pool of its own, so no `modePlacements`
 * row and never a served slug: the re-issue gate and the "Switch server" view
 * judge it by its member modes (lib/remnawavePlacement.ts `remnawaveUsable`),
 * the same rule as its availability (lib/placement.ts `bundleBackends`).
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Doc } from './_generated/dataModel';
import { remnawaveUsable } from './lib/remnawavePlacement';

const modules = import.meta.glob('./**/*.*s');

beforeEach(() => {
  vi.stubEnv('DEV_MOCK_BACKEND', 'true');
  vi.stubEnv('ENVIRONMENT', 'development');
});
afterEach(() => {
  vi.unstubAllEnvs();
});

const WS_A = '11111111-2222-3333-4444-0000000000a1';
const WS_A2 = '11111111-2222-3333-4444-0000000000a3';
const RE_A = '11111111-2222-3333-4444-0000000000a2';

/**
 * One backend server with two WebSocket groups and a REALITY group; XHTTP is
 * off. Automatic is on. One free account on Automatic, with or without a key
 * in WS_A + RE_A.
 */
async function world(o: { key?: boolean; reality?: boolean } = {}) {
  const t = convexTest(schema, modules);
  await t.mutation(internal.seed.seedConnectionModes, {});
  for (const slug of ['freedom-reality', 'freedom-auto'])
    await t.mutation(internal.connectionModes.updateMode, { slug, enabled: true });
  const ids = await t.run(async (ctx) => {
    const now = Date.now();
    const tierId = await ctx.db.insert('tiers', {
      slug: 'free',
      name: 'free',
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
    const serverId = await ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: 'a',
      slug: 'a',
      location: 'loc-a',
      config: { type: 'remnawave', baseUrl: 'https://panel.example', apiToken: 'tok' },
      isActive: true,
      priority: 0,
      keyCount: 0,
      lastHealthOkAt: now,
      updatedAt: now,
    });
    const pools: [string, string[]][] = [['freedom-ws', [WS_A, WS_A2]]];
    if (o.reality !== false) pools.push(['freedom-reality', [RE_A]]);
    for (const [modeSlug, squads] of pools)
      await ctx.db.insert('modePlacements', {
        modeSlug,
        backend: 'remnawave',
        config: JSON.stringify({ squadUuids: squads }),
        updatedAt: now,
      });
    for (const [placement, usersOnline] of [
      [WS_A, 0],
      [WS_A2, 10],
      [RE_A, 0],
    ] as const)
      await ctx.db.insert('remnawaveNodeStats', {
        backendServerId: serverId,
        placement,
        usersOnline,
        online: true,
        nodeCount: 1,
        lastStatsAt: now,
        updatedAt: now,
      });
    const userId = await ctx.db.insert('users', {
      tierId,
      status: 'active',
      connectionModeId: 'freedom-auto',
      updatedAt: now,
    });
    if (o.key) {
      const subId = await ctx.db.insert('subscriptions', {
        userId,
        backend: 'remnawave',
        backendUserId: 'old-key-uuid',
        backendShortId: 'oldshort',
        backendServerId: serverId,
        backendPlacement: WS_A,
        backendExtraPlacements: [RE_A],
        subscriptionUrl: 'https://panel.example/sub/oldshort',
        subToken: 'tok-abc',
        subscriptionMirrors: [],
        state: 'active',
        updatedAt: now,
      });
      await ctx.db.patch(userId, { currentSubscriptionId: subId });
    }
    return { userId, serverId };
  });
  return { t, ...ids };
}

const gate = (t: ReturnType<typeof convexTest>, modeId: string | null) =>
  t.query(internal.connectionModes.effectiveGate, { backend: 'remnawave', modeId });

describe('the re-issue gate on Automatic', () => {
  test('usable while two of its modes are served', async () => {
    const w = await world();
    expect(await gate(w.t, 'freedom-auto')).toEqual({ blocked: false });
  });

  test('refused once only one of its modes is served, like its availability', async () => {
    const w = await world({ reality: false });
    expect(await gate(w.t, 'freedom-auto')).toEqual({ blocked: true });
    // The mode that is left is still fine.
    expect(await gate(w.t, 'freedom-ws')).toEqual({ blocked: false });
  });

  test('refused while Automatic itself is off', async () => {
    const w = await world();
    await w.t.mutation(internal.connectionModes.updateMode, {
      slug: 'freedom-auto',
      enabled: false,
    });
    expect(await gate(w.t, 'freedom-auto')).toEqual({ blocked: true });
  });

  test('a key on Automatic is issued: one group per served mode', async () => {
    const w = await world();
    await w.t.action(internal.account.regenerate, { userId: w.userId });
    const sub = await w.t.run(
      async (ctx) =>
        (await ctx.db.query('subscriptions').collect()).find(
          (s) => s.state === 'active',
        ) as Doc<'subscriptions'>,
    );
    // Either WebSocket group (the pick spreads keys); REALITY beside it.
    expect([WS_A, WS_A2]).toContain(sub.backendPlacement);
    expect(sub.backendExtraPlacements).toEqual([RE_A]);
  });
});

describe('"Switch server" on an Automatic key', () => {
  test('offered when another group of its main mode is on its backend server', async () => {
    const w = await world({ key: true });
    expect(await w.t.query(internal.account.switchServerAvailable, { userId: w.userId })).toBe(
      true,
    );
  });
});

describe('remnawaveUsable', () => {
  const mode = (id: string, extra: { enabled?: boolean; bundle?: string[] } = {}) => ({
    id,
    enabled: extra.enabled ?? true,
    backends: ['remnawave' as const],
    bundleModeSlugs: extra.bundle ?? [],
  });
  const modes = [
    mode('freedom-ws'),
    mode('freedom-reality'),
    mode('freedom-xhttp', { enabled: false }),
    mode('freedom-auto', { bundle: ['freedom-ws', 'freedom-reality', 'freedom-xhttp'] }),
  ];

  test('a plain mode: enabled and served', () => {
    const usable = remnawaveUsable(modes, new Set(['freedom-ws', 'freedom-xhttp']));
    expect(usable('freedom-ws')).toBe(true);
    expect(usable('freedom-reality')).toBe(false);
    // Served but off.
    expect(usable('freedom-xhttp')).toBe(false);
    expect(usable('unknown')).toBe(false);
  });

  test('a bundle: at least two members usable, and only while delivery is ready', () => {
    const served = new Set(['freedom-ws', 'freedom-reality', 'freedom-xhttp']);
    expect(remnawaveUsable(modes, served)('freedom-auto')).toBe(true);
    expect(remnawaveUsable(modes, served, false)('freedom-auto')).toBe(false);
    // XHTTP is served but off: it does not count.
    expect(remnawaveUsable(modes, new Set(['freedom-ws', 'freedom-xhttp']))('freedom-auto')).toBe(
      false,
    );
  });
});
