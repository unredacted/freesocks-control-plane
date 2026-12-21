/// <reference types="vite/client" />
/**
 * Where a key of a bundle mode ("Automatic") issues (lib/bundleIssue.ts):
 * one group per available member mode, all on one backend server, the main
 * one first in the member's country order; and the member's country order
 * itself (countryExits.modeOrderForIssue). Also: a bundle key is never read
 * as a key with a backup mode (lib/extraModeNodes.ts).
 */
import { convexTest } from 'convex-test';
import { describe, expect, test } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { upsertSettingRow } from './appSettings';
import { CENSORED_COUNTRIES_KEY } from './lib/censoredCountries';
import { orderBundle, resolveBundleTarget } from './lib/bundleIssue';
import { extraModeTiersOf } from './lib/extraModeNodes';

const modules = import.meta.glob('./**/*.*s');

const MEMBERS = ['freedom-ws', 'freedom-reality', 'freedom-xhttp'];
const WS_A = '11111111-2222-3333-4444-0000000000a1';
const WS_B = '11111111-2222-3333-4444-0000000000b1';
const RE_A = '11111111-2222-3333-4444-0000000000a2';

describe('orderBundle', () => {
  test("the country's preferred modes first, then the bundle's order", () => {
    expect(orderBundle(MEMBERS, null)).toEqual(MEMBERS);
    expect(orderBundle(MEMBERS, ['freedom-xhttp', 'privacy-reality'])).toEqual([
      'freedom-xhttp',
      'freedom-ws',
      'freedom-reality',
    ]);
    // A preferred mode the bundle does not list is ignored.
    expect(orderBundle(['freedom-ws'], ['freedom-reality'])).toEqual(['freedom-ws']);
  });
});

/**
 * Two backend servers. WebSocket has a group on each; REALITY only on `a`;
 * XHTTP is off. `aLoad` / `bLoad` are the WebSocket groups' loads.
 */
async function world(o: { aLoad: number; bLoad: number }) {
  const t = convexTest(schema, modules);
  await t.mutation(internal.seed.seedConnectionModes, {});
  await t.mutation(internal.connectionModes.updateMode, {
    slug: 'freedom-reality',
    enabled: true,
  });
  const ids = await t.run(async (ctx) => {
    const now = Date.now();
    const server = (slug: string) =>
      ctx.db.insert('backendServers', {
        backend: 'remnawave',
        name: slug,
        slug,
        location: `loc-${slug}`,
        config: { type: 'remnawave', baseUrl: `https://${slug}.example`, apiToken: 'tok' },
        isActive: true,
        priority: 0,
        keyCount: 0,
        updatedAt: now,
      });
    const a = await server('a');
    const b = await server('b');
    for (const [modeSlug, squads] of [
      ['freedom-ws', [WS_A, WS_B]],
      ['freedom-reality', [RE_A]],
    ] as const)
      await ctx.db.insert('modePlacements', {
        modeSlug,
        backend: 'remnawave',
        config: JSON.stringify({ squadUuids: squads }),
        updatedAt: now,
      });
    for (const [serverId, placement, usersOnline] of [
      [a, WS_A, o.aLoad],
      [b, WS_B, o.bLoad],
      [a, RE_A, 0],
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
    return { a, b };
  });
  return { t, ...ids };
}

const target = (
  t: ReturnType<typeof convexTest>,
  opts: Parameters<typeof resolveBundleTarget>[3] = {},
  ready = true,
) =>
  t.run((ctx) =>
    resolveBundleTarget(ctx.db, 'remnawave', MEMBERS, { rand: () => 0, ...opts }, ready),
  );

describe('resolveBundleTarget', () => {
  test('one group per available mode, all on the main group’s backend server', async () => {
    const w = await world({ aLoad: 1, bLoad: 50 });
    expect(await target(w.t)).toEqual({
      placement: WS_A,
      serverId: w.a,
      extraPlacements: [RE_A],
      // XHTTP is off: no group for it, and no refusal either.
      modes: ['freedom-ws', 'freedom-reality'],
    });
  });

  test('a mode with no group on that server is left out, never borrowed from another', async () => {
    const w = await world({ aLoad: 50, bLoad: 1 });
    expect(await target(w.t)).toEqual({
      placement: WS_B,
      serverId: w.b,
      extraPlacements: [],
      modes: ['freedom-ws'],
    });
  });

  test("the main group follows the member's country order", async () => {
    const w = await world({ aLoad: 50, bLoad: 1 });
    // REALITY first: its only group is on `a`, so the key lives on `a`.
    expect(await target(w.t, { preferred: ['freedom-reality'] })).toEqual({
      placement: RE_A,
      serverId: w.a,
      extraPlacements: [WS_A],
      modes: ['freedom-reality', 'freedom-ws'],
    });
  });

  test("a mode left out in the member's country gets no group; never every mode", async () => {
    const w = await world({ aLoad: 1, bLoad: 50 });
    expect(await target(w.t, { leaveOut: ['freedom-reality'] })).toMatchObject({
      placement: WS_A,
      extraPlacements: [],
      modes: ['freedom-ws'],
    });
    // A list that would leave nothing is not applied.
    expect(
      await target(w.t, { leaveOut: ['freedom-ws', 'freedom-reality', 'freedom-xhttp'] }),
    ).toMatchObject({ modes: ['freedom-ws', 'freedom-reality'] });
  });

  test('at an asked location, a mode with no node there gives way to one with a node', async () => {
    const w = await world({ aLoad: 1, bLoad: 50 });
    // `a` is set up for WebSocket, but no node of it carries WebSocket yet.
    await w.t.run(async (ctx) => {
      const row = await ctx.db
        .query('remnawaveNodeStats')
        .withIndex('by_placement', (q) => q.eq('placement', WS_A))
        .unique();
      await ctx.db.patch(row!._id, { nodeCount: 0, online: false, nodeCountReadAt: Date.now() });
    });
    // WebSocket alone would fall soft to `b`; REALITY serves the key at `a`, so
    // the key lives at `a` (with no WebSocket group: that one has no node).
    expect(await target(w.t, { location: 'loc-a' })).toEqual({
      placement: RE_A,
      serverId: w.a,
      extraPlacements: [],
      modes: ['freedom-reality'],
    });
    // Exit locations pick the earliest code any mode can serve.
    expect(await target(w.t, { exitLocations: ['loc-gone', 'loc-a', 'loc-b'] })).toMatchObject({
      placement: RE_A,
      serverId: w.a,
    });
    // A location WebSocket does serve keeps the usual order.
    expect(await target(w.t, { location: 'loc-b' })).toEqual({
      placement: WS_B,
      serverId: w.b,
      extraPlacements: [],
      modes: ['freedom-ws'],
    });
  });

  test('an in-place move stays on the key’s own server', async () => {
    const w = await world({ aLoad: 50, bLoad: 1 });
    const out = await target(w.t, { onlyServerId: w.a as string });
    expect(out).toMatchObject({ placement: WS_A, serverId: w.a, extraPlacements: [RE_A] });
  });

  test('until bundle delivery is ready, the main group alone', async () => {
    const w = await world({ aLoad: 1, bLoad: 50 });
    expect(await target(w.t, {}, false)).toEqual({
      placement: WS_A,
      serverId: w.a,
      extraPlacements: [],
      modes: ['freedom-ws'],
    });
  });

  test('nothing available: no group at all', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedConnectionModes, {});
    expect(await target(t)).toEqual({
      placement: null,
      serverId: null,
      extraPlacements: [],
      modes: [],
    });
  });

  test('the issuance query routes a bundle mode through it', async () => {
    const w = await world({ aLoad: 1, bLoad: 50 });
    const out = await w.t.query(internal.connectionModes.resolveIssueTarget, {
      backend: 'remnawave',
      modeId: 'freedom-auto',
      rand: 0,
    });
    // One group per mode, never the cross-mode fallback ladder a pool-less
    // mode would fall to.
    expect(out).toMatchObject({
      placement: WS_A,
      serverId: w.a,
      extraPlacements: [RE_A],
      fallbackUnresolved: false,
    });
  });
});

describe('countryExits.modeOrderForIssue', () => {
  async function member(t: ReturnType<typeof convexTest>, sniRegion?: string) {
    return t.run(async (ctx) => {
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
      const userId = await ctx.db.insert('users', {
        tierId,
        status: 'active',
        connectionModeId: 'freedom-auto',
        updatedAt: now,
      });
      if (sniRegion !== undefined) {
        const subId = await ctx.db.insert('subscriptions', {
          userId,
          backend: 'remnawave',
          backendUserId: 'key',
          backendShortId: 'short',
          subscriptionUrl: 'https://a.example/sub/short',
          subscriptionMirrors: [],
          state: 'active',
          ...(sniRegion ? { sniRegion } : {}),
          updatedAt: now,
        });
        await ctx.db.patch(userId, { currentSubscriptionId: subId });
      }
      await upsertSettingRow(
        ctx,
        CENSORED_COUNTRIES_KEY,
        JSON.stringify(['IR'].map((code) => ({ code, checkEdges: true, checkNamesInside: false }))),
      );
      await upsertSettingRow(
        ctx,
        'delivery.country.modes',
        JSON.stringify([
          { country: 'IR', modes: ['freedom-reality', 'freedom-ws'] },
          { country: 'ZZ', modes: ['freedom-ws'] },
        ]),
      );
      return userId as Id<'users'>;
    });
  }
  const order = (t: ReturnType<typeof convexTest>, userId: Id<'users'>, choiceHint?: string) =>
    t
      .query(internal.countryExits.modeOrderForIssue, {
        userId,
        now: Date.now(),
        ...(choiceHint ? { choiceHint } : {}),
      })
      .then((x) => x.order);

  test("the member's own country choice decides the order", async () => {
    const t = convexTest(schema, modules);
    expect(await order(t, await member(t, 'IR'))).toEqual(['freedom-reality', 'freedom-ws']);
  });

  test('the opt-out answers the "Everywhere else" row', async () => {
    const t = convexTest(schema, modules);
    expect(await order(t, await member(t, 'ZZ'))).toEqual(['freedom-ws']);
  });

  test('no country, no order; the first key reads a listed sign-up hint', async () => {
    const t = convexTest(schema, modules);
    expect(await order(t, await member(t, ''))).toBeNull();
    const fresh = await member(t);
    expect(await order(t, fresh)).toBeNull();
    expect(await order(t, fresh, 'ir')).toEqual(['freedom-reality', 'freedom-ws']);
    expect(await order(t, fresh, 'DE')).toBeNull();
  });
  test("the modes Automatic leaves out in the member's country come with the order", async () => {
    const t = convexTest(schema, modules);
    const userId = await member(t, 'IR');
    await t.run((ctx) =>
      upsertSettingRow(
        ctx,
        'delivery.auto.leaveOut',
        JSON.stringify([{ country: 'IR', modes: ['freedom-xhttp'] }]),
      ),
    );
    expect(
      await t.query(internal.countryExits.modeOrderForIssue, { userId, now: Date.now() }),
    ).toEqual({ order: ['freedom-reality', 'freedom-ws'], leaveOut: ['freedom-xhttp'] });
  });
});

describe("every move of a bundle key follows the member's country", () => {
  test('given the member, the issuance query reads their order and leave-out itself', async () => {
    const w = await world({ aLoad: 1, bLoad: 50 });
    const userId = await w.t.run(async (ctx) => {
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
      const userId = await ctx.db.insert('users', {
        tierId,
        status: 'active',
        connectionModeId: 'freedom-auto',
        updatedAt: now,
      });
      const subId = await ctx.db.insert('subscriptions', {
        userId,
        backend: 'remnawave',
        backendUserId: 'u-1',
        backendShortId: 's-1',
        backendServerId: w.a,
        subscriptionUrl: 'https://a.example/sub/s-1',
        subscriptionMirrors: [],
        subToken: 'tok',
        backendPlacement: WS_A,
        state: 'active',
        sniRegion: 'IR',
        updatedAt: now,
      });
      await ctx.db.patch(userId, { currentSubscriptionId: subId });
      await upsertSettingRow(
        ctx,
        CENSORED_COUNTRIES_KEY,
        JSON.stringify([{ code: 'IR', checkEdges: true, checkNamesInside: false }]),
      );
      await upsertSettingRow(
        ctx,
        'delivery.auto.leaveOut',
        JSON.stringify([{ country: 'IR', modes: ['freedom-reality'] }]),
      );
      return userId;
    });
    const args = { backend: 'remnawave' as const, modeId: 'freedom-auto', rand: 0 };
    expect(
      (await w.t.query(internal.connectionModes.resolveIssueTarget, args)).extraPlacements,
    ).toEqual([RE_A]);
    expect(
      await w.t.query(internal.connectionModes.resolveIssueTarget, {
        ...args,
        forUserId: userId,
        now: Date.now(),
      }),
    ).toMatchObject({ placement: WS_A, extraPlacements: [] });
  });
});

describe('a bundle key is not a key with a backup mode', () => {
  test('extraModeTiersOf reads it as one group per mode, not as Hysteria + REALITY', async () => {
    const w = await world({ aLoad: 1, bLoad: 50 });
    const tiers = await w.t.run((ctx) =>
      extraModeTiersOf(ctx.db, {
        backend: 'remnawave',
        backendServerId: w.a,
        backendPlacement: WS_A,
        backendExtraPlacements: [RE_A],
      }),
    );
    expect(tiers).toBeNull();
  });
});
