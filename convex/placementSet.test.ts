/// <reference types="vite/client" />
/**
 * A key in two groups (lib/placementSet.ts): a key of a mode with a backup mode
 * is placed in its own mode's group AND the backup's, so its subscription
 * carries both entries. No built-in mode has a backup (one transport per mode):
 * these tests give the Hysteria mode one, as an admin may. Every writer sends
 * the whole set:
 *
 *  - issue target resolution names the backup group on the SAME backend, and
 *    says so when it is not bound there (the key never issues without it);
 *  - an in-place switch into the mode moves both groups at once, a switch away
 *    leaves only the target's own; the row stores both halves together;
 *  - a tier push re-sends the stored set (a renewal never drops the backup);
 *  - a backup mode is validated (same family and backends, never itself, no
 *    chains, never deleted while used);
 *  - the mode is available only while a node serves it beside its backup.
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { placementGroups, placementSetOf } from './lib/placementSet';
import { groupHasOtherNode } from './lib/switchServer';

const modules = import.meta.glob('./**/*.*s');

const SQ_REALITY = '11111111-0000-4000-8000-00000000000a';
const SQ_HY = '11111111-0000-4000-8000-00000000000b';

beforeEach(() => {
  vi.stubEnv('DEV_MOCK_BACKEND', '');
  vi.stubEnv('ENVIRONMENT', 'production');
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('placementSetOf', () => {
  test('a legacy row has no extras; extras never outlive a cleared primary', () => {
    expect(placementSetOf({ backendPlacement: 'a' })).toEqual({ primary: 'a', extras: [] });
    expect(placementSetOf({ backendPlacement: 'a', backendExtraPlacements: ['b'] })).toEqual({
      primary: 'a',
      extras: ['b'],
    });
    expect(placementSetOf({ backendExtraPlacements: ['b'] })).toEqual({
      primary: null,
      extras: [],
    });
    expect(placementGroups({ primary: 'a', extras: ['b', 'a'] })).toEqual(['a', 'b']);
    expect(placementGroups({ primary: null, extras: ['b'] })).toEqual([]);
  });
});

/** A backend with REALITY and Hysteria groups bound, a member on REALITY, and a node serving both. */
async function seed(
  opts: {
    bindHysteria?: boolean;
    serving?: boolean;
    hysteriaApp?: boolean;
    /** The backup an admin gives the mode; `null`: none, as built in. */
    backup?: string | null;
  } = {},
) {
  const t = convexTest(schema, modules);
  await t.mutation(internal.seed.seedConnectionModes, {});
  const ids = await t.run(async (ctx) => {
    // The built-in ships dark and without a backup: turned on here, and given
    // the backup the tests of the two-group mechanism need.
    const hysteria = (await ctx.db
      .query('connectionModes')
      .withIndex('by_slug', (q) => q.eq('slug', 'privacy-hysteria'))
      .unique())!;
    const backup = opts.backup === undefined ? 'privacy-reality' : opts.backup;
    await ctx.db.patch(hysteria._id, {
      enabled: true,
      fallbackModeSlug: backup ?? undefined,
    });
    // An app with recorded Hysteria evidence: without one the mode is never offered.
    await ctx.db.insert('clients', {
      name: 'Evidenced',
      platforms: ['android'],
      backends: ['remnawave'],
      homepageUrl: 'https://app.example',
      hwid: false,
      hysteria2: opts.hysteriaApp ?? true,
      enabled: true,
      priority: 0,
      updatedAt: Date.now(),
    });
    const serverId = await ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: 'test',
      slug: 'test',
      config: { type: 'remnawave', baseUrl: 'https://panel.test', apiToken: 'tok' },
      isActive: true,
      priority: 0,
      keyCount: 1,
      updatedAt: Date.now(),
    });
    for (const [slug, squad] of [
      ['privacy-reality', SQ_REALITY],
      ...(opts.bindHysteria === false ? [] : [['privacy-hysteria', SQ_HY]]),
    ] as const) {
      await ctx.db.insert('modePlacements', {
        modeSlug: slug,
        backend: 'remnawave',
        config: JSON.stringify({ squadUuids: [squad] }),
        updatedAt: Date.now(),
      });
      await ctx.db.insert('remnawaveNodeStats', {
        backendServerId: serverId,
        placement: squad,
        label: 'Node A',
        usersOnline: 1,
        online: true,
        nodeCount: 1,
        lastStatsAt: Date.now(),
        updatedAt: Date.now(),
      });
    }
    // A node serving Hysteria beside its REALITY (nodeExtraModes.ts).
    await ctx.db.insert('panelNodeIntents', nodeIntent(serverId, opts.serving !== false));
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
      updatedAt: Date.now(),
    });
    const userId = await ctx.db.insert('users', {
      tierId,
      status: 'active',
      connectionModeId: 'privacy-reality',
      updatedAt: Date.now(),
    });
    const subId = await ctx.db.insert('subscriptions', {
      userId,
      backend: 'remnawave',
      backendUserId: '550e8400-e29b-41d4-a716-446655440000',
      backendShortId: 'shortA',
      backendServerId: serverId,
      subscriptionUrl: 'https://panel.test/sub/shortA',
      subToken: 'tok-abc',
      subscriptionMirrors: [],
      backendPlacement: SQ_REALITY,
      state: 'active',
      updatedAt: Date.now(),
    });
    await ctx.db.patch(userId, { currentSubscriptionId: subId });
    return { serverId, userId, subId };
  });
  return { t, ...ids };
}

function nodeIntent(serverId: Id<'backendServers'>, serving: boolean | null, name = 'node-a') {
  const now = Date.now();
  return {
    backendServerId: serverId,
    name,
    label: name,
    mode: 'privacy-reality',
    contractVersion: 2,
    generation: 1,
    desiredHash: 'h',
    state: 'ready' as const,
    observed: {
      management: { address: '192.0.2.10', port: 2222 },
      publicIps: { v4: '203.0.113.10' },
      capabilities: { caddy: false, ipv6: false },
      at: now,
    },
    settings: { originHostnameSource: 'none' as const, publishV6: false, nodePort: 2222 },
    machineRevision: 1,
    activation: { stage: 'live' as const, evidence: [] },
    delivery: {
      disposition: 'live' as const,
      acceptingAssignments: true,
      exposure: {
        everLive: true,
        hosts: [],
        mirrors: 0,
        testCredentials: 0,
        dns: 0,
      },
    },
    origin: { dns: 'none' as const },
    extraModes:
      serving === null
        ? []
        : [
            {
              slug: 'privacy-hysteria',
              state: serving ? ('serving' as const) : ('activating' as const),
              firewall: { port: 443, protocol: 'udp' as const, confirmedBy: 'role' as const },
              since: now,
              updatedAt: now,
            },
          ],
    registeredAt: now,
    updatedAt: now,
  };
}

function panel() {
  return vi.fn(
    async (_input: string | URL, _init?: RequestInit) =>
      new Response(
        JSON.stringify({
          response: {
            uuid: '550e8400-e29b-41d4-a716-446655440000',
            shortUuid: 'shortA',
            username: 'u',
            status: 'ACTIVE',
            trafficLimitBytes: null,
            trafficLimitStrategy: 'MONTH',
            userTraffic: { usedTrafficBytes: 0 },
            expireAt: new Date(Date.now() + 30 * 86_400_000).toISOString(),
            hwidDeviceLimit: null,
            subscriptionUrl: 'https://panel.test/sub/shortA',
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
  );
}
const patches = (f: ReturnType<typeof panel>) =>
  f.mock.calls
    .filter(([u, i]) => String(u).includes('/api/users') && i?.method === 'PATCH')
    .map(([, i]) => JSON.parse(String(i!.body)) as { activeInternalSquads?: string[] });

describe('issue target resolution', () => {
  test('names the backup group on the same backend', async () => {
    const { t, serverId } = await seed();
    const r = await t.query(internal.connectionModes.resolveIssueTarget, {
      backend: 'remnawave',
      modeId: 'privacy-hysteria',
      onlyServerId: serverId,
    });
    expect(r).toMatchObject({
      placement: SQ_HY,
      extraPlacements: [SQ_REALITY],
      fallbackUnresolved: false,
    });
    // A mode with no backup has none.
    expect(
      await t.query(internal.connectionModes.resolveIssueTarget, {
        backend: 'remnawave',
        modeId: 'privacy-reality',
        onlyServerId: serverId,
      }),
    ).toMatchObject({ placement: SQ_REALITY, extraPlacements: [], fallbackUnresolved: false });
    // No choice made: the key issues into the default mode, with its backup.
    await t.run((ctx) =>
      ctx.db.insert('appSettings', {
        key: 'connectionMode.default',
        value: JSON.stringify('privacy-hysteria'),
        updatedAt: Date.now(),
      }),
    );
    expect(
      await t.query(internal.connectionModes.resolveIssueTarget, {
        backend: 'remnawave',
        modeId: null,
        onlyServerId: serverId,
      }),
    ).toMatchObject({ placement: SQ_HY, extraPlacements: [SQ_REALITY], fallbackUnresolved: false });
  });

  test('says when the backup is not bound there', async () => {
    const { t, serverId } = await seed();
    await t.run(async (ctx) => {
      const row = (await ctx.db.query('modePlacements').collect()).find(
        (r) => r.modeSlug === 'privacy-reality',
      )!;
      await ctx.db.delete(row._id);
    });
    const r = await t.query(internal.connectionModes.resolveIssueTarget, {
      backend: 'remnawave',
      modeId: 'privacy-hysteria',
      onlyServerId: serverId,
    });
    expect(r).toMatchObject({ placement: SQ_HY, extraPlacements: [], fallbackUnresolved: true });
  });
});

describe('every writer sends the whole set', () => {
  test('switching in moves both groups, a push keeps them, switching away leaves one', async () => {
    const { t, userId, subId } = await seed();
    const f = panel();
    vi.stubGlobal('fetch', f);

    const into = await t.action(internal.account.switchMode, {
      userId,
      target: 'privacy-hysteria',
      keepUnsealedUrls: true,
    });
    expect(into).toMatchObject({ ok: true });
    expect(patches(f).at(-1)!.activeInternalSquads).toEqual([SQ_HY, SQ_REALITY]);
    const sub = await t.run((ctx) => ctx.db.get(subId));
    expect(placementSetOf(sub!)).toEqual({ primary: SQ_HY, extras: [SQ_REALITY] });

    // A tier push (a renewal) re-sends exactly that.
    const st = await t.query(internal.lifecycle.activeSubAndTier, { userId });
    expect(st?.placementSet).toEqual({ primary: SQ_HY, extras: [SQ_REALITY] });

    const away = await t.action(internal.account.switchMode, {
      userId,
      target: 'privacy-reality',
      keepUnsealedUrls: true,
    });
    expect(away).toMatchObject({ ok: true });
    expect(patches(f).at(-1)!.activeInternalSquads).toEqual([SQ_REALITY]);
    expect(placementSetOf((await t.run((ctx) => ctx.db.get(subId)))!)).toEqual({
      primary: SQ_REALITY,
      extras: [],
    });
  });
});

describe('the pin', () => {
  test('a key in two groups is pinned among the nodes serving its mode beside the backup', async () => {
    const { t, serverId, subId } = await seed();
    const rules = () =>
      t.query(internal.freedomDelivery.pinRules, {
        backendServerId: serverId,
        backendShortId: 'shortA',
      });
    // A REALITY key: nothing narrows its pick.
    expect((await rules()).servable).toBeNull();
    await t.run((ctx) =>
      ctx.db.patch(subId, { backendPlacement: SQ_HY, backendExtraPlacements: [SQ_REALITY] }),
    );
    // A second REALITY node that does not serve Hysteria.
    await t.run((ctx) => ctx.db.insert('panelNodeIntents', nodeIntent(serverId, null, 'node-b')));
    expect((await rules()).servable).toEqual(['node-a']);
    // "Switch server" counts only that tier: pinned to node-a, nowhere to go.
    await t.run((ctx) => ctx.db.patch(subId, { pinnedNode: 'node-a' }));
    expect(
      await t.query(internal.subscriptions.otherPinTargets, { subscriptionId: subId }),
    ).toEqual([]);
    const degraded = () =>
      t.query(internal.subscriptions.extraModeDegraded, { subscriptionId: subId });
    expect(await degraded()).toBe(false);
    // A pin still under the node's former name (a rename not drained yet) is
    // that node's: still served, and still nowhere else to switch to.
    await t.run(async (ctx) => {
      const now = Date.now();
      const renameId = await ctx.db.insert('panelNodeRenames', {
        backendServerId: serverId,
        nodeUuid: 'n-a',
        from: 'old-node-a',
        to: 'node-a',
        relayIds: [],
        state: 'running',
        step: 'subscriptions',
        createdAt: now,
        updatedAt: now,
      });
      await ctx.db.insert('panelNodeAliases', {
        backendServerId: serverId,
        formerName: 'old-node-a',
        name: 'node-a',
        nodeUuid: 'n-a',
        renameId,
        at: now,
      });
      await ctx.db.patch(subId, { pinnedNode: 'old-node-a' });
    });
    expect(await degraded()).toBe(false);
    expect(
      await t.query(internal.subscriptions.otherPinTargets, { subscriptionId: subId }),
    ).toEqual([]);
    await t.run(async (ctx) => {
      for (const a of await ctx.db.query('panelNodeAliases').collect()) await ctx.db.delete(a._id);
      await ctx.db.patch(subId, { pinnedNode: 'node-a' });
    });
    // While no node serves it (its address closed for a re-check), it pins
    // among its backup mode's nodes: the member keeps the backup entry.
    await t.run(async (ctx) => {
      const i = (await ctx.db.query('panelNodeIntents').collect()).find(
        (r) => r.name === 'node-a',
      )!;
      await ctx.db.patch(i._id, {
        extraModes: i.extraModes!.map((m) => ({ ...m, state: 'activating' as const })),
      });
    });
    expect((await rules()).servable).toEqual(['node-a', 'node-b']);
    // The account view says the UDP connection is unavailable right now.
    expect(await degraded()).toBe(true);
    expect(
      await t.query(internal.subscriptions.otherPinTargets, { subscriptionId: subId }),
    ).toEqual(['node-b']);
    // A node whose delivery gate is closed is never a candidate.
    await t.run(async (ctx) => {
      const i = (await ctx.db.query('panelNodeIntents').collect()).find(
        (r) => r.name === 'node-b',
      )!;
      await ctx.db.patch(i._id, { maintenance: { id: 'm1', since: Date.now(), reason: 'test' } });
    });
    expect((await rules()).servable).toEqual(['node-a']);
  });

  test('switch server needs another node in the tier, not just in the group', () => {
    const now = Date.now();
    const stats = { nodeCount: 3, lastStatsAt: now };
    expect(groupHasOtherNode(stats, now)).toBe(true);
    expect(groupHasOtherNode(stats, now, [])).toBe(false);
    expect(groupHasOtherNode(stats, now, ['node-b'])).toBe(true);
    expect(groupHasOtherNode({ nodeCount: 1, lastStatsAt: now }, now, ['node-b'])).toBe(false);
  });
});

describe('the backup mode', () => {
  test('is validated: same family, never itself, no chains, never deleted while used', async () => {
    const { t } = await seed();
    const update = (slug: string, fallbackModeSlug: string | null) =>
      t.mutation(internal.connectionModes.updateMode, { slug, fallbackModeSlug });
    await expect(update('privacy-hysteria', 'privacy-hysteria')).rejects.toThrow(/its own backup/);
    await expect(update('privacy-hysteria', 'freedom-ws')).rejects.toThrow(/same family/);
    await expect(update('privacy-hysteria', 'nonsense')).rejects.toThrow(/unknown backup/);
    // REALITY is a backup already: it cannot take one of its own (no chains).
    await expect(update('privacy-reality', 'privacy-hysteria')).rejects.toThrow(
      /backup of its own|uses this one/,
    );
    await expect(
      t.mutation(internal.connectionModes.removeMode, { slug: 'privacy-reality' }),
    ).rejects.toThrow(/uses this mode as its backup/);
    // Nor leave the family of the mode it backs.
    await expect(
      t.mutation(internal.connectionModes.updateMode, {
        slug: 'privacy-reality',
        family: 'freedom',
      }),
    ).rejects.toThrow(/uses this mode as its backup/);
    await update('privacy-hysteria', null);
    const list = await t.query(internal.connectionModes.list, {});
    expect(list.find((m) => m.id === 'privacy-hysteria')!.fallbackModeSlug).toBeNull();
  });

  test('the mode is available only while a node serves it beside its backup', async () => {
    const served = await seed();
    const avail = async (t: typeof served.t) =>
      (await t.query(internal.connectionModes.list, {})).find((m) => m.id === 'privacy-hysteria')!
        .availableBackends;
    expect(await avail(served.t)).toEqual(['remnawave']);
    const notYet = await seed({ serving: false });
    expect(await avail(notYet.t)).toEqual([]);
    // Served beside its backup, but no app has Hysteria evidence: not offered.
    const noApp = await seed({ hysteriaApp: false });
    expect(await avail(noApp.t)).toEqual([]);
    const unbound = await seed({ bindHysteria: false });
    expect(await avail(unbound.t)).toEqual([]);
  });
});

describe('one transport per mode: the built-in Hysteria mode has no backup', () => {
  test('a key issues into its own group alone', async () => {
    const { t, serverId } = await seed({ backup: null });
    const fresh = convexTest(schema, modules);
    await fresh.mutation(internal.seed.seedConnectionModes, {});
    const builtIn = await fresh.run((ctx) =>
      ctx.db
        .query('connectionModes')
        .withIndex('by_slug', (q) => q.eq('slug', 'privacy-hysteria'))
        .unique(),
    );
    expect(builtIn?.fallbackModeSlug).toBeUndefined();
    expect(
      await t.query(internal.connectionModes.resolveIssueTarget, {
        backend: 'remnawave',
        modeId: 'privacy-hysteria',
        onlyServerId: serverId,
      }),
    ).toMatchObject({ placement: SQ_HY, extraPlacements: [], fallbackUnresolved: false });
  });

  test('available only while a node serves it, with no backup to lean on', async () => {
    const avail = async (t: Awaited<ReturnType<typeof seed>>['t']) =>
      (await t.query(internal.connectionModes.list, {})).find((m) => m.id === 'privacy-hysteria')!
        .availableBackends;
    expect(await avail((await seed({ backup: null })).t)).toEqual(['remnawave']);
    // Bound and its group has nodes, but no node answers it on UDP yet.
    expect(await avail((await seed({ backup: null, serving: false })).t)).toEqual([]);
  });

  test('its key is pinned among the nodes serving it; none serving says so', async () => {
    const { t, serverId, subId } = await seed({ backup: null });
    await t.run((ctx) => ctx.db.patch(subId, { backendPlacement: SQ_HY }));
    await t.run((ctx) => ctx.db.insert('panelNodeIntents', nodeIntent(serverId, null, 'node-b')));
    const rules = () =>
      t.query(internal.freedomDelivery.pinRules, {
        backendServerId: serverId,
        backendShortId: 'shortA',
      });
    const degraded = () =>
      t.query(internal.subscriptions.extraModeDegraded, { subscriptionId: subId });
    expect((await rules()).servable).toEqual(['node-a']);
    await t.run((ctx) => ctx.db.patch(subId, { pinnedNode: 'node-a' }));
    expect(await degraded()).toBe(false);
    // Its address closed for a re-check: no backup tier, nothing narrows, and
    // the account view says the UDP connection is unavailable.
    await t.run(async (ctx) => {
      const i = (await ctx.db.query('panelNodeIntents').collect()).find(
        (r) => r.name === 'node-a',
      )!;
      await ctx.db.patch(i._id, {
        extraModes: i.extraModes!.map((m) => ({ ...m, state: 'activating' as const })),
      });
    });
    expect((await rules()).servable).toBeNull();
    expect(await degraded()).toBe(true);
    // A REALITY key is never told about UDP.
    await t.run((ctx) => ctx.db.patch(subId, { backendPlacement: SQ_REALITY }));
    expect(await degraded()).toBe(false);
  });

  test('a key still in the old backup group leaves it; a mode with a backup is left alone', async () => {
    const { t, subId } = await seed({ backup: null });
    const f = panel();
    vi.stubGlobal('fetch', f);
    await t.run((ctx) =>
      ctx.db.patch(subId, { backendPlacement: SQ_HY, backendExtraPlacements: [SQ_REALITY] }),
    );
    expect(
      (
        await t.query(internal.connectionModes.keysWithDroppedBackup, {
          modeSlug: 'privacy-hysteria',
        })
      ).keys,
    ).toHaveLength(1);
    const revBefore = (await t.run((ctx) => ctx.db.get(subId)))!.deliveryRev ?? 0;
    expect(
      await t.action(internal.connectionModes.dropBackupGroups, { modeSlug: 'privacy-hysteria' }),
    ).toEqual({ moved: 1, retrying: 0, skipped: 0 });
    // The delivery the old set shaped is gone (a new delivery revision).
    expect((await t.run((ctx) => ctx.db.get(subId)))!.deliveryRev ?? 0).toBeGreaterThan(revBefore);
    expect(patches(f).at(-1)!.activeInternalSquads).toEqual([SQ_HY]);
    expect(placementSetOf((await t.run((ctx) => ctx.db.get(subId)))!)).toEqual({
      primary: SQ_HY,
      extras: [],
    });
    // Run again: nothing left to move.
    expect(
      await t.action(internal.connectionModes.dropBackupGroups, { modeSlug: 'privacy-hysteria' }),
    ).toEqual({ moved: 0, retrying: 0, skipped: 0 });

    // A mode an admin gave a backup keeps its keys' backup group.
    const kept = await seed();
    await kept.t.run((ctx) =>
      ctx.db.patch(kept.subId, {
        backendPlacement: SQ_HY,
        backendExtraPlacements: [SQ_REALITY],
      }),
    );
    expect(
      await kept.t.query(internal.connectionModes.keysWithDroppedBackup, {
        modeSlug: 'privacy-hysteria',
      }),
    ).toEqual({ keys: [], next: null });
  });

  test('the dropped-backup list pages lane by lane and lists each key once', async () => {
    const { t, subId, serverId, userId } = await seed({ backup: null });
    await t.run((ctx) =>
      ctx.db.patch(subId, { backendPlacement: SQ_HY, backendExtraPlacements: [SQ_REALITY] }),
    );
    // More keys in the Hysteria group: some still holding the backup, some not,
    // one of them disabled (a second lane).
    const withBackup = new Set<string>([subId]);
    await t.run(async (ctx) => {
      for (let i = 0; i < 6; i++) {
        const id = await ctx.db.insert('subscriptions', {
          userId,
          backend: 'remnawave',
          backendUserId: `550e8400-e29b-41d4-a716-44665544000${i}`,
          backendShortId: `short${i}`,
          backendServerId: serverId,
          subscriptionUrl: `https://panel.test/sub/short${i}`,
          subToken: `tok-${i}`,
          subscriptionMirrors: [],
          backendPlacement: SQ_HY,
          ...(i % 2 === 0 ? { backendExtraPlacements: [SQ_REALITY] } : {}),
          state: i === 4 ? 'disabled' : 'active',
          updatedAt: Date.now(),
        });
        if (i % 2 === 0) withBackup.add(id);
      }
    });
    const seen: string[] = [];
    let cursor: { lane: number; page: string | null } | null = null;
    let calls = 0;
    do {
      const res: {
        keys: { subscriptionId: string }[];
        next: { lane: number; page: string | null } | null;
      } = await t.query(internal.connectionModes.keysWithDroppedBackup, {
        modeSlug: 'privacy-hysteria',
        limit: 2,
        cursor,
      });
      seen.push(...res.keys.map((k) => k.subscriptionId));
      cursor = res.next;
      calls++;
    } while (cursor && calls < 50);
    expect(cursor).toBeNull();
    expect(seen.sort()).toEqual([...withBackup].sort());
    // The action walks every page too.
    vi.stubGlobal('fetch', panel());
    expect(
      (await t.action(internal.connectionModes.dropBackupGroups, { modeSlug: 'privacy-hysteria' }))
        .moved,
    ).toBe(withBackup.size);
  });

  test('a key that moved after it was listed keeps what its member chose', async () => {
    const { t, subId } = await seed({ backup: null });
    await t.run((ctx) =>
      ctx.db.patch(subId, { backendPlacement: SQ_HY, backendExtraPlacements: [SQ_REALITY] }),
    );
    const [listed] = (
      await t.query(internal.connectionModes.keysWithDroppedBackup, {
        modeSlug: 'privacy-hysteria',
      })
    ).keys;
    // The member switches to REALITY before the migration reaches the key.
    await t.run((ctx) =>
      ctx.db.patch(subId, { backendPlacement: SQ_REALITY, backendExtraPlacements: undefined }),
    );
    expect(
      await t.mutation(internal.subscriptions.dropBackupGroupIfStill, {
        subscriptionId: listed!.subscriptionId,
        placement: listed!.placement,
        modeSlug: 'privacy-hysteria',
      }),
    ).toBe(false);
    expect(placementSetOf((await t.run((ctx) => ctx.db.get(subId)))!)).toEqual({
      primary: SQ_REALITY,
      extras: [],
    });
  });

  test('a refused backend update is retried here, and the retry drops the old delivery', async () => {
    const { t, subId } = await seed({ backup: null });
    await t.run((ctx) =>
      ctx.db.patch(subId, { backendPlacement: SQ_HY, backendExtraPlacements: [SQ_REALITY] }),
    );
    const ok = panel();
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('down', { status: 503 })),
    );
    expect(
      await t.action(internal.connectionModes.dropBackupGroups, { modeSlug: 'privacy-hysteria' }),
    ).toEqual({ moved: 0, retrying: 1, skipped: 0 });
    const scheduled = await t.run((ctx) => ctx.db.system.query('_scheduled_functions').collect());
    expect(scheduled.map((f) => f.name)).toContain('connectionModes:pushDroppedBackup');
    // The database already holds the one group; the backend comes next.
    expect(placementSetOf((await t.run((ctx) => ctx.db.get(subId)))!)).toEqual({
      primary: SQ_HY,
      extras: [],
    });
    vi.stubGlobal('fetch', ok);
    const revBefore = (await t.run((ctx) => ctx.db.get(subId)))!.deliveryRev ?? 0;
    expect(
      await t.action(internal.connectionModes.pushDroppedBackup, {
        subscriptionId: subId,
        attempt: 1,
      }),
    ).toBe('applied');
    expect(patches(ok).at(-1)!.activeInternalSquads).toEqual([SQ_HY]);
    expect((await t.run((ctx) => ctx.db.get(subId)))!.deliveryRev ?? 0).toBeGreaterThan(revBefore);
  });
});
