/**
 * "Refresh Automatic keys" (convex/bundleKeys.ts): a key of a bundle mode that
 * lacks a member mode its backend server now offers gains that mode's group,
 * in place, and keeps everything it had; a PATCH that fails changes nothing.
 * Fixtures use reserved names only.
 */
import { convexTest } from 'convex-test';
import { afterEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';

const modules = import.meta.glob('./**/*.*s');

const WS_A = '11111111-2222-3333-4444-0000000000a1';
const RE_A = '11111111-2222-3333-4444-0000000000a2';

/** One backend server with a WebSocket and a REALITY group; one member on Automatic. */
async function world(o: { mode?: string; extras?: string[] } = {}) {
  const t = convexTest(schema, modules);
  await t.mutation(internal.seed.seedConnectionModes, {});
  for (const slug of ['freedom-reality', 'freedom-auto'])
    await t.mutation(internal.connectionModes.updateMode, { slug, enabled: true });
  const ids = await t.run(async (ctx) => {
    const now = Date.now();
    const serverId = await ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: 'a',
      slug: 'a',
      location: 'loc-a',
      config: { type: 'remnawave', baseUrl: 'https://panel.example', apiToken: 'tok' },
      isActive: true,
      priority: 0,
      keyCount: 0,
      updatedAt: now,
    });
    for (const [modeSlug, squad] of [
      ['freedom-ws', WS_A],
      ['freedom-reality', RE_A],
    ] as const) {
      await ctx.db.insert('modePlacements', {
        modeSlug,
        backend: 'remnawave',
        config: JSON.stringify({ squadUuids: [squad] }),
        updatedAt: now,
      });
      await ctx.db.insert('remnawaveNodeStats', {
        backendServerId: serverId,
        placement: squad,
        usersOnline: 0,
        online: true,
        nodeCount: 1,
        lastStatsAt: now,
        updatedAt: now,
      });
    }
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
      connectionModeId: o.mode ?? 'freedom-auto',
      updatedAt: now,
    });
    const subId = await ctx.db.insert('subscriptions', {
      userId,
      backend: 'remnawave',
      backendUserId: '550e8400-e29b-41d4-a716-446655440000',
      backendShortId: 'short-1',
      backendServerId: serverId,
      subscriptionUrl: 'https://panel.example/sub/short-1',
      subscriptionMirrors: [],
      subToken: 'tok_one',
      backendPlacement: WS_A,
      ...(o.extras ? { backendExtraPlacements: o.extras } : {}),
      state: 'active',
      updatedAt: now,
    });
    await ctx.db.patch(userId, { currentSubscriptionId: subId });
    return { userId, subId };
  });
  return { t, ...ids };
}

/** The panel: a user PATCH answers ok (or fails); the groups it was sent are kept. */
function stubPanel(o: { fail?: boolean } = {}) {
  const sent: string[][] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes('/api/users') && init?.method === 'PATCH') {
        if (o.fail) return new Response('unavailable', { status: 503 });
        const body = JSON.parse(String(init.body)) as { activeInternalSquads?: string[] };
        sent.push(body.activeInternalSquads ?? []);
        return Response.json({
          response: {
            uuid: '550e8400-e29b-41d4-a716-446655440000',
            shortUuid: 'short-1',
            username: 'u',
            status: 'ACTIVE',
            trafficLimitBytes: null,
            trafficLimitStrategy: 'MONTH',
            userTraffic: { usedTrafficBytes: 0 },
            expireAt: new Date(Date.now() + 86_400_000).toISOString(),
            hwidDeviceLimit: null,
            subscriptionUrl: 'https://panel.example/sub/short-1',
          },
        });
      }
      return new Response('not found', { status: 404 });
    }),
  );
  return sent;
}

afterEach(() => vi.unstubAllGlobals());

const row = (w: Awaited<ReturnType<typeof world>>) => w.t.run((ctx) => ctx.db.get(w.subId));

describe('bundleKeys', () => {
  test('a key lacking a member mode gains its group in place; nothing it had is taken', async () => {
    const w = await world();
    const sent = stubPanel();
    const before = (await row(w))!;
    expect(await w.t.action(internal.bundleKeys.refreshOne, { userId: w.userId })).toBe(
      'refreshed',
    );
    const after = (await row(w))!;
    expect(after).toMatchObject({ backendPlacement: WS_A, backendExtraPlacements: [RE_A] });
    // Moved in place: the same row and link, its delivery state reset.
    expect(after.subToken).toBe('tok_one');
    expect(after.deliveryRev ?? 0).toBeGreaterThan(before.deliveryRev ?? 0);
    expect(sent).toEqual([[WS_A, RE_A]]);
    // A second pass finds nothing missing.
    expect(await w.t.action(internal.bundleKeys.refreshOne, { userId: w.userId })).toBe(
      'unchanged',
    );
  });

  test('a key that has every mode, or a member on another mode, is left alone', async () => {
    const full = await world({ extras: [RE_A] });
    stubPanel();
    expect(await full.t.action(internal.bundleKeys.refreshOne, { userId: full.userId })).toBe(
      'unchanged',
    );
    const plain = await world({ mode: 'freedom-ws' });
    expect(await plain.t.action(internal.bundleKeys.refreshOne, { userId: plain.userId })).toBe(
      'unchanged',
    );
  });

  test('a PATCH that fails puts the groups back as they were', async () => {
    const w = await world();
    stubPanel({ fail: true });
    expect(await w.t.action(internal.bundleKeys.refreshOne, { userId: w.userId })).toBe('failed');
    const after = (await row(w))!;
    expect(after.backendPlacement).toBe(WS_A);
    expect(after.backendExtraPlacements ?? []).toEqual([]);
  });

  test('a mode the country leaves out is not added', async () => {
    const w = await world();
    stubPanel();
    await w.t.run(async (ctx) => {
      const { upsertSettingRow } = await import('./appSettings');
      const { CENSORED_COUNTRIES_KEY } = await import('./lib/censoredCountries');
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
      await ctx.db.patch(w.subId, { sniRegion: 'IR' });
    });
    expect(await w.t.action(internal.bundleKeys.refreshOne, { userId: w.userId })).toBe(
      'unchanged',
    );
  });

  test('a member with no stored mode, on Automatic as the default, is refreshed too', async () => {
    const w = await world();
    stubPanel();
    await w.t.mutation(internal.connectionModes.updateMode, {
      slug: 'freedom-auto',
      makeDefault: true,
    });
    await w.t.run((ctx) => ctx.db.patch(w.userId, { connectionModeId: undefined }));
    await w.t.mutation(internal.bundleKeys.start, { slug: 'freedom-auto' });
    const sweeps = await w.t.run((ctx) => ctx.db.system.query('_scheduled_functions').collect());
    expect(
      sweeps.filter((f) => f.name.includes('sweep')).map((f) => f.args[0].implicit ?? false),
    ).toEqual([false, true]);
    const page = await w.t.query(internal.bundleKeys.usersPage, {
      slug: 'freedom-auto',
      cursor: null,
      implicit: true,
    });
    expect(page.userIds).toEqual([w.userId]);
    expect(await w.t.action(internal.bundleKeys.refreshOne, { userId: w.userId })).toBe(
      'refreshed',
    );
    expect((await row(w))!.backendExtraPlacements).toEqual([RE_A]);
  });

  test('the sweep starts only for a bundle mode, audited', async () => {
    const w = await world();
    await expect(w.t.mutation(internal.bundleKeys.start, { slug: 'freedom-ws' })).rejects.toThrow(
      /combines/,
    );
    await w.t.mutation(internal.bundleKeys.start, { slug: 'freedom-auto' });
    const audits = await w.t.run((ctx) => ctx.db.query('auditLog').collect());
    expect(audits.map((a) => a.action)).toContain('admin.connection_mode.bundle_refresh');
    const page = await w.t.query(internal.bundleKeys.usersPage, {
      slug: 'freedom-auto',
      cursor: null,
    });
    expect(page.userIds).toEqual([w.userId as Id<'users'>]);
  });
});
