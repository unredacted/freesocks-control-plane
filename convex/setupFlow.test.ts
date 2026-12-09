/// <reference types="vite/client" />
/**
 * Set up FCP's own writes (setupFlow.ts) and the SNI list it makes
 * (sniFamilies.startList), through their routes:
 *
 *  - `POST /api/v1/admin/servers/{slug}/manage-consent` turns both server
 *    switches on, writes only what was off, and is audited with the backend
 *    (allowlisted payload only); it takes the settings scope, like PATCH config.
 *  - `POST /api/v1/admin/connection-modes/served-default` makes the first mode
 *    a READ says a node serves the default: never an unread or empty pool, and
 *    the admin's own pick stays while it is served.
 *  - `POST /api/v1/admin/edges/sni/start-list` makes the list and its SNIs in
 *    one write (a list with no usable SNI is never left behind) and starts the
 *    check at once.
 *
 * Fixtures use RFC 5737 addresses and `*.example` names only.
 */
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import { sha256Hex } from './lib/crypto';
import { scopeFor } from './httpServers';
import { throttlePolicyFor } from './httpEdges';
import { insertPanelServer } from './lib/edges/testing/fixtures';
import { SERVER_KEYS } from './lib/serverConfig';
import { CONNECTION_MODE_DEFAULT_KEY } from './lib/connectionModes';

const modules = import.meta.glob('./**/*.*s');
type T = TestConvex<typeof schema>;

beforeEach(() => {
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', 'test-admin-sign');
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

async function token(t: T, scopes: string[]): Promise<string> {
  const plaintext = `fsv1_${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`;
  const tokenHash = await sha256Hex(plaintext);
  await t.run(async (ctx) => {
    const admin = await ctx.db.insert('adminUsers', {
      username: `tok-${plaintext.slice(-8)}`,
      displayName: 'T',
      isActive: true,
      updatedAt: Date.now(),
    });
    await ctx.db.insert('apiTokens', {
      name: 'test',
      tokenHash,
      tokenPrefix: plaintext.slice(0, 12),
      createdByAdminId: admin,
      scopes,
      subjectType: 'service',
      updatedAt: Date.now(),
    });
  });
  return plaintext;
}

const post = (t: T, tok: string | null, path: string, body: unknown = {}) =>
  t.fetch(path, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(tok ? { authorization: `Bearer ${tok}` } : {}),
    },
    body: JSON.stringify(body),
  });

const setting = (t: T, key: string) =>
  t.run(async (ctx) => {
    const row = await ctx.db
      .query('appSettings')
      .withIndex('by_key', (q) => q.eq('key', key))
      .unique();
    return row ? (JSON.parse(row.value) as unknown) : null;
  });

const audits = (t: T, action: string) =>
  t.run(async (ctx) =>
    (await ctx.db.query('auditLog').collect()).filter((r) => r.action === action),
  );

describe('manage consent', () => {
  test('turns both switches on, audited with the backend; a re-run writes nothing', async () => {
    const t = convexTest(schema, modules);
    await insertPanelServer(t, { slug: 'remnawave-primary' });
    const tok = await token(t, ['admin:settings:write']);
    const res = await post(t, tok, '/api/v1/admin/servers/remnawave-primary/manage-consent');
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ changedKeys: ['manage.enabled', 'manage.observe'] });
    expect(await setting(t, SERVER_KEYS['manage.enabled'])).toBe(true);
    expect(await setting(t, SERVER_KEYS['manage.observe'])).toBe(true);
    const [row] = await audits(t, 'servers.manage.consented');
    expect(row?.payload).toEqual({
      backendSlug: 'remnawave-primary',
      changedKeys: ['manage.enabled', 'manage.observe'],
    });

    const again = await post(t, tok, '/api/v1/admin/servers/remnawave-primary/manage-consent');
    expect(await again.json()).toEqual({ changedKeys: [] });
    expect(await audits(t, 'servers.manage.consented')).toHaveLength(2);
  });

  test('the settings scope, never the backend scopes; an unknown backend is 404', async () => {
    const t = convexTest(schema, modules);
    await insertPanelServer(t, { slug: 'remnawave-primary' });
    const path = '/api/v1/admin/servers/remnawave-primary/manage-consent';
    expect((await post(t, null, path)).status).toBe(401);
    const manage = await token(t, ['admin:servers:manage', 'admin:servers:read']);
    expect((await post(t, manage, path)).status).toBe(401);
    expect(await setting(t, SERVER_KEYS['manage.enabled'])).toBeNull();
    const settings = await token(t, ['admin:settings:write']);
    expect((await post(t, settings, '/api/v1/admin/servers/no-such/manage-consent')).status).toBe(
      404,
    );
    expect(scopeFor(['remnawave-primary', 'manage-consent'], 'POST')).toBe('admin:settings:write');
    // Only exactly `{slug}/manage-consent`: a node route below it keeps its own scope.
    expect(scopeFor(['remnawave-primary', 'manage-consent', 'x'], 'POST')).toBe(
      'admin:servers:manage',
    );
  });
});

describe('served default', () => {
  async function pool(t: T, mode: string, group: string, nodeCount: number | 'unread') {
    await t.run(async (ctx) => {
      const backendServerId = await insertServerRow(ctx);
      await ctx.db.insert('modePlacements', {
        modeSlug: mode,
        backend: 'remnawave',
        config: JSON.stringify({ squadUuids: [group] }),
        updatedAt: Date.now(),
      });
      if (nodeCount !== 'unread')
        await ctx.db.insert('remnawaveNodeStats', {
          backendServerId,
          placement: group,
          usersOnline: 0,
          online: true,
          nodeCount,
          lastStatsAt: Date.now(),
          updatedAt: Date.now(),
        });
    });
  }
  async function insertServerRow(ctx: Parameters<Parameters<T['run']>[0]>[0]) {
    const found = await ctx.db.query('backendServers').first();
    if (found) return found._id;
    return ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: 'primary',
      slug: 'remnawave-primary',
      config: { type: 'remnawave', baseUrl: 'https://panel.example', apiToken: 'tok' },
      isActive: true,
      priority: 0,
      keyCount: 0,
      updatedAt: Date.now(),
    });
  }
  const finish = async (t: T) => {
    const tok = await token(t, ['admin:settings:write']);
    const res = await post(t, tok, '/api/v1/admin/connection-modes/served-default');
    expect(res.status).toBe(200);
    return (await res.json()) as { defaultMode: string; changed: boolean; served: boolean };
  };

  test('no mode is served: the default stays and nothing is written', async () => {
    const t = convexTest(schema, modules);
    expect(await finish(t)).toEqual({ defaultMode: 'freedom-ws', changed: false, served: false });
    expect(await setting(t, CONNECTION_MODE_DEFAULT_KEY)).toBeNull();
    expect(await audits(t, 'admin.connection_mode.default_picked')).toHaveLength(0);
  });

  test('the first mode a read says a node serves becomes the default, never an unread pool', async () => {
    const t = convexTest(schema, modules);
    // WebSocket comes first in the catalog, but its pool was never read.
    await pool(t, 'freedom-ws', '11111111-0000-4000-8000-000000000001', 'unread');
    await pool(t, 'privacy-reality', '11111111-0000-4000-8000-000000000002', 1);
    expect(await finish(t)).toEqual({
      defaultMode: 'privacy-reality',
      changed: true,
      served: true,
    });
    expect(await setting(t, CONNECTION_MODE_DEFAULT_KEY)).toBe('privacy-reality');
    const [row] = await audits(t, 'admin.connection_mode.default_picked');
    expect(row?.payload).toEqual({ mode: 'privacy-reality', previous: 'freedom-ws' });
    // Again: nothing moves.
    expect(await finish(t)).toEqual({
      defaultMode: 'privacy-reality',
      changed: false,
      served: true,
    });
    expect(await audits(t, 'admin.connection_mode.default_picked')).toHaveLength(1);
  });

  test('an empty pool is not served', async () => {
    const t = convexTest(schema, modules);
    await pool(t, 'privacy-reality', '11111111-0000-4000-8000-000000000003', 0);
    expect((await finish(t)).served).toBe(false);
  });

  test('the connection-modes read says how many nodes serve each mode', async () => {
    const t = convexTest(schema, modules);
    await pool(t, 'privacy-reality', '11111111-0000-4000-8000-000000000004', 2);
    await pool(t, 'freedom-ws', '11111111-0000-4000-8000-000000000005', 'unread');
    const view = await t.query(internal.adminApi.getConnectionModes, {});
    const of = (id: string) => view.modes.find((m) => m.id === id)!;
    expect([of('privacy-reality').servedNodes, of('privacy-reality').servedUnknown]).toEqual([
      2,
      false,
    ]);
    expect([of('freedom-ws').servedNodes, of('freedom-ws').servedUnknown]).toEqual([0, true]);
    expect([of('freedom-reality').servedNodes, of('freedom-reality').servedUnknown]).toEqual([
      0,
      false,
    ]);
  });

  test('anonymous and read-only callers are refused', async () => {
    const t = convexTest(schema, modules);
    const path = '/api/v1/admin/connection-modes/served-default';
    expect((await post(t, null, path)).status).toBe(401);
    const reader = await token(t, ['admin:settings:read']);
    expect((await post(t, reader, path)).status).toBe(401);
  });
});

describe('start an SNI list', () => {
  const body = {
    slug: 'first-list',
    label: 'First list',
    targetAddress: 'cover.example',
    targetPort: 443,
    names: ['a.example', 'b.example', 'not a name'],
  };

  test('the list and its SNIs in one write, then the check starts now', async () => {
    vi.useFakeTimers();
    const t = convexTest(schema, modules);
    const tok = await token(t, ['admin:servers:manage']);
    const res = await post(t, tok, '/api/v1/admin/edges/sni/start-list', body);
    expect(res.status).toBe(200);
    const out = (await res.json()) as { slug: string; added: number };
    expect([out.slug, out.added]).toEqual(['first-list', 2]);
    const names = await t.run(async (ctx) =>
      (await ctx.db.query('sniNames').collect()).map((n) => n.name),
    );
    expect(names.sort()).toEqual(['a.example', 'b.example']);
    const scheduled = await t.run(async (ctx) =>
      (await ctx.db.system.query('_scheduled_functions').collect()).map((j) => j.name),
    );
    expect(scheduled.some((n) => n.includes('sniQualifyNow'))).toBe(true);
    expect(throttlePolicyFor(['sni', 'start-list'])).toBe('admin.edges.provider-call');
  });

  test('no usable SNI: refused, and no empty list is left behind', async () => {
    const t = convexTest(schema, modules);
    const tok = await token(t, ['admin:servers:manage']);
    const res = await post(t, tok, '/api/v1/admin/edges/sni/start-list', {
      ...body,
      names: ['not a name'],
    });
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(await t.run(async (ctx) => (await ctx.db.query('sniFamilies').collect()).length)).toBe(
      0,
    );
  });

  test('check now with nothing due starts no run', async () => {
    const t = convexTest(schema, modules);
    // Nothing due: no run.
    expect(await t.mutation(internal.cronGates.sniQualifyNow, {})).toEqual({ scheduled: false });
  });
});
