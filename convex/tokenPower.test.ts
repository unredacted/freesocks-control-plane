/**
 * What an automation token may do (docs/servers.md "Node registration"):
 * a wide token dies with the admin who minted it, a wide admin token minted on
 * the Tokens page expires within a year, and the node role's fleet token
 * (`admin:servers:write` without `manage`) may not move, activate or delete a
 * backend server, nor rebind a mode's pools.
 */
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { signValue } from './lib/cookies';
import { sha256Hex } from './lib/crypto';

const modules = import.meta.glob('./**/*.*s');
type T = TestConvex<typeof schema>;
const ADMIN_SIGN_KEY = 'test-admin-sign';

beforeEach(() => {
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', ADMIN_SIGN_KEY);
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
});
afterEach(() => vi.unstubAllEnvs());

async function newAdmin(t: T, username = `op-${Math.random().toString(36).slice(2)}`) {
  return t.run((ctx) =>
    ctx.db.insert('adminUsers', { username, displayName: 'Op', isActive: true, updatedAt: 1 }),
  );
}

/** An admin who can sign in (has a passkey): the last-admin guard needs one besides the target. */
async function operator(t: T) {
  const id = await newAdmin(t);
  await t.run((ctx) =>
    ctx.db.insert('passkeyCredentials', {
      adminUserId: id,
      credentialId: `cred-${id}`,
      publicKey: 'pk',
      counter: 0,
    }),
  );
  return id;
}

async function adminCookie(t: T, adminUserId: Id<'adminUsers'>) {
  const sid = `asid-${Math.random().toString(36).slice(2)}`;
  await t.mutation(internal.sessions.create, { sid, kind: 'admin', adminUserId, ttlMs: 3_600_000 });
  return `fs_admin_session=${await signValue(sid, ADMIN_SIGN_KEY)}`;
}

async function token(
  t: T,
  scopes: string[],
  creator?: Id<'adminUsers'>,
): Promise<{ plaintext: string; creator: Id<'adminUsers'> }> {
  const plaintext = `fsv1_${Math.random().toString(36).slice(2)}${Math.random().toString(36).slice(2)}`;
  const tokenHash = await sha256Hex(plaintext);
  const by = creator ?? (await newAdmin(t));
  await t.run((ctx) =>
    ctx.db.insert('apiTokens', {
      name: 'test',
      tokenHash,
      tokenPrefix: plaintext.slice(0, 12),
      createdByAdminId: by,
      scopes,
      subjectType: 'service',
      updatedAt: 1,
    }),
  );
  return { plaintext, creator: by };
}

const bearer = (plaintext: string) => ({
  authorization: `Bearer ${plaintext}`,
  'content-type': 'application/json',
});

const PANEL = {
  backend: 'remnawave',
  baseUrl: 'https://panel.example.org',
  apiToken: 'panel-token',
};

describe('a wide token dies with its minter', () => {
  test('deactivating the minter ends a wide token; a node register token outlives it', async () => {
    const t = convexTest(schema, modules);
    const by = await newAdmin(t);
    const wide = await token(t, ['admin:servers:read'], by);
    const node = await token(t, ['admin:edges:register'], by);
    const resolve = async (plaintext: string) =>
      t.action(internal.apiTokens.resolveToken, { plaintext });
    expect(await resolve(wide.plaintext)).not.toBeNull();
    const op = await operator(t);
    await t.mutation(internal.admins.setAdminActive, {
      adminUserId: by,
      isActive: false,
      actorAdminId: op,
    });
    expect(await resolve(wide.plaintext)).toBeNull();
    expect(await resolve(node.plaintext)).not.toBeNull();
    // Reactivated, the token works again; the old sessions do not (generation moved).
    const before = (await t.run((ctx) => ctx.db.get(by)))!.sessionGeneration ?? 0;
    expect(before).toBe(1);
    await t.mutation(internal.admins.setAdminActive, {
      adminUserId: by,
      isActive: true,
      actorAdminId: op,
    });
    expect(await resolve(wide.plaintext)).not.toBeNull();
  });

  test('a session opened before deactivation does not come back on reactivation', async () => {
    const t = convexTest(schema, modules);
    const by = await newAdmin(t);
    const op = await operator(t);
    const cookie = await adminCookie(t, by);
    const status = () =>
      t.fetch('/api/v1/admin/backend-servers', { headers: { cookie } }).then((r) => r.status);
    expect(await status()).toBe(200);
    for (const isActive of [false, true])
      await t.mutation(internal.admins.setAdminActive, {
        adminUserId: by,
        isActive,
        actorAdminId: op,
      });
    expect(await status()).toBe(401);
  });
});

describe('minting on the Tokens page', () => {
  async function mint(t: T, cookie: string, scopes: string[], expiresInDays: unknown) {
    return t.fetch('/api/v1/admin/tokens', {
      method: 'POST',
      headers: { cookie, 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'n', scopes, expiresInDays }),
    });
  }

  test('a token with admin scopes needs an expiry of at most a year', async () => {
    const t = convexTest(schema, modules);
    const cookie = await adminCookie(t, await newAdmin(t));
    for (const days of [null, undefined, 366, 0, 1.5]) {
      const res = await mint(t, cookie, ['admin:servers:read'], days);
      expect(res.status).toBe(400);
    }
    expect((await mint(t, cookie, ['admin:servers:read'], 365)).status).toBe(200);
    // Member scopes may still run without an expiry.
    expect((await mint(t, cookie, ['account:read'], null)).status).toBe(200);
    const rows = await t.run((ctx) => ctx.db.query('apiTokens').collect());
    expect(rows).toHaveLength(2);
    expect(rows.find((r) => r.scopes[0] === 'admin:servers:read')!.expiresAt).toBeGreaterThan(
      Date.now() + 364 * 86_400_000,
    );
  });
});

describe('the fleet token on backend servers', () => {
  async function setup() {
    const t = convexTest(schema, modules);
    const fleet = (await token(t, ['admin:servers:read', 'admin:servers:write'])).plaintext;
    const manage = (await token(t, ['admin:servers:manage'])).plaintext;
    const put = (who: string, body: Record<string, unknown>) =>
      t.fetch('/api/v1/admin/backend-servers/by-slug/panel-a', {
        method: 'PUT',
        headers: bearer(who),
        body: JSON.stringify(body),
      });
    const row = () =>
      t.run((ctx) =>
        ctx.db
          .query('backendServers')
          .withIndex('by_slug', (q) => q.eq('slug', 'panel-a'))
          .unique(),
      );
    return { t, fleet, manage, put, row };
  }

  test('creates a row only turned off', async () => {
    const s = await setup();
    expect((await s.put(s.fleet, { ...PANEL, isActive: true })).status).toBe(200);
    expect((await s.row())!.isActive).toBe(false);
  });

  test('may re-send the same row and rename it, never move it, turn it on or reprioritise it', async () => {
    const s = await setup();
    expect((await s.put(s.manage, PANEL)).status).toBe(200);
    expect((await s.row())!.isActive).toBe(true);
    // An identical re-run and a new name pass.
    expect((await s.put(s.fleet, { ...PANEL, name: 'Panel A' })).status).toBe(200);
    expect((await s.row())!.name).toBe('Panel A');
    // Moving the panel, a new credential, priority and on/off are refused.
    for (const change of [
      { baseUrl: 'https://elsewhere.example.org', apiToken: 'x' },
      { apiToken: 'another-token' },
      { priority: 5 },
      { isActive: false },
    ]) {
      const res = await s.put(s.fleet, { ...PANEL, ...change });
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe('auth.forbidden');
    }
    const after = (await s.row())!;
    expect(after.config).toMatchObject({ baseUrl: PANEL.baseUrl, apiToken: PANEL.apiToken });
    expect(after.isActive).toBe(true);
    // The manage token may move it.
    const moved = await s.put(s.manage, {
      ...PANEL,
      baseUrl: 'https://elsewhere.example.org',
      apiToken: 'y',
    });
    expect(moved.status).toBe(200);
  });

  test('may not delete or patch a row by id', async () => {
    const s = await setup();
    await s.put(s.manage, PANEL);
    const id = (await s.row())!._id;
    const del = await s.t.fetch('/api/v1/admin/backend-servers/by-slug/panel-a', {
      method: 'DELETE',
      headers: bearer(s.fleet),
    });
    expect(del.status).toBe(401);
    const patch = await s.t.fetch(`/api/v1/admin/backend-servers/${id}`, {
      method: 'PATCH',
      headers: bearer(s.fleet),
      body: JSON.stringify({ isActive: false }),
    });
    expect(patch.status).toBe(401);
    const delById = await s.t.fetch(`/api/v1/admin/backend-servers/${id}`, {
      method: 'DELETE',
      headers: bearer(s.fleet),
    });
    expect(delById.status).toBe(401);
    expect(await s.row()).not.toBeNull();
  });
});
