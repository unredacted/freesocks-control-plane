/// <reference types="vite/client" />
/**
 * The one-line node installer's codes, end to end through the HTTP routes
 * (docs/servers.md "Installing a node with one line"): an admin makes a code,
 * the installer trades it once for the node role's bounded token. Unknown, used
 * and expired codes are refused; of two exchanges at once one wins; the exchange
 * is throttled per IP; the code never lands in the database or the audit log.
 * Fixtures use `*.example` names only.
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import { insertPanelServer } from './lib/edges/testing/fixtures';
import { signValue } from './lib/cookies';
import { sha256Hex } from './lib/crypto';
import { ENROLL_CODE_KEEP_MS } from './lib/nodeEnrollCode';
import { RATE_LIMIT_DEFAULTS } from './lib/rateLimitPolicy';

const modules = import.meta.glob('./**/*.*s');
const ORIGIN = 'https://fcp.example';

beforeEach(() => {
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', 'test-admin-sign');
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
  vi.stubEnv('WEBAUTHN_ORIGIN', ORIGIN);
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

const mode = (slug: string, transport: 'reality' | 'ws', fronting: 'direct' | 'edge-l7') => ({
  slug,
  name: slug,
  shape: { transport, fronting },
  acceptProxyProtocol: false,
  tag: slug.toUpperCase(),
  groupUuid: `group-${slug}`,
  placement: 'bound' as const,
  transport: { uuid: `in-${slug}`, port: 8443 },
  family: 'none' as const,
});

async function seed() {
  const t = convexTest(schema, modules);
  const serverId = await insertPanelServer(t);
  await t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.enabled': true } });
  const now = Date.now();
  await t.run((ctx) =>
    ctx.db.insert('panelSetups', {
      backendServerId: serverId,
      desired: '{}',
      desiredHash: 'h',
      generation: 1,
      state: 'ready',
      profileName: 'FreeSocks-Config',
      profileUuid: 'profile-1',
      modes: [mode('privacy', 'reality', 'direct'), mode('freedom-ws', 'ws', 'edge-l7')],
      templates: [],
      adopted: false,
      gateVersion: 1,
      createdAt: now,
      updatedAt: now,
    }),
  );
  const adminUserId = await t.run((ctx) =>
    ctx.db.insert('adminUsers', {
      username: 'op',
      displayName: 'Op',
      isActive: true,
      updatedAt: Date.now(),
    }),
  );
  const sid = `asid-${Math.random().toString(36).slice(2)}`;
  await t.mutation(internal.sessions.create, { sid, kind: 'admin', adminUserId, ttlMs: 3_600_000 });
  const cookie = `fs_admin_session=${await signValue(sid, 'test-admin-sign')}`;
  const admin = (method: string, path: string, body?: unknown, headers: HeadersInit = { cookie }) =>
    t.fetch(`/api/v1/admin/servers/panel-a/${path}`, {
      method,
      headers: { ...headers, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  const mint = async (
    body: Record<string, unknown> = { mode: 'privacy', name: 'sin-direct-2' },
  ) => {
    const res = await admin('POST', 'nodes/enroll-codes', body);
    expect(res.status).toBe(200);
    return (await res.json()) as { id: string; code: string; expiresAt: string };
  };
  const exchange = (code: unknown) =>
    t.fetch('/api/v1/node-enroll/exchange', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ code }),
    });
  const audits = (action: string) =>
    t.run((ctx) =>
      ctx.db
        .query('auditLog')
        .collect()
        .then((rows) => rows.filter((r) => r.action === action)),
    );
  return { t, serverId, adminUserId, admin, mint, exchange, audits };
}

const errorCode = async (res: Response) =>
  ((await res.json()) as { error: { code: string } }).error.code;

describe('making a code', () => {
  test('answers the code once and stores only its keyed hash', async () => {
    const s = await seed();
    const minted = await s.mint({
      mode: 'freedom-ws',
      name: 'ams-ws-1',
      acmeEmail: 'ops@example.org',
      publicAddress: '203.0.113.7',
    });
    expect(minted.code).toMatch(/^FSE-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
    const expires = Date.parse(minted.expiresAt) - Date.now();
    expect(expires).toBeGreaterThan(29 * 60_000);
    expect(expires).toBeLessThanOrEqual(30 * 60_000);
    const rows = await s.t.run((ctx) => ctx.db.query('nodeEnrollCodes').collect());
    expect(rows).toHaveLength(1);
    const raw = JSON.stringify(rows);
    expect(raw).not.toContain(minted.code);
    expect(raw).not.toContain(minted.code.replace(/-/g, ''));
    expect(rows[0]!.codeHash).not.toBe(await sha256Hex(minted.code));
    expect(rows[0]).toMatchObject({
      nodeName: 'ams-ws-1',
      mode: 'freedom-ws',
      acmeEmail: 'ops@example.org',
      publicAddress: '203.0.113.7',
    });
    const [audit] = await s.audits('admin.node_enroll_code.mint');
    expect(audit!.payload).toEqual({
      backendSlug: 'panel-a',
      name: 'ams-ws-1',
      mode: 'freedom-ws',
      withEmail: true,
      withAddress: true,
    });
    expect(JSON.stringify(audit)).not.toContain(minted.code);
  });

  test('a new code for the same node replaces the unused one', async () => {
    const s = await seed();
    const first = await s.mint();
    const second = await s.mint();
    expect(await errorCode(await s.exchange(first.code))).toBe('node_enroll.unknown');
    expect((await s.exchange(second.code)).status).toBe(200);
  });

  test('refuses what the node role would refuse', async () => {
    const s = await seed();
    const post = (body: unknown) => s.admin('POST', 'nodes/enroll-codes', body);
    const bad = async (body: unknown, status: number, code: string) => {
      const res = await post(body);
      expect(res.status).toBe(status);
      expect(await errorCode(res)).toBe(code);
    };
    await bad({ mode: 'privacy', name: 'Bad_Name' }, 400, 'validation');
    await bad(
      { mode: 'privacy', name: 'ok-name', acmeEmail: 'ops@example.org' },
      400,
      'validation',
    );
    await bad(
      { mode: 'freedom-ws', name: 'ok-name', acmeEmail: 'not-an-email' },
      400,
      'validation',
    );
    await bad(
      { mode: 'privacy', name: 'ok-name', publicAddress: '2001:db8::1' },
      400,
      'validation',
    );
    await bad({ mode: 'nope', name: 'ok-name' }, 409, 'servers.mode_unknown');
    await s.t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.enabled': false } });
    await bad({ mode: 'privacy', name: 'ok-name' }, 403, 'servers.manage_disabled');
    expect(await s.t.run((ctx) => ctx.db.query('nodeEnrollCodes').collect())).toEqual([]);
  });

  test('needs an admin session; a token is refused', async () => {
    const s = await seed();
    const minted = await s.t.action(internal.apiTokens.createToken, {
      name: 'fleet',
      scopes: ['admin:servers:write', 'admin:servers:read'],
      subjectType: 'service',
      createdByAdminId: s.adminUserId,
    });
    const bearer = { authorization: `Bearer ${minted.plaintext}` };
    const res = await s.admin(
      'POST',
      'nodes/enroll-codes',
      { mode: 'privacy', name: 'x-y-z' },
      bearer,
    );
    expect(res.status).toBe(403);
    expect(await errorCode(res)).toBe('auth.forbidden');
    const read = await s.t.action(internal.apiTokens.createToken, {
      name: 'read',
      scopes: ['admin:servers:read'],
      subjectType: 'service',
      createdByAdminId: s.adminUserId,
    });
    const res2 = await s.admin(
      'POST',
      'nodes/enroll-codes',
      { mode: 'privacy', name: 'x-y-z' },
      { authorization: `Bearer ${read.plaintext}` },
    );
    expect(res2.status).toBe(401);
  });
});

describe('the exchange', () => {
  test('trades the code once for the bounded node token', async () => {
    const s = await seed();
    const minted = await s.mint({
      mode: 'freedom-ws',
      name: 'ams-ws-1',
      acmeEmail: 'ops@example.org',
    });
    // Forgiving: lowercase, no hyphens, O for 0 and L for 1 read as typed.
    const typed = minted.code.toLowerCase().replace(/-/g, ' ');
    const res = await s.exchange(typed);
    expect(res.status).toBe(200);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = (await res.json()) as {
      enrollContractVersion: number;
      vars: Record<string, string>;
    };
    expect(body.enrollContractVersion).toBe(1);
    expect(Object.keys(body.vars).sort()).toEqual([
      'fcp_api_token',
      'fcp_api_url',
      'fcp_remnawave_panel_slug',
      'node_mode',
      'node_name',
      'remnawave_caddy_email',
    ]);
    expect(body.vars).toMatchObject({
      fcp_api_url: ORIGIN,
      fcp_remnawave_panel_slug: 'panel-a',
      node_mode: 'freedom-ws',
      node_name: 'ams-ws-1',
      remnawave_caddy_email: 'ops@example.org',
    });
    // The same token "With Ansible" mints: the register scope, this backend + name.
    const tokens = await s.t.run((ctx) => ctx.db.query('apiTokens').collect());
    expect(tokens).toHaveLength(1);
    expect(tokens[0]).toMatchObject({
      name: 'Node role: ams-ws-1 on panel-a (installer)',
      scopes: ['admin:edges:register'],
      subjectType: 'service',
      createdByAdminId: s.adminUserId,
      edgeRegistration: { backendServerIds: [s.serverId], nodeNames: ['ams-ws-1'] },
    });
    // A year out: each role run renews it (convex/nodeTokens.ts).
    expect(tokens[0]!.expiresAt).toBeGreaterThan(Date.now() + 364 * 86_400_000);
    expect(tokens[0]!.expiresAt).toBeLessThanOrEqual(Date.now() + 365 * 86_400_000);
    const resolved = await s.t.action(internal.apiTokens.resolveToken, {
      plaintext: body.vars.fcp_api_token!,
    });
    expect(resolved?.id).toBe(tokens[0]!._id);
    // The dialog's view says used; the audit names no code and no token.
    const view = await s.admin('GET', `nodes/enroll-codes/${minted.id}`);
    expect(await view.json()).toMatchObject({ state: 'used', name: 'ams-ws-1' });
    const [audit] = await s.audits('admin.node_enroll_code.exchange');
    expect(audit!.payload).toEqual({
      backendSlug: 'panel-a',
      name: 'ams-ws-1',
      mode: 'freedom-ws',
    });
    const everyAudit = JSON.stringify(await s.t.run((ctx) => ctx.db.query('auditLog').collect()));
    expect(everyAudit).not.toContain(minted.code);
    expect(everyAudit).not.toContain(body.vars.fcp_api_token!);
    expect(await s.audits('admin.token.mint')).toHaveLength(1);
  });

  test('a used code is refused', async () => {
    const s = await seed();
    const { code } = await s.mint();
    expect((await s.exchange(code)).status).toBe(200);
    const again = await s.exchange(code);
    expect(again.status).toBe(409);
    expect(await errorCode(again)).toBe('node_enroll.used');
    expect(await s.t.run((ctx) => ctx.db.query('apiTokens').collect())).toHaveLength(1);
  });

  test('a code made by an admin since deactivated is dead', async () => {
    const s = await seed();
    const { code } = await s.mint();
    await s.t.run((ctx) => ctx.db.patch(s.adminUserId, { isActive: false }));
    const res = await s.exchange(code);
    expect(await errorCode(res)).toBe('node_enroll.unknown');
    expect(await s.t.run((ctx) => ctx.db.query('apiTokens').collect())).toEqual([]);
  });

  test('an expired code is refused, and says so in the dialog', async () => {
    const s = await seed();
    const minted = await s.mint();
    await s.t.run(async (ctx) => {
      const row = (await ctx.db.query('nodeEnrollCodes').first())!;
      await ctx.db.patch(row._id, { expiresAt: Date.now() - 1 });
    });
    const res = await s.exchange(minted.code);
    expect(res.status).toBe(410);
    expect(await errorCode(res)).toBe('node_enroll.expired');
    const view = await s.admin('GET', `nodes/enroll-codes/${minted.id}`);
    expect(await view.json()).toMatchObject({ state: 'expired', usedAt: null });
    expect(await s.t.run((ctx) => ctx.db.query('apiTokens').collect())).toEqual([]);
  });

  test('a wrong or malformed code is unknown; no code is a validation error', async () => {
    const s = await seed();
    await s.mint();
    const wrong = await s.exchange('FSE-0000-0000');
    expect(wrong.status).toBe(404);
    expect(await errorCode(wrong)).toBe('node_enroll.unknown');
    expect(await errorCode(await s.exchange('hello'))).toBe('node_enroll.unknown');
    const none = await s.exchange(42);
    expect(none.status).toBe(400);
    expect(await errorCode(none)).toBe('validation');
    expect(await s.t.run((ctx) => ctx.db.query('apiTokens').collect())).toEqual([]);
  });

  test('of two exchanges at once, exactly one wins', async () => {
    const s = await seed();
    const { code } = await s.mint();
    const [a, b] = await Promise.all([s.exchange(code), s.exchange(code)]);
    expect([a.status, b.status].sort()).toEqual([200, 409]);
    expect(await s.t.run((ctx) => ctx.db.query('apiTokens').collect())).toHaveLength(1);
  });

  test('is throttled per client', async () => {
    const s = await seed();
    const { max } = RATE_LIMIT_DEFAULTS['node.enroll.exchange'];
    for (let i = 0; i < max; i++) expect((await s.exchange('FSE-0000-0000')).status).toBe(404);
    const { code } = await s.mint();
    const limited = await s.exchange(code);
    expect(limited.status).toBe(429);
    expect(await errorCode(limited)).toBe('rate_limit.exceeded');
    // The throttled try did not use the code up.
    const row = await s.t.run((ctx) => ctx.db.query('nodeEnrollCodes').first());
    expect(row!.usedAt).toBeUndefined();
  });

  test('without a pepper nothing is made or exchanged', async () => {
    const s = await seed();
    vi.stubEnv('ACCOUNT_ID_PEPPER', '');
    const res = await s.admin('POST', 'nodes/enroll-codes', { mode: 'privacy', name: 'ok-name' });
    expect(res.status).toBe(503);
    expect(await errorCode(res)).toBe('node_enroll.unavailable');
    const ex = await s.exchange('FSE-0000-0000');
    expect(ex.status).toBe(503);
  });
});

describe('the code view and retention', () => {
  test('a waiting code; another backend never sees it', async () => {
    const s = await seed();
    const minted = await s.mint();
    const view = await s.admin('GET', `nodes/enroll-codes/${minted.id}`);
    const body = (await view.json()) as Record<string, unknown>;
    expect(body).toMatchObject({
      state: 'waiting',
      name: 'sin-direct-2',
      mode: 'privacy',
      usedAt: null,
    });
    expect(JSON.stringify(body)).not.toContain(minted.code);
    await insertPanelServer(s.t, { slug: 'panel-b' });
    const other = await s.t.query(internal.nodeEnroll.status, { slug: 'panel-b', id: minted.id });
    expect(other).toBeNull();
    expect((await s.admin('GET', 'nodes/enroll-codes/nope')).status).toBe(404);
  });

  test('the sweep drops codes a week after they expired', async () => {
    const s = await seed();
    await s.mint({ mode: 'privacy', name: 'old-node' });
    await s.mint({ mode: 'privacy', name: 'new-node' });
    await s.t.run(async (ctx) => {
      const old = (await ctx.db.query('nodeEnrollCodes').collect()).find(
        (r) => r.nodeName === 'old-node',
      )!;
      await ctx.db.patch(old._id, { expiresAt: Date.now() - ENROLL_CODE_KEEP_MS - 1 });
    });
    expect(await s.t.mutation(internal.nodeEnroll.sweep, {})).toMatchObject({ removed: 1 });
    const left = await s.t.run((ctx) => ctx.db.query('nodeEnrollCodes').collect());
    expect(left.map((r) => r.nodeName)).toEqual(['new-node']);
  });
});

describe('a separate node API origin', () => {
  const NODES = 'https://nodes.fcp.example';
  const viaNodeSite = { 'x-fcp-node-origin': '1' };

  test('the exchange and the script answer only through it, and name it', async () => {
    vi.stubEnv('FCP_NODE_API_ORIGIN', `${NODES}/`);
    const s = await seed();
    const { code } = await s.mint();
    // Through the member-facing origin (no marker): refused, the code unspent.
    const wrong = await s.exchange(code);
    expect(wrong.status).toBe(421);
    expect(await errorCode(wrong)).toBe('node_enroll.wrong_origin');
    expect((await s.t.fetch('/install/node.sh')).status).toBe(421);
    // Through the node site: answered, pointing the role at the node origin.
    const ok = await s.t.fetch('/api/v1/node-enroll/exchange', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...viaNodeSite },
      body: JSON.stringify({ code }),
    });
    expect(ok.status).toBe(200);
    expect(((await ok.json()) as { vars: { fcp_api_url: string } }).vars.fcp_api_url).toBe(NODES);
    const script = await s.t.fetch('/install/node.sh', { headers: viaNodeSite });
    expect(await script.text()).toContain(`FCP_URL='${NODES}'`);
  });

  test("the code's answer carries the script's address and hash, matching what is served", async () => {
    vi.stubEnv('FCP_NODE_API_ORIGIN', NODES);
    const s = await seed();
    const res = await s.admin('POST', 'nodes/enroll-codes', {
      mode: 'privacy',
      name: 'sin-direct-9',
    });
    const minted = (await res.json()) as { installer: { url: string; sha256: string } };
    expect(minted.installer.url).toBe(`${NODES}/install/node.sh`);
    const served = await (await s.t.fetch('/install/node.sh', { headers: viaNodeSite })).text();
    expect(minted.installer.sha256).toBe(await sha256Hex(served));
  });

  test('an http origin off loopback is not used', async () => {
    vi.stubEnv('FCP_NODE_API_ORIGIN', 'http://nodes.fcp.example');
    const s = await seed();
    const { code } = await s.mint();
    expect((await s.exchange(code)).status).toBe(200);
  });
});

describe('the installer script route', () => {
  test('serves the script for this FCP, not cached', async () => {
    const s = await seed();
    const res = await s.t.fetch('/install/node.sh');
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toContain('text/x-shellscript');
    expect(res.headers.get('cache-control')).toBe('no-store');
    const text = await res.text();
    expect(text.startsWith('#!/bin/sh\n')).toBe(true);
    expect(text).toContain(`FCP_URL='${ORIGIN}'`);
  });
});
