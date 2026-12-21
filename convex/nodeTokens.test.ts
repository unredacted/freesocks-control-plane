/// <reference types="vite/client" />
/**
 * A node's own token renews itself (convex/nodeTokens.ts, docs/servers.md
 * "The node's token"), end to end through POST `{slug}/nodes/by-name/{name}/token`:
 * a young token is left alone, an old one gets a successor, the old one stops
 * a day after the successor's first use, a lost answer is dropped at the next
 * renewal, and only a token for this one node renews. Fixtures use `*.example`
 * names only.
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { insertPanelServer } from './lib/edges/testing/fixtures';
import { emptyRes, mockFetch } from './lib/edges/testing/mockFetch';
import { revokeNodeTokens } from './nodeIntents';
import {
  NODE_TOKEN_DAYS,
  NODE_TOKEN_OVERLAP_HOURS,
  NODE_TOKEN_REPLACED_KEEP_DAYS,
  tokenLifetime,
} from '../src/shared/tokenLifetime';

const modules = import.meta.glob('./**/*.*s');
const DAY = 86_400_000;
const NODE = 'sin-direct-2';

beforeEach(() => {
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', 'test-admin-sign');
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
  // The enroll schedules a look at the panel; nothing here needs its answer.
  mockFetch(() => emptyRes(503));
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date('2026-01-01T00:00:00Z'));
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

const advance = (ms: number) => vi.setSystemTime(Date.now() + ms);

async function seed() {
  const t = convexTest(schema, modules);
  const serverId = await insertPanelServer(t);
  await t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.enabled': true } });
  await t.run((ctx) =>
    ctx.db.insert('panelSetups', {
      backendServerId: serverId,
      desired: '{}',
      desiredHash: 'h',
      generation: 1,
      state: 'ready',
      profileName: 'FreeSocks-Config',
      profileUuid: 'profile-1',
      modes: [
        {
          slug: 'privacy',
          name: 'privacy',
          shape: { transport: 'reality', fronting: 'direct' },
          acceptProxyProtocol: false,
          tag: 'PRIVACY',
          groupUuid: 'group-privacy',
          placement: 'bound',
          transport: { uuid: 'in-privacy', port: 8443 },
          family: 'none',
        },
      ],
      templates: [],
      adopted: false,
      gateVersion: 1,
      createdAt: Date.now(),
      updatedAt: Date.now(),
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
  const mintToken = (
    scopes: string[],
    boundary?: { backendServerIds: string[]; nodeNames?: string[] },
  ) =>
    t.action(internal.apiTokens.createToken, {
      name: 'Node role: sin-direct-2 on panel-a (installer)',
      scopes,
      subjectType: 'service',
      createdByAdminId: adminUserId,
      ...(boundary ? { edgeRegistration: boundary } : {}),
    });
  const node = await mintToken(['admin:edges:register'], {
    backendServerIds: [serverId],
    nodeNames: [NODE],
  });
  const { intentId } = await t.mutation(internal.nodeIntents.enroll, {
    backendServerId: serverId,
    name: NODE,
    mode: 'privacy',
    contractVersion: 2,
    observed: {
      management: { address: '192.0.2.10', port: 2222 },
      publicIps: { v4: '203.0.113.10' },
      capabilities: { caddy: false, ipv6: false },
    },
    tokenId: node.id,
  });
  const call = (plaintext: string, method = 'POST', verb = 'token') =>
    t.fetch(`/api/v1/admin/servers/panel-a/nodes/by-name/${NODE}${verb ? `/${verb}` : ''}`, {
      method,
      headers: { authorization: `Bearer ${plaintext}`, 'content-type': 'application/json' },
      body: method === 'GET' ? undefined : '{}',
    });
  const row = (id: Id<'apiTokens'>) => t.run((ctx) => ctx.db.get(id));
  const tokens = () => t.run((ctx) => ctx.db.query('apiTokens').collect());
  const intent = () => t.run((ctx) => ctx.db.get(intentId));
  return { t, serverId, adminUserId, node, intentId, mintToken, call, row, tokens, intent };
}

type Renewal = { renewed: boolean; token?: string; expiresAt: string | null };

const errorCode = async (res: Response) =>
  ((await res.json()) as { error: { code: string } }).error.code;

describe('renewing a node token', () => {
  test('a young token is left alone', async () => {
    const s = await seed();
    advance(10 * DAY);
    const res = await s.call(s.node.plaintext);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ renewed: false, expiresAt: null });
    expect(await s.tokens()).toHaveLength(1);
  });

  test('an old token gets a successor that expires a year out; the old one works until the new one is used', async () => {
    const s = await seed();
    advance(31 * DAY);
    const res = await s.call(s.node.plaintext);
    expect(res.status).toBe(200);
    const body = (await res.json()) as Renewal;
    expect(body.renewed).toBe(true);
    expect(body.token).toMatch(/^fsv1_/);
    expect(Date.parse(body.expiresAt!) - Date.now()).toBeGreaterThanOrEqual(NODE_TOKEN_DAYS * DAY);
    expect(Date.parse(body.expiresAt!) - Date.now()).toBeLessThan(NODE_TOKEN_DAYS * DAY + 1000);

    const all = await s.tokens();
    expect(all).toHaveLength(2);
    const old = all.find((r) => r._id === s.node.id)!;
    const fresh = all.find((r) => r._id !== s.node.id)!;
    expect(fresh).toMatchObject({
      name: old.name,
      scopes: ['admin:edges:register'],
      createdByAdminId: s.adminUserId,
      edgeRegistration: { backendServerIds: [s.serverId], nodeNames: [NODE] },
      renewedFromId: old._id,
    });
    expect(fresh.lastUsedAt).toBeUndefined();
    expect(old.renewedToId).toBe(fresh._id);
    expect(old.replacedAt).toBeUndefined();
    // The node's token list names the successor, so retirement finds it.
    expect((await s.intent())!.tokenIds).toContain(fresh._id);

    // The old token still works (the role may not have saved the new one yet).
    expect((await s.call(s.node.plaintext, 'GET', '')).status).toBe(200);

    // The successor's first use: the old one stops a day later.
    advance(60_000);
    expect((await s.call(body.token!, 'GET', '')).status).toBe(200);
    const replaced = (await s.row(s.node.id))!;
    expect(replaced.replacedAt).toBeGreaterThanOrEqual(Date.now());
    expect(replaced.expiresAt! - replaced.replacedAt!).toBe(NODE_TOKEN_OVERLAP_HOURS * 3_600_000);
    expect((await s.call(s.node.plaintext, 'GET', '')).status).toBe(200);
    // Step past the end the row stores, not the overlap from the test's own clock:
    // the first-use write can land a millisecond after it, and a token is still
    // valid at its exact end.
    vi.setSystemTime(replaced.expiresAt! + 1);
    expect((await s.call(s.node.plaintext, 'GET', '')).status).toBe(401);
    expect((await s.call(body.token!, 'GET', '')).status).toBe(200);

    // Audited as a renewal by the system, the name only.
    const audits = (await s.t.run((ctx) => ctx.db.query('auditLog').collect())).filter(
      (a) => a.action === 'admin.token.renew',
    );
    expect(audits).toHaveLength(1);
    expect(audits[0]).toMatchObject({ actorType: 'system', payload: { name: old.name } });
    const everyAudit = JSON.stringify(await s.t.run((ctx) => ctx.db.query('auditLog').collect()));
    expect(everyAudit).not.toContain(body.token!);
  });

  test('a replaced token shows as replaced and is never flagged', async () => {
    const s = await seed();
    advance(31 * DAY);
    const body = (await (await s.call(s.node.plaintext)).json()) as Renewal;
    advance(60_000);
    await s.call(body.token!, 'GET', '');
    const old = (await s.row(s.node.id))!;
    const life = tokenLifetime({
      scopes: old.scopes,
      expiresAt: old.expiresAt ?? null,
      lastUsedAt: old.lastUsedAt ?? null,
      revokedAt: old.revokedAt ?? null,
      minterActive: true,
      replaced: old.replacedAt !== undefined,
    });
    expect(life).toMatchObject({ status: 'replaced', warning: null });
    // Renewing a replaced token is refused: its successor is the live one.
    const again = await s.call(s.node.plaintext);
    expect(again.status).toBe(409);
    expect(await errorCode(again)).toBe('servers.token_replaced');
  });

  test('a renewal whose answer was lost is dropped at the next renewal', async () => {
    const s = await seed();
    advance(31 * DAY);
    const lost = (await (await s.call(s.node.plaintext)).json()) as Renewal;
    advance(DAY);
    const kept = (await (await s.call(s.node.plaintext)).json()) as Renewal;
    expect(kept.renewed).toBe(true);
    expect(kept.token).not.toBe(lost.token);
    // Two rows: the old token and the one live successor.
    const all = await s.tokens();
    expect(all).toHaveLength(2);
    expect((await s.call(lost.token!, 'GET', '')).status).toBe(401);
    expect((await s.call(kept.token!, 'GET', '')).status).toBe(200);
    const ids = (await s.intent())!.tokenIds ?? [];
    expect(ids).toHaveLength(2);
  });

  test('only a token for this one node renews', async () => {
    const s = await seed();
    advance(31 * DAY);
    const fleet = await s.mintToken(['admin:servers:write', 'admin:servers:read']);
    const two = await s.mintToken(['admin:edges:register'], {
      backendServerIds: [s.serverId],
      nodeNames: [NODE, 'sin-direct-3'],
    });
    for (const tok of [fleet, two]) {
      const res = await s.call(tok.plaintext);
      expect(res.status).toBe(403);
      expect(await errorCode(res)).toBe('servers.token_not_renewable');
    }
    expect(await s.tokens()).toHaveLength(3);
  });

  test("a renamed node's token, which names its old and new names, still renews", async () => {
    const s = await seed();
    advance(31 * DAY);
    // What a rename leaves (lib/backend/nodeRename.ts): the intent under its new
    // name with the old one as a former name, the token naming both.
    await s.t.run(async (ctx) => {
      await ctx.db.patch(s.intentId, { formerNames: ['sin-direct-old'] });
      await ctx.db.patch(s.node.id, {
        edgeRegistration: { backendServerIds: [s.serverId], nodeNames: ['sin-direct-old', NODE] },
      });
    });
    const res = await s.call(s.node.plaintext);
    expect(res.status).toBe(200);
    expect(((await res.json()) as Renewal).renewed).toBe(true);
    const fresh = (await s.tokens()).find((r) => r._id !== s.node.id)!;
    expect(fresh.edgeRegistration?.nodeNames).toEqual(['sin-direct-old', NODE]);
  });

  test('an expired or revoked token is 401', async () => {
    const s = await seed();
    await s.t.run((ctx) => ctx.db.patch(s.node.id, { expiresAt: Date.now() + DAY }));
    advance(2 * DAY);
    expect((await s.call(s.node.plaintext)).status).toBe(401);
  });

  test('retirement revokes a successor the node has not reported with', async () => {
    const s = await seed();
    advance(31 * DAY);
    const body = (await (await s.call(s.node.plaintext)).json()) as Renewal;
    const fresh = (await s.tokens()).find((r) => r._id !== s.node.id)!;
    // Simulate a node list that lost the successor: the chain still reaches it.
    await s.t.run((ctx) => ctx.db.patch(s.intentId, { tokenIds: [s.node.id] }));
    const revoked = await s.t.run(async (ctx) =>
      revokeNodeTokens(ctx, (await ctx.db.get(s.intentId))!, Date.now()),
    );
    expect(revoked).toBe(2);
    expect((await s.row(fresh._id))!.revokedAt).toBeDefined();
    expect((await s.call(body.token!, 'GET', '')).status).toBe(401);
  });

  test('the daily sweep deletes a replaced token a while after', async () => {
    const s = await seed();
    advance(31 * DAY);
    const body = (await (await s.call(s.node.plaintext)).json()) as Renewal;
    advance(60_000);
    await s.call(body.token!, 'GET', '');
    advance(NODE_TOKEN_REPLACED_KEEP_DAYS * DAY - DAY);
    await s.t.mutation(internal.nodeEnroll.sweep, {});
    expect(await s.row(s.node.id)).not.toBeNull();
    advance(2 * DAY);
    expect(await s.t.mutation(internal.nodeEnroll.sweep, {})).toMatchObject({
      replacedTokens: 1,
    });
    expect(await s.row(s.node.id)).toBeNull();
    expect((await s.call(body.token!, 'GET', '')).status).toBe(200);
  });
});
