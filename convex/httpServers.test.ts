/// <reference types="vite/client" />
/**
 * Server management, read half: backend observation (`backendObserve`) and the
 * admin surface over it (`/api/v1/admin/servers/*`).
 *
 *  - DORMANT by default: the healthcheck makes no observation call until
 *    `servers.manage.observe` is on, and a failing look never marks the
 *    instance unhealthy nor stores the provider's message.
 *  - The caches follow the backend: a row the backend stopped listing is deleted,
 *    a moved change token is stamped (a token made with another key is not).
 *  - NOTHING secret is stored or served: no private key, short id, client or
 *    certificate, in any `backend*` row, any response, or any audit row.
 *  - Auth: read scope for the tree, settings scope for the switches; the
 *    sealing policy covers every verb.
 *
 * Fixtures use RFC 5737 addresses and `*.example` names only.
 */
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import { signValue } from './lib/cookies';
import { sha256Hex } from './lib/crypto';
import { routePolicy } from '../src/shared/crypto/envelope';
import {
  AddressView,
  PlacementValidation,
  ServerConfigView,
  ServerSummary,
  ServerTree,
} from '../src/shared/contracts/servers';
import { scopeFor } from './httpServers';
import { registrationBoundaryOf } from './lib/adminHttp';
import type { Id } from './_generated/dataModel';
import {
  FIXTURE_NODE,
  FIXTURE_RELAY_SLUG,
  insertPanelServer,
  realityListener,
  registerRelay,
} from './lib/edges/testing/fixtures';
import { readHealth } from './lib/serverLoad';

const modules = import.meta.glob('./**/*.*s');
const ADMIN_SIGN_KEY = 'test-admin-sign';
type T = TestConvex<typeof schema>;

const PRIVATE_KEY = btoa(String.fromCharCode(...new Uint8Array(32).fill(5)))
  .replace(/\+/g, '-')
  .replace(/\//g, '_')
  .replace(/=+$/, '');
const SECRETS = [PRIVATE_KEY, 'deadbeef00112233', 'client-uuid-1', 'CERT_PEM_BODY'];

beforeEach(() => {
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', ADMIN_SIGN_KEY);
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

// --- a mutable fake backend --------------------------------------------------------------------

interface FakePanel {
  names: string[];
  shortIds: string[];
  /** The REALITY transport's `minClientVer` (absent: not set). */
  minClientVer?: string;
  hosts: Record<string, unknown>[];
  nodes: Record<string, unknown>[];
  fail: boolean;
  calls: string[];
}

const newPanel = (): FakePanel => ({
  names: ['a.example', 'b.example'],
  shortIds: ['deadbeef00112233'],
  hosts: [
    {
      uuid: 'h-1',
      remark: 'node-one-reality',
      address: '192.0.2.10',
      port: 443,
      sni: 'a.example',
      fingerprint: 'chrome',
      inbound: { configProfileUuid: 'p-1', configProfileInboundUuid: 'i-reality' },
    },
    {
      uuid: 'h-orphan',
      remark: 'points-nowhere',
      address: '192.0.2.99',
      port: 443,
      inbound: { configProfileUuid: 'p-1', configProfileInboundUuid: 'i-unserved' },
    },
  ],
  nodes: [
    {
      uuid: 'n-1',
      name: 'node-one',
      address: '192.0.2.10',
      port: 2222,
      countryCode: 'NL',
      isConnected: true,
      isDisabled: false,
      usersOnline: 4,
      configProfile: {
        activeConfigProfileUuid: 'p-1',
        activeInbounds: [{ uuid: 'i-reality', tag: 'reality-in' }],
      },
    },
  ],
  fail: false,
  calls: [],
});

function installPanel(panel: FakePanel) {
  const profile = () => ({
    uuid: 'p-1',
    name: 'Default',
    config: {
      inbounds: [
        {
          tag: 'reality-in',
          port: 443,
          protocol: 'vless',
          settings: { clients: [{ id: 'client-uuid-1' }], decryption: 'none' },
          streamSettings: {
            network: 'tcp',
            security: 'reality',
            realitySettings: {
              target: 'target.example:443',
              serverNames: panel.names,
              privateKey: PRIVATE_KEY,
              shortIds: panel.shortIds,
              ...(panel.minClientVer !== undefined ? { minClientVer: panel.minClientVer } : {}),
            },
          },
        },
        {
          tag: 'unserved-in',
          port: 8443,
          protocol: 'trojan',
          settings: { clients: [] },
          streamSettings: {
            security: 'tls',
            tlsSettings: {
              serverName: 'c.example',
              certificates: [{ certificate: ['CERT_PEM_BODY'] }],
            },
          },
        },
      ],
    },
    inbounds: [
      { uuid: 'i-reality', tag: 'reality-in' },
      { uuid: 'i-unserved', tag: 'unserved-in' },
    ],
  });
  const json = (o: unknown) =>
    new Response(JSON.stringify({ response: o }), {
      headers: { 'content-type': 'application/json' },
    });
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL) => {
      const path = new URL(typeof input === 'string' ? input : input.toString()).pathname;
      panel.calls.push(path);
      if (panel.fail) return new Response(`boom ${PRIVATE_KEY}`, { status: 500 });
      if (path === '/api/nodes') return json(panel.nodes);
      if (path === '/api/hosts') return json(panel.hosts);
      if (path === '/api/internal-squads')
        return json({
          internalSquads: [
            {
              uuid: 's-1',
              name: 'free',
              inbounds: [{ uuid: 'i-reality', tag: 'reality-in' }],
              info: { membersCount: 3 },
            },
            { uuid: 's-empty', name: 'empty-squad', inbounds: [] },
          ],
        });
      if (path === '/api/config-profiles') return json({ configProfiles: [profile()] });
      if (path === '/api/config-profiles/p-1') return json(profile());
      // The healthcheck's own probes: healthy, nothing of interest.
      return json({});
    }),
  );
}

async function adminCookie(t: T) {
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
  return `fs_admin_session=${await signValue(sid, ADMIN_SIGN_KEY)}`;
}

/** An `fsv1_` token with `scopes`, optionally confined to a registration boundary. */
async function token(
  t: T,
  scopes: string[],
  edgeRegistration?: { backendServerIds: Id<'backendServers'>[]; nodeNames?: string[] },
): Promise<string> {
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
      ...(edgeRegistration ? { edgeRegistration } : {}),
      updatedAt: Date.now(),
    });
  });
  return plaintext;
}

async function seed() {
  const t = convexTest(schema, modules);
  const serverId = await insertPanelServer(t);
  const cookie = await adminCookie(t);
  const panel = newPanel();
  installPanel(panel);
  const call = (
    method: string,
    path: string,
    body?: unknown,
    headers: Record<string, string> = {},
  ) =>
    t.fetch(`/api/v1/admin/servers/${path}`, {
      method,
      headers: { cookie, 'content-type': 'application/json', ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  return { t, serverId, cookie, panel, call };
}

const allPanelRows = (t: T) =>
  t.run(async (ctx) => ({
    nodes: await ctx.db.query('panelNodes').collect(),
    profiles: await ctx.db.query('panelProfiles').collect(),
    hosts: await ctx.db.query('panelHosts').collect(),
    squads: await ctx.db.query('panelSquads').collect(),
    state: await ctx.db.query('panelObserveState').collect(),
  }));

describe('backend observation', () => {
  test('dormant by default: the healthcheck makes no observation call', async () => {
    const { t, panel } = await seed();
    await t.action(internal.backendServers.healthcheck, {});
    expect(panel.calls).not.toContain('/api/config-profiles');
    // The node-load snapshot reads the Hosts once, for a count per group
    // (`remnawaveNodeStats.hostCount`): none of them is stored.
    expect(panel.calls.filter((c) => c === '/api/hosts')).toHaveLength(1);
    const rows = await allPanelRows(t);
    expect(rows.state).toEqual([]);
    expect(rows.hosts).toEqual([]);
  });

  test('switched on, the healthcheck fills the caches', async () => {
    const { t, panel } = await seed();
    await t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.observe': true } });
    await t.action(internal.backendServers.healthcheck, {});
    expect(panel.calls).toContain('/api/config-profiles/p-1');
    const rows = await allPanelRows(t);
    expect(rows.nodes.map((n) => n.name)).toEqual(['node-one']);
    expect(rows.profiles[0].inbounds.map((i) => i.tag)).toEqual(['reality-in', 'unserved-in']);
    expect(rows.hosts).toHaveLength(2);
    expect(rows.squads.map((s) => s.name).sort()).toEqual(['empty-squad', 'free']);
    expect(rows.state[0]).toMatchObject({
      ok: true,
      counts: { nodes: 1, profiles: 1, hosts: 2, squads: 2 },
    });
  });

  test('no secret is stored', async () => {
    const { t, serverId } = await seed();
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    const blob = JSON.stringify(await allPanelRows(t));
    for (const s of SECRETS) expect(blob).not.toContain(s);
    expect(blob).not.toContain('clients');
  });

  test('the caches follow the backend, and a moved change token is stamped', async () => {
    const { t, serverId, panel } = await seed();
    const look = () => t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    await look();
    let rows = await allPanelRows(t);
    const token0 = rows.profiles[0].changeToken;
    expect(rows.profiles[0].tokenChangedAt).toBeUndefined();

    // Nothing changed: nothing is stamped.
    await look();
    rows = await allPanelRows(t);
    expect(rows.profiles[0].changeToken).toBe(token0);
    expect(rows.profiles[0].tokenChangedAt).toBeUndefined();

    // A secret-only change (short ids) moves the token but not the shape hash.
    const shape0 = rows.profiles[0].shapeHash;
    panel.shortIds = ['ffffffff00000000'];
    panel.hosts = panel.hosts.slice(0, 1);
    await look();
    rows = await allPanelRows(t);
    expect(rows.profiles[0].changeToken).not.toBe(token0);
    expect(rows.profiles[0].shapeHash).toBe(shape0);
    expect(rows.profiles[0].tokenChangedAt).toBeGreaterThan(0);
    // The Host the backend stopped listing is gone.
    expect(rows.hosts.map((h) => h.hostUuid)).toEqual(['h-1']);
  });

  test('a token made with another key is a new baseline, not a change', async () => {
    const { t, serverId } = await seed();
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    vi.stubEnv('ACCOUNT_ID_PEPPER', 'another-deployment');
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    const [p] = (await allPanelRows(t)).profiles;
    expect(p.tokenChangedAt).toBeUndefined();
  });

  test('a failing look keeps the last snapshot, stores a code word, and never the message', async () => {
    const { t, serverId, panel } = await seed();
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    panel.fail = true;
    await expect(
      t.action(internal.backendObserve.refresh, { backendServerId: serverId }),
    ).rejects.toThrow(/panel_read_failed/);
    const rows = await allPanelRows(t);
    expect(rows.nodes).toHaveLength(1);
    expect(rows.state[0]).toMatchObject({ ok: false, errorCode: 'servers.observe_failed' });
    expect(rows.state[0].observedAt).toBeGreaterThan(0);
    expect(JSON.stringify(rows.state)).not.toContain(PRIVATE_KEY);
  });

  test('a failing look inside the healthcheck does not mark the instance unhealthy', async () => {
    const { t, serverId, panel } = await seed();
    await t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.observe': true } });
    const real = globalThis.fetch;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: string | URL) => {
        const path = new URL(typeof input === 'string' ? input : input.toString()).pathname;
        if (path.startsWith('/api/config-profiles')) return new Response('x', { status: 500 });
        return real(input as never);
      }),
    );
    void panel;
    const out = await t.action(internal.backendServers.healthcheck, {});
    expect(out).toEqual({ checked: 1, healthy: 1 });
    const okAt = await t.run(
      async (ctx) => (await readHealth(ctx.db, (await ctx.db.get(serverId))!)).lastHealthOkAt,
    );
    expect(okAt).toBeGreaterThan(0);
  });

  test('an Outline instance has nothing to observe', async () => {
    const { t } = await seed();
    const outline = await insertPanelServer(t, { slug: 'outline-a', backend: 'outline' });
    await expect(
      t.action(internal.backendObserve.refresh, { backendServerId: outline }),
    ).rejects.toThrow(/unsupported_backend/);
  });
});

describe('/api/v1/admin/servers', () => {
  test('the tree shows what already exists: node -> profile -> transports -> Hosts + mode groups', async () => {
    const { call } = await seed();
    const res = await call('POST', 'panel-a/refresh');
    expect(res.status).toBe(200);
    const tree = ServerTree.parse(await res.json());
    expect(tree.state.ok).toBe(true);
    const [node] = tree.nodes;
    expect(node).toMatchObject({ name: 'node-one', online: true, usersOnline: 4 });
    expect(node.profile).toMatchObject({ name: 'Default', transportCount: 2 });
    // Only the transports the node SERVES hang off it.
    expect(node.transports.map((i) => i.tag)).toEqual(['reality-in']);
    expect(node.transports[0]).toMatchObject({
      security: 'reality',
      serverNames: ['a.example', 'b.example'],
      realityTarget: 'target.example:443',
      realityPublicKeyMismatch: false,
    });
    expect(node.transports[0].realityPublicKey).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(node.transports[0].addresses.map((h) => h.remark)).toEqual(['node-one-reality']);
    expect(node.transports[0].modeGroups).toEqual([{ groupUuid: 's-1', name: 'free' }]);
    // A Host on a transport no node serves is what an operator must notice.
    expect(tree.unattached).toEqual({ profiles: [], addresses: ['points-nowhere'] });
    // GET serves the same thing from the cache, with no backend call.
    const cached = ServerTree.parse(await (await call('GET', 'panel-a/tree')).json());
    expect(cached.nodes[0].transports[0].serverNames).toEqual(['a.example', 'b.example']);
  });

  test("an operator's own front is marked left out once the node is bound to its origin, never before, by its Host", async () => {
    const { t, serverId, panel, call } = await seed();
    const reality = { configProfileUuid: 'p-1', configProfileInboundUuid: 'i-reality' };
    // A load balancer the operator built by hand, in front of the node, and a
    // Host that dials the node itself under the same remark (a backend does
    // not keep remarks unique).
    panel.hosts.push(
      { uuid: 'h-front', remark: 'old-lb', address: '198.51.100.20', port: 443, inbound: reality },
      { uuid: 'h-twin', remark: 'old-lb', address: '192.0.2.10', port: 443, inbound: reality },
    );
    const { relayId } = await registerRelay(t, { listeners: [realityListener()] });
    // What a look at the node's Hosts records of it (names and Host uuids).
    await t.mutation(internal.edgeHostHides.noteFronts, {
      relayId,
      remarks: ['old-lb'],
      hostUuids: ['h-front'],
    });
    const frontsOf = (tree: ServerTree) =>
      Object.fromEntries(
        tree.nodes[0]!.transports[0]!.addresses.map((a) => [a.addressUuid, a.operatorFront]),
      );

    // A guided setup binds the node only at go-live: until then members are
    // served the raw body, the front included.
    const binding = await t.run(async (ctx) => {
      const b = await ctx.db
        .query('edgeDeliveryBindings')
        .withIndex('by_server_node', (q) =>
          q.eq('backendServerId', serverId).eq('nodeName', FIXTURE_NODE),
        )
        .unique();
      await ctx.db.patch(b!._id, { state: 'released' });
      return b!;
    });
    expect(binding.relaySlug).toBe(FIXTURE_RELAY_SLUG);
    let tree = ServerTree.parse(await (await call('POST', 'panel-a/refresh')).json());
    expect(frontsOf(tree)).toEqual({ 'h-1': false, 'h-front': false, 'h-twin': false });

    // Bound: the member render leaves the front out, and only the front.
    await t.run((ctx) => ctx.db.patch(binding._id, { state: 'active' }));
    tree = ServerTree.parse(await (await call('GET', 'panel-a/tree')).json());
    expect(frontsOf(tree)).toEqual({ 'h-1': false, 'h-front': true, 'h-twin': false });
    // The backend-wide list has no node to judge by.
    expect(tree.addresses.every((a) => !a.operatorFront)).toBe(true);
    // How many of the node's keys still hold it, once counted for this claim.
    expect(tree.nodes[0]!.frontKeys).toBeNull();
    const claimedAt = (await t.run((ctx) => ctx.db.get(binding._id)))!.updatedAt;
    await t.run((ctx) =>
      ctx.db.patch(relayId, {
        frontKeys: { at: Date.now(), since: claimedAt, stale: 40, total: 120 },
      }),
    );
    tree = ServerTree.parse(await (await call('GET', 'panel-a/tree')).json());
    expect(tree.nodes[0]!.frontKeys).toEqual({ stale: 40, total: 120 });
    // A count made for an earlier claim says nothing about this one.
    await t.run((ctx) =>
      ctx.db.patch(relayId, {
        frontKeys: { at: Date.now(), since: claimedAt - 1, stale: 40, total: 120 },
      }),
    );
    tree = ServerTree.parse(await (await call('GET', 'panel-a/tree')).json());
    expect(tree.nodes[0]!.frontKeys).toBeNull();

    // A record from before Host uuids were kept matches by remark, until the
    // next look rewrites it with them.
    await t.run((ctx) =>
      ctx.db.patch(relayId, { operatorFronts: { at: Date.now(), remarks: ['old-lb'] } }),
    );
    tree = ServerTree.parse(await (await call('GET', 'panel-a/tree')).json());
    expect(frontsOf(tree)).toEqual({ 'h-1': false, 'h-front': true, 'h-twin': true });
    await t.mutation(internal.edgeHostHides.noteFronts, {
      relayId,
      remarks: ['old-lb'],
      hostUuids: ['h-front'],
    });
    expect((await t.run((ctx) => ctx.db.get(relayId)))!.operatorFronts?.hostUuids).toEqual([
      'h-front',
    ]);
    tree = ServerTree.parse(await (await call('GET', 'panel-a/tree')).json());
    expect(frontsOf(tree)['h-twin']).toBe(false);

    // A front the next look no longer finds is listed as members get it.
    await t.mutation(internal.edgeHostHides.noteFronts, { relayId, remarks: [], hostUuids: [] });
    expect((await t.run((ctx) => ctx.db.get(relayId)))!.operatorFronts).toBeUndefined();
    tree = ServerTree.parse(await (await call('GET', 'panel-a/tree')).json());
    expect(frontsOf(tree)['h-front']).toBe(false);
  });

  test('every front is kept, past the 20 names an attention row shows', async () => {
    const { t, panel, call } = await seed();
    const n = 25;
    const ids = Array.from({ length: n }, (_, i) => String(i + 1).padStart(2, '0'));
    for (const i of ids)
      panel.hosts.push({
        uuid: `h-lb-${i}`,
        remark: `lb-${i}`,
        address: `198.51.100.${Number(i) + 100}`,
        port: 443,
        inbound: { configProfileUuid: 'p-1', configProfileInboundUuid: 'i-reality' },
      });
    // Bound at once (a direct create), so the render leaves every front out.
    const { relayId } = await registerRelay(t, { listeners: [realityListener()] });
    await t.mutation(internal.edgeHostHides.noteFronts, {
      relayId,
      remarks: ids.map((i) => `lb-${i}`),
      hostUuids: ids.map((i) => `h-lb-${i}`),
    });
    const fronts = (await t.run((ctx) => ctx.db.get(relayId)))!.operatorFronts!;
    expect([fronts.remarks.length, fronts.hostUuids?.length]).toEqual([n, n]);
    const tree = ServerTree.parse(await (await call('POST', 'panel-a/refresh')).json());
    const marked = tree.nodes[0]!.transports[0]!.addresses.filter((a) => a.operatorFront);
    expect(marked.map((a) => a.remark).sort()).toEqual(ids.map((i) => `lb-${i}`));
  });

  test('an address parses without the front mark (an older response)', () => {
    const { operatorFront: _gone, ...older } = AddressView.parse({
      addressUuid: 'h-1',
      remark: 'node-one-reality',
      address: '192.0.2.10',
      port: 443,
      sni: null,
      host: null,
      path: null,
      alpn: null,
      fingerprint: null,
      securityLayer: null,
      isDisabled: false,
      isHidden: false,
      tag: null,
      viewPosition: null,
      configProfileUuid: null,
      transportUuid: null,
      nodeUuids: [],
    });
    expect(AddressView.parse(older).operatorFront).toBe(false);
    // The same for the mark of a Host FCP keeps.
    const { fcpOwned: _owned, ...before } = AddressView.parse(older);
    expect(AddressView.parse(before).fcpOwned).toBe(false);
  });

  test('the Host FCP keeps for a fronted transport is marked, under its node and in the backend-wide list', async () => {
    const { t, panel, call } = await seed();
    const reality = { configProfileUuid: 'p-1', configProfileInboundUuid: 'i-reality' };
    // A second Host on the same transport, made by hand.
    panel.hosts.push({
      uuid: 'h-hand',
      remark: 'by-hand',
      address: '198.51.100.30',
      port: 443,
      inbound: reality,
    });
    // A second node serves the same transport: a Host that is not pinned lists
    // under both, and nothing fronts this one.
    panel.nodes.push({ ...panel.nodes[0]!, uuid: 'n-2', name: 'node-two', address: '192.0.2.11' });
    const ownedOf = (tree: ServerTree, node = 'node-one') =>
      Object.fromEntries(
        tree.nodes
          .find((n) => n.name === node)!
          .transports[0]!.addresses.map((a) => [a.addressUuid, a.fcpOwned]),
      );
    // Nothing fronts the node: every Host is the operator's.
    let tree = ServerTree.parse(await (await call('POST', 'panel-a/refresh')).json());
    expect(ownedOf(tree)).toEqual({ 'h-1': false, 'h-hand': false });

    // An origin fronts it, and its listener keeps one Host as its template.
    const { relayId } = await registerRelay(t, { listeners: [realityListener()] });
    await t.run(async (ctx) => {
      const listener = (await ctx.db
        .query('relayListeners')
        .withIndex('by_relay', (q) => q.eq('relayId', relayId))
        .first())!;
      await ctx.db.patch(listener._id, {
        host: { state: 'present', uuid: 'h-1', ownership: 'fcp' },
      });
    });
    tree = ServerTree.parse(await (await call('GET', 'panel-a/tree')).json());
    expect(ownedOf(tree)).toEqual({ 'h-1': true, 'h-hand': false });
    // Under the node nothing fronts, the same Host is not its template: its
    // members get no pool address, so the page must not say they do.
    expect(ownedOf(tree, 'node-two')).toEqual({ 'h-1': false, 'h-hand': false });
    expect(
      Object.fromEntries(tree.addresses.map((a) => [a.addressUuid, a.fcpOwned])),
    ).toMatchObject({ 'h-1': true, 'h-hand': false });
    // An edit of that Host is refused (`servers.host_edge_owned`; backendWrites.test.ts).
  });

  test('a REALITY transport with no minClientVer on Xray 26.7.28 is marked as refusing sing-box and Mihomo on that node; 1.8.1 admits them', async () => {
    const { call, panel } = await seed();
    panel.nodes[0]!.versions = { xray: '26.7.28', node: '3.4.2' };
    let tree = ServerTree.parse(await (await call('POST', 'panel-a/refresh')).json());
    expect(tree.nodes[0]!.xrayVersion).toBe('26.7.28');
    // What the adopt dialog names before members are put on the node.
    expect(tree.nodes[0]!.transports[0]!.realityRefusal).toEqual({
      refuses: ['singbox', 'mihomo'],
      reasons: [{ cause: 'core_default', families: ['singbox', 'mihomo'] }],
      xrayVersion: '26.7.28',
      minClientVer: null,
      maxClientVer: null,
    });
    panel.minClientVer = '1.8.1';
    tree = ServerTree.parse(await (await call('POST', 'panel-a/refresh')).json());
    expect(tree.nodes[0]!.transports[0]!.realityRefusal).toBeNull();
    // A node whose version the panel does not know (it has not answered): it may refuse them.
    delete panel.minClientVer;
    panel.nodes[0]!.versions = null;
    tree = ServerTree.parse(await (await call('POST', 'panel-a/refresh')).json());
    expect(tree.nodes[0]!.xrayVersion).toBeNull();
    expect(tree.nodes[0]!.transports[0]!.realityRefusal?.reasons).toEqual([
      { cause: 'core_unknown', families: ['singbox', 'mihomo'] },
    ]);
  });

  test('no response carries a secret', async () => {
    const { call } = await seed();
    const bodies = [
      await (await call('POST', 'panel-a/refresh')).text(),
      await (await call('GET', 'panel-a/tree')).text(),
      await (await call('GET', 'summary')).text(),
    ].join('\n');
    for (const s of SECRETS) expect(bodies).not.toContain(s);
  });

  test('summary lists every instance and whether it can be observed', async () => {
    const { t, call } = await seed();
    await insertPanelServer(t, { slug: 'outline-a', backend: 'outline' });
    await call('POST', 'panel-a/refresh');
    const s = ServerSummary.parse(await (await call('GET', 'summary')).json());
    expect(s.config).toEqual({
      'manage.enabled': false,
      'manage.observe': false,
      'nodes.fleetToken': true,
    });
    expect(s.instances.map((i) => [i.slug, i.observable, i.ok])).toEqual([
      ['outline-a', false, null],
      ['panel-a', true, true],
    ]);
  });

  test('a backend that cannot be read is a 502 with a code, never the backend text', async () => {
    const { call, panel } = await seed();
    panel.fail = true;
    const res = await call('POST', 'panel-a/refresh');
    expect(res.status).toBe(502);
    const text = await res.text();
    expect(text).toContain('backend.panel_read_failed');
    expect(text).not.toContain(PRIVATE_KEY);
  });

  test('the switches: settings scope, audited by name only', async () => {
    const { t, call } = await seed();
    const res = await call('PATCH', 'config', { 'manage.observe': true, bogus: 1 });
    expect(await res.json()).toEqual({ changedKeys: ['manage.observe'] });
    const view = ServerConfigView.parse(await (await call('GET', 'config')).json());
    expect(view.config['manage.observe']).toBe(true);
    const audit = await t.run(async (ctx) =>
      (await ctx.db.query('auditLog').collect()).filter(
        (a) => a.action === 'servers.config.update',
      ),
    );
    expect(audit.map((a) => a.payload)).toEqual([{ changedKeys: ['manage.observe'] }]);
  });

  test('placement validation answers in counts and names, never the pasted uuids', async () => {
    const { t, call } = await seed();
    await call('POST', 'panel-a/refresh');
    await t.run((ctx) =>
      ctx.db.insert('modePlacements', {
        modeSlug: 'freedom-reality',
        backend: 'remnawave',
        config: JSON.stringify({
          squadUuids: ['s-1', 's-empty', '99999999-9999-4999-8999-999999999999'],
        }),
        updatedAt: Date.now(),
      }),
    );
    const res = await call('POST', 'panel-a/placements/validate');
    const text = await res.text();
    expect(PlacementValidation.parse(JSON.parse(text)).modes).toEqual([
      {
        modeSlug: 'freedom-reality',
        modeGroups: 3,
        unknownHere: 1,
        withoutTransports: ['empty-squad'],
      },
    ]);
    expect(text).not.toContain('99999999');
  });

  test('auth: anonymous is refused; read scope reads; the switches need the settings scope', async () => {
    const { t } = await seed();
    const as = (tok: string | null, method: string, path: string, body?: unknown) =>
      t.fetch(`/api/v1/admin/servers/${path}`, {
        method,
        headers: {
          'content-type': 'application/json',
          ...(tok ? { authorization: `Bearer ${tok}` } : {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    expect((await as(null, 'GET', 'summary')).status).toBe(401);
    const reader = await token(t, ['admin:servers:read']);
    expect((await as(reader, 'GET', 'summary')).status).toBe(200);
    expect((await as(reader, 'GET', 'panel-a/tree')).status).toBe(200);
    expect((await as(reader, 'GET', 'config')).status).toBe(401);
    expect((await as(reader, 'PATCH', 'config', { 'manage.observe': true })).status).toBe(401);
    const settings = await token(t, ['admin:settings:write']);
    expect((await as(settings, 'PATCH', 'config', { 'manage.observe': true })).status).toBe(200);
    expect((await as(settings, 'GET', 'summary')).status).toBe(401);
    expect((await as(reader, 'GET', 'nope/nope/nope')).status).toBe(404);
    expect((await as(reader, 'GET', 'missing-slug/tree')).status).toBe(404);
  });

  test('scope map and sealing policy cover every verb', () => {
    expect(scopeFor(['config'], 'GET')).toBe('admin:settings:read');
    expect(scopeFor(['config'], 'PATCH')).toBe('admin:settings:write');
    expect(scopeFor(['panel-a', 'tree'], 'GET')).toBe('admin:servers:read');
    expect(scopeFor(['panel-a', 'refresh'], 'POST')).toBe('admin:servers:read');
    // Only exactly `/config` is a settings route: a longer path whose first
    // segment is `config` is a backend slug's route and keeps that route's scope.
    expect(scopeFor(['config', 'nodes', 'intents', 'x', 'test-link'], 'POST')).toBe(
      'admin:servers:manage',
    );
    expect(scopeFor(['config', 'nodes', 'intents', 'x', 'review'], 'GET')).toBe(
      'admin:servers:read',
    );
    for (const m of ['GET', 'POST', 'PATCH'])
      expect(routePolicy('/api/v1/admin/servers/panel-a/tree', m)).toBeDefined();
    // The role's by-name routes: its fleet token holds `write` (maybe not `read`), so a GET takes either.
    expect(scopeFor(['panel-a', 'nodes', 'by-name', 'node-one'], 'GET')).toEqual([
      'admin:servers:read',
      'admin:servers:write',
      'admin:edges:register',
      'admin:servers:manage',
    ]);
    for (const [verb, method] of [
      [undefined, 'PUT'],
      [undefined, 'DELETE'],
      ['bootstrap', 'POST'],
      ['applied', 'POST'],
    ] as const)
      expect(
        scopeFor(['panel-a', 'nodes', 'by-name', 'node-one', ...(verb ? [verb] : [])], method),
      ).toEqual(['admin:servers:write', 'admin:edges:register', 'admin:servers:manage']);
  });

  test('registration boundary: only the full scope (one or any-of) is unbounded; manage and register tokens are bounded', async () => {
    const stored = { backendServerIds: ['s1'], nodeNames: ['node-one'] };
    const runQuery = vi.fn(async () => stored);
    const ctx = { runQuery } as never;
    const tok = (scopes: string[]) => ({ tokenId: 'tok1' as never, tokenScopes: scopes });
    // A cookie session is never bounded.
    expect(await registrationBoundaryOf(ctx, {}, 'admin:servers:write')).toBeNull();
    expect(
      await registrationBoundaryOf(ctx, tok(['admin:servers:write']), 'admin:servers:write'),
    ).toBeNull();
    expect(
      await registrationBoundaryOf(ctx, tok(['admin:servers:write']), [
        'admin:servers:read',
        'admin:servers:write',
      ]),
    ).toBeNull();
    expect(runQuery).not.toHaveBeenCalled();
    // Backend-write automation is not the node role: `manage` never unbounds.
    expect(
      await registrationBoundaryOf(
        ctx,
        tok(['admin:servers:manage', 'admin:edges:register']),
        'admin:servers:write',
      ),
    ).toEqual(stored);
    expect(
      await registrationBoundaryOf(ctx, tok(['admin:edges:register']), 'admin:servers:write'),
    ).toEqual(stored);
    // A register token without a stored boundary may act for nothing.
    runQuery.mockResolvedValueOnce(null as never);
    expect(
      await registrationBoundaryOf(ctx, tok(['admin:edges:register']), 'admin:servers:read'),
    ).toEqual({ backendServerIds: [] });
  });

  test('the role routes (by-name) over HTTP: a write-only fleet token reads; a manage-only token never reaches the node secret; a register token stays inside its boundary', async () => {
    const { t, serverId } = await seed();
    const as = (tok: string, method: string, path: string, body?: unknown) =>
      t.fetch(`/api/v1/admin/servers/${path}`, {
        method,
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tok}` },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    const path = 'panel-a/nodes/by-name/node-one';
    // Past auth and the boundary, a node that never enrolled is a plain 404.
    const notEnrolled = async (res: Response) => {
      expect(res.status).toBe(404);
      expect(await res.json()).toMatchObject({ error: { code: 'not_found' } });
    };
    const fleet = await token(t, ['admin:servers:write']);
    await notEnrolled(await as(fleet, 'GET', path));
    // A manage-only token (backend-write automation) is not the node role: it has
    // no boundary, so it acts for no node, bootstrap (the node secret) included.
    const manage = await token(t, ['admin:servers:manage']);
    for (const [method, sub] of [
      ['GET', ''],
      ['PUT', ''],
      ['POST', '/bootstrap'],
    ] as const) {
      const res = await as(manage, method, `${path}${sub}`, method === 'GET' ? undefined : {});
      expect(res.status, `${method} ${sub}`).toBe(403);
      expect(await res.json()).toMatchObject({ error: { code: 'servers.registration_boundary' } });
    }
    // A register token: refused outside its boundary, admitted inside it.
    const other = await insertPanelServer(t, { slug: 'panel-b' });
    const outside = await token(t, ['admin:edges:register'], { backendServerIds: [other] });
    const refused = await as(outside, 'GET', path);
    expect(refused.status).toBe(403);
    expect(await refused.json()).toMatchObject({
      error: { code: 'servers.registration_boundary' },
    });
    const inside = await token(t, ['admin:edges:register'], { backendServerIds: [serverId] });
    await notEnrolled(await as(inside, 'GET', path));
    // The fleet token's write scope is still not `manage`: no backend write outside its routes.
    expect((await as(fleet, 'POST', 'panel-a/hosts', {})).status).toBe(401);
  });

  test('with nodes.fleetToken off the fleet token acts for no node; a node token still does', async () => {
    const { t, serverId } = await seed();
    const as = (tok: string, method: string, path: string, body?: unknown) =>
      t.fetch(`/api/v1/admin/servers/${path}`, {
        method,
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tok}` },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    const path = 'panel-a/nodes/by-name/node-one';
    await t.mutation(internal.serverAdmin.patchConfig, { patch: { 'nodes.fleetToken': false } });
    const fleet = await token(t, ['admin:servers:read', 'admin:servers:write']);
    for (const [method, sub] of [
      ['GET', ''],
      ['PUT', ''],
      ['POST', '/bootstrap'],
    ] as const) {
      const res = await as(fleet, method, `${path}${sub}`, method === 'GET' ? undefined : {});
      expect(res.status, `${method} ${sub}`).toBe(403);
      expect(await res.json()).toMatchObject({ error: { code: 'servers.registration_boundary' } });
    }
    const node = await token(t, ['admin:edges:register'], {
      backendServerIds: [serverId],
      nodeNames: ['node-one'],
    });
    expect((await as(node, 'GET', path)).status).toBe(404); // past the boundary: not enrolled
    // Turned back on, the fleet token is unbounded again.
    await t.mutation(internal.serverAdmin.patchConfig, { patch: { 'nodes.fleetToken': true } });
    expect((await as(fleet, 'GET', path)).status).toBe(404);
  });
});
