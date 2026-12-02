/// <reference types="vite/client" />
/**
 * Diagnosing a name a member never gets (docs/edges.md "What a member gets",
 * "Moving a name to another list"):
 *
 *  - a name an operator marked "Works in" carries that mark on the list page,
 *    so one its cover site refuses can be an "Action needed" item;
 *  - the sample render explains, per port, why each name of the list was not
 *    handed to the sample member;
 *  - a move keeps the country marks, is checked against the new list's cover
 *    site before it is offered there, and drains on the old list's ports;
 *  - a name stays in exactly one list; a burned name never moves;
 *  - audit rows carry slugs and counts, never a hostname.
 *
 * Fixtures use RFC 5737 addresses and `*.example` names only.
 */
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import { signValue } from './lib/cookies';
import { upsertSettingRow } from './appSettings';
import { DEFAULT_CENSORED_COUNTRIES } from './lib/censoredCountries';
import {
  FIXTURE_CONFIG_PROFILE as PROFILE,
  FIXTURE_INBOUND as INBOUND,
  insertPanelServer,
  realityListener,
  registerRelay,
} from './lib/edges/testing/fixtures';

const modules = import.meta.glob('./**/*.*s');
const ADMIN_SIGN_KEY = 'test-admin-sign';
type T = TestConvex<typeof schema>;
const CC = DEFAULT_CENSORED_COUNTRIES.codes[0]!;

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

async function seed() {
  const t = convexTest(schema, modules);
  await insertPanelServer(t);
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
  const cookie = `fs_admin_session=${await signValue(sid, ADMIN_SIGN_KEY)}`;
  const call = (method: string, path: string, body?: unknown) =>
    t.fetch(`/api/v1/admin/edges/sni/${path}`, {
      method,
      headers: { cookie, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  const serverId = await t.run(async (ctx) => (await ctx.db.query('backendServers').first())!._id);
  await t.run((ctx) =>
    ctx.db.insert('panelProfiles', {
      backendServerId: serverId,
      profileUuid: PROFILE,
      name: 'Default',
      shapeHash: 'x',
      changeToken: 'y',
      digestKeyId: 'k',
      inbounds: [
        {
          tag: 'REALITY_IN',
          inboundUuid: INBOUND,
          protocol: 'vless',
          port: 443,
          network: 'tcp',
          security: 'reality',
          reality: {
            target: 'target.example:443',
            serverNames: ['served.example', 'moving.example'],
          },
        },
      ],
      observedAt: Date.now(),
    }),
  );
  // One node whose REALITY port carries both names.
  const { listenerIds } = await registerRelay(t, {
    listeners: [realityListener({ tlsNames: ['served.example', 'moving.example'] })],
  });
  await call('PATCH', 'config', { enabled: true, suspendAfterFails: 1 });
  await t.run((ctx) => upsertSettingRow(ctx, 'edge.render.enabled', 'true'));
  await call('POST', 'families', {
    slug: 'fam-a',
    label: 'Family A',
    targetAddress: 'target.example',
    targetPort: 443,
  });
  await call('POST', 'families', {
    slug: 'fam-b',
    label: 'Family B',
    targetAddress: 'other-cover.example',
    targetPort: 443,
  });
  await call('POST', 'families/fam-b/names', { lines: ['b-one.example'] });
  expect(
    (
      await call('POST', 'families/fam-a/bind', {
        backendSlug: 'panel-a',
        transportTag: 'REALITY_IN',
        takeNames: true,
      })
    ).status,
  ).toBe(200);
  // The served name qualifies; the moving one is refused by the cover site.
  const due = (await t.query(internal.sniFamilies.dueForQualification, {})).names;
  for (const n of due)
    await t.mutation(internal.sniFamilies.recordQualification, {
      id: n.id,
      ok: n.name !== 'moving.example',
      ...(n.name === 'moving.example' ? { code: 'q_unreachable' } : { tlsVersion: 'TLSv1.3' }),
    });
  return { t, call, listenerId: listenerIds.a };
}

const nameRow = (t: T, name: string) =>
  t.run((ctx) =>
    ctx.db
      .query('sniNames')
      .withIndex('by_name', (q) => q.eq('name', name))
      .unique(),
  );

describe('a name marked "Works in" that its cover site refuses', () => {
  test('the list page carries the operator marks (not the checks)', async () => {
    const { call } = await seed();
    await call('POST', 'families/fam-a/names/country', {
      snis: ['moving.example'],
      country: CC,
      state: 'proven',
    });
    const detail = await (await call('GET', 'families/fam-a')).json();
    const n = detail.names.find((x: { name: string }) => x.name === 'moving.example');
    expect(n).toMatchObject({ status: 'suspended', code: 'q_unreachable', operatorProvenIn: [CC] });
    const served = detail.names.find((x: { name: string }) => x.name === 'served.example');
    expect(served.operatorProvenIn).toEqual([]);
  });
});

describe('what a member gets', () => {
  test('per port: why each name of the list was not handed', async () => {
    const { call } = await seed();
    const res = await call('GET', `sample?list=fam-a&country=${CC}&seed=7`);
    expect(res.status).toBe(200);
    const s = await res.json();
    expect(s).toMatchObject({ country: CC, seed: '7', byMode: false });
    expect(s.ports).toHaveLength(1);
    const p = s.ports[0];
    expect(p.list).toEqual({ slug: 'fam-a', label: 'Family A' });
    // The cover site refuses it: that is its one reason, with its code.
    expect(p.notHanded).toContainEqual({
      name: 'moving.example',
      reason: 'cover_refuses',
      code: 'q_unreachable',
    });
    // The other list's names are not this port's.
    expect(p.notHanded.map((r: { name: string }) => r.name)).not.toContain('b-one.example');
  });

  test('rendering off: every port says members get no configuration from it', async () => {
    const { t, call } = await seed();
    await t.run((ctx) => upsertSettingRow(ctx, 'edge.render.enabled', 'false'));
    const s = await (await call('GET', `sample?list=fam-a&country=${CC}`)).json();
    expect(s.ports.map((p: { skip: string }) => p.skip)).toEqual(['render_off']);
  });

  test('a country off the list and an unknown list are refused', async () => {
    const { call } = await seed();
    expect((await call('GET', 'sample?country=ZZ')).status).toBe(400);
    expect((await call('GET', 'sample?list=nope')).status).toBe(404);
  });
});

describe('moving a name to another list', () => {
  test('marks stay, it is checked again there, and it drains on the old port', async () => {
    const { t, call, listenerId } = await seed();
    await call('POST', 'families/fam-a/names/country', {
      snis: ['moving.example'],
      country: CC,
      state: 'proven',
    });
    const before = await nameRow(t, 'moving.example');
    const res = await call('POST', 'families/fam-a/names/move', {
      snis: ['moving.example'],
      to: 'fam-b',
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ count: 1, skipped: 0, to: 'fam-b' });

    // One row, now in the other list: waiting for its first check there.
    const after = (await nameRow(t, 'moving.example'))!;
    const famB = await t.run(async (ctx) =>
      (await ctx.db.query('sniFamilies').collect()).find((f) => f.slug === 'fam-b'),
    );
    expect(after._id).not.toBe(before!._id);
    expect(after).toMatchObject({
      familyId: famB!._id,
      status: 'active',
      qualification: { state: 'pending', consecutiveFails: 0 },
      checkedAt: 0,
      seq: 2,
    });
    // Its marks are about the name: kept.
    const marks = await t.run((ctx) =>
      ctx.db
        .query('sniNameCountry')
        .withIndex('by_name_country', (q) => q.eq('name', 'moving.example'))
        .collect(),
    );
    expect(marks.map((m) => [m.country, m.state])).toEqual([[CC, 'proven']]);
    // Checked against the NEW cover site.
    const due = (await t.query(internal.sniFamilies.dueForQualification, {})).names;
    expect(due.find((n) => n.name === 'moving.example')).toMatchObject({
      address: 'other-cover.example',
    });
    // Not offered there until it passes; gone from the old list.
    const a = await (await call('GET', 'families/fam-a')).json();
    expect(a.names.map((n: { name: string }) => n.name)).toEqual(['served.example']);
    const b = await (await call('GET', 'families/fam-b')).json();
    expect(b.names.find((n: { name: string }) => n.name === 'moving.example')).toMatchObject({
      qualification: 'pending',
      provenIn: [CC],
    });
    // On the old port it drains: members who hold it keep connecting.
    const l = (await t.run((ctx) => ctx.db.get(listenerId)))!;
    const entry = l.tlsNames!.find((n) => n.name === 'moving.example')!;
    expect(entry.status).toBe('retired');
    expect(entry.drainUntil).toBeGreaterThan(Date.now());
    // Audited with the slugs and counts, never the hostname.
    const audit = await t.run(async (ctx) =>
      (await ctx.db.query('auditLog').collect()).filter((r) => r.action === 'edge.sni.names.move'),
    );
    expect(audit).toHaveLength(1);
    expect(audit[0]!.payload).toMatchObject({ slug: 'fam-a', to: 'fam-b', count: 1, skipped: 0 });
    expect(JSON.stringify(audit[0]!.payload)).not.toContain('.example');
  });

  test('a busy node the drain would skip refuses the whole move', async () => {
    const { t, call, listenerId } = await seed();
    await t.run(async (ctx) => {
      const l = (await ctx.db.get(listenerId))!;
      const relay = (await ctx.db.get(l.relayId))!;
      const renameId = await ctx.db.insert('panelNodeRenames', {
        backendServerId: relay.backendServerId!,
        nodeUuid: 'n-1',
        from: relay.slug,
        to: 'node-two',
        relayIds: [relay._id],
        state: 'running',
        step: 'subscriptions',
        createdAt: Date.now(),
        updatedAt: Date.now(),
      });
      await ctx.db.patch(relay._id, { renaming: { renameId, since: Date.now() } });
    });
    const res = await call('POST', 'families/fam-a/names/move', {
      snis: ['served.example'],
      to: 'fam-b',
    });
    expect(res.status).toBe(409);
    expect((await res.json()).error.code).toBe('edge.sni.move_busy');
    // Nothing moved: still on the old list, still handed out there.
    const famA = await t.run(async (ctx) =>
      (await ctx.db.query('sniFamilies').collect()).find((f) => f.slug === 'fam-a'),
    );
    expect((await nameRow(t, 'served.example'))!.familyId).toBe(famA!._id);
    const l = (await t.run((ctx) => ctx.db.get(listenerId)))!;
    expect(l.tlsNames!.find((n) => n.name === 'served.example')!.status).toBe('active');
  });

  test('to the same list is refused; a burned name stays where it is', async () => {
    const { t, call } = await seed();
    expect(
      (await call('POST', 'families/fam-a/names/move', { snis: ['served.example'], to: 'fam-a' }))
        .status,
    ).toBe(409);
    await call('POST', 'families/fam-a/names/burn', { snis: ['moving.example'] });
    const r = await (
      await call('POST', 'families/fam-a/names/move', { snis: ['moving.example'], to: 'fam-b' })
    ).json();
    expect(r).toMatchObject({ count: 0, skipped: 1 });
    const row = (await nameRow(t, 'moving.example'))!;
    expect(row.status).toBe('burned');
    expect((await call('POST', 'families/fam-a/names/move', { snis: ['x.example'] })).status).toBe(
      400,
    );
  });

  test('"Find a list for it" refuses a burned name before dialling anything', async () => {
    const { t, call } = await seed();
    await call('POST', 'families/fam-a/names/burn', { snis: ['moving.example'] });
    await expect(
      t.query(internal.sniFamilies.coverSites, { name: 'moving.example' }),
    ).rejects.toThrow();
    const sites = await t.query(internal.sniFamilies.coverSites, { name: 'served.example' });
    expect(sites.lists.map((l) => [l.slug, l.address, l.holds])).toEqual([
      ['fam-a', 'target.example', true],
      ['fam-b', 'other-cover.example', false],
    ]);
  });
});
