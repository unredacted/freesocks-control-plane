/// <reference types="vite/client" />
/**
 * The country view end to end (edgeCountryView.ts): the stored evidence of a
 * real origin (graded states, marks, probes, the names' marks, the checks from
 * inside, member reports) read into the view of one country and the summary of
 * every listed one, through the admin routes and their contracts.
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { signValue } from './lib/cookies';
import { upsertSettingRow } from './appSettings';
import { CENSORED_COUNTRIES_KEY } from './lib/censoredCountries';
import { insertPanelServer, realityListener, registerRelay } from './lib/edges/testing/fixtures';
import { refuseNetwork } from './lib/edges/testing/mockFetch';
import { dayOf } from './lib/edges/sni/health';
import { CountryViewResponse, CountryViewSummaryResponse } from '../src/shared/contracts/edges';
import {
  blockedIn,
  cellCounts,
  countryPill,
  waysLine,
  waysMatrix,
} from '../src/client/routes/admin/edges/countries/countriesWords';

const modules = import.meta.glob('./**/*.*s');
const ADMIN_SIGN_KEY = 'test-admin-sign';
const H = 3_600_000;
const NAMES = ['a.example', 'b.example', 'c.example'];

beforeEach(() => {
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', ADMIN_SIGN_KEY);
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
  refuseNetwork();
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

async function setup() {
  const t = convexTest(schema, modules);
  await insertPanelServer(t);
  await t.run(async (ctx) => {
    await upsertSettingRow(ctx, 'edge.enabled', 'true');
    await upsertSettingRow(ctx, 'edge.render.enabled', 'true');
    await upsertSettingRow(ctx, 'edge.probe.enabled', 'true');
    await upsertSettingRow(ctx, 'edge.sni.enabled', 'true');
    await upsertSettingRow(ctx, 'edge.sni.vantage.enabled', 'true');
    await upsertSettingRow(
      ctx,
      CENSORED_COUNTRIES_KEY,
      JSON.stringify([
        { code: 'IR', checkEdges: true, checkNamesInside: true },
        { code: 'RU', checkEdges: true, checkNamesInside: false },
      ]),
    );
  });
  const { relayId, listenerId } = await registerRelay(t, {
    listeners: [realityListener({ listenerKey: 'u', tlsNames: NAMES })],
  });
  const adopt = (ipv4: string, publish: boolean) =>
    t.mutation(internal.relays.adoptEdge, { relayId, listenerId, ipv4, publish, verified: true });
  const blocked = (await adopt('198.51.100.1', true)).edgeId as Id<'edges'>;
  const works = (await adopt('198.51.100.2', true)).edgeId as Id<'edges'>;
  const spare = (await adopt('198.51.100.3', false)).edgeId as Id<'edges'>;
  const now = Date.now();
  await t.run(async (ctx) => {
    // One address blocked in IR by its own rounds, one reached by the probes.
    await ctx.db.patch(blocked, {
      countryState: {
        byCountry: [{ country: 'IR', state: 'blocked', from: 'edge', until: now + 24 * H }],
        updatedAt: now,
      },
      reachability: {
        byCountry: [
          {
            country: 'IR',
            verdict: 'unreachable',
            okVantages: 0,
            failVantages: 3,
            lastAt: now - H,
          },
          { country: 'DE', verdict: 'reachable', okVantages: 3, failVantages: 0, lastAt: now - H },
        ],
        updatedAt: now,
      },
    });
    await ctx.db.insert('edgeCountryEvidence', {
      edgeId: blocked,
      relayId,
      groupKey: `adopted:${blocked}`,
      country: 'IR',
      address: {
        state: 'blocked',
        reason: 'blocked',
        decidedAt: now - H,
        until: now + 24 * H,
        blockedRounds: 2,
      },
      lastRound: {
        roundId: 'r1',
        at: now - H,
        result: 'blocked',
        ok: 0,
        fail: 3,
        networks: 2,
        controlsOk: 2,
      },
      handshake: { state: 'none', pathBatches: [] },
      combined: 'blocked',
      stateUntil: now + 24 * H,
      until: now + 24 * H,
      lastRoundAt: now - H,
      updatedAt: now,
    });
    await ctx.db.patch(works, {
      reachability: {
        byCountry: [
          {
            country: 'IR',
            verdict: 'reachable',
            okVantages: 3,
            failVantages: 0,
            lastAt: now - 2 * H,
          },
        ],
        updatedAt: now,
      },
    });
    // Names: one family, one marked blocked in IR (the copy rides on the listener),
    // one the checks from inside single out, one members report.
    const familyId = await ctx.db.insert('sniFamilies', {
      slug: 'fam',
      label: 'Fam',
      target: { kind: 'static', address: 'target.example', port: 443 },
      enabled: true,
      requireH2: false,
      nextSeq: NAMES.length,
      updatedAt: now,
    });
    for (const [seq, name] of NAMES.entries())
      await ctx.db.insert('sniNames', {
        familyId,
        name,
        seq,
        status: 'active',
        qualification: { state: 'ok', consecutiveFails: 0 },
        checkedAt: now,
        updatedAt: now,
      });
    await ctx.db.insert('sniNameCountry', {
      name: 'a.example',
      country: 'IR',
      state: 'blocked',
      source: 'operator',
      updatedAt: now - 3 * H,
    });
    const l = (await ctx.db.get(listenerId))!;
    await ctx.db.patch(listenerId, {
      tlsNames: (l.tlsNames ?? []).map((n) =>
        n.name === 'a.example' ? { ...n, blockedIn: ['IR'] } : n,
      ),
    });
    await ctx.db.insert('sniVantageEvidence', {
      familyId,
      name: 'b.example',
      country: 'IR',
      lastRequestedAt: now - H,
      measurements: 4,
      okVantages: 0,
      okNetworks: 0,
      lastFailAt: now - H,
      lastAt: now - H,
      everOkAt: now - 48 * H,
      oldestAt: now - 30 * H,
      latest: 'failing',
      streak: {
        nameFailures: 4,
        networks: 2,
        singled: 3,
        pathFailures: 0,
        batches: 2,
        startedAt: now - 30 * H,
        transition: true,
      },
      // Its real site works from the same vantages while the blocked address connects
      // but fails the handshake (real-host controls).
      realHost: {
        at: now - H,
        target: `edge:${blocked}:198.51.100.1:443`,
        realAddress: '192.0.2.50',
        reading: 'ip_name_match',
        counts: {
          works: 0,
          nameBlocked: 0,
          addressBlocked: 0,
          ipNameMatch: 3,
          oursOnly: 0,
          inconclusive: 0,
        },
        vantages: 3,
        networks: 2,
      },
      updatedAt: now,
    });
    await ctx.db.insert('sniReportCounts', {
      name: 'c.example',
      country: 'IR',
      day: dayOf(now),
      weight: 2.5,
      updatedAt: now,
    });
  });
  return { t, relayId, listenerId, blocked, works, spare };
}

async function adminCookie(t: ReturnType<typeof convexTest>) {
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

describe('the country view', () => {
  test('one country: addresses with their basis, names with theirs, what members are handed', async () => {
    const { t, blocked, works, spare } = await setup();
    const v = CountryViewResponse.parse(
      await t.query(internal.edgeCountryView.country, { country: 'ir' }),
    );
    expect(v.country).toBe('IR');
    expect(v.listed).toEqual({ checkEdges: true, checkNamesInside: true, nameChecksRun: true });
    expect(v.switches).toMatchObject({ render: true, probes: true, steering: false });
    const l = v.origins[0]!.listeners[0]!;
    expect(l.addresses.map((a) => [a.edgeId, a.state, a.basis, a.publication])).toEqual([
      [blocked, 'blocked', 'checks', 'published'],
      [works, 'proven', 'probes', 'published'],
      [spare, 'unknown', 'none', 'unpublished'],
    ]);
    expect(l.addresses[0]!.evidence.round).toMatchObject({ result: 'blocked', controlsOk: 2 });
    expect(l.addresses[0]!.evidence.probes).toMatchObject({ verdict: 'unreachable' });
    const byName = Object.fromEntries(l.names.map((n) => [n.name, n]));
    expect(byName['a.example']).toMatchObject({ state: 'blocked', basis: 'mark', family: 'fam' });
    expect(byName['b.example']).toMatchObject({ state: 'blocked', basis: 'checks' });
    expect(byName['b.example']!.checks).toMatchObject({ suggestion: 'blocked', failNetworks: 2 });
    expect(byName['c.example']!.reports).toEqual({ weight: 2.5, suspect: false });
    // The real-host reading rides on the name and on the address it was measured on.
    expect(byName['b.example']!.realHost).toMatchObject({
      reading: 'ip_name_match',
      realAddress: '192.0.2.50',
    });
    expect(l.addresses[0]!.evidence.realHost).toEqual({
      at: expect.any(Number),
      names: [{ name: 'b.example', reading: 'ip_name_match' }],
      timing: null,
    });
    expect(l.addresses[1]!.evidence.realHost).toBeNull();
    // The reading is judged now from the stored counts: a raised floor makes it thin.
    await t.run((ctx) => upsertSettingRow(ctx, 'edge.sni.vantage.minVantages', '5'));
    const later = await t.query(internal.edgeCountryView.country, { country: 'IR' });
    expect(
      later.origins[0]!.listeners[0]!.names.find((n) => n.name === 'b.example')!.realHost?.reading,
    ).toBe('thin');
    // Steering is off: members there are spread over both published addresses.
    expect(l.members.computed).toBe(true);
    expect(l.members.primary.map((p) => p.id).sort()).toEqual([blocked, works].sort());
    expect(l.members.onBlockedAddress).toBeGreaterThan(0);
    expect(v.totals.addresses).toEqual({ proven: 1, blocked: 1, unknown: 0 });
    // Totals count what delivery acts on: the checks' unapplied suggestion is not judged.
    expect(v.totals.names).toEqual({ proven: 0, blocked: 1, unknown: 2 });
  });

  test('with steering on, members there leave the blocked address', async () => {
    const { t, works } = await setup();
    await t.run((ctx) => upsertSettingRow(ctx, 'delivery.country.steer', 'true'));
    const v = await t.query(internal.edgeCountryView.country, { country: 'IR' });
    const m = v.origins[0]!.listeners[0]!.members;
    expect(m.steered).toBe(true);
    expect(m.primary).toEqual([{ id: works, share: 1 }]);
    expect(m.onBlockedFirst).toBe(0);
  });

  test('summary: every listed country with its totals; the routes answer with the contracts', async () => {
    const { t } = await setup();
    const cookie = await adminCookie(t);
    const get = (path: string) => t.fetch(`/api/v1/admin/edges/${path}`, { headers: { cookie } });
    const s = await get('countries/summary');
    expect(s.status).toBe(200);
    const summary = CountryViewSummaryResponse.parse(await s.json());
    expect(summary.countries.map((c) => c.country)).toEqual(['IR', 'RU']);
    const ir = summary.countries[0]!;
    expect(ir.totals.addresses).toEqual({ proven: 1, blocked: 1, unknown: 0 });
    expect(ir.worstOnBlocked).toBeGreaterThan(0);
    const ru = summary.countries[1]!;
    expect(ru.totals.addresses).toEqual({ proven: 0, blocked: 0, unknown: 2 });
    expect(ru.listed.nameChecksRun).toBe(false);
    const one = await get('countries/IR');
    expect(one.status).toBe(200);
    expect(CountryViewResponse.parse(await one.json()).origins).toHaveLength(1);
    // A country off the list answers too, and says so.
    const off = CountryViewResponse.parse(await (await get('countries/de')).json());
    expect(off).toMatchObject({ country: 'DE', listed: null, curated: false });
    expect((await t.fetch('/api/v1/admin/edges/countries/summary')).status).toBe(401);
  });

  test('the summary identifies an affected set without listing the origins', async () => {
    const { t, works, blocked } = await setup();
    const read = () => t.query(internal.edgeCountryView.summaryRow, { country: 'IR' });
    expect((await read())?.affectedDigest).toBeUndefined();
    await t.run(async (ctx) => {
      const first = await ctx.db.get(blocked);
      await ctx.db.patch(works, {
        countryState: first!.countryState,
        reachability: first!.reachability,
      });
    });
    const atRisk = await read();
    expect(atRisk?.totals.originsAtRisk).toBe(1);
    expect(atRisk?.affectedDigest).toMatch(/^[a-f0-9]{64}$/);
    expect((await read())?.affectedDigest).toBe(atRisk?.affectedDigest);
  });

  test('one count: the Countries cards and the ways-in matrix agree with the totals', async () => {
    const { t } = await setup();
    const cookie = await adminCookie(t);
    const get = async (path: string) =>
      (await t.fetch(`/api/v1/admin/edges/${path}`, { headers: { cookie } })).json();
    const summary = CountryViewSummaryResponse.parse(await get('countries/summary'));
    const views = await Promise.all(
      summary.countries.map(async (c) =>
        CountryViewResponse.parse(await get(`countries/${c.country}`)),
      ),
    );
    const m = waysMatrix(views);
    for (const c of summary.countries) {
      const a = c.totals.addresses;
      // A green cell is a working way in, a red one a blocked one, anything else not known.
      expect(cellCounts(m, c.country)).toEqual({ ok: a.proven, bad: a.blocked, other: a.unknown });
      expect(blockedIn(m, c.country)).toHaveLength(a.blocked);
    }
    expect(waysLine(summary.countries[0]!.totals, null)).toBe('1 of 2 ways in reachable');
    expect(countryPill(summary.countries[0]!.totals)).toEqual({ kind: 'warn', label: '1 blocked' });
    // The worst row first: the blocked way in.
    expect(m.rows[0]!.cells['IR']!.state).toBe('bad');
  });

  test('which outside probes answer from each country, and why one went quiet', async () => {
    const { t, works } = await setup();
    const now = Date.now();
    const MIN = 60_000;
    await t.run(async (ctx) => {
      await upsertSettingRow(
        ctx,
        CENSORED_COUNTRIES_KEY,
        JSON.stringify([
          { code: 'IR', checkEdges: true, checkNamesInside: true },
          { code: 'RU', checkEdges: true, checkNamesInside: false },
          { code: 'MM', checkEdges: false, checkNamesInside: false },
        ]),
      );
      const row = (country: string, source: 'globalping' | 'checkhost', updatedAt: number) =>
        ctx.db.insert('probeReachability', {
          targetKind: 'edge',
          targetRef: works,
          country,
          source,
          ipVersion: 4,
          port: 443,
          okCount: 1,
          failCount: 0,
          verdict: 'unknown',
          updatedAt,
        });
      await row('IR', 'globalping', now - 5 * MIN);
      // RU: check-host still answers, Globalping went quiet three hours ago.
      await row('RU', 'checkhost', now - 10 * MIN);
      await row('RU', 'globalping', now - 3 * H);
      // Globalping's cap is spent for the hour (a round would run without it).
      await ctx.db.insert('probeRuns', {
        targetKind: 'custom',
        targetRef: 'any',
        source: 'globalping',
        target: '198.51.100.9:443',
        status: 'finished',
        trigger: 'cron',
        requestedAt: now - 10 * MIN,
        finishedAt: now - 9 * MIN,
        results: [],
        tests: 398,
      });
      // Two cron rounds in the hour: one with Globalping, one the cap left it out of.
      const cron = (source: 'globalping' | 'checkhost', roundId: string) =>
        ctx.db.insert('probeRuns', {
          targetKind: 'edge',
          targetRef: works,
          roundId,
          source,
          target: '198.51.100.2:443',
          status: 'finished',
          trigger: 'cron',
          requestedAt: now - 20 * MIN,
          finishedAt: now - 19 * MIN,
          results: [],
          ...(source === 'globalping' ? { tests: 0 } : {}),
        });
      await cron('globalping', 'with');
      await cron('checkhost', 'with');
      await cron('checkhost', 'without');
    });
    const cookie = await adminCookie(t);
    const get = async (path: string) =>
      (await t.fetch(`/api/v1/admin/edges/${path}`, { headers: { cookie } })).json();
    const summary = CountryViewSummaryResponse.parse(await get('countries/summary'));
    const by = Object.fromEntries(summary.countries.map((c) => [c.country, c.probes]));
    const WINDOW = 30 * MIN; // two default 15-minute probe intervals
    expect(by.IR).toEqual({
      asked: true,
      windowMs: WINDOW,
      sources: [
        { source: 'globalping', lastAt: now - 5 * MIN, fresh: true },
        { source: 'checkhost', lastAt: null, fresh: false },
      ],
    });
    expect(by.RU!.sources).toEqual([
      { source: 'globalping', lastAt: now - 3 * H, fresh: false },
      { source: 'checkhost', lastAt: now - 10 * MIN, fresh: true },
    ]);
    // Not asked: "check edges" is off for it.
    expect(by.MM!.asked).toBe(false);
    // The sources' health rides along: Globalping's cap (2 checked countries x 3 vantages a
    // run), less the share kept for the checks of names from inside (12 an hour x 3 vantages).
    expect(summary.sources.find((s) => s.source === 'globalping')!.cap).toEqual({
      used: 398,
      perHour: 400,
      reserved: 36,
      perRun: 6,
      rounds: 2,
      skipped: 1,
      account: null,
    });
    const ru = CountryViewResponse.parse(await get('countries/RU'));
    expect(ru.probes).toEqual(by.RU);
    // Per address too: the one probed carries its own answers, the others none on record.
    const addrs = ru.origins[0]!.listeners[0]!.addresses;
    expect(addrs.find((a) => a.edgeId === works)!.evidence.answers).toEqual(by.RU!.sources);
    expect(
      addrs
        .filter((a) => a.edgeId !== works)
        .flatMap((a) => a.evidence.answers.map((x) => x.lastAt)),
    ).toEqual([null, null, null, null]);
    expect(ru.sources.map((s) => s.source)).toEqual(['globalping', 'checkhost', 'internal']);
    // Off the list: nothing is asked from there.
    expect(CountryViewResponse.parse(await get('countries/DE')).probes.asked).toBe(false);
  });

  test('a report suspect is judged against every name of its family, shown or not', async () => {
    const { t } = await setup();
    await t.run(async (ctx) => {
      const fam = (await ctx.db.query('sniFamilies').first())!;
      // A name of the family no listener carries, reported as much as a shown one.
      await ctx.db.insert('sniNames', {
        familyId: fam._id,
        name: 'd.example',
        seq: 9,
        status: 'active',
        qualification: { state: 'ok', consecutiveFails: 0 },
        checkedAt: Date.now(),
        updatedAt: Date.now(),
      });
      for (const r of await ctx.db.query('sniReportCounts').collect()) await ctx.db.delete(r._id);
      for (const name of ['c.example', 'd.example'])
        await ctx.db.insert('sniReportCounts', {
          name,
          country: 'IR',
          day: dayOf(Date.now()),
          weight: 4,
          updatedAt: Date.now(),
        });
    });
    const v = await t.query(internal.edgeCountryView.country, { country: 'IR' });
    const c = v.origins[0]!.listeners[0]!.names.find((n) => n.name === 'c.example')!;
    expect(c.reports).toEqual({ weight: 4, suspect: false });
  });

  test('the SNIs of a country: once each, its list, shared or only for it, and the count', async () => {
    const { t, listenerId } = await setup();
    // One name blocked in RU too; the transport picks by country, as any with a mark does.
    await t.run(async (ctx) => {
      const l = (await ctx.db.get(listenerId))!;
      await ctx.db.patch(listenerId, {
        sniPick: 'hrw1',
        tlsNames: (l.tlsNames ?? []).map((n) =>
          n.name === 'c.example' ? { ...n, blockedIn: ['RU'] } : n,
        ),
      });
    });
    const v = CountryViewResponse.parse(
      await t.query(internal.edgeCountryView.country, { country: 'IR' }),
    );
    // Used ones first (most handed first), the one members here never get last.
    expect(v.snis).toHaveLength(3);
    expect(v.snis.at(-1)).toMatchObject({ name: 'a.example', scope: 'not_here' });
    const byName = Object.fromEntries(v.snis.map((s) => [s.name, s]));
    expect(byName['b.example']).toMatchObject({
      scope: 'shared',
      family: 'fam',
      familyLabel: 'Fam',
      transports: 1,
    });
    expect(byName['c.example']).toMatchObject({ scope: 'only_here', blockedElsewhere: ['RU'] });
    expect(byName['a.example']).toMatchObject({ state: 'blocked', basis: 'mark', handed: 0 });
    // Members here are handed the two it may give them, and never the blocked one.
    expect(byName['b.example']!.handed + byName['c.example']!.handed).toBeGreaterThan(0);
    // The transport's own rows say the same.
    const c = v.origins[0]!.listeners[0]!.names.find((n) => n.name === 'c.example')!;
    expect(c).toMatchObject({ familyLabel: 'Fam', blockedElsewhere: ['RU'] });
    // The summary counts them per country: in RU, a.example is the one only for it.
    const ir = await t.query(internal.edgeCountryView.summaryRow, { country: 'IR' });
    const ru = await t.query(internal.edgeCountryView.summaryRow, { country: 'RU' });
    expect(ir!.snis).toEqual({ used: 2, onlyHere: 1, preferred: 0 });
    expect(ru!.snis).toEqual({ used: 2, onlyHere: 1, preferred: 0 });
    // Off the list, the shared names only: no rows.
    const de = await t.query(internal.edgeCountryView.country, { country: 'DE' });
    expect(de.snis).toEqual([]);
    // Nothing rendered hands out no SNI, so none counts as in use.
    await t.run((ctx) => upsertSettingRow(ctx, 'edge.render.enabled', 'false'));
    expect((await t.query(internal.edgeCountryView.country, { country: 'IR' })).snis).toEqual([]);
    expect((await t.query(internal.edgeCountryView.summaryRow, { country: 'IR' }))!.snis).toEqual({
      used: 0,
      onlyHere: 0,
      preferred: 0,
    });
  });

  test('every line of a full country list fits a transaction', async () => {
    const t = convexTest({ schema, modules, transactionLimits: true });
    await insertPanelServer(t);
    const codes =
      'IR RU CN TR AE KZ BY MM VN PK EG SA QA OM BH KW IQ SY TM TJ UZ AZ ET ER SD VE CU NI BD LK TH LA KH ID MY UG RW ZW KP AF'.split(
        ' ',
      );
    await t.run(async (ctx) => {
      await upsertSettingRow(ctx, 'edge.render.enabled', 'true');
      await upsertSettingRow(
        ctx,
        CENSORED_COUNTRIES_KEY,
        JSON.stringify(codes.map((code) => ({ code, checkEdges: true, checkNamesInside: false }))),
      );
    });
    const names = Array.from({ length: 12 }, (_, i) => `n${i}.example`);
    const { relayId, listenerId } = await registerRelay(t, {
      listeners: [realityListener({ listenerKey: 'u', tlsNames: names })],
    });
    for (let i = 0; i < 20; i++)
      await t.mutation(internal.relays.adoptEdge, {
        relayId,
        listenerId,
        ipv4: `198.51.100.${i + 1}`,
        publish: i === 0,
        verified: true,
      });
    const head = await t.query(internal.edgeCountryView.summaryHead, {});
    expect(head.countries).toHaveLength(40);
    // Each country's line is a transaction of its own.
    const rows = [];
    for (const country of head.countries)
      rows.push(await t.query(internal.edgeCountryView.summaryRow, { country }));
    expect(rows.every((r) => r !== null)).toBe(true);
    expect(rows[0]!.totals.addresses.unknown).toBe(1);
  });
});
