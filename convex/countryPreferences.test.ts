/// <reference types="vite/client" />
/**
 * Country preferences end to end (docs/edges.md "Country preferences"): one
 * country's exit locations and the edge locations meant for it, read and saved
 * together; the estimate before saving; the routes' scopes.
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { upsertSettingRow } from './appSettings';
import { CENSORED_COUNTRIES_KEY } from './lib/censoredCountries';
import { COUNTRY_EXITS_KEY, withCountryExit } from './lib/countryExits';
import { locationChoice, locationEdits, sortChoices } from './lib/countryPreferences';
import {
  createAccount,
  insertPanelServer,
  realityListener,
  registerRelay,
} from './lib/edges/testing/fixtures';
import { refuseNetwork } from './lib/edges/testing/mockFetch';
import { scopeFor } from './httpEdges';

const modules = import.meta.glob('./**/*.*s');

beforeEach(() => {
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
  refuseNetwork();
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('the pure rules', () => {
  const row = (id: string, codes: string[] = [], only = false) => ({
    _id: id,
    accountId: 'acc',
    provider: 'gcore',
    label: id,
    enabled: true,
    ...(codes.length ? { forCountries: { codes, ...(only ? { only: true } : {}) } } : {}),
  });

  test('withCountryExit replaces one row and keeps the rest', () => {
    const stored = [
      { country: 'IR', locations: ['a'] },
      { country: 'RU', locations: ['b'] },
    ];
    expect(withCountryExit(stored, 'IR', [' c ', 'c', 'd'])).toEqual([
      { country: 'RU', locations: ['b'] },
      { country: 'IR', locations: ['c', 'd'] },
    ]);
    expect(withCountryExit(stored, 'IR', [])).toEqual([{ country: 'RU', locations: ['b'] }]);
  });

  test('a location box is locked when the change would be refused', () => {
    expect(locationChoice(row('a', ['IR'], true), null, 'IR', true, 0).locked).toBe('only_last');
    expect(locationChoice(row('a', ['IR', 'RU'], true), null, 'IR', true, 0).locked).toBeNull();
    expect(locationChoice(row('a'), null, 'TR', false, 0).locked).toBe('unlisted');
    // A location already meant for an unlisted country can still drop it.
    expect(locationChoice(row('a', ['TR']), null, 'TR', false, 0).locked).toBeNull();
    const eight = ['A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7', 'A8'];
    expect(locationChoice(row('a', eight), null, 'IR', true, 0).locked).toBe('full');
    const c = locationChoice(row('a', ['IR', 'RU']), { name: 'Acc' }, 'IR', true, 2);
    expect(c).toMatchObject({ meantFor: true, others: ['RU'], accountName: 'Acc', inUse: 2 });
  });

  test('disabled locations are hidden unless meant for the country', () => {
    const off = { ...locationChoice(row('b'), null, 'IR', true, 0), enabled: false };
    const offMeant = { ...locationChoice(row('c', ['IR']), null, 'IR', true, 0), enabled: false };
    const on = locationChoice(row('a'), null, 'IR', true, 0);
    expect(sortChoices([off, offMeant, on]).map((c) => c.locationId)).toEqual(['a', 'c']);
  });

  test('locationEdits adds and removes only this country', () => {
    const rows = [row('a', ['RU']), row('b', ['IR', 'RU']), row('c')];
    const r = locationEdits(rows, 'IR', ['a', 'c']);
    expect(r.ok && r.edits.map((e) => [e.row._id, e.codes])).toEqual([
      ['a', ['RU', 'IR']],
      ['b', ['RU']],
      ['c', ['IR']],
    ]);
    expect(locationEdits(rows, 'IR', ['b'])).toEqual({ ok: true, edits: [] });
    expect(locationEdits(rows, 'IR', ['zzz'])).toEqual({ ok: false, unknown: 'zzz' });
  });
});

/** One node with an address in use at the account's location. */
async function setup(opts: { steer?: boolean } = {}) {
  const t = convexTest(schema, modules);
  await insertPanelServer(t);
  await t.run(async (ctx) => {
    await upsertSettingRow(ctx, 'edge.enabled', 'true');
    await upsertSettingRow(ctx, 'edge.render.enabled', 'true');
    if (opts.steer !== false) await upsertSettingRow(ctx, 'delivery.country.steer', 'true');
    await upsertSettingRow(
      ctx,
      CENSORED_COUNTRIES_KEY,
      JSON.stringify([
        { code: 'IR', checkEdges: true, checkNamesInside: false },
        { code: 'RU', checkEdges: true, checkNamesInside: false },
      ]),
    );
  });
  const accountId = await createAccount(t, { provider: 'upcloud', name: 'acc' });
  const locationId = (await t.query(internal.edgeLocations.listForAccount, { accountId }))[0]!
    .id as Id<'edgeLocations'>;
  const { relayId, listenerId } = await registerRelay(t, {
    listeners: [realityListener({ listenerKey: 'u', tlsNames: ['a.example', 'b.example'] })],
  });
  const adopt = (ipv4: string) =>
    t.mutation(internal.relays.adoptEdge, {
      relayId,
      listenerId,
      ipv4,
      publish: true,
      verified: true,
    });
  const here = (await adopt('198.51.100.1')).edgeId as Id<'edges'>;
  await adopt('198.51.100.2');
  await t.run(async (ctx) => {
    await ctx.db.patch(here, { locationId, provider: 'upcloud', placeKey: 'de-fra1' });
  });
  return { t, accountId, locationId, relayId };
}

describe('one country, read and saved', () => {
  test('the view lists every edge location with its state for the country', async () => {
    const { t, locationId } = await setup();
    await t.mutation(internal.edgeLocations.setForCountries, { id: locationId, codes: ['RU'] });
    const v = await t.query(internal.countryPreferences.view, { country: 'ir' });
    expect(v).toMatchObject({ country: 'IR', listed: true, steering: true, exits: [] });
    expect(v.edgeLocations).toEqual([
      expect.objectContaining({
        locationId,
        accountName: 'acc',
        meantFor: false,
        others: ['RU'],
        inUse: 1,
        locked: null,
      }),
    ]);
    await expect(t.query(internal.countryPreferences.view, { country: 'ZZ' })).rejects.toThrow(
      /Not a country code/,
    );
  });

  test('one save writes the exits row and the locations, each audited, epochs moved once', async () => {
    const { t, locationId, relayId, accountId } = await setup();
    await t.run((ctx) =>
      upsertSettingRow(
        ctx,
        COUNTRY_EXITS_KEY,
        JSON.stringify([{ country: 'RU', locations: ['ru-a'] }]),
      ),
    );
    const epoch = () => t.run(async (ctx) => (await ctx.db.get(relayId))!.publicationEpoch);
    const before = await epoch();
    const r = await t.mutation(internal.countryPreferences.save, {
      country: 'IR',
      exits: ['ir-a', 'ir-b'],
      edgeLocationIds: [locationId],
    });
    expect(r).toEqual({ ok: true, exitsChanged: true, locationsChanged: 1, nodes: 1 });
    expect(await epoch()).toBe(before + 1);
    const stored = await t.run(async (ctx) =>
      JSON.parse(
        (await ctx.db
          .query('appSettings')
          .withIndex('by_key', (q) => q.eq('key', COUNTRY_EXITS_KEY))
          .unique())!.value,
      ),
    );
    expect(stored).toEqual([
      { country: 'RU', locations: ['ru-a'] },
      { country: 'IR', locations: ['ir-a', 'ir-b'] },
    ]);
    const loc = (await t.query(internal.edgeLocations.listForAccount, { accountId }))[0]!;
    expect(loc.meantFor).toEqual(['IR']);
    const actions = await t.run(async (ctx) =>
      (await ctx.db.query('auditLog').collect()).map((a) => a.action),
    );
    expect(actions).toEqual(
      expect.arrayContaining(['admin.settings.change', 'edge.location.countries']),
    );
    // The same again changes nothing.
    expect(
      await t.mutation(internal.countryPreferences.save, {
        country: 'IR',
        exits: ['ir-a', 'ir-b'],
        edgeLocationIds: [locationId],
      }),
    ).toEqual({ ok: true, exitsChanged: false, locationsChanged: 0, nodes: 0 });
    // Clearing both.
    await t.mutation(internal.countryPreferences.save, {
      country: 'IR',
      exits: [],
      edgeLocationIds: [],
    });
    const after = await t.query(internal.countryPreferences.view, { country: 'IR' });
    expect(after.exits).toEqual([]);
    expect(after.edgeLocations[0]!.meantFor).toBe(false);
  });

  test('an unlisted country cannot be added to a location; an unknown id writes nothing', async () => {
    const { t, locationId } = await setup();
    await expect(
      t.mutation(internal.countryPreferences.save, {
        country: 'TR',
        edgeLocationIds: [locationId],
      }),
    ).rejects.toThrow(/not on the censored-country list/);
    await expect(
      t.mutation(internal.countryPreferences.save, {
        country: 'IR',
        exits: ['ir-a'],
        edgeLocationIds: ['nope'],
      }),
    ).rejects.toThrow(/Location not found/);
    // The whole save was refused: the exits row was not written either.
    expect((await t.query(internal.countryPreferences.view, { country: 'IR' })).exits).toEqual([]);
  });

  test('the summary lists listed countries and any with a preference', async () => {
    const { t, locationId } = await setup();
    await t.mutation(internal.countryPreferences.save, {
      country: 'RU',
      edgeLocationIds: [locationId],
    });
    await t.mutation(internal.countryPreferences.save, { country: 'TR', exits: ['tr-a'] });
    const s = await t.query(internal.countryPreferences.summary, {});
    expect(s.countries.map((c) => c.country)).toEqual(['IR', 'RU', 'TR']);
    expect(s.countries[1]).toMatchObject({
      listed: true,
      edgeLocations: [expect.objectContaining({ locationId, accountName: 'acc' })],
    });
    expect(s.countries[2]).toMatchObject({ listed: false, exits: [{ code: 'tr-a' }] });
  });
});

describe('the estimate', () => {
  test('says how many members of the country would start somewhere else', async () => {
    const { t, locationId } = await setup();
    const e = await t.query(internal.countryPreferences.estimate, {
      country: 'IR',
      edgeLocationIds: [locationId],
    });
    expect(e).toMatchObject({ steering: true, listed: true, changed: 1 });
    expect(e.nodes).toHaveLength(1);
    expect(e.nodes[0]!.sampled).toBeGreaterThan(0);
    expect(e.nodes[0]!.moved).toBeGreaterThan(0);
    expect(e.nodes[0]!.moved).toBeLessThanOrEqual(e.nodes[0]!.sampled);
  });

  test('moves nobody with steering off or nothing changed', async () => {
    const { t, locationId } = await setup({ steer: false });
    expect(
      await t.query(internal.countryPreferences.estimate, {
        country: 'IR',
        edgeLocationIds: [locationId],
      }),
    ).toEqual({ steering: false, listed: true, changed: 1, nodes: [] });
    expect(
      await t.query(internal.countryPreferences.estimate, { country: 'IR', edgeLocationIds: [] }),
    ).toMatchObject({ changed: 0, nodes: [] });
  });
});

describe('route scopes', () => {
  test('reads and the estimate are read scope; a save is manage', () => {
    expect(scopeFor(['countries', 'preferences'], 'GET')).toBe('admin:servers:read');
    expect(scopeFor(['countries', 'IR', 'preferences'], 'GET')).toBe('admin:servers:read');
    expect(scopeFor(['countries', 'IR', 'preferences', 'estimate'], 'POST')).toBe(
      'admin:servers:read',
    );
    expect(scopeFor(['countries', 'IR', 'preferences'], 'POST')).toBe('admin:servers:manage');
  });
});
