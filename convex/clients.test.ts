/// <reference types="vite/client" />
/**
 * The DB-driven recommended-client catalog: CRUD + name uniqueness, the
 * resolveClients empty→defaults fallback, the public projection (enabled-only,
 * sorted, no CMS internals), and that publicConfig.get ships it.
 */
import { convexTest } from 'convex-test';
import { describe, expect, test } from 'vitest';
import schema from './schema';
import { api, internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import {
  DEFAULT_CLIENTS,
  resolveClients,
  publicClients,
  type ClientBackend,
} from './lib/clientCatalog';

const modules = import.meta.glob('./**/*.*s');

describe('clients CRUD', () => {
  test('create/update reject non-https catalog URLs (member-facing <a href> safety)', async () => {
    const t = convexTest(schema, modules);
    // An http:// install page is a malware channel for this audience; a
    // javascript:/data: scheme is one CSP relaxation away from stored XSS.
    for (const bad of ['http://evil.example/app.apk', 'javascript:alert(1)', 'data:text/html,x']) {
      await expect(
        t.mutation(internal.clients.create, {
          name: `Bad-${bad.length}`,
          platforms: ['android'],
          backends: ['remnawave'],
          homepageUrl: bad,
        }),
      ).rejects.toThrow(/https/i);
    }
    // sourceUrl is validated too (empty/null still clears it).
    await expect(
      t.mutation(internal.clients.create, {
        name: 'BadSource',
        platforms: [],
        backends: ['remnawave'],
        homepageUrl: 'https://ok.example',
        sourceUrl: 'http://insecure.example',
      }),
    ).rejects.toThrow(/https/i);

    const ok = await t.mutation(internal.clients.create, {
      name: 'Good',
      platforms: [],
      backends: ['remnawave'],
      homepageUrl: 'https://ok.example',
      sourceUrl: 'https://github.com/org/repo',
    });
    expect(ok.sourceUrl).toBe('https://github.com/org/repo');
    await expect(
      t.mutation(internal.clients.update, {
        id: ok.id as Id<'clients'>,
        homepageUrl: 'http://evil.example',
      }),
    ).rejects.toThrow(/https/i);
    // Clearing sourceUrl with null still works.
    const cleared = await t.mutation(internal.clients.update, {
      id: ok.id as Id<'clients'>,
      sourceUrl: null,
    });
    expect(cleared.sourceUrl).toBeNull();
  });

  test('create normalizes platforms + rejects a duplicate name', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.clients.create, {
      name: 'TestApp',
      platforms: ['android', 'ios', 'bogus'],
      backends: ['remnawave'],
      homepageUrl: 'https://example.com',
      schemeId: 'hiddify',
      hwid: true,
    });
    expect(created.name).toBe('TestApp');
    expect(created.platforms).toEqual(['android', 'ios']); // 'bogus' dropped
    expect(created.schemeId).toBe('hiddify');
    expect(created.enabled).toBe(true); // default

    const { clients } = await t.query(internal.clients.listForAdmin, {});
    expect(clients.map((c) => c.name)).toContain('TestApp');

    await expect(
      t.mutation(internal.clients.create, {
        name: 'TestApp',
        platforms: [],
        backends: ['remnawave'],
        homepageUrl: 'https://x.com',
      }),
    ).rejects.toThrow(/already exists/i);
  });

  test('update patches, clears the scheme with null; remove deletes', async () => {
    const t = convexTest(schema, modules);
    const c = await t.mutation(internal.clients.create, {
      name: 'App2',
      platforms: ['ios'],
      backends: ['remnawave'],
      homepageUrl: 'https://a.com',
      schemeId: 'clash',
    });
    const upd = await t.mutation(internal.clients.update, {
      id: c.id as Id<'clients'>,
      schemeId: null,
      enabled: false,
    });
    expect(upd.schemeId).toBeNull();
    expect(upd.enabled).toBe(false);

    await t.mutation(internal.clients.remove, { id: c.id as Id<'clients'> });
    const { clients } = await t.query(internal.clients.listForAdmin, {});
    expect(clients.find((x) => x.name === 'App2')).toBeUndefined();
  });

  test('upsertByName creates then patches, preserving unspecified fields', async () => {
    const t = convexTest(schema, modules);
    const a = await t.mutation(internal.clients.upsertByName, {
      name: 'UpApp',
      homepageUrl: 'https://u.com',
      backends: ['remnawave'],
      platforms: ['android'],
      easeOfUse: 'easy',
    });
    expect(a.created).toBe(true);
    expect(a.easeOfUse).toBe('easy');
    const b = await t.mutation(internal.clients.upsertByName, { name: 'UpApp', priority: 5 });
    expect(b.created).toBe(false);
    expect(b.priority).toBe(5);
    expect(b.homepageUrl).toBe('https://u.com'); // preserved
    expect(b.easeOfUse).toBe('easy'); // preserved
    const c = await t.mutation(internal.clients.upsertByName, { name: 'UpApp', easeOfUse: null });
    expect(c.easeOfUse).toBeNull(); // null clears the rating
  });

  test('per-platform install links: https only, blanks dropped, null clears, public', async () => {
    const t = convexTest(schema, modules);
    const store = 'https://store.example/app';
    const app = {
      name: 'Stores',
      homepageUrl: 'https://s.example',
      backends: ['remnawave' as const],
      platforms: ['android'],
    };
    const made = await t.mutation(internal.clients.upsertByName, {
      ...app,
      installUrls: { android: ` ${store} `, ios: '' },
    });
    expect(made.installUrls).toEqual({ android: store });
    // A patch that does not name them keeps them.
    const kept = await t.mutation(internal.clients.upsertByName, { name: 'Stores', priority: 3 });
    expect(kept.installUrls).toEqual({ android: store });
    const pub = await t.run(async (ctx) => publicClients(await resolveClients(ctx.db)));
    expect(pub[0]!.installUrls).toEqual({ android: store });

    const id = made.id as Id<'clients'>;
    for (const bad of ['http://store.example/app', 'javascript:alert(1)'])
      await expect(
        t.mutation(internal.clients.update, { id, installUrls: { ios: bad } }),
      ).rejects.toThrow(/https/);
    const cleared = await t.mutation(internal.clients.update, { id, installUrls: null });
    expect(cleared.installUrls).toBeNull();
  });

  test("App Store countries: the default app's own list until an admin sets one", async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedClients, {});
    const pub = async (name: string) =>
      (await t.run(async (ctx) => publicClients(await resolveClients(ctx.db)))).find(
        (c) => c.name === name,
      )?.appStoreMissing;
    const row = (await t.query(internal.clients.listForAdmin, {})).clients.find(
      (c) => c.name === 'Hiddify',
    )!;
    // Not stored, so a deployment seeded before the field has it too.
    expect(row.appStoreMissing).toBeNull();
    expect(await pub('Hiddify')).toEqual(['CN', 'RU']);
    const set = (appStoreMissing: string[] | null) =>
      t.mutation(internal.clients.upsertByName, { name: 'Hiddify', appStoreMissing });
    await set(['ru', 'RU ']);
    expect(await pub('Hiddify')).toEqual(['RU']);
    await set([]); // in every store
    expect(await pub('Hiddify')).toEqual([]);
    await set(null);
    expect(await pub('Hiddify')).toEqual(['CN', 'RU']);
    await expect(set(['Russia'])).rejects.toThrow(/country codes/);
  });

  test('ipv6 tri-state round-trips: true / false / null clears to untested', async () => {
    const t = convexTest(schema, modules);
    const a = await t.mutation(internal.clients.upsertByName, {
      name: 'V6App',
      homepageUrl: 'https://v6.example',
      backends: ['remnawave'],
      platforms: ['android'],
      ipv6: true,
    });
    expect(a.ipv6).toBe(true);
    // Unspecified → preserved.
    const b = await t.mutation(internal.clients.upsertByName, { name: 'V6App', priority: 3 });
    expect(b.ipv6).toBe(true);
    // Explicit false = verified IPv4-only (distinct from untested).
    const c = await t.mutation(internal.clients.upsertByName, { name: 'V6App', ipv6: false });
    expect(c.ipv6).toBe(false);
    // Null clears back to untested.
    const d = await t.mutation(internal.clients.upsertByName, { name: 'V6App', ipv6: null });
    expect(d.ipv6).toBeNull();
  });

  test('xhttp tri-state round-trips through create, update and upsertByName', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.clients.create, {
      name: 'XApp',
      platforms: ['android'],
      backends: ['remnawave'],
      homepageUrl: 'https://x.example',
      xhttp: false,
    });
    expect(created.xhttp).toBe(false); // can't, distinct from untested
    const id = created.id as Id<'clients'>;
    // Unspecified → preserved.
    expect((await t.mutation(internal.clients.update, { id, priority: 2 })).xhttp).toBe(false);
    expect((await t.mutation(internal.clients.update, { id, xhttp: true })).xhttp).toBe(true);
    // Null clears back to untested.
    expect((await t.mutation(internal.clients.update, { id, xhttp: null })).xhttp).toBeNull();
    const up = await t.mutation(internal.clients.upsertByName, { name: 'XApp', xhttp: false });
    expect(up.xhttp).toBe(false);
    // A row that never had it reads as untested.
    const plain = await t.mutation(internal.clients.create, {
      name: 'Plain',
      platforms: [],
      backends: ['remnawave'],
      homepageUrl: 'https://p.example',
    });
    expect(plain.xhttp).toBeNull();
  });

  test('hysteria2 tri-state round-trips, and the projection carries it', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.clients.create, {
      name: 'HyApp',
      platforms: ['android'],
      backends: ['remnawave'],
      homepageUrl: 'https://hy.example',
      hysteria2: true,
    });
    expect(created.hysteria2).toBe(true);
    const id = created.id as Id<'clients'>;
    expect((await t.mutation(internal.clients.update, { id, priority: 2 })).hysteria2).toBe(true);
    expect((await t.mutation(internal.clients.update, { id, hysteria2: false })).hysteria2).toBe(
      false,
    );
    expect(
      (await t.mutation(internal.clients.update, { id, hysteria2: null })).hysteria2,
    ).toBeNull();
    const up = await t.mutation(internal.clients.upsertByName, { name: 'HyApp', hysteria2: true });
    expect(up.hysteria2).toBe(true);
    const pub = await t.run(async (ctx) => publicClients(await resolveClients(ctx.db)));
    expect(pub.find((c) => c.name === 'HyApp')?.hysteria2).toBe(true);
  });

  test('hysteria2 defaults: only the recorded apps, every other app untested', () => {
    // A `true` needs a record (convex/clientCompatibility.test.ts holds that).
    const RECORDED = new Set(['v2rayNG', 'v2rayN']);
    for (const c of DEFAULT_CLIENTS)
      expect(c.hysteria2, c.name).toBe(RECORDED.has(c.name) ? true : undefined);
  });

  test('description round-trips (trimmed + capped), null clears it', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.clients.create, {
      name: 'DescApp',
      platforms: ['android'],
      backends: ['remnawave'],
      homepageUrl: 'https://d.example',
      description: '  A fine app.  ',
    });
    expect(created.description).toBe('A fine app.'); // trimmed

    const capped = await t.mutation(internal.clients.update, {
      id: created.id as Id<'clients'>,
      description: 'x'.repeat(400),
    });
    expect(capped.description?.length).toBe(280); // length-capped

    const cleared = await t.mutation(internal.clients.update, {
      id: created.id as Id<'clients'>,
      description: null,
    });
    expect(cleared.description).toBeNull(); // null clears → SPA i18n fallback
  });

  test('refreshDefaultClients overwrites default-managed fields, keeps enabled + admin rows', async () => {
    const t = convexTest(schema, modules);
    // Seed the defaults, then simulate the pre-repoint state: a stale install
    // URL + no rating, and an admin's enabled=false choice.
    await t.mutation(internal.seed.seedClients, {});
    const { clients } = await t.query(internal.clients.listForAdmin, {});
    const hiddify = clients.find((c) => c.name === 'Hiddify')!;
    await t.mutation(internal.clients.update, {
      id: hiddify.id as Id<'clients'>,
      homepageUrl: 'https://stale.example',
      easeOfUse: null,
      enabled: false,
      description: 'Admin blurb the refresh must keep.',
    });
    // A deployment seeded while Anywhere was still marked IPv4-only.
    const anywhere = clients.find((c) => c.name === 'Anywhere')!;
    await t.mutation(internal.clients.update, { id: anywhere.id as Id<'clients'>, ipv6: false });
    // An admin-added client the refresh must not touch.
    await t.mutation(internal.clients.create, {
      name: 'AdminOnly',
      platforms: ['android'],
      backends: ['remnawave'],
      homepageUrl: 'https://admin.example',
    });

    const res = await t.mutation(internal.seed.refreshDefaultClients, {});
    expect(res.updated).toBe(DEFAULT_CLIENTS.length);
    expect(res.inserted).toBe(0);

    const after = (await t.query(internal.clients.listForAdmin, {})).clients;
    const h = after.find((c) => c.name === 'Hiddify')!;
    const def = DEFAULT_CLIENTS.find((c) => c.name === 'Hiddify')!;
    expect(h.homepageUrl).toBe(def.homepageUrl); // default re-applied
    expect(h.installUrls).toEqual(def.installUrls); // and its store links
    expect(h.easeOfUse).toBe('easy'); // rating re-applied
    expect(h.enabled).toBe(false); // admin's enabled choice preserved
    expect(h.description).toBe('Admin blurb the refresh must keep.'); // admin blurb preserved
    const admin = after.find((c) => c.name === 'AdminOnly')!;
    expect(admin.homepageUrl).toBe('https://admin.example'); // untouched
    // The refresh is how a catalog fix (Anywhere's IPv6) reaches a running deployment.
    expect(after.find((c) => c.name === 'Anywhere')!.ipv6).toBe(true);
  });

  test('a renamed default keeps its stored row under the new name, never listed twice', async () => {
    const t = convexTest(schema, modules);
    // A deployment seeded while Clash Party was still Mihomo Party, which an
    // admin turned off and described.
    const old = await t.mutation(internal.clients.create, {
      name: 'Mihomo Party',
      platforms: ['windows', 'desktop'],
      backends: ['remnawave'],
      homepageUrl: 'https://github.com/mihomo-party-org/mihomo-party/releases/latest',
    });
    await t.mutation(internal.clients.update, {
      id: old.id as Id<'clients'>,
      enabled: false,
      description: 'Admin blurb the rename must keep.',
    });

    // The deploy seed renames it before it inserts what is missing.
    await t.mutation(internal.seed.seedClients, {});
    let rows = (await t.query(internal.clients.listForAdmin, {})).clients;
    expect(rows.some((c) => c.name === 'Mihomo Party')).toBe(false);
    const party = rows.filter((c) => c.name === 'Clash Party');
    expect(party).toHaveLength(1);
    expect(party[0]!.id).toBe(old.id);
    expect(party[0]!.enabled).toBe(false);
    expect(party[0]!.description).toBe('Admin blurb the rename must keep.');
    expect(rows.some((c) => c.name === 'Clash Meta for Android')).toBe(true);

    // The refresh then repoints its links.
    await t.mutation(internal.seed.refreshDefaultClients, {});
    rows = (await t.query(internal.clients.listForAdmin, {})).clients;
    expect(rows.find((c) => c.name === 'Clash Party')!.homepageUrl).toBe(
      'https://github.com/mihomo-party-org/clash-party/releases/latest',
    );
    expect(rows).toHaveLength(DEFAULT_CLIENTS.length);
  });

  test('the "Clash" row becomes "Clash Verge Rev" (the name the app goes by)', async () => {
    const t = convexTest(schema, modules);
    // A deployment seeded under the old name, then a deploy of this catalog.
    await t.run(async (ctx) => {
      for (const c of DEFAULT_CLIENTS)
        await ctx.db.insert('clients', {
          name: c.name === 'Clash Verge Rev' ? 'Clash' : c.name,
          enabled: c.enabled,
          platforms: c.platforms,
          backends: c.backends,
          homepageUrl: c.homepageUrl,
          hwid: c.hwid,
          openSource: c.openSource ?? false,
          priority: c.priority,
          updatedAt: Date.now(),
        });
    });
    await t.mutation(internal.seed.seedClients, {});
    const rows = (await t.query(internal.clients.listForAdmin, {})).clients;
    expect(rows.some((c) => c.name === 'Clash')).toBe(false);
    expect(rows.filter((c) => c.name === 'Clash Verge Rev')).toHaveLength(1);
    expect(rows).toHaveLength(DEFAULT_CLIENTS.length);
  });

  test('a rename never overwrites a row already under the new name', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedClients, {});
    await t.mutation(internal.clients.create, {
      name: 'Mihomo Party',
      platforms: ['windows'],
      backends: ['remnawave'],
      homepageUrl: 'https://admin.example',
    });
    await t.mutation(internal.seed.refreshDefaultClients, {});
    const rows = (await t.query(internal.clients.listForAdmin, {})).clients;
    expect(rows.filter((c) => c.name === 'Clash Party')).toHaveLength(1);
    // The admin's own row stays where it is, for the admin to remove.
    expect(rows.find((c) => c.name === 'Mihomo Party')?.homepageUrl).toBe('https://admin.example');
  });

  test('a deployment seeded before xhttp gets the flags from the refresh, not the deploy seed', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedClients, {});
    // Rows seeded before the flag existed carry none.
    for (const c of (await t.query(internal.clients.listForAdmin, {})).clients) {
      await t.mutation(internal.clients.update, { id: c.id as Id<'clients'>, xhttp: null });
    }
    // The deploy's insert-if-missing seed leaves existing rows untested.
    await t.mutation(internal.seed.seedClients, {});
    const seeded = (await t.query(internal.clients.listForAdmin, {})).clients;
    expect(seeded.every((c) => c.xhttp === null)).toBe(true);

    await t.mutation(internal.seed.refreshDefaultClients, {});
    const after = (await t.query(internal.clients.listForAdmin, {})).clients;
    const flag = (name: string) => after.find((c) => c.name === name)!.xhttp;
    expect(flag('sing-box')).toBe(false);
    expect(flag('Karing')).toBe(false);
    expect(flag('Hiddify')).toBe(true);
    expect(flag('Shadowrocket')).toBeNull();
    // And the public projection carries what the setup page filters on.
    const pub = await t.run(async (ctx) => publicClients(await resolveClients(ctx.db)));
    expect(pub.find((c) => c.name === 'Karing')?.xhttp).toBe(false);
    expect(pub.find((c) => c.name === 'Shadowrocket')?.xhttp).toBeUndefined();
  });
});

describe('clientCatalog resolve + project', () => {
  test('resolveClients falls back to DEFAULT_CLIENTS when the table is empty', async () => {
    const t = convexTest(schema, modules);
    const list = await t.run((ctx) => resolveClients(ctx.db));
    expect(list.length).toBe(DEFAULT_CLIENTS.length);
    expect(list.map((c) => c.name)).toContain('Hiddify');
  });

  test('resolveClients returns the table rows once populated', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.clients.create, {
      name: 'Only',
      platforms: ['android'],
      backends: ['remnawave'],
      homepageUrl: 'https://o.com',
    });
    const list = await t.run((ctx) => resolveClients(ctx.db));
    expect(list.map((c) => c.name)).toEqual(['Only']);
  });

  test('publicClients: enabled-only, priority-sorted, no CMS internals', () => {
    const projected = publicClients([
      {
        name: 'B',
        platforms: [],
        backends: ['remnawave'],
        homepageUrl: 'x',
        schemeId: null,
        hwid: false,
        description: 'An admin blurb that must reach members.',
        enabled: true,
        priority: 20,
      },
      {
        name: 'A',
        platforms: [],
        backends: ['remnawave'],
        homepageUrl: 'x',
        schemeId: 'hiddify',
        hwid: false,
        enabled: true,
        priority: 10,
      },
      {
        name: 'Off',
        platforms: [],
        backends: ['remnawave'],
        homepageUrl: 'x',
        schemeId: null,
        hwid: false,
        enabled: false,
        priority: 5,
      },
    ]);
    expect(projected.map((c) => c.name)).toEqual(['A', 'B']); // sorted; 'Off' filtered
    expect(projected[0]).not.toHaveProperty('enabled');
    expect(projected[0]).not.toHaveProperty('priority');
    // The admin-set blurb travels to members (i18n-fallback happens client-side).
    expect(projected.find((c) => c.name === 'B')?.description).toBe(
      'An admin blurb that must reach members.',
    );
  });

  test('Anywhere is Apple-only: no Android tab, App Store install link', () => {
    const anywhere = DEFAULT_CLIENTS.find((c) => c.name === 'Anywhere')!;
    // Verified upstream (iOS/iPadOS/tvOS, runs on Apple-silicon Macs): the app
    // has NO Android build, and installs come from the App Store.
    expect(anywhere.platforms).not.toContain('android');
    expect(anywhere.platforms).toContain('ios');
    expect(anywhere.homepageUrl).toMatch(/^https:\/\/apps\.apple\.com\//);
  });

  test('ipv6 defaults carry only VERIFIED states and reach the public projection', () => {
    const find = (name: string) => DEFAULT_CLIENTS.find((c) => c.name === name);
    // Verified live 2026-08-30: sing-box gets the dual-stack tun template.
    // Anywhere supports IPv6 (verified 2026-10-17). Everything else
    // stays untested (unset).
    expect(find('sing-box')?.ipv6).toBe(true);
    expect(find('Anywhere')?.ipv6).toBe(true);
    expect(find('Hiddify')?.ipv6).toBeUndefined();
    const projected = publicClients(DEFAULT_CLIENTS);
    expect(projected.find((c) => c.name === 'sing-box')?.ipv6).toBe(true);
    expect(projected.find((c) => c.name === 'Anywhere')?.ipv6).toBe(true);
  });

  test('xhttp defaults: what reaches each app through FCP, carried by the projection', () => {
    const flags = Object.fromEntries(DEFAULT_CLIENTS.map((c) => [c.name, c.xhttp]));
    expect(flags).toEqual({
      // sing-box has no XHTTP; Karing gets sing-box bodies (built without it).
      'sing-box': false,
      Karing: false,
      Outline: false,
      Hiddify: true,
      v2rayNG: true,
      v2rayN: true,
      Throne: true,
      Anywhere: true,
      'Clash Verge Rev': true,
      FlClash: true,
      'Clash Meta for Android': true,
      'Clash Party': true,
      // XHTTP under REALITY unverified: untested, so still shown.
      Shadowrocket: undefined,
    });
    const projected = publicClients(DEFAULT_CLIENTS);
    for (const c of projected) expect(c.xhttp, c.name).toBe(flags[c.name]);
  });

  test('DEFAULT_CLIENTS carry open-source metadata (labels + source repos)', () => {
    const find = (name: string) => DEFAULT_CLIENTS.find((c) => c.name === name);
    // 7 of the 8 originals are open source; Shadowrocket is the lone proprietary one.
    expect(find('Hiddify')?.openSource).toBe(true);
    expect(find('Hiddify')?.license).toBe('GPL-3.0');
    expect(find('Shadowrocket')?.openSource).toBe(false);
    expect(find('Shadowrocket')?.license).toBe('Proprietary');
    // the verified open-source additions are present + labeled OSS
    for (const name of ['Anywhere', 'v2rayN', 'FlClash', 'Clash Party', 'Clash Meta for Android']) {
      expect(find(name)?.openSource, name).toBe(true);
    }
    // every open-source app advertises a public source repo
    for (const c of DEFAULT_CLIENTS) {
      if (c.openSource) expect(c.sourceUrl, c.name).toBeTruthy();
    }
  });

  test('DEFAULT_CLIENTS all carry an ease-of-use rating + install-page (non-repo-root) URLs', () => {
    for (const c of DEFAULT_CLIENTS) {
      expect(c.easeOfUse, c.name).toMatch(/^(easy|moderate|advanced)$/);
      // The Install link must land on a page with downloads, not a bare source
      // repo root (github.com/<org>/<repo> with no further path).
      expect(c.homepageUrl, c.name).not.toMatch(/^https:\/\/github\.com\/[^/]+\/[^/]+$/);
      // An iPhone installs from the App Store, an Android link is a real listing.
      const { ios, android } = c.installUrls ?? {};
      if (ios) expect(ios, c.name).toMatch(/^https:\/\/apps\.apple\.com\/.*\/id\d+$/);
      if (android)
        expect(android, c.name).toMatch(/^https:\/\/play\.google\.com\/store\/apps\/details\?id=/);
    }
  });

  test('publicClients ranks open-source ahead of proprietary, then by priority', () => {
    const projected = publicClients([
      {
        name: 'Proprietary-best-priority',
        platforms: [],
        backends: ['remnawave'],
        homepageUrl: 'x',
        schemeId: null,
        hwid: false,
        openSource: false,
        enabled: true,
        priority: 1,
      },
      {
        name: 'OSS-worst-priority',
        platforms: [],
        backends: ['remnawave'],
        homepageUrl: 'x',
        schemeId: null,
        hwid: false,
        openSource: true,
        sourceUrl: 'https://example.com/src',
        enabled: true,
        priority: 99,
      },
    ]);
    // The open-source app wins despite the worse (higher) priority number.
    expect(projected.map((c) => c.name)).toEqual([
      'OSS-worst-priority',
      'Proprietary-best-priority',
    ]);
    expect(projected[0].openSource).toBe(true);
    expect(projected[0].sourceUrl).toBe('https://example.com/src');
  });

  test('publicClients ranks by ease within an OSS group; OSS still beats proprietary-easy', () => {
    const base = {
      platforms: [],
      backends: ['remnawave'] satisfies ClientBackend[],
      homepageUrl: 'x',
      schemeId: null,
      hwid: false,
      enabled: true,
    };
    const projected = publicClients([
      { ...base, name: 'oss-advanced', openSource: true, easeOfUse: 'advanced', priority: 1 },
      { ...base, name: 'oss-easy', openSource: true, easeOfUse: 'easy', priority: 99 },
      // unrated = moderate → between easy and advanced despite a better priority
      { ...base, name: 'oss-unrated', openSource: true, priority: 1 },
      { ...base, name: 'prop-easy', openSource: false, easeOfUse: 'easy', priority: 1 },
    ]);
    expect(projected.map((c) => c.name)).toEqual([
      'oss-easy',
      'oss-unrated',
      'oss-advanced',
      'prop-easy',
    ]);
    expect(projected[0].easeOfUse).toBe('easy'); // shipped in the projection
  });

  test('publicConfig.get ships the clients catalog (defaults when unseeded)', async () => {
    const t = convexTest(schema, modules);
    const cfg = await t.query(api.publicConfig.get, {});
    expect(Array.isArray(cfg.clients)).toBe(true);
    expect(cfg.clients.map((c) => c.name)).toContain('Hiddify');
    expect(cfg.clients[0]).not.toHaveProperty('enabled');
  });
});

describe('apps that refresh by themselves', () => {
  test('the public list puts apps that refresh by themselves first, open source first within', () => {
    const base = DEFAULT_CLIENTS[0]!;
    const row = (name: string, extra: Partial<typeof base>) => ({
      ...base,
      name,
      enabled: true,
      priority: 1,
      ...extra,
    });
    const names = publicClients([
      row('Manual', { autoRefresh: 'never', priority: 0 }),
      row('Unknown', { autoRefresh: undefined, priority: 0 }),
      row('ClosedOn', { autoRefresh: 'on', openSource: false }),
      row('Off', { autoRefresh: 'off', priority: 0 }),
      row('OpenOn', { autoRefresh: 'on' }),
    ]).map((c) => c.name);
    expect(names).toEqual(['OpenOn', 'ClosedOn', 'Off', 'Manual', 'Unknown']);
  });

  test('every default app records a value or is deliberately unverified', () => {
    // Shadowrocket is closed source with no official word on it: left unset.
    const unset = DEFAULT_CLIENTS.filter((c) => c.autoRefresh === undefined).map((c) => c.name);
    expect(unset).toEqual(['Shadowrocket']);
  });

  test('refreshDefaultClients writes autoRefresh, and publicConfig ships it', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.seed.seedClients, {});
    const { clients } = await t.query(internal.clients.listForAdmin, {});
    const v2rayng = clients.find((c) => c.name === 'v2rayNG')!;
    // A deployment seeded before the field existed.
    await t.mutation(internal.clients.update, {
      id: v2rayng.id as Id<'clients'>,
      autoRefresh: null,
    });
    await t.mutation(internal.seed.refreshDefaultClients, {});
    const after = (await t.query(internal.clients.listForAdmin, {})).clients;
    expect(after.find((c) => c.name === 'v2rayNG')!.autoRefresh).toBe('off');
    expect(after.find((c) => c.name === 'Shadowrocket')!.autoRefresh).toBeNull();
    expect(after.find((c) => c.name === 'Hiddify')!.refreshViaHeader).toBe(true);
    expect(after.find((c) => c.name === 'FlClash')!.refreshViaHeader).toBeNull();
    const cfg = await t.query(api.publicConfig.get, {});
    expect(cfg.clients.find((c) => c.name === 'sing-box')!.autoRefresh).toBe('on');
    expect(cfg.clients.find((c) => c.name === 'Anywhere')!.autoRefresh).toBe('never');
  });

  test('the "Not recommended" wording: overrides only, blank resets, audited by field name', async () => {
    const t = convexTest(schema, modules);
    const empty = await t.query(internal.clients.getGuidance, {});
    expect(empty.guidance).toEqual({});
    expect(empty.defaults.title).toBe('Not recommended');
    expect((await t.query(api.publicConfig.get, {})).clientGuidance).toEqual({});

    const saved = await t.mutation(internal.clients.setGuidance, {
      guidance: { title: ' Older apps ', intro: '   ' },
    });
    expect(saved.guidance).toEqual({ title: 'Older apps' });
    expect((await t.query(api.publicConfig.get, {})).clientGuidance).toEqual({
      title: 'Older apps',
    });

    await t.mutation(internal.clients.setGuidance, { guidance: {} });
    expect((await t.query(internal.clients.getGuidance, {})).guidance).toEqual({});

    const audits = await t.run((ctx) =>
      ctx.db
        .query('auditLog')
        .filter((q) => q.eq(q.field('action'), 'admin.client.guidance.change'))
        .collect(),
    );
    expect(audits).toHaveLength(2);
    expect(JSON.stringify(audits[0]!.payload)).not.toContain('Older apps');
  });
});
