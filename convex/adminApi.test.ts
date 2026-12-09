/// <reference types="vite/client" />
import { convexTest } from 'convex-test';
import { describe, expect, test } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import { maskApiUrl } from './adminApi';
import { POP_ALG_ED } from '../src/shared/crypto/pop';
import { resolveTheme } from './lib/themeConfig';
import { resolveModeSquadPool } from './lib/remnawavePlacement';
import { UserAdmin, AdminStatusSummary } from '../src/shared/contracts/admin';

const modules = import.meta.glob('./**/*.*s');

/** Full TierUpsert payload (description is required-nullable). */
function tierUpsert(overrides: Record<string, unknown> = {}) {
  return {
    slug: 'pro',
    name: 'Pro',
    description: null,
    backend: 'remnawave' as const,
    monthlyTrafficGb: 100,
    deviceLimit: 2,
    hwidLimit: 2,
    hwidEnabled: false,
    trafficStrategy: 'MONTH' as const,
    isDefaultFree: false,
    isActive: true,
    priority: 5,
    expirationDaysAfterMembershipLapse: 7,
    ...overrides,
  };
}

describe('adminApi tiers', () => {
  test('createTier then tiersList contains it (mapped shape)', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.adminApi.createTier, tierUpsert());
    expect(created.slug).toBe('pro');
    expect(created.id).toBeTruthy();
    expect(created.createdAt).toMatch(/^\d{4}-\d{2}-\d{2}T/); // ISO timestamp
    expect(created.description).toBeNull();

    const { tiers } = await t.query(internal.adminApi.tiersList, {});
    expect(tiers.map((x) => x.slug)).toContain('pro');
  });

  test('duplicate slug throws', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.adminApi.createTier, tierUpsert({ slug: 'dup' }));
    await expect(
      t.mutation(internal.adminApi.createTier, tierUpsert({ slug: 'dup', name: 'Other' })),
    ).rejects.toThrow(/already exists/);
  });

  test('updateTier patches selected fields', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.adminApi.createTier, tierUpsert({ slug: 'patchme' }));
    const updated = await t.mutation(internal.adminApi.updateTier, {
      id: created.id as never,
      name: 'Renamed',
      monthlyTrafficGb: 999,
    });
    expect(updated.name).toBe('Renamed');
    expect(updated.monthlyTrafficGb).toBe(999);
    expect(updated.slug).toBe('patchme'); // unchanged
  });

  test('updateTier can null out description', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(
      internal.adminApi.createTier,
      tierUpsert({ slug: 'desc', description: 'has one' }),
    );
    expect(created.description).toBe('has one');
    const updated = await t.mutation(internal.adminApi.updateTier, {
      id: created.id as never,
      description: null,
    });
    expect(updated.description).toBeNull();
  });

  test('deleteTier removes the row', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.adminApi.createTier, tierUpsert({ slug: 'gone' }));
    await t.mutation(internal.adminApi.deleteTier, { id: created.id as never });
    const { tiers } = await t.query(internal.adminApi.tiersList, {});
    expect(tiers.map((x) => x.slug)).not.toContain('gone');
  });
});

describe('adminApi upsertTierBySlug', () => {
  test('minimal {slug} creates with safe defaults; re-run patches (idempotent)', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.adminApi.upsertTierBySlug, { slug: 'premium' });
    expect(created.created).toBe(true);
    expect(created.name).toBe('premium'); // name defaults to slug
    expect(created.backend).toBe('remnawave'); // default backend
    expect(created.isDefaultFree).toBe(false); // never silently steal the default
    expect(created.isActive).toBe(true);

    // Re-run patches one field → not created, exactly one row (idempotent).
    const updated = await t.mutation(internal.adminApi.upsertTierBySlug, {
      slug: 'premium',
      name: 'Premium',
      priority: 9,
    });
    expect(updated.created).toBe(false);
    expect(updated.name).toBe('Premium');
    expect(updated.priority).toBe(9);
    const rows = await t.run((ctx) => ctx.db.query('tiers').collect());
    expect(rows.filter((r) => r.slug === 'premium')).toHaveLength(1);
  });

  test('isDefaultFree:true via upsert clears the peer default on the same backend', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(
      internal.adminApi.createTier,
      tierUpsert({ slug: 'free-a', backend: 'remnawave', isDefaultFree: true }),
    );
    // Upsert a second remnawave tier as the default → the first must be cleared.
    await t.mutation(internal.adminApi.upsertTierBySlug, {
      slug: 'free-b',
      backend: 'remnawave',
      isDefaultFree: true,
    });
    const rows = await t.run((ctx) => ctx.db.query('tiers').collect());
    const defaults = rows.filter((r) => r.backend === 'remnawave' && r.isDefaultFree);
    expect(defaults).toHaveLength(1);
    expect(defaults[0]!.slug).toBe('free-b');
  });
});

describe('mirrorProviders upsertByName', () => {
  const provider = (overrides: Record<string, unknown> = {}) => ({
    name: 'r2-eu',
    endpoint: 'https://r2.example.com',
    bucket: 'subs',
    publicUrl: 'https://cdn.example.com',
    accessKeyId: 'AKIA-public',
    secretAccessKey: 'super-secret',
    ...overrides,
  });

  test('creates on first call, then keeps the secret on a blank re-run (idempotent)', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.mirrorProviders.upsertByName, provider());
    expect(created.created).toBe(true);
    expect(created.secretAccessKeySet).toBe(true);

    const updated = await t.mutation(internal.mirrorProviders.upsertByName, {
      name: 'r2-eu',
      publicUrl: 'https://cdn2.example.com',
      // no secret → keep the stored one
    });
    expect(updated.created).toBe(false);
    expect(updated.publicUrl).toBe('https://cdn2.example.com');

    const rows = await t.run((ctx) => ctx.db.query('mirrorProviders').collect());
    expect(rows).toHaveLength(1);
    expect(rows[0]!.secretAccessKey).toBe('super-secret'); // survived the blank re-run
  });

  test('refuses to create a new provider without full credentials', async () => {
    const t = convexTest(schema, modules);
    await expect(
      t.mutation(internal.mirrorProviders.upsertByName, { name: 'incomplete', bucket: 'x' }),
    ).rejects.toThrow(/needs endpoint|required/i);
  });
});

describe('adminApi usersSearch', () => {
  test('returns seeded users in the UserAdmin shape', async () => {
    const t = convexTest(schema, modules);
    await t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
      await ctx.db.insert('users', {
        tierId,
        status: 'active',
        updatedAt: Date.now(),
      });
      await ctx.db.insert('users', { tierId, status: 'disabled', updatedAt: Date.now() });
    });

    const all = await t.query(internal.adminApi.usersSearch, {});
    expect(all.users.length).toBe(2);
    const row = all.users[0]!;
    // Contract shape: id, status, tierSlug, createdAt, backend, etc.
    expect(row).toHaveProperty('id');
    expect(row).toHaveProperty('status');
    expect(row.tierSlug).toBe('free');
    expect(row).toHaveProperty('createdAt');
    expect(row.backend).toBeNull(); // no subscription yet
  });

  test('status filter narrows the result set', async () => {
    const t = convexTest(schema, modules);
    await t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
      await ctx.db.insert('users', { tierId, status: 'active', updatedAt: Date.now() });
      await ctx.db.insert('users', { tierId, status: 'disabled', updatedAt: Date.now() });
    });
    const disabled = await t.query(internal.adminApi.usersSearch, { status: 'disabled' });
    expect(disabled.users).toHaveLength(1);
    expect(disabled.users[0]!.status).toBe('disabled');
  });

  // Review #4: a sparse post-filter must not truncate. With limit=2 (scan window
  // = 8), the only matching rows sit PAST the first window; the continuation loop
  // must still find them, not return an empty page with a null cursor (the old
  // single over-fetch did exactly that).
  test('a sparse filter with matches beyond the first scan window is not truncated', async () => {
    const t = convexTest(schema, modules);
    const drifted = await t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
      // Two drifted users FIRST (oldest _creationTime, so desc-order puts them last)…
      const d1 = await ctx.db.insert('users', {
        tierId,
        status: 'active',
        backendPushFailedAt: Date.now(),
        updatedAt: Date.now(),
      });
      const d2 = await ctx.db.insert('users', {
        tierId,
        status: 'active',
        backendPushFailedAt: Date.now(),
        updatedAt: Date.now(),
      });
      // …then 10 non-drift users (newer), so the drift rows fall past the first
      // window of 8 (= limit*4).
      for (let i = 0; i < 10; i++) {
        await ctx.db.insert('users', { tierId, status: 'active', updatedAt: Date.now() });
      }
      return [d1, d2];
    });

    const res = await t.query(internal.adminApi.usersSearch, { drift: true, limit: 2 });
    expect(res.users).toHaveLength(2);
    expect(new Set(res.users.map((u) => u.id))).toEqual(new Set(drifted));
  });

  test('following the cursor pages the WHOLE table (no boundary-ms skips, no dups)', async () => {
    const t = convexTest(schema, modules);
    const ids = await t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
      const out = [];
      // Tight inserts share creation-ms — the collision class the old strict-.lt
      // keyset silently skipped at page boundaries.
      for (let i = 0; i < 7; i++) {
        out.push(await ctx.db.insert('users', { tierId, status: 'active', updatedAt: Date.now() }));
      }
      return out;
    });

    const seen = new Set<string>();
    let cursor: string | undefined;
    for (let page = 0; page < 10; page++) {
      const res: { users: { id: string }[]; nextCursor: string | null } = await t.query(
        internal.adminApi.usersSearch,
        { limit: 2, ...(cursor ? { cursor } : {}) },
      );
      for (const u of res.users) {
        expect(seen.has(u.id), `duplicate row ${u.id} across pages`).toBe(false);
        seen.add(u.id);
      }
      if (!res.nextCursor) break;
      cursor = res.nextCursor;
    }
    expect(seen).toEqual(new Set(ids as string[]));
  });

  test('drift filter + statusSummary count track the backend push-drift flag', async () => {
    const t = convexTest(schema, modules);
    const drifted = await t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
      const id = await ctx.db.insert('users', {
        tierId,
        status: 'active',
        backendPushFailedAt: Date.now(),
        updatedAt: Date.now(),
      });
      await ctx.db.insert('users', { tierId, status: 'active', updatedAt: Date.now() });
      return id;
    });
    // Rows seeded directly (no transition bumps) → reconcile builds the counter
    // statusSummary reads. Mirrors the deploy flow (backfill → reconcile).
    await t.action(internal.userStats.reconcileUserCounts, {});

    // Only the flagged user matches drift=true, and the row carries the stamp.
    const drift = await t.query(internal.adminApi.usersSearch, { drift: true });
    expect(drift.users).toHaveLength(1);
    expect(drift.users[0]!.id).toBe(drifted);
    expect(drift.users[0]!.backendPushFailedAt).not.toBeNull();
    expect((await t.query(internal.adminApi.statusSummary, {})).backendDrift).toBe(1);

    // Clearing the flag drops it from both surfaces (and is idempotent).
    await t.mutation(internal.lifecycle.setBackendDrift, { userId: drifted, failed: false });
    expect((await t.query(internal.adminApi.usersSearch, { drift: true })).users).toHaveLength(0);
    expect((await t.query(internal.adminApi.statusSummary, {})).backendDrift).toBe(0);
  });
});

// Ties the SERVER output to the CLIENT zod contract, in CI. The admin pages
// zod-validate every response and hard-error ("Something went wrong") on any
// mismatch, so a mapUser/statusSummary field that drifts from the contract
// (a required field the server omits, or a shape the client rejects) is a
// user-visible outage the matched-version unit tests otherwise miss.
describe('adminApi ↔ client contract agreement', () => {
  test('usersSearch rows + statusSummary parse against the client contract', async () => {
    const t = convexTest(schema, modules);
    await t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
      // One drifted (backendPushFailedAt set) + one clean, so both branches of
      // the optional field are exercised against the contract.
      await ctx.db.insert('users', {
        tierId,
        status: 'active',
        membershipExpiresAt: Date.now() + 86_400_000,
        backendPushFailedAt: Date.now(),
        updatedAt: Date.now(),
      });
      await ctx.db.insert('users', { tierId, status: 'grace', updatedAt: Date.now() });
    });

    const { users } = await t.query(internal.adminApi.usersSearch, {});
    expect(users).toHaveLength(2);
    // Throws (failing the test) if any row violates the client's UserAdmin shape.
    for (const u of users) UserAdmin.parse(u);

    const summary = await t.query(internal.adminApi.statusSummary, {});
    AdminStatusSummary.parse(summary);
  });
});

describe('adminApi reEnableUser', () => {
  const freeTier = {
    slug: 'free',
    name: 'Free',
    backend: 'remnawave' as const,
    monthlyTrafficGb: 50,
    deviceLimit: 1,
    hwidLimit: 1,
    hwidEnabled: true,
    trafficStrategy: 'MONTH' as const,
    isDefaultFree: true,
    isActive: true,
    priority: 0,
    expirationDaysAfterMembershipLapse: 0,
  };

  test('flips a disabled user back to active and clears the suspension fields', async () => {
    const t = convexTest(schema, modules);
    const userId = await t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', { ...freeTier, updatedAt: Date.now() });
      return ctx.db.insert('users', {
        tierId,
        status: 'disabled',
        disabledReason: 'admin_action',
        suspendedAt: Date.now(),
        updatedAt: Date.now(),
      });
    });

    await t.mutation(internal.adminApi.reEnableUser, { userId });

    const user = await t.run((ctx) => ctx.db.get(userId));
    expect(user?.status).toBe('active');
    expect(user?.disabledReason).toBeUndefined();
    expect(user?.suspendedAt).toBeUndefined();
  });

  test('is a no-op for a user who is not disabled', async () => {
    const t = convexTest(schema, modules);
    const userId = await t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', { ...freeTier, updatedAt: Date.now() });
      return ctx.db.insert('users', { tierId, status: 'active', updatedAt: Date.now() });
    });

    await t.mutation(internal.adminApi.reEnableUser, { userId });

    const user = await t.run((ctx) => ctx.db.get(userId));
    expect(user?.status).toBe('active');
  });
});

describe('adminApi mintAutomationToken', () => {
  test('mints a service token attributed to a credential-less automation admin', async () => {
    const t = convexTest(schema, modules);
    const res = await t.action(internal.adminApi.mintAutomationToken, {
      scopes: ['admin:servers:read', 'admin:servers:write'],
    });
    expect(res.plaintext.startsWith('fsv1_')).toBe(true);
    expect(res.prefix.startsWith('fsv1_')).toBe(true);
    expect(res.scopes).toEqual(['admin:servers:read', 'admin:servers:write']);

    const tok = await t.run((ctx) => ctx.db.get(res.id));
    expect(tok?.subjectType).toBe('service');
    expect(tok?.createdByAdminId).toBe(res.adminUserId);
    expect(tok?.scopes).toEqual(['admin:servers:read', 'admin:servers:write']);

    // The synthetic admin exists but has NO passkey — it can never log in.
    const admin = await t.run((ctx) => ctx.db.get(res.adminUserId));
    expect(admin?.username).toBe('automation');
    const creds = await t.run((ctx) =>
      ctx.db
        .query('passkeyCredentials')
        .withIndex('by_admin', (q) => q.eq('adminUserId', res.adminUserId))
        .collect(),
    );
    expect(creds).toHaveLength(0);

    // The mint is audited (no secret — name + scope count only).
    const audit = await t.run((ctx) =>
      ctx.db
        .query('auditLog')
        .withIndex('by_action', (q) => q.eq('action', 'admin.automation_token.mint'))
        .collect(),
    );
    expect(audit).toHaveLength(1);
    expect(audit[0]!.payload).toMatchObject({ scopeCount: 2 });
  });

  test('reuses the same automation admin across calls (idempotent)', async () => {
    const t = convexTest(schema, modules);
    const a = await t.action(internal.adminApi.mintAutomationToken, {
      scopes: ['admin:servers:write'],
    });
    const b = await t.action(internal.adminApi.mintAutomationToken, {
      scopes: ['admin:users:read'],
    });
    expect(a.adminUserId).toBe(b.adminUserId);
    const admins = await t.run((ctx) =>
      ctx.db
        .query('adminUsers')
        .withIndex('by_username', (q) => q.eq('username', 'automation'))
        .collect(),
    );
    expect(admins).toHaveLength(1);
  });

  test('rejects member scopes, unknown scopes, and an empty list', async () => {
    const t = convexTest(schema, modules);
    await expect(
      t.action(internal.adminApi.mintAutomationToken, { scopes: ['account:read'] }),
    ).rejects.toThrow(/non-admin|invalid/i);
    await expect(
      t.action(internal.adminApi.mintAutomationToken, { scopes: ['admin:bogus:read'] }),
    ).rejects.toThrow(/invalid|non-admin/i);
    await expect(t.action(internal.adminApi.mintAutomationToken, { scopes: [] })).rejects.toThrow(
      /at least one scope/i,
    );
  });
});

describe('adminApi upsertBackendServerBySlug', () => {
  test('creates on first call, updates on re-run keeping the secret on blank', async () => {
    const t = convexTest(schema, modules);

    const created = await t.mutation(internal.adminApi.upsertBackendServerBySlug, {
      slug: 'node-a',
      backend: 'remnawave',
      name: 'Node A',
      baseUrl: 'https://panel.example',
      apiToken: 'secret-token-1',
    });
    expect(created.created).toBe(true);
    expect(created.slug).toBe('node-a');

    // Re-run with a new name and NO apiToken (blank) → updates, keeps the secret.
    const updated = await t.mutation(internal.adminApi.upsertBackendServerBySlug, {
      slug: 'node-a',
      backend: 'remnawave',
      name: 'Node A (renamed)',
      baseUrl: 'https://panel.example',
    });
    expect(updated.created).toBe(false);
    expect(updated.name).toBe('Node A (renamed)');

    // Exactly one row (idempotent); the stored apiToken survived the blank re-run.
    const rows = await t.run((ctx) => ctx.db.query('backendServers').collect());
    expect(rows).toHaveLength(1);
    const cfg = rows[0]!.config;
    expect(cfg.type).toBe('remnawave');
    if (cfg.type === 'remnawave') expect(cfg.apiToken).toBe('secret-token-1');
  });

  test('rejects changing the backend type of an existing slug', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.adminApi.upsertBackendServerBySlug, {
      slug: 'node-b',
      backend: 'remnawave',
      baseUrl: 'https://panel.example',
      apiToken: 'tok',
    });
    await expect(
      t.mutation(internal.adminApi.upsertBackendServerBySlug, {
        slug: 'node-b',
        backend: 'outline',
        apiUrl: 'https://outline.example/secret',
      }),
    ).rejects.toThrow(/cannot change it to|exists as type/i);
  });

  test('location code + label round-trip; blank/null clears; bad codes rejected', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.adminApi.upsertBackendServerBySlug, {
      slug: 'node-loc',
      backend: 'remnawave',
      baseUrl: 'https://panel.example',
      apiToken: 'tok',
      location: ' MCI ',
      locationLabel: 'Kansas City, MO',
    });
    // Trimmed on write, projected on read.
    expect(created.location).toBe('MCI');
    expect(created.locationLabel).toBe('Kansas City, MO');

    // Absent keeps; explicit null clears.
    const kept = await t.mutation(internal.adminApi.upsertBackendServerBySlug, {
      slug: 'node-loc',
      backend: 'remnawave',
    });
    expect(kept.location).toBe('MCI');
    const cleared = await t.mutation(internal.adminApi.upsertBackendServerBySlug, {
      slug: 'node-loc',
      backend: 'remnawave',
      location: null,
      locationLabel: null,
    });
    expect(cleared.location).toBeNull();
    expect(cleared.locationLabel).toBeNull();

    // Not a short code → rejected (spaces / over-length).
    await expect(
      t.mutation(internal.adminApi.upsertBackendServerBySlug, {
        slug: 'node-loc',
        backend: 'remnawave',
        location: 'not a code!',
      }),
    ).rejects.toThrow(/short code/i);
  });

  test('map coordinates: pair round-trip, absent keeps, null clears, half-pair + range rejected', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.adminApi.upsertBackendServerBySlug, {
      slug: 'node-map',
      backend: 'remnawave',
      baseUrl: 'https://panel.example',
      apiToken: 'tok',
      location: 'MCI',
      locationLat: 39.1,
      locationLng: -94.58,
    });
    expect(created.locationLat).toBe(39.1);
    expect(created.locationLng).toBe(-94.58);

    // Absent keeps the pair.
    const kept = await t.mutation(internal.adminApi.upsertBackendServerBySlug, {
      slug: 'node-map',
      backend: 'remnawave',
    });
    expect(kept.locationLat).toBe(39.1);

    // A half-set pair is refused (it would place a dot at a fabricated point).
    await expect(
      t.mutation(internal.adminApi.upsertBackendServerBySlug, {
        slug: 'node-map',
        backend: 'remnawave',
        locationLat: 10,
      }),
    ).rejects.toThrow(/set together/i);

    // Out-of-range values are refused.
    await expect(
      t.mutation(internal.adminApi.upsertBackendServerBySlug, {
        slug: 'node-map',
        backend: 'remnawave',
        locationLat: 91,
        locationLng: 0,
      }),
    ).rejects.toThrow(/-90 and 90/);
    await expect(
      t.mutation(internal.adminApi.upsertBackendServerBySlug, {
        slug: 'node-map',
        backend: 'remnawave',
        locationLat: 0,
        locationLng: 181,
      }),
    ).rejects.toThrow(/-180 and 180/);

    // Null clears both.
    const cleared = await t.mutation(internal.adminApi.upsertBackendServerBySlug, {
      slug: 'node-map',
      backend: 'remnawave',
      locationLat: null,
      locationLng: null,
    });
    expect(cleared.locationLat).toBeNull();
    expect(cleared.locationLng).toBeNull();
  });

  test('deleteBackendServerBySlug removes by slug; idempotent no-op when absent', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.adminApi.upsertBackendServerBySlug, {
      slug: 'node-d',
      backend: 'remnawave',
      baseUrl: 'https://panel.example',
      apiToken: 'tok',
    });
    const del1 = await t.mutation(internal.adminApi.deleteBackendServerBySlug, { slug: 'node-d' });
    expect(del1.deleted).toBe(true);
    expect(await t.run((ctx) => ctx.db.query('backendServers').collect())).toHaveLength(0);
    const del2 = await t.mutation(internal.adminApi.deleteBackendServerBySlug, { slug: 'node-d' });
    expect(del2.deleted).toBe(false); // re-run = no-op, not an error
  });
});

describe('adminApi grantMembership', () => {
  const memberTierRow = {
    slug: 'member',
    name: 'Member',
    backend: 'remnawave' as const,
    monthlyTrafficGb: 0,
    deviceLimit: 0,
    hwidLimit: 0,
    hwidEnabled: false,
    trafficStrategy: 'MONTH' as const,
    isDefaultFree: false,
    isActive: true,
    priority: 10,
    expirationDaysAfterMembershipLapse: 7,
  };

  test('grants a tier, extends expiry, re-activates a disabled user, and audits', async () => {
    const t = convexTest(schema, modules);
    const { memberTier, userId } = await t.run(async (ctx) => {
      const free = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
      const member = await ctx.db.insert('tiers', { ...memberTierRow, updatedAt: Date.now() });
      const u = await ctx.db.insert('users', {
        tierId: free,
        status: 'disabled',
        disabledReason: 'admin_action',
        updatedAt: Date.now(),
      });
      return { memberTier: member, userId: u };
    });

    const before = Date.now();
    const res = await t.mutation(internal.adminApi.grantMembership, {
      userId,
      tierId: memberTier,
      durationDays: 30,
    });
    expect(res.ok).toBe(true);

    const user = await t.run((ctx) => ctx.db.get(userId));
    expect(user?.tierId).toBe(memberTier);
    expect(user?.status).toBe('active'); // lapsed → re-activated
    expect(user!.membershipExpiresAt!).toBeGreaterThanOrEqual(before + 30 * 86_400_000);

    const audit = await t.run((ctx) =>
      ctx.db
        .query('auditLog')
        .withIndex('by_action', (q) => q.eq('action', 'admin.user.grant_membership'))
        .collect(),
    );
    expect(audit).toHaveLength(1);
    expect(audit[0]!.payload).toMatchObject({ durationDays: 30 });
  });

  test('rejects an out-of-range durationDays', async () => {
    const t = convexTest(schema, modules);
    const { memberTier, userId } = await t.run(async (ctx) => {
      const member = await ctx.db.insert('tiers', { ...memberTierRow, updatedAt: Date.now() });
      const u = await ctx.db.insert('users', {
        tierId: member,
        status: 'active',
        updatedAt: Date.now(),
      });
      return { memberTier: member, userId: u };
    });
    await expect(
      t.mutation(internal.adminApi.grantMembership, {
        userId,
        tierId: memberTier,
        durationDays: 0,
      }),
    ).rejects.toThrow(/durationDays/);
    await expect(
      t.mutation(internal.adminApi.grantMembership, {
        userId,
        tierId: memberTier,
        durationDays: 99999,
      }),
    ).rejects.toThrow(/durationDays/);
  });
});

describe('adminApi statusSummary', () => {
  test('tallies users by status and summarizes backend health (no secrets)', async () => {
    const t = convexTest(schema, modules);
    await t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
      await ctx.db.insert('users', { tierId, status: 'active', updatedAt: Date.now() });
      await ctx.db.insert('users', { tierId, status: 'active', updatedAt: Date.now() });
      await ctx.db.insert('users', { tierId, status: 'disabled', updatedAt: Date.now() });
      await ctx.db.insert('backendServers', {
        backend: 'remnawave',
        name: 'Primary',
        slug: 'p1',
        config: { type: 'remnawave', baseUrl: 'https://panel', apiToken: 'secret' },
        isActive: true,
        priority: 0,
        keyCount: 5,
        lastHealthOkAt: Date.now(),
        lastHealthRttMs: 12,
        updatedAt: Date.now(),
      });
    });

    await t.action(internal.userStats.reconcileUserCounts, {});
    const s = await t.query(internal.adminApi.statusSummary, {});
    expect(s.users.active).toBe(2);
    expect(s.users.disabled).toBe(1);
    expect(s.totals.backends).toBe(1);
    expect(s.totals.activeBackends).toBe(1);
    expect(s.totals.healthyBackends).toBe(1);
    expect(s.totals.keys).toBe(5);
    expect(s.backends[0]!.slug).toBe('p1');
    expect(s.backends[0]!.healthy).toBe(true);
    // The secret config must never appear in the status payload.
    expect(JSON.stringify(s)).not.toContain('secret');
    expect(s.healthcheck.ok).toBe(true);
    expect(typeof s.generatedAt).toBe('string');
  });

  test('pop readiness counts bound vs cookie-only active sessions (excludes expired)', async () => {
    const t = convexTest(schema, modules);
    await t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
      const userId = await ctx.db.insert('users', {
        tierId,
        status: 'active',
        updatedAt: Date.now(),
      });
      const future = Date.now() + 3_600_000;
      // 1 bound member, 1 cookie-only member, 1 cookie-only admin, 1 expired (ignored).
      await ctx.db.insert('sessions', {
        sid: 's-bound',
        kind: 'member',
        userId,
        expiresAt: future,
        popPublicKey: 'AAAA',
        popAlg: 'EdDSA',
      });
      await ctx.db.insert('sessions', {
        sid: 's-unbound-m',
        kind: 'member',
        userId,
        expiresAt: future,
      });
      await ctx.db.insert('sessions', { sid: 's-unbound-a', kind: 'admin', expiresAt: future });
      await ctx.db.insert('sessions', {
        sid: 's-expired',
        kind: 'member',
        userId,
        expiresAt: Date.now() - 1_000,
      });
    });

    // Rows seeded directly bypass the per-write counter bumps: run the sweep
    // (deletes the expired row, as the daily cron does) and rebuild the counter
    // from the table, the same way the deploy entrypoint does.
    await t.mutation(internal.sessions.sweepExpired, {});
    await t.action(internal.userStats.reconcileSessionCounts, {});
    const s = await t.query(internal.adminApi.statusSummary, {});
    expect(s.pop.activeSessions).toBe(3); // the expired row is not counted
    expect(s.pop.bound).toBe(1);
    expect(s.pop.unbound).toBe(2);
    expect(s.pop.unboundMember).toBe(1);
    expect(s.pop.unboundAdmin).toBe(1);
    expect(s.pop.readyToEnable).toBe(false); // cookie-only sessions would be locked out
    expect(s.pop.required).toBe(false); // POP_REQUIRED unset in tests
  });

  // 2026-09-04 prod incident: the tally used to `.collect()` every live session
  // and 500-ed the whole status endpoint once prod crossed Convex's per-execution
  // read limit. It now reads the `stats:sessionCounts` counter, bumped by every
  // session write path — so NO reconcile is needed for rows created the real way.
  test('pop readiness is live: session create/delete/sweep bump the counter', async () => {
    const t = convexTest(schema, modules);
    // The counter row is born by the first reconcile (deploy entrypoint); bumps
    // before that are deliberate no-ops (fail-closed, see the P2 test below).
    await t.action(internal.userStats.reconcileSessionCounts, {});
    const edKey = 'A'.repeat(43); // 32 zero bytes base64url = a length-valid Ed25519 key
    const ttl = 3_600_000;
    await t.mutation(internal.sessions.create, {
      sid: 'bound-1',
      kind: 'member',
      ttlMs: ttl,
      popPublicKey: edKey,
      popAlg: POP_ALG_ED,
      popSessionToken: 'tok',
    });
    await t.mutation(internal.sessions.create, { sid: 'cookie-m', kind: 'member', ttlMs: ttl });
    await t.mutation(internal.sessions.create, { sid: 'cookie-a', kind: 'admin', ttlMs: ttl });
    await t.mutation(internal.sessions.create, { sid: 'short', kind: 'member', ttlMs: -1 }); // already expired

    let s = await t.query(internal.adminApi.statusSummary, {});
    expect(s.pop).toMatchObject({
      activeSessions: 4, // present rows; the expired one stays counted until swept
      bound: 1,
      unboundMember: 2,
      unboundAdmin: 1,
      unbound: 3,
      readyToEnable: false,
    });

    await t.mutation(internal.sessions.sweepExpired, {}); // drops 'short'
    await t.mutation(internal.sessions.deleteBySid, { sid: 'cookie-a' });
    s = await t.query(internal.adminApi.statusSummary, {});
    expect(s.pop).toMatchObject({ activeSessions: 2, bound: 1, unboundMember: 1, unboundAdmin: 0 });

    await t.mutation(internal.sessions.deleteBySid, { sid: 'cookie-m' });
    s = await t.query(internal.adminApi.statusSummary, {});
    expect(s.pop).toMatchObject({ activeSessions: 1, bound: 1, unbound: 0, readyToEnable: true });

    // Reconcile agrees with the live bumps (no drift) and is idempotent.
    await t.action(internal.userStats.reconcileSessionCounts, {});
    expect((await t.query(internal.adminApi.statusSummary, {})).pop.activeSessions).toBe(1);
  });

  test('statusSummary stays O(1) in session rows and fails closed before the first reconcile', async () => {
    // Pin the shape rather than the limit itself: seed more rows than a single
    // bounded page and confirm the query never reads them (counter only).
    const t = convexTest(schema, modules);
    const future = Date.now() + 3_600_000;
    await t.run(async (ctx) => {
      for (let i = 0; i < 600; i++) {
        await ctx.db.insert('sessions', { sid: `s-${i}`, kind: 'member', expiresAt: future });
      }
    });
    // No counter row yet: the query reports UNKNOWN (not "0 unbound → safe") —
    // the first-rollout window between `convex deploy` and the entrypoint's
    // reconcile must never read as ready (review P2).
    let s = await t.query(internal.adminApi.statusSummary, {});
    expect(s.pop.initialized).toBe(false);
    expect(s.pop.activeSessions).toBe(0);
    expect(s.pop.readyToEnable).toBe(false);
    // Bumps before the row exists are no-ops (the reconcile overwrites anyway).
    await t.mutation(internal.sessions.create, { sid: 'pre-init', kind: 'member', ttlMs: 60_000 });
    expect((await t.query(internal.adminApi.statusSummary, {})).pop.initialized).toBe(false);
    // The reconcile builds the row from the table (600 seeded + 1 created).
    await t.action(internal.userStats.reconcileSessionCounts, {});
    s = await t.query(internal.adminApi.statusSummary, {});
    expect(s.pop.initialized).toBe(true);
    expect(s.pop.activeSessions).toBe(601);
    expect(s.pop.unboundMember).toBe(601);
    expect(s.pop.readyToEnable).toBe(false);
  });

  test('pop readiness: readyToEnable once every active session is key-bound', async () => {
    const t = convexTest(schema, modules);
    await t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
      const userId = await ctx.db.insert('users', {
        tierId,
        status: 'active',
        updatedAt: Date.now(),
      });
      const future = Date.now() + 3_600_000;
      await ctx.db.insert('sessions', {
        sid: 'b1',
        kind: 'member',
        userId,
        expiresAt: future,
        popPublicKey: 'AAAA',
        popAlg: 'EdDSA',
      });
      await ctx.db.insert('sessions', {
        sid: 'b2',
        kind: 'admin',
        expiresAt: future,
        popPublicKey: 'BBBB',
        popAlg: 'EdDSA',
      });
    });

    await t.action(internal.userStats.reconcileSessionCounts, {});
    const s = await t.query(internal.adminApi.statusSummary, {});
    expect(s.pop.unbound).toBe(0);
    expect(s.pop.bound).toBe(2);
    expect(s.pop.readyToEnable).toBe(true);
  });
});

describe('adminApi auditList filtering', () => {
  test('filters by action, actorType, and since', async () => {
    const t = convexTest(schema, modules);
    await t.run(async (ctx) => {
      await ctx.db.insert('auditLog', { actorType: 'admin', action: 'admin.user.disable' });
      await ctx.db.insert('auditLog', { actorType: 'admin', action: 'admin.user.disable' });
      await ctx.db.insert('auditLog', { actorType: 'system', action: 'membership.tier_change' });
      await ctx.db.insert('auditLog', { actorType: 'webhook', action: 'billing.order.paid' });
    });

    const all = await t.query(internal.adminApi.auditList, {});
    expect(all.entries.length).toBe(4);

    const byAction = await t.query(internal.adminApi.auditList, { action: 'admin.user.disable' });
    expect(byAction.entries).toHaveLength(2);
    expect(byAction.entries.every((e) => e.action === 'admin.user.disable')).toBe(true);

    const byActor = await t.query(internal.adminApi.auditList, { actorType: 'webhook' });
    expect(byActor.entries).toHaveLength(1);
    expect(byActor.entries[0]!.actorType).toBe('webhook');

    // A future lower bound excludes everything (nothing was created ahead of now).
    const future = await t.query(internal.adminApi.auditList, { since: Date.now() + 3_600_000 });
    expect(future.entries).toHaveLength(0);
  });

  test("filters to one thing's history (an account page's Recent activity)", async () => {
    const t = convexTest(schema, modules);
    await t.run(async (ctx) => {
      const a = { targetType: 'edge_provider_account', targetId: 'acct-1' };
      await ctx.db.insert('auditLog', { actorType: 'admin', action: 'edge.provider.test', ...a });
      await ctx.db.insert('auditLog', {
        actorType: 'system',
        action: 'edge.provider.qualify',
        ...a,
      });
      await ctx.db.insert('auditLog', {
        actorType: 'admin',
        action: 'edge.provider.test',
        targetType: 'edge_provider_account',
        targetId: 'acct-2',
      });
      await ctx.db.insert('auditLog', { actorType: 'admin', action: 'admin.user.disable' });
    });
    const one = await t.query(internal.adminApi.auditList, {
      targetType: 'edge_provider_account',
      targetId: 'acct-1',
      limit: 5,
    });
    expect(one.entries).toHaveLength(2);
    expect(one.entries.every((e) => e.targetId === 'acct-1')).toBe(true);
    // Newest first.
    expect(one.entries[0]!.action).toBe('edge.provider.qualify');
    const none = await t.query(internal.adminApi.auditList, {
      targetType: 'edge_provider_account',
      targetId: 'acct-1',
      since: Date.now() + 3_600_000,
    });
    expect(none.entries).toHaveLength(0);
  });
});

describe('adminApi setTheme + resolveTheme', () => {
  test('defaults to emerald / no hue when unset', async () => {
    const t = convexTest(schema, modules);
    const cfg = await t.run((ctx) => resolveTheme(ctx.db));
    expect(cfg.preset).toBe('emerald');
    expect(cfg.hue).toBeNull();
  });

  test('persists a preset + hue, readable by resolveTheme, and audits', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.adminApi.setTheme, { preset: 'teal', hue: 200 });
    const cfg = await t.run((ctx) => resolveTheme(ctx.db));
    expect(cfg.preset).toBe('teal');
    expect(cfg.hue).toBe(200);

    const audit = await t.run((ctx) =>
      ctx.db
        .query('auditLog')
        .withIndex('by_action', (q) => q.eq('action', 'admin.theme.change'))
        .collect(),
    );
    expect(audit).toHaveLength(1);
    expect(audit[0]!.payload).toMatchObject({ preset: 'teal', hue: 200 });
  });

  test('rejects an unknown preset and drops an out-of-range hue', async () => {
    const t = convexTest(schema, modules);
    await expect(
      t.mutation(internal.adminApi.setTheme, { preset: 'bogus', hue: null }),
    ).rejects.toThrow(/unknown theme preset/i);

    await t.mutation(internal.adminApi.setTheme, { preset: 'emerald', hue: 999 });
    const cfg = await t.run((ctx) => resolveTheme(ctx.db));
    expect(cfg.preset).toBe('emerald');
    expect(cfg.hue).toBeNull(); // 999 is out of [0,360] → no override
  });
});

describe('adminApi connection modes + placements (DB-driven catalog)', () => {
  // UUID-shaped (the placement PATCH validates replace/add entries server-side).
  const FRONTED_UUID = 'f7011ed0-1111-4111-8111-aaaaaaaaaaaa';
  const REALITY_UUID = 'dead1ea1-2222-4222-8222-bbbbbbbbbbbb';

  test('splits catalog CRUD from the placement pool; view ships SUMMARIES, never a uuid', async () => {
    const t = convexTest(schema, modules);
    // Generic per-backend pool bind: config contents are write-only + return
    // only which modes are now bound.
    const placed = await t.mutation(internal.connectionModes.setModePlacements, {
      backend: 'remnawave',
      patch: {
        modes: {
          'freedom-ws': { squadUuids: [FRONTED_UUID] },
          'privacy-reality': { squadUuids: [REALITY_UUID] },
        },
      },
    });
    expect([...placed.bound].sort()).toEqual(['freedom-ws', 'privacy-reality']);
    expect(JSON.stringify(placed)).not.toContain(REALITY_UUID);
    expect(JSON.stringify(placed)).not.toContain(FRONTED_UUID);

    // Catalog copy + default via the CRUD mutations — no mode groups on this surface.
    await t.mutation(internal.connectionModes.updateMode, {
      slug: 'privacy-reality',
      label: 'Max privacy',
      description: 'Direct Reality, no CDN in the path.',
      makeDefault: true,
    });
    const out = await t.query(internal.adminApi.getConnectionModes, {});
    const priv = out.modes.find((m: { id: string }) => m.id === 'privacy-reality')!;
    expect(priv.label).toBe('Max privacy');
    expect(priv.description).toBe('Direct Reality, no CDN in the path.');
    expect(priv.deliveryStyle).toBe('rawConfig');
    expect(priv.isDefault).toBe(true);
    expect(priv.configuredDefault).toBe(true);
    // Never observed by the panel yet: counted as able to serve (bring-up).
    expect(priv.placements).toEqual([
      { backendId: 'remnawave', bound: true, boundCount: 1, hasNode: true },
    ]);
    const ws = out.modes.find((m: { id: string }) => m.id === 'freedom-ws')!;
    expect(ws.placements).toEqual([
      { backendId: 'remnawave', bound: true, boundCount: 1, hasNode: true },
    ]);
    // No custom copy set on freedom-ws → nulls (never the compiled English
    // default, which would round-trip through the admin form and pin English
    // over i18n for the built-ins).
    expect(ws.label).toBeNull();
    expect(ws.description).toBeNull();
    // Neither the catalog view nor the pool return ever carries a mode group UUID.
    expect(JSON.stringify(out)).not.toContain(REALITY_UUID);
    expect(JSON.stringify(out)).not.toContain(FRONTED_UUID);

    // Server-only resolver reads the bound pools back (the issuance path).
    const priv2 = await t.run((ctx) => resolveModeSquadPool(ctx.db, 'privacy-reality'));
    expect(priv2).toEqual([REALITY_UUID]);
    const ws2 = await t.run((ctx) => resolveModeSquadPool(ctx.db, 'freedom-ws'));
    expect(ws2).toEqual([FRONTED_UUID]);
  });

  test('audits a pool bind as backend + boolean + count, never the uuid', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.connectionModes.setModePlacements, {
      backend: 'remnawave',
      patch: { modes: { 'privacy-reality': { squadUuids: [REALITY_UUID] } } },
    });
    const audit = await t.run((ctx) =>
      ctx.db
        .query('auditLog')
        .withIndex('by_action', (q) => q.eq('action', 'admin.backend.mode_placement.update'))
        .collect(),
    );
    expect(audit).toHaveLength(1);
    expect(audit[0]!.payload).toMatchObject({
      backend: 'remnawave',
      modeSlug: 'privacy-reality',
      poolBound: true,
      boundCount: 1,
    });
    expect(JSON.stringify(audit[0]!.payload)).not.toContain(REALITY_UUID);
  });

  test('rejects a placement-less backend, an empty patch, and a bad makeDefault', async () => {
    const t = convexTest(schema, modules);
    await expect(
      t.mutation(internal.connectionModes.setModePlacements, {
        backend: 'outline',
        patch: { modes: { 'freedom-ws': { squadUuids: [FRONTED_UUID] } } },
      }),
    ).rejects.toThrow(/no placement configuration/i);
    await expect(
      t.mutation(internal.connectionModes.setModePlacements, {
        backend: 'remnawave',
        patch: { modes: {} },
      }),
    ).rejects.toThrow(/no recognized mode-placement fields/i);
    // makeDefault on a disabled mode is refused (freedom-reality ships dark).
    await expect(
      t.mutation(internal.connectionModes.updateMode, {
        slug: 'freedom-reality',
        makeDefault: true,
      }),
    ).rejects.toThrow(/disabled mode/i);
  });
});

describe('adminApi.maskApiUrl', () => {
  test('keeps scheme+host and redacts the secret path', () => {
    expect(maskApiUrl('https://outline.example.com:8443/SeCrEtPaTh/abc')).toBe(
      'https://outline.example.com:8443/***',
    );
  });

  test('falls back to a bare sentinel for an unparseable value', () => {
    expect(maskApiUrl('not a url')).toBe('***');
  });
});

describe('adminApi default-free auto-clear (pass 2)', () => {
  test('creating a second default-free tier on a backend clears the first (audited)', async () => {
    const t = convexTest(schema, modules);
    const a = await t.mutation(
      internal.adminApi.createTier,
      tierUpsert({ slug: 'free-a', isDefaultFree: true }),
    );
    const b = await t.mutation(
      internal.adminApi.createTier,
      tierUpsert({ slug: 'free-b', isDefaultFree: true }),
    );
    expect(b.isDefaultFree).toBe(true);
    const { tiers } = await t.query(internal.adminApi.tiersList, {});
    expect(tiers.find((x) => x.id === a.id)!.isDefaultFree).toBe(false);
    await t.run(async (ctx) => {
      const audits = await ctx.db.query('auditLog').collect();
      expect(audits.some((e) => e.action === 'admin.tier.default_free_cleared')).toBe(true);
    });
  });

  test('flipping the flag on via updateTier clears the previous holder', async () => {
    const t = convexTest(schema, modules);
    const a = await t.mutation(
      internal.adminApi.createTier,
      tierUpsert({ slug: 'free-a2', isDefaultFree: true }),
    );
    const b = await t.mutation(
      internal.adminApi.createTier,
      tierUpsert({ slug: 'free-b2', isDefaultFree: false }),
    );
    await t.mutation(internal.adminApi.updateTier, {
      id: b.id as never,
      isDefaultFree: true,
    });
    const { tiers } = await t.query(internal.adminApi.tiersList, {});
    expect(tiers.find((x) => x.id === a.id)!.isDefaultFree).toBe(false);
    expect(tiers.find((x) => x.id === b.id)!.isDefaultFree).toBe(true);
  });

  test('defaults on DIFFERENT backends coexist', async () => {
    const t = convexTest(schema, modules);
    const rw = await t.mutation(
      internal.adminApi.createTier,
      tierUpsert({ slug: 'free-rw', backend: 'remnawave', isDefaultFree: true }),
    );
    const ol = await t.mutation(
      internal.adminApi.createTier,
      tierUpsert({ slug: 'free-ol', backend: 'outline', isDefaultFree: true }),
    );
    const { tiers } = await t.query(internal.adminApi.tiersList, {});
    expect(tiers.find((x) => x.id === rw.id)!.isDefaultFree).toBe(true);
    expect(tiers.find((x) => x.id === ol.id)!.isDefaultFree).toBe(true);
  });

  test("moving a default tier to another backend clears that backend's holder", async () => {
    const t = convexTest(schema, modules);
    const rw = await t.mutation(
      internal.adminApi.createTier,
      tierUpsert({ slug: 'free-rw3', backend: 'remnawave', isDefaultFree: true }),
    );
    const ol = await t.mutation(
      internal.adminApi.createTier,
      tierUpsert({ slug: 'free-ol3', backend: 'outline', isDefaultFree: true }),
    );
    // Move the remnawave default onto outline: the outline holder must clear.
    await t.mutation(internal.adminApi.updateTier, {
      id: rw.id as never,
      backend: 'outline',
    });
    const { tiers } = await t.query(internal.adminApi.tiersList, {});
    expect(tiers.find((x) => x.id === rw.id)!.isDefaultFree).toBe(true);
    expect(tiers.find((x) => x.id === ol.id)!.isDefaultFree).toBe(false);
  });
});

/**
 * Audit coverage for the previously-silent admin mutations (pre-launch review):
 * tier CRUD, token revoke, settings PATCH, backend-server by-id CRUD, and
 * mirror-provider CRUD must each write exactly one curated audit row.
 */
describe('admin mutation audit coverage', () => {
  const actions = async (t: ReturnType<typeof convexTest>) =>
    (await t.run((ctx) => ctx.db.query('auditLog').collect())).map((a) => ({
      action: a.action,
      targetId: a.targetId,
      payload: a.payload as Record<string, unknown> | undefined,
    }));

  test('tier create/update/delete each audit (slug only, no secret fields)', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.adminApi.createTier, tierUpsert({ slug: 'aud' }));
    await t.mutation(internal.adminApi.updateTier, { id: created.id as never, name: 'Aud 2' });
    await t.mutation(internal.adminApi.deleteTier, { id: created.id as never });

    const rows = (await actions(t)).filter((a) => a.action.startsWith('admin.tier.'));
    expect(rows.map((r) => r.action)).toEqual([
      'admin.tier.create',
      'admin.tier.update',
      'admin.tier.delete',
    ]);
    expect(rows.every((r) => r.payload && Object.keys(r.payload).length <= 2)).toBe(true);
  });

  test('revokeToken audits the token name', async () => {
    const t = convexTest(schema, modules);
    const adminId = await t.run((ctx) =>
      ctx.db.insert('adminUsers', {
        username: 'op',
        displayName: 'Op',
        isActive: true,
        updatedAt: Date.now(),
      }),
    );
    const minted = await t.action(internal.apiTokens.createToken, {
      name: 'svc-revoke',
      scopes: ['admin:tiers:read'],
      subjectType: 'service',
      createdByAdminId: adminId,
    });
    await t.mutation(internal.adminApi.revokeToken, { id: minted.id, actorAdminId: adminId });

    const rows = await actions(t);
    const revoke = rows.find((a) => a.action === 'admin.token.revoke');
    expect(revoke?.payload).toMatchObject({ name: 'svc-revoke' });
  });

  test('appSettings.setMany audits each key by name, never the value', async () => {
    const t = convexTest(schema, modules);
    await t.mutation(internal.appSettings.setMany, {
      entries: [
        { key: 'devices.enforcementEnabled', value: JSON.stringify(true) },
        { key: 'freetier.expiryDays', value: JSON.stringify(45) },
      ],
    });
    const rows = (await actions(t)).filter((a) => a.action === 'admin.settings.change');
    expect(rows.map((r) => r.targetId).sort()).toEqual([
      'devices.enforcementEnabled',
      'freetier.expiryDays',
    ]);
    expect(JSON.stringify(rows)).not.toContain('45');
    expect(JSON.stringify(rows)).not.toContain('true');
  });

  test('backend-server by-id create/update/delete audit (slug/backend only)', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.adminApi.createBackendServer, {
      backend: 'remnawave',
      name: 'RW Aud',
      slug: 'rw-aud',
      baseUrl: 'https://panel.example',
      apiToken: 'SECRET-NEVER-AUDIT',
    });
    await t.mutation(internal.adminApi.updateBackendServer, {
      id: created.id as never,
      name: 'RW Aud 2',
    });
    await t.mutation(internal.adminApi.deleteBackendServer, { id: created.id as never });

    const rows = (await actions(t)).filter((a) => a.action.startsWith('admin.backend_server.'));
    expect(rows.map((r) => r.action)).toEqual([
      'admin.backend_server.create',
      'admin.backend_server.update',
      'admin.backend_server.delete',
    ]);
    expect(JSON.stringify(rows)).not.toContain('SECRET-NEVER-AUDIT');
    expect(JSON.stringify(rows)).not.toContain('panel.example');
  });

  test('deleting a backend server refuses while a live key points at it (both paths)', async () => {
    const t = convexTest(schema, modules);
    const created = await t.mutation(internal.adminApi.createBackendServer, {
      backend: 'remnawave',
      name: 'RW Busy',
      slug: 'rw-busy',
      baseUrl: 'https://panel.example',
      apiToken: 'tok',
    });
    const serverId = created.id as never as import('./_generated/dataModel').Id<'backendServers'>;
    const subId = await t.run(async (ctx) => {
      const tierId = await ctx.db.insert('tiers', {
        slug: 'free',
        name: 'Free',
        backend: 'remnawave',
        monthlyTrafficGb: 50,
        deviceLimit: 1,
        hwidLimit: 1,
        hwidEnabled: true,
        trafficStrategy: 'MONTH',
        isDefaultFree: true,
        isActive: true,
        priority: 0,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
      const userId = await ctx.db.insert('users', {
        tierId,
        status: 'active',
        updatedAt: Date.now(),
      });
      return ctx.db.insert('subscriptions', {
        userId,
        backend: 'remnawave',
        backendUserId: 'u-1',
        backendShortId: 'short-1',
        subscriptionUrl: 'https://panel.example/sub/short-1',
        subscriptionMirrors: [],
        backendServerId: serverId,
        state: 'disabled', // tombstoned-but-not-yet-reclaimed still counts as live
        updatedAt: Date.now(),
      });
    });

    await expect(
      t.mutation(internal.adminApi.deleteBackendServer, { id: serverId }),
    ).rejects.toMatchObject({ data: { code: 'server.in_use' } });
    await expect(
      t.mutation(internal.adminApi.deleteBackendServerBySlug, { slug: 'rw-busy' }),
    ).rejects.toMatchObject({ data: { code: 'server.in_use' } });

    // A fully deleted (retention-pending) key no longer blocks the delete.
    await t.run(async (ctx) => {
      await ctx.db.patch(subId, { state: 'deleted', deletedAt: Date.now() });
    });
    const del = await t.mutation(internal.adminApi.deleteBackendServerBySlug, { slug: 'rw-busy' });
    expect(del).toEqual({ ok: true, deleted: true });
  });

  test('mirror-provider create/update/upsert/remove audit (name only, never the secret)', async () => {
    const t = convexTest(schema, modules);
    const base = {
      name: 'r2-aud',
      endpoint: 'https://r2.example.com',
      bucket: 'subs',
      publicUrl: 'https://cdn.example.com',
      accessKeyId: 'AKIA',
      secretAccessKey: 'MIRROR-SECRET-NEVER-AUDIT',
    };
    const created = await t.mutation(internal.mirrorProviders.create, base);
    await t.mutation(internal.mirrorProviders.update, {
      id: created.id as never,
      publicUrl: 'https://cdn2.example.com',
    });
    await t.mutation(internal.mirrorProviders.upsertByName, { name: 'r2-aud', priority: 3 });
    await t.mutation(internal.mirrorProviders.remove, { id: created.id as never });

    const rows = (await actions(t)).filter((a) => a.action.startsWith('admin.mirror_provider.'));
    expect(rows.map((r) => r.action)).toEqual([
      'admin.mirror_provider.create',
      'admin.mirror_provider.update',
      'admin.mirror_provider.upsert',
      'admin.mirror_provider.delete',
    ]);
    expect(JSON.stringify(rows)).not.toContain('MIRROR-SECRET-NEVER-AUDIT');
  });
});

/**
 * CHARACTERIZATION (mode/backend overhaul, phase 0): exhaustive secret-masking
 * for both backendServer config variants. The per-type config plumbing in
 * adminApi is being converted to per-type field descriptors — this suite pins
 * the masking contract so the conversion cannot regress it. NOT expected to
 * flip: the masked shapes must survive the refactor byte-identical.
 */
describe('characterization: backendServersList masks every secret', () => {
  const OUTLINE_SECRET_PATH = 'SeCrEt-OuTlInE-PaTh';
  const REMNAWAVE_SECRET_TOKEN = 'SeCrEt-Rw-ToKeN';

  async function seedBothVariants(t: ReturnType<typeof convexTest>) {
    await t.run(async (ctx) => {
      await ctx.db.insert('backendServers', {
        backend: 'remnawave',
        name: 'RW Backend',
        slug: 'rw-panel',
        config: {
          type: 'remnawave',
          baseUrl: 'https://panel.example.com',
          apiToken: REMNAWAVE_SECRET_TOKEN,
        },
        isActive: true,
        priority: 0,
        keyCount: 3,
        updatedAt: Date.now(),
      });
      await ctx.db.insert('backendServers', {
        backend: 'outline',
        name: 'OL Server',
        slug: 'ol-server',
        config: {
          type: 'outline',
          apiUrl: `https://outline.example.com:8443/${OUTLINE_SECRET_PATH}/api`,
          websocketEnabled: true,
          websocketDomain: 'ws.example.com',
          prometheusUrl: 'https://prom.example.com',
        },
        isActive: true,
        priority: 1,
        keyCount: 7,
        updatedAt: Date.now(),
      });
    });
  }

  test('remnawave: apiToken never ships; only apiTokenSet', async () => {
    const t = convexTest(schema, modules);
    await seedBothVariants(t);
    const { servers } = await t.query(internal.adminApi.backendServersList, {});
    const rw = servers.find((s) => s.backend === 'remnawave')!;
    expect(rw.config).toEqual({
      type: 'remnawave',
      baseUrl: 'https://panel.example.com',
      apiTokenSet: true,
    });
    expect('apiToken' in rw.config).toBe(false);
  });

  test('outline: apiUrl path (the credential) is replaced; non-secret fields pass through', async () => {
    const t = convexTest(schema, modules);
    await seedBothVariants(t);
    const { servers } = await t.query(internal.adminApi.backendServersList, {});
    const ol = servers.find((s) => s.backend === 'outline')!;
    expect(ol.config).toEqual({
      type: 'outline',
      apiUrlMasked: 'https://outline.example.com:8443/***',
      websocketEnabled: true,
      websocketDomain: 'ws.example.com',
      prometheusUrl: 'https://prom.example.com',
    });
    expect('apiUrl' in ol.config).toBe(false);
  });

  test('no secret substring survives anywhere in the whole serialized response', async () => {
    const t = convexTest(schema, modules);
    await seedBothVariants(t);
    const out = await t.query(internal.adminApi.backendServersList, {});
    const serialized = JSON.stringify(out);
    expect(serialized).not.toContain(OUTLINE_SECRET_PATH);
    expect(serialized).not.toContain(REMNAWAVE_SECRET_TOKEN);
  });
});

describe('adminApi mintAutomationToken scopes', () => {
  test('every admin scope a token can hold is mintable, server management included', async () => {
    const { SCOPE_GROUPS } = await import('../src/shared/contracts/scopes');
    const t = convexTest(schema, modules);
    const res = await t.action(internal.adminApi.mintAutomationToken, {
      scopes: ['admin:servers:manage'],
    });
    expect(res.scopes).toEqual(['admin:servers:manage']);
    // The node role's scope carries the backends it may act for.
    await t.mutation(internal.adminApi.upsertBackendServerBySlug, {
      slug: 'panel-a',
      backend: 'remnawave',
      baseUrl: 'https://panel.example',
      apiToken: 'tok',
    });
    const all = await t.action(internal.adminApi.mintAutomationToken, {
      scopes: [...SCOPE_GROUPS.admin],
      registerBackendSlugs: ['panel-a'],
    });
    expect([...all.scopes].sort()).toEqual([...SCOPE_GROUPS.admin].sort());
  });
});
