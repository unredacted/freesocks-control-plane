/**
 * Seed helpers for local dev / cutover (P11) and tests. All idempotent and safe to
 * re-run. `seedCutover` is the one-shot a fresh prod deploy runs (P11): default
 * tiers + app settings + the primary Remnawave instance (from REMNAWAVE_* env, if
 * set). Additional backend instances (more Remnawave, any Outline) are added via
 * the admin CMS, since their connection config is operator-specific + secret.
 */
import { internalAction, internalMutation, type DatabaseWriter } from './_generated/server';
import { v } from 'convex/values';
import { internal } from './_generated/api';
import { SETTINGS_DEFAULTS, upsertSettingRow } from './appSettings';
import { FREEDOM_EDGES_ONLY_KEY, freedomEdgesOnly } from './lib/edges/freedomDelivery';
import { BUILT_IN_TIER_TEXT } from '../src/shared/builtInTiers';
import { DEFAULT_CLIENTS, RENAMED_DEFAULT_CLIENTS } from './lib/clientCatalog';
import {
  BUILT_IN_MODES_VERSION,
  CONNECTION_MODE_DEFAULT_KEY,
  DEFAULT_CONNECTION_MODES,
  DEFAULT_CONNECTION_MODE_FAMILIES,
  PRIVACY_HYSTERIA_FORMER_BACKUP,
  bundleProblem,
  resolveModeCatalog,
} from './lib/connectionModes';

/** The built-ins version this deployment's mode catalog was last brought up to. */
const BUILT_IN_MODES_VERSION_KEY = 'connectionModes.builtInsVersion';
import { FAKE_ZONES, FAKE_ZONE_ID, fakeEdgeProviderEnabled } from './lib/edges/providers/fake';
import { upsertLocation } from './edgeLocations';
import { mockBackendEnabled } from './lib/backends/mock';
import { migrateServerLoadRow } from './lib/serverLoad';
import { DEFAULT_FREE_SPEED_LIMIT_MBPS } from './lib/backends/types';
import { restoreLegacyKeys, retireLegacyKeys } from './censoredCountries';
import { EDGE_KEYS, LEGACY_PREFER_EYEBALL_KEY, resolveEdgeConfig } from './lib/edgeConfig';
import {
  CENSORED_COUNTRIES_KEY,
  MAX_CENSORED_COUNTRIES,
  LEGACY_COUNTRY_KEYS,
  resolveCensoredCountries,
} from './lib/censoredCountries';

/** Insert the default-free tier if absent; return its id. */
export const seedDefaultFreeTier = internalMutation({
  args: {},
  handler: async (ctx) => {
    const existing = await ctx.db
      .query('tiers')
      .withIndex('by_slug', (q) => q.eq('slug', 'free'))
      .unique();
    if (existing) return existing._id;
    return ctx.db.insert('tiers', {
      slug: 'free',
      name: BUILT_IN_TIER_TEXT.freeName,
      description: BUILT_IN_TIER_TEXT.freeBody,
      backend: 'remnawave',
      monthlyTrafficGb: 50,
      speedLimitMbps: DEFAULT_FREE_SPEED_LIMIT_MBPS,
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
  },
});

/**
 * The single paid tier: the FreeSocks membership. Unlimited bandwidth
 * (`monthlyTrafficGb: 0` → null traffic limit at issuance), no speed cap
 * (`speedLimitMbps: 0`) and unlimited
 * devices (`hwidEnabled: false` → null device limit). `deviceLimit: 0` is the
 * display sentinel the SPA renders as "Unlimited". Slug stays `'member'` so the
 * billing config + existing references keep resolving it.
 */
const MEMBERSHIP_TIER = {
  slug: 'member',
  name: BUILT_IN_TIER_TEXT.memberName,
  description: BUILT_IN_TIER_TEXT.memberBody,
  backend: 'remnawave' as const,
  monthlyTrafficGb: 0,
  speedLimitMbps: 0,
  deviceLimit: 0,
  hwidLimit: 0,
  hwidEnabled: false,
  trafficStrategy: 'NO_RESET' as const,
  isDefaultFree: false,
  isActive: true,
  priority: 10,
  expirationDaysAfterMembershipLapse: 7,
};

/** Insert the paid membership tier if absent; return its id. */
export const seedMemberTier = internalMutation({
  args: {},
  handler: async (ctx) => {
    const existing = await ctx.db
      .query('tiers')
      .withIndex('by_slug', (q) => q.eq('slug', 'member'))
      .unique();
    if (existing) return existing._id;
    return ctx.db.insert('tiers', { ...MEMBERSHIP_TIER, updatedAt: Date.now() });
  },
});

/**
 * Give every tier that has never had a speed cap its default, once: the
 * default-free tiers DEFAULT_FREE_SPEED_LIMIT_MBPS, every other tier 0
 * (unlimited). A stored value, including an admin's 0, is never touched, so
 * re-running at every deploy (seedCutover) keeps the operator's edits. The
 * tiers table is a handful of operator-made rows, so reading it whole is fine.
 */
export const seedTierSpeedLimits = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ filled: number }> => {
    let filled = 0;
    for (const t of await ctx.db.query('tiers').collect()) {
      if (t.speedLimitMbps !== undefined) continue;
      // No updatedAt bump: this fills a reserved field, it is not an edit of the tier.
      await ctx.db.patch(t._id, {
        speedLimitMbps: t.isDefaultFree ? DEFAULT_FREE_SPEED_LIMIT_MBPS : 0,
      });
      filled++;
    }
    return { filled };
  },
});

/** Insert each default app setting (JSON-encoded) if absent. Never overwrites admin edits. */
export const seedAppSettings = internalMutation({
  args: {},
  handler: async (ctx) => {
    let inserted = 0;
    for (const [key, value] of Object.entries(SETTINGS_DEFAULTS)) {
      const existing = await ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.eq('key', key))
        .unique();
      if (existing) continue;
      await ctx.db.insert('appSettings', {
        key,
        value: JSON.stringify(value),
        updatedAt: Date.now(),
      });
      inserted++;
    }
    return { inserted };
  },
});

/**
 * Freedom modes only through edges (lib/edges/freedomDelivery.ts), set ONCE:
 * on for a deployment with no members yet (nothing is cut off, and no freedom
 * member is ever handed a node's own address), off for one that already has
 * members (with no edges, its freedom members are served directly today and
 * turning it on would cut them off: the admin turns it on after the preview).
 * Never touches a stored value, so a later deploy keeps the admin's choice.
 */
export const seedFreedomEdgesOnly = internalMutation({
  args: {},
  handler: async (ctx) => {
    const row = await ctx.db
      .query('appSettings')
      .withIndex('by_key', (q) => q.eq('key', FREEDOM_EDGES_ONLY_KEY))
      .unique();
    if (row) return { inserted: false, on: await freedomEdgesOnly(ctx.db) };
    const on = (await ctx.db.query('users').first()) === null;
    await ctx.db.insert('appSettings', {
      key: FREEDOM_EDGES_ONLY_KEY,
      value: JSON.stringify(on),
      updatedAt: Date.now(),
    });
    return { inserted: true, on };
  },
});

/**
 * Seed the primary Remnawave instance from REMNAWAVE_* env, if set and absent.
 * This is the one-time bridge from the old single-env-instance model to the
 * DB-managed backend instances: after the first seed, edit it (and add more) in
 * the admin CMS, and the REMNAWAVE_* env vars can be removed. No-op if the env
 * is unset (a fresh install adds instances entirely via the CMS).
 *
 * STEADY-STATE OWNERSHIP: once an `ansible-role-freesocks` deploy registers the
 * backend (`fcp_register_remnawave_panel`), the role is the single ongoing writer
 * via the idempotent `PUT …/backend-servers/by-slug/{slug}` upsert. The two do
 * not fight: this seed only inserts when the `remnawave-primary` slug is ABSENT,
 * and the role's upsert is keep-secret-on-blank, so a converge that omits the
 * apiToken preserves whatever is stored. Pick ONE source of truth for the
 * credential (env-seed for env-managed deployments, the role's vault otherwise)
 * — set the role's `fcp_remnawave_panel_slug` to match this `remnawave-primary`
 * slug to converge the same row rather than create a second instance.
 */
/**
 * Copy each backend server's key count and health stamps into
 * `backendServerLoad` / `backendServerHealth` (lib/serverLoad.ts). The row
 * keeps its copy so a rollback to the build before the split still finds valid
 * rows. Idempotent: a server with both side rows is skipped, so every later
 * deploy reports `moved: 0`. The table is small and admin-managed, so one
 * transaction holds it. Until it has run, readers fall back to the legacy
 * fields; once every stack has run it, a later release clears and drops them.
 */
export const migrateServerLoad = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ moved: number }> => {
    let moved = 0;
    for (const s of await ctx.db.query('backendServers').collect())
      if (await migrateServerLoadRow(ctx, s)) moved++;
    return { moved };
  },
});

export const seedBackendServersFromEnv = internalMutation({
  args: {},
  handler: async (ctx) => {
    const baseUrl = process.env.REMNAWAVE_BASE_URL;
    const apiToken = process.env.REMNAWAVE_API_TOKEN;
    if (!baseUrl || !apiToken) return { inserted: 0 };
    const slug = 'remnawave-primary';
    const existing = await ctx.db
      .query('backendServers')
      .withIndex('by_slug', (q) => q.eq('slug', slug))
      .unique();
    if (existing) return { inserted: 0 };
    await ctx.db.insert('backendServers', {
      backend: 'remnawave',
      name: 'Remnawave (primary)',
      slug,
      config: { type: 'remnawave', baseUrl, apiToken },
      isActive: true,
      priority: 0,
      // Rollback compatibility only (the build before the side tables requires
      // it); the live count is in backendServerLoad.
      keyCount: 0,
      updatedAt: Date.now(),
    });
    return { inserted: 1 };
  },
});

/**
 * One-shot cutover seed (P11) for a FRESH backend: default-free + member tiers +
 * app settings + the primary Remnawave instance (from env) + the recommended-
 * client catalog (seedClients). Re-runnable. Run admin-passkey bootstrap + fsv1_
 * issuance separately (they need a browser / per-operator data); add more backend
 * instances via the admin CMS.
 */
/**
 * Rename stored default-app rows whose app changed its name
 * (RENAMED_DEFAULT_CLIENTS), keeping the row (its `enabled`, priority and
 * any admin description), unless a row under the current name already exists.
 * Both catalog seeds run it first, so a renamed app is never listed twice.
 */
async function renameDefaultClients(db: DatabaseWriter): Promise<number> {
  let renamed = 0;
  for (const [former, current] of Object.entries(RENAMED_DEFAULT_CLIENTS)) {
    const old = await db
      .query('clients')
      .withIndex('by_name', (q) => q.eq('name', former))
      .unique();
    if (!old) continue;
    const taken = await db
      .query('clients')
      .withIndex('by_name', (q) => q.eq('name', current))
      .unique();
    if (taken) continue;
    await db.patch(old._id, { name: current, updatedAt: Date.now() });
    renamed++;
  }
  return renamed;
}

/**
 * Seed the recommended-client catalog from the compiled DEFAULT_CLIENTS.
 * Idempotent by name (skips a client that already exists; a renamed default's
 * old row is renamed first), so it's safe on a
 * fresh deploy (via seedCutover) OR run once on an already-deployed instance
 * (`bunx convex run seed:seedClients '{}'`). The clientCatalog resolver also
 * falls back to DEFAULT_CLIENTS when the table is empty, so the UI is never blank.
 */
export const seedClients = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ inserted: number }> => {
    let inserted = 0;
    await renameDefaultClients(ctx.db);
    for (const c of DEFAULT_CLIENTS) {
      const existing = await ctx.db
        .query('clients')
        .withIndex('by_name', (q) => q.eq('name', c.name))
        .unique();
      if (existing) continue;
      await ctx.db.insert('clients', {
        name: c.name,
        platforms: c.platforms,
        backends: c.backends,
        homepageUrl: c.homepageUrl,
        installUrls: c.installUrls,
        schemeId: c.schemeId ?? undefined,
        hwid: c.hwid,
        openSource: c.openSource ?? false,
        license: c.license ?? undefined,
        sourceUrl: c.sourceUrl ?? undefined,
        easeOfUse: c.easeOfUse ?? undefined,
        ipv6: c.ipv6 ?? undefined,
        xhttp: c.xhttp ?? undefined,
        hysteria2: c.hysteria2 ?? undefined,
        autoRefresh: c.autoRefresh ?? undefined,
        refreshViaHeader: c.refreshViaHeader ?? undefined,
        format: c.format ?? undefined,
        enabled: c.enabled,
        priority: c.priority,
        updatedAt: Date.now(),
      });
      inserted++;
    }
    return { inserted };
  },
});

/**
 * OPERATOR-RUN catalog refresh: upsert every DEFAULT_CLIENTS row by name,
 * OVERWRITING the default-managed fields (homepageUrl, installUrls, easeOfUse, openSource,
 * license, sourceUrl, schemeId, hwid, ipv6, xhttp, hysteria2, autoRefresh,
 * refreshViaHeader, format, platforms, backends, priority) on rows that already exist - unlike seedClients, which is
 * insert-if-missing only.
 * Use after a defaults change (e.g. the install-page URL repoints) to push it
 * to a deployed instance: `bunx convex run seed:refreshDefaultClients '{}'`.
 * Admin-added clients (names not in the defaults), each row's `enabled`
 * flag, and any admin-set `description` are left untouched (`description` is
 * deliberately NOT in the field list: the defaults don't carry one - their
 * copy lives in the SPA's i18n catalog so it translates - so a refresh must
 * not clear an admin override). NOT part of the deploy entrypoint - it would
 * clobber deliberate admin edits to default rows on every deploy.
 */
export const refreshDefaultClients = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ inserted: number; updated: number }> => {
    let inserted = 0;
    let updated = 0;
    await renameDefaultClients(ctx.db);
    for (const c of DEFAULT_CLIENTS) {
      const existing = await ctx.db
        .query('clients')
        .withIndex('by_name', (q) => q.eq('name', c.name))
        .unique();
      const fields = {
        platforms: c.platforms,
        backends: c.backends,
        homepageUrl: c.homepageUrl,
        installUrls: c.installUrls,
        schemeId: c.schemeId ?? undefined,
        hwid: c.hwid,
        openSource: c.openSource ?? false,
        license: c.license ?? undefined,
        sourceUrl: c.sourceUrl ?? undefined,
        easeOfUse: c.easeOfUse ?? undefined,
        ipv6: c.ipv6 ?? undefined,
        xhttp: c.xhttp ?? undefined,
        hysteria2: c.hysteria2 ?? undefined,
        autoRefresh: c.autoRefresh ?? undefined,
        refreshViaHeader: c.refreshViaHeader ?? undefined,
        format: c.format ?? undefined,
        priority: c.priority,
        updatedAt: Date.now(),
      };
      if (existing) {
        await ctx.db.patch(existing._id, fields);
        updated++;
      } else {
        await ctx.db.insert('clients', { name: c.name, enabled: c.enabled, ...fields });
        inserted++;
      }
    }
    return { inserted, updated };
  },
});

/**
 * Seed the DB-driven connection-mode catalog (families + leaf modes).
 * Idempotent; runs at every deploy via seedCutover. Catalog rows are inserted
 * ONLY while both tables are empty (the clients-seed rule inverted:
 * table-level, not per-row, so a built-in row an admin deliberately DELETED is
 * never resurrected by a later deploy).
 *
 * The 2026-07-28 migration release (deploy 1) additionally absorbed the
 * pre-refactor appSettings state (copy/enabled overrides, placement pools,
 * legacy mode ids) on that first run — a deployment coming from the old
 * catalog MUST pass through that release before this one; jumping straight
 * here starts from the compiled defaults.
 */
export const seedConnectionModes = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ familiesInserted: number; modesInserted: number }> => {
    const now = Date.now();
    let familiesInserted = 0;
    let modesInserted = 0;
    const [famAny, modeAny] = await Promise.all([
      ctx.db.query('connectionModeFamilies').first(),
      ctx.db.query('connectionModes').first(),
    ]);
    const insertMode = async (
      m: (typeof DEFAULT_CONNECTION_MODES)[number],
      bundleModeSlugs: string[] | undefined = m.bundleModeSlugs,
    ) => {
      await ctx.db.insert('connectionModes', {
        slug: m.slug,
        familySlug: m.familySlug,
        deliveryStyle: m.deliveryStyle,
        enabled: m.enabled,
        isFamilyDefault: m.isFamilyDefault,
        isCensorshipRecommended: m.isCensorshipRecommended,
        backends: [...m.backends],
        order: m.order,
        ...(m.fallbackModeSlug ? { fallbackModeSlug: m.fallbackModeSlug } : {}),
        ...(bundleModeSlugs ? { bundleModeSlugs: [...bundleModeSlugs] } : {}),
        updatedAt: now,
      });
      modesInserted++;
    };
    if (!famAny && !modeAny) {
      for (const f of DEFAULT_CONNECTION_MODE_FAMILIES) {
        await ctx.db.insert('connectionModeFamilies', {
          slug: f.slug,
          iconId: f.iconId,
          enabled: f.enabled,
          order: f.order,
          updatedAt: now,
        });
        familiesInserted++;
      }
      for (const m of DEFAULT_CONNECTION_MODES) await insertMode(m);
    } else {
      // A built-in ADDED since this deployment was seeded is inserted once,
      // by version: a mode an admin removed after that version stays removed.
      const versionRow = await ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.eq('key', BUILT_IN_MODES_VERSION_KEY))
        .unique();
      const seen = versionRow ? Number(JSON.parse(versionRow.value)) || 0 : 1;
      if (seen < BUILT_IN_MODES_VERSION) {
        const before = new Set(
          (await ctx.db.query('connectionModes').collect()).map((m) => m.slug),
        );
        // Only the built-ins ADDED after what this deployment has seen: one it
        // was seeded with and an admin then deleted stays deleted. Plain modes
        // first, so a bundle added in the same pass can list them.
        // 5: one transport per mode. `privacy-hysteria` drops the backup it
        // shipped with (only that one: a backup an admin chose stays), and its
        // keys already in the backup's group leave it (dropBackupGroups). Done
        // first, so a bundle added below is checked against the rows as they
        // will stay.
        if (seen < 5) {
          const hy = await ctx.db
            .query('connectionModes')
            .withIndex('by_slug', (q) => q.eq('slug', 'privacy-hysteria'))
            .unique();
          if (hy?.fallbackModeSlug === PRIVACY_HYSTERIA_FORMER_BACKUP) {
            await ctx.db.patch(hy._id, { fallbackModeSlug: undefined, updatedAt: now });
            await ctx.scheduler.runAfter(0, internal.connectionModes.dropBackupGroups, {
              modeSlug: 'privacy-hysteria',
            });
          }
        }
        const added = DEFAULT_CONNECTION_MODES.filter(
          (m) => (m.since ?? 1) > seen && !before.has(m.slug),
        );
        for (const m of added) if (!m.bundleModeSlugs) await insertMode(m);
        const rows = await ctx.db.query('connectionModes').collect();
        const present = new Set(rows.map((m) => m.slug));
        for (const m of added) {
          if (!m.bundleModeSlugs) continue;
          // A bundle lists only the modes this deployment still has, and is
          // left out when those no longer make a usable bundle.
          const members = m.bundleModeSlugs.filter((slug) => present.has(slug));
          const views = rows.map((r) => ({
            slug: r.slug,
            family: r.familySlug,
            deliveryStyle: r.deliveryStyle,
            backends: r.backends,
            fallbackModeSlug: r.fallbackModeSlug ?? null,
            bundleModeSlugs: r.bundleModeSlugs ?? [],
          }));
          const self = {
            slug: m.slug,
            family: m.familySlug,
            deliveryStyle: m.deliveryStyle,
            backends: m.backends,
          };
          if (!bundleProblem(self, members, views)) await insertMode(m, members);
        }
      }
    }
    await upsertSettingRow(ctx, BUILT_IN_MODES_VERSION_KEY, JSON.stringify(BUILT_IN_MODES_VERSION));
    return { familiesInserted, modesInserted };
  },
});

// The pre-rename mode ids (dropped from the wire 2026-07-28) and their
// successors. Only the cleanup mutation below still knows them.
const LEGACY_MODE_ID_SUCCESSORS: Readonly<Record<string, string>> = {
  evade: 'freedom-ws',
  privacy: 'privacy-reality',
};

/**
 * ONE-SHOT operator cleanup (deploy 2 of the DB-driven mode catalog): delete
 * the appSettings rows the 2026-07-28 migration absorbed into tables and left
 * dead for rollback safety:
 *   - `connectionMode.<id>.*` copy/enabled overrides — the DEFAULT POINTER
 *     `connectionMode.default` is KEPT (still the live default-mode store),
 *   - `connectionModeFamily.*` family overrides,
 *   - `remnawave.modePlacement.*` mode group pools (now `modePlacements` rows).
 * It also re-keys any censorship-matrix cells still stored under a pre-rename
 * mode id (belt and braces for a deployment that ran an EARLY build of the
 * migration release, before its seed learned the matrix rewrite).
 *
 * GUARDED, twice — both refusals mean the deploy-1 migration never ran here
 * (this deployment jumped straight to post-shim code); deploy the 2026-07-28
 * release first:
 *   1. refuses while any user still holds a pre-rename mode id;
 *   2. refuses while a non-empty appSettings mode group pool has NO modePlacements
 *      row for its (successor) slug even though that mode is still in the
 *      catalog — deleting it would destroy the only copy of the pool.
 * Idempotent: a re-run deletes nothing and returns 0.
 *
 * Run through the stack's deployer container:
 *   bunx convex run seed:cleanupLegacyModeSettings '{}'
 */
export const cleanupLegacyModeSettings = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ deleted: number; matrixCellsRekeyed: number }> => {
    for (const legacyId of Object.keys(LEGACY_MODE_ID_SUCCESSORS)) {
      const holder = await ctx.db
        .query('users')
        .withIndex('by_connection_mode', (q) => q.eq('connectionModeId', legacyId))
        .first();
      if (holder) {
        throw new Error(
          `refusing to clean up: a user still holds the pre-rename mode id "${legacyId}". ` +
            'This deployment has not run the deploy-1 migration (the 2026-07-28 release ' +
            'whose seedCutover rewrites legacy user rows) — deploy that release first.',
        );
      }
    }

    const now = Date.now();
    // The RESOLVED catalog (compiled-defaults fallback included): on a
    // deployment whose tables are still empty, the defaults are what issuance
    // resolves against, so a pool for a default slug is still load-bearing.
    const catalogSlugs = new Set((await resolveModeCatalog(ctx.db)).modes.map((m) => m.id));

    // Guard 2: verify every still-relevant mode group pool was actually absorbed
    // into `modePlacements` before deleting its appSettings copy. A pool for a
    // mode the admin has since DELETED from the catalog is dead either way and
    // does not block; an emptied/absent pool has nothing to lose.
    const POOL_PREFIX = 'remnawave.modePlacement.';
    const POOL_SUFFIX = '.squads';
    const poolRows = await ctx.db
      .query('appSettings')
      .withIndex('by_key', (q) =>
        q.gte('key', POOL_PREFIX).lt('key', POOL_PREFIX.slice(0, -1) + '/'),
      )
      .collect();
    for (const row of poolRows) {
      if (!row.key.endsWith(POOL_SUFFIX)) continue;
      let pool: unknown;
      try {
        pool = JSON.parse(row.value);
      } catch {
        continue; // malformed → nothing to lose
      }
      if (!Array.isArray(pool) || !pool.some((s) => typeof s === 'string' && s.trim())) continue;
      const rawId = row.key.slice(POOL_PREFIX.length, -POOL_SUFFIX.length);
      const slug = LEGACY_MODE_ID_SUCCESSORS[rawId] ?? rawId;
      if (!catalogSlugs.has(slug)) continue;
      const transferred = await ctx.db
        .query('modePlacements')
        .withIndex('by_mode_backend', (q) => q.eq('modeSlug', slug).eq('backend', 'remnawave'))
        .unique();
      if (!transferred) {
        throw new Error(
          `refusing to clean up: the appSettings squad pool for "${rawId}" was never absorbed ` +
            `into modePlacements (mode "${slug}" has no row) — deleting it would destroy the ` +
            'only copy. Deploy the 2026-07-28 migration release first, or bind the pool via ' +
            'Admin -> Remnawave / the placement route before cleaning up.',
        );
      }
    }

    // Re-key censorship-matrix cells still stored under a pre-rename id
    // (canonical-cell-wins; a legacy spelling that IS a live catalog slug is
    // never touched). The migration release's seed does this too — this covers
    // deployments that ran an early build of it.
    let matrixCellsRekeyed = 0;
    const matrixRow = await ctx.db
      .query('appSettings')
      .withIndex('by_key', (q) => q.eq('key', 'status.censorship'))
      .unique();
    if (matrixRow) {
      try {
        const parsed: unknown = JSON.parse(matrixRow.value);
        const rows = (parsed as { rows?: unknown })?.rows;
        if (Array.isArray(rows)) {
          for (const r of rows) {
            const cells = (r as { cells?: Record<string, unknown> })?.cells;
            if (!cells || typeof cells !== 'object') continue;
            for (const [legacy, current] of Object.entries(LEGACY_MODE_ID_SUCCESSORS)) {
              if (!(legacy in cells) || catalogSlugs.has(legacy)) continue;
              if (!(current in cells)) cells[current] = cells[legacy];
              delete cells[legacy];
              matrixCellsRekeyed++;
            }
          }
          if (matrixCellsRekeyed > 0) {
            await ctx.db.patch(matrixRow._id, { value: JSON.stringify(parsed), updatedAt: now });
          }
        }
      } catch {
        /* malformed matrix → the status page already fail-safes to empty */
      }
    }

    const prefixes = ['connectionMode.', 'connectionModeFamily.', 'remnawave.modePlacement.'];
    let deleted = 0;
    for (const prefix of prefixes) {
      const rows = await ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.gte('key', prefix).lt('key', prefix.slice(0, -1) + '/'))
        .collect();
      for (const row of rows) {
        if (row.key === CONNECTION_MODE_DEFAULT_KEY) continue;
        await ctx.db.delete(row._id);
        deleted++;
      }
    }
    return { deleted, matrixCellsRekeyed };
  },
});

/**
 * Assign a shared `peerGroup` to tiers still linked by the DEPRECATED pairwise
 * `peerTierId` (either direction). Idempotent: a tier that already has a group
 * is never touched; the group name is derived from the sorted slug pair so a
 * re-run converges on the same value. Runs at every deploy via seedCutover.
 */
export const seedPeerGroups = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ grouped: number }> => {
    const tiers = await ctx.db.query('tiers').collect();
    const assigned = new Map<string, string>(); // tierId -> group (this run)
    for (const t of tiers) if (t.peerGroup) assigned.set(t._id as string, t.peerGroup);
    let grouped = 0;
    for (const t of tiers) {
      if (!t.peerTierId || assigned.has(t._id as string)) continue;
      const peer = tiers.find((x) => x._id === t.peerTierId);
      if (!peer) continue;
      const group =
        assigned.get(peer._id as string) ?? `peer-${[t.slug, peer.slug].sort().join('+')}`;
      await ctx.db.patch(t._id, { peerGroup: group, updatedAt: Date.now() });
      assigned.set(t._id as string, group);
      grouped++;
      if (!assigned.has(peer._id as string)) {
        await ctx.db.patch(peer._id, { peerGroup: group, updatedAt: Date.now() });
        assigned.set(peer._id as string, group);
        grouped++;
      }
    }
    return { grouped };
  },
});

/**
 * appSettings keys renamed in code, mapped old -> new. `renameAppSettingKeys`
 * carries an operator's stored override across the rename: the row is re-keyed
 * when the new key has no row yet, and dropped when the new key already has one
 * (the newer edit wins). Idempotent; runs at every deploy via seedCutover.
 */
export const RENAMED_APP_SETTING_KEYS: Record<string, string> = {
  // 2026-09-16 E2EE -> HPKE identifier rename (the per-IP policy for the public
  // epoch-key route, formerly /api/v1/e2ee/keys).
  'ratelimit.e2ee.keys.fetch': 'ratelimit.hpke.keys.fetch',
};

export const renameAppSettingKeys = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ renamed: number; dropped: number }> => {
    let renamed = 0;
    let dropped = 0;
    for (const [from, to] of Object.entries(RENAMED_APP_SETTING_KEYS)) {
      const old = await ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.eq('key', from))
        .unique();
      if (!old) continue;
      const current = await ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.eq('key', to))
        .unique();
      if (current) {
        await ctx.db.delete(old._id);
        dropped++;
      } else {
        await ctx.db.patch(old._id, { key: to });
        renamed++;
      }
    }
    return { renamed, dropped };
  },
});

/**
 * Deploy step (seedCutover), idempotent: the retired "Prefer residential
 * networks" switch (`edge.probe.preferEyeball`) becomes `edge.probe.networks`.
 * A stored "off" becomes "any network"; "on" (or a value the old build read
 * as on) becomes "home networks only", the new default. A stored
 * `edge.probe.networks` wins (a newer edit). Then the old row is deleted, so a
 * later run finds nothing to do. `restoreProbeNetworksForRollback` writes the
 * switch back before an older build is deployed.
 */
export const migrateProbeNetworks = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ migrated: 'home' | 'any' | null; kept: boolean }> => {
    const old = await ctx.db
      .query('appSettings')
      .withIndex('by_key', (q) => q.eq('key', LEGACY_PREFER_EYEBALL_KEY))
      .unique();
    if (!old) return { migrated: null, kept: false };
    const current = await ctx.db
      .query('appSettings')
      .withIndex('by_key', (q) => q.eq('key', EDGE_KEYS['probe.networks']))
      .unique();
    // As the old build read it (`sanitizeBool`): only a stored `false` was off.
    let off = false;
    try {
      off = JSON.parse(old.value) === false;
    } catch {
      off = false;
    }
    const networks = off ? 'any' : 'home';
    if (!current)
      await upsertSettingRow(ctx, EDGE_KEYS['probe.networks'], JSON.stringify(networks));
    await ctx.db.delete(old._id);
    return { migrated: current ? null : networks, kept: !!current };
  },
});

/**
 * Rollback helper: run BEFORE deploying a build from before
 * `edge.probe.networks`. That build reads only the old switch, on when absent:
 * "any network" writes it back off; either home setting leaves it on (the old
 * build then asks home networks first and tops them up). The new key is left
 * in place (the old build ignores it).
 */
export const restoreProbeNetworksForRollback = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ preferEyeball: boolean }> => {
    const cfg = await resolveEdgeConfig(ctx.db);
    const on = cfg.probe.networks !== 'any';
    await upsertSettingRow(ctx, LEGACY_PREFER_EYEBALL_KEY, JSON.stringify(on));
    return { preferEyeball: on };
  },
});

/**
 * Copy the censored-country list into its own key once (lib/censoredCountries.ts).
 * Until then it is computed live from the five keys it replaced, so this only
 * freezes what is already in effect. Never overwrites a stored list, and leaves
 * the old keys in place (a rollback still finds them). Idempotent.
 *
 * A union longer than the cap is NOT copied (copying would have to drop
 * countries): it stays live from the old keys, and Admin -> Settings ->
 * Censored countries asks the operator to trim it and save.
 */
export const seedCensoredCountries = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ copied: number | null; overCap?: number }> => {
    const current = await resolveCensoredCountries(ctx.db);
    if (current.source === 'stored') return { copied: null };
    if (current.list.length > MAX_CENSORED_COUNTRIES) {
      console.warn(
        `[seed] censorship.countries not copied: the old settings hold ${current.list.length} countries, more than ${MAX_CENSORED_COUNTRIES}; trim the list under Settings, Censored countries`,
      );
      return { copied: null, overCap: current.list.length };
    }
    await upsertSettingRow(ctx, CENSORED_COUNTRIES_KEY, JSON.stringify(current.list));
    return { copied: current.list.length };
  },
});

/**
 * Delete the four old country keys once the list is stored (part of
 * `seedCutover`, so it runs at every deploy and is idempotent; the rules are
 * censoredCountries.ts `retireLegacyKeys`). A key written again after it was
 * retired (during a rollback to an older build) is kept and flagged on the
 * Censored countries card instead: saving the list retires it.
 */
export const retireLegacyCountryKeys = internalMutation({
  args: {},
  handler: async (ctx): Promise<{ retired: string[]; kept?: string[]; skipped?: 'not_stored' }> => {
    const list = await resolveCensoredCountries(ctx.db);
    if (list.source !== 'stored') return { retired: [], skipped: 'not_stored' };
    const r = await retireLegacyKeys(ctx, { supersede: false });
    return r.kept.length > 0 ? r : { retired: r.retired };
  },
});

/**
 * Put the retired keys back from their backup (only those absent now): run it
 * before deploying a build older than the censored-country list, which reads
 * only the old keys. A build with the list ignores them while it is stored.
 */
export const restoreLegacyCountryKeys = internalMutation({
  args: {},
  handler: (ctx): Promise<{ restored: string[] }> => restoreLegacyKeys(ctx),
});

export const seedCutover = internalAction({
  args: {},
  handler: async (
    ctx,
  ): Promise<{
    freeTierId: string;
    memberTierId: string;
    settingsInserted: number;
    backendInstancesInserted: number;
    clientsInserted: number;
    modeFamiliesInserted: number;
    modesInserted: number;
    freedomEdgesOnly: boolean;
  }> => {
    // First: whether this deployment already has members decides it, once.
    const freedom = await ctx.runMutation(internal.seed.seedFreedomEdgesOnly, {});
    const freeTierId = await ctx.runMutation(internal.seed.seedDefaultFreeTier, {});
    const memberTierId = await ctx.runMutation(internal.seed.seedMemberTier, {});
    // Speed caps for tiers made before the field existed (once per tier).
    await ctx.runMutation(internal.seed.seedTierSpeedLimits, {});
    const settings = await ctx.runMutation(internal.seed.seedAppSettings, {});
    await ctx.runMutation(internal.seed.renameAppSettingKeys, {});
    // The retired "Prefer residential networks" switch becomes the probe network
    // setting (once; a no-op afterwards).
    await ctx.runMutation(internal.seed.migrateProbeNetworks, {});
    await ctx.runMutation(internal.seed.seedCensoredCountries, {});
    // Once the list is stored the four keys it replaced go (their values are kept for a rollback).
    await ctx.runMutation(internal.seed.retireLegacyCountryKeys, {});
    // Where members connect from: drop stored countries that may no longer be
    // stored (a choice off the list, a key that is not freedom-family), and
    // rebuild the own-exit set (convex/memberCountry.ts, convex/ownExits.ts).
    // The clean-up walks every member who answered, page by page in its own
    // transactions: scheduled, so a page that fails never fails the deploy.
    await ctx.scheduler.runAfter(0, internal.memberCountry.cleanStoredCountries, {});
    // Then count the keys per country for the Countries pages (the first
    // deploy that ships the counter builds it here; a daily cron keeps it).
    await ctx.scheduler.runAfter(60_000, internal.countryKeyCounts.reconcile, {});
    // And the keys per node for the Servers pages (convex/nodeKeyCounts.ts).
    await ctx.scheduler.runAfter(90_000, internal.nodeKeyCounts.reconcile, {});
    // The fronted route's cached bodies move off the subscription rows into
    // their own table (convex/subscriptionBodies.ts), page by page; once, a
    // no-op afterwards. A rollback's pause is lifted first (going forward
    // again after `subscriptionBodies:clearForRollback`).
    await ctx.runMutation(internal.subscriptionBodies.resume, {});
    // Likewise a rollback's pause on the withheld-entries notes
    // (`edgeHostHides:clearWithheldForRollback`).
    await ctx.runMutation(internal.edgeHostHides.resumeWithheldNotes, {});
    await ctx.scheduler.runAfter(0, internal.subscriptionBodies.migrateLegacy, {});
    await ctx.runMutation(internal.ownExits.refresh, {});
    const instances = await ctx.runMutation(internal.seed.seedBackendServersFromEnv, {});
    // Backend servers keep their key count and health stamps in side tables
    // (lib/serverLoad.ts); copies rows written before that (a no-op afterwards).
    await ctx.runMutation(internal.seed.migrateServerLoad, {});
    const clients = await ctx.runMutation(internal.seed.seedClients, {});
    const modes = await ctx.runMutation(internal.seed.seedConnectionModes, {});
    await ctx.runMutation(internal.seed.seedPeerGroups, {});
    // Option defaults an account still keeps under its settings (provider options).
    await ctx.runMutation(internal.edgeProviderAccounts.migrateOptionDefaults, {});
    // A CDN account's zone moves from its settings onto its location (once;
    // a no-op afterwards). docs/edges.md § "Deploy notes".
    await ctx.runMutation(internal.edgeL7Locations.migrate, {});
    // The retired DNS-fronting switch becomes each DNS account's own choice
    // (once; a no-op afterwards).
    await ctx.runMutation(internal.edgeProviderAccounts.migrateDnsFronting, {});
    // Locations still named after a bare region id get their provider's name.
    await ctx.scheduler.runAfter(0, internal.edgeProviderOps.relabelLocations, {});
    // Listener names carry their per-country marks, and a listener with a judged
    // name is on the growth-stable pick (rows written before that was kept; a
    // no-op afterwards). docs/edges.md § "Names for the member's country".
    await ctx.runMutation(internal.relayListeners.reconcileCountryMarks, {});
    // Operator "Works in XX" marks become that country's preferred names, once
    // (an appState flag): a later deploy never undoes a reorder or a removal.
    await ctx.runMutation(internal.sniPreferences.seedFromMarks, {});
    // Suspicion records from the first deploy on (convex/edgeTrust.ts); an address
    // published before it never strikes anyone. A no-op once stored.
    await ctx.runMutation(internal.edgeTrust.ensureSince, {});
    // A build with the app notice deployed again after `appNotices:clearForRollback`
    // writes its records again (a no-op unless they were turned off).
    await ctx.runMutation(internal.appNotices.resumeRecords, {});
    // The same for the record of which apps fetched a key (`appsSeen:clearForRollback`).
    await ctx.runMutation(internal.appsSeen.resumeRecords, {});
    // Paid Telegram Stars orders from before their value was recorded get it
    // at the current Stars rate (a no-op once none is left, or while no rate is set).
    await ctx.runAction(internal.billing.backfillStarsOrderValues, {});
    return {
      freeTierId,
      memberTierId,
      settingsInserted: settings.inserted,
      backendInstancesInserted: instances.inserted,
      clientsInserted: clients.inserted,
      modeFamiliesInserted: modes.familiesInserted,
      modesInserted: modes.modesInserted,
      freedomEdgesOnly: freedom.on,
    };
  },
});

/**
 * DEV ONLY: the starting state for walking the edges setup flow locally with
 * the fake edge provider (lib/edges/providers/fake.ts): one backend row the mock
 * backend answers for, and one TESTED-but-unqualified account per layer (the
 * fake shadows `upcloud` for L4 and `cloudflare` for L7), so the flow exercised
 * is the bootstrap from zero qualified accounts. Refuses outside the double gate
 * (`ENVIRONMENT=development` + `DEV_FAKE_EDGE_PROVIDER=true`). Idempotent.
 */
export const seedDevEdges = internalMutation({
  args: {},
  handler: async (ctx) => {
    if (!fakeEdgeProviderEnabled() || !mockBackendEnabled()) {
      throw new Error(
        'seedDevEdges needs ENVIRONMENT=development, DEV_FAKE_EDGE_PROVIDER=true and DEV_MOCK_BACKEND=true',
      );
    }
    const now = Date.now();
    let panel = await ctx.db
      .query('backendServers')
      .withIndex('by_slug', (q) => q.eq('slug', 'dev-panel'))
      .unique();
    if (!panel) {
      const id = await ctx.db.insert('backendServers', {
        backend: 'remnawave',
        name: 'Dev backend (mock)',
        slug: 'dev-panel',
        config: { type: 'remnawave', baseUrl: 'https://panel.example', apiToken: 'dev' },
        isActive: true,
        priority: 0,
        keyCount: 0,
        updatedAt: now,
      });
      panel = (await ctx.db.get(id))!;
    }
    const accounts: Array<{
      provider: 'upcloud' | 'cloudflare';
      name: string;
      credentials: Record<string, unknown>;
      settings: Record<string, unknown>;
      placement: Record<string, unknown>;
      label: string;
    }> = [
      {
        provider: 'upcloud',
        name: 'FAKE (dev) L4',
        credentials: { type: 'upcloud', token: 'fake' },
        settings: { type: 'upcloud' },
        placement: { type: 'upcloud', zone: FAKE_ZONES[0].id },
        label: FAKE_ZONES[0].label,
      },
      {
        provider: 'cloudflare',
        name: 'FAKE (dev) L7',
        credentials: { type: 'cloudflare', apiToken: 'fake' },
        settings: { type: 'cloudflare' },
        placement: { type: 'cloudflare', zoneId: FAKE_ZONE_ID, zoneName: 'edge.example' },
        label: 'edge.example',
      },
    ];
    let created = 0;
    for (const a of accounts) {
      const existing = await ctx.db
        .query('edgeProviderAccounts')
        .withIndex('by_name', (q) => q.eq('name', a.name))
        .unique();
      if (existing) continue;
      const id = await ctx.db.insert('edgeProviderAccounts', {
        provider: a.provider,
        name: a.name,
        credentials: a.credentials as never,
        settings: a.settings as never,
        enabled: true,
        // The fake L7 account stands in for a Cloudflare one, a DNS provider:
        // set to DNS and fronting, so it fronts the dev nodes.
        ...(a.provider === 'cloudflare' ? { frontsTraffic: true } : {}),
        priority: 10,
        dailyAllocationBudget: 20,
        allocationsToday: 0,
        maxLiveEdges: 4,
        // "Tested": the fake always passes; the wizard's bootstrap starts here.
        lastTestOkAt: now,
        updatedAt: now,
      });
      await upsertLocation(
        ctx,
        (await ctx.db.get(id))!,
        a.placement,
        {
          label: a.label,
          // The fake zone's check, as a real zone check would have observed it.
          ...(a.provider === 'cloudflare'
            ? { observed: { zoneSslMode: 'full', websockets: 'on', zoneStatus: 'active' } }
            : {}),
        },
        { quiet: true },
      );
      created++;
    }
    return { panelSlug: panel.slug, accountsCreated: created };
  },
});
