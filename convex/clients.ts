/**
 * Recommended VPN client apps — the DB half of the member "set up your app"
 * catalog, fully CMS-managed. Mirrors convex/mirrorProviders.ts (a variable-length
 * pool with per-row CRUD), but SIMPLER: the catalog carries NO secrets, so nothing
 * is masked and — like the mirror domain — these writes are not audited (they are
 * low-risk, public config). Compiled defaults + the empty→defaults fallback live in
 * convex/lib/clientCatalog.ts; publicConfig.get ships the public projection.
 *
 * Every function is INTERNAL; the admin CMS reaches them via the admin-gated HTTP
 * layer. The per-app import URL scheme is NOT stored here — `schemeId` references a
 * tested code builder in src/client/lib/appLinks.ts (null = manual / QR import only).
 */
import { internalMutation, internalQuery } from './_generated/server';
import type { Doc } from './_generated/dataModel';
import { ConvexError, v } from 'convex/values';
import { sanitizeHttpsUrl } from './lib/verificationConfig';
import { writeAuditLog } from './lib/audit';
import { backendIdValidator } from './lib/backendIds';
import { mirrorFormatValidator } from './lib/mirrorFormats';
import { installUrlsValidator } from './lib/installUrls';
import { INSTALL_PLATFORMS, type InstallUrls } from '../src/shared/installUrls';
import { cleanCountryCodes } from '../src/shared/appStores';
import { autoRefreshValidator } from './lib/autoRefresh';
import {
  CLIENT_GUIDANCE_SETTING_KEY,
  clientGuidanceValidator,
  resolveClientGuidance,
} from './lib/clientGuidance';
import { upsertSettingRow } from './appSettings';
import {
  CLIENT_GUIDANCE_DEFAULTS,
  CLIENT_GUIDANCE_FIELDS,
  sanitizeClientGuidance,
} from '../src/shared/clientRecommendation';

const backendId = backendIdValidator;
const PLATFORM_KEYS = ['android', 'ios', 'windows', 'desktop'];
// Ease-of-use rating; null clears it (treated as 'moderate' downstream).
const easeOfUse = v.union(v.literal('easy'), v.literal('moderate'), v.literal('advanced'));

// Member-facing blurb: trim + length-cap (same spirit as sanitizeBannerText);
// empty/null clears it (the SPA then falls back to its built-in translated copy
// for known default apps).
const MAX_DESCRIPTION = 280;
function normalizeDescription(raw: string | null | undefined): string | undefined {
  return raw?.trim().slice(0, MAX_DESCRIPTION) || undefined;
}

/**
 * Member-facing catalog URLs render as raw `<a href>` on /account + /get-account:
 * an `admin:settings:write` token (or CMS typo) must not persist an `http://`
 * link (a malware/phishing channel for exactly this audience) or a
 * `javascript:`/`data:` scheme (one CSP relaxation away from stored XSS).
 * https-only — the same sanitizer as the site.* footer/social URLs.
 */
function requireHttpsUrl(raw: string, field: string): string {
  const url = sanitizeHttpsUrl(raw);
  if (!url) {
    throw new ConvexError({
      code: 'validation',
      message: `${field} must be a valid https:// URL`,
    });
  }
  return url;
}

/** Optional URL field: null/empty clears; a non-empty value must be https. */
function optionalHttpsUrl(raw: string | null | undefined, field: string): string | undefined {
  const trimmed = raw?.trim();
  if (!trimmed) return undefined;
  return requireHttpsUrl(trimmed, field);
}

/** Per-platform install links: https-only like the rest, blanks dropped, none = no map. */
function cleanInstallUrls(raw: InstallUrls | null | undefined): InstallUrls | undefined {
  const out: InstallUrls = {};
  for (const p of INSTALL_PLATFORMS) {
    const url = optionalHttpsUrl(raw?.[p], `The ${p} install URL`);
    if (url) out[p] = url;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function mapClient(r: Doc<'clients'>) {
  return {
    id: r._id as string,
    name: r.name,
    platforms: r.platforms,
    backends: r.backends,
    homepageUrl: r.homepageUrl,
    installUrls: r.installUrls ?? null,
    appStoreMissing: r.appStoreMissing ?? null,
    schemeId: r.schemeId ?? null,
    hwid: r.hwid,
    openSource: r.openSource ?? false,
    license: r.license ?? null,
    sourceUrl: r.sourceUrl ?? null,
    easeOfUse: r.easeOfUse ?? null,
    ipv6: r.ipv6 ?? null,
    xhttp: r.xhttp ?? null,
    hysteria2: r.hysteria2 ?? null,
    autoRefresh: r.autoRefresh ?? null,
    refreshViaHeader: r.refreshViaHeader ?? null,
    format: r.format ?? null,
    description: r.description ?? null,
    enabled: r.enabled,
    priority: r.priority,
    createdAt: new Date(r._creationTime).toISOString(),
    updatedAt: new Date(r.updatedAt).toISOString(),
  };
}

/** Countries whose App Store lacks the app; null = unset (the default app's own list). */
function cleanAppStoreMissing(raw: string[] | null | undefined): string[] | undefined {
  if (!raw) return undefined;
  const codes = cleanCountryCodes(raw);
  if (!codes) {
    throw new ConvexError({
      code: 'validation',
      message: 'App Store countries must be two-letter country codes',
    });
  }
  return codes;
}

/** Keep only known platform keys, lower-cased + deduped. */
function normalizePlatforms(raw: string[] | undefined): string[] {
  if (!raw) return [];
  const seen = new Set<string>();
  for (const p of raw) {
    const k = p.trim().toLowerCase();
    if (PLATFORM_KEYS.includes(k)) seen.add(k);
  }
  return [...seen];
}

export const listForAdmin = internalQuery({
  args: {},
  handler: async (ctx) => {
    const rows = await ctx.db.query('clients').collect();
    return { clients: rows.sort((a, b) => a.priority - b.priority).map(mapClient) };
  },
});

export const create = internalMutation({
  args: {
    name: v.string(),
    platforms: v.array(v.string()),
    backends: v.array(backendId),
    homepageUrl: v.string(),
    installUrls: v.optional(v.union(installUrlsValidator, v.null())),
    // Countries whose App Store lacks the app; null = the default app's own list.
    appStoreMissing: v.optional(v.union(v.array(v.string()), v.null())),
    // Accept null (the editor sends `x || null` for empty optional text fields).
    schemeId: v.optional(v.union(v.string(), v.null())),
    hwid: v.optional(v.boolean()),
    openSource: v.optional(v.boolean()),
    license: v.optional(v.union(v.string(), v.null())),
    sourceUrl: v.optional(v.union(v.string(), v.null())),
    easeOfUse: v.optional(v.union(easeOfUse, v.null())),
    // Tri-state: true / false / null = untested (clears the flag).
    ipv6: v.optional(v.union(v.boolean(), v.null())),
    xhttp: v.optional(v.union(v.boolean(), v.null())),
    hysteria2: v.optional(v.union(v.boolean(), v.null())),
    // How it refreshes a subscription: on / off / never; null = not verified.
    autoRefresh: v.optional(v.union(autoRefreshValidator, v.null())),
    // true = refreshes only through FCP's header (off on a mirror); null clears.
    refreshViaHeader: v.optional(v.union(v.boolean(), v.null())),
    // The subscription format the app reads (its mirror object); null = from its name.
    format: v.optional(v.union(mirrorFormatValidator, v.null())),
    description: v.optional(v.union(v.string(), v.null())),
    enabled: v.optional(v.boolean()),
    priority: v.optional(v.number()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    const name = a.name.trim();
    if (!name) throw new ConvexError({ code: 'validation', message: 'A client name is required' });
    const clash = await ctx.db
      .query('clients')
      .withIndex('by_name', (q) => q.eq('name', name))
      .unique();
    if (clash) {
      throw new ConvexError({
        code: 'validation',
        message: `A client named "${name}" already exists`,
      });
    }
    if (!a.homepageUrl.trim()) {
      throw new ConvexError({
        code: 'validation',
        message: 'A homepage / install URL is required',
      });
    }
    const id = await ctx.db.insert('clients', {
      name,
      platforms: normalizePlatforms(a.platforms),
      backends: a.backends,
      homepageUrl: requireHttpsUrl(a.homepageUrl, 'The homepage / install URL'),
      installUrls: cleanInstallUrls(a.installUrls),
      appStoreMissing: cleanAppStoreMissing(a.appStoreMissing),
      schemeId: a.schemeId?.trim() || undefined,
      hwid: a.hwid ?? false,
      openSource: a.openSource ?? false,
      license: a.license?.trim() || undefined,
      sourceUrl: optionalHttpsUrl(a.sourceUrl, 'The source URL'),
      easeOfUse: a.easeOfUse ?? undefined,
      ipv6: a.ipv6 ?? undefined,
      xhttp: a.xhttp ?? undefined,
      hysteria2: a.hysteria2 ?? undefined,
      autoRefresh: a.autoRefresh ?? undefined,
      refreshViaHeader: a.refreshViaHeader ?? undefined,
      format: a.format ?? undefined,
      description: normalizeDescription(a.description),
      enabled: a.enabled ?? true,
      priority: a.priority ?? 0,
      updatedAt: Date.now(),
    });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.client.create',
      targetType: 'client',
      targetId: id,
      payload: { name },
    });
    return mapClient((await ctx.db.get(id))!);
  },
});

export const update = internalMutation({
  args: {
    id: v.id('clients'),
    name: v.optional(v.string()),
    platforms: v.optional(v.array(v.string())),
    backends: v.optional(v.array(backendId)),
    homepageUrl: v.optional(v.string()),
    // Replaces the whole map; null clears it.
    installUrls: v.optional(v.union(installUrlsValidator, v.null())),
    // Countries whose App Store lacks the app; null = the default app's own list.
    appStoreMissing: v.optional(v.union(v.array(v.string()), v.null())),
    // null clears the scheme (client becomes manual / QR only).
    schemeId: v.optional(v.union(v.string(), v.null())),
    hwid: v.optional(v.boolean()),
    openSource: v.optional(v.boolean()),
    license: v.optional(v.union(v.string(), v.null())),
    sourceUrl: v.optional(v.union(v.string(), v.null())),
    easeOfUse: v.optional(v.union(easeOfUse, v.null())),
    // Tri-state: true / false / null = untested (clears the flag).
    ipv6: v.optional(v.union(v.boolean(), v.null())),
    xhttp: v.optional(v.union(v.boolean(), v.null())),
    hysteria2: v.optional(v.union(v.boolean(), v.null())),
    // How it refreshes a subscription: on / off / never; null = not verified.
    autoRefresh: v.optional(v.union(autoRefreshValidator, v.null())),
    // true = refreshes only through FCP's header (off on a mirror); null clears.
    refreshViaHeader: v.optional(v.union(v.boolean(), v.null())),
    // The subscription format the app reads (its mirror object); null = from its name.
    format: v.optional(v.union(mirrorFormatValidator, v.null())),
    description: v.optional(v.union(v.string(), v.null())),
    enabled: v.optional(v.boolean()),
    priority: v.optional(v.number()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { id, actorAdminId, ...patch }) => {
    const existing = await ctx.db.get(id);
    if (!existing) throw new ConvexError({ code: 'not_found', message: 'Client not found' });
    const fields: Partial<Doc<'clients'>> = { updatedAt: Date.now() };
    if (patch.name !== undefined) {
      const name = patch.name.trim();
      if (!name)
        throw new ConvexError({ code: 'validation', message: 'A client name is required' });
      if (name !== existing.name) {
        const clash = await ctx.db
          .query('clients')
          .withIndex('by_name', (q) => q.eq('name', name))
          .unique();
        if (clash) {
          throw new ConvexError({
            code: 'validation',
            message: `A client named "${name}" already exists`,
          });
        }
      }
      fields.name = name;
    }
    if (patch.platforms !== undefined) fields.platforms = normalizePlatforms(patch.platforms);
    if (patch.backends !== undefined) fields.backends = patch.backends;
    if (patch.homepageUrl !== undefined && patch.homepageUrl.trim() !== '') {
      fields.homepageUrl = requireHttpsUrl(patch.homepageUrl, 'The homepage / install URL');
    }
    if (patch.installUrls !== undefined) fields.installUrls = cleanInstallUrls(patch.installUrls);
    if (patch.appStoreMissing !== undefined)
      fields.appStoreMissing = cleanAppStoreMissing(patch.appStoreMissing);
    if (patch.schemeId !== undefined) fields.schemeId = patch.schemeId?.trim() || undefined;
    if (patch.hwid !== undefined) fields.hwid = patch.hwid;
    if (patch.openSource !== undefined) fields.openSource = patch.openSource;
    if (patch.license !== undefined) fields.license = patch.license?.trim() || undefined;
    if (patch.sourceUrl !== undefined)
      fields.sourceUrl = optionalHttpsUrl(patch.sourceUrl, 'The source URL');
    if (patch.easeOfUse !== undefined) fields.easeOfUse = patch.easeOfUse ?? undefined;
    if (patch.ipv6 !== undefined) fields.ipv6 = patch.ipv6 ?? undefined;
    if (patch.xhttp !== undefined) fields.xhttp = patch.xhttp ?? undefined;
    if (patch.hysteria2 !== undefined) fields.hysteria2 = patch.hysteria2 ?? undefined;
    if (patch.autoRefresh !== undefined) fields.autoRefresh = patch.autoRefresh ?? undefined;
    if (patch.refreshViaHeader !== undefined)
      fields.refreshViaHeader = patch.refreshViaHeader ?? undefined;
    if (patch.format !== undefined) fields.format = patch.format ?? undefined;
    if (patch.description !== undefined)
      fields.description = normalizeDescription(patch.description);
    if (patch.enabled !== undefined) fields.enabled = patch.enabled;
    if (patch.priority !== undefined) fields.priority = patch.priority;
    await ctx.db.patch(id, fields);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.client.update',
      targetType: 'client',
      targetId: id,
      payload: { name: (fields.name as string | undefined) ?? existing.name },
    });
    return mapClient((await ctx.db.get(id))!);
  },
});

export const remove = internalMutation({
  args: { id: v.id('clients'), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { id, actorAdminId }) => {
    const row = await ctx.db.get(id);
    await ctx.db.delete(id);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.client.delete',
      targetType: 'client',
      targetId: id,
      payload: { name: row?.name ?? null },
    });
    return { ok: true as const };
  },
});

/**
 * Idempotent client upsert addressed by name (IaC / seeding). MISSING → create
 * (homepage URL required); EXISTING → patch provided fields. Mirrors
 * upsertBackendServerBySlug / mirrorProviders.upsertByName.
 */
export const upsertByName = internalMutation({
  args: {
    name: v.string(),
    platforms: v.optional(v.array(v.string())),
    backends: v.optional(v.array(backendId)),
    homepageUrl: v.optional(v.string()),
    // Replaces the whole map; null clears it.
    installUrls: v.optional(v.union(installUrlsValidator, v.null())),
    // Countries whose App Store lacks the app; null = the default app's own list.
    appStoreMissing: v.optional(v.union(v.array(v.string()), v.null())),
    schemeId: v.optional(v.union(v.string(), v.null())),
    hwid: v.optional(v.boolean()),
    openSource: v.optional(v.boolean()),
    license: v.optional(v.union(v.string(), v.null())),
    sourceUrl: v.optional(v.union(v.string(), v.null())),
    easeOfUse: v.optional(v.union(easeOfUse, v.null())),
    // Tri-state: true / false / null = untested (clears the flag).
    ipv6: v.optional(v.union(v.boolean(), v.null())),
    xhttp: v.optional(v.union(v.boolean(), v.null())),
    hysteria2: v.optional(v.union(v.boolean(), v.null())),
    // How it refreshes a subscription: on / off / never; null = not verified.
    autoRefresh: v.optional(v.union(autoRefreshValidator, v.null())),
    // true = refreshes only through FCP's header (off on a mirror); null clears.
    refreshViaHeader: v.optional(v.union(v.boolean(), v.null())),
    // The subscription format the app reads (its mirror object); null = from its name.
    format: v.optional(v.union(mirrorFormatValidator, v.null())),
    description: v.optional(v.union(v.string(), v.null())),
    enabled: v.optional(v.boolean()),
    priority: v.optional(v.number()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    const name = a.name.trim();
    if (!name) throw new ConvexError({ code: 'validation', message: 'A client name is required' });
    const existing = await ctx.db
      .query('clients')
      .withIndex('by_name', (q) => q.eq('name', name))
      .unique();
    if (!existing) {
      if (!a.homepageUrl || !a.homepageUrl.trim()) {
        throw new ConvexError({
          code: 'validation',
          message: 'A new client needs a homepage / install URL',
        });
      }
      const id = await ctx.db.insert('clients', {
        name,
        platforms: normalizePlatforms(a.platforms),
        backends: a.backends ?? ['remnawave'],
        homepageUrl: requireHttpsUrl(a.homepageUrl, 'The homepage / install URL'),
        installUrls: cleanInstallUrls(a.installUrls),
        appStoreMissing: cleanAppStoreMissing(a.appStoreMissing),
        schemeId: a.schemeId?.trim() || undefined,
        hwid: a.hwid ?? false,
        openSource: a.openSource ?? false,
        license: a.license?.trim() || undefined,
        sourceUrl: optionalHttpsUrl(a.sourceUrl, 'The source URL'),
        easeOfUse: a.easeOfUse ?? undefined,
        ipv6: a.ipv6 ?? undefined,
        xhttp: a.xhttp ?? undefined,
        hysteria2: a.hysteria2 ?? undefined,
        autoRefresh: a.autoRefresh ?? undefined,
        refreshViaHeader: a.refreshViaHeader ?? undefined,
        format: a.format ?? undefined,
        description: normalizeDescription(a.description),
        enabled: a.enabled ?? true,
        priority: a.priority ?? 0,
        updatedAt: Date.now(),
      });
      await writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: a.actorAdminId ?? undefined,
        action: 'admin.client.upsert',
        targetType: 'client',
        targetId: id,
        payload: { name, created: true },
      });
      return { ...mapClient((await ctx.db.get(id))!), created: true };
    }
    const fields: Partial<Doc<'clients'>> = { updatedAt: Date.now() };
    if (a.platforms !== undefined) fields.platforms = normalizePlatforms(a.platforms);
    if (a.backends !== undefined) fields.backends = a.backends;
    if (a.homepageUrl !== undefined && a.homepageUrl.trim() !== '')
      fields.homepageUrl = requireHttpsUrl(a.homepageUrl, 'The homepage / install URL');
    if (a.installUrls !== undefined) fields.installUrls = cleanInstallUrls(a.installUrls);
    if (a.appStoreMissing !== undefined)
      fields.appStoreMissing = cleanAppStoreMissing(a.appStoreMissing);
    if (a.schemeId !== undefined) fields.schemeId = a.schemeId?.trim() || undefined;
    if (a.hwid !== undefined) fields.hwid = a.hwid;
    if (a.openSource !== undefined) fields.openSource = a.openSource;
    if (a.license !== undefined) fields.license = a.license?.trim() || undefined;
    if (a.sourceUrl !== undefined)
      fields.sourceUrl = optionalHttpsUrl(a.sourceUrl, 'The source URL');
    if (a.easeOfUse !== undefined) fields.easeOfUse = a.easeOfUse ?? undefined;
    if (a.ipv6 !== undefined) fields.ipv6 = a.ipv6 ?? undefined;
    if (a.xhttp !== undefined) fields.xhttp = a.xhttp ?? undefined;
    if (a.hysteria2 !== undefined) fields.hysteria2 = a.hysteria2 ?? undefined;
    if (a.autoRefresh !== undefined) fields.autoRefresh = a.autoRefresh ?? undefined;
    if (a.refreshViaHeader !== undefined) fields.refreshViaHeader = a.refreshViaHeader ?? undefined;
    if (a.format !== undefined) fields.format = a.format ?? undefined;
    if (a.description !== undefined) fields.description = normalizeDescription(a.description);
    if (a.enabled !== undefined) fields.enabled = a.enabled;
    if (a.priority !== undefined) fields.priority = a.priority;
    await ctx.db.patch(existing._id, fields);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.client.upsert',
      targetType: 'client',
      targetId: existing._id,
      payload: { name, created: false },
    });
    return { ...mapClient((await ctx.db.get(existing._id))!), created: false };
  },
});

/**
 * The "Not recommended" group's copy (Admin → Client apps): the operator's
 * overrides plus the compiled English defaults the page shows beside them.
 */
export const getGuidance = internalQuery({
  args: {},
  handler: async (ctx) => ({
    guidance: await resolveClientGuidance(ctx.db),
    defaults: CLIENT_GUIDANCE_DEFAULTS,
  }),
});

/**
 * Replace the overrides with `guidance`: a missing or blank field goes back to
 * the member's translated default. Audited by field NAME (the values are
 * public copy, but the trail only needs what changed).
 */
export const setGuidance = internalMutation({
  args: { guidance: clientGuidanceValidator, actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { guidance, actorAdminId }) => {
    const before = await resolveClientGuidance(ctx.db);
    const clean = sanitizeClientGuidance(guidance);
    await upsertSettingRow(ctx, CLIENT_GUIDANCE_SETTING_KEY, JSON.stringify(clean), actorAdminId);
    const changed = CLIENT_GUIDANCE_FIELDS.filter((f) => before[f] !== clean[f]);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.client.guidance.change',
      targetType: 'client',
      payload: { changed, customized: Object.keys(clean) },
    });
    return { guidance: clean, defaults: CLIENT_GUIDANCE_DEFAULTS };
  },
});
