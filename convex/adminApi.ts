/**
 * Admin resource API (the `/api/v1/admin/*` surface): the Convex half of the
 * passkey-gated admin CMS. The HTTP routes in convex/http.ts authenticate the
 * admin (cookie OR an `admin:*`-scoped fsv1_ token) via `resolveAdmin`, then
 * call these functions. Row → contract mapping (Convex string `_id`, ISO
 * timestamps from `_creationTime`/`updatedAt`) lives here so the HTTP layer
 * stays thin and the shapes match src/shared/contracts/{admin,tokens}.ts.
 *
 * Security:
 *  - Backend instance rows carry a secret `config` (a Remnawave apiToken, an
 *    Outline Manager apiUrl whose path embeds a credential). It is NEVER
 *    returned; admin responses mask it (apiUrlMasked / apiTokenSet). The full
 *    secret is stored on create/edit and read back only by the backend actions.
 *  - Uniqueness (tier slug, backend-server slug) is enforced inside the mutation
 *    via a by-field index read-check (serializable OCC makes it race-free).
 *
 * Some actions reference same-file `internal.adminApi.*`; those handlers carry
 * an explicit return-type annotation to break Convex's self-reference inference
 * cycle (this repo has hit it before).
 */
import { internalAction, internalMutation, internalQuery } from './_generated/server';
import type { DatabaseReader, MutationCtx } from './_generated/server';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { blockSimulatorAllowedIn } from './lib/edges/simulation';
import { mirrorSyncSummary } from './mirrorCopies';
import { postureKnob } from './lib/hpkePosture';
import { readAdminSealing, readUnboundLogins } from './sessionPosture';
import { resolveRange } from './lib/timeRange';
import { ConvexError, v } from 'convex/values';
import { writeAuditLog } from './lib/audit';
import { openDonationsOf } from './lib/configDonations/open';
import {
  resolveTierFeatures,
  validateTierFeatures,
  type TierFeature,
} from '../src/shared/contracts/tierFeatures';
import { backendIdValidator, type BackendId } from './lib/backendIds';
import { applyCountsDelta, readSessionCounts, readUserCounts } from './lib/statusCounters';
import {
  deleteServerLoad,
  healthOf,
  keyCountsOf,
  readHealth,
  readKeyCount,
  type ServerHealth,
} from './lib/serverLoad';
// One shared by-key upsert (Review P3): the local upsertSetting + setBillingConfig's
// inline copy both delegate here (also appSettings.set/setMany use it).
import { upsertSettingRow as upsertSetting } from './appSettings';
import { applyMembership } from './lifecycle';
import { THEME_PRESET_IDS, sanitizeHue } from './lib/themeConfig';
import { CAPABILITIES } from './lib/backends/capabilities';
import { MAX_SPEED_LIMIT_MBPS } from './lib/backends/types';
import { tierCanSwitchLocation } from './lib/locationAccess';
import { resolveCatalogWithAvailability, resolverFor } from './lib/placement';
import { resolveBoundModeIds, servedNodeCounts } from './lib/remnawavePlacement';
import { sanitizeHttpsUrl, sanitizeOnion } from './lib/verificationConfig';
import { sanitizeBannerText, sanitizeEmail, sanitizeHeroTitles } from './lib/siteConfig';
import {
  sanitizeGeoMode,
  sanitizeIpHeaderName,
  sanitizeUmamiUrl,
  sanitizeWebsiteId,
} from './lib/analyticsConfig';
import { normalizeSupportId } from './lib/supportId';
import { checkInfraUrl } from './lib/urlSafety';
import { CRON_META, cronStaleAfterMs } from './cronHeartbeat';
import { fleetNodeCounts } from './lib/fleetStats';
import { remnawaveApiUrl } from './lib/backends/remnawave';
import { PROVIDERS, type BackendConfig, type RemnawaveServerConfig } from './lib/backends/registry';
import { removalBlocker } from './serverAdmin';
import {
  BILLING_SESSION_ONLY_KEYS,
  billingConfigWrites,
  billingSecretWrites,
  processorSecretStatus,
  resolveBillingConfig,
  resolveProcessorSecrets,
} from './lib/billingConfig';
import { nodePositionMoved } from './edgeLatency';
import { AUTOMATION_ADMIN_USERNAME } from './lib/adminUsernames';

// Admin resource functions are INTERNAL: the only caller is the admin-gated
// HTTP layer (convex/http.ts) via ctx.runQuery/runMutation. Keeping them off
// `api.*` means they can't be reached on the public Convex query/mutation
// channel without first passing the `resolveAdmin` gate.

// --- shared validators (mirror the contract enums) --------------------------

const backendId = backendIdValidator;
const trafficStrategy = v.union(
  v.literal('NO_RESET'),
  v.literal('DAY'),
  v.literal('WEEK'),
  v.literal('MONTH'),
);

/** Fields shared by tier create + update (the contract's TierUpsert). */
const tierUpsertFields = {
  slug: v.string(),
  name: v.string(),
  description: v.union(v.string(), v.null()),
  backend: backendId,
  monthlyTrafficGb: v.number(),
  // Mbps, 0 = unlimited. Optional so an older client's create still works (0).
  speedLimitMbps: v.optional(v.number()),
  deviceLimit: v.number(),
  hwidLimit: v.number(),
  hwidEnabled: v.boolean(),
  trafficStrategy,
  // Cross-backend peer group (symmetric, N-ary); free tiers leave it unset.
  peerGroup: v.optional(v.union(v.string(), v.null())),
  // DEPRECATED pairwise link (read-fallback in tiers.getPeerTier; superseded
  // by peerGroup). Optional at create; the SPA no longer sends it.
  peerTierId: v.optional(v.union(v.id('tiers'), v.null())),
  isDefaultFree: v.boolean(),
  isActive: v.boolean(),
  priority: v.number(),
  expirationDaysAfterMembershipLapse: v.number(),
  // May members move their key between locations (lib/locationAccess.ts).
  // Absent = the default (paid yes, default-free no).
  canSwitchLocation: v.optional(v.boolean()),
  // Plan-card feature lines (validated by normalizeTierFeatures); absent or
  // null = the built-in defaults.
  features: v.optional(v.union(v.array(v.any()), v.null())),
};

/**
 * Validate the `features` field of a tier write in place: a list is cleaned
 * (lib in src/shared/contracts/tierFeatures.ts); null stays null (the patch
 * mapper turns it into "absent" = defaults); absent stays absent.
 */
function normalizeTierFeatures(patch: { features?: unknown }): void {
  if (patch.features === undefined || patch.features === null) return;
  const checked = validateTierFeatures(patch.features);
  if (!checked.ok) throw new ConvexError({ code: 'validation', message: checked.message });
  patch.features = checked.features;
}

/**
 * Runtime bounds the Convex validators can't express (v.number() accepts any
 * double; the zod contract requires int/nonnegative + length caps). Enforced on
 * BOTH create and update so a bad fsv1_-token payload can't persist a value the
 * CMS couldn't have sent.
 */
function checkTierBounds(patch: Record<string, unknown>): void {
  if (
    ('slug' in patch &&
      (typeof patch.slug !== 'string' || patch.slug.length < 1 || patch.slug.length > 64)) ||
    ('name' in patch &&
      (typeof patch.name !== 'string' || patch.name.length < 1 || patch.name.length > 128))
  ) {
    throw new ConvexError({ code: 'validation', message: 'slug must be 1-64 chars, name 1-128' });
  }
  for (const key of [
    'monthlyTrafficGb',
    'deviceLimit',
    'hwidLimit',
    'expirationDaysAfterMembershipLapse',
  ] as const) {
    if (key in patch) {
      const val = patch[key];
      if (typeof val !== 'number' || !Number.isInteger(val) || val < 0) {
        throw new ConvexError({ code: 'validation', message: `${key} must be an integer ≥ 0` });
      }
    }
  }
  if ('speedLimitMbps' in patch && patch.speedLimitMbps !== undefined) {
    const val = patch.speedLimitMbps;
    if (
      typeof val !== 'number' ||
      !Number.isInteger(val) ||
      val < 0 ||
      val > MAX_SPEED_LIMIT_MBPS
    ) {
      throw new ConvexError({
        code: 'validation',
        message: `speedLimitMbps must be an integer from 0 to ${MAX_SPEED_LIMIT_MBPS}`,
      });
    }
  }
  if ('priority' in patch) {
    const val = patch.priority;
    if (typeof val !== 'number' || !Number.isInteger(val)) {
      throw new ConvexError({ code: 'validation', message: 'priority must be an integer' });
    }
  }
}

// --- mappers (Doc -> contract shape) ----------------------------------------

function iso(ms: number): string {
  return new Date(ms).toISOString();
}

function mapTier(t: Doc<'tiers'>) {
  return {
    id: t._id as string,
    slug: t.slug,
    name: t.name,
    description: t.description ?? null,
    backend: t.backend,
    monthlyTrafficGb: t.monthlyTrafficGb,
    speedLimitMbps: t.speedLimitMbps ?? 0,
    deviceLimit: t.deviceLimit,
    hwidLimit: t.hwidLimit,
    hwidEnabled: t.hwidEnabled,
    trafficStrategy: t.trafficStrategy,
    peerGroup: t.peerGroup ?? null,
    peerTierId: (t.peerTierId as string | undefined) ?? null,
    isDefaultFree: t.isDefaultFree,
    isActive: t.isActive,
    priority: t.priority,
    expirationDaysAfterMembershipLapse: t.expirationDaysAfterMembershipLapse,
    canSwitchLocation: tierCanSwitchLocation(t),
    features: resolveTierFeatures(t.features as TierFeature[] | undefined, t.isDefaultFree),
    featuresDefault: t.features === undefined,
    createdAt: iso(t._creationTime),
    updatedAt: iso(t.updatedAt),
  };
}

/**
 * A token on the wire. `minterActive`: whether the admin who minted it is still
 * active (a wide token stops with them, apiTokens.byTokenHash), so the Tokens
 * page can say why a token stopped (src/shared/tokenLifetime.ts).
 */
function mapToken(t: Doc<'apiTokens'>, minterActive: boolean) {
  return {
    id: t._id as string,
    name: t.name,
    tokenPrefix: t.tokenPrefix,
    scopes: t.scopes,
    subjectType: t.subjectType,
    subjectUserId: (t.subjectUserId as string | undefined) ?? null,
    edgeRegistration: t.edgeRegistration
      ? {
          backendServerIds: t.edgeRegistration.backendServerIds as string[],
          nodeNames: t.edgeRegistration.nodeNames ?? [],
        }
      : null,
    expiresAt: t.expiresAt != null ? iso(t.expiresAt) : null,
    lastUsedAt: t.lastUsedAt != null ? iso(t.lastUsedAt) : null,
    revokedAt: t.revokedAt != null ? iso(t.revokedAt) : null,
    createdAt: iso(t._creationTime),
    minterActive,
    replaced: t.replacedAt != null,
  };
}

function mapAudit(e: Doc<'auditLog'>) {
  return {
    id: e._id as string,
    actorType: e.actorType,
    actorId: e.actorId ?? null,
    action: e.action,
    targetType: e.targetType ?? null,
    targetId: e.targetId ?? null,
    payload: e.payload ?? null,
    requestId: e.requestId ?? null,
    createdAt: iso(e._creationTime),
  };
}

/**
 * Redact the Outline Manager secret: keep scheme + host(+port), replace the
 * whole path (which embeds the credential) with `/***`. Falls back to a bare
 * sentinel if the stored value isn't a parseable URL.
 */
export function maskApiUrl(apiUrl: string): string {
  try {
    const u = new URL(apiUrl);
    return `${u.protocol}//${u.host}/***`;
  } catch {
    return '***';
  }
}

/** The admin wire shape: the server row plus its key count and health stamps
 *  (side tables, lib/serverLoad.ts). */
async function mapBackendServerAt(db: DatabaseReader, s: Doc<'backendServers'>) {
  const [keyCount, health] = await Promise.all([readKeyCount(db, s), readHealth(db, s)]);
  return mapBackendServer(s, keyCount, health);
}

function mapBackendServer(
  s: Doc<'backendServers'>,
  keyCount: number,
  health: Pick<ServerHealth, 'lastHealthOkAt' | 'lastHealthRttMs'>,
) {
  const config =
    s.config.type === 'remnawave'
      ? {
          type: 'remnawave' as const,
          baseUrl: s.config.baseUrl,
          apiTokenSet: s.config.apiToken.length > 0,
        }
      : {
          type: 'outline' as const,
          apiUrlMasked: maskApiUrl(s.config.apiUrl),
          websocketEnabled: s.config.websocketEnabled,
          websocketDomain: s.config.websocketDomain ?? null,
          prometheusUrl: s.config.prometheusUrl ?? null,
        };
  return {
    id: s._id as string,
    backend: s.backend,
    name: s.name,
    slug: s.slug,
    location: s.location ?? null,
    locationLabel: s.locationLabel ?? null,
    locationLat: s.locationLat ?? null,
    locationLng: s.locationLng ?? null,
    allowedTierIds: (s.allowedTierIds ?? []) as string[],
    isActive: s.isActive,
    priority: s.priority,
    keyCount,
    maxKeys: s.maxKeys ?? null,
    lastHealthOkAt: health.lastHealthOkAt != null ? iso(health.lastHealthOkAt) : null,
    lastHealthRttMs: health.lastHealthRttMs ?? null,
    config,
    createdAt: iso(s._creationTime),
    updatedAt: iso(s.updatedAt),
  };
}

// === tiers ==================================================================

export const tiersList = internalQuery({
  args: {},
  handler: async (ctx) => {
    const rows = await ctx.db.query('tiers').collect();
    return { tiers: rows.sort((a, b) => a.priority - b.priority).map(mapTier) };
  },
});

/**
 * Invariant: at most ONE default-free tier per backend (tiers.getDefaultFree is
 * otherwise priority/creation-order dependent and free sign-ups could land on
 * the wrong tier after an admin misconfig). AUTO-CLEAR rather than reject:
 * with reject semantics, moving the default from tier A to B needs A cleared
 * first — a window where getDefaultFree returns null and every sign-up fails.
 * One serializable mutation keeps the move atomic. Cleared regardless of
 * isActive so a later re-activation can't resurrect ambiguity; each clear is
 * audited.
 */
async function clearOtherDefaultFree(
  ctx: MutationCtx,
  backend: BackendId,
  keepId: Id<'tiers'>,
): Promise<void> {
  const tiers = await ctx.db.query('tiers').collect(); // admin write path; tiny table
  for (const t of tiers) {
    if (t._id !== keepId && t.backend === backend && t.isDefaultFree) {
      await ctx.db.patch(t._id, { isDefaultFree: false, updatedAt: Date.now() });
      await writeAuditLog(ctx, {
        actorType: 'admin',
        action: 'admin.tier.default_free_cleared',
        targetType: 'tier',
        targetId: t._id,
      });
    }
  }
}

export const createTier = internalMutation({
  args: { ...tierUpsertFields, actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, a) => {
    checkTierBounds(a);
    normalizeTierFeatures(a);
    // Slug uniqueness (no UNIQUE constraint in Convex): read-check the index.
    const clash = await ctx.db
      .query('tiers')
      .withIndex('by_slug', (q) => q.eq('slug', a.slug))
      .unique();
    if (clash) throw new Error(`A tier with slug "${a.slug}" already exists`);
    const id = await ctx.db.insert('tiers', {
      slug: a.slug,
      name: a.name,
      description: a.description ?? undefined,
      backend: a.backend,
      monthlyTrafficGb: a.monthlyTrafficGb,
      speedLimitMbps: a.speedLimitMbps ?? 0,
      deviceLimit: a.deviceLimit,
      hwidLimit: a.hwidLimit,
      hwidEnabled: a.hwidEnabled,
      trafficStrategy: a.trafficStrategy,
      peerGroup: a.peerGroup?.trim() || undefined,
      peerTierId: a.peerTierId ?? undefined,
      isDefaultFree: a.isDefaultFree,
      isActive: a.isActive,
      priority: a.priority,
      expirationDaysAfterMembershipLapse: a.expirationDaysAfterMembershipLapse,
      ...(a.canSwitchLocation !== undefined ? { canSwitchLocation: a.canSwitchLocation } : {}),
      ...(a.features ? { features: a.features as TierFeature[] } : {}),
      updatedAt: Date.now(),
    });
    if (a.isDefaultFree) await clearOtherDefaultFree(ctx, a.backend, id);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.tier.create',
      targetType: 'tier',
      targetId: id,
      payload: { slug: a.slug, backend: a.backend },
    });
    const created = await ctx.db.get(id);
    return mapTier(created!);
  },
});

/** Nullable-optional tier fields whose explicit `null` maps to Convex "absent". */
const TIER_NULLABLE_KEYS = new Set(['description', 'peerGroup', 'peerTierId', 'features']);

/**
 * Build a tier patch `fields` object from provided args: skip undefined, map an
 * explicit null on a nullable field to undefined (Convex "absent"), pass the rest
 * through. Shared by updateTier + upsertTierBySlug's update path. (Review P3.)
 * Callers pass only tier fields (upsert strips slug/actorAdminId first).
 */
function buildTierPatchFields(patch: Record<string, unknown>): Partial<Doc<'tiers'>> {
  const fields: Partial<Doc<'tiers'>> = { updatedAt: Date.now() };
  for (const [k, val] of Object.entries(patch)) {
    if (val === undefined) continue;
    (fields as Record<string, unknown>)[k] =
      TIER_NULLABLE_KEYS.has(k) && val === null ? undefined : val;
  }
  return fields;
}

export const updateTier = internalMutation({
  // All fields optional: the SPA sends a partial patch (TierUpsert minus
  // anything unchanged). `description` accepts null.
  args: {
    id: v.id('tiers'),
    slug: v.optional(v.string()),
    name: v.optional(v.string()),
    description: v.optional(v.union(v.string(), v.null())),
    backend: v.optional(backendId),
    monthlyTrafficGb: v.optional(v.number()),
    speedLimitMbps: v.optional(v.number()),
    deviceLimit: v.optional(v.number()),
    hwidLimit: v.optional(v.number()),
    hwidEnabled: v.optional(v.boolean()),
    trafficStrategy: v.optional(trafficStrategy),
    peerGroup: v.optional(v.union(v.string(), v.null())),
    peerTierId: v.optional(v.union(v.id('tiers'), v.null())),
    isDefaultFree: v.optional(v.boolean()),
    isActive: v.optional(v.boolean()),
    priority: v.optional(v.number()),
    expirationDaysAfterMembershipLapse: v.optional(v.number()),
    canSwitchLocation: v.optional(v.boolean()),
    features: v.optional(v.union(v.array(v.any()), v.null())),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { id, actorAdminId, ...patch }) => {
    checkTierBounds(patch);
    normalizeTierFeatures(patch);
    const existing = await ctx.db.get(id);
    if (!existing) throw new Error('tier not found');
    if (patch.slug !== undefined && patch.slug !== existing.slug) {
      const clash = await ctx.db
        .query('tiers')
        .withIndex('by_slug', (q) => q.eq('slug', patch.slug!))
        .unique();
      if (clash) throw new Error(`A tier with slug "${patch.slug}" already exists`);
    }
    // Normalize the nullable-optional contract fields to Convex's "absent" form.
    const fields = buildTierPatchFields(patch);
    await ctx.db.patch(id, fields);
    // Compute the post-patch effective row: a patch may flip isDefaultFree on,
    // OR move an already-default tier to another backend — both must clear the
    // peer default on the resulting backend.
    const effectiveDefaultFree = patch.isDefaultFree ?? existing.isDefaultFree;
    const effectiveBackend = patch.backend ?? existing.backend;
    if (effectiveDefaultFree) await clearOtherDefaultFree(ctx, effectiveBackend, id);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.tier.update',
      targetType: 'tier',
      targetId: id,
      payload: { slug: existing.slug },
    });
    const updated = await ctx.db.get(id);
    return mapTier(updated!);
  },
});

export const deleteTier = internalMutation({
  args: { id: v.id('tiers'), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { id, actorAdminId }) => {
    // P2: refuse to delete a tier that would orphan accounts or break sign-up.
    // Convex has no FK enforcement, so check by hand.
    const tier = await ctx.db.get(id);
    if (!tier) throw new ConvexError({ code: 'not_found', message: 'tier not found' });
    if (tier.isDefaultFree) {
      throw new ConvexError({
        code: 'tier.in_use',
        message: 'Cannot delete the default-free tier (new sign-ups need it).',
      });
    }
    const referencing = await ctx.db
      .query('users')
      .withIndex('by_tier', (q) => q.eq('tierId', id))
      .first();
    if (referencing) {
      throw new ConvexError({
        code: 'tier.in_use',
        message: 'Cannot delete a tier that still has users. Move them off it first.',
      });
    }
    // Membership codes minted against this tier brick on delete (redeem looks
    // the tier up) — refuse while any exist, active or spent. Indexed lookup:
    // a full-table collect inside a mutation trips the read limit as code
    // history grows. (Review E.)
    const codeRef = await ctx.db
      .query('redemptionCodes')
      .withIndex('by_tier', (q) => q.eq('tierId', id))
      .first();
    if (codeRef) {
      throw new ConvexError({
        code: 'tier.in_use',
        message: 'Cannot delete a tier that still has membership codes. Revoke them first.',
      });
    }
    // A backend limited to this tier would be left with a list naming no tier
    // (open to nobody), and dropping the id instead could open it to everyone.
    // The admin decides: refuse while any backend lists it. The table is the
    // small instance pool, never traffic-scaled.
    const gated = (await ctx.db.query('backendServers').collect()).find((s) =>
      (s.allowedTierIds ?? []).includes(id),
    );
    if (gated) {
      throw new ConvexError({
        code: 'tier.in_use',
        message: `Cannot delete a tier that backend "${gated.name}" is limited to. Change who can use that location first.`,
      });
    }
    // Config donations are made under a tier: a platform set to it, or a donated
    // config still out there with its limits.
    const donating = await ctx.db
      .query('donationPlatforms')
      .withIndex('by_tier', (q) => q.eq('tierId', id))
      .first();
    if (donating || (await openDonationsOf(ctx.db, { tierId: id }))) {
      throw new ConvexError({
        code: 'tier.in_use',
        message: 'Cannot delete a tier that config donations use. Pick another tier there first.',
      });
    }
    await ctx.db.delete(id);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.tier.delete',
      targetType: 'tier',
      targetId: id,
      payload: { slug: tier.slug },
    });
    return { ok: true as const };
  },
});

/**
 * Idempotent tier upsert addressed by slug — the IaC converge primitive for
 * tiers + the mechanism behind declarative mode group↔tier binding (the mode group UUID
 * is just a tier field). Mirrors `upsertBackendServerBySlug`: all fields are
 * optional and the slug is authoritative (from the path).
 *  - MISSING tier → CREATE, defaulting the mechanical entitlement fields so a
 *    minimal `{slug}` yields a sane template. `isDefaultFree` defaults FALSE so
 *    a converge can NEVER silently steal the sign-up default tier.
 *  - EXISTING tier → PATCH only the provided fields (reuses updateTier's
 *    nullable-normalize + the one-default-free-per-backend invariant), so a
 *    converge can adjust an already-seeded tier without disturbing its other
 *    entitlements.
 * Audited as `admin.tier.upsert`. (Node placement is bound separately, per
 * connection mode, via /api/v1/admin/backends/{backend}/mode-placements — never here.)
 */
export const upsertTierBySlug = internalMutation({
  args: {
    slug: v.string(),
    name: v.optional(v.string()),
    description: v.optional(v.union(v.string(), v.null())),
    backend: v.optional(backendId),
    monthlyTrafficGb: v.optional(v.number()),
    speedLimitMbps: v.optional(v.number()),
    deviceLimit: v.optional(v.number()),
    hwidLimit: v.optional(v.number()),
    hwidEnabled: v.optional(v.boolean()),
    trafficStrategy: v.optional(trafficStrategy),
    isDefaultFree: v.optional(v.boolean()),
    isActive: v.optional(v.boolean()),
    priority: v.optional(v.number()),
    expirationDaysAfterMembershipLapse: v.optional(v.number()),
    canSwitchLocation: v.optional(v.boolean()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    // Same runtime bounds as createTier/updateTier (Review E): the by-slug IaC
    // path is reachable with an fsv1_ token holding only admin:tiers:write and
    // previously persisted values the CMS could never send (negative limits).
    checkTierBounds(a);
    const existing = await ctx.db
      .query('tiers')
      .withIndex('by_slug', (q) => q.eq('slug', a.slug))
      .unique();

    if (!existing) {
      // CREATE — default the mechanical fields; never default isDefaultFree on.
      const backend = a.backend ?? 'remnawave';
      const id = await ctx.db.insert('tiers', {
        slug: a.slug,
        name: a.name ?? a.slug,
        description: a.description ?? undefined,
        backend,
        monthlyTrafficGb: a.monthlyTrafficGb ?? 0,
        speedLimitMbps: a.speedLimitMbps ?? 0,
        deviceLimit: a.deviceLimit ?? 0,
        hwidLimit: a.hwidLimit ?? 0,
        hwidEnabled: a.hwidEnabled ?? false,
        trafficStrategy: a.trafficStrategy ?? 'MONTH',
        isDefaultFree: a.isDefaultFree ?? false,
        isActive: a.isActive ?? true,
        priority: a.priority ?? 0,
        expirationDaysAfterMembershipLapse: a.expirationDaysAfterMembershipLapse ?? 0,
        ...(a.canSwitchLocation !== undefined ? { canSwitchLocation: a.canSwitchLocation } : {}),
        updatedAt: Date.now(),
      });
      if (a.isDefaultFree) await clearOtherDefaultFree(ctx, backend, id);
      await writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: a.actorAdminId ?? undefined,
        action: 'admin.tier.upsert',
        targetType: 'tier',
        targetId: id,
        payload: { slug: a.slug, backend, created: true },
      });
      return { ...mapTier((await ctx.db.get(id))!), created: true };
    }

    // UPDATE — patch only the provided fields (shares buildTierPatchFields with
    // updateTier). The slug is the address + actorAdminId isn't a tier field, so
    // strip both before normalizing.
    const { slug: _slug, actorAdminId: _actor, ...tierPatch } = a;
    const fields = buildTierPatchFields(tierPatch);
    await ctx.db.patch(existing._id, fields);
    const effectiveDefaultFree = a.isDefaultFree ?? existing.isDefaultFree;
    const effectiveBackend = a.backend ?? existing.backend;
    if (effectiveDefaultFree) await clearOtherDefaultFree(ctx, effectiveBackend, existing._id);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.tier.upsert',
      targetType: 'tier',
      targetId: existing._id,
      payload: { slug: a.slug, backend: effectiveBackend, created: false },
    });
    return { ...mapTier((await ctx.db.get(existing._id))!), created: false };
  },
});

// === users ==================================================================

const userStatus = v.union(
  v.literal('active'),
  v.literal('grace'),
  v.literal('disabled'),
  v.literal('deleted'),
  v.literal('inactive'),
);

/**
 * Resolve a user's current/active subscription for the admin list (so the row
 * can show the backend + backend user id). Mirrors subscriptions.resolveCurrentOrActive
 * but inline so this stays a single query (no cross-module action hop per row).
 */
async function currentBackendForUser(
  ctx: { db: import('./_generated/server').QueryCtx['db'] },
  user: Doc<'users'>,
): Promise<{ backend: BackendId | null; backendUserId: string | null }> {
  let sub: Doc<'subscriptions'> | null = null;
  if (user.currentSubscriptionId) {
    const cur = await ctx.db.get(user.currentSubscriptionId);
    if (cur && cur.state === 'active') sub = cur;
  }
  if (!sub) {
    sub = await ctx.db
      .query('subscriptions')
      .withIndex('by_user_state', (q) => q.eq('userId', user._id).eq('state', 'active'))
      .order('desc')
      .first();
  }
  return sub
    ? { backend: sub.backend, backendUserId: sub.backendUserId }
    : { backend: null, backendUserId: null };
}

async function mapUser(
  ctx: { db: import('./_generated/server').QueryCtx['db'] },
  u: Doc<'users'>,
  tierSlugById: Map<string, string>,
) {
  const cur = await currentBackendForUser(ctx, u);
  return {
    id: u._id as string,
    accountIdPrefix: u.accountIdPrefix ?? null,
    supportId: u.supportId ?? null,
    status: u.status,
    tierSlug: tierSlugById.get(u.tierId) ?? 'free',
    membershipExpiresAt: u.membershipExpiresAt != null ? iso(u.membershipExpiresAt) : null,
    backendUserId: cur.backendUserId,
    backend: cur.backend,
    backendPushFailedAt: u.backendPushFailedAt != null ? iso(u.backendPushFailedAt) : null,
    createdAt: iso(u._creationTime),
  };
}

/**
 * Admin user search. Filters:
 *  - `q`: a member's W3 support ID (`FS-XXXX-XXXX`, the preferred handle), OR a
 *    4-digit account-number prefix, looked up via the respective index (a full
 *    account number is never an admin oracle). Any other query matches nothing
 *    (members are anonymous).
 *  - `status` / `tier`: post-filters.
 * Pagination is a keyset over `_creationTime` desc via an opaque cursor.
 */
export const usersSearch = internalQuery({
  args: {
    q: v.optional(v.string()),
    status: v.optional(userStatus),
    tier: v.optional(v.string()),
    drift: v.optional(v.boolean()),
    cursor: v.optional(v.string()),
    limit: v.optional(v.number()),
  },
  handler: async (ctx, { q, status, tier, drift, cursor, limit }) => {
    const pageSize = Math.min(Math.max(limit ?? 50, 1), 200);

    // Tier slug → id map (for the `tier` filter) and id → slug map (for rows).
    const tiers = await ctx.db.query('tiers').collect();
    const tierSlugById = new Map<string, string>(tiers.map((t) => [t._id as string, t.slug]));
    const tierIdBySlug = new Map<string, Id<'tiers'>>(tiers.map((t) => [t.slug, t._id]));

    const trimmed = q?.trim();

    // Targeted lookups when `q` clearly identifies a single user; these short
    // out before the paginated scan and ignore the cursor (small result set).
    if (trimmed) {
      // Searchable handles: the W3 support ID (FS-…, exact) or the 4-digit
      // account-number prefix. Anything else matches nothing (members are
      // anonymous).
      let matches: Doc<'users'>[] = [];
      if (/^fs[\s-]?/i.test(trimmed)) {
        const supportId = normalizeSupportId(trimmed);
        const bySupport = await ctx.db
          .query('users')
          .withIndex('by_support_id', (idx) => idx.eq('supportId', supportId))
          .unique();
        matches = bySupport ? [bySupport] : [];
      } else if (/^\d{4}$/.test(trimmed)) {
        matches = await ctx.db
          .query('users')
          .withIndex('by_account_id_prefix', (idx) => idx.eq('accountIdPrefix', trimmed))
          .take(pageSize);
      }
      const filtered = matches
        .filter((u) => (status ? u.status === status : true))
        .filter((u) => (tier ? u.tierId === tierIdBySlug.get(tier) : true))
        .filter((u) => (drift ? u.backendPushFailedAt != null : true))
        .slice(0, pageSize);
      const users = await Promise.all(filtered.map((u) => mapUser(ctx, u, tierSlugById)));
      return { users, nextCursor: null };
    }

    // Unfiltered/paginated browse: paginate() over the newest-first stream with
    // the optional filters applied INSIDE it. This replaces the hand-rolled
    // keyset windows: paginate's compound (_creationTime,_id) cursor can't skip
    // rows sharing a boundary ms (the old strict-.lt cursor did), and its
    // internal scan budget returns a partial page + a valid cursor when a sparse
    // filter needs more reads (the old 50×800 loop could blow the per-query
    // read cap and 500 the whole admin Users page on a `drift` filter).
    const tierIdFilter = tier ? (tierIdBySlug.get(tier) ?? null) : null;
    // An unknown tier slug matches NOTHING (mirrors the old JS-filter
    // semantics), not everything.
    if (tier && !tierIdFilter) return { users: [], nextCursor: null };
    const res = await ctx.db
      .query('users')
      .order('desc')
      .filter((f) => {
        const conds = [];
        if (status) conds.push(f.eq(f.field('status'), status));
        if (tierIdFilter) conds.push(f.eq(f.field('tierId'), tierIdFilter));
        if (drift) conds.push(f.neq(f.field('backendPushFailedAt'), undefined));
        // No filters: an always-true predicate (paginate needs a cursor start).
        return conds.length > 0 ? f.and(...conds) : f.gt(f.field('_creationTime'), 0);
      })
      .paginate({ cursor: cursor ?? null, numItems: pageSize });
    const users = await Promise.all(res.page.map((u) => mapUser(ctx, u, tierSlugById)));
    return { users, nextCursor: res.isDone ? null : res.continueCursor };
  },
});

/**
 * Admin "disable" op: flip the user to `disabled` locally + record audit. The
 * backend-subscription pause is done by the HTTP action (it needs an action
 * context for the backend HTTP call); this mutation owns the durable state.
 */
export const disableUser = internalMutation({
  args: { userId: v.id('users'), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { userId, actorAdminId }) => {
    const user = await ctx.db.get(userId);
    if (!user) throw new Error('user not found');
    await ctx.db.patch(userId, {
      status: 'disabled',
      disabledReason: 'admin_action',
      suspendedAt: Date.now(),
      updatedAt: Date.now(),
    });
    await applyCountsDelta(ctx, {
      statusFrom: user.status,
      statusTo: 'disabled',
      creationTime: user._creationTime,
    });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.user.disable',
      targetType: 'user',
      targetId: userId,
    });
    return { ok: true as const };
  },
});

/**
 * Inverse of disableUser: lift a disabled account back to active and clear the
 * suspension fields. Idempotent — only acts on a `disabled` user. NOTE: this
 * clears the suspension only; a user disabled because a PAID membership lapsed
 * will be re-swept (active→grace→disabled) unless their membership is also
 * extended (admin grant / redemption / billing — W2). Free users have no
 * expiry, so they simply stay active.
 */
export const reEnableUser = internalMutation({
  args: { userId: v.id('users'), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { userId, actorAdminId }) => {
    const user = await ctx.db.get(userId);
    if (!user) throw new Error('user not found');
    if (user.status !== 'disabled') return { ok: true as const };
    await ctx.db.patch(userId, {
      status: 'active',
      disabledReason: undefined,
      suspendedAt: undefined,
      updatedAt: Date.now(),
    });
    await applyCountsDelta(ctx, {
      statusFrom: 'disabled',
      statusTo: 'active',
      creationTime: user._creationTime,
    });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.user.reenable',
      targetType: 'user',
      targetId: userId,
    });
    return { ok: true as const };
  },
});

/** The user's active subscription (backend + backendUserId) for admin ops. */
export const activeSubForUser = internalQuery({
  args: { userId: v.id('users') },
  handler: async (ctx, { userId }) => {
    const sub = await ctx.db
      .query('subscriptions')
      .withIndex('by_user_state', (q) => q.eq('userId', userId).eq('state', 'active'))
      .order('desc')
      .first();
    return sub
      ? { subscriptionId: sub._id, backend: sub.backend, backendUserId: sub.backendUserId }
      : null;
  },
});

export const recordUserOpAudit = internalMutation({
  args: {
    action: v.string(),
    userId: v.id('users'),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { action, userId, actorAdminId }) => {
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action,
      targetType: 'user',
      targetId: userId,
    });
    return null;
  },
});

/**
 * Live backend state for ONE user (the admin per-user detail expander): status,
 * used/limit, reset cadence, devices. Its own action because the users LIST is a
 * pure DB query that can't call the backend. Returns null when there's no
 * subscription or the backend is unreachable — a convenience read, never blocking.
 */
export const userBackendState = internalAction({
  args: { userId: v.id('users') },
  handler: async (
    ctx,
    { userId },
  ): Promise<{
    status: 'active' | 'disabled' | 'limited' | 'expired' | 'unknown';
    trafficLimitBytes: number | null;
    usedTrafficBytes: number;
    trafficLimitStrategy: 'NO_RESET' | 'DAY' | 'WEEK' | 'MONTH' | null;
    lastTrafficResetAt: string | null;
    onlineAt: string | null;
    devices: {
      hwid: string;
      platform: string | null;
      deviceModel: string | null;
      firstSeenAt: string | null;
      lastSeenAt: string | null;
    }[];
  } | null> => {
    const sub = await ctx.runQuery(internal.adminApi.activeSubForUser, { userId });
    if (!sub) return null;
    try {
      const state = await ctx.runAction(internal.backends.getUser, {
        backend: sub.backend,
        backendUserId: sub.backendUserId,
      });
      return {
        status: state.status,
        trafficLimitBytes: state.trafficLimitBytes,
        usedTrafficBytes: state.usedTrafficBytes,
        trafficLimitStrategy: state.trafficLimitStrategy ?? null,
        lastTrafficResetAt: state.lastTrafficResetAt ?? null,
        onlineAt: state.onlineAt ?? null,
        devices: state.devices.map((d) => ({
          hwid: d.hwid,
          platform: d.platform ?? null,
          deviceModel: d.deviceModel ?? null,
          firstSeenAt: d.firstSeenAt ?? null,
          lastSeenAt: d.lastSeenAt ?? null,
        })),
      };
    } catch {
      return null;
    }
  },
});

/**
 * HTTP entry for the three user ops the admin SPA exposes
 * (`disable` | `reset-traffic` | `resync`). Lives in an action because two of
 * them touch the proxy backend over HTTP. Returns `{ ok: true }` (the SPA
 * parses an empty/loose object).
 */
export const runUserOp = internalAction({
  args: {
    userId: v.id('users'),
    op: v.union(
      v.literal('disable'),
      v.literal('re-enable'),
      v.literal('reset-traffic'),
      v.literal('resync'),
    ),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { userId, op, actorAdminId }): Promise<{ ok: true }> => {
    if (op === 'disable') {
      await ctx.runMutation(internal.adminApi.disableUser, { userId, actorAdminId });
      const sub = await ctx.runQuery(internal.adminApi.activeSubForUser, { userId });
      if (sub) {
        try {
          await ctx.runAction(internal.backends.setUserStatus, {
            backend: sub.backend,
            backendUserId: sub.backendUserId,
            active: false,
          });
          await ctx.runMutation(internal.lifecycle.setBackendDrift, { userId, failed: false });
          // A Hysteria connection opened before the disable stays served: watch
          // the key and, when it was online recently, cut its node now
          // (revocationWatches.ts; a no-op unless revocation.watch is on).
          try {
            await ctx.runAction(internal.revocationWatches.afterAdminDisable, {
              backendUserId: sub.backendUserId,
            });
          } catch {
            /* the disable stands; the sweep still watches the key */
          }
        } catch {
          // Local state is authoritative, but the key may still route on the
          // backend — flag the drift so the admin sees the push didn't land.
          await ctx.runMutation(internal.lifecycle.setBackendDrift, { userId, failed: true });
        }
      }
      return { ok: true };
    }

    if (op === 're-enable') {
      await ctx.runMutation(internal.adminApi.reEnableUser, { userId, actorAdminId });
      const sub = await ctx.runQuery(internal.adminApi.activeSubForUser, { userId });
      if (sub) {
        try {
          // A bare setUserStatus(true) must NOT be used here: on Outline,
          // "enable" DELETES the data limit, leaving the key uncapped until the
          // next tier push (possibly never). pushTierToBackend re-enables AND
          // re-sends the full tier spec (traffic limit included), the same path
          // a renewal takes. (Review D-M6.)
          await ctx.runAction(internal.lifecycle.pushTierToBackend, { userId });
          await ctx.runMutation(internal.lifecycle.setBackendDrift, { userId, failed: false });
        } catch {
          // Local state is authoritative, but the key may still be disabled on
          // the backend — flag the drift so the admin sees the push didn't land.
          await ctx.runMutation(internal.lifecycle.setBackendDrift, { userId, failed: true });
        }
      }
      return { ok: true };
    }

    // reset-traffic + resync both need the live subscription.
    const sub = await ctx.runQuery(internal.adminApi.activeSubForUser, { userId });
    if (op === 'reset-traffic') {
      if (sub) {
        try {
          await ctx.runAction(internal.backends.resetUserTraffic, {
            backend: sub.backend,
            backendUserId: sub.backendUserId,
          });
        } catch {
          // Nothing was reset: say so instead of a success the backend never
          // saw (and no audit row for a reset that did not happen).
          throw new ConvexError({
            code: 'backend.reset_failed',
            message: 'The backend did not reset this key’s traffic. Try again later.',
          });
        }
        // A reset hands the member their whole quota back, so the bytes a
        // re-issued key carried from earlier keys go too (lib/quotaCarry.ts).
        await ctx.runMutation(internal.subscriptions.clearPeriodCarry, {
          subscriptionId: sub.subscriptionId,
        });
        try {
          await ctx.runAction(internal.lifecycle.pushTierToBackend, { userId });
        } catch {
          // The carry is gone locally; the next tier push or the expiry cron
          // restores the provider limit.
        }
      }
      await ctx.runMutation(internal.adminApi.recordUserOpAudit, {
        action: 'admin.user.reset_traffic',
        userId,
        actorAdminId,
      });
      return { ok: true };
    }

    // resync: re-push the user's tier spec to the live backend (idempotent).
    await ctx.runAction(internal.lifecycle.pushTierToBackend, { userId });
    await ctx.runMutation(internal.adminApi.recordUserOpAudit, {
      action: 'admin.user.resync',
      userId,
      actorAdminId,
    });
    return { ok: true };
  },
});

/**
 * Admin grant/extend of a membership from the Users page. Reuses the shared
 * `applyMembership` seam (same path as billing + code redemption): extends from
 * max(now, current expiry) by `durationDays`, re-activating a lapsed
 * (grace/disabled) user, and scheduling the backend tier push. ALWAYS writes an
 * admin-attributed audit entry — `applyMembership`'s own audit fires only on a
 * tier CHANGE, not a same-tier extension, so the admin action would otherwise be
 * invisible.
 */
export const grantMembership = internalMutation({
  args: {
    userId: v.id('users'),
    tierId: v.id('tiers'),
    durationDays: v.number(),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { userId, tierId, durationDays, actorAdminId }) => {
    if (!Number.isInteger(durationDays) || durationDays < 1 || durationDays > 3650) {
      throw new Error('durationDays must be an integer between 1 and 3650');
    }
    const user = await ctx.db.get(userId);
    if (!user) throw new Error('user not found');
    const tier = await ctx.db.get(tierId);
    if (!tier) throw new Error('tier not found');

    const base = Math.max(Date.now(), user.membershipExpiresAt ?? 0);
    const expiresAtMs = base + durationDays * 86_400_000;

    await applyMembership(ctx, {
      userId,
      tierId,
      expiresAtMs,
      reason: 'admin_grant',
      triggeredBy: 'admin',
      // An explicit admin grant IS the un-ban path: it may lift an admin
      // disable (a payment/code redemption never does).
      liftAdminBan: true,
    });

    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.user.grant_membership',
      targetType: 'user',
      targetId: userId,
      payload: { tierId, durationDays },
    });

    return { ok: true as const, membershipExpiresAt: expiresAtMs };
  },
});

// === tokens =================================================================

// The admin scopes an automation token may be minted with. Kept in sync with the
// `admin` group in src/shared/contracts/scopes.ts (convex doesn't import the
// client-side zod enum). Member scopes (account:*, subscription:*) are
// intentionally NOT mintable here — an automation/service identity has no member.
const AUTOMATION_ALLOWED_SCOPES = [
  'admin:tiers:read',
  'admin:tiers:write',
  'admin:users:read',
  'admin:users:write',
  'admin:admins:read',
  'admin:admins:write',
  'admin:audit:read',
  'admin:tokens:read',
  'admin:tokens:write',
  'admin:settings:read',
  'admin:settings:write',
  'admin:servers:read',
  'admin:servers:write',
  // Server management and Edges writes (backend-write automation).
  'admin:servers:manage',
  'admin:status:read',
  'admin:donations:read',
  'admin:donations:write',
  // The node role's bounded token (Servers by-name routes); needs `registerBackendSlugs`.
  'admin:edges:register',
] as const;

/**
 * Mint an `fsv1_` automation token from the trusted control plane, e.g.
 *   bunx convex run adminApi:mintAutomationToken '{"scopes":["admin:servers:read","admin:servers:write"]}'
 *
 * This is the zero-touch bootstrap path for the Ansible role: the operator
 * already holds the self-hosted admin key (it runs seed:seedCutover), so minting
 * a SCOPED token with it is a de-escalation, not new attack surface. The token is
 * attributed to a synthetic, credential-less `automation` admin row — a valid
 * audit actor that can NEVER establish a cookie session (it has no passkey).
 *
 * We deliberately do NOT relax the HTTP cookie gate on `/api/v1/admin/tokens`:
 * letting any `admin:tokens:write` token mint fresh tokens over the public edge
 * would be token self-escalation + audit anonymization. Capability boundary ==
 * network boundary. Only `admin:*` scopes are mintable here.
 */
export const mintAutomationToken = internalAction({
  args: {
    scopes: v.array(v.string()),
    name: v.optional(v.string()),
    expiresInDays: v.optional(v.number()),
    // The registration boundary of an `admin:edges:register` token: the backend
    // servers (by slug) and optionally the node names the role may act for.
    registerBackendSlugs: v.optional(v.array(v.string())),
    registerNodeNames: v.optional(v.array(v.string())),
  },
  handler: async (
    ctx,
    { scopes, name, expiresInDays, registerBackendSlugs, registerNodeNames },
  ): Promise<{
    id: Id<'apiTokens'>;
    plaintext: string;
    prefix: string;
    adminUserId: Id<'adminUsers'>;
    scopes: string[];
  }> => {
    if (scopes.length === 0) throw new Error('at least one scope is required');
    const allowed = new Set<string>(AUTOMATION_ALLOWED_SCOPES);
    const bad = scopes.filter((s) => !allowed.has(s));
    if (bad.length > 0) {
      throw new Error(
        `invalid or non-admin scope(s): ${bad.join(', ')}. Automation tokens may only hold ` +
          `admin:* scopes (see src/shared/contracts/scopes.ts).`,
      );
    }
    const uniqueScopes = [...new Set(scopes)];

    // Idempotent synthetic admin (no passkey ⇒ can't log in, only an audit anchor).
    const adminUserId = await ctx.runMutation(internal.admins.upsertByUsername, {
      username: AUTOMATION_ADMIN_USERNAME,
      displayName: 'Automation (service)',
    });

    const tokenName = name && name.trim().length > 0 ? name.trim() : 'automation';
    const result = await ctx.runAction(internal.apiTokens.createToken, {
      name: tokenName,
      scopes: uniqueScopes,
      subjectType: 'service',
      expiresInDays,
      createdByAdminId: adminUserId,
      ...(registerBackendSlugs || registerNodeNames
        ? {
            edgeRegistration: {
              backendSlugs: registerBackendSlugs ?? [],
              nodeNames: registerNodeNames,
            },
          }
        : {}),
    });

    await ctx.runMutation(internal.audit.record, {
      actorType: 'admin',
      actorId: adminUserId,
      action: 'admin.automation_token.mint',
      targetType: 'apiToken',
      targetId: result.id,
      payload: { name: tokenName, scopeCount: uniqueScopes.length },
    });

    return { ...result, adminUserId, scopes: uniqueScopes };
  },
});

export const tokensList = internalQuery({
  args: {},
  handler: async (ctx) => {
    const rows = await ctx.db.query('apiTokens').collect();
    const active = new Set(
      (await ctx.db.query('adminUsers').collect()).filter((a) => a.isActive).map((a) => a._id),
    );
    return {
      tokens: rows
        .sort((a, b) => b._creationTime - a._creationTime)
        .map((t) => mapToken(t, active.has(t.createdByAdminId))),
    };
  },
});

/** Fetch one token mapped to the contract shape (for the create response). */
export const tokenById = internalQuery({
  args: { id: v.id('apiTokens') },
  handler: async (ctx, { id }) => {
    const t = await ctx.db.get(id);
    return t ? mapToken(t, !!(await ctx.db.get(t.createdByAdminId))?.isActive) : null;
  },
});

export const revokeToken = internalMutation({
  args: { id: v.id('apiTokens'), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { id, actorAdminId }) => {
    const row = await ctx.db.get(id);
    await ctx.db.patch(id, { revokedAt: Date.now(), updatedAt: Date.now() });
    // Credential revokes are security-relevant: audit (name only, never the token).
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.token.revoke',
      targetType: 'api_token',
      targetId: id,
      payload: { name: row?.name ?? null },
    });
    return { ok: true as const };
  },
});

// === audit ==================================================================

/**
 * Audit log page (newest first) with an opaque keyset cursor over
 * `_creationTime`. The cursor is just the last row's creation time stringified.
 */
const AUDIT_ACTOR_TYPES = ['system', 'admin', 'member', 'anonymous', 'webhook'] as const;
type AuditActorType = (typeof AUDIT_ACTOR_TYPES)[number];

export const auditList = internalQuery({
  args: {
    cursor: v.optional(v.string()),
    limit: v.optional(v.number()),
    // Optional forensic filters. `action` and `actorType` each have an index;
    // the most selective is chosen below. `since` is an epoch-ms lower bound.
    action: v.optional(v.string()),
    actorType: v.optional(v.string()),
    since: v.optional(v.number()),
    // One thing's history (a provider account's page): both or neither. Uses
    // the by_target index, so `since` is a range there too.
    targetType: v.optional(v.string()),
    targetId: v.optional(v.string()),
  },
  handler: async (ctx, { cursor, limit, action, actorType, since, targetType, targetId }) => {
    const pageSize = Math.min(Math.max(limit ?? 50, 1), 200);
    if (targetType && targetId) {
      const res = await ctx.db
        .query('auditLog')
        .withIndex('by_target', (ix) =>
          since != null
            ? ix.eq('targetType', targetType).eq('targetId', targetId).gte('_creationTime', since)
            : ix.eq('targetType', targetType).eq('targetId', targetId),
        )
        .order('desc')
        .paginate({ cursor: cursor ?? null, numItems: pageSize });
      return {
        entries: res.page.map(mapAudit),
        nextCursor: res.isDone ? null : res.continueCursor,
      };
    }

    // paginate()'s compound (_creationTime,_id) cursor replaces the hand-rolled
    // keyset — bulk-written audit rows share a creation-ms, exactly the collision
    // the old strict-lt cursor could skip at a page boundary. `since` is an
    // INDEX RANGE wherever the chosen index allows (the by_action + bare
    // branches — _creationTime is the contiguous next field), so a forensic
    // window never scans the whole table; only the by_actor branch keeps a JS
    // filter (actorId sits between, so no contiguous range exists). (Review P2.)
    const res = await (action
      ? ctx.db
          .query('auditLog')
          .withIndex('by_action', (ix) =>
            since != null
              ? ix.eq('action', action).gte('_creationTime', since)
              : ix.eq('action', action),
          )
          .order('desc')
          .paginate({ cursor: cursor ?? null, numItems: pageSize })
      : actorType && (AUDIT_ACTOR_TYPES as readonly string[]).includes(actorType)
        ? ctx.db
            .query('auditLog')
            .withIndex('by_actor', (ix) => ix.eq('actorType', actorType as AuditActorType))
            .order('desc')
            .filter((f) =>
              since != null
                ? f.gte(f.field('_creationTime'), since)
                : f.gt(f.field('_creationTime'), 0),
            )
            .paginate({ cursor: cursor ?? null, numItems: pageSize })
        : ctx.db
            .query('auditLog')
            .withIndex('by_creation_time', (ix) =>
              since != null ? ix.gte('_creationTime', since) : ix,
            )
            .order('desc')
            .paginate({ cursor: cursor ?? null, numItems: pageSize }));
    return {
      entries: res.page.map(mapAudit),
      nextCursor: res.isDone ? null : res.continueCursor,
    };
  },
});

// === settings ===============================================================
// Read/patch reuse appSettings.resolved + appSettings.set at the HTTP layer;
// no extra functions needed here.

// === backend servers (instances) ===========================================

export const backendServersList = internalQuery({
  args: {},
  handler: async (ctx) => {
    const rows = (await ctx.db.query('backendServers').collect()).sort(
      (a, b) => a.priority - b.priority,
    );
    const [keyCounts, health] = await Promise.all([
      keyCountsOf(ctx.db, rows),
      healthOf(ctx.db, rows),
    ]);
    return {
      servers: rows.map((s) => mapBackendServer(s, keyCounts.get(s._id) ?? 0, health.get(s._id)!)),
    };
  },
});

type BackendServerConfig = Doc<'backendServers'>['config'];

interface BackendServerConfigArgs {
  backend: BackendId;
  baseUrl?: string;
  apiToken?: string;
  apiUrl?: string;
  websocketEnabled?: boolean;
  websocketDomain?: string | null;
  prometheusUrl?: string | null;
}

/** maxKeys is a hard capacity cap consumed by pickCandidatesForIssue; only a
 *  positive integer makes sense (null clears the cap, absent keeps it). */
function checkMaxKeys(n: number | null | undefined): void {
  if (typeof n === 'number' && (!Number.isInteger(n) || n < 1)) {
    throw new Error('maxKeys must be a positive integer (or null to clear the cap)');
  }
}

/**
 * Normalize the instance's member-facing location fields: a short code
 * (e.g. "MCI") + a display label ("Kansas City, MO"). Null/blank clears; the
 * code is what issuance filters on, so it's kept short and space-free.
 */
function checkLocation(a: { location?: string | null; locationLabel?: string | null }): {
  location?: string;
  locationLabel?: string;
} {
  const out: { location?: string; locationLabel?: string } = {};
  if (a.location != null) {
    const code = a.location.trim();
    if (code && !/^[A-Za-z0-9][A-Za-z0-9_-]{0,15}$/.test(code)) {
      throw new Error('location must be a short code (letters/digits/dashes, max 16 chars)');
    }
    if (code) out.location = code;
  }
  if (a.locationLabel != null) {
    const label = a.locationLabel.trim();
    if (label.length > 64) throw new Error('locationLabel must be at most 64 characters');
    if (label) out.locationLabel = label;
  }
  return out;
}

/**
 * Normalize the location's map coordinates (the dot on the member-facing
 * globe). Pair semantics: both set (range-checked) or both null/absent to
 * clear — a half-set pair would render a dot at a fabricated point.
 * `touched` = the caller addressed the pair at all (patch semantics).
 */
/** Whether a coordinates patch moves the server's map position (`checkLocationCoords`). */
function positionMoved(
  existing: Pick<Doc<'backendServers'>, 'locationLat' | 'locationLng'>,
  coords: { touched: boolean; locationLat?: number; locationLng?: number },
): boolean {
  return (
    coords.touched &&
    (coords.locationLat !== existing.locationLat || coords.locationLng !== existing.locationLng)
  );
}

/**
 * Validate a backend instance's allowed-tier list: every id must name a tier;
 * duplicates collapse. null or [] = every tier (stored as absent).
 */
async function checkAllowedTiers(
  db: DatabaseReader,
  ids: readonly Id<'tiers'>[] | null | undefined,
): Promise<Id<'tiers'>[] | undefined> {
  if (!ids || ids.length === 0) return undefined;
  const unique = [...new Set(ids)];
  if (unique.length > 32) throw new Error('allowedTierIds: at most 32 tiers');
  for (const id of unique) {
    if (!(await db.get(id))) throw new Error('allowedTierIds names a tier that does not exist');
  }
  return unique;
}

function checkLocationCoords(a: { locationLat?: number | null; locationLng?: number | null }): {
  touched: boolean;
  locationLat?: number;
  locationLng?: number;
} {
  if (a.locationLat === undefined && a.locationLng === undefined) return { touched: false };
  const lat = a.locationLat ?? null;
  const lng = a.locationLng ?? null;
  if (lat === null && lng === null) return { touched: true };
  if (lat === null || lng === null) {
    throw new Error('locationLat and locationLng must be set together (or both null to clear)');
  }
  if (!Number.isFinite(lat) || lat < -90 || lat > 90) {
    throw new Error('locationLat must be between -90 and 90');
  }
  if (!Number.isFinite(lng) || lng < -180 || lng > 180) {
    throw new Error('locationLng must be between -180 and 180');
  }
  return { touched: true, locationLat: lat, locationLng: lng };
}

function checkBackendUrl(raw: string, label: string): void {
  const res = checkInfraUrl(raw);
  if (!res.ok) throw new ConvexError({ code: 'validation', message: `${label} ${res.reason}` });
}

function canReusePanelToken(storedUrl: string, requestedUrl: string): boolean {
  if (requestedUrl === storedUrl) return true;
  if (requestedUrl !== storedUrl.trim()) return false;
  // The editor trims URLs. On legacy mounts a trailing space before the
  // provider appends its slash can select a different directory.
  try {
    return remnawaveApiUrl(storedUrl, './') === remnawaveApiUrl(requestedUrl, './');
  } catch {
    // A padded bare origin can parse as a URL even though appending '/' made
    // the old base unusable. Allow its previously supported normalized form.
    return checkInfraUrl(storedUrl).ok && new URL(storedUrl).href === new URL(requestedUrl).href;
  }
}

/** A stored panel token belongs to the full base URL, including its mount path. */
function resolveRemnawaveConfig(
  input: Pick<BackendServerConfigArgs, 'baseUrl' | 'apiToken'>,
  stored?: RemnawaveServerConfig,
): RemnawaveServerConfig {
  const requested = input.baseUrl;
  const baseUrl = !requested || requested === stored?.baseUrl ? stored?.baseUrl : requested.trim();
  const suppliedToken = input.apiToken?.trim();
  const apiToken = suppliedToken || stored?.apiToken;
  if (!baseUrl || !apiToken?.trim()) {
    throw new ConvexError({
      code: 'validation',
      message: 'A base URL and an API token are required',
    });
  }
  if (requested) checkBackendUrl(baseUrl, 'The base URL');
  if (stored && !suppliedToken && !canReusePanelToken(stored.baseUrl, baseUrl)) {
    throw new ConvexError({
      code: 'validation',
      message: 'An API token is required when changing the base URL',
    });
  }
  return { type: 'remnawave', baseUrl, apiToken };
}

/**
 * Build a fresh backend-server config from create/upsert args (validates the
 * required fields per backend). Shared by createBackendServer +
 * upsertBackendServerBySlug's create path. (Review P3: was inlined twice.)
 */
function buildBackendServerConfig(a: BackendServerConfigArgs): BackendServerConfig {
  if (a.backend === 'remnawave') return resolveRemnawaveConfig(a);
  if (!a.apiUrl) throw new Error('An Outline instance needs an apiUrl');
  checkBackendUrl(a.apiUrl, 'The apiUrl');
  return {
    type: 'outline',
    apiUrl: a.apiUrl,
    websocketEnabled: a.websocketEnabled ?? false,
    websocketDomain: a.websocketDomain ?? undefined,
    prometheusUrl: a.prometheusUrl ?? undefined,
  };
}

/**
 * Merge a config patch into an existing backend-server config, KEEPING the stored
 * secret when the incoming one is blank and the panel URL stays the same.
 * The backend TYPE is immutable. Shared by updateBackendServer +
 * upsertBackendServerBySlug's update path. (Review P3: was inlined twice.)
 */
function mergeBackendServerConfig(
  existing: BackendServerConfig,
  patch: Omit<BackendServerConfigArgs, 'backend'>,
): BackendServerConfig {
  if (existing.type === 'remnawave') {
    if (!patch.baseUrl && !patch.apiToken?.trim()) return existing;
    return resolveRemnawaveConfig(patch, existing);
  }
  const cfg = { ...existing };
  if (patch.apiUrl !== undefined && patch.apiUrl !== '') {
    checkBackendUrl(patch.apiUrl, 'The apiUrl');
    cfg.apiUrl = patch.apiUrl;
  }
  if (patch.websocketEnabled !== undefined) cfg.websocketEnabled = patch.websocketEnabled;
  if (patch.websocketDomain !== undefined) cfg.websocketDomain = patch.websocketDomain ?? undefined;
  if (patch.prometheusUrl !== undefined) cfg.prometheusUrl = patch.prometheusUrl ?? undefined;
  return cfg;
}

/**
 * A caller holding `admin:servers:write` but not `admin:servers:manage` (the
 * node role's fleet token) is LIMITED on backend servers: it may create a row
 * only inactive, and on a row change only its name, location and key cap.
 * Where a backend is (its URL, credential, Outline WebSocket domain), whether it
 * takes keys, its priority and deleting it need `admin:servers:manage` or a
 * signed-in admin: otherwise a leaked fleet token could point a panel, and
 * every member's subscription fetch on it, at a host of its choosing.
 */
const limitedArg = v.optional(v.boolean());

function manageRequired(what: string): ConvexError<{ code: string; message: string }> {
  return new ConvexError({
    code: 'auth.forbidden',
    message: `${what} needs admin:servers:manage or a signed-in admin`,
  });
}

/** Key-order-blind deep equality over a stored config (plain JSON values). */
function sameJson(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
  if (Array.isArray(a) !== Array.isArray(b)) return false;
  const ra = a as Record<string, unknown>;
  const rb = b as Record<string, unknown>;
  const keys = new Set([...Object.keys(ra), ...Object.keys(rb)]);
  for (const k of keys) {
    if (ra[k] === undefined && rb[k] === undefined) continue;
    if (!sameJson(ra[k], rb[k])) return false;
  }
  return true;
}

/** Refuse a limited caller's change to anything but name, location and key cap. */
function assertLimitedUpdate(
  existing: Doc<'backendServers'>,
  fields: Partial<Doc<'backendServers'>>,
): void {
  if (fields.isActive !== undefined && fields.isActive !== existing.isActive)
    throw manageRequired('Turning a backend server on or off');
  if (fields.priority !== undefined && fields.priority !== existing.priority)
    throw manageRequired("Changing a backend server's priority");
  if (fields.slug !== undefined && fields.slug !== existing.slug)
    throw manageRequired("Changing a backend server's slug");
  if (
    fields.allowedTierIds !== undefined &&
    !sameJson(fields.allowedTierIds, existing.allowedTierIds)
  )
    throw manageRequired("Changing a backend server's plans");
  if (fields.config !== undefined && !sameJson(fields.config, existing.config))
    throw manageRequired("Changing a backend server's address or credential");
}

export const createBackendServer = internalMutation({
  args: {
    backend: backendId,
    name: v.string(),
    slug: v.string(),
    location: v.optional(v.union(v.string(), v.null())),
    locationLabel: v.optional(v.union(v.string(), v.null())),
    locationLat: v.optional(v.union(v.number(), v.null())),
    locationLng: v.optional(v.union(v.number(), v.null())),
    // Tiers allowed a key here; null or [] = every tier (lib/locationAccess.ts).
    allowedTierIds: v.optional(v.union(v.array(v.id('tiers')), v.null())),
    isActive: v.optional(v.boolean()),
    priority: v.optional(v.number()),
    maxKeys: v.optional(v.union(v.number(), v.null())),
    // Remnawave:
    baseUrl: v.optional(v.string()),
    apiToken: v.optional(v.string()),
    // Outline:
    apiUrl: v.optional(v.string()),
    websocketEnabled: v.optional(v.boolean()),
    websocketDomain: v.optional(v.union(v.string(), v.null())),
    prometheusUrl: v.optional(v.union(v.string(), v.null())),
    actorAdminId: v.optional(v.id('adminUsers')),
    limited: limitedArg,
  },
  handler: async (ctx, a) => {
    const clash = await ctx.db
      .query('backendServers')
      .withIndex('by_slug', (q) => q.eq('slug', a.slug))
      .unique();
    if (clash) throw new Error(`A backend server with slug "${a.slug}" already exists`);
    checkMaxKeys(a.maxKeys);
    const loc = checkLocation(a);
    const coords = checkLocationCoords(a);

    const allowedTierIds = await checkAllowedTiers(ctx.db, a.allowedTierIds);
    const config = buildBackendServerConfig(a);
    const id = await ctx.db.insert('backendServers', {
      backend: a.backend,
      name: a.name,
      slug: a.slug,
      ...(allowedTierIds ? { allowedTierIds } : {}),
      location: loc.location,
      locationLabel: loc.locationLabel,
      locationLat: coords.locationLat,
      locationLng: coords.locationLng,
      config,
      // A limited caller's row starts off: an admin turns it on.
      isActive: a.limited ? false : (a.isActive ?? true),
      priority: a.priority ?? 0,
      // Rollback compatibility only (the build before the side tables requires
      // it); the live count is in backendServerLoad (lib/serverLoad.ts).
      keyCount: 0,
      maxKeys: a.maxKeys ?? undefined,
      updatedAt: Date.now(),
    });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.backend_server.create',
      targetType: 'backend_server',
      targetId: id,
      payload: { slug: a.slug, backend: a.backend, ...(a.limited ? { startedOff: true } : {}) },
    });
    return mapBackendServerAt(ctx.db, (await ctx.db.get(id))!);
  },
});

export const updateBackendServer = internalMutation({
  args: {
    id: v.id('backendServers'),
    name: v.optional(v.string()),
    slug: v.optional(v.string()),
    location: v.optional(v.union(v.string(), v.null())),
    locationLabel: v.optional(v.union(v.string(), v.null())),
    locationLat: v.optional(v.union(v.number(), v.null())),
    locationLng: v.optional(v.union(v.number(), v.null())),
    // Tiers allowed a key here; null or [] = every tier (lib/locationAccess.ts).
    allowedTierIds: v.optional(v.union(v.array(v.id('tiers')), v.null())),
    isActive: v.optional(v.boolean()),
    priority: v.optional(v.number()),
    maxKeys: v.optional(v.union(v.number(), v.null())),
    // Secret-bearing fields are present only when the admin retyped them (rotate).
    baseUrl: v.optional(v.string()),
    apiToken: v.optional(v.string()),
    apiUrl: v.optional(v.string()),
    websocketEnabled: v.optional(v.boolean()),
    websocketDomain: v.optional(v.union(v.string(), v.null())),
    prometheusUrl: v.optional(v.union(v.string(), v.null())),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { id, actorAdminId, ...patch }) => {
    const existing = await ctx.db.get(id);
    if (!existing) throw new Error('Backend server not found');
    if (patch.slug !== undefined && patch.slug !== existing.slug) {
      const clash = await ctx.db
        .query('backendServers')
        .withIndex('by_slug', (q) => q.eq('slug', patch.slug!))
        .unique();
      if (clash) throw new Error(`A backend server with slug "${patch.slug}" already exists`);
    }
    checkMaxKeys(patch.maxKeys);
    const loc = checkLocation(patch);
    const fields: Partial<Doc<'backendServers'>> = { updatedAt: Date.now() };
    if (patch.name !== undefined) fields.name = patch.name;
    if (patch.slug !== undefined) fields.slug = patch.slug;
    if (patch.isActive !== undefined) fields.isActive = patch.isActive;
    if (patch.priority !== undefined) fields.priority = patch.priority;
    // null clears the cap (patch-to-undefined unsets the optional field).
    if (patch.maxKeys !== undefined) fields.maxKeys = patch.maxKeys ?? undefined;
    // null/blank clears the location fields the same way.
    if (patch.location !== undefined) fields.location = loc.location;
    if (patch.locationLabel !== undefined) fields.locationLabel = loc.locationLabel;
    const coords = checkLocationCoords(patch);
    if (coords.touched) {
      fields.locationLat = coords.locationLat;
      fields.locationLng = coords.locationLng;
    }
    // null or [] opens the instance to every tier again.
    if (patch.allowedTierIds !== undefined)
      fields.allowedTierIds = await checkAllowedTiers(ctx.db, patch.allowedTierIds);
    // A narrower list strands the keys of the tiers it drops: move them now
    // (keeping their links) rather than at each member's next tier change.
    const before = existing.allowedTierIds ?? [];
    const after = fields.allowedTierIds ?? []; // [] = every tier
    const narrowed =
      patch.allowedTierIds !== undefined &&
      after.length > 0 &&
      (before.length === 0 || before.some((t) => !after.includes(t)));

    fields.config = mergeBackendServerConfig(existing.config, patch);
    await ctx.db.patch(id, fields);
    if (narrowed) {
      await ctx.scheduler.runAfter(0, internal.account.relocateServerKeys, { serverId: id });
    }
    // The node's position orders steered members' addresses (latency ordering).
    if (positionMoved(existing, coords)) await nodePositionMoved(ctx, id);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.backend_server.update',
      targetType: 'backend_server',
      targetId: id,
      payload: { slug: existing.slug },
    });
    return mapBackendServerAt(ctx.db, (await ctx.db.get(id))!);
  },
});

/**
 * Throw `server.in_use` while any non-deleted subscription still points at the
 * instance. ONE bounded read per live state via the (backendServerId, state)
 * index — the former `.collect()` of every subscription on the backend would trip
 * Convex's per-execution read limit (8 MiB / 32k docs; sub docs carry subCache)
 * on any real backend and 500 instead of rejecting (2026-09-04 audit).
 */
async function assertBackendServerUnused(
  db: DatabaseReader,
  id: Id<'backendServers'>,
): Promise<void> {
  for (const state of ['active', 'disabled'] as const) {
    const live = await db
      .query('subscriptions')
      .withIndex('by_backend_server_state', (q) => q.eq('backendServerId', id).eq('state', state))
      .first();
    if (live) {
      throw new ConvexError({
        code: 'server.in_use',
        message:
          'Cannot delete an instance that still has keys on it. Migrate or tombstone them first.',
      });
    }
  }
}

/**
 * Remove a backend server row and, after it, everything FCP kept about it.
 * Refused while live keys point at the instance (they'd be unresolvable
 * orphans for reads/updates/teardowns; Convex has no FK enforcement;
 * tombstoned/deleted rows don't count, the retention sweep reclaims them), and
 * while server management still has work on it (`removalBlocker`: a node not
 * retired, a setup or rename running, an open backend write). What is left of
 * server management (its setup, retired nodes and their history, the caches,
 * the server-name binding a family rollout would read) goes in the batches of
 * `serverAdmin.purgeRemovedBackend`, and the node-stats cache at once (the
 * picker would keep attributing mode groups to a gone backend).
 */
async function removeBackendServer(ctx: MutationCtx, id: Id<'backendServers'>): Promise<void> {
  await assertBackendServerUnused(ctx.db, id);
  const blocker = await removalBlocker(ctx.db, id);
  if (blocker) throw new ConvexError(blocker);
  await ctx.db.delete(id);
  await deleteServerLoad(ctx, id);
  const stats = await ctx.db
    .query('remnawaveNodeStats')
    .withIndex('by_server', (q) => q.eq('backendServerId', id))
    .collect();
  for (const s of stats) await ctx.db.delete(s._id);
  await ctx.scheduler.runAfter(0, internal.serverAdmin.purgeRemovedBackend, {
    backendServerId: id,
    dryRun: false,
  });
}

export const deleteBackendServer = internalMutation({
  args: { id: v.id('backendServers'), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { id, actorAdminId }) => {
    const row = await ctx.db.get(id);
    await removeBackendServer(ctx, id);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.backend_server.delete',
      targetType: 'backend_server',
      targetId: id,
      payload: { slug: row?.slug ?? null },
    });
    return { ok: true as const };
  },
});

/**
 * Idempotent upsert of a backend-server instance keyed by `slug` (the operator's
 * stable identifier — for the Ansible role + IaC). Collapses the role's old
 * GET-list → client-side match → POST/PATCH dance into a single PUT, dissolving
 * the response-envelope bug class, the O(n) list, and the duplicate-slug failure
 * on re-run.
 *
 * Reuses the exact reshape from createBackendServer and the keep-secret-on-blank
 * merge from updateBackendServer (inlined — Convex forbids a mutation calling
 * another mutation). The backend TYPE is immutable: an existing slug of a
 * different type is rejected. Returns the masked row + `created` so the caller
 * can report create-vs-update without a second request.
 */
export const upsertBackendServerBySlug = internalMutation({
  args: {
    slug: v.string(),
    backend: backendId,
    name: v.optional(v.string()),
    location: v.optional(v.union(v.string(), v.null())),
    locationLabel: v.optional(v.union(v.string(), v.null())),
    locationLat: v.optional(v.union(v.number(), v.null())),
    locationLng: v.optional(v.union(v.number(), v.null())),
    isActive: v.optional(v.boolean()),
    priority: v.optional(v.number()),
    maxKeys: v.optional(v.union(v.number(), v.null())),
    baseUrl: v.optional(v.string()),
    apiToken: v.optional(v.string()),
    apiUrl: v.optional(v.string()),
    websocketEnabled: v.optional(v.boolean()),
    websocketDomain: v.optional(v.union(v.string(), v.null())),
    prometheusUrl: v.optional(v.union(v.string(), v.null())),
    actorAdminId: v.optional(v.id('adminUsers')),
    limited: limitedArg,
  },
  handler: async (ctx, a) => {
    const existing = await ctx.db
      .query('backendServers')
      .withIndex('by_slug', (q) => q.eq('slug', a.slug))
      .unique();

    checkMaxKeys(a.maxKeys);
    const loc = checkLocation(a);
    const coords = checkLocationCoords(a);
    if (!existing) {
      // CREATE path — shares the reshape with createBackendServer.
      const config = buildBackendServerConfig(a);
      const id = await ctx.db.insert('backendServers', {
        backend: a.backend,
        name: a.name ?? a.slug,
        slug: a.slug,
        location: loc.location,
        locationLabel: loc.locationLabel,
        locationLat: coords.locationLat,
        locationLng: coords.locationLng,
        config,
        // A limited caller's row starts off: an admin turns it on.
        isActive: a.limited ? false : (a.isActive ?? true),
        priority: a.priority ?? 0,
        keyCount: 0, // rollback compatibility only, as in createBackendServer
        maxKeys: a.maxKeys ?? undefined,
        updatedAt: Date.now(),
      });
      await writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: a.actorAdminId ?? undefined,
        action: 'admin.backend_server.upsert',
        targetType: 'backendServer',
        targetId: id,
        payload: {
          slug: a.slug,
          backend: a.backend,
          created: true,
          ...(a.limited ? { startedOff: true } : {}),
        },
      });
      return { ...(await mapBackendServerAt(ctx.db, (await ctx.db.get(id))!)), created: true };
    }

    // UPDATE path (mirrors updateBackendServer's keep-secret-on-blank merge).
    if (existing.backend !== a.backend) {
      throw new Error(
        `Backend server "${a.slug}" exists as type "${existing.backend}"; cannot change it to "${a.backend}"`,
      );
    }
    const fields: Partial<Doc<'backendServers'>> = { updatedAt: Date.now() };
    if (a.name !== undefined) fields.name = a.name;
    if (a.isActive !== undefined) fields.isActive = a.isActive;
    if (a.priority !== undefined) fields.priority = a.priority;
    if (a.maxKeys !== undefined) fields.maxKeys = a.maxKeys ?? undefined;
    if (a.location !== undefined) fields.location = loc.location;
    if (a.locationLabel !== undefined) fields.locationLabel = loc.locationLabel;
    if (coords.touched) {
      fields.locationLat = coords.locationLat;
      fields.locationLng = coords.locationLng;
    }
    const { limited, ...configPatch } = a;
    fields.config = mergeBackendServerConfig(existing.config, configPatch);
    if (limited) assertLimitedUpdate(existing, fields);
    await ctx.db.patch(existing._id, fields);
    if (positionMoved(existing, coords)) await nodePositionMoved(ctx, existing._id);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'admin.backend_server.upsert',
      targetType: 'backendServer',
      targetId: existing._id,
      payload: { slug: a.slug, backend: a.backend, created: false },
    });
    return {
      ...(await mapBackendServerAt(ctx.db, (await ctx.db.get(existing._id))!)),
      created: false,
    };
  },
});

/**
 * Idempotent slug-addressed delete (for migrate / IaC): a no-op (`deleted:false`)
 * when the slug is absent, so a re-run never errors. Audited — unlike the by-id
 * deleteBackendServer above, since this is the operator-automation path.
 */
export const deleteBackendServerBySlug = internalMutation({
  args: { slug: v.string(), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { slug, actorAdminId }) => {
    const row = await ctx.db
      .query('backendServers')
      .withIndex('by_slug', (q) => q.eq('slug', slug))
      .unique();
    if (!row) return { ok: true as const, deleted: false };
    // The same guards and cleanup as the by-id path (this is the Ansible
    // route; it used to delete unconditionally and orphan every key on the backend).
    await removeBackendServer(ctx, row._id);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.backend_server.delete',
      targetType: 'backendServer',
      targetId: row._id,
      payload: { slug },
    });
    return { ok: true as const, deleted: true };
  },
});

/**
 * Best-effort connectivity check for the connection details the admin pasted
 * (before they save). Routes to the backend type's provider; the secret is a
 * credential (never echoed back, never put in the error: the providers scrub it).
 *
 * With `id` set (editing an EXISTING instance), blank fields fall back to the
 * STORED config so an admin can verify a live instance without retyping its
 * secret — the secret never round-trips to the client either way. Remnawave's
 * stored token is only reused for its stored URL; changing the destination
 * requires an explicitly supplied token.
 */
export const testBackendConnection = internalAction({
  args: {
    backend: backendId,
    id: v.optional(v.id('backendServers')),
    baseUrl: v.optional(v.string()),
    apiToken: v.optional(v.string()),
    apiUrl: v.optional(v.string()),
    websocketEnabled: v.optional(v.boolean()),
    websocketDomain: v.optional(v.union(v.string(), v.null())),
  },
  handler: async (
    ctx,
    a,
  ): Promise<{ ok: true; keyCount: number } | { ok: false; error: string }> => {
    let stored: BackendConfig | null = null;
    if (a.id) {
      const row = await ctx.runQuery(internal.backendServers.getById, { id: a.id });
      if (!row) return { ok: false, error: 'Instance not found' };
      if (row.backend !== a.backend) {
        return { ok: false, error: 'Backend type does not match the stored instance' };
      }
      stored = row.config as BackendConfig;
    }
    let config: BackendConfig;
    if (a.backend === 'remnawave') {
      try {
        config = resolveRemnawaveConfig(
          { baseUrl: a.baseUrl?.trim() ? a.baseUrl : undefined, apiToken: a.apiToken },
          stored?.type === 'remnawave' ? stored : undefined,
        );
      } catch (err) {
        if (err instanceof ConvexError) return { ok: false, error: err.data.message };
        throw err;
      }
    } else {
      const ol = stored?.type === 'outline' ? stored : null;
      const apiUrl = a.apiUrl?.trim() || ol?.apiUrl;
      if (!apiUrl) return { ok: false, error: 'An apiUrl is required' };
      config = {
        type: 'outline',
        apiUrl,
        websocketEnabled: a.websocketEnabled ?? ol?.websocketEnabled ?? false,
        websocketDomain: a.websocketDomain ?? ol?.websocketDomain ?? undefined,
      };
    }
    return PROVIDERS[a.backend].testConnection(config);
  },
});

// === billing (self-service membership) ======================================
// Config edits reuse the appSettings `billing.*` namespace (validated by
// billingConfigWrites); the orders list redacts the opaque ref to a prefix
// (the full ref is the member's poll token) and carries no payer PII.

function mapBillingOrder(o: Doc<'billingOrders'>) {
  return {
    id: o._id as string,
    processor: o.processor,
    channel: o.channel ?? 'web',
    refPrefix: o.opaqueRef.slice(0, 8),
    // Null = an anonymous order (a donation, or a Telegram gift-shop order).
    userId: (o.userId as string | undefined) ?? null,
    status: o.status,
    amountCents: o.amountCents,
    // Fraction of the invoice delivered when the payment arrived short.
    paidRatio: o.paidRatio ?? null,
    // Held because money arrived after the processor reported a failure.
    heldAfterFailure: o.heldAfterFailure === true,
    // What the order buys: own membership, gift codes, or a donation.
    kind: o.kind ?? 'self',
    quantity: o.quantity ?? 1,
    donationCents: o.donationCents ?? 0,
    currency: o.currency,
    // Its value in the billing currency when paid (a Telegram Stars order).
    valueMinor: o.valueMinor ?? null,
    valueCurrency: o.valueCurrency ?? null,
    durationDays: o.durationDays,
    processorRef: o.processorRef ?? null,
    createdAt: iso(o._creationTime),
    paidAt: o.paidAt != null ? iso(o.paidAt) : null,
  };
}

type BillingOrderStatus = Doc<'billingOrders'>['status'];
const BILLING_ORDER_STATUSES = new Set<string>([
  'pending',
  'confirming',
  'paid',
  'failed',
  'expired',
  'underpaid',
] satisfies BillingOrderStatus[]);
// Held underpaid orders counted for the Admin → Billing banner (read "50+").
const UNDERPAID_COUNT_CAP = 51;

// Paid orders one revenue page reads, and the pages one series reads (current +
// previous range combined). A page is its own query, far under the 8 MiB a
// single query may read (docs/project-inventory.md "Read-limit rule"); past the
// page budget the response flags `truncated` instead of under-counting.
const REVENUE_PAGE = 2_000;
const REVENUE_MAX_PAGES = 100;

/** One page's share of the revenue series: sums only, so pages add up exactly. */
interface RevenuePart {
  currency: string;
  membershipCents: number;
  giftCents: number;
  donationCents: number;
  orders: number;
  previousTotalCents: number;
  otherCurrencyOrders: number;
  convertedOrders: number;
  /** [bucket index, membership, gift, donation] for the current range. */
  buckets: [number, number, number, number][];
}

/**
 * One page of paid orders inside [prevSince, until), newest settle time first,
 * folded into sums. Scanned on the settle-time index so the budget bounds the
 * SELECTED range: an old custom range still finds its orders, and when
 * `truncated` fires, narrowing the range genuinely helps. (Rows without paidAt
 * sort below the range start and never match.)
 */
export const billingRevenuePage = internalQuery({
  args: {
    since: v.number(),
    until: v.number(),
    prevSince: v.number(),
    bucketMs: v.number(),
    /** The chart's currency, fixed by the first page (absent: the configured one). */
    currency: v.optional(v.string()),
    cursor: v.union(v.string(), v.null()),
    numItems: v.optional(v.number()),
  },
  handler: async (ctx, a) => {
    const currency = a.currency ?? (await resolveBillingConfig(ctx.db)).currency;
    const res = await ctx.db
      .query('billingOrders')
      .withIndex('by_status_paidAt', (q) =>
        q.eq('status', 'paid').gte('paidAt', a.prevSince).lt('paidAt', a.until),
      )
      .order('desc')
      .paginate({
        cursor: a.cursor,
        numItems: Math.min(Math.max(a.numItems ?? REVENUE_PAGE, 1), REVENUE_PAGE),
      });
    const part: RevenuePart = {
      currency,
      membershipCents: 0,
      giftCents: 0,
      donationCents: 0,
      orders: 0,
      previousTotalCents: 0,
      otherCurrencyOrders: 0,
      convertedOrders: 0,
      buckets: [],
    };
    const buckets = new Map<number, [number, number, number, number]>();
    for (const o of res.page) {
      // One chart, one unit: only amounts in the CONFIGURED currency are summed.
      // Minor units of different currencies must never share a total, so an
      // order paid in another unit counts only through the value it recorded in
      // this currency when it was paid (a Telegram Stars order); the rest
      // (orders settled under an older billing currency) are counted out
      // separately and surfaced instead of being silently mislabeled.
      let amount: number;
      let converted = false;
      if (o.currency === currency) amount = o.amountCents;
      else if (o.valueCurrency === currency && o.valueMinor !== undefined) {
        amount = o.valueMinor;
        converted = true;
      } else {
        part.otherCurrencyOrders++;
        continue;
      }
      const paidAt = o.paidAt as number;
      if (paidAt < a.since) {
        part.previousTotalCents += amount;
        continue;
      }
      // `amount` is the order in the chart's currency. A converted order (paid
      // in Stars) never carries a donation, so its donation share is 0.
      const donation = converted
        ? 0
        : o.kind === 'donation'
          ? o.amountCents
          : (o.donationCents ?? 0);
      const rest = Math.max(0, amount - donation);
      const membership = o.kind === 'gift' || o.kind === 'donation' ? 0 : rest;
      const gift = o.kind === 'gift' ? rest : 0;
      part.orders++;
      if (converted) part.convertedOrders++;
      part.membershipCents += membership;
      part.giftCents += gift;
      part.donationCents += donation;
      const i = Math.floor((paidAt - a.since) / a.bucketMs);
      const b = buckets.get(i) ?? [i, 0, 0, 0];
      b[1] += membership;
      b[2] += gift;
      b[3] += donation;
      buckets.set(i, b);
    }
    part.buckets = [...buckets.values()];
    return { part, continueCursor: res.continueCursor, isDone: res.isDone };
  },
});

/**
 * Revenue over time for the Admin → Billing chart: paid orders bucketed by
 * `paidAt` (hourly ≤ 3 days, else daily, aligned to the range start), split
 * into the three income kinds — membership (self), gift codes, and donations.
 * A membership/gift order's optional donation add-on counts toward donations,
 * not the membership line, so the donation series is the pool's actual income.
 * Cents only; no user data (the orders list is the per-order view). An action
 * adding up `billingRevenuePage`s, so a busy range can never cross the
 * per-query read limit and fail as a bare "Server Error".
 */
export const billingRevenueSeries = internalAction({
  args: {
    windowMs: v.optional(v.number()),
    sinceMs: v.optional(v.number()),
    untilMs: v.optional(v.number()),
    /** Tests only: a smaller page, to exercise the paging. */
    pageSize: v.optional(v.number()),
  },
  handler: async (ctx, a) => {
    const { since, until, prevSince, bucketMs } = resolveRange(a);
    const n = Math.ceil((until - since) / bucketMs);
    const buckets = Array.from({ length: n }, (_, i) => ({
      start: since + i * bucketMs,
      membershipCents: 0,
      giftCents: 0,
      donationCents: 0,
    }));
    const totals = { membershipCents: 0, giftCents: 0, donationCents: 0, orders: 0 };
    let previousTotalCents = 0;
    let otherCurrencyOrders = 0;
    let convertedOrders = 0;
    let currency: string | undefined;
    let cursor: string | null = null;
    let truncated = false;
    for (let page = 0; ; page++) {
      if (page >= REVENUE_MAX_PAGES) {
        truncated = true;
        break;
      }
      const res: { part: RevenuePart; continueCursor: string; isDone: boolean } =
        await ctx.runQuery(internal.adminApi.billingRevenuePage, {
          since,
          until,
          prevSince,
          bucketMs,
          cursor,
          ...(currency !== undefined ? { currency } : {}),
          ...(a.pageSize !== undefined ? { numItems: a.pageSize } : {}),
        });
      const { part } = res;
      currency = part.currency;
      totals.membershipCents += part.membershipCents;
      totals.giftCents += part.giftCents;
      totals.donationCents += part.donationCents;
      totals.orders += part.orders;
      previousTotalCents += part.previousTotalCents;
      otherCurrencyOrders += part.otherCurrencyOrders;
      convertedOrders += part.convertedOrders;
      for (const [i, membership, gift, donation] of part.buckets) {
        const b = buckets[i];
        if (!b) continue;
        b.membershipCents += membership;
        b.giftCents += gift;
        b.donationCents += donation;
      }
      if (res.isDone) break;
      cursor = res.continueCursor;
    }

    return {
      sinceMs: since,
      untilMs: until,
      bucketMs,
      currency: currency as string,
      buckets,
      totals: {
        ...totals,
        totalCents: totals.membershipCents + totals.giftCents + totals.donationCents,
        previousTotalCents,
      },
      otherCurrencyOrders,
      // Orders in the sums at their recorded value (paid in Telegram Stars).
      convertedOrders,
      truncated,
    };
  },
});

/** Admin billing overview: the resolved config + a keyset page of recent orders. */
export const billingOverview = internalQuery({
  args: {
    cursor: v.optional(v.string()),
    limit: v.optional(v.number()),
    status: v.optional(v.string()),
  },
  handler: async (ctx, { cursor, limit, status }) => {
    const config = await resolveBillingConfig(ctx.db);
    // Credential status as booleans + the non-secret URLs — never the values.
    const secretStatus = processorSecretStatus(await resolveProcessorSecrets(ctx.db));
    const pageSize = Math.min(Math.max(limit ?? 50, 1), 200);
    const useStatus = status && BILLING_ORDER_STATUSES.has(status);
    const qry = useStatus
      ? ctx.db
          .query('billingOrders')
          .withIndex('by_status', (q) => q.eq('status', status as BillingOrderStatus))
          .order('desc')
      : ctx.db.query('billingOrders').order('desc');
    // paginate()'s compound (_creationTime,_id) cursor avoids the ms-collision skip
    // the hand-rolled _creationTime keyset had at a page boundary. (Review P2.)
    const res = await qry.paginate({ cursor: cursor ?? null, numItems: pageSize });
    // Enrich each row with the buyer's non-secret support id ("who donated"),
    // resolved per page (≤200 rows) — never the account number.
    const orders = await Promise.all(
      res.page.map(async (o) => {
        // Anonymous donation orders have no buyer row (userHandle stays null).
        const u = o.userId ? await ctx.db.get(o.userId) : null;
        return { ...mapBillingOrder(o), userHandle: u?.supportId ?? null };
      }),
    );
    // Failed webhook claims = a paid-but-ungranted order once the sender's
    // retries run out. Newest 10 listed; the count is capped at 11 (read
    // "10+" — a full collect() here 500'd the page on a broken-webhook pile).
    const failedRows = await ctx.db
      .query('webhookEvents')
      .withIndex('by_status', (q) => q.eq('status', 'failed'))
      .order('desc')
      .take(11);
    const failedWebhooks = {
      count: failedRows.length,
      recent: failedRows.slice(0, 10).map((w) => ({
        eventId: w.eventId,
        source: w.source,
        at: iso(w._creationTime),
      })),
    };
    // Payments that arrived short beyond the tolerance: money in, nothing
    // granted until the operator resolves them. Never swept, so count them.
    const underpaidRows = await ctx.db
      .query('billingOrders')
      .withIndex('by_status', (q) => q.eq('status', 'underpaid'))
      .take(UNDERPAID_COUNT_CAP);
    return {
      config,
      secretStatus,
      orders,
      failedWebhooks,
      underpaidOrders: { count: underpaidRows.length },
      nextCursor: res.isDone ? null : res.continueCursor,
    };
  },
});

/**
 * Admin: patch the billing config + processor credentials (partial). Config
 * fields are validated/sanitized; secret fields are write-only (a blank box is
 * left unchanged). Audited per key (the key NAME, never the secret value).
 */
export const setBillingConfig = internalMutation({
  args: { patch: v.any(), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { patch, actorAdminId }) => {
    let configWrites: Array<{ key: string; value: string }>;
    let secretWrites: Array<{ key: string; value: string }>;
    try {
      configWrites = billingConfigWrites(patch);
      secretWrites = await billingSecretWrites(ctx.db, patch);
    } catch (e) {
      throw new ConvexError({
        code: 'validation',
        message: e instanceof Error ? e.message : 'invalid billing config',
      });
    }
    // publicBaseUrl included: it builds the IPN and post-payment redirect URLs.
    if (!actorAdminId && secretWrites.length > 0) {
      throw new ConvexError({
        code: 'auth.forbidden',
        message: 'Changing processor credentials and endpoints requires an admin session',
      });
    }
    // Prices, the tier sold, the currency and what a payment buys: a token
    // (no actorAdminId) may not change them. The whole patch is refused.
    if (!actorAdminId && configWrites.some((w) => BILLING_SESSION_ONLY_KEYS.has(w.key))) {
      throw new ConvexError({
        code: 'auth.forbidden',
        message: 'Changing prices, the membership tier or the currency requires an admin session',
      });
    }
    const writes = [...configWrites, ...secretWrites];
    if (writes.length === 0) {
      throw new ConvexError({ code: 'validation', message: 'no recognized billing fields' });
    }
    for (const { key, value } of writes) {
      await upsertSetting(ctx, key, value, actorAdminId);
      await writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: actorAdminId,
        action: 'billing.config.update',
        targetType: 'billing_config',
        targetId: key,
        payload: { key },
      });
    }
    const config = await resolveBillingConfig(ctx.db);
    // Direct checkout from the account's coin list: fill / refresh the cached
    // list now rather than at the next hourly tick, so switching it on works at once.
    const np = config.direct.nowpayments;
    if (np.style === 'direct' && np.source === 'account') {
      await ctx.scheduler.runAfter(0, internal.billing.refreshAccountCoins, {});
    }
    const secretStatus = processorSecretStatus(await resolveProcessorSecrets(ctx.db));
    return { config, secretStatus };
  },
});

// === status / dashboard =====================================================

/**
 * Shared operator status snapshot — feeds BOTH the admin landing dashboard and
 * an Ansible post-deploy health-gate (scope `admin:status:read`). Read-only and
 * non-secret: counts + health booleans only, never a backend `config`.
 */
export const statusSummary = internalQuery({
  args: {},
  handler: async (ctx) => {
    const now = Date.now();
    const FRESH_MS = 30 * 60_000; // mirrors the backendServers pool freshness window

    // Users tallied by status via the maintained counter (statusCounters.ts) —
    // bumped on every status transition + reconciled daily — so this is O(1)
    // instead of the former O(users) collect() that 500-ed the /status health-gate
    // once the user base passed Convex's per-query read limit (M2 / WS3).
    const counts = await readUserCounts(ctx.db);
    const usersByStatus = {
      active: counts.active,
      grace: counts.grace,
      disabled: counts.disabled,
      deleted: counts.deleted,
      inactive: counts.inactive,
    };
    const backendDrift = counts.backendDrift;

    // Backends are small + admin-managed. Health + key counts only; never config.
    const serverRows = await ctx.db.query('backendServers').collect();
    const [keyCounts, healthById, nodeRows] = await Promise.all([
      keyCountsOf(ctx.db, serverRows),
      healthOf(ctx.db, serverRows),
      ctx.db.query('backendNodeInventory').collect(),
    ]);
    const healthOfRow = (s: Doc<'backendServers'>) => healthById.get(s._id)!;
    const backends = serverRows
      .sort((a, b) => a.priority - b.priority)
      .map((s) => {
        const h = healthOfRow(s);
        const nodes =
          h.fleetStats &&
          fleetNodeCounts(
            nodeRows.filter((n) => n.backendServerId === s._id),
            h.fleetStats.nodesTotal,
            now,
          );
        return {
          slug: s.slug,
          backend: s.backend,
          isActive: s.isActive,
          keyCount: keyCounts.get(s._id) ?? 0,
          healthy: h.lastHealthOkAt != null && now - h.lastHealthOkAt < FRESH_MS,
          lastHealthOkAt: h.lastHealthOkAt != null ? iso(h.lastHealthOkAt) : null,
          lastHealthRttMs: h.lastHealthRttMs ?? null,
          // Read-only fleet observability, cached by the healthcheck cron (null until
          // the first successful fetch / for backends without a fleet, e.g. Outline).
          // The node counts come from the node inventory; null = unknown.
          fleetStats: h.fleetStats
            ? {
                ...h.fleetStats,
                nodesOnline: nodes?.online ?? null,
                nodesTotal: nodes?.total ?? null,
              }
            : null,
        };
      });
    const activeBackends = backends.filter((b) => b.isActive);

    // Cron freshness: the newest successful healthcheck across ACTIVE backends vs
    // the 10-min cron cadence. Stale ⇒ the backend-healthcheck cron (or the
    // backends themselves) may be wedged. lastHealthOkAt is the only cron-stamped
    // signal we have, so it doubles as a liveness proxy for that cron.
    const lastOkMs = serverRows
      .filter((s) => s.isActive && healthOfRow(s).lastHealthOkAt != null)
      .reduce<number | null>((max, s) => {
        const okAt = healthOfRow(s).lastHealthOkAt!;
        return max == null || okAt > max ? okAt : max;
      }, null);

    // Per-cron liveness (W4-B4): join the heartbeat rows against the known cron
    // cadences (CRON_META). `pending` = never observed since heartbeats shipped;
    // `stale` = overdue past ~1.5 cadences. Stamped at each job's run START, so
    // this is a pure "is the scheduler firing it?" signal — independent of the
    // job's own success (which surfaces via drift / healthcheck freshness).
    const hbByName = new Map(
      (await ctx.db.query('cronHeartbeats').collect()).map((h) => [h.name, h]),
    );
    const crons = CRON_META.map((c) => {
      const hb = hbByName.get(c.name);
      const lastRunAt = hb?.lastRunAt ?? null;
      const ageMs = lastRunAt != null ? now - lastRunAt : null;
      const state: 'ok' | 'stale' | 'pending' =
        lastRunAt == null ? 'pending' : ageMs! > cronStaleAfterMs(c.everyMs) ? 'stale' : 'ok';
      return {
        name: c.name,
        description: c.description,
        everyMs: c.everyMs,
        state,
        lastRunAt: lastRunAt != null ? iso(lastRunAt) : null,
        ageSeconds: ageMs != null ? Math.max(0, Math.round(ageMs / 1000)) : null,
        runCount: hb?.runCount ?? 0,
        // Outcome tracking (action crons): the start-stamp alone can't tell a
        // firing-but-throwing job from a healthy one. `lastError` is cleared on
        // the next success; a stale `lastOkAt` behind a fresh `lastRunAt` means
        // "the cron fires but the work fails every run".
        lastOkAt: hb?.lastOkAt != null ? iso(hb.lastOkAt) : null,
        lastError: hb?.lastError ?? null,
        failing: hb?.lastError != null,
      };
    });
    const cronsStale = crons.filter((c) => c.state === 'stale').length;

    // PoP enrollment readiness (the POP_REQUIRED enforcement flip). Enforcement
    // rejects ONLY cookie-only (unbound) sessions — a bound session is always
    // verified regardless of the flag. So enabling POP_REQUIRED is safe exactly
    // once no active session is unbound (nothing gets logged out). This makes the
    // flip an observed decision instead of a timed guess, and it also surfaces
    // clients that log in but cannot enroll a key (they show as persistent
    // unbound sessions and would be locked out by the flip).
    //
    // Read from the maintained `stats:sessionCounts` counter (statusCounters.ts,
    // bumped at every session insert/delete, rebuilt daily by
    // userStats.reconcileSessionCounts) — the former `.collect()` over live
    // sessions 500-ed this endpoint on prod once it crossed Convex's 32k-document
    // per-execution read limit (2026-09-04). Live to the last login/logout;
    // sessions that silently age past their TTL stay counted until the daily
    // sweep deletes them (bounded overstatement, conservative for readiness).
    // `initialized` is false until the first reconcile has run (first deploy of
    // the counter, or a failed post-deploy reconcile): the figures are then
    // unknown, so readiness fails CLOSED instead of reading zeros as "safe".
    const { counts: sessionCounts, initialized } = await readSessionCounts(ctx.db);
    const unboundMember = sessionCounts.unboundMember;
    const unboundAdmin = sessionCounts.unboundAdmin;
    // Why sessions are created cookie-only (the client-reported reason, last 7
    // UTC days): every member session lives a fixed 30 days, so these are the
    // logins that keep `unbound` above zero, not pre-PoP leftovers.
    const unboundLogins = await readUnboundLogins(ctx.db, now, 7);
    const pop = {
      required: process.env.POP_REQUIRED === 'true',
      initialized,
      activeSessions: sessionCounts.bound + unboundMember + unboundAdmin,
      bound: sessionCounts.bound,
      unbound: unboundMember + unboundAdmin,
      unboundMember,
      unboundAdmin,
      // Nothing relies on cookie-only auth → enabling POP_REQUIRED logs no one out.
      readyToEnable: initialized && unboundMember + unboundAdmin === 0,
      unboundLogins,
    };
    // CDN-blinding HPKE posture (H1): FS_HPKE_REQUIRED rejects unsealed member
    // requests on seal/reveal routes. `required` is the server flag; the SPA
    // must ALSO have been built with the HPKE keys (VITE_FS_SERVER_HPKE_PK/KID)
    // or member clients will be refused — the pairing to check before flipping.
    //
    // FS_HPKE_ADMIN_REQUIRED is the admin-side counterpart (cookie-session CMS
    // callers must seal; `fsv1_` token callers are exempt). Readiness = the CMS
    // has been seen sealing and no admin cookie call the flag would refuse has
    // been seen for ADMIN_UNSEALED_WINDOW_MS (stamped by lib/hpke.ts).
    const adminSealing = await readAdminSealing(ctx.db, now);
    const hpke = {
      required: postureKnob('FS_HPKE_REQUIRED'),
      admin: {
        required: postureKnob('FS_HPKE_ADMIN_REQUIRED'),
        lastSealedAt: adminSealing.lastSealedAt != null ? iso(adminSealing.lastSealedAt) : null,
        lastUnsealedAt:
          adminSealing.lastUnsealedAt != null ? iso(adminSealing.lastUnsealedAt) : null,
        readyToEnable: adminSealing.readyToEnable,
      },
    };
    // Edges (docs/edges.md): the dashboard mini-card figures, plus the
    // Node runtime the "use node" actions run on (recorded by the reconcile
    // cron; the deploy entrypoint enforces the dependency floor).
    const relayRows = await ctx.db.query('relays').collect();
    let relayRotating = 0;
    for (const o of relayRows) {
      if (!o.activeRotationId) continue;
      const r = await ctx.db.get(o.activeRotationId);
      if (r && !['done', 'failed', 'rolled_back', 'quarantined', 'cancelled'].includes(r.phase)) {
        relayRotating++;
      }
    }
    const relays = {
      total: relayRows.length,
      published: relayRows.reduce(
        (n, o) => n + o.publishedEdgeIds.filter((e) => e !== null).length,
        0,
      ),
      suspected: relayRows.filter((o) => o.suspicion?.state === 'suspected').length,
      quarantined: relayRows.filter((o) => !!o.quarantine).length,
      rotating: relayRotating,
    };
    const runtimeRow = await ctx.db
      .query('appState')
      .withIndex('by_key', (q) => q.eq('key', 'edge:runtime'))
      .unique();
    let runtime: { nodeVersion: string | null; checkedAt: string | null } = {
      nodeVersion: null,
      checkedAt: null,
    };
    if (runtimeRow) {
      try {
        const parsed = JSON.parse(runtimeRow.value) as { nodeVersion?: string; at?: number };
        runtime = {
          nodeVersion: parsed.nodeVersion ?? null,
          checkedAt: parsed.at ? iso(parsed.at) : null,
        };
      } catch {
        /* keep nulls */
      }
    }

    return {
      users: usersByStatus,
      backendDrift,
      totals: {
        backends: backends.length,
        activeBackends: activeBackends.length,
        healthyBackends: activeBackends.filter((b) => b.healthy).length,
        keys: serverRows.reduce((n, s) => n + (keyCounts.get(s._id) ?? 0), 0),
      },
      backends,
      healthcheck: {
        ok: lastOkMs != null && now - lastOkMs < FRESH_MS,
        lastOkAt: lastOkMs != null ? iso(lastOkMs) : null,
        staleSeconds: lastOkMs != null ? Math.max(0, Math.round((now - lastOkMs) / 1000)) : null,
      },
      crons,
      cronsStale,
      pop,
      hpke,
      relays,
      runtime,
      // Mirror sync (convex/mirrorCopies.ts): maintained counts + bounded
      // attention reads, never a scan of the ledger or of keys.
      mirrors: await mirrorSyncSummary(ctx.db, now),
      // Test tools this deployment accepts: every admin page says so while on.
      testTools: { blockSimulator: blockSimulatorAllowedIn(process.env) },
      // The deployment's ENVIRONMENT (same default as publicConfig): the
      // dashboard is louder about an open security posture on production.
      environment: process.env.ENVIRONMENT ?? 'production',
      generatedAt: iso(now),
    };
  },
});

// === theme ==================================================================

/** Admin sets the brand theme (preset + optional hue override). Writes the
 *  appSettings `theme.*` namespace + audits; resolveTheme/publicConfig read it
 *  back. Invalid preset → reject; out-of-range hue → null (no override). */
export const setTheme = internalMutation({
  args: {
    preset: v.string(),
    hue: v.union(v.number(), v.null()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { preset, hue, actorAdminId }) => {
    if (!(THEME_PRESET_IDS as readonly string[]).includes(preset)) {
      throw new Error(`unknown theme preset "${preset}"`);
    }
    const cleanHue = sanitizeHue(hue);
    await upsertSetting(ctx, 'theme.preset', JSON.stringify(preset), actorAdminId);
    await upsertSetting(ctx, 'theme.hue', JSON.stringify(cleanHue), actorAdminId);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.theme.change',
      targetType: 'theme',
      payload: { preset, hue: cleanHue },
    });
    return { preset, hue: cleanHue };
  },
});

/**
 * Set the HPKE verification config (V-config): the off-CDN channels shown in the
 * "Verify connection" backend + the master show/hide toggle. Sanitizes each URL
 * (https-only for release/source; .onion for the mirror) so a bad value stores as
 * '' rather than a broken/unsafe link. Audited (URLs are non-secret).
 */
export const setVerification = internalMutation({
  args: {
    showPanel: v.boolean(),
    releaseUrl: v.string(),
    onionAddress: v.string(),
    sourceUrl: v.string(),
    extensionUrl: v.string(),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (
    ctx,
    { showPanel, releaseUrl, onionAddress, sourceUrl, extensionUrl, actorAdminId },
  ) => {
    const clean = {
      showPanel,
      releaseUrl: sanitizeHttpsUrl(releaseUrl),
      onionAddress: sanitizeOnion(onionAddress),
      sourceUrl: sanitizeHttpsUrl(sourceUrl),
      extensionUrl: sanitizeHttpsUrl(extensionUrl),
    };
    await upsertSetting(
      ctx,
      'verification.showPanel',
      JSON.stringify(clean.showPanel),
      actorAdminId,
    );
    await upsertSetting(
      ctx,
      'verification.releaseUrl',
      JSON.stringify(clean.releaseUrl),
      actorAdminId,
    );
    await upsertSetting(
      ctx,
      'verification.onionAddress',
      JSON.stringify(clean.onionAddress),
      actorAdminId,
    );
    await upsertSetting(
      ctx,
      'verification.sourceUrl',
      JSON.stringify(clean.sourceUrl),
      actorAdminId,
    );
    await upsertSetting(
      ctx,
      'verification.extensionUrl',
      JSON.stringify(clean.extensionUrl),
      actorAdminId,
    );
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.verification.change',
      targetType: 'verification',
      payload: clean,
    });
    return clean;
  },
});

/**
 * Set the site-chrome config: the announcement banner (on/off + text), the
 * footer "View source" repo link (on/off + https URL), and the footer ToS /
 * Privacy / transparency-report / social-profile URLs. Sanitizes the text (trim +
 * cap) and each URL (https-only, else '') so a bad value stores harmlessly rather
 * than as a broken/unsafe link. Audited (everything here is non-secret).
 */
export const setSiteConfig = internalMutation({
  args: {
    bannerEnabled: v.boolean(),
    bannerText: v.string(),
    repoEnabled: v.boolean(),
    repoUrl: v.string(),
    tosUrl: v.string(),
    privacyUrl: v.string(),
    transparencyUrl: v.string(),
    socialXUrl: v.string(),
    socialMastodonUrl: v.string(),
    socialBlueskyUrl: v.string(),
    supportEmail: v.string(),
    // Optional (older callers don't send them): the banner's link (https URL +
    // visible label, rendered as an <a> after the text); absent = no change.
    bannerLinkUrl: v.optional(v.string()),
    bannerLinkLabel: v.optional(v.string()),
    // Optional (older callers don't send them): the home hero title/subtitle
    // overrides; absent = no change to the stored value.
    heroTitle: v.optional(v.string()),
    heroSubtitle: v.optional(v.string()),
    // Optional: the rotating hero title variants (empty array = back to the
    // static heroTitle / built-in translated title).
    heroTitles: v.optional(v.array(v.string())),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (
    ctx,
    {
      bannerEnabled,
      bannerText,
      bannerLinkUrl,
      bannerLinkLabel,
      repoEnabled,
      repoUrl,
      tosUrl,
      privacyUrl,
      transparencyUrl,
      socialXUrl,
      socialMastodonUrl,
      socialBlueskyUrl,
      supportEmail,
      heroTitle,
      heroSubtitle,
      heroTitles,
      actorAdminId,
    },
  ) => {
    const clean = {
      bannerEnabled,
      bannerText: sanitizeBannerText(bannerText),
      bannerLinkUrl: sanitizeHttpsUrl(bannerLinkUrl ?? ''),
      bannerLinkLabel: sanitizeBannerText(bannerLinkLabel ?? '', 60),
      repoEnabled,
      repoUrl: sanitizeHttpsUrl(repoUrl),
      tosUrl: sanitizeHttpsUrl(tosUrl),
      privacyUrl: sanitizeHttpsUrl(privacyUrl),
      transparencyUrl: sanitizeHttpsUrl(transparencyUrl),
      socialXUrl: sanitizeHttpsUrl(socialXUrl),
      socialMastodonUrl: sanitizeHttpsUrl(socialMastodonUrl),
      socialBlueskyUrl: sanitizeHttpsUrl(socialBlueskyUrl),
      supportEmail: sanitizeEmail(supportEmail),
      heroTitle: sanitizeBannerText(heroTitle ?? '', 160),
      heroSubtitle: sanitizeBannerText(heroSubtitle ?? '', 500),
      heroTitles: sanitizeHeroTitles(heroTitles ?? []),
    };
    await upsertSetting(
      ctx,
      'site.bannerEnabled',
      JSON.stringify(clean.bannerEnabled),
      actorAdminId,
    );
    await upsertSetting(ctx, 'site.bannerText', JSON.stringify(clean.bannerText), actorAdminId);
    // Banner link is write-only-when-sent (absent preserves the stored value).
    if (bannerLinkUrl !== undefined) {
      await upsertSetting(
        ctx,
        'site.bannerLinkUrl',
        JSON.stringify(clean.bannerLinkUrl),
        actorAdminId,
      );
    }
    if (bannerLinkLabel !== undefined) {
      await upsertSetting(
        ctx,
        'site.bannerLinkLabel',
        JSON.stringify(clean.bannerLinkLabel),
        actorAdminId,
      );
    }
    await upsertSetting(ctx, 'site.repoEnabled', JSON.stringify(clean.repoEnabled), actorAdminId);
    await upsertSetting(ctx, 'site.repoUrl', JSON.stringify(clean.repoUrl), actorAdminId);
    await upsertSetting(ctx, 'site.tosUrl', JSON.stringify(clean.tosUrl), actorAdminId);
    await upsertSetting(ctx, 'site.privacyUrl', JSON.stringify(clean.privacyUrl), actorAdminId);
    await upsertSetting(
      ctx,
      'site.transparencyUrl',
      JSON.stringify(clean.transparencyUrl),
      actorAdminId,
    );
    await upsertSetting(ctx, 'site.socialXUrl', JSON.stringify(clean.socialXUrl), actorAdminId);
    await upsertSetting(
      ctx,
      'site.socialMastodonUrl',
      JSON.stringify(clean.socialMastodonUrl),
      actorAdminId,
    );
    await upsertSetting(
      ctx,
      'site.socialBlueskyUrl',
      JSON.stringify(clean.socialBlueskyUrl),
      actorAdminId,
    );
    await upsertSetting(ctx, 'site.supportEmail', JSON.stringify(clean.supportEmail), actorAdminId);
    // Hero overrides are write-only-when-sent (absent preserves the stored value).
    if (heroTitle !== undefined) {
      await upsertSetting(ctx, 'site.heroTitle', JSON.stringify(clean.heroTitle), actorAdminId);
    }
    if (heroSubtitle !== undefined) {
      await upsertSetting(
        ctx,
        'site.heroSubtitle',
        JSON.stringify(clean.heroSubtitle),
        actorAdminId,
      );
    }
    if (heroTitles !== undefined) {
      await upsertSetting(ctx, 'site.heroTitles', JSON.stringify(clean.heroTitles), actorAdminId);
    }
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.site.change',
      targetType: 'site',
      payload: clean,
    });
    return clean;
  },
});

/**
 * Set the analytics-origin config (self-hosted Umami). Sanitizes the base URL
 * (https-only + SSRF denylist, else '') and website id (UUID, else '') so a
 * bad value stores harmlessly. `umamiUrlHash` is computed by the HTTP caller
 * (truncated sha-256 of the CLEANED url; Web Crypto isn't available in this
 * mutation runtime) and is the only URL-derived value the audit log keeps —
 * the host and website id themselves are never audited (any admin:audit:read
 * token could read them, and a silent repoint must still be detectable).
 */
export const setAnalyticsConfig = internalMutation({
  args: {
    enabled: v.boolean(),
    umamiUrl: v.string(),
    websiteId: v.string(),
    forwardIp: v.boolean(),
    // '' = resolveClientIp; else a fronting-CDN client-IP header name
    // (analytics-only trust). Optional: older callers don't send it.
    ipHeader: v.optional(v.string()),
    // 'full' (payload.ip) | 'coarse' (country+region headers, no IP, no city).
    geoMode: v.optional(v.string()),
    umamiUrlHash: v.string(),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (
    ctx,
    { enabled, umamiUrl, websiteId, forwardIp, ipHeader, geoMode, umamiUrlHash, actorAdminId },
  ) => {
    const clean = {
      enabled,
      umamiUrl: sanitizeUmamiUrl(umamiUrl),
      websiteId: sanitizeWebsiteId(websiteId),
      forwardIp,
      ipHeader: sanitizeIpHeaderName(ipHeader ?? ''),
      geoMode: sanitizeGeoMode(geoMode),
    };
    await upsertSetting(ctx, 'analytics.enabled', JSON.stringify(clean.enabled), actorAdminId);
    await upsertSetting(ctx, 'analytics.umamiUrl', JSON.stringify(clean.umamiUrl), actorAdminId);
    await upsertSetting(ctx, 'analytics.websiteId', JSON.stringify(clean.websiteId), actorAdminId);
    await upsertSetting(ctx, 'analytics.forwardIp', JSON.stringify(clean.forwardIp), actorAdminId);
    await upsertSetting(ctx, 'analytics.ipHeader', JSON.stringify(clean.ipHeader), actorAdminId);
    await upsertSetting(ctx, 'analytics.geoMode', JSON.stringify(clean.geoMode), actorAdminId);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'admin.analytics.change',
      targetType: 'analytics',
      payload: {
        enabled: clean.enabled,
        forwardIp: clean.forwardIp,
        ipHeader: clean.ipHeader,
        geoMode: clean.geoMode,
        umamiUrlHash: clean.umamiUrl === '' ? '' : umamiUrlHash,
        hasWebsiteId: clean.websiteId !== '',
      },
    });
    return clean;
  },
});

// === connection modes ========================================================

/**
 * The admin CMS view of the DB-driven mode catalog: families + leaf modes with
 * full CMS fields (copy, flags, order, backend applicability, builtIn) plus
 * per-(mode, backend) placement SUMMARIES (bound + counts — never a config).
 * CRUD itself lives in convex/connectionModes.ts; the legacy bulk-PATCH shape
 * (connectionModeWrites over appSettings) is gone with the appSettings
 * namespaces.
 */
export const getConnectionModes = internalQuery({
  args: {},
  handler: async (ctx) => {
    const { families, modes, servedByBackend, configuredDefaultId } =
      await resolveCatalogWithAvailability(ctx.db);
    const summaries = await placementSummariesFor(ctx.db, modes, servedByBackend);
    const served = await servedNodeCounts(ctx.db);
    return {
      families: families.map((f) => ({
        id: f.id,
        label: f.label,
        description: f.description,
        audience: f.audience,
        iconId: f.iconId,
        enabled: f.enabled,
        order: f.order,
        builtIn: f.builtIn,
      })),
      modes: modes.map((m) => ({
        id: m.id,
        family: m.family,
        label: m.label,
        description: m.description,
        deliveryStyle: m.deliveryStyle,
        isDefault: m.isDefault,
        // The admin's own pick: differs from isDefault (what new members get)
        // only while no node serves it and another mode can.
        configuredDefault: m.id === configuredDefaultId,
        isFamilyDefault: m.isFamilyDefault,
        isCensorshipRecommended: m.isCensorshipRecommended,
        enabled: m.enabled,
        ownEnabled: m.ownEnabled,
        orphaned: m.orphaned,
        backends: m.backends,
        availableBackends: m.availableBackends,
        order: m.order,
        builtIn: m.builtIn,
        fallbackModeSlug: m.fallbackModeSlug,
        bundleModeSlugs: m.bundleModeSlugs,
        placements: summaries[m.id] ?? [],
        // "Served by N nodes": the nodes a read saw in its pool (lib/remnawavePlacement.ts).
        servedNodes: served.get(m.id)?.nodes ?? 0,
        servedUnknown: served.get(m.id)?.unknown ?? false,
      })),
    };
  },
});

type PlacementSummary = {
  backendId: BackendId;
  bound: boolean;
  boundCount: number;
  /** Bound and a node in the pool: false on a bound pool is why the mode is not offered. */
  hasNode: boolean;
};

/** Per-(mode, backend) placement summaries for the modes given (sizes only). */
async function placementSummariesFor(
  db: DatabaseReader,
  modes: Array<{ id: string; backends: BackendId[] }>,
  servedByBackend: Map<BackendId, Set<string>>,
): Promise<Record<string, PlacementSummary[]>> {
  const countsByBackend = new Map<BackendId, Record<string, number>>();
  const out: Record<string, PlacementSummary[]> = {};
  for (const m of modes) {
    out[m.id] = [];
    for (const b of m.backends) {
      if (!CAPABILITIES[b].placement) continue;
      let counts = countsByBackend.get(b);
      if (!counts) {
        counts = await resolverFor(b).boundCounts(db);
        countsByBackend.set(b, counts);
      }
      const n = counts[m.id] ?? 0;
      out[m.id]!.push({
        backendId: b,
        bound: n > 0,
        boundCount: n,
        hasNode: n > 0 && (servedByBackend.get(b)?.has(m.id) ?? false),
      });
    }
  }
  return out;
}
