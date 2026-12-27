import { z } from 'zod';
import { MIRROR_FORMATS } from '../mirrorFormats';
import {
  AUTO_REFRESH_VALUES,
  CLIENT_GUIDANCE_FIELDS,
  type ClientGuidanceField,
} from '../clientRecommendation';
import { UserStatus } from './common';
import { BackendId } from './backends';
import { TierFeatureSchema } from './tierFeatures';

export const TrafficStrategy = z.enum(['NO_RESET', 'DAY', 'WEEK', 'MONTH']);
export type TrafficStrategy = z.infer<typeof TrafficStrategy>;

// BackendId is defined once in ./backends (the BACKEND_IDS source of truth) and
// re-exported here for the admin/account/subscription contracts that use it.
export { BackendId };

export const TierAdmin = z.object({
  // Convex document ids are opaque strings (was an integer PK under SQLite).
  id: z.string(),
  slug: z.string().min(1).max(64),
  name: z.string().min(1).max(128),
  description: z.string().nullable(),
  backend: BackendId,
  monthlyTrafficGb: z.number().int().nonnegative(),
  /**
   * Per-user speed cap in Mbps, 0 = unlimited (server bound 100000). Stored
   * only: no backend can apply it yet (capabilities.speedLimit).
   */
  speedLimitMbps: z.number().int().nonnegative().max(100_000).optional().default(0),
  deviceLimit: z.number().int().nonnegative(),
  hwidLimit: z.number().int().nonnegative(),
  hwidEnabled: z.boolean(),
  trafficStrategy: TrafficStrategy,
  /**
   * Cross-backend peer group: tiers sharing this key are "the same tier" on
   * their backends (account.switchBackend). Symmetric and N-ary. Free tiers
   * auto-peer via the per-backend default-free row and leave this null.
   */
  peerGroup: z.string().nullable().optional().default(null),
  /** DEPRECATED pairwise link, superseded by peerGroup (read-fallback only). */
  peerTierId: z.string().nullable(),
  isDefaultFree: z.boolean(),
  isActive: z.boolean(),
  priority: z.number().int(),
  expirationDaysAfterMembershipLapse: z.number().int().nonnegative(),
  /**
   * May members on this tier move their key to another location ("Switch
   * location")? Resolved: an unset tier reads paid = yes, default-free = no.
   */
  canSwitchLocation: z.boolean().optional().default(false),
  /** Plan-card feature lines, resolved (the defaults while none are set). */
  features: z.array(TierFeatureSchema).optional().default([]),
  /** True while the tier shows the built-in defaults (no list saved). */
  featuresDefault: z.boolean().optional().default(true),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
export type TierAdmin = z.infer<typeof TierAdmin>;

export const TierUpsert = TierAdmin.omit({
  id: true,
  createdAt: true,
  updatedAt: true,
  featuresDefault: true,
}).extend({
  /** null = back to the built-in defaults. */
  features: z.array(TierFeatureSchema).nullable().optional(),
});
export type TierUpsert = z.infer<typeof TierUpsert>;

export const UserAdmin = z.object({
  id: z.string(),
  /**
   * First 4 digits of the member's account number. Non-secret and
   * admin-searchable (a full number is never exposed). Null until issuance
   * mints one. This is the only human-readable handle for an anonymous member.
   */
  accountIdPrefix: z.string().nullable(),
  /**
   * W3: the member's non-secret `FS-XXXX-XXXX` support handle (null until
   * backfilled). The primary human-readable id for support — collision-free,
   * unlike the 4-digit prefix.
   */
  supportId: z.string().nullable(),
  status: UserStatus,
  // Admin-controlled free text (see common.ts); not the narrower TierSlug enum.
  tierSlug: z.string(),
  membershipExpiresAt: z.string().datetime().nullable(),
  /** Backend-agnostic primary id of the user's current subscription. */
  backendUserId: z.string().nullable(),
  /** Which backend the subscription lives in, if any. */
  backend: BackendId.nullable(),
  /**
   * Set when the last backend push for this user failed and hasn't since
   * recovered (a tier propagation that never reached the panel, or a disable the
   * key ignored). Null = in sync. Surfaces as the "backend drift" badge.
   * Optional (additive): tolerated absent so a client built ahead of the backend
   * deploy still parses the response — it just shows no drift until both are live.
   */
  backendPushFailedAt: z.string().datetime().nullable().optional(),
  createdAt: z.string().datetime(),
});
export type UserAdmin = z.infer<typeof UserAdmin>;

export const UserSearchQuery = z.object({
  q: z.string().optional(),
  status: UserStatus.optional(),
  tier: z.string().optional(),
  // Restrict to users with unresolved backend push-drift.
  drift: z.coerce.boolean().optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  cursor: z.string().optional(),
});
export type UserSearchQuery = z.infer<typeof UserSearchQuery>;

/**
 * Live backend state for one user (the admin per-user detail expander). `state`
 * is null when the user has no subscription or the backend was unreachable. The
 * live `status` here is compared against the user's LOCAL status to spot drift.
 */
export const AdminUserBackendState = z.object({
  state: z
    .object({
      status: z.enum(['active', 'disabled', 'limited', 'expired', 'unknown']),
      trafficLimitBytes: z.number().nullable(),
      usedTrafficBytes: z.number(),
      trafficLimitStrategy: z.enum(['NO_RESET', 'DAY', 'WEEK', 'MONTH']).nullable(),
      lastTrafficResetAt: z.string().nullable(),
      // Panel-side "last seen online" (nullish: additive field, so a client
      // built ahead of the server redeploy still parses).
      onlineAt: z.string().nullish(),
      devices: z.array(
        z.object({
          hwid: z.string(),
          platform: z.string().nullable(),
          deviceModel: z.string().nullable(),
          firstSeenAt: z.string().nullable(),
          lastSeenAt: z.string().nullable(),
        }),
      ),
    })
    .nullable(),
});
export type AdminUserBackendState = z.infer<typeof AdminUserBackendState>;

export const AuditEntry = z.object({
  id: z.string(),
  actorType: z.enum(['system', 'admin', 'member', 'anonymous', 'webhook']),
  actorId: z.string().nullable(),
  action: z.string(),
  targetType: z.string().nullable(),
  targetId: z.string().nullable(),
  payload: z.unknown().nullable(),
  requestId: z.string().nullable(),
  createdAt: z.string().datetime(),
});
export type AuditEntry = z.infer<typeof AuditEntry>;

/**
 * App settings exposed via the admin API. Server-side, each key has its own
 * Zod schema; see `src/server/services/app-settings.ts`. This contract is
 * intentionally loose so the SPA can render unknown future keys generically.
 */
export const AppSettingsRecord = z.record(z.string(), z.unknown());
export type AppSettingsRecord = z.infer<typeof AppSettingsRecord>;

/**
 * A backend instance (one deployed proxy server of any type) as exposed to the
 * admin CMS. Secrets are never round-tripped: the per-type config summary masks
 * them (Outline's apiUrl path is redacted; Remnawave's token is reported only as
 * `apiTokenSet`). Admins submit the full secret on create/edit and the server
 * stores it; they never read it back.
 */
const RemnawaveConfigSummary = z.object({
  type: z.literal('remnawave'),
  baseUrl: z.string(),
  apiTokenSet: z.boolean(),
});
const OutlineConfigSummary = z.object({
  type: z.literal('outline'),
  apiUrlMasked: z.string(),
  websocketEnabled: z.boolean(),
  websocketDomain: z.string().nullable(),
  prometheusUrl: z.string().nullable(),
});

export const BackendServerAdmin = z.object({
  id: z.string(),
  backend: BackendId,
  name: z.string().min(1).max(128),
  slug: z.string().min(1).max(64),
  // Member-facing node location: a short code ("MCI") + display label
  // ("Kansas City, MO"). null = not part of the member location picker.
  // Optional/defaulted for forward-compat with older servers.
  location: z.string().nullable().optional().default(null),
  locationLabel: z.string().nullable().optional().default(null),
  // Coarse map coordinates for the location's dot on the member map. Set and
  // cleared as a pair; null = no dot. Optional for forward-compat.
  locationLat: z.number().nullable().optional().default(null),
  locationLng: z.number().nullable().optional().default(null),
  // Tiers allowed a key here (tier ids); [] = every tier. A hard issuance
  // filter: a members-only location never takes a free key.
  allowedTierIds: z.array(z.string()).optional().default([]),
  isActive: z.boolean(),
  priority: z.number().int(),
  keyCount: z.number().int().nonnegative(),
  // Hard capacity cap: at keyCount >= maxKeys the instance is skipped at
  // issuance. null = uncapped. Optional for forward-compat with older servers.
  maxKeys: z.number().int().positive().nullable().optional().default(null),
  lastHealthOkAt: z.string().datetime().nullable(),
  lastHealthRttMs: z.number().nonnegative().nullable(),
  config: z.discriminatedUnion('type', [RemnawaveConfigSummary, OutlineConfigSummary]),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
export type BackendServerAdmin = z.infer<typeof BackendServerAdmin>;

/**
 * Create/edit input. Secret-bearing fields (apiToken, apiUrl) are required on
 * create and optional on edit (sent only to rotate the secret). The server
 * validates the required-per-type combination; `backend` is immutable on edit.
 */
export const BackendServerUpsert = z.object({
  backend: BackendId,
  name: z.string().min(1).max(128),
  slug: z.string().min(1).max(64),
  // Node location code + label; null/blank clears, absent keeps the current.
  location: z.string().max(16).nullable().optional(),
  locationLabel: z.string().max(64).nullable().optional(),
  // Map coordinates: both set (city-level is enough) or both null to clear.
  locationLat: z.number().min(-90).max(90).nullable().optional(),
  locationLng: z.number().min(-180).max(180).nullable().optional(),
  // Tiers allowed a key here; null or [] = every tier, absent keeps the current.
  allowedTierIds: z.array(z.string()).max(32).nullable().optional(),
  isActive: z.boolean().default(true),
  priority: z.number().int().default(0),
  // Capacity cap: positive integer; null clears, absent keeps the current cap.
  maxKeys: z.number().int().positive().nullable().optional(),
  // Remnawave instance:
  baseUrl: z.string().url().optional(),
  apiToken: z.string().min(1).optional(),
  // Outline instance:
  apiUrl: z.string().url().optional(),
  websocketEnabled: z.boolean().optional(),
  websocketDomain: z.string().nullable().optional(),
  prometheusUrl: z.string().nullable().optional(),
});
export type BackendServerUpsert = z.infer<typeof BackendServerUpsert>;

// --- S3 mirror providers (subscription mirrors, Admin → Storage) ------------

/**
 * One mirror-provider row (GET /api/v1/admin/mirror-providers). The secret
 * (`secretAccessKey`) is NEVER returned — only `secretAccessKeySet`. `accessKeyId`
 * is the public half of the keypair (shown).
 */
export const MirrorProviderAdmin = z.object({
  id: z.string(),
  name: z.string().min(1).max(64),
  endpoint: z.string(),
  bucket: z.string(),
  publicUrl: z.string(),
  region: z.string(),
  accessKeyId: z.string(),
  secretAccessKeySet: z.boolean(),
  /** ISO-3166-1 alpha-2 codes this provider is preferred for (empty = global fallback). */
  countryCodes: z.array(z.string()),
  isActive: z.boolean(),
  priority: z.number().int(),
  /** Members' mirrors on it (exact up to the cap; `mirrorsCapped` = more). Additive. */
  mirrors: z.number().int().nonnegative().default(0),
  mirrorsCapped: z.boolean().default(false),
  /** Being removed: its mirrors are being withdrawn before the row goes. Additive. */
  removing: z.boolean().default(false),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
export type MirrorProviderAdmin = z.infer<typeof MirrorProviderAdmin>;

/** POST /api/v1/admin/mirror-providers/test-connection. */
export const MirrorProviderTestResult = z.union([
  z.object({
    ok: z.literal(true),
    /** The health object read back through the public URL: null = no public URL given. Additive. */
    publicRead: z.enum(['ok', 'unreadable', 'mismatch']).nullable().default(null),
    /** Whether the public URL lists the bucket's objects to anyone (it must not). Additive. */
    publicList: z.enum(['listable', 'private']).nullable().default(null),
  }),
  z.object({ ok: z.literal(false), error: z.string() }),
]);
export type MirrorProviderTestResult = z.infer<typeof MirrorProviderTestResult>;

/** DELETE /api/v1/admin/mirror-providers/{id}: `removing` = its mirrors are being withdrawn first. */
export const MirrorProviderRemoveResult = z.object({
  ok: z.boolean(),
  removing: z.boolean().default(false),
});

// --- mirror sync (the ledger: one copy = one member's mirror on one provider) ---

export const MirrorCopyState = z.enum(['in_sync', 'stale', 'failing', 'never']);
export type MirrorCopyState = z.infer<typeof MirrorCopyState>;

const MirrorAttentionCount = z.object({
  count: z.number().int().nonnegative(),
  capped: z.boolean(),
  oldest: z.number().nullable(),
});

/** Mirror sync figures (dashboard + Admin -> Storage): counts, attention past the bound, the pass. */
export const MirrorSyncSummary = z.object({
  counts: z.object({
    inSync: z.number().int().nonnegative(),
    stale: z.number().int().nonnegative(),
    failing: z.number().int().nonnegative(),
    never: z.number().int().nonnegative(),
    total: z.number().int().nonnegative(),
  }),
  initialized: z.boolean(),
  attentionAfterMs: z.number(),
  checkOverdueMs: z.number(),
  overdue: z.object({
    stale: MirrorAttentionCount,
    failing: MirrorAttentionCount,
    never: MirrorAttentionCount,
    unchecked: MirrorAttentionCount,
  }),
  attention: z.boolean(),
  pass: z.object({ running: z.boolean(), at: z.number().nullable() }),
});
export type MirrorSyncSummary = z.infer<typeof MirrorSyncSummary>;

/**
 * One copy's sync detail. Hash prefixes only; never the object path or URL, and
 * no member or key identifier (`id` is the copy's, the re-check's handle).
 */
export const MirrorCopyAdmin = z.object({
  id: z.string(),
  provider: z.string(),
  state: MirrorCopyState,
  reason: z.string().nullable(),
  since: z.number(),
  checkedAt: z.number().nullable(),
  syncedAt: z.number().nullable(),
  uploadedAt: z.number().nullable(),
  verifiedAt: z.number().nullable(),
  verify: z.enum(['match', 'mismatch', 'missing', 'unreachable']).nullable(),
  failures: z.number().int().nonnegative(),
  lastError: z.string().nullable(),
  lastErrorAt: z.number().nullable(),
  objectHash: z.string().nullable(),
  servedHash: z.string().nullable(),
  matches: z.boolean(),
  servedEpoch: z.number().nullable(),
  stub: z.boolean(),
});
export type MirrorCopyAdmin = z.infer<typeof MirrorCopyAdmin>;

/** GET /api/v1/admin/mirror-sync. */
export const MirrorSyncResponse = z.object({
  summary: MirrorSyncSummary,
  page: z.array(MirrorCopyAdmin),
  isDone: z.boolean(),
  continueCursor: z.string(),
});
export type MirrorSyncResponse = z.infer<typeof MirrorSyncResponse>;

/**
 * Create/edit input. `secretAccessKey` is required on create, optional on edit
 * (sent only to rotate it — a blank field keeps the stored secret server-side).
 */
export const MirrorProviderUpsert = z.object({
  name: z.string().min(1).max(64),
  endpoint: z.string().min(1),
  bucket: z.string().min(1),
  publicUrl: z.string().min(1),
  region: z.string().optional(),
  accessKeyId: z.string().min(1).optional(),
  secretAccessKey: z.string().min(1).optional(),
  /** ISO-3166-1 alpha-2 codes this provider is preferred for (empty = global fallback). */
  countryCodes: z.array(z.string()).optional(),
  isActive: z.boolean().default(true),
  priority: z.number().int().default(0),
});
export type MirrorProviderUpsert = z.infer<typeof MirrorProviderUpsert>;

// --- recommended client apps (CMS-managed "set up your app" catalog) ---

const InstallUrlsInput = z.object({
  android: z.string().optional(),
  ios: z.string().optional(),
  windows: z.string().optional(),
  desktop: z.string().optional(),
});

/** One row in the clients list (GET /api/v1/admin/clients). No secrets. */
export const ClientAdmin = z.object({
  id: z.string(),
  name: z.string().min(1).max(64),
  platforms: z.array(z.string()),
  backends: z.array(BackendId),
  homepageUrl: z.string(),
  /** A platform's own install page (a store listing); null = the homepage everywhere.
   *  Defaulted for skew. */
  installUrls: InstallUrlsInput.nullable().optional().default(null),
  /** Countries whose App Store lacks the app (src/shared/appStores.ts); null =
   *  the default app's own list. Defaulted for skew. */
  appStoreMissing: z.array(z.string()).nullable().optional().default(null),
  /** An appLinks deep-link builder id, or null = manual / QR import only. */
  schemeId: z.string().nullable(),
  hwid: z.boolean(),
  /** Open-source signal: OSS apps get a badge + rank ahead of proprietary ones. */
  openSource: z.boolean(),
  license: z.string().nullable(),
  sourceUrl: z.string().nullable(),
  /** Ease-of-use rating: sorts within each OSS group (easier first) + drives a
   *  badge. null = unrated (treated as 'moderate'). */
  easeOfUse: z.enum(['easy', 'moderate', 'advanced']).nullable().optional().default(null),
  /** Verified IPv6-through-tunnel behavior: true works / false IPv4-only /
   *  null untested. Defaulted for skew. */
  ipv6: z.boolean().nullable().optional().default(null),
  /** XHTTP under REALITY as FCP delivers it to the app: true works / false
   *  can't (hidden on an XHTTP mode) / null untested. Defaulted for skew. */
  xhttp: z.boolean().nullable().optional().default(null),
  /** Hysteria 2 with its pinned certificate, as FCP delivers it: true =
   *  recorded evidence (offered on a Hysteria mode) / false can't / null
   *  untested (hidden there too). Defaulted for skew. */
  hysteria2: z.boolean().nullable().optional().default(null),
  /** How the app refreshes a subscription (src/shared/clientRecommendation.ts):
   *  on / off / never; null = not verified. Defaulted for skew. */
  autoRefresh: z.enum(AUTO_REFRESH_VALUES).nullable().optional().default(null),
  /** true = refreshes only through FCP's header (off on a mirror link). */
  refreshViaHeader: z.boolean().nullable().optional().default(null),
  /** The subscription format the app reads (which mirror object it imports);
   *  null = from its name. Defaulted for skew. */
  format: z.enum(MIRROR_FORMATS).nullable().optional().default(null),
  /** Admin-set member-facing blurb (verbatim in every locale); null = the SPA's
   *  built-in translated copy for known default apps. */
  description: z.string().nullable().optional().default(null),
  enabled: z.boolean(),
  priority: z.number().int(),
  createdAt: z.string().datetime(),
  updatedAt: z.string().datetime(),
});
export type ClientAdmin = z.infer<typeof ClientAdmin>;

/** Create/edit input. `schemeId` null/absent = a manual / QR-only client. */
export const ClientUpsert = z.object({
  name: z.string().min(1).max(64),
  platforms: z.array(z.string()).default([]),
  backends: z.array(BackendId).default(['remnawave']),
  homepageUrl: z.string().min(1),
  installUrls: InstallUrlsInput.nullable().optional(),
  appStoreMissing: z.array(z.string()).nullable().optional(),
  schemeId: z.string().nullable().optional(),
  hwid: z.boolean().default(false),
  openSource: z.boolean().default(false),
  license: z.string().nullable().optional(),
  sourceUrl: z.string().nullable().optional(),
  easeOfUse: z.enum(['easy', 'moderate', 'advanced']).nullable().optional(),
  ipv6: z.boolean().nullable().optional(),
  xhttp: z.boolean().nullable().optional(),
  hysteria2: z.boolean().nullable().optional(),
  autoRefresh: z.enum(AUTO_REFRESH_VALUES).nullable().optional(),
  refreshViaHeader: z.boolean().nullable().optional(),
  format: z.enum(MIRROR_FORMATS).nullable().optional(),
  description: z.string().max(280).nullable().optional(),
  enabled: z.boolean().default(true),
  priority: z.number().int().default(0),
});
export type ClientUpsert = z.infer<typeof ClientUpsert>;

/** The "Not recommended" app group's wording (src/shared/clientRecommendation.ts):
 *  `guidance` = the operator's overrides only (absent = the member's translated
 *  default), `defaults` = the compiled English defaults the page shows. */
const GuidanceFields = z.object(
  Object.fromEntries(CLIENT_GUIDANCE_FIELDS.map((f) => [f, z.string().optional()])) as Record<
    ClientGuidanceField,
    z.ZodOptional<z.ZodString>
  >,
);
export const ClientGuidanceResponse = z.object({
  guidance: GuidanceFields,
  defaults: z.object(
    Object.fromEntries(CLIENT_GUIDANCE_FIELDS.map((f) => [f, z.string()])) as Record<
      ClientGuidanceField,
      z.ZodString
    >,
  ),
});
export type ClientGuidanceResponse = z.infer<typeof ClientGuidanceResponse>;

// --- Remnawave: enforce the no-client-IP-logging posture on config profiles ---

/** Report from GET /logging-status (dry-run) or POST /harden-logging (apply):
 *  per Remnawave instance, per config profile, whether it's hardened / changed. */
export const RemnawaveLoggingReport = z.object({
  instances: z.array(
    z.object({
      serverId: z.string(),
      name: z.string(),
      ok: z.boolean(),
      error: z.string().optional(),
      profiles: z.array(
        z.object({
          uuid: z.string(),
          name: z.string(),
          hardened: z.boolean(),
          changed: z.boolean(),
          error: z.string().optional(),
        }),
      ),
    }),
  ),
});
export type RemnawaveLoggingReport = z.infer<typeof RemnawaveLoggingReport>;

/** The newest logging-privacy check, whoever ran it: the hourly `logging-privacy`
 *  cron (`automatic`) or an admin's Check / Apply (`manual`). Counts + a time
 *  only: no profile name or content, no backend name, address or secret. */
export const RemnawaveLoggingLastCheck = z.object({
  at: z.number(),
  source: z.enum(['automatic', 'manual']),
  /** The admin's Check (a dry run) wrote nothing. */
  dryRun: z.boolean(),
  panels: z.number().int().nonnegative(),
  /** Backends whose profiles could not be listed. */
  panelsUnreadable: z.number().int().nonnegative(),
  /** Backends the automatic run only read because a server change held them. */
  panelsBusy: z.number().int().nonnegative(),
  profiles: z.number().int().nonnegative(),
  /** Profiles found logging (before this run turned any off). */
  profilesLogging: z.number().int().nonnegative(),
  profilesTurnedOff: z.number().int().nonnegative(),
  /** Profiles that could not be checked or written. */
  profilesSkipped: z.number().int().nonnegative(),
});
export type RemnawaveLoggingLastCheck = z.infer<typeof RemnawaveLoggingLastCheck>;

/** Response of GET /api/v1/admin/remnawave/logging-last-check (null = never run). */
export const RemnawaveLoggingLastCheckResponse = z.object({
  lastCheck: RemnawaveLoggingLastCheck.nullable(),
});
export type RemnawaveLoggingLastCheckResponse = z.infer<typeof RemnawaveLoggingLastCheckResponse>;

// --- Remnawave: node placement (per-mode squad pools) ---

/** Per-mode bound-pool size. Pool SIZES only — the squad UUIDs are write-only
 *  and never round-trip to the client. */
export const RemnawavePlacementCount = z.object({
  modeId: z.string(),
  boundCount: z.number().int().nonnegative(),
});
export type RemnawavePlacementCount = z.infer<typeof RemnawavePlacementCount>;

/** Response of PATCH /api/v1/admin/backends/remnawave/mode-placements: which
 *  modes now have a pool bound + the per-mode sizes. `placements` is defaulted
 *  for rolling-deploy compat (an older backend omits it). */
export const RemnawavePlacementUpdateResponse = z.object({
  bound: z.array(z.string()),
  placements: z.array(RemnawavePlacementCount).optional().default([]),
});
export type RemnawavePlacementUpdateResponse = z.infer<typeof RemnawavePlacementUpdateResponse>;

/** Response of GET /api/v1/admin/remnawave/node-stats: per-placement node-load
 *  snapshots (the node-placement picker's input, cached by the healthcheck
 *  cron) + the per-mode bound counts for the placement editor's badge. */
export const RemnawaveNodeStatsResponse = z.object({
  nodes: z.array(
    z.object({
      placement: z.string(),
      label: z.string().nullable(),
      usersOnline: z.number(),
      online: z.boolean(),
      nodeCount: z.number(),
      lastStatsAt: z.number(),
    }),
  ),
  placements: z.array(RemnawavePlacementCount).optional().default([]),
});
export type RemnawaveNodeStatsResponse = z.infer<typeof RemnawaveNodeStatsResponse>;

/** The admin mode-catalog shapes moved to ./connectionModes (the single home
 *  of every mode wire shape); re-exported here for existing importers. */
export {
  AdminConnectionMode,
  AdminConnectionModeFamily,
  AdminConnectionModesResponse,
  FamilyCreate,
  FamilyUpsert,
  ModeCreate,
  ModePlacementSummary,
  ModeUpsert,
} from './connectionModes';

// --- admin management (multi-admin onboarding via invite links) ---

/** One row in the admins list (GET /api/v1/admin/admins). */
export const AdminListItem = z.object({
  id: z.string(),
  username: z.string(),
  displayName: z.string(),
  isActive: z.boolean(),
  // How many passkeys this admin has registered (0 = invited but not yet set up).
  passkeyCount: z.number().int().nonnegative(),
  // True when an unconsumed, unexpired invite is outstanding for this admin.
  pendingInvite: z.boolean(),
  lastLoginAt: z.string().datetime().nullable(),
  createdAt: z.string().datetime(),
  // The wide API tokens this admin minted that work now: deactivating the admin
  // ends them too. The names are the first few only.
  liveTokenCount: z.number().int().nonnegative().default(0),
  liveTokenNames: z.array(z.string()).default([]),
});
export type AdminListItem = z.infer<typeof AdminListItem>;

export const AdminListResponse = z.object({ admins: z.array(AdminListItem) });

/** Mint an invite link for a NEW admin (POST /api/v1/admin/admins/invite). */
export const CreateInviteRequest = z.object({
  username: z.string().min(1).max(64),
  displayName: z.string().max(128).optional(),
});
export type CreateInviteRequest = z.infer<typeof CreateInviteRequest>;

/** The raw invite token is returned ONCE; the SPA builds the shareable URL. */
export const CreateInviteResponse = z.object({
  inviteToken: z.string(),
  username: z.string(),
  expiresAtMs: z.number(),
});
export type CreateInviteResponse = z.infer<typeof CreateInviteResponse>;

/** One of an admin's registered passkeys (masked — never the public key). */
export const AdminCredential = z.object({
  id: z.string(),
  deviceLabel: z.string().nullable(),
  aaguid: z.string().nullable(),
  lastUsedAt: z.string().datetime().nullable(),
  createdAt: z.string().datetime(),
});
export type AdminCredential = z.infer<typeof AdminCredential>;

/** GET /api/v1/admin/admins/credentials/{adminId}. */
export const AdminCredentialsResponse = z.object({ credentials: z.array(AdminCredential) });

/**
 * Operator status snapshot for the admin dashboard (`GET /api/v1/admin/status`).
 * Counts + health booleans only — never a backend secret. Also consumed by the
 * Ansible post-deploy health-gate.
 */
export const AdminStatusSummary = z.object({
  /** Personal browser preferences. Absent for automation and on older servers. */
  preferenceScope: z
    .string()
    .regex(/^[a-f0-9]{64}$/)
    .optional(),
  users: z.object({
    active: z.number().int().nonnegative(),
    grace: z.number().int().nonnegative(),
    disabled: z.number().int().nonnegative(),
    deleted: z.number().int().nonnegative(),
    // Idle free users (deactivated + retained). Additive: a pre-deploy backend
    // that omits it reads 0.
    inactive: z.number().int().nonnegative().default(0),
  }),
  /** Users whose last backend push failed and hasn't recovered (entitlement drift).
   *  Optional-with-default (additive): a pre-deploy backend that omits it reads 0. */
  backendDrift: z.number().int().nonnegative().default(0),
  totals: z.object({
    backends: z.number().int().nonnegative(),
    activeBackends: z.number().int().nonnegative(),
    healthyBackends: z.number().int().nonnegative(),
    keys: z.number().int().nonnegative(),
  }),
  backends: z.array(
    z.object({
      slug: z.string(),
      backend: BackendId,
      isActive: z.boolean(),
      keyCount: z.number().int().nonnegative(),
      healthy: z.boolean(),
      lastHealthOkAt: z.string().datetime().nullable(),
      lastHealthRttMs: z.number().nullable(),
      // Read-only fleet observability, cached by the healthcheck cron. Null for
      // backends without a fleet (Outline) or before the first fetch. Additive.
      fleetStats: z
        .object({
          onlineNow: z.number(),
          // Enabled nodes: how many are online, of how many. Null = unknown (the
          // node list was never read, or not lately).
          nodesOnline: z.number().nullable(),
          nodesTotal: z.number().nullable(),
          distinctCountries: z.number(),
          monthTrafficBytes: z.number(),
          lifetimeTrafficBytes: z.number(),
          panelVersion: z.string(),
        })
        .nullable()
        .optional(),
    }),
  ),
  healthcheck: z.object({
    ok: z.boolean(),
    lastOkAt: z.string().datetime().nullable(),
    staleSeconds: z.number().int().nonnegative().nullable(),
  }),
  // Per-cron liveness (W4-B4): one entry per scheduled job, from the heartbeat
  // each cron stamps at its run start vs the job's known cadence. Additive —
  // the default keeps a pre-deploy backend (which omits it) valid.
  crons: z
    .array(
      z.object({
        name: z.string(),
        description: z.string(),
        everyMs: z.number().int().positive(),
        state: z.enum(['ok', 'stale', 'pending']),
        lastRunAt: z.string().datetime().nullable(),
        ageSeconds: z.number().int().nonnegative().nullable(),
        runCount: z.number().int().nonnegative(),
        // Outcome tracking (additive — pre-deploy backends omit it): the last
        // successful completion, the latest failure message, and a rolled-up
        // "firing but failing" flag.
        lastOkAt: z.string().datetime().nullable().default(null),
        lastError: z.string().nullable().default(null),
        failing: z.boolean().default(false),
      }),
    )
    .default([]),
  /** Count of scheduled jobs overdue past their cadence. Additive default 0. */
  cronsStale: z.number().int().nonnegative().default(0),
  // PoP enrollment readiness for the POP_REQUIRED enforcement flip. Enabling the
  // flag rejects only cookie-only (unbound) sessions, so `readyToEnable` is true
  // once none remain. Additive — the default keeps a pre-deploy backend valid.
  pop: z
    .object({
      required: z.boolean(),
      activeSessions: z.number().int().nonnegative(),
      bound: z.number().int().nonnegative(),
      unbound: z.number().int().nonnegative(),
      unboundMember: z.number().int().nonnegative(),
      unboundAdmin: z.number().int().nonnegative(),
      readyToEnable: z.boolean(),
      /** False until the session counter's first reconcile has run: the counts
       *  are unknown and readyToEnable is forced false. Additive default true
       *  (a pre-counter backend computed exact figures). */
      initialized: z.boolean().default(true),
      /** Sessions created WITHOUT a key over the last `days` UTC days, by the
       *  reason the browser reported ('unreported' = an older SPA build or a
       *  client that is not the SPA). Additive: null from a pre-tally backend. */
      unboundLogins: z
        .object({
          days: z.number().int().positive(),
          total: z.number().int().nonnegative(),
          byReason: z.record(z.string(), z.number().int().nonnegative()),
        })
        .nullable()
        .default(null),
    })
    .default({
      required: false,
      activeSessions: 0,
      bound: 0,
      unbound: 0,
      unboundMember: 0,
      unboundAdmin: 0,
      readyToEnable: false,
      initialized: true,
      unboundLogins: null,
    }),
  // CDN-blinding HPKE posture: FS_HPKE_REQUIRED rejects unsealed member
  // requests on seal/reveal routes; `admin` is FS_HPKE_ADMIN_REQUIRED (cookie-
  // session CMS callers must seal on admin seal/reveal routes) with its
  // readiness: the CMS was seen sealing and no admin cookie call the flag would
  // refuse was seen for a week. Additive defaults for a pre-deploy backend
  // (admin null = that backend cannot tell).
  hpke: z
    .object({
      required: z.boolean(),
      admin: z
        .object({
          required: z.boolean(),
          lastSealedAt: z.string().datetime().nullable(),
          lastUnsealedAt: z.string().datetime().nullable(),
          readyToEnable: z.boolean(),
        })
        .nullable()
        .default(null),
    })
    .default({ required: false, admin: null }),
  // Relay edges (docs/edges.md): dashboard mini-card figures. Additive default.
  relays: z
    .object({
      total: z.number().int().nonnegative(),
      published: z.number().int().nonnegative(),
      suspected: z.number().int().nonnegative(),
      quarantined: z.number().int().nonnegative(),
      rotating: z.number().int().nonnegative(),
    })
    .default({ total: 0, published: 0, suspected: 0, quarantined: 0, rotating: 0 }),
  // The Node runtime the "use node" actions run on (self-hosted backend image),
  // as last observed by the relay reconcile cron. Additive default.
  runtime: z
    .object({ nodeVersion: z.string().nullable(), checkedAt: z.string().nullable() })
    .default({ nodeVersion: null, checkedAt: null }),
  // Test tools the deployment accepts (never on production): the block
  // simulator (EDGE_SIMULATOR_ALLOW, docs/edges.md). Additive default.
  testTools: z.object({ blockSimulator: z.boolean() }).default({ blockSimulator: false }),
  /** The deployment's ENVIRONMENT ('production' unless set). Additive default. */
  environment: z.string().default('production'),
  // Mirror sync (convex/mirrorCopies.ts). Optional: a pre-deploy backend omits it.
  mirrors: MirrorSyncSummary.optional(),
  generatedAt: z.string().datetime(),
});
export type AdminStatusSummary = z.infer<typeof AdminStatusSummary>;

/** Admin referral-program config (`/api/v1/admin/referrals/config`): the
 *  reward economics shown on the Admin → Billing "Referrals" card. */
export const AdminReferralConfig = z.object({
  enabled: z.boolean(),
  refereeBonusDays: z.number().int(),
  referrerBonusDays: z.number().int(),
  vestingDays: z.number().int(),
  maxRewardsPerMonth: z.number().int(),
});
export type AdminReferralConfig = z.infer<typeof AdminReferralConfig>;

/** Admin analytics-relay config (`/api/v1/admin/analytics`): the self-hosted
 *  Umami target. Admin-readable but NEVER public — publicConfig projects only
 *  the effective enabled bit. Server-sanitized: '' = unset/rejected. */
export const AdminAnalyticsConfig = z.object({
  enabled: z.boolean(),
  /** https-only Umami base URL (SSRF-checked server-side); '' = unset. */
  umamiUrl: z.string(),
  /** Umami website id (UUID); '' = unset. */
  websiteId: z.string(),
  /** Forward the visitor IP per request as `payload.ip` (Umami v2.17+;
   *  no Umami-side config — safe on a shared multi-site instance). */
  forwardIp: z.boolean(),
  /** IP source for forwardIp: '' = the fail-closed resolveClientIp (env
   *  trust), else a single-IP CDN header name ('cf-connecting-ip',
   *  'fastly-client-ip', custom). Analytics-only trust. Defaulted for
   *  deploy skew against an older backend. */
  ipHeader: z.string().optional().default(''),
  /** Location detail for forwardIp: 'full' = payload.ip (city + real
   *  unique-visitor counts); 'coarse' = country+region geo headers only —
   *  the IP never leaves the backend and city is structurally absent.
   *  Defaulted for deploy skew. */
  geoMode: z.enum(['full', 'coarse']).optional().default('full'),
});
export type AdminAnalyticsConfig = z.infer<typeof AdminAnalyticsConfig>;

/** The tunnel resolver named in members' app configs (`/api/v1/admin/template-dns`).
 *  A public IPv4 address; the server refuses anything else. The configs name no
 *  resolver for the member's own network: apps use the device's own DNS there. */
export const AdminTemplateDns = z.object({
  /** Asked through the tunnel for what an app cannot answer with a made-up address. */
  tunnel: z.string(),
  /** What "Reset to default" goes back to. */
  defaults: z.object({ tunnel: z.string() }),
});
export type AdminTemplateDns = z.infer<typeof AdminTemplateDns>;

/** Operator alerts (`/api/v1/admin/alerts`): an opt-in webhook taking
 *  ntfy-compatible JSON. The view never carries a secret: booleans for the
 *  topic and the token, and only the webhook's origin (scheme + host). */
export const AdminAlertsConfig = z.object({
  enabled: z.boolean(),
  urlSet: z.boolean(),
  /** `https://host[:port]` of the stored webhook; '' = none. */
  urlOrigin: z.string(),
  topicSet: z.boolean(),
  tokenSet: z.boolean(),
  lastSentAt: z.string().nullable(),
  lastAttemptAt: z.string().nullable(),
  /** A short code (`network`, `timeout`, an HTTP status) from the last failed send. */
  lastError: z.string().nullable(),
  /** Alert-worthy items already sent and still open. */
  openAlerts: z.number(),
});
export type AdminAlertsConfig = z.infer<typeof AdminAlertsConfig>;

/** Omitted secrets persist within the same webhook origin. An empty string clears a field. */
export const AdminAlertsPatch = z.object({
  enabled: z.boolean().optional(),
  url: z.string().optional(),
  topic: z.string().optional(),
  token: z.string().optional(),
});
export type AdminAlertsPatch = z.infer<typeof AdminAlertsPatch>;

/** Telegram gift shop (`/api/v1/admin/telegram`). The bot token and webhook
 *  secret are env only: the view says whether each is set, never the value. */
export const AdminTelegramStarsPrice = z.object({
  months: z.number().int(),
  stars: z.number().int(),
});
export const AdminTelegramWebhook = z.object({
  reachable: z.boolean(),
  pointsHere: z.boolean(),
  set: z.boolean(),
  pendingUpdates: z.number(),
  lastErrorAt: z.string().nullable(),
  lastErrorMessage: z.string().nullable(),
  tokenUsername: z.string().nullable(),
});
export type AdminTelegramWebhook = z.infer<typeof AdminTelegramWebhook>;
export const AdminTelegramConfig = z.object({
  enabled: z.boolean(),
  botUsername: z.string(),
  starsEnabled: z.boolean(),
  starsPrices: z.array(AdminTelegramStarsPrice),
  /** What 1,000 Stars are worth, in minor units of the billing currency; null
   *  while none is in force (never saved, billing not in USD). */
  starsValuePer1000: z.number().int().nullable().default(null),
  termsUrl: z.string().default(''),
  tokenSet: z.boolean(),
  secretSet: z.boolean(),
  webhookUrl: z.string().nullable(),
  /** Telegram's view of the webhook; null while the token is unset (absent after a PATCH). */
  webhook: AdminTelegramWebhook.nullable().optional(),
});
export type AdminTelegramConfig = z.infer<typeof AdminTelegramConfig>;
export const AdminTelegramPatch = z.object({
  enabled: z.boolean().optional(),
  botUsername: z.string().optional(),
  starsEnabled: z.boolean().optional(),
  starsPrices: z.array(AdminTelegramStarsPrice).optional(),
  starsValuePer1000: z.number().int().optional(),
  termsUrl: z.string().optional(),
  /** Write-only: omit or leave blank to keep the saved token. */
  botToken: z.string().optional(),
});
export type AdminTelegramPatch = z.infer<typeof AdminTelegramPatch>;

export const AdminAlertsTestResult = z.object({ ok: z.boolean(), error: z.string().nullable() });
export type AdminAlertsTestResult = z.infer<typeof AdminAlertsTestResult>;

/**
 * Where a member connects from, per active key (`GET /api/v1/admin/member-country/{id}`,
 * sealed; convex/memberCountry.ts `adminView`). Admin-only, never audited.
 */
export const AdminMemberCountry = z.object({
  detect: z.boolean(),
  stickyDays: z.number(),
  keys: z.array(
    z.object({
      current: z.boolean(),
      backend: z.string(),
      family: z.enum(['freedom', 'privacy', 'none']),
      applies: z.boolean(),
      choice: z.string().nullable(),
      guess: z.object({ country: z.string(), firstAt: z.number(), lastAt: z.number() }).nullable(),
      effective: z.string().nullable(),
      source: z.enum(['choice', 'guess', 'none']),
      delivered: z
        .object({ at: z.number(), primary: z.string().nullable(), backup: z.string().nullable() })
        .nullable(),
    }),
  ),
});
export type AdminMemberCountry = z.infer<typeof AdminMemberCountry>;

/** One entry of the censored-country list (`/api/v1/admin/censored-countries`). */
export const CensoredCountry = z.object({
  /** ISO 3166-1 alpha-2, uppercase. */
  code: z.string(),
  /** Edges are probed from vantages in this country. */
  checkEdges: z.boolean(),
  /** Server names are checked from inside this country (opt-in). */
  checkNamesInside: z.boolean(),
});
export type CensoredCountry = z.infer<typeof CensoredCountry>;

/** The list, in order. `stored` false = still computed from the old settings. */
export const AdminCensoredCountries = z.object({
  countries: z.array(CensoredCountry),
  stored: z.boolean(),
  max: z.number(),
  /** Old keys changed after they were retired (an older build ran): saving the list retires them. */
  legacyChanged: z.array(z.string()).default([]),
});
export type AdminCensoredCountries = z.infer<typeof AdminCensoredCountries>;
