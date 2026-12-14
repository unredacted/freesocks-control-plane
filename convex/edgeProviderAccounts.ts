/**
 * Origin provider ACCOUNTS: one cloud or CDN account FCP may provision edges
 * in, a provider plus credentials. WHERE its edges live is a LOCATION
 * (convex/edgeLocations.ts), and trust is taken per location. A sibling of
 * mirrorProviders/backendServers: a variable-length pool of secret-bearing rows.
 *
 * Secret invariant: `credentials` is stored on create/edit, read back ONLY by
 * the "use node" provider actions (`getWithSecret`), and surfaced to the admin
 * as per-field set/not-set booleans (`maskCredentials`). Blank fields on an
 * edit keep the stored value. Nothing here is logged; audits carry name +
 * provider only.
 */
import { ConvexError, v } from 'convex/values';
import { fakeShadowedIds } from './lib/edges/providers/fake';
import { internalMutation, internalQuery } from './_generated/server';
import type { QueryCtx } from './_generated/server';
import type { Doc, Id } from './_generated/dataModel';
import { internal } from './_generated/api';
import { writeAuditLog } from './lib/audit';
import { edgeProviderIdValidator, type EdgeProviderId } from './lib/edgeProviderIds';
import {
  DAILY_ALLOCATION_CEILING,
  DEFAULT_DAILY_ALLOCATION_BUDGET,
  DEFAULT_MAX_LIVE_EDGES,
  MAX_LIVE_EDGES_CEILING,
} from '../src/shared/contracts/edgeLimits';
export { accountOptionDefaultsOf } from './lib/edges/choices';
import {
  EDGE_CREDENTIAL_FIELDS,
  EDGE_NEW_ACCOUNT_SETTINGS,
  EDGE_RETEST_SETTINGS,
  EDGE_TOKEN_SOURCE,
  buildCredentials,
  tokenAccountOf,
  legacyOptionDefaults,
  legacySettingsOf,
  locatingSettingsChanged,
  maskCredentials,
  placementKeysOf,
  settingsEqual,
  validatePlacement,
  validateSettings,
  withoutPlacementKeys,
  type EdgeCredentials,
  type EdgeSettings,
} from './lib/edges/accountSettings';
import {
  EDGE_PROVIDER_CAPABILITIES,
  edgeLayerOf,
  edgeRoleOf,
  isDnsOnly,
  frontsAllowed,
  hostnameFromPool,
  takesDnsAccount,
} from './lib/edges/providers/capabilities';
import {
  hostnamePoolOf,
  poolView,
  takenAfterPoolChange,
  takenHostnamesOf,
} from './lib/edges/hostnamePool';
import { LEGACY_DNS_PROVIDERS_FRONT_KEY } from './lib/edgeConfig';
import { upsertSettingRow } from './appSettings';
import {
  optionChanges,
  parseOptionValues,
  sameValues,
  type Values,
} from './lib/edges/providers/options';
import {
  accountOptionDefaultsOf,
  certificateValuesFor,
  settingsWithOptionCopy,
} from './lib/edges/choices';
import {
  EDGE_NEW_ACCOUNT_OPTION_DEFAULTS,
  certificateKeysOf,
  optionFieldsOf,
  validateAccountOptionDefaults,
} from './lib/edges/providers/templates';
import { parseIntent, parseObservedSettings } from './lib/edges/intent';
import { liveEdgesOfAccount } from './relays';
import { fastlyCertificateLockKey } from './lib/edges/lockKeys';
import { l7PlaceOf } from './lib/edges/l7Place';
import {
  removableSharedCertificate,
  sharedCertificateOrderedByFcp as orderedByFcp,
  type SharedCertificateRecord,
} from './lib/edges/sharedCertificate';
import { assertAdmission } from './lib/edges/maintenance';
import { type AutoQualifyEvidence } from './lib/edges/autoQualify';
import {
  applyLocationQualification,
  defaultLocationOf,
  evaluateAutoQualificationForLocation,
  initialPlacementOf,
  inventoryView,
  locationInUse,
  locationsAdminOf,
  locationsOfAccount,
  sharedCertificateUsers,
  untrustAccountLocations,
  untrustLocation,
  upsertLocation,
  assertDnsAccountOfPlacement,
  type LocationAdmin,
} from './edgeLocations';
import { namesInZone } from './edgeNames';
import { deleteCatalogOf } from './edgeProviderCatalog';
import {
  accountCostAdmin,
  deletePlansOfAccount,
  spendOf,
  type AccountCostAdmin,
} from './edgePlans';

// A display label (never a provider resource name or a URL segment): same shape as a
// template name.
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$/;

/** Option defaults an admin payload sets, checked (`edge.option_*` refusals). */
function checkedOptionDefaults(provider: EdgeProviderId, raw: Values): Values {
  const res = validateAccountOptionDefaults(provider, raw);
  if (!res.ok) throw new ConvexError({ code: res.code, message: res.issues.join('; ') });
  return res.values;
}

const storedOptions = (v: Values): string | undefined =>
  Object.keys(v).length > 0 ? JSON.stringify(v) : undefined;

function checkName(name: string): void {
  if (!NAME_RE.test(name) || name !== name.trim()) {
    throw new ConvexError({
      code: 'validation',
      message: 'name must be 1-63 chars of letters, digits, spaces, dots, dashes and underscores',
    });
  }
}

/**
 * Admin-safe view of one account. `settings` holds the account's own keys only
 * (never a placement: that is a location's). The trust fields read the
 * DEFAULT location's (`qualified`: any enabled location is trusted), so a
 * single-location account reads as it always did; `locations` has them all.
 */
export function mapAccountAdmin(
  r: Doc<'edgeProviderAccounts'>,
  locations: LocationAdmin[],
  cost?: AccountCostAdmin,
) {
  const { type: _t, ...raw } = r.settings as { type: string } & Record<string, unknown>;
  const settings = withoutPlacementKeys(r.provider, raw);
  const dflt = locations.find((l) => l.isDefault) ?? null;
  return {
    id: r._id as string,
    provider: r.provider,
    name: r.name,
    settings,
    // Defaults for the provider's certificate options (copied into a node's pick).
    optionDefaults: accountOptionDefaultsOf(r),
    credentialsSet: maskCredentials(r.credentials as Record<string, unknown>),
    defaultTemplateId: (r.defaultTemplateId as string | undefined) ?? null,
    defaultLocationId: dflt?.id ?? null,
    locations,
    enabled: r.enabled,
    // What the account is for: an edge provider's always fronts; a DNS
    // provider's fronts member traffic only when set to DNS and fronting.
    frontsTraffic: frontsAllowed(r),
    qualified: locations.some((l) => l.enabled && l.qualified),
    qualifiedTemplateHash: dflt?.qualifiedTemplateHash ?? null,
    // How the trust was taken (never the endpoint itself: ids + dates only).
    qualification: dflt?.qualification ?? null,
    autoQualifyHold: dflt?.autoQualifyHold === true,
    priority: r.priority,
    dailyAllocationBudget: r.dailyAllocationBudget,
    allocationsToday: r.allocationsDayKey === dayKey() ? r.allocationsToday : 0,
    maxLiveEdges: r.maxLiveEdges,
    lastTestOkAt: r.lastTestOkAt ? new Date(r.lastTestOkAt).toISOString() : null,
    lastTestError: r.lastTestError ?? null,
    lastTestErrorDetail: r.lastTestErrorDetail ?? null,
    // What the last credential test read at the provider (e.g. the zone's
    // encryption mode). Planning needs it; the operator never types it.
    observedSettings: r.observedSettings ? parseObservedSettings(r.observedSettings) : null,
    observedAt: r.observedAt ? new Date(r.observedAt).toISOString() : null,
    inventoryAt: dflt?.inventoryAt ?? null,
    // The certificate the fronts in its default zone share, as last read at
    // the provider (each zone's is on its location; an account the L7
    // locations migration has not moved yet still holds its own).
    sharedCertificate:
      dflt?.sharedCertificate ??
      (r.sharedCertificate
        ? {
            name: r.sharedCertificate.name,
            state: r.sharedCertificate.state,
            code: r.sharedCertificate.code ?? null,
            notAfter: r.sharedCertificate.notAfter ?? null,
            checkedAt: new Date(r.sharedCertificate.checkedAt).toISOString(),
            edges: 0,
            orderedByFcp: sharedCertificateOrderedByFcp(r, r.sharedCertificate),
          }
        : null),
    // Dev only: the adapter behind this account is the in-memory fake, so the
    // CMS can badge it and no screenshot shows a real adapter name for it.
    fake: fakeShadowedIds().includes(r.provider),
    // What the operator says the account costs, and its monthly estimate (`edgePlans`).
    cost: cost ?? null,
    // A provider whose fronts are named from a pool the operator lists: each
    // name, and whether a new front can still take it (null for any other).
    hostnamePool: hostnameFromPool(r.provider)
      ? poolView(
          hostnamePoolOf(raw),
          locations
            .map((l) => (l.placement as { zoneName?: unknown }).zoneName)
            .filter((z): z is string => typeof z === 'string'),
          takenHostnamesOf(r.hostnamesTaken),
        )
      : null,
    createdAt: new Date(r._creationTime).toISOString(),
    updatedAt: new Date(r.updatedAt).toISOString(),
  };
}

export function dayKey(now = Date.now()): string {
  return new Date(now).toISOString().slice(0, 10);
}

/** The full config the provider actions need (credentials + settings merged). */
export interface RelayAccountWithSecret {
  id: Id<'edgeProviderAccounts'>;
  provider: EdgeProviderId;
  name: string;
  credentials: EdgeCredentials;
  settings: EdgeSettings;
  /** The certificate option defaults as stored (JSON; `accountOptionDefaultsOf` reads them). */
  optionDefaults?: string;
  enabled: boolean;
  /** Whether the account fronts member traffic (`frontsAllowed`: a DNS account set to DNS and fronting). */
  frontsTraffic: boolean;
  defaultTemplateId: Id<'edgeTemplates'> | null;
  /** Row version for compare-and-set writes (a rotation applies only to the row it tested). */
  updatedAt: number;
  /** Consecutive provider-side API failures (a success resets them). */
  apiFailures: number;
  /** What the last passing credential test observed (JSON; `parseObservedSettings` reads it). */
  observedSettings?: string;
}

function toWithSecret(r: Doc<'edgeProviderAccounts'>): RelayAccountWithSecret {
  return {
    id: r._id,
    provider: r.provider,
    name: r.name,
    credentials: r.credentials as EdgeCredentials,
    settings: r.settings as EdgeSettings,
    ...(r.optionDefaults !== undefined ? { optionDefaults: r.optionDefaults } : {}),
    enabled: r.enabled,
    frontsTraffic: frontsAllowed(r),
    defaultTemplateId: r.defaultTemplateId ?? null,
    updatedAt: r.updatedAt,
    apiFailures: r.apiFailures ?? 0,
    ...(r.observedSettings !== undefined ? { observedSettings: r.observedSettings } : {}),
  };
}

// --- reads -------------------------------------------------------------------------

export const getWithSecret = internalQuery({
  args: { id: v.id('edgeProviderAccounts') },
  handler: async (ctx, { id }): Promise<RelayAccountWithSecret | null> => {
    const r = await ctx.db.get(id);
    return r ? toWithSecret(r) : null;
  },
});

export const listForAdmin = internalQuery({
  args: {},
  handler: async (ctx) => {
    const rows = await ctx.db.query('edgeProviderAccounts').collect();
    const out = [];
    for (const r of rows.sort((a, b) => a.priority - b.priority || a.name.localeCompare(b.name)))
      out.push(
        mapAccountAdmin(
          r,
          await locationsAdminOf(ctx.db, r),
          accountCostAdmin(r, await spendOf(ctx, r)),
        ),
      );
    return out;
  },
});

export const getForAdmin = internalQuery({
  args: { id: v.id('edgeProviderAccounts') },
  handler: async (ctx, { id }) => {
    const r = await ctx.db.get(id);
    return r
      ? mapAccountAdmin(
          r,
          await locationsAdminOf(ctx.db, r),
          accountCostAdmin(r, await spendOf(ctx, r)),
        )
      : null;
  },
});

/**
 * The stored inventory snapshot of one of the account's locations (the
 * default one when none is named), decoded for the admin contract (addresses
 * are public client-facing data). Inventory is per region.
 */
export const getInventory = internalQuery({
  args: { id: v.id('edgeProviderAccounts'), locationId: v.optional(v.id('edgeLocations')) },
  handler: async (ctx, { id, locationId }) => {
    const r = await ctx.db.get(id);
    if (!r) return null;
    const loc = locationId ? await ctx.db.get(locationId) : await defaultLocationOf(ctx.db, r);
    if (!loc || loc.accountId !== r._id)
      return { locationId: null, inventory: null, inventoryAt: null };
    return inventoryView(ctx, loc);
  },
});

// --- writes ------------------------------------------------------------------------

const upsertArgs = {
  provider: edgeProviderIdValidator,
  name: v.string(),
  settings: v.any(),
  /** The region's display name, for a first location given in the old single-location shape. */
  locationLabel: v.optional(v.string()),
  credentials: v.optional(v.any()),
  enabled: v.optional(v.boolean()),
  priority: v.optional(v.number()),
  dailyAllocationBudget: v.optional(v.number()),
  maxLiveEdges: v.optional(v.number()),
  defaultTemplateId: v.optional(v.union(v.id('edgeTemplates'), v.null())),
  /** Defaults for the provider's certificate options (lib/edges/providers/options.ts). */
  optionDefaults: v.optional(v.any()),
  /** A DNS provider's account: DNS and fronting (true) or DNS only (false, the default). */
  frontsTraffic: v.optional(v.boolean()),
  actorAdminId: v.optional(v.id('adminUsers')),
};

/**
 * Whether an account fronts is a choice for a DNS provider's account only (an
 * edge provider's always fronts): `false` there is refused rather than stored.
 */
function checkFrontingChoice(provider: EdgeProviderId, frontsTraffic: boolean | undefined): void {
  if (frontsTraffic === false && edgeRoleOf(provider) !== 'dns')
    throw new ConvexError({
      code: 'validation',
      message: "Only a DNS provider's account chooses whether it fronts traffic",
    });
  if (frontsTraffic === true && isDnsOnly(provider))
    throw new ConvexError({
      code: 'validation',
      message: "This provider's accounts hold DNS records only: they never front traffic",
    });
}

function checkLimits(a: {
  dailyAllocationBudget?: number;
  maxLiveEdges?: number;
  priority?: number;
}) {
  if (
    a.dailyAllocationBudget !== undefined &&
    (!Number.isInteger(a.dailyAllocationBudget) ||
      a.dailyAllocationBudget < 0 ||
      a.dailyAllocationBudget > DAILY_ALLOCATION_CEILING)
  ) {
    throw new ConvexError({
      code: 'validation',
      message: `dailyAllocationBudget must be 0..${DAILY_ALLOCATION_CEILING}`,
    });
  }
  // 0 = no daily limit on billable allocations: a runaway loop could then spend
  // without bound. Only a development deployment may say so.
  if (a.dailyAllocationBudget === 0 && process.env.ENVIRONMENT !== 'development') {
    throw new ConvexError({
      code: 'validation',
      message: 'dailyAllocationBudget 0 (no daily limit) is allowed only in development',
    });
  }
  if (
    a.maxLiveEdges !== undefined &&
    (!Number.isInteger(a.maxLiveEdges) ||
      a.maxLiveEdges < 1 ||
      a.maxLiveEdges > MAX_LIVE_EDGES_CEILING)
  ) {
    throw new ConvexError({
      code: 'validation',
      message: `maxLiveEdges must be 1..${MAX_LIVE_EDGES_CEILING}`,
    });
  }
  if (a.priority !== undefined && !Number.isFinite(a.priority)) {
    throw new ConvexError({ code: 'validation', message: 'priority must be a number' });
  }
}

/**
 * A default template must belong to the account's provider and be visible to
 * it: unscoped, or scoped to THIS account. A template scoped to another account
 * would be silently skipped by `resolveTemplateFor`, so the operator's pick and
 * what provisions/qualifies would differ.
 */
async function assertTemplateUsable(
  db: import('./_generated/server').DatabaseReader,
  templateId: Id<'edgeTemplates'>,
  provider: EdgeProviderId,
  accountId: Id<'edgeProviderAccounts'> | null,
) {
  const tpl = await db.get(templateId);
  if (!tpl || tpl.provider !== provider)
    throw new ConvexError({ code: 'validation', message: 'unknown template for this provider' });
  if (tpl.accountId && tpl.accountId !== accountId)
    throw new ConvexError({
      code: 'validation',
      message: 'that template is scoped to another account',
    });
}

// --- DNS-account references ------------------------------------------------------------
//
// A Fastly-style front writes its records through ANOTHER account's
// credentials: its location names the DNS account (`placement.dnsAccountId`,
// a Cloudflare account) and one of its zones. That makes the referenced
// account load-bearing for edges that never name it directly: their DNS
// records live in ITS zone, addressed by ITS credentials. So every rule that
// protects an account from being moved or removed under its own edges has to
// see through the reference too. Origin names of front nodes are the other
// reference (`panelSetups.originDns`).

/**
 * Accounts with a front location that writes through `id` (or, on an account
 * the L7 locations migration has not moved yet, legacy settings naming it).
 * The account table is small and operator-managed.
 */
async function accountsWritingThrough(
  db: import('./_generated/server').DatabaseReader,
  id: Id<'edgeProviderAccounts'>,
): Promise<Doc<'edgeProviderAccounts'>[]> {
  const out: Doc<'edgeProviderAccounts'>[] = [];
  for (const r of await db.query('edgeProviderAccounts').collect()) {
    if (!takesDnsAccount(r.provider)) continue;
    if ((r.settings as { dnsAccountId?: string }).dnsAccountId === id) {
      out.push(r);
      continue;
    }
    const locations = await locationsOfAccount(db, r._id);
    if (locations.some((l) => (l.placement as { dnsAccountId?: string }).dnsAccountId === id))
      out.push(r);
  }
  return out;
}

/**
 * Non-destroyed edges that depend on this account for DNS: every front whose
 * FROZEN intent names it as the DNS account (whatever its location says
 * today), and an intent-less edge of an account that writes through it. The
 * intent is what makes this complete: an edge is covered from `insertPlanned`
 * onward, including one whose DNS create response was lost and has no
 * recorded resource yet.
 */
async function edgesDependingOnDnsAccount(
  db: import('./_generated/server').DatabaseReader,
  account: Doc<'edgeProviderAccounts'>,
): Promise<number> {
  const writing = new Set(
    (await accountsWritingThrough(db, account._id)).map((a) => a._id as string),
  );
  let n = 0;
  for (const front of await db.query('edgeProviderAccounts').collect()) {
    if (!takesDnsAccount(front.provider)) continue;
    for (const e of await liveEdgesOfAccount(db, front._id)) {
      const intent = parseIntent(e.provisionIntent);
      // No intent yet is not "no dependency": an edge of an account that
      // writes through this one is counted.
      if (intent ? intent.dnsAccountId === (account._id as string) : writing.has(front._id)) n++;
    }
  }
  return n;
}

/**
 * What still writes DNS through this account outside its own edges: backend
 * setups whose origin names live in one of its zones, origin-name records
 * whose write is still in flight, and records FCP wrote through it that still
 * stand in a zone no setup reaches any more (a zone move's old records, until
 * each node's reconcile withdraws them: their withdrawal falls back only to an
 * account of the setup's CURRENT zone). Any of them would lose the
 * credentials its records are addressed with.
 */
async function originNamesUsing(
  db: import('./_generated/server').DatabaseReader,
  id: Id<'edgeProviderAccounts'>,
): Promise<number> {
  let n = 0;
  const zoneNow = new Map<string, string>();
  for (const setup of await db.query('panelSetups').collect()) {
    if (setup.originDns?.accountId === id) n++;
    if (setup.originDns) zoneNow.set(setup.backendServerId, setup.originDns.zoneId);
  }
  for (const server of await db.query('backendServers').collect())
    for (const o of await db
      .query('backendObligations')
      .withIndex('by_server_kind_identity', (q) =>
        q.eq('backendServerId', server._id).eq('kind', 'dns.record'),
      )
      .collect())
      if (
        o.verb === 'create' &&
        o.state === 'confirmed' &&
        !!o.dns?.recordId &&
        o.dns.accountId === id &&
        zoneNow.get(server._id) !== o.dns.zoneId
      )
        n++;
  for (const state of ['pending', 'sent', 'unresolved'] as const) {
    const open = await db
      .query('backendObligations')
      .withIndex('by_state', (q) => q.eq('state', state))
      .collect();
    n += open.filter((o) => o.kind === 'dns.record' && o.dns?.accountId === id).length;
  }
  return n;
}

/**
 * Editing a DNS account's credentials or settings invalidates every front
 * account that writes through it: trust was taken with the old token, which is
 * not what would be used now. Every dependent account (trusted or not) is
 * stamped `dependencyChangedAt`, so the auto-trust rule
 * (lib/edges/autoQualify.ts) cannot re-trust it from a proof or a credential
 * test taken through the old dependency.
 */
async function clearQualificationOfReferencing(
  ctx: import('./_generated/server').MutationCtx,
  id: Id<'edgeProviderAccounts'>,
  actorAdminId: Id<'adminUsers'> | undefined,
): Promise<number> {
  let n = 0;
  const now = Date.now();
  for (const r of await accountsWritingThrough(ctx.db, id)) {
    await ctx.db.patch(r._id, { dependencyChangedAt: now, updatedAt: now });
    n += await untrustAccountLocations(ctx, r, { actorAdminId });
  }
  return n;
}

// --- Borrowed tokens ---------------------------------------------------------------------
//
// One Cloudflare token can run a Cloudflare CDN account and a Cloudflare
// Spectrum account alike. The Spectrum account then names the CDN account in
// its settings (`tokenAccountId`, EDGE_TOKEN_SOURCE) and holds a COPY of its
// credentials, so everything that reads an account's secret reads it as
// usual. Every change of the lender's credentials rewrites the copies in the
// same mutation, and the lender cannot be removed while it lends.

/**
 * The credentials a borrowing account takes from the account its settings
 * name: the lender's own (without `type`). Null when they name none. Refused
 * when the named account is missing or of another provider.
 */
async function lentCredentials(
  db: import('./_generated/server').DatabaseReader,
  provider: EdgeProviderId,
  settings: Record<string, unknown> | undefined,
): Promise<Record<string, unknown> | null> {
  const lenderId = tokenAccountOf(provider, settings);
  if (!lenderId) return null;
  const id = db.normalizeId('edgeProviderAccounts', lenderId);
  const lender = id ? await db.get(id) : null;
  if (!lender || lender.provider !== EDGE_TOKEN_SOURCE[provider])
    throw new ConvexError({
      code: 'validation',
      message: 'tokenAccountId must name an account of the provider whose token this one uses',
    });
  const { type: _type, ...creds } = lender.credentials as Record<string, unknown>;
  return creds;
}

/** Accounts that use this account's token. The account table is small and operator-managed. */
async function accountsBorrowingToken(
  db: import('./_generated/server').DatabaseReader,
  id: Id<'edgeProviderAccounts'>,
): Promise<Doc<'edgeProviderAccounts'>[]> {
  return (await db.query('edgeProviderAccounts').collect()).filter(
    (r) => tokenAccountOf(r.provider, r.settings as Record<string, unknown>) === id,
  );
}

/** Whether an update payload carries a secret (a blank field keeps the stored one). */
function carriesSecret(provider: EdgeProviderId, credentials: unknown): boolean {
  const c = (credentials ?? {}) as Record<string, unknown>;
  return EDGE_CREDENTIAL_FIELDS[provider].some(
    (f) => typeof c[f] === 'string' && (c[f] as string).trim() !== '',
  );
}

/**
 * The lender's credentials changed: every account using its token gets the
 * new copy. An edit is a credential change for them as well (their
 * locations' trust goes as with an edit of their own); a tested rotation
 * keeps it, like the lender's, because `rotateCredentials` tested the new
 * token for each of them first. Returns the locations that lost their trust.
 */
async function syncBorrowedTokens(
  ctx: import('./_generated/server').MutationCtx,
  lender: Doc<'edgeProviderAccounts'>,
  opts: { rotation: boolean; actorAdminId?: Id<'adminUsers'> },
): Promise<number> {
  const { type: _type, ...creds } = lender.credentials as Record<string, unknown>;
  const now = Date.now();
  let n = 0;
  for (const b of await accountsBorrowingToken(ctx.db, lender._id)) {
    await ctx.db.patch(b._id, {
      credentials: { type: b.provider, ...creds } as never,
      updatedAt: now,
      ...(opts.rotation ? {} : { credentialsChangedAt: now }),
    });
    if (!opts.rotation)
      n += await untrustAccountLocations(ctx, (await ctx.db.get(b._id))!, {
        actorAdminId: opts.actorAdminId,
        releaseHolds: true,
      });
  }
  return n;
}

/** The accounts that use this account's token (the rotation tests each with the new one). */
export const tokenBorrowersOf = internalQuery({
  args: { id: v.id('edgeProviderAccounts') },
  handler: async (ctx, { id }) =>
    (await accountsBorrowingToken(ctx.db, id)).map((r) => ({
      id: r._id,
      name: r.name,
      provider: r.provider,
      settings: r.settings as Record<string, unknown>,
    })),
});

/**
 * The first location an account created with the old single-location shape
 * gets, completed: a Fastly payload that named only its DNS account takes that
 * account's zone (its default location's, or its legacy settings') when it
 * has exactly one place to offer. Null when nothing names a place.
 */
async function completedInitialPlacement(
  db: import('./_generated/server').DatabaseReader,
  provider: EdgeProviderId,
  rawSettings: Record<string, unknown>,
): Promise<Record<string, unknown> | null> {
  const initial = initialPlacementOf(provider, rawSettings);
  if (!initial || !EDGE_PROVIDER_CAPABILITIES[provider].needsDnsAccount) return initial;
  if (typeof initial.zoneId === 'string' || typeof initial.dnsAccountId !== 'string')
    return initial;
  const id = db.normalizeId('edgeProviderAccounts', initial.dnsAccountId);
  const dns = id ? await db.get(id) : null;
  if (!dns) return initial;
  const dflt = await defaultLocationOf(db, dns);
  const zone =
    (dflt?.placement as { zoneId?: string; zoneName?: string } | undefined) ??
    (dns.settings as { zoneId?: string; zoneName?: string });
  return zone?.zoneId ? { ...initial, zoneId: zone.zoneId, zoneName: zone.zoneName } : initial;
}

/**
 * A settings payload may still carry placement keys (the old single-location
 * shape). Re-sending the place the account's default location already has
 * (all of it or some of its keys) is accepted; any other place is a new
 * location, never an edit of this account.
 */
async function assertPlacementUnchanged(
  db: import('./_generated/server').DatabaseReader,
  row: Doc<'edgeProviderAccounts'>,
  raw: Record<string, unknown>,
): Promise<void> {
  const keys = placementKeysOf(row.provider, raw);
  if (!keys) return;
  const dflt = await defaultLocationOf(db, row);
  // The place it already has, whole or in part (an older client re-sends the
  // single-place keys it knew, a Fastly account's DNS account alone).
  const held = (dflt?.placement ?? {}) as Record<string, unknown>;
  if (dflt && Object.entries(keys).every(([k, v]) => settingsEqual(held[k], v))) return;
  throw new ConvexError({
    code: 'edge.placement_on_location',
    message: 'A place (a region, a DNS zone) belongs to a location: add a location instead',
  });
}

/**
 * "Tested" = a successful credential test on record AND the latest test did
 * not fail. A failure keeps the older success timestamp (so the history stays
 * readable), which must not keep the account usable: one rule for the guided
 * status, the attention list and the explicit test provision.
 */
export function accountTested(
  a: Pick<Doc<'edgeProviderAccounts'>, 'lastTestOkAt' | 'lastTestError'>,
): boolean {
  return !!a.lastTestOkAt && !a.lastTestError;
}

// One rule for every caller (lib/edges/certificateRefusal.ts).
export { certificateRefusalFor, certificateRefusalOf } from './lib/edges/certificateRefusal';

function pick(obj: Record<string, unknown>, keys: readonly string[]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of keys) if (obj[k] !== undefined) out[k] = obj[k];
  return out;
}

/**
 * Whether the account still holds a shared certificate FCP can remove, in any
 * of its zones (or, before the L7 locations migration, on the account): the
 * account delete refuses then, so the certificate and its ACME record are
 * never left at the provider with no credentials left to remove them.
 */
export async function holdsSharedCertificate(
  db: QueryCtx['db'],
  a: Pick<Doc<'edgeProviderAccounts'>, '_id' | 'sharedCertificate' | 'orderedSharedResources'>,
): Promise<boolean> {
  const ordered = a.orderedSharedResources;
  if (removableSharedCertificate(ordered, a.sharedCertificate)) return true;
  for (const loc of await locationsOfAccount(db, a._id))
    if (removableSharedCertificate(ordered, loc.sharedCertificate)) return true;
  return false;
}

/**
 * Whether an edge of this account ORDERED a recorded shared certificate (a
 * zone's): only then is it FCP's to remove (lib/edges/sharedCertificate.ts).
 */
export function sharedCertificateOrderedByFcp(
  a: Pick<Doc<'edgeProviderAccounts'>, 'orderedSharedResources'>,
  sc: SharedCertificateRecord,
): boolean {
  return orderedByFcp(a.orderedSharedResources, sc);
}

/** A removal's hold on the zone's certificate lock (the provisioning steps wait on it). */
const REMOVAL_LOCK_MS = 2 * 60_000;

/**
 * The start of a zone's shared-certificate removal, in ONE transaction: the
 * account's certificate lock for that zone (the one an edge's certificate and
 * ACME steps hold) is taken and the zone's live users are counted again under
 * it, so a front planned a moment earlier is seen and one planned later waits
 * for the removal to end. Refuses a certificate no edge of the account ordered.
 */
export const beginSharedCertificateRemoval = internalMutation({
  args: { id: v.id('edgeProviderAccounts'), locationId: v.id('edgeLocations'), opId: v.string() },
  handler: async (ctx, { id, locationId, opId }) => {
    const row = await ctx.db.get(id);
    const location = await ctx.db.get(locationId);
    if (!row || !location || location.accountId !== id)
      return { ok: false as const, code: 'not_found' };
    if (!sharedCertificateOrderedByFcp(row, location.sharedCertificate))
      return { ok: false as const, code: 'shared_certificate_not_ours' };
    const { zoneId } = await l7PlaceOf(ctx.db, row, location);
    if (!zoneId) return { ok: false as const, code: 'dns_zone_missing' };
    const key = fastlyCertificateLockKey(id, zoneId);
    const now = Date.now();
    const lock = await ctx.db
      .query('externalLocks')
      .withIndex('by_key', (q) => q.eq('key', key))
      .unique();
    if (lock && lock.expiresAt > now) return { ok: false as const, code: 'lock_busy' };
    if (lock?.holderEdgeId) return { ok: false as const, code: 'lock_busy' };
    const users = await sharedCertificateUsers(ctx.db, location);
    if (users > 0) return { ok: false as const, code: 'shared_certificate_in_use', users };
    if (lock) await ctx.db.delete(lock._id);
    await ctx.db.insert('externalLocks', {
      key,
      holderAccountId: id,
      opId,
      claimedAt: now,
      expiresAt: now + REMOVAL_LOCK_MS,
    });
    return {
      ok: true as const,
      key,
      ordered: row.orderedSharedResources ?? [],
    };
  },
});

/** A removed shared certificate: the zone's record goes, the removal is audited. */
export const noteSharedCertificateRemoved = internalMutation({
  args: {
    id: v.id('edgeProviderAccounts'),
    locationId: v.id('edgeLocations'),
    removed: v.boolean(),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { id, locationId, removed, actorAdminId }) => {
    const row = await ctx.db.get(id);
    const location = await ctx.db.get(locationId);
    if (!row || !location) return null;
    const certificate = location.sharedCertificate?.name ?? null;
    const subscription = location.sharedCertificate?.subscriptionId;
    await ctx.db.patch(locationId, { sharedCertificate: undefined });
    if (subscription)
      await ctx.db.patch(id, {
        orderedSharedResources: (row.orderedSharedResources ?? []).filter(
          (x) => x !== `tls_subscription:${subscription}`,
        ),
      });
    await writeAuditLog(ctx, {
      actorType: actorAdminId ? 'admin' : 'system',
      actorId: actorAdminId ?? undefined,
      action: 'edge.provider_account.shared_certificate_removed',
      targetType: 'edge_provider_account',
      targetId: id,
      payload: {
        name: row.name,
        provider: row.provider,
        locationId: locationId as string,
        certificate,
        removed,
      },
    });
    return null;
  },
});

export const create = internalMutation({
  args: upsertArgs,
  handler: async (ctx, a) => {
    checkName(a.name);
    checkLimits(a);
    checkFrontingChoice(a.provider, a.frontsTraffic);
    await assertAdmission(ctx.db, 'provider.write');
    const dup = await ctx.db
      .query('edgeProviderAccounts')
      .withIndex('by_name', (q) => q.eq('name', a.name))
      .unique();
    if (dup)
      throw new ConvexError({ code: 'conflict', message: 'An account with this name exists' });
    // An account is a provider plus credentials. A payload in the old
    // single-location shape (placement keys among the settings) also gets
    // that place as the account's first location, so nothing that created
    // accounts that way breaks; a CDN account always gets its one location.
    const rawSettings = (a.settings ?? {}) as Record<string, unknown>;
    // What a new account gets when the payload leaves it out (a new Fastly
    // account's fronts get versionless domains); existing rows never get it.
    const settings = validateSettings(a.provider, {
      ...(EDGE_NEW_ACCOUNT_SETTINGS[a.provider] ?? {}),
      ...withoutPlacementKeys(a.provider, rawSettings),
    });
    if (!settings.ok)
      throw new ConvexError({ code: 'validation', message: settings.issues.join('; ') });
    const initialPlacement = await completedInitialPlacement(ctx.db, a.provider, rawSettings);
    if (initialPlacement) {
      const p = validatePlacement(a.provider, initialPlacement);
      if (!p.ok) throw new ConvexError({ code: 'validation', message: p.issues.join('; ') });
      await assertDnsAccountOfPlacement(ctx.db, a.provider, initialPlacement);
    }
    // An account using another account's token takes that token. A token of
    // its own in the same payload is refused rather than dropped: the operator
    // meant one of the two, and the zones each reaches differ.
    const lent = await lentCredentials(
      ctx.db,
      a.provider,
      settings.settings as Record<string, unknown>,
    );
    if (lent && carriesSecret(a.provider, a.credentials))
      throw new ConvexError({
        code: 'validation',
        message: "choose this account's own token or another account's (tokenAccountId), not both",
      });
    const creds = buildCredentials(
      a.provider,
      lent ?? (a.credentials as Record<string, unknown> | undefined),
    );
    if (!creds.ok) {
      throw new ConvexError({
        code: 'validation',
        message: `missing credentials: ${creds.missing.join(', ')}`,
      });
    }
    // What a new account starts with where the payload leaves it out (a new
    // Fastly account shares one wildcard certificate); an older client's
    // authority or scope under settings is the same default.
    const optionDefaults = checkedOptionDefaults(a.provider, {
      ...(EDGE_NEW_ACCOUNT_OPTION_DEFAULTS[a.provider] ?? {}),
      ...legacyOptionDefaults(a.provider, rawSettings),
      ...((a.optionDefaults ?? {}) as Values),
    });
    // A template picked at creation can only be unscoped (the account has no id yet).
    if (a.defaultTemplateId)
      await assertTemplateUsable(ctx.db, a.defaultTemplateId, a.provider, null);
    const now = Date.now();
    const id = await ctx.db.insert('edgeProviderAccounts', {
      provider: a.provider,
      name: a.name,
      credentials: creds.credentials as never,
      // With the pre-options copy of the certificate defaults (rollback-safe).
      settings: settingsWithOptionCopy(
        a.provider,
        settings.settings as Record<string, unknown>,
        optionDefaults,
      ) as never,
      optionDefaults: storedOptions(optionDefaults),
      defaultTemplateId: a.defaultTemplateId ?? undefined,
      enabled: a.enabled ?? true,
      // A new DNS account is DNS only unless the operator chose otherwise; the
      // choice is always stored, so the deploy step never reads it as unset.
      ...(edgeRoleOf(a.provider) === 'dns' ? { frontsTraffic: a.frontsTraffic === true } : {}),
      priority: a.priority ?? 0,
      dailyAllocationBudget: a.dailyAllocationBudget ?? DEFAULT_DAILY_ALLOCATION_BUDGET,
      allocationsToday: 0,
      maxLiveEdges: a.maxLiveEdges ?? DEFAULT_MAX_LIVE_EDGES,
      updatedAt: now,
    });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'edge.provider_account.create',
      targetType: 'edge_provider_account',
      targetId: id,
      payload: {
        name: a.name,
        provider: a.provider,
        ...(edgeRoleOf(a.provider) === 'dns' ? { frontsTraffic: a.frontsTraffic === true } : {}),
      },
    });
    let locationId: Id<'edgeLocations'> | null = null;
    if (initialPlacement) {
      const row = (await ctx.db.get(id))!;
      locationId = (
        await upsertLocation(
          ctx,
          row,
          initialPlacement,
          { label: typeof a.locationLabel === 'string' ? a.locationLabel : undefined },
          { actorAdminId: a.actorAdminId },
        )
      ).id;
    }
    return { id, locationId };
  },
});

export const update = internalMutation({
  args: {
    id: v.id('edgeProviderAccounts'),
    name: v.optional(v.string()),
    settings: v.optional(v.any()),
    credentials: v.optional(v.any()),
    enabled: v.optional(v.boolean()),
    priority: v.optional(v.number()),
    dailyAllocationBudget: v.optional(v.number()),
    maxLiveEdges: v.optional(v.number()),
    defaultTemplateId: v.optional(v.union(v.id('edgeTemplates'), v.null())),
    /** The account's certificate option defaults, whole (replaces the stored set). */
    optionDefaults: v.optional(v.any()),
    /** A DNS provider's account: DNS and fronting (true) or DNS only (false). */
    frontsTraffic: v.optional(v.boolean()),
    /**
     * A provider whose fronts are named from the account's pool: names a front
     * took before that may be handed out again (refused while a live front
     * still has one of them).
     */
    releaseHostnames: v.optional(v.array(v.string())),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    const row = await ctx.db.get(a.id);
    if (!row) throw new ConvexError({ code: 'not_found', message: 'Account not found' });
    checkLimits(a);
    checkFrontingChoice(row.provider, a.frontsTraffic);
    // An account stored with no daily limit (0, allowed before) keeps it only
    // until its next edit: any edit must set a budget too. Switching it off is
    // the one exception, so an operator can always stop it at once.
    const onlySwitchingOff =
      a.enabled === false &&
      [
        a.name,
        a.settings,
        a.credentials,
        a.priority,
        a.maxLiveEdges,
        a.defaultTemplateId,
        a.optionDefaults,
        a.frontsTraffic,
        a.releaseHostnames,
      ].every((x) => x === undefined);
    if (a.dailyAllocationBudget === undefined && !onlySwitchingOff)
      checkLimits({ dailyAllocationBudget: row.dailyAllocationBudget });
    await assertAdmission(ctx.db, 'provider.write');
    const patch: Partial<Doc<'edgeProviderAccounts'>> = { updatedAt: Date.now() };
    let credentialsChanged = false;
    let settingsChanged = false;
    // The name is a label only (edges reference the account by id), so a rename
    // never touches the qualification.
    if (a.name !== undefined && a.name !== row.name) {
      checkName(a.name);
      const dup = await ctx.db
        .query('edgeProviderAccounts')
        .withIndex('by_name', (q) => q.eq('name', a.name!))
        .unique();
      if (dup && dup._id !== row._id)
        throw new ConvexError({ code: 'conflict', message: 'An account with that name exists' });
      patch.name = a.name;
    }
    if (a.settings !== undefined) {
      const raw = a.settings as Record<string, unknown>;
      // A placement is a location's, never the account's: the old
      // single-location shape re-sent unchanged is accepted, a different
      // place is a new location (`POST providers/{id}/locations`).
      await assertPlacementUnchanged(ctx.db, row, raw);
      const settings = validateSettings(row.provider, withoutPlacementKeys(row.provider, raw));
      if (!settings.ok)
        throw new ConvexError({ code: 'validation', message: settings.issues.join('; ') });
      // Canonical (key-order-insensitive) compare of the account's own keys: a
      // stored row re-sent in a different key order is not a change.
      const ownNow = withoutPlacementKeys(row.provider, row.settings as Record<string, unknown>);
      // The hostname pool only says which names LATER fronts may take: an edit
      // moves nothing and leaves what was proven as it was, so it is no
      // settings change for the account's trust or its credential test.
      const besidesPool = (o: Record<string, unknown>) =>
        hostnameFromPool(row.provider)
          ? Object.fromEntries(Object.entries(o).filter(([k]) => k !== 'hostnames'))
          : o;
      settingsChanged = !settingsEqual(
        besidesPool(settings.settings as Record<string, unknown>),
        besidesPool(ownNow),
      );
      if (
        settingsChanged &&
        locatingSettingsChanged(
          row.provider,
          settings.settings as Record<string, unknown>,
          row.settings as Record<string, unknown>,
        )
      ) {
        // Edges store only resource ids; the project/region/zone/network that
        // locate them live here and are reloaded by every describe/destroy. A
        // change while edges exist would make their resources invisible to
        // reconciliation and undeletable (yet still live and billable). The
        // credential identifiers (access/application key) also live in
        // `settings` but locate nothing: they stay editable.
        const live = await liveEdgesOfAccount(ctx.db, a.id);
        // An account that hosts DNS for another provider's edges also locates
        // THEIR records; moving it would strand records this account's own edge
        // list never mentions.
        const transitive = await edgesDependingOnDnsAccount(ctx.db, row);
        const total = live.length + transitive;
        if (total > 0)
          throw new ConvexError({
            code: 'edge.account_in_use',
            message: `${total} edge(s) still reference this account; destroy them before changing its settings`,
          });
      }
      patch.settings = {
        ...(settings.settings as Record<string, unknown>),
        ...legacySettingsOf(row.provider, row.settings as Record<string, unknown>),
      } as never;
    }
    // The certificate option defaults: a whole set from `optionDefaults`, or an
    // older client's authority under `settings` laid over the stored ones. A
    // row that still keeps a copy under `settings` keeps it through any
    // settings write (the validated settings no longer hold it).
    const before = accountOptionDefaultsOf(row);
    const legacyIncoming =
      a.settings !== undefined
        ? legacyOptionDefaults(row.provider, a.settings as Record<string, unknown>)
        : {};
    let optionsChanged = false;
    let optionChangeList: ReturnType<typeof optionChanges> = [];
    // The defaults this write sets (an empty set too: it stores no blob, so the
    // settings copy below must say the declared defaults, not the old values).
    let nextDefaults: Values | undefined;
    if (a.optionDefaults !== undefined || Object.keys(legacyIncoming).length > 0) {
      const next = checkedOptionDefaults(
        row.provider,
        a.optionDefaults !== undefined
          ? { ...legacyIncoming, ...(a.optionDefaults as Values) }
          : { ...before, ...legacyIncoming },
      );
      optionsChanged = !sameValues(next, before);
      optionChangeList = optionChanges(optionFieldsOf(row.provider), before, next);
      patch.optionDefaults = storedOptions(next);
      nextDefaults = next;
    } else if (
      patch.settings !== undefined &&
      !row.optionDefaults &&
      Object.keys(before).length > 0
    ) {
      patch.optionDefaults = storedOptions(before);
      nextDefaults = before;
    }
    // Any write of either keeps the pre-options copy under `settings` in step
    // with the defaults (what an older build reads after a rollback deploy).
    if (patch.settings !== undefined || nextDefaults !== undefined)
      patch.settings = settingsWithOptionCopy(
        row.provider,
        (patch.settings ?? row.settings) as Record<string, unknown>,
        nextDefaults ?? accountOptionDefaultsOf(row),
      ) as never;
    // An account using another account's token: its credentials are that
    // token, re-read on every write. Leaving the lender needs a token of its
    // own in the same write (the stored copy is the lender's).
    const borrowedBefore = tokenAccountOf(row.provider, row.settings as Record<string, unknown>);
    const lent = await lentCredentials(
      ctx.db,
      row.provider,
      (patch.settings ?? row.settings) as Record<string, unknown>,
    );
    if (lent) {
      if (carriesSecret(row.provider, a.credentials))
        throw new ConvexError({
          code: 'validation',
          message:
            "this account uses another account's token: change that one, or clear tokenAccountId",
        });
      const creds = buildCredentials(row.provider, lent);
      if (!creds.ok)
        throw new ConvexError({
          code: 'validation',
          message: `missing credentials: ${creds.missing.join(', ')}`,
        });
      patch.credentials = creds.credentials as never;
      credentialsChanged = !settingsEqual(creds.credentials, row.credentials);
    } else if (borrowedBefore && !carriesSecret(row.provider, a.credentials)) {
      throw new ConvexError({
        code: 'validation',
        message: "enter this account's own token: it stops using another account's",
      });
    } else if (a.credentials !== undefined) {
      const creds = buildCredentials(
        row.provider,
        a.credentials as Record<string, unknown>,
        row.credentials as Record<string, unknown>,
      );
      if (!creds.ok) {
        throw new ConvexError({
          code: 'validation',
          message: `missing credentials: ${creds.missing.join(', ')}`,
        });
      }
      patch.credentials = creds.credentials as never;
      credentialsChanged = !settingsEqual(creds.credentials, row.credentials);
    }
    // The hostname pool: a name a live front has stays taken whatever the
    // list says now; a name no longer listed is forgotten (listing it again
    // offers it again); a released name is offered again.
    if (
      hostnameFromPool(row.provider) &&
      (patch.settings !== undefined || a.releaseHostnames !== undefined)
    ) {
      const held = new Set<string>();
      for (const e of await liveEdgesOfAccount(ctx.db, a.id)) {
        const h = parseIntent(e.provisionIntent)?.hostname ?? e.addresses?.hostname;
        if (h) held.add(h.toLowerCase());
      }
      const release = takenHostnamesOf(a.releaseHostnames);
      const stillHeld = release.filter((h) => held.has(h));
      if (stillHeld.length > 0)
        throw new ConvexError({
          code: 'edge.hostname_in_use',
          message: `A front still has ${stillHeld.join(', ')}: remove that front first`,
        });
      const pool = hostnamePoolOf((patch.settings ?? row.settings) as Record<string, unknown>);
      const taken = takenHostnamesOf(row.hostnamesTaken).filter((h) => !release.includes(h));
      const next = [
        ...new Set([...takenAfterPoolChange(taken, pool), ...taken.filter((h) => held.has(h))]),
      ];
      patch.hostnamesTaken = next.length > 0 ? next : undefined;
    }
    if (a.enabled !== undefined) patch.enabled = a.enabled;
    // DNS only <-> DNS and fronting (a DNS provider's account). Edges that
    // exist are kept either way. Starting to front is like a settings change
    // for trust: the account's locations are trusted again only by a proven
    // front, after a credential test that ran the fronting checks.
    const frontingBefore = frontsAllowed(row);
    const frontingChanged =
      a.frontsTraffic !== undefined &&
      edgeRoleOf(row.provider) === 'dns' &&
      a.frontsTraffic !== frontingBefore;
    if (frontingChanged) patch.frontsTraffic = a.frontsTraffic;
    if (a.priority !== undefined) patch.priority = a.priority;
    if (a.dailyAllocationBudget !== undefined)
      patch.dailyAllocationBudget = a.dailyAllocationBudget;
    if (a.maxLiveEdges !== undefined) patch.maxLiveEdges = a.maxLiveEdges;
    let templateChanged = false;
    if (a.defaultTemplateId !== undefined) {
      if (a.defaultTemplateId)
        await assertTemplateUsable(ctx.db, a.defaultTemplateId, row.provider, row._id);
      patch.defaultTemplateId = a.defaultTemplateId ?? undefined;
      templateChanged = (a.defaultTemplateId ?? undefined) !== row.defaultTemplateId;
    }
    // New credentials or settings invalidate the trust of every location (a
    // different account/network may not carry the protocol the same way); so
    // does a different effective template for the locations that fall back
    // to the account's: its parameters were never trusted. A routine secret
    // rotation that must KEEP the trust goes through
    // `edgeProviderOps.rotateCredentials` (tests the new secret first) instead.
    // New credentials or a moved account: the automatic rules may look again
    // once a test AFTER this change passes (lib/edges/autoQualify.ts).
    // The certificate defaults decide what a node protected from now on (and a
    // pick from before options) gets: a change is untrusted like a settings change.
    if (optionsChanged) settingsChanged = true;
    if (credentialsChanged || settingsChanged || (frontingChanged && a.frontsTraffic))
      patch.credentialsChangedAt = Date.now();
    // What the certificate checks of the last test answered for (the CAA
    // records for this CA and scope, the shared certificate in this zone) no
    // longer applies once those settings move: the account is untested until
    // a new test answers for the new ones, so nothing is planned on the old.
    if (
      (patch.settings &&
        !settingsEqual(
          pick(patch.settings as Record<string, unknown>, EDGE_RETEST_SETTINGS[row.provider]),
          pick(row.settings as Record<string, unknown>, EDGE_RETEST_SETTINGS[row.provider]),
        )) ||
      // A certificate option's account default (the authority, the scope).
      optionChangeList.some((c) => certificateKeysOf(row.provider).includes(c.key))
    ) {
      // Each zone's shared certificate record stays: it is the proof a
      // wildcard FCP ordered is still at the provider (its removal and the
      // delete guards read it); the test that comes next reads it again.
      patch.lastTestError = 'retest_required';
      patch.lastTestErrorDetail = undefined;
    }
    await ctx.db.patch(a.id, patch);
    const fresh = (await ctx.db.get(a.id))!;
    let requalify = 0;
    if (credentialsChanged || settingsChanged || (frontingChanged && a.frontsTraffic))
      requalify += await untrustAccountLocations(ctx, fresh, {
        actorAdminId: a.actorAdminId,
        releaseHolds: true,
      });
    else if (templateChanged)
      requalify += await untrustAccountLocations(ctx, fresh, {
        actorAdminId: a.actorAdminId,
        onlyFallingBack: true,
      });
    // A DNS account's new token or zone was never trusted by the accounts
    // that write THROUGH it either: clear theirs too, audited per location.
    if (credentialsChanged || settingsChanged)
      requalify += await clearQualificationOfReferencing(ctx, a.id, a.actorAdminId);
    // The accounts using its token get the new one.
    if (credentialsChanged)
      requalify += await syncBorrowedTokens(ctx, fresh, {
        rotation: false,
        actorAdminId: a.actorAdminId,
      });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'edge.provider_account.update',
      targetType: 'edge_provider_account',
      targetId: a.id,
      payload: { name: patch.name ?? row.name, provider: row.provider },
    });
    if (frontingChanged)
      await writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: a.actorAdminId ?? undefined,
        action: 'edge.provider_account.fronting_changed',
        targetType: 'edge_provider_account',
        targetId: a.id,
        payload: {
          name: patch.name ?? row.name,
          provider: row.provider,
          frontsTraffic: a.frontsTraffic === true,
          // Its edges that exist stay as they are: how many, for the record.
          liveEdges: (await liveEdgesOfAccount(ctx.db, a.id)).length,
        },
      });
    if (optionsChanged)
      await writeAuditLog(ctx, {
        actorType: 'admin',
        actorId: a.actorAdminId ?? undefined,
        action: 'edge.provider_account.options_changed',
        targetType: 'edge_provider_account',
        targetId: a.id,
        payload: {
          name: patch.name ?? row.name,
          provider: row.provider,
          changes: optionChangeList,
        },
      });
    return { ok: true as const, requalify };
  },
});

export const remove = internalMutation({
  args: { id: v.id('edgeProviderAccounts'), actorAdminId: v.optional(v.id('adminUsers')) },
  handler: async (ctx, { id, actorAdminId }) => {
    await assertAdmission(ctx.db, 'provider.write');
    const row = await ctx.db.get(id);
    if (!row) return { ok: true as const };
    // Refuse while any edge still references the account (its resources would
    // become undeletable); the caller destroys edges first.
    const live = await ctx.db
      .query('edges')
      .withIndex('by_account_status', (q) => q.eq('accountId', id))
      .filter((q) => q.neq(q.field('status'), 'destroyed'))
      .first();
    if (live) {
      throw new ConvexError({
        code: 'edge.account_in_use',
        message: 'Edges still reference this account',
      });
    }
    // Nor one whose shared certificate is still at the provider: with the
    // credentials gone, nothing could remove it or its ACME record any more.
    if (await holdsSharedCertificate(ctx.db, row))
      throw new ConvexError({
        code: 'edge.shared_certificate_present',
        message: 'The account still has a shared certificate; remove it first',
      });
    // An account other accounts write DNS through cannot go either: their
    // records live in its zones and are addressed with its credentials.
    const referencing = await accountsWritingThrough(ctx.db, id);
    if (referencing.length > 0 || (await edgesDependingOnDnsAccount(ctx.db, row)) > 0) {
      throw new ConvexError({
        code: 'edge.account_referenced',
        message: 'Another provider account uses this one for DNS; repoint or remove it first',
      });
    }
    if ((await accountsBorrowingToken(ctx.db, id)).length > 0)
      throw new ConvexError({
        code: 'edge.account_referenced',
        message: "Another provider account uses this account's token; give it its own first",
      });
    if ((await originNamesUsing(ctx.db, id)) > 0)
      throw new ConvexError({
        code: 'edge.account_referenced',
        message: "A backend's origin names use this account; change its setup first",
      });
    // Its locations go with it, unless a protected node or an open setup run
    // still names one, or names for addresses still live in one of its zones.
    const locations = await locationsOfAccount(ctx.db, id);
    for (const loc of locations) {
      const use = await locationInUse(ctx.db, loc);
      if (use.sets > 0 || use.runs > 0)
        throw new ConvexError({
          code: 'edge.account_in_use',
          message: 'A node still uses or is being fronted in a location of this account',
        });
      if ((await namesInZone(ctx.db, loc._id)) > 0)
        throw new ConvexError({
          code: 'edge.names_in_zone',
          message: 'Names for addresses still live in a zone of this account',
        });
    }
    for (const loc of locations) await ctx.db.delete(loc._id);
    await deleteCatalogOf(ctx, id);
    await deletePlansOfAccount(ctx, id);
    await ctx.db.delete(id);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId ?? undefined,
      action: 'edge.provider_account.delete',
      targetType: 'edge_provider_account',
      targetId: id,
      payload: { name: row.name, provider: row.provider },
    });
    return { ok: true as const };
  },
});

/**
 * Credential rotation that KEEPS the qualification. Internal: the ONLY caller
 * is `edgeProviderOps.rotateCredentials`, which has just verified the new
 * credentials against the provider with `testCredentials`. The secret fields
 * and the non-secret identifiers (access/application key, kept in `settings`)
 * change together; every LOCATING setting must be untouched, so the account
 * still points at the same resources and the qualification still holds.
 */
// NOT gated by the maintenance switch on purpose: a destroy run that has to
// finish during a drain needs working credentials, so rotating an expired or
// revoked secret is a COMPLETION need, not new work.
export const applyCredentialRotation = internalMutation({
  args: {
    id: v.id('edgeProviderAccounts'),
    /** The FULL credential set that passed the provider test (not a partial patch). */
    credentials: v.any(),
    /** The FULL settings that were tested alongside them. */
    settings: v.any(),
    /** What the passing test observed at the provider (refreshes `observedSettings`). */
    observed: v.optional(v.record(v.string(), v.string())),
    /** `updatedAt` of the row the test was built from; a newer row refuses the write. */
    expectedUpdatedAt: v.number(),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, a) => {
    const row = await ctx.db.get(a.id);
    if (!row) throw new ConvexError({ code: 'not_found', message: 'Account not found' });
    // Compare-and-set: the action tested ONE exact credential+settings pair.
    // If the row moved meanwhile (a concurrent rotation or edit), re-merging
    // here could store a pair nobody tested (one request's secret with the
    // other's access key); refuse instead and let the caller retry.
    if (row.updatedAt !== a.expectedUpdatedAt)
      throw new ConvexError({
        code: 'conflict',
        message: 'The account changed while its credentials were being tested; retry',
      });
    const creds = buildCredentials(row.provider, a.credentials as Record<string, unknown>, {});
    if (!creds.ok)
      throw new ConvexError({
        code: 'validation',
        message: `missing credentials: ${creds.missing.join(', ')}`,
      });
    const settings = validateSettings(
      row.provider,
      withoutPlacementKeys(row.provider, a.settings as Record<string, unknown>),
    );
    if (!settings.ok)
      throw new ConvexError({ code: 'validation', message: settings.issues.join('; ') });
    if (
      locatingSettingsChanged(
        row.provider,
        settings.settings as Record<string, unknown>,
        row.settings as Record<string, unknown>,
      )
    )
      throw new ConvexError({ code: 'validation', message: 'rotation cannot move the account' });
    const credentialsChanged = !settingsEqual(creds.credentials, row.credentials);
    const identifiersChanged = !settingsEqual(
      settings.settings,
      withoutPlacementKeys(row.provider, row.settings as Record<string, unknown>),
    );
    const trusted = (await locationsOfAccount(ctx.db, row._id)).some((l) => l.qualified);
    const now = Date.now();
    await ctx.db.patch(a.id, {
      credentials: creds.credentials as never,
      settings: settingsWithOptionCopy(
        row.provider,
        {
          ...(settings.settings as Record<string, unknown>),
          ...legacySettingsOf(row.provider, row.settings as Record<string, unknown>),
        },
        accountOptionDefaultsOf(row),
      ) as never,
      lastTestOkAt: now,
      lastTestError: undefined,
      // The passing test observed the provider's live facts; a test that observed
      // nothing leaves the previous observation alone (same rule as recordTest).
      ...(a.observed && Object.keys(a.observed).length > 0
        ? { observedSettings: JSON.stringify(a.observed).slice(0, 4_000), observedAt: now }
        : {}),
      updatedAt: now,
    });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.actorAdminId ?? undefined,
      action: 'edge.provider_account.credentials_rotated',
      targetType: 'edge_provider_account',
      targetId: a.id,
      // Booleans only: never a key, an identifier or a hash of one.
      payload: {
        name: row.name,
        provider: row.provider,
        credentialsChanged,
        identifiersChanged,
        qualifiedKept: trusted,
      },
    });
    // The accounts using its token get the new one (tested for each of them
    // by `rotateCredentials`); they keep their trust like this account.
    if (credentialsChanged)
      await syncBorrowedTokens(ctx, (await ctx.db.get(a.id))!, { rotation: true });
    return { ok: true as const, credentialsChanged, identifiersChanged, qualified: trusted };
  },
});

/**
 * The trust override for one of the account's locations (its default one when
 * none is named): trusts the LOCATION, verifies no endpoint. An untrust holds
 * every automatic rule off until an operator trusts again or the credentials
 * change.
 */
export const setQualified = internalMutation({
  args: {
    id: v.id('edgeProviderAccounts'),
    qualified: v.boolean(),
    locationId: v.optional(v.id('edgeLocations')),
    /** DEPRECATED and ignored: the effective template's hash is computed server-side. */
    templateHash: v.optional(v.string()),
    actorAdminId: v.optional(v.id('adminUsers')),
  },
  handler: async (ctx, { id, qualified, locationId, actorAdminId }) => {
    await assertAdmission(ctx.db, 'provider.write');
    const row = await ctx.db.get(id);
    if (!row) throw new ConvexError({ code: 'not_found', message: 'Account not found' });
    const loc = await locationFor(ctx, row, locationId);
    if (qualified) await applyLocationQualification(ctx, row, loc, { by: 'admin', actorAdminId });
    else await untrustLocation(ctx, row, loc, { hold: true, actorAdminId });
    return { ok: true as const };
  },
});

type QualificationCtx = import('./_generated/server').MutationCtx;

/** A named location of the account, else its default one; refused when it has none. */
async function locationFor(
  ctx: { db: import('./_generated/server').DatabaseReader },
  row: Doc<'edgeProviderAccounts'>,
  locationId: Id<'edgeLocations'> | undefined,
): Promise<Doc<'edgeLocations'>> {
  const loc = locationId ? await ctx.db.get(locationId) : await defaultLocationOf(ctx.db, row);
  if (!loc || loc.accountId !== row._id)
    throw new ConvexError({
      code: 'edge.no_location',
      message: 'This account has no location yet; add one first',
    });
  return loc;
}

/**
 * Trust one of the account's locations (`opts.locationId`, else its default
 * one): the account-level entry point kept for the callers that name an
 * account (lib/edges trust rules live in edgeLocations.ts).
 */
export async function applyQualification(
  ctx: QualificationCtx,
  row: Doc<'edgeProviderAccounts'>,
  opts: {
    by: 'admin' | 'auto';
    actorAdminId?: Id<'adminUsers'>;
    locationId?: Id<'edgeLocations'>;
    evidence?: Omit<AutoQualifyEvidence, 'proofCheckedAt'> & { proofCheckedAt?: number };
  },
): Promise<void> {
  const loc = await locationFor(ctx, row, opts.locationId);
  await applyLocationQualification(ctx, row, loc, opts);
}

/**
 * The L7 auto-trust rule (lib/edges/autoQualify.ts) for ONE account: each of
 * its locations is trusted when an active edge there carries a current
 * authenticated proof for the location's effective template NOW. Only ever
 * sets `qualified: true`; every existing invalidation stays. Called after a
 * passing front proof (frontQualify.record) and by the reconcile sweep below.
 * L4 accounts always answer `not_l7`.
 */
export async function evaluateAutoQualificationFor(
  ctx: QualificationCtx,
  accountId: Id<'edgeProviderAccounts'>,
  now = Date.now(),
): Promise<{ qualified: boolean; code: string | null }> {
  const row = await ctx.db.get(accountId);
  if (!row) return { qualified: false, code: 'account_not_found' };
  const locations = await locationsOfAccount(ctx.db, row._id);
  if (locations.length === 0) return { qualified: false, code: 'no_location' };
  // Every location is judged; the answer is the default location's (an
  // account with one location reads exactly as before locations existed).
  const dflt = await defaultLocationOf(ctx.db, row);
  let answer: { qualified: boolean; code: string | null } | null = null;
  for (const loc of locations) {
    const r = await evaluateAutoQualificationForLocation(ctx, row, loc, now);
    if (!answer || loc._id === dflt?._id) answer = r;
  }
  return answer!;
}

/**
 * The reconcile sweep: every enabled, untrusted, unheld location of an
 * enabled L7 account is evaluated (bounded: the tables are operator-scale).
 * L4 locations are never looked at here; they are trusted only by an operator.
 */
export const reconcileAutoQualification = internalMutation({
  args: {},
  handler: async (ctx) => {
    const now = Date.now();
    let evaluated = 0;
    let qualified = 0;
    for (const row of await ctx.db.query('edgeProviderAccounts').collect()) {
      if (!row.enabled || edgeLayerOf(row.provider) !== 'l7') continue;
      for (const loc of await locationsOfAccount(ctx.db, row._id)) {
        if (!loc.enabled || loc.qualified || loc.autoQualifyHold) continue;
        evaluated++;
        if ((await evaluateAutoQualificationForLocation(ctx, row, loc, now)).qualified) qualified++;
      }
    }
    return { evaluated, qualified };
  },
});

/** Stamp a credential test outcome: a code, plus the redacted provider answer on a failure. */
export const recordTest = internalMutation({
  args: {
    id: v.id('edgeProviderAccounts'),
    ok: v.boolean(),
    code: v.optional(v.string()),
    detail: v.optional(v.string()),
    /**
     * Facts the test read at the provider that planning needs but the operator
     * never enters (a zone's encryption mode, its WebSocket switch). Stored so a
     * rotation can freeze them into an edge's intent instead of guessing.
     */
    observed: v.optional(v.record(v.string(), v.string())),
  },
  handler: async (ctx, { id, ok, code, detail, observed }) => {
    const row = await ctx.db.get(id);
    if (!row) return null;
    const now = Date.now();
    await ctx.db.patch(id, {
      ...(ok
        ? { lastTestOkAt: now, lastTestError: undefined, lastTestErrorDetail: undefined }
        : {
            lastTestError: (code ?? 'error').slice(0, 64),
            lastTestErrorDetail: detail ? detail.slice(0, 700) : undefined,
          }),
      // A test that observed nothing leaves the previous observation alone: an
      // adapter with no facts to report is not evidence that the zone changed.
      ...(observed && Object.keys(observed).length > 0
        ? { observedSettings: JSON.stringify(observed).slice(0, 4_000), observedAt: now }
        : {}),
      updatedAt: now,
    });
    return null;
  },
});

/**
 * An issued shared certificate is read again this often; one still waiting, renewing
 * or close to expiry (`SHARED_CERTIFICATE_EXPIRY_WARN_MS`), every pass.
 */
export const SHARED_CERTIFICATE_RECHECK_MS = 30 * 60_000;
/** The adapters' "renewal is late" threshold (Fastly `CERTIFICATE_EXPIRY_WARN_MS`), mirrored for the isolate. */
export const SHARED_CERTIFICATE_EXPIRY_WARN_MS = 7 * 24 * 60 * 60_000;

/**
 * The zones whose shared certificate the reconcile cron reads now: a zone of
 * an account that uses one (its default says so, or a front there does) or
 * still records one (so one switched back is cleared), when it has not been
 * read yet, is not issued, or was last read longer ago than the recheck
 * interval.
 */
export const listForSharedCertificates = internalQuery({
  args: { now: v.number() },
  handler: async (ctx, { now }) => {
    const out: Array<{ accountId: Id<'edgeProviderAccounts'>; locationId: Id<'edgeLocations'> }> =
      [];
    for (const r of await ctx.db.query('edgeProviderAccounts').collect()) {
      if (!EDGE_PROVIDER_CAPABILITIES[r.provider].sharedCertificates) continue;
      // The account's default, or a node that chose the wildcard there.
      const byDefault = accountOptionDefaultsOf(r).certificateScope === 'wildcard';
      for (const loc of await locationsOfAccount(ctx.db, r._id)) {
        const uses = byDefault || (await sharedCertificateUsers(ctx.db, loc)) > 0;
        const sc = loc.sharedCertificate;
        if (!uses && !sc) continue;
        // A renewal is watched as closely as a first issuance: it is the one
        // wait that can let every front in the zone lapse at once. One the
        // account switched away from is only kept in view (it can be removed
        // from the account page).
        const expiring =
          !!sc?.notAfter && Date.parse(sc.notAfter) - now < SHARED_CERTIFICATE_EXPIRY_WARN_MS;
        const settled = !!sc && sc.state === 'issued' && !sc.code && !expiring;
        if (!sc || (uses && !settled) || now - sc.checkedAt >= SHARED_CERTIFICATE_RECHECK_MS)
          out.push({ accountId: r._id, locationId: loc._id });
      }
    }
    return out;
  },
});

/** The shared resources edges of the account ordered (`tls_subscription:<id>`, ...). */
export const orderedSharedResourcesOf = internalQuery({
  args: { accountId: v.id('edgeProviderAccounts') },
  handler: async (ctx, { accountId }): Promise<string[]> =>
    (await ctx.db.get(accountId))?.orderedSharedResources ?? [],
});

/** A provider failing this many calls in a row is raised as attention `account_api_failing`. */
export const API_FAILING_AFTER = 3;

/**
 * One provider API outcome of an account (edgeProviderOps `tracked`): a
 * provider-side failure counts, a success resets the run. Writes only when the
 * count moves, so a healthy account costs nothing. `updatedAt` is left alone:
 * it is the row version a credential rotation compares against.
 */
export const recordApiOutcome = internalMutation({
  args: { id: v.id('edgeProviderAccounts'), failure: v.union(v.string(), v.null()) },
  handler: async (ctx, { id, failure }) => {
    const row = await ctx.db.get(id);
    if (!row) return null;
    const now = Date.now();
    if (failure === null) {
      if ((row.apiFailures ?? 0) === 0) return null;
      await ctx.db.patch(id, {
        apiFailures: 0,
        apiFailingSince: undefined,
        lastApiError: undefined,
      });
      return null;
    }
    await ctx.db.patch(id, {
      apiFailures: (row.apiFailures ?? 0) + 1,
      apiFailingSince: row.apiFailingSince ?? now,
      lastApiError: failure.slice(0, 64),
    });
    return null;
  },
});

/** Store the latest provider inventory pull of one location (the account's default when none is named). */
export const recordInventory = internalMutation({
  args: {
    id: v.id('edgeProviderAccounts'),
    locationId: v.optional(v.id('edgeLocations')),
    inventory: v.string(),
  },
  handler: async (ctx, { id, locationId, inventory }) => {
    const row = await ctx.db.get(id);
    if (!row) return null;
    const loc = locationId ? await ctx.db.get(locationId) : await defaultLocationOf(ctx.db, row);
    if (!loc || loc.accountId !== row._id) return null;
    await ctx.db.patch(loc._id, {
      inventorySnapshot: inventory.slice(0, 200_000),
      inventoryAt: Date.now(),
      updatedAt: Date.now(),
    });
    return null;
  },
});

/**
 * Atomically reserve one allocation against the account's daily budget.
 * Returns false (nothing changed) when the budget is exhausted. Called inside
 * the edge-insert mutation so a reservation and its edge row commit together.
 */
export async function reserveAllocation(
  ctx: {
    db: {
      get: (id: Id<'edgeProviderAccounts'>) => Promise<Doc<'edgeProviderAccounts'> | null>;
      patch: (
        id: Id<'edgeProviderAccounts'>,
        p: Partial<Doc<'edgeProviderAccounts'>>,
      ) => Promise<void>;
    };
  },
  id: Id<'edgeProviderAccounts'>,
): Promise<boolean> {
  const row = await ctx.db.get(id);
  if (!row) return false;
  const today = dayKey();
  const used = row.allocationsDayKey === today ? row.allocationsToday : 0;
  if (row.dailyAllocationBudget > 0 && used >= row.dailyAllocationBudget) return false;
  await ctx.db.patch(id, {
    allocationsDayKey: today,
    allocationsToday: used + 1,
    updatedAt: Date.now(),
  });
  return true;
}

/**
 * Before deploying a build from before provider options: removes every field
 * this feature wrote, page by page (Convex refuses an older schema while they
 * exist), keeping what the older build reads. An account keeps the copy of its
 * certificate defaults under `settings` (written on every settings write);
 * picks, edges, rotations and runs lose their option fields, and an address an
 * edge learned after its tick is dropped (the next describe reports it again).
 * Run `edgeProviderAccounts:purgeOptionsForRollback` with no arguments; it
 * schedules itself through every step.
 */
export const purgeOptionsForRollback = internalMutation({
  args: {
    step: v.optional(
      v.union(
        v.literal('accounts'),
        v.literal('relays'),
        v.literal('edges'),
        v.literal('rotations'),
        v.literal('runs'),
      ),
    ),
    cursor: v.optional(v.union(v.string(), v.null())),
  },
  handler: async (ctx, a) => {
    const step = a.step ?? 'accounts';
    const next = {
      accounts: 'relays',
      relays: 'edges',
      edges: 'rotations',
      rotations: 'runs',
      runs: null,
    } as const;
    const PAGE = 200;
    let done = true;
    let cursor: string | null = null;
    if (step === 'accounts') {
      for (const r of await ctx.db.query('edgeProviderAccounts').collect()) {
        if (r.optionDefaults === undefined) continue;
        await ctx.db.patch(r._id, {
          settings: settingsWithOptionCopy(
            r.provider,
            r.settings as Record<string, unknown>,
            accountOptionDefaultsOf(r),
          ) as never,
          optionDefaults: undefined,
        });
      }
    } else if (step === 'relays') {
      for (const r of await ctx.db.query('relays').collect())
        if (r.providerSet?.some((p) => p.options !== undefined))
          await ctx.db.patch(r._id, {
            providerSet: r.providerSet.map(({ options: _o, ...p }) => p),
          });
    } else {
      const page =
        step === 'edges'
          ? await ctx.db.query('edges').paginate({ cursor: a.cursor ?? null, numItems: PAGE })
          : step === 'rotations'
            ? await ctx.db
                .query('edgeRotations')
                .paginate({ cursor: a.cursor ?? null, numItems: PAGE })
            : await ctx.db
                .query('edgeSetupRuns')
                .paginate({ cursor: a.cursor ?? null, numItems: PAGE });
      for (const row of page.page) {
        if (step === 'edges') {
          const e = row as Doc<'edges'>;
          if (
            e.choices !== undefined ||
            e.baseTemplateHash !== undefined ||
            e.learnedAddresses !== undefined
          )
            await ctx.db.patch(e._id, {
              choices: undefined,
              baseTemplateHash: undefined,
              learnedAddresses: undefined,
            });
        } else if (step === 'rotations') {
          const r = row as Doc<'edgeRotations'>;
          if (r.requestedOptions !== undefined)
            await ctx.db.patch(r._id, { requestedOptions: undefined });
        } else {
          const r = row as Doc<'edgeSetupRuns'>;
          if (r.picks?.some((p) => p.options !== undefined))
            await ctx.db.patch(r._id, { picks: r.picks.map(({ options: _o, ...p }) => p) });
        }
      }
      done = page.isDone;
      cursor = page.continueCursor;
    }
    const following = done ? next[step] : step;
    if (following)
      await ctx.scheduler.runAfter(0, internal.edgeProviderAccounts.purgeOptionsForRollback, {
        step: following,
        cursor: done ? null : cursor,
      });
    return { step, done };
  },
});

/**
 * Deploy step (seedCutover), idempotent:
 *  - an account whose certificate defaults are still only under `settings`
 *    (the Fastly authority and scope from before options) gets them in
 *    `optionDefaults` too. The copy under `settings` STAYS
 *    (`settingsWithOptionCopy`): a build from before options, deployed again,
 *    finds rows its schema accepts and the certificate the account uses. The
 *    effective configuration is unchanged, so trust, `credentialsChangedAt`
 *    and every location stay as they are;
 *  - a node's pick from before options on such an account gets the account's
 *    certificate defaults copied in, as a pick made now does: a later change of
 *    the account's defaults reaches nodes protected after it, never one that
 *    exists (the account page says so).
 */
export const migrateOptionDefaults = internalMutation({
  args: {},
  handler: async (ctx) => {
    let moved = 0;
    for (const row of await ctx.db.query('edgeProviderAccounts').collect()) {
      if (certificateKeysOf(row.provider).length === 0) continue;
      const defaults = accountOptionDefaultsOf(row);
      const optionDefaults = row.optionDefaults ?? storedOptions(defaults);
      const settings = settingsWithOptionCopy(
        row.provider,
        row.settings as Record<string, unknown>,
        defaults,
      );
      if (optionDefaults === row.optionDefaults && settingsEqual(settings, row.settings)) continue;
      await ctx.db.patch(row._id, { settings: settings as never, optionDefaults });
      await writeAuditLog(ctx, {
        actorType: 'system',
        action: 'edge.provider_account.options_migrated',
        targetType: 'edge_provider_account',
        targetId: row._id,
        payload: { name: row.name, provider: row.provider, keys: certificateKeysOf(row.provider) },
      });
      moved++;
    }
    let picks = 0;
    for (const relay of await ctx.db.query('relays').collect()) {
      if (!relay.providerSet?.some((p) => p.options === undefined)) continue;
      let changed = false;
      const next = [];
      for (const p of relay.providerSet) {
        if (p.options !== undefined) {
          next.push(p);
          continue;
        }
        const location = await ctx.db.get(p.locationId);
        const account = location ? await ctx.db.get(location.accountId) : null;
        if (!account || certificateKeysOf(account.provider).length === 0) {
          next.push(p);
          continue;
        }
        const values = certificateValuesFor(
          account.provider,
          accountOptionDefaultsOf(account),
          null,
        );
        next.push({ ...p, options: JSON.stringify(values) });
        changed = true;
        picks++;
      }
      if (changed) await ctx.db.patch(relay._id, { providerSet: next });
    }
    return { moved, picks };
  },
});

/**
 * Deploy step (seedCutover), idempotent: the deployment-wide switch that let
 * every DNS provider's account front traffic (`edge.l7.dnsProvidersFront`)
 * becomes each DNS account's own choice. A DNS account that has none yet
 * (`frontsTraffic` unset: every one created before this deploy) takes the
 * switch's stored value, on or off (absent = off, its default), so what fronts
 * and what does not stays exactly as it was; trust and `credentialsChangedAt`
 * are untouched. Then the switch row is deleted: nothing reads it any more,
 * and a new account always stores its choice, so a later run finds nothing to
 * do. `restoreDnsFrontingForRollback` undoes it before an older build.
 */
export const migrateDnsFronting = internalMutation({
  args: {},
  handler: async (ctx) => {
    const row = await ctx.db
      .query('appSettings')
      .withIndex('by_key', (q) => q.eq('key', LEGACY_DNS_PROVIDERS_FRONT_KEY))
      .unique();
    // The value as the old build read it: JSON `true` is on, anything else off.
    let fronts = false;
    try {
      fronts = row ? JSON.parse(row.value) === true : false;
    } catch {
      fronts = false;
    }
    let migrated = 0;
    for (const a of await ctx.db.query('edgeProviderAccounts').collect()) {
      if (edgeRoleOf(a.provider) !== 'dns' || a.frontsTraffic !== undefined) continue;
      await ctx.db.patch(a._id, { frontsTraffic: fronts });
      await writeAuditLog(ctx, {
        actorType: 'system',
        action: 'edge.provider_account.fronting_migrated',
        targetType: 'edge_provider_account',
        targetId: a._id,
        payload: { name: a.name, provider: a.provider, frontsTraffic: fronts },
      });
      migrated++;
    }
    if (row) await ctx.db.delete(row._id);
    return { migrated, switchWas: row ? fronts : null };
  },
});

/**
 * Rollback helper: run BEFORE deploying a build from before per-account
 * fronting. That build's schema has no `frontsTraffic` (Convex refuses it while
 * a row holds the field) and reads the deployment-wide switch instead, so the
 * field is removed from every account and the switch is written back: on when
 * any DNS account was set to DNS and fronting (the old build then lets every
 * DNS account front, the nearest it can come), off otherwise.
 */
export const restoreDnsFrontingForRollback = internalMutation({
  args: {},
  handler: async (ctx) => {
    let anyFronts = false;
    let cleared = 0;
    for (const a of await ctx.db.query('edgeProviderAccounts').collect()) {
      if (a.frontsTraffic === undefined) continue;
      if (edgeRoleOf(a.provider) === 'dns' && a.frontsTraffic) anyFronts = true;
      await ctx.db.patch(a._id, { frontsTraffic: undefined });
      cleared++;
    }
    await upsertSettingRow(ctx, LEGACY_DNS_PROVIDERS_FRONT_KEY, anyFronts ? 'true' : 'false');
    return { cleared, switchOn: anyFronts };
  },
});

/**
 * The limit pairs an account was created with before the defaults were raised,
 * left as they were: the server's own (an API create without limits) and the
 * admin form's pre-filled values. Matched as a PAIR, so an account where
 * either limit was changed afterwards keeps both.
 */
export const OLD_DEFAULT_LIMITS: ReadonlyArray<{
  maxLiveEdges: number;
  dailyAllocationBudget: number;
}> = [
  { maxLiveEdges: 6, dailyAllocationBudget: 10 },
  { maxLiveEdges: 4, dailyAllocationBudget: 6 },
];

/**
 * Operator-run, idempotent: an account still holding one of the old default
 * limit pairs (`OLD_DEFAULT_LIMITS`) is raised to today's defaults
 * (`DEFAULT_MAX_LIVE_EDGES` live, `DEFAULT_DAILY_ALLOCATION_BUDGET` a day).
 * Any other pair is an admin's choice and is left alone. A location never had
 * a default cap (it is the account's unless an operator set one), so locations
 * are only counted. `dryRun` (the default) reports and writes nothing; a real
 * run audits `admin.edge.limits_raised` per account.
 */
export const raiseOldDefaultLimits = internalMutation({
  args: { dryRun: v.optional(v.boolean()) },
  handler: async (ctx, { dryRun }) => {
    const dry = dryRun !== false;
    const to = {
      maxLiveEdges: DEFAULT_MAX_LIVE_EDGES,
      dailyAllocationBudget: DEFAULT_DAILY_ALLOCATION_BUDGET,
    };
    const raised: Array<{
      id: Id<'edgeProviderAccounts'>;
      name: string;
      provider: EdgeProviderId;
      from: { maxLiveEdges: number; dailyAllocationBudget: number };
    }> = [];
    let kept = 0;
    for (const row of await ctx.db.query('edgeProviderAccounts').collect()) {
      const old = OLD_DEFAULT_LIMITS.some(
        (d) =>
          d.maxLiveEdges === row.maxLiveEdges &&
          d.dailyAllocationBudget === row.dailyAllocationBudget,
      );
      if (!old) {
        kept++;
        continue;
      }
      const from = {
        maxLiveEdges: row.maxLiveEdges,
        dailyAllocationBudget: row.dailyAllocationBudget,
      };
      raised.push({ id: row._id, name: row.name, provider: row.provider, from });
      if (dry) continue;
      await ctx.db.patch(row._id, { ...to, updatedAt: Date.now() });
      await writeAuditLog(ctx, {
        actorType: 'system',
        action: 'admin.edge.limits_raised',
        targetType: 'edge_provider_account',
        targetId: row._id,
        payload: {
          name: row.name,
          provider: row.provider,
          fromMaxLiveEdges: from.maxLiveEdges,
          maxLiveEdges: to.maxLiveEdges,
          fromDailyAllocationBudget: from.dailyAllocationBudget,
          dailyAllocationBudget: to.dailyAllocationBudget,
        },
      });
    }
    let locationCaps = 0;
    for (const loc of await ctx.db.query('edgeLocations').collect())
      if (loc.maxLiveEdges !== undefined) locationCaps++;
    return { dryRun: dry, to, raised, kept, locationCaps };
  },
});
