/**
 * Connection modes: the member-facing transport choice, DB-DRIVEN — families
 * ("Freedom Mode", "Privacy Mode") and their transport leaves (WebSocket,
 * REALITY, ...) are rows in `connectionModeFamilies` / `connectionModes`,
 * fully admin-managed (create/edit/delete in the CMS, no code change to add
 * one). A mode is ORTHOGONAL to the entitlement tier (the tier sets limits).
 *
 * The compiled DEFAULT_* rows below serve two jobs:
 *   1. the SEED a fresh deploy inserts (seed:seedConnectionModes), and
 *   2. the READ FALLBACK while both tables are empty (the clients-catalog
 *      pattern), so the picker is never blank pre-seed or on a wiped stack.
 *
 * A mode carries a `deliveryStyle` CAPABILITY FLAG (closed code enum — the
 * admin picks one, the set itself never comes from data):
 *   - 'url'       → the auto-updating subscription URL is the star.
 *   - 'rawConfig' → the raw config is the deliverable; the URL is hidden and
 *                   S3 mirrors are suppressed (the privacy posture).
 *
 * A mode may be a BUNDLE (`bundleModeSlugs`, docs/auto-mode-design.md): it has
 * no pool of its own, and a key of it sits in one group per member mode, so
 * the member's app gets every member mode's entries and picks one that works.
 * Only Freedom modes bundle (`bundleProblem`).
 *
 * Modes declare backend APPLICABILITY (`backends`, the clients.backends
 * pattern); per-backend AVAILABILITY additionally requires a bound placement
 * on placement-capable backends and is composed in lib/placement.ts — this
 * module never reads a placement store. Admin label/description override the
 * SPA's compiled i18n (null → i18n for built-in slugs, humanized slug
 * otherwise); publicConfig ships copy + availability, never a placement.
 */
import type { DatabaseReader } from '../_generated/server';
import type { Doc } from '../_generated/dataModel';
import type { BackendId } from './backendIds';
import { isHysteriaMode } from '../../src/shared/hysteriaModes';
import { isXhttpMode } from '../../src/shared/xhttpModes';

export type DeliveryStyle = 'url' | 'rawConfig';

/** Row-shaped compiled defaults (seed source + empty-table read fallback). */
export interface DefaultFamilyRow {
  slug: string;
  iconId: string;
  audienceKeyed: boolean; // built-in: the SPA has i18n copy for this slug
  enabled: boolean;
  order: number;
}

export interface DefaultModeRow {
  slug: string;
  familySlug: string;
  deliveryStyle: DeliveryStyle;
  enabled: boolean;
  isFamilyDefault: boolean;
  isCensorshipRecommended?: boolean;
  backends: BackendId[];
  order: number;
  /** The backup mode (connectionModes.fallbackModeSlug). */
  fallbackModeSlug?: string;
  /** The member modes of a bundle (connectionModes.bundleModeSlugs). */
  bundleModeSlugs?: string[];
  /**
   * The BUILT_IN_MODES_VERSION this mode was added in (1 = the first catalog).
   * The seed inserts a mode only where this is newer than what the deployment
   * has seen, so one an admin deleted on purpose is never resurrected.
   */
  since?: number;
}

export const DEFAULT_CONNECTION_MODE_FAMILIES: readonly DefaultFamilyRow[] = [
  { slug: 'freedom', iconId: 'zap', audienceKeyed: true, enabled: true, order: 0 },
  { slug: 'privacy', iconId: 'shield-check', audienceKeyed: true, enabled: true, order: 1 },
] as const;

export const DEFAULT_CONNECTION_MODES: readonly DefaultModeRow[] = [
  {
    // Automatic: one key in every Freedom mode's group, so the member's app
    // finds a way through without a mode switch (docs/auto-mode-design.md).
    // Ships dark, and stays unavailable while BUNDLE_DELIVERY_READY is false.
    slug: 'freedom-auto',
    familySlug: 'freedom',
    deliveryStyle: 'url',
    enabled: false,
    isFamilyDefault: false,
    backends: ['remnawave'],
    order: -1,
    bundleModeSlugs: ['freedom-ws', 'freedom-reality', 'freedom-xhttp'],
    since: 4,
  },
  {
    slug: 'freedom-ws',
    familySlug: 'freedom',
    deliveryStyle: 'url',
    enabled: true,
    isFamilyDefault: true,
    backends: ['remnawave'],
    order: 0,
  },
  {
    // Ships dark: stays off until origin mode groups are bound and it has been
    // tested. The operator turns it on in the admin CMS. URL delivery on
    // purpose: a subscription re-fetch picks up an origin-edge address change,
    // a copied raw config never would (raw configs stay an expert-only path).
    slug: 'freedom-reality',
    familySlug: 'freedom',
    deliveryStyle: 'url',
    enabled: false,
    isFamilyDefault: false,
    // The geo suggestion for censored regions targets this leaf (Privacy Mode
    // is deliberately NOT censorship-recommended — its decoy is SNI-blocked in
    // China by design).
    isCensorshipRecommended: true,
    backends: ['remnawave'],
    order: 1,
  },
  {
    // XHTTP under REALITY behind an L4 edge. Ships dark: Xray and Mihomo
    // clients only (sing-box has no XHTTP), so the operator turns it on once
    // the client catalog says which apps carry it.
    slug: 'freedom-xhttp',
    familySlug: 'freedom',
    deliveryStyle: 'url',
    enabled: false,
    isFamilyDefault: false,
    backends: ['remnawave'],
    order: 2,
    since: 2,
  },
  {
    slug: 'privacy-reality',
    familySlug: 'privacy',
    deliveryStyle: 'rawConfig',
    enabled: true,
    isFamilyDefault: true,
    backends: ['remnawave'],
    order: 0,
  },
  {
    // Hysteria 2 (QUIC over UDP) on the Privacy nodes, beside their REALITY
    // (docs/privacy.md §5c). One transport, like every built-in mode: a key
    // carries the Hysteria entry alone, with no backup from another mode, and
    // a member whose network blocks UDP picks another mode. Ranked after
    // REALITY. Ships dark: it is available only once a node serves it beside
    // REALITY, and the operator turns it on once the client catalog says which
    // apps verify its certificate pin.
    slug: 'privacy-hysteria',
    familySlug: 'privacy',
    deliveryStyle: 'rawConfig',
    enabled: false,
    isFamilyDefault: false,
    backends: ['remnawave'],
    order: 1,
    since: 3,
  },
] as const;

/**
 * Bumped whenever a built-in mode is ADDED, or a built-in's stored default
 * changes: the seed inserts the built-ins a deployment does not have yet, once
 * per version, without resurrecting one an admin removed on purpose after that
 * version, and applies each version's one-time rewrite of an existing row
 * (convex/seed.ts `seedConnectionModes`).
 *   4: `freedom-auto` (Automatic) is added.
 *   5: `privacy-hysteria` loses its `privacy-reality` backup (one transport
 *      per mode), and keys already holding the backup group leave it.
 */
export const BUILT_IN_MODES_VERSION = 5;

/** The backup the built-in `privacy-hysteria` shipped with before version 5. */
export const PRIVACY_HYSTERIA_FORMER_BACKUP = 'privacy-reality';

/**
 * Whether a bundle mode can be served yet. Issuance and delivery learn to put
 * a key in every member mode's group and to serve one node per mode in later
 * changes (docs/auto-mode-design.md "PR breakdown"); until then a bundle is
 * configurable but never available, so no member can land on it.
 */
export const BUNDLE_DELIVERY_READY = true;

/** A bundle needs at least this many members, and this many available ones to be offered. */
export const MIN_BUNDLE_MEMBERS = 2;

export const DEFAULT_CONNECTION_MODE = 'freedom-ws';

/**
 * The English member-facing names of the built-in families and modes, for text
 * FCP writes where the SPA's translations are not at hand (the subscription
 * title apps show, `lib/subscriptionTitle.ts`). The SPA's English copy
 * (messages/en.json `delivery.*Title`) is the source: a family's title is this
 * name plus " Mode" ("Freedom Mode"), a mode's is this name; a test keeps them
 * in step.
 */
export const BUILT_IN_FAMILY_NAMES_EN: Readonly<Record<string, string>> = {
  freedom: 'Freedom',
  privacy: 'Privacy',
};
export const BUILT_IN_MODE_NAMES_EN: Readonly<Record<string, string>> = {
  'freedom-auto': 'Automatic',
  'freedom-ws': 'WebSocket',
  'freedom-reality': 'REALITY',
  'freedom-xhttp': 'XHTTP',
  'privacy-reality': 'REALITY',
  'privacy-hysteria': 'Hysteria',
};

/** Built-in slugs: rows the SPA has compiled i18n copy for (label may stay
 *  null) and the seed manages. Everything else is admin-created. */
export const BUILT_IN_FAMILY_SLUGS: ReadonlySet<string> = new Set(
  DEFAULT_CONNECTION_MODE_FAMILIES.map((f) => f.slug),
);
export const BUILT_IN_MODE_SLUGS: ReadonlySet<string> = new Set(
  DEFAULT_CONNECTION_MODES.map((m) => m.slug),
);

/** The wire id everywhere (users.connectionModeId, matrix cells, audits). */
export const MODE_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;

// The default-mode pointer stays a single appSettings key (a per-row isDefault
// column would need exactly-one-true bookkeeping in every mutation).
export const CONNECTION_MODE_DEFAULT_KEY = 'connectionMode.default';

// --- resolution --------------------------------------------------------------

/** Server-side resolved family. */
export interface ConnectionModeFamily {
  id: string; // the slug
  label: string | null;
  description: string | null;
  audience: string | null;
  iconId: string;
  enabled: boolean;
  order: number;
  builtIn: boolean;
}

/** Server-side resolved mode. `enabled` = own toggle AND the family's (a
 *  missing/deleted family row resolves DISABLED, fail-safe, and is flagged
 *  `orphaned` for the admin view). */
export interface ConnectionMode {
  id: string; // the slug
  family: string;
  deliveryStyle: DeliveryStyle;
  label: string | null;
  description: string | null;
  enabled: boolean;
  ownEnabled: boolean;
  orphaned: boolean;
  isDefault: boolean;
  isFamilyDefault: boolean;
  isCensorshipRecommended: boolean;
  backends: BackendId[];
  order: number;
  builtIn: boolean;
  /**
   * The mode a key of this mode is also placed in, as a backup; null without
   * one, as on every built-in mode (one transport per mode). The mode is
   * available only where its backup is too and a node serves both
   * (lib/placement.ts).
   */
  fallbackModeSlug: string | null;
  /** The member modes when this mode is a bundle, in order; [] otherwise. */
  bundleModeSlugs: string[];
}

export interface ModeCatalog {
  families: ConnectionModeFamily[];
  modes: ConnectionMode[];
}

function trimmedOrNull(v: string | undefined): string | null {
  return typeof v === 'string' && v.trim() ? v : null;
}

async function readDefaultPointer(db: DatabaseReader): Promise<string | null> {
  const row = await db
    .query('appSettings')
    .withIndex('by_key', (q) => q.eq('key', CONNECTION_MODE_DEFAULT_KEY))
    .unique();
  if (!row) return null;
  try {
    const parsed: unknown = JSON.parse(row.value);
    return typeof parsed === 'string' ? parsed : null;
  } catch {
    return null;
  }
}

type FamilySource = Pick<
  Doc<'connectionModeFamilies'>,
  'slug' | 'label' | 'description' | 'audience' | 'iconId' | 'enabled' | 'order'
>;
type ModeSource = Pick<
  Doc<'connectionModes'>,
  | 'slug'
  | 'familySlug'
  | 'deliveryStyle'
  | 'label'
  | 'description'
  | 'enabled'
  | 'isFamilyDefault'
  | 'isCensorshipRecommended'
  | 'backends'
  | 'order'
  | 'fallbackModeSlug'
  | 'bundleModeSlugs'
>;

function defaultFamilySources(): FamilySource[] {
  return DEFAULT_CONNECTION_MODE_FAMILIES.map((f) => ({
    slug: f.slug,
    iconId: f.iconId,
    enabled: f.enabled,
    order: f.order,
  }));
}

function defaultModeSources(): ModeSource[] {
  return DEFAULT_CONNECTION_MODES.map((m) => ({
    slug: m.slug,
    familySlug: m.familySlug,
    deliveryStyle: m.deliveryStyle,
    enabled: m.enabled,
    isFamilyDefault: m.isFamilyDefault,
    isCensorshipRecommended: m.isCensorshipRecommended,
    backends: [...m.backends],
    order: m.order,
    ...(m.fallbackModeSlug ? { fallbackModeSlug: m.fallbackModeSlug } : {}),
    ...(m.bundleModeSlugs ? { bundleModeSlugs: [...m.bundleModeSlugs] } : {}),
  }));
}

export function byFamilyThenOrder(
  familyOrder: Map<string, number>,
): (a: ConnectionMode, b: ConnectionMode) => number {
  return (a, b) =>
    (familyOrder.get(a.family) ?? Number.MAX_SAFE_INTEGER) -
      (familyOrder.get(b.family) ?? Number.MAX_SAFE_INTEGER) ||
    a.order - b.order ||
    a.id.localeCompare(b.id);
}

/**
 * The resolved catalog, fail-safe: DB rows, or the compiled defaults while
 * BOTH tables are empty (fresh deploy / pre-seed window). Modes are sorted
 * (family order, mode order); exactly one carries `isDefault` via the ladder
 * stored pointer (if enabled) → compiled default (if enabled) → first enabled
 * → compiled default. Never throws on row content.
 */
export async function resolveModeCatalog(db: DatabaseReader): Promise<ModeCatalog> {
  const [familyRows, modeRows] = await Promise.all([
    db.query('connectionModeFamilies').collect(),
    db.query('connectionModes').collect(),
  ]);
  const seeded = familyRows.length > 0 || modeRows.length > 0;
  const familySources: FamilySource[] = seeded ? familyRows : defaultFamilySources();
  const modeSources: ModeSource[] = seeded ? modeRows : defaultModeSources();

  const families: ConnectionModeFamily[] = familySources
    .map((f) => ({
      id: f.slug,
      label: trimmedOrNull(f.label),
      description: trimmedOrNull(f.description),
      audience: trimmedOrNull(f.audience),
      iconId: f.iconId,
      enabled: f.enabled,
      order: f.order,
      builtIn: BUILT_IN_FAMILY_SLUGS.has(f.slug),
    }))
    .sort((a, b) => a.order - b.order || a.id.localeCompare(b.id));

  const familyEnabled = new Map(families.map((f) => [f.id, f.enabled]));
  const familyOrder = new Map(families.map((f) => [f.id, f.order]));

  const modes: ConnectionMode[] = modeSources
    .map((m) => {
      const orphaned = !familyEnabled.has(m.familySlug);
      return {
        id: m.slug,
        family: m.familySlug,
        deliveryStyle: m.deliveryStyle,
        label: trimmedOrNull(m.label),
        description: trimmedOrNull(m.description),
        ownEnabled: m.enabled,
        // Fail-safe: a mode whose family row is missing resolves disabled.
        enabled: m.enabled && (familyEnabled.get(m.familySlug) ?? false),
        orphaned,
        isDefault: false,
        isFamilyDefault: m.isFamilyDefault,
        isCensorshipRecommended: m.isCensorshipRecommended === true,
        backends: [...m.backends],
        order: m.order,
        builtIn: BUILT_IN_MODE_SLUGS.has(m.slug),
        fallbackModeSlug: trimmedOrNull(m.fallbackModeSlug),
        bundleModeSlugs: [...(m.bundleModeSlugs ?? [])],
      };
    })
    .sort(byFamilyThenOrder(familyOrder));

  // The default must be a mode a member can actually land on: an admin who
  // disables the current default must not leave every new account pointing at
  // a dead id. A bundle is never one while bundle delivery is not ready.
  const stored = await readDefaultPointer(db);
  const usable = (id: string | null) => id != null && modes.some((m) => m.id === id && pickable(m));
  const defaultId =
    (usable(stored) ? stored : null) ??
    (usable(DEFAULT_CONNECTION_MODE) ? DEFAULT_CONNECTION_MODE : null) ??
    modes.find(pickable)?.id ??
    DEFAULT_CONNECTION_MODE;
  for (const m of modes) m.isDefault = m.id === defaultId;
  return { families, modes };
}

/**
 * Whether a member may hold this mode at all: enabled, and not a bundle while
 * bundle delivery is not ready (issuance and delivery do not serve one yet, so
 * a member who picked one would be stuck on a mode nothing offers).
 */
export function pickable(m: Pick<ConnectionMode, 'enabled' | 'bundleModeSlugs'>): boolean {
  return m.enabled && (BUNDLE_DELIVERY_READY || m.bundleModeSlugs.length === 0);
}

/**
 * The default a NEW member actually lands on, judged by `servable` (a member
 * can be served on it: enabled, bound, a node in its pool). The configured
 * default while it is servable; otherwise the first servable mode of the same
 * family, then of the catalog, in catalog order. With nothing servable yet
 * (bring-up: no pool bound, no node anywhere) it stays the configured one, so
 * issuance still follows it. Null only for an empty catalog.
 */
export function effectiveDefaultId<M extends ConnectionMode>(
  modes: readonly M[],
  servable: (m: M) => boolean,
): string | null {
  const configured = modes.find((m) => m.isDefault) ?? null;
  if (configured && servable(configured)) return configured.id;
  const sameFamily = configured
    ? modes.find((m) => m.family === configured.family && servable(m))
    : undefined;
  return (sameFamily ?? modes.find(servable))?.id ?? configured?.id ?? null;
}

/** The CONFIGURED default mode id (the catalog alone, availability not judged).
 *  Never a disabled mode while any mode is enabled — see resolveModeCatalog.
 *  What a new member lands on is `effectiveDefaultId` over the availability. */
export async function resolveDefaultModeId(db: DatabaseReader): Promise<string> {
  const { modes } = await resolveModeCatalog(db);
  return modes.find((m) => m.isDefault)?.id ?? DEFAULT_CONNECTION_MODE;
}

// --- public projection --------------------------------------------------------

/** Public-safe mode projection. Disabled modes are OMITTED, not flagged, so
 *  publicConfig never advertises what an operator turned off; a member sitting
 *  on a disabled mode is served their own mode via the account view's
 *  `currentMode` projection instead. `availableBackends` = the backends the
 *  mode is actually selectable on (enabled AND applicable AND bound where the
 *  backend has a placement concept — composed by lib/placement.ts). */
export interface PublicConnectionMode {
  id: string;
  family: string;
  deliveryStyle: DeliveryStyle;
  label: string | null;
  description: string | null;
  isDefault: boolean;
  isFamilyDefault: boolean;
  availableBackends: BackendId[];
  available: boolean;
  /** The member modes when this mode is a bundle (slugs only, never a placement). */
  bundle?: string[];
}

export interface PublicConnectionModeFamily {
  id: string;
  label: string | null;
  description: string | null;
  audience: string | null;
  iconId: string;
}

export type ModeWithAvailability = ConnectionMode & { availableBackends: BackendId[] };

export function publicProjection(modes: ModeWithAvailability[]): PublicConnectionMode[] {
  return modes
    .filter((m) => m.enabled)
    .map((m) => ({
      id: m.id,
      family: m.family,
      deliveryStyle: m.deliveryStyle,
      // Only an admin-set label/description overrides the SPA's i18n copy.
      label: m.label,
      description: m.description,
      isDefault: m.isDefault,
      isFamilyDefault: m.isFamilyDefault,
      availableBackends: m.availableBackends,
      available: m.availableBackends.length > 0,
      ...(m.bundleModeSlugs.length > 0 ? { bundle: [...m.bundleModeSlugs] } : {}),
    }));
}

/** Families that still have at least one visible child, in display order. */
export function publicFamilyProjection(
  families: ConnectionModeFamily[],
  visibleModes: PublicConnectionMode[],
): PublicConnectionModeFamily[] {
  const withChildren = new Set(visibleModes.map((m) => m.family));
  return families
    .filter((f) => f.enabled && withChildren.has(f.id))
    .map((f) => ({
      id: f.id,
      label: f.label,
      description: f.description,
      audience: f.audience,
      iconId: f.iconId,
    }));
}

// --- bundles ------------------------------------------------------------------

/** What `bundleProblem` reads of a mode. */
export interface BundleCheckMode {
  slug: string;
  family: string;
  deliveryStyle: DeliveryStyle;
  backends: readonly string[];
  fallbackModeSlug?: string | null;
  bundleModeSlugs?: readonly string[] | null;
}

/**
 * Why `bundle` may not bundle `members` (a message for the admin), or null.
 * A bundle is a Freedom mode delivered by URL: Privacy modes keep no country,
 * hand out no URL and decide their family fail-closed, so their entries never
 * ride in a bundle body. Every member is another Freedom mode that offers every
 * backend the bundle does, with no backup mode and no bundle of its own, never
 * Hysteria; and the members are not all XHTTP (XHTTP is never the only way in,
 * and sing-box apps get no XHTTP at all).
 */
export function bundleProblem(
  bundle: BundleCheckMode,
  memberSlugs: readonly string[],
  modes: readonly BundleCheckMode[],
): string | null {
  const FREEDOM = 'freedom';
  const unique = [...new Set(memberSlugs)];
  if (unique.length !== memberSlugs.length) return 'a mode is listed twice in the bundle';
  if (unique.length < MIN_BUNDLE_MEMBERS)
    return `a bundle needs at least ${MIN_BUNDLE_MEMBERS} modes`;
  if (bundle.family !== FREEDOM) return 'only a Freedom mode can bundle other modes';
  if (bundle.deliveryStyle !== 'url') return 'a bundle is delivered by its subscription URL';
  if (bundle.fallbackModeSlug) return 'a bundle cannot have a backup mode';
  for (const slug of unique) {
    if (slug === bundle.slug) return 'a bundle cannot list itself';
    const m = modes.find((x) => x.slug === slug);
    if (!m) return `unknown mode "${slug}"`;
    if (m.family !== FREEDOM) return `"${slug}" is not a Freedom mode`;
    if ((m.bundleModeSlugs?.length ?? 0) > 0) return `"${slug}" is a bundle itself`;
    if (m.fallbackModeSlug) return `"${slug}" has a backup mode`;
    if (isHysteriaMode(slug)) return `"${slug}" is a Hysteria mode`;
    if (!bundle.backends.every((b) => m.backends.includes(b)))
      return `"${slug}" must offer every backend the bundle does`;
  }
  if (unique.every((slug) => isXhttpMode(slug)))
    return 'a bundle needs a mode other than XHTTP: XHTTP is never the only way in';
  return null;
}
