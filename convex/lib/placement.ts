/**
 * The generic mode→placement seam: a DB-side resolver per placement-capable
 * backend (the HTTP providers in lib/backends/* stay pure — this layer owns
 * everything that needs the database). Domain code dispatches through
 * `resolverFor(backend)` instead of importing a backend's placement module,
 * so a new backend participates in connection modes by registering a resolver
 * here + flipping its `placement` capability — no changes to issuance,
 * lifecycle, or the admin routes.
 *
 * Invariant (pinned by placement.test.ts): a backend has a resolver in
 * PLACEMENT_RESOLVERS ⇔ CAPABILITIES[backend].placement is true. Backends
 * without a placement concept get TRIVIAL_RESOLVER via `resolverFor`.
 */
import type { DatabaseReader } from '../_generated/server';
import { BACKEND_IDS, type BackendId } from './backendIds';
import { CAPABILITIES } from './backends/capabilities';
import { hysteriaAppBackends, resolveClients } from './clientCatalog';
import { isHysteriaMode } from '../../src/shared/hysteriaModes';
import {
  BUNDLE_DELIVERY_READY,
  MIN_BUNDLE_MEMBERS,
  effectiveDefaultId,
  publicProjection,
  resolveModeCatalog,
  type ConnectionMode,
  type ModeCatalog,
  type ModeWithAvailability,
  type PublicConnectionMode,
} from './connectionModes';
import {
  applyRemnawaveConfigPatch,
  remnawaveEffectiveGate,
  resolveBoundModeCounts,
  resolveBoundModeIds,
  resolvePlacementTarget,
  resolveServedModeIds,
  summarizeRemnawaveConfig,
} from './remnawavePlacement';

export interface PlacementTarget {
  placement: string | null;
  serverId: string | null;
  /** Multi-backend deploy where no pool mode group is attributable to a backend yet —
   *  the caller must fail loudly (503) instead of minting a dead key. */
  unattributedMultiPanel?: boolean;
}

export interface PlacementResolver {
  /** The (placement, server) pair a NEW key issues into. `excludePlacement` asks
   *  for anything BUT that placement (the member's "switch server" action);
   *  fail-soft, so a single-placement pool still resolves to it. */
  resolveTarget(
    db: DatabaseReader,
    modeSlug: string | null,
    opts: {
      location?: string | null;
      /**
       * A member on Automatic whose own country choice has exit locations
       * (lib/countryExits.ts): codes tried in order, softly, only when
       * `location` is unset.
       */
      exitLocations?: readonly string[];
      onlyServerId?: string | null;
      excludePlacement?: string | null;
      rand?: () => number;
      /** The member's tier: instances that do not take it are never a target
       *  (lib/locationAccess.ts). Absent = no tier filter. */
      tierId?: string | null;
    },
  ): Promise<PlacementTarget>;
  /** Mode slugs with a pool bound on this backend (raw, no cross-mode fallback). */
  boundModeSlugs(db: DatabaseReader): Promise<Set<string>>;
  /** The bound slugs a member can actually be served on: a node in the pool
   *  (a subset of `boundModeSlugs`; feeds per-backend availability). */
  servedModeSlugs(db: DatabaseReader): Promise<Set<string>>;
  /** Per-mode bound counts (sizes only, never the config) for admin feedback. */
  boundCounts(db: DatabaseReader): Promise<Record<string, number>>;
  /** The re-issue anti-downgrade gate: blocked iff the member's effective mode
   *  is unusable here while some other mode is usable. */
  effectiveGate(db: DatabaseReader, modeSlug: string | null): Promise<{ blocked: boolean }>;
  /** Validate one mode's admin patch against the stored config; returns the
   *  JSON string to persist, or null when the entry carries no ops. Throws on
   *  malformed input. */
  applyConfigPatch(existingConfigJson: string | null, entry: unknown): string | null;
  /** Public-safe summary of one stored config (never its contents). */
  summarize(configJson: string | null): { bound: boolean; count: number };
}

const remnawaveResolver: PlacementResolver = {
  resolveTarget: (db, modeSlug, opts) => resolvePlacementTarget(db, modeSlug, opts),
  boundModeSlugs: (db) => resolveBoundModeIds(db),
  servedModeSlugs: (db) => resolveServedModeIds(db),
  boundCounts: (db) => resolveBoundModeCounts(db),
  effectiveGate: (db, modeSlug) => remnawaveEffectiveGate(db, modeSlug),
  applyConfigPatch: applyRemnawaveConfigPatch,
  summarize: summarizeRemnawaveConfig,
};

/** For backends with no placement concept: every applicable mode is trivially
 *  "bound", nothing resolves to a placement, and there is no config to write.
 *  The effective-mode gate is NOT a blind false: a member whose stored mode is
 *  disabled or not applicable on this backend is blocked exactly when another
 *  mode IS usable here — the same anti-downgrade posture as the Remnawave
 *  gate, judged from the catalog alone. (With zero applicable modes on the
 *  backend there is nothing to choose, so nothing blocks.) */
export function trivialResolver(backend: BackendId): PlacementResolver {
  return {
    resolveTarget: async () => ({ placement: null, serverId: null }),
    boundModeSlugs: async (db) => new Set((await resolveModeCatalog(db)).modes.map((m) => m.id)),
    servedModeSlugs: async (db) => new Set((await resolveModeCatalog(db)).modes.map((m) => m.id)),
    boundCounts: async () => ({}),
    effectiveGate: async (db, modeSlug) => {
      if (!modeSlug) return { blocked: false }; // no choice yet → the default applies
      const { modes } = await resolveCatalogWithAvailability(db);
      const usableHere = (m: ModeWithAvailability) => m.availableBackends.includes(backend);
      const stored = modes.find((m) => m.id === modeSlug);
      if (stored && usableHere(stored)) return { blocked: false };
      return { blocked: modes.some((m) => m.id !== modeSlug && usableHere(m)) };
    },
    applyConfigPatch: () => {
      throw new Error('this backend has no placement configuration');
    },
    summarize: () => ({ bound: false, count: 0 }),
  };
}

export const PLACEMENT_RESOLVERS: Partial<Record<BackendId, PlacementResolver>> = {
  remnawave: remnawaveResolver,
};

const trivialCache = new Map<BackendId, PlacementResolver>();

export function resolverFor(backend: BackendId): PlacementResolver {
  const registered = PLACEMENT_RESOLVERS[backend];
  if (registered) return registered;
  let cached = trivialCache.get(backend);
  if (!cached) {
    cached = trivialResolver(backend);
    trivialCache.set(backend, cached);
  }
  return cached;
}

export function hasPlacementResolver(backend: BackendId): boolean {
  return PLACEMENT_RESOLVERS[backend] !== undefined;
}

// --- availability composition -------------------------------------------------

export interface CatalogWithAvailability extends ModeCatalog {
  modes: ModeWithAvailability[];
  /** Per-backend bound sets (placement-capable backends only). */
  boundByBackend: Map<BackendId, Set<string>>;
  /** Per-backend served sets: bound AND a node in the pool (placement-capable only). */
  servedByBackend: Map<BackendId, Set<string>>;
  /** The default the admin configured. `isDefault` on `modes` is the EFFECTIVE
   *  one (what a new member lands on), which differs only while the configured
   *  default cannot be served anywhere and another mode can. */
  configuredDefaultId: string | null;
}

/**
 * The catalog with per-backend availability composed in:
 *   availableBackends(mode) = mode.backends where the mode is enabled AND
 *   (the backend has no placement concept OR the mode is bound there AND its
 *   pool has a node), and for a Hysteria mode a node serving it (its address
 *   checked) and an enabled catalog app on that backend with recorded Hysteria
 *   evidence. A BUNDLE has no pool of its own: it is available where at least
 *   MIN_BUNDLE_MEMBERS of its member modes are (and never while
 *   BUNDLE_DELIVERY_READY is off).
 * `isDefault` is re-pointed to the effective default (`effectiveDefaultId`), so
 * no surface hands a new member a default that no node serves.
 * The single source for publicConfig, the internal mode list, and the admin
 * view — so "available" can never mean different things on different surfaces.
 */
export async function resolveCatalogWithAvailability(
  db: DatabaseReader,
): Promise<CatalogWithAvailability> {
  const catalog = await resolveModeCatalog(db);
  const boundByBackend = new Map<BackendId, Set<string>>();
  const servedByBackend = new Map<BackendId, Set<string>>();
  for (const b of BACKEND_IDS) {
    if (CAPABILITIES[b].placement) {
      boundByBackend.set(b, await resolverFor(b).boundModeSlugs(db));
      servedByBackend.set(b, await resolverFor(b).servedModeSlugs(db));
    }
  }
  const usableOn = (b: BackendId, slug: string) =>
    !CAPABILITIES[b].placement ||
    (boundByBackend.get(b)!.has(slug) && servedByBackend.get(b)!.has(slug));
  // A mode with a backup mode (an admin's choice; no built-in has one): usable
  // only where the backup is too.
  const withBackup = (b: BackendId, m: ConnectionMode) =>
    !m.fallbackModeSlug ||
    (!!catalog.modes.find((f) => f.id === m.fallbackModeSlug && f.enabled) &&
      usableOn(b, m.fallbackModeSlug));
  // A mode served only beside a node's own mode (an extra mode: a Hysteria
  // mode, or one with a backup): usable while some node serves it, its address
  // checked (nodeExtraModes.ts `serving`). With or without a backup: a group
  // that merely has nodes is not a node answering on UDP.
  const extraServing = new Set<string>();
  if (catalog.modes.some((m) => m.enabled && (m.fallbackModeSlug || isHysteriaMode(m.id))))
    for (const i of await db.query('panelNodeIntents').collect())
      for (const x of i.extraModes ?? []) if (x.state === 'serving') extraServing.add(x.slug);
  const withServing = (b: BackendId, m: ConnectionMode) =>
    !(m.fallbackModeSlug || isHysteriaMode(m.id)) ||
    !CAPABILITIES[b].placement ||
    extraServing.has(m.id);
  // A Hysteria mode also needs an app to offer: the setup page offers only
  // apps with recorded Hysteria evidence (src/shared/hysteriaModes.ts).
  const hysteriaApps = catalog.modes.some((m) => m.enabled && isHysteriaMode(m.id))
    ? hysteriaAppBackends(await resolveClients(db))
    : new Set<BackendId>();
  const withApp = (b: BackendId, m: ConnectionMode) => !isHysteriaMode(m.id) || hysteriaApps.has(b);
  const single = (m: ConnectionMode): BackendId[] =>
    m.enabled
      ? m.backends.filter(
          (b) => usableOn(b, m.id) && withBackup(b, m) && withServing(b, m) && withApp(b, m),
        )
      : [];
  const bySlug = new Map(catalog.modes.map((m) => [m.id, m]));
  const bundled = (m: ConnectionMode): BackendId[] =>
    bundleBackends(
      m,
      m.bundleModeSlugs
        .map((slug) => bySlug.get(slug))
        .filter((x): x is ConnectionMode => !!x && x.bundleModeSlugs.length === 0)
        .map(single),
    );
  const modes: ModeWithAvailability[] = catalog.modes.map((m) => ({
    ...m,
    availableBackends: m.bundleModeSlugs.length > 0 ? bundled(m) : single(m),
  }));
  const configuredDefaultId = catalog.modes.find((m) => m.isDefault)?.id ?? null;
  const effective = effectiveDefaultId(modes, (m) => m.availableBackends.length > 0);
  for (const m of modes) m.isDefault = m.id === effective;
  return {
    families: catalog.families,
    modes,
    boundByBackend,
    servedByBackend,
    configuredDefaultId,
  };
}

/**
 * The backends a bundle is available on (pure): it is enabled, and at least
 * MIN_BUNDLE_MEMBERS of its member modes are available there (`members`: each
 * member's available backends). Nothing while bundle delivery is not ready.
 */
export function bundleBackends(
  bundle: Pick<ConnectionMode, 'enabled' | 'backends'>,
  members: readonly (readonly BackendId[])[],
  ready: boolean = BUNDLE_DELIVERY_READY,
): BackendId[] {
  if (!ready || !bundle.enabled) return [];
  return bundle.backends.filter(
    (b) => members.filter((avail) => avail.includes(b)).length >= MIN_BUNDLE_MEMBERS,
  );
}

/**
 * The effective default for members on ONE backend: the configured default
 * while it is available there, else the next mode available there
 * (`effectiveDefaultId`). What a member with no choice is shown and suggested
 * is what their key issues into (Remnawave issuance resolves the same mode);
 * the catalog-wide `isDefault` is for surfaces that know no backend yet.
 */
export function effectiveDefaultFor(
  catalog: Pick<CatalogWithAvailability, 'modes' | 'configuredDefaultId'>,
  backend: BackendId,
): string | null {
  const modes = catalog.modes.map((m) => ({
    ...m,
    isDefault: m.id === catalog.configuredDefaultId,
  }));
  return effectiveDefaultId(modes, (m) => m.availableBackends.includes(backend));
}

/** The public modes projection (what publicConfig ships). */
export async function resolvePublicModes(db: DatabaseReader): Promise<{
  modes: PublicConnectionMode[];
  catalog: CatalogWithAvailability;
}> {
  const catalog = await resolveCatalogWithAvailability(db);
  return { modes: publicProjection(catalog.modes), catalog };
}
