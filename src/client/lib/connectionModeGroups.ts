/**
 * Grouping rules for the two-level connection-mode picker. Pure and separate
 * from DeliveryPreference.svelte so the fiddly parts — a family collapsing to a
 * plain card, an admin-disabled mode the member is still sitting on, an orphan
 * with no family — are unit-testable rather than only observable by eye.
 *
 * The shapes are the SHARED CONTRACTS (zod-inferred), not local copies — the
 * mode shape used to exist in three hand-copied variants that drifted.
 */
import type {
  MemberCurrentMode,
  PublicConnectionMode,
  PublicConnectionModeFamily,
} from '../../shared/contracts/connectionModes';

export type PickerMode = PublicConnectionMode;
export type PickerFamily = PublicConnectionModeFamily;

export interface ModeGroup {
  /** null for an orphan leaf with no (visible) family — rendered as a plain card. */
  family: PickerFamily | null;
  children: PickerMode[];
}

/**
 * Is the mode selectable on `backendId`? Joins the per-backend availability
 * the server ships; falls back to the any-backend `available` bool when no
 * backend is in hand (anonymous surfaces) or against an older server that
 * doesn't ship `availableBackends` yet (deploy skew).
 */
export function availableOn(m: PickerMode, backendId: string | null | undefined): boolean {
  if (!backendId) return m.available;
  if (!m.availableBackends.length) return m.available;
  return m.availableBackends.includes(backendId);
}

/**
 * publicConfig omits admin-disabled modes (it is member-agnostic and shared by
 * every visitor, so it cannot special-case one caller). If the member's CURRENT
 * mode is one of those, synthesize an entry so they still see their selection
 * and can switch away, instead of a picker that has silently dropped them.
 *
 * `current` is the account view's resolved `currentMode` projection: with it
 * the synthesized entry carries the REAL deliveryStyle/label/family (a member
 * on a disabled rawConfig mode used to get URL-first delivery UI from the old
 * blind 'url' guess); without it (deploy skew) the guess remains the fallback.
 */
export function withCurrentMode(
  modes: PickerMode[],
  selected: string,
  current?: MemberCurrentMode | null,
): PickerMode[] {
  if (!selected || modes.some((m) => m.id === selected)) return modes;
  const projected = current && current.id === selected ? current : null;
  return [
    ...modes,
    {
      id: selected,
      family: projected?.family?.id,
      deliveryStyle: projected?.deliveryStyle ?? 'url',
      label: projected?.label ?? null,
      description: projected?.description ?? null,
      isDefault: false,
      isFamilyDefault: false,
      availableBackends: [],
      // Not selectable-to, but it IS the current selection; DeliveryPreference
      // keeps the current choice enabled so it can be moved off.
      available: false,
    },
  ];
}

/**
 * Families in catalog order with their visible children, followed by any leaf
 * whose family is absent (an orphan, or the synthesized current selection) as
 * its own standalone group — so no mode is ever unreachable in the UI.
 */
export function groupModesByFamily(modes: PickerMode[], families: PickerFamily[]): ModeGroup[] {
  const out: ModeGroup[] = [];
  for (const f of families) {
    const children = modes.filter((m) => m.family === f.id);
    if (children.length) out.push({ family: f, children });
  }
  const grouped = new Set(out.flatMap((g) => g.children.map((m) => m.id)));
  for (const m of modes) {
    if (!grouped.has(m.id)) out.push({ family: null, children: [m] });
  }
  return out;
}

/**
 * The leaf a family selects when the member picks the parent card: its declared
 * default if that is selectable, else the first selectable child, else the first
 * child at all (so a click is never a no-op on a fully-unavailable family).
 */
export function familyTargetMode(children: PickerMode[]): PickerMode | undefined {
  return (
    children.find((m) => m.isFamilyDefault && m.available) ??
    children.find((m) => m.available) ??
    children[0]
  );
}

/**
 * Each recommended leaf's rank, 1 = most recommended, from the server's
 * ranking (`suggestedModeIds`, or a sign-up answer's `modeIds`). Ids the
 * picker isn't showing are skipped, so the ranks it does show have no gaps;
 * a repeated id keeps its first place.
 */
export function modeRanks(
  ranking: readonly string[],
  modes: readonly PickerMode[],
): Map<string, number> {
  const out = new Map<string, number>();
  for (const id of ranking) {
    if (out.has(id) || !modes.some((m) => m.id === id)) continue;
    out.set(id, out.size + 1);
  }
  return out;
}

/**
 * The picker in the country's order: inside a family, its ranked transports
 * first (by rank), then the rest in catalog order; the families (and orphan
 * cards) by their best-ranked transport, with the unranked ones after, in
 * catalog order. Never drops or adds a group or a leaf.
 */
export function orderGroupsByRank(
  groups: readonly ModeGroup[],
  ranks: ReadonlyMap<string, number>,
): ModeGroup[] {
  const rankOf = (id: string) => ranks.get(id) ?? Number.POSITIVE_INFINITY;
  const byRank = <T>(items: readonly T[], rank: (item: T) => number): T[] =>
    items
      .map((item, order) => ({ item, order, rank: rank(item) }))
      .sort((a, b) => a.rank - b.rank || a.order - b.order)
      .map((x) => x.item);
  const ordered = groups.map((g) => ({
    ...g,
    children: byRank(g.children, (m) => rankOf(m.id)),
  }));
  return byRank(ordered, (g) => rankOf(g.children[0]!.id));
}

/** A group's rank: its best-ranked leaf's, or undefined when none is ranked. */
export function groupRank(
  group: ModeGroup,
  ranks: ReadonlyMap<string, number>,
): number | undefined {
  let best: number | undefined;
  for (const m of group.children) {
    const r = ranks.get(m.id);
    if (r !== undefined && (best === undefined || r < best)) best = r;
  }
  return best;
}

/** How many glow strengths the picker has: rank 1 is the brightest, each
 *  next rank a step dimmer, and every rank from this one on shares the faintest. */
export const GLOW_STEPS = 4;

/** The glow step (1 = brightest) for a rank, or null for an unranked mode. */
export function glowStep(rank: number | undefined): number | null {
  if (rank === undefined || !Number.isFinite(rank) || rank < 1) return null;
  return Math.min(Math.floor(rank), GLOW_STEPS);
}

/**
 * A family's own numbering of its recommended transports: 1 for its
 * best-ranked one, then 2, 3... in rank order (the numbers shown on the
 * transport chips, so "1" is always the one to pick in that row, whichever
 * family leads overall). Unranked transports get none.
 */
export function familyNumbers(
  children: readonly PickerMode[],
  ranks: ReadonlyMap<string, number>,
): Map<string, number> {
  const ranked = children
    .filter((m) => ranks.has(m.id))
    .sort((a, b) => ranks.get(a.id)! - ranks.get(b.id)!);
  return new Map(ranked.map((m, i) => [m.id, i + 1]));
}
