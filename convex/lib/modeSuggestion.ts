/**
 * Which connection mode the picker highlights for a member (pure; unit-tested).
 *
 * The country is the member's own (their answer, else the one the CDN reports
 * for the request: transient, never stored). When the operator listed modes
 * for that country (lib/countryModes.ts), the first one available on the
 * member's backend wins, listed on the censored list or not. Otherwise:
 * elsewhere, or with no country, the suggestion is the default. In a
 * country on the censored list, the status page's availability matrix decides:
 * the modes available on the member's backend are ranked by that country's
 * cell (`available` before `partial`; `blocked` and no cell never win), ties go
 * to the censorship-recommended mode, then the default, then catalog order. A
 * listed country with no matrix row (or no usable cell) gets the
 * censorship-recommended mode when one is available, else the default.
 *
 * A bundle ("Automatic", docs/auto-mode-design.md) is judged by the best cell
 * among its members available on the member's backend (`withBundleCells`)
 * and, at an equal cell, comes first:
 * in a censored country an available bundle is the suggestion unless every
 * member is blocked there, so a member who does not choose lands on the mode
 * that tries every method. The operator's list for the country still wins.
 *
 * The matrix stays with the server. Of the operator's list, only the modes
 * the member's backend serves leave it (`rankModesFor`), so the picker can
 * order and mark them: for the member's own country (the account view), or
 * per answer of the sign-up question (the sealed region view).
 */
import type { CensorshipCell } from './statusPage';

export interface SuggestibleMode {
  id: string;
  isCensorshipRecommended: boolean;
  /** The member's backend serves it (enabled, applicable, bound, a node in the pool). */
  available: boolean;
  /** A bundle's member modes ([] or absent: a plain mode). */
  bundle?: readonly string[];
}

/**
 * A matrix row with a cell for every bundle that has none of its own: the
 * best cell among its members (`available` before `partial`, then `blocked`);
 * no member cell, no bundle cell. The status page shows these too.
 */
export function withBundleCells(
  cells: Readonly<Record<string, CensorshipCell>>,
  modes: readonly { id: string; bundle?: readonly string[] }[],
): Record<string, CensorshipCell> {
  const out: Record<string, CensorshipCell> = { ...cells };
  const order: CensorshipCell[] = ['available', 'partial', 'blocked'];
  for (const m of modes) {
    if (!m.bundle?.length || out[m.id]) continue;
    const best = order.find((c) => m.bundle!.some((id) => cells[id] === c));
    if (best) out[m.id] = best;
  }
  return out;
}

const CELL_RANK: Record<CensorshipCell, number | null> = {
  available: 0,
  partial: 1,
  blocked: null,
};

export function suggestModeFor(args: {
  country: string | null;
  listed: readonly string[];
  /** The matrix row for `country`, when the operator wrote one. */
  cells: Readonly<Record<string, CensorshipCell>> | null;
  /** Catalog order. */
  modes: readonly SuggestibleMode[];
  defaultId: string;
  /** The operator's ordered modes for `country` (lib/countryModes.ts), if any. */
  preferred?: readonly string[] | null;
}): string {
  const { country, listed, cells, modes, defaultId, preferred } = args;
  const available = modes.filter((m) => m.available);
  // `preferred` already says which row applies (lib/countryModes.ts
  // preferredModesFor), the "Everywhere else" row included, so it is used
  // with no country too.
  if (preferred) {
    const first = preferred.find((id) => available.some((m) => m.id === id));
    if (first) return first;
  }
  if (!country || !listed.includes(country)) return defaultId;
  // An available bundle in a censored country with no matrix row: it.
  const bundle = available.find((m) => m.bundle?.length)?.id;
  const recommended = bundle ?? available.find((m) => m.isCensorshipRecommended)?.id;
  // A bundle's cell from its members available here only: a disabled member
  // keeps its stored cell, but an issued key would not carry it.
  const judged = cells
    ? withBundleCells(
        cells,
        modes.map((m) => ({
          id: m.id,
          bundle: m.bundle?.filter((id) => available.some((a) => a.id === id)),
        })),
      )
    : null;
  const ranked = available
    .map((m, order) => ({ m, order, rank: judged?.[m.id] ? CELL_RANK[judged[m.id]] : null }))
    .filter((x): x is { m: SuggestibleMode; order: number; rank: number } => x.rank !== null)
    .sort(
      (a, b) =>
        a.rank - b.rank ||
        Number(!!b.m.bundle?.length) - Number(!!a.m.bundle?.length) ||
        Number(b.m.isCensorshipRecommended) - Number(a.m.isCensorshipRecommended) ||
        Number(b.m.id === defaultId) - Number(a.m.id === defaultId) ||
        a.order - b.order,
    );
  return ranked[0]?.m.id ?? recommended ?? defaultId;
}

/**
 * The picker's ranking (most recommended first), for the member's own country:
 * the operator's ordered modes for it that the member's backend serves, in the
 * operator's order. A country without such a list ranks only the single
 * verdict above. The first entry is always `suggestModeFor`'s verdict, so the
 * badge and the ranking never disagree.
 */
export function rankModesFor(args: Parameters<typeof suggestModeFor>[0]): string[] {
  const top = suggestModeFor(args);
  const { preferred, modes } = args;
  if (preferred) {
    const served = preferred.filter((id) => modes.some((m) => m.id === id && m.available));
    if (served[0] === top) return served;
  }
  return [top];
}
