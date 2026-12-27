/**
 * The one other connection mode "Trouble connecting?" suggests (MirrorHelp).
 * The member acts on it: it is a switch of the key's mode, never a second
 * transport added to the key. Pure, so the rules are unit-tested.
 */
import { requiresPrivateDelivery } from '../../shared/contracts/connectionModes';
import type { PickerMode } from './connectionModeGroups';

export function modeToTry(o: {
  /** The catalog, with `available` judged on the member's own backend. */
  modes: readonly PickerMode[];
  current: string;
  /** The modes recommended for the member's country, most recommended first. */
  ranking?: readonly string[];
  /** Modes the member already switched away from on this page. */
  tried?: readonly string[];
}): PickerMode | null {
  const { modes, current, ranking = [], tried = [] } = o;
  const now = modes.find((m) => m.id === current);
  const candidates = modes.filter(
    (m) =>
      m.available &&
      m.id !== current &&
      !tried.includes(m.id) &&
      // Automatic already tries the modes it holds.
      !now?.bundle?.includes(m.id) &&
      // Privacy modes are not made for blocked networks, and moving into one
      // changes how the key is delivered: a choice for the picker, not a fix.
      !requiresPrivateDelivery(m.deliveryStyle, m.family),
  );
  const rank = (m: PickerMode) => {
    const at = ranking.indexOf(m.id);
    return at === -1 ? Number.POSITIVE_INFINITY : at;
  };
  // The country's order first, then Automatic, then the catalog's order.
  return (
    candidates
      .map((m, order) => ({ m, order, rank: rank(m), single: m.bundle?.length ? 0 : 1 }))
      .sort((a, b) =>
        a.rank === b.rank ? a.single - b.single || a.order - b.order : a.rank - b.rank,
      )[0]?.m ?? null
  );
}
