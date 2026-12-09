/**
 * Set up FCP (docs/servers.md "Set up FCP"), the pure part: which mode becomes
 * the default once the first-run flow is done.
 *
 * The default is the first mode, in catalog order, that a member can get
 * today AND that a read says a node serves (`ServedNodes.nodes > 0`). A mode
 * whose pool was never read is not counted: availability lets such a pool
 * serve so a fresh deployment is never locked out, but the default picked
 * here must rest on a read. The admin's own pick stays while it is served.
 */
import type { ServedNodes } from './remnawavePlacement';

export interface DefaultCandidate {
  id: string;
  /** Members can get it on some backend today (`availableBackends.length > 0`). */
  available: boolean;
}

export interface DefaultPick {
  /** The mode to make the default; null when no mode is served yet. */
  mode: string | null;
  /** It differs from the current default. */
  changed: boolean;
}

export function pickServedDefault(
  modes: readonly DefaultCandidate[],
  served: ReadonlyMap<string, ServedNodes>,
  current: string | null,
): DefaultPick {
  const isServed = (m: DefaultCandidate) => m.available && (served.get(m.id)?.nodes ?? 0) > 0;
  const keep = modes.find((m) => m.id === current);
  if (keep && isServed(keep)) return { mode: keep.id, changed: false };
  const first = modes.find(isServed);
  if (!first) return { mode: null, changed: false };
  return { mode: first.id, changed: first.id !== current };
}
