/**
 * Server-name families (pure; unit-tested): importing a pasted list, judging a
 * qualification handshake, and choosing which names go onto a transport.
 *
 * The backend allowlist of a transport is ONE list with a hard cap, and it has
 * three kinds of tenant: the family's names, names that are not the family's
 * but that an origin still hands out (they must keep working), and names that
 * were retired but are still inside their drain (members may still hold them).
 * The cap is over ALL of them, so the family's share is what is left after the
 * other two and a headroom kept free for the next drain: retiring one name and
 * adding its replacement needs both on the backend at once.
 */
import { normalizeName } from '../registration';
import { routerPortOf } from '../../backend/sniRouter';
import { DISPLACE_PER_ROLLOUT } from './preferences';

/** Production Xray takes 1024 names on one transport (measured); this is the working cap. */
export const PANEL_ALLOWLIST_MAX = 512;
export const DRAIN_HEADROOM = 64;
export const MAX_NAMES_PER_FAMILY = 4096;
export const MAX_IMPORT_LINES = 1000;

export type ImportVerdict = 'added' | 'duplicate' | 'invalid' | 'in_other_family' | 'burned';

export interface ImportLine {
  input: string;
  name: string | null;
  verdict: ImportVerdict;
}

/**
 * Judge a pasted list line by line. `existing` maps every name the fleet
 * already knows to where it lives; nothing is decided silently.
 */
export function judgeImport(
  lines: readonly string[],
  familyId: string,
  existing: ReadonlyMap<string, { familyId: string; status: string }>,
): ImportLine[] {
  const seen = new Set<string>();
  return lines
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('#'))
    .slice(0, MAX_IMPORT_LINES)
    .map((input) => {
      const name = normalizeName(input);
      if (!name) return { input: input.slice(0, 120), name: null, verdict: 'invalid' as const };
      if (seen.has(name)) return { input, name, verdict: 'duplicate' as const };
      seen.add(name);
      const known = existing.get(name);
      if (!known) return { input, name, verdict: 'added' as const };
      if (known.status === 'burned') return { input, name, verdict: 'burned' as const };
      return {
        input,
        name,
        verdict:
          known.familyId === familyId ? ('duplicate' as const) : ('in_other_family' as const),
      };
    });
}

// --- qualification -------------------------------------------------------------------------------

/** What one handshake against the family's target showed. */
export interface HandshakeResult {
  ok: boolean;
  /** The chain verified for the presented name. */
  authorized?: boolean;
  protocol?: string | null;
  alpn?: string | null;
  /** A code word from the dialler: `timeout`, `refused`, `private_address`, `resolve_failed`... */
  error?: string;
  /** The DNS names on the presented certificate, when the caller asked for them. */
  names?: string[];
}

export type QualificationCode =
  | 'q_timeout'
  | 'q_unreachable'
  | 'q_private_target'
  | 'q_resolve'
  | 'q_cert'
  | 'q_tls12'
  | 'q_no_h2'
  // A family on a network (lib/edges/networks.ts): the name, or the target, resolves off it.
  | 'q_off_network'
  | 'q_target_off_network'
  // A name of a family on a network that does not resolve at all (with or without "use anyway").
  | 'q_name_unresolved';

export interface Qualification {
  ok: boolean;
  code?: QualificationCode;
  tlsVersion?: string;
  alpn?: string;
}

/**
 * A name qualifies when the target completes a TLS 1.3 handshake for it with a
 * certificate valid for that name. HTTP/2 is recorded, and required only when
 * the family asks. This is what an unauthenticated prober presenting the name
 * to a node would be shown, since REALITY forwards it to the target.
 */
export function judgeHandshake(r: HandshakeResult, opts: { requireH2: boolean }): Qualification {
  if (!r.ok) {
    const e = r.error ?? '';
    if (e === 'timeout') return { ok: false, code: 'q_timeout' };
    if (e === 'private_address') return { ok: false, code: 'q_private_target' };
    // A family on a network (lib/edges/networks.ts `qualificationNetworkCode`).
    if (e === 'q_off_network' || e === 'q_target_off_network' || e === 'q_name_unresolved')
      return { ok: false, code: e };
    if (e === 'no_address' || e.startsWith('resolve') || e === 'ENOTFOUND')
      return { ok: false, code: 'q_resolve' };
    if (e === 'cert_invalid' || e.startsWith('cert')) return { ok: false, code: 'q_cert' };
    return { ok: false, code: 'q_unreachable' };
  }
  const tlsVersion = r.protocol ?? undefined;
  const alpn = r.alpn || undefined;
  if (!r.authorized) return { ok: false, code: 'q_cert', tlsVersion, alpn };
  if (tlsVersion !== 'TLSv1.3') return { ok: false, code: 'q_tls12', tlsVersion, alpn };
  if (opts.requireH2 && alpn !== 'h2') return { ok: false, code: 'q_no_h2', tlsVersion, alpn };
  return { ok: true, tlsVersion, alpn };
}

// --- what goes onto the transport ----------------------------------------------------------------------

export interface FamilyNameLike {
  name: string;
  seq: number;
  status: string;
  qualified: boolean;
  /**
   * A rollout of THIS transport started draining it to make room for a
   * preferred name (`sniNames.displacedOn`).
   */
  displaced?: boolean;
}

export interface AllowlistPlan {
  /** The complete list to write, in a stable order. */
  names: string[];
  /** Eligible family names that did not fit (the operator should know). */
  overflow: number;
  /** How many slots the family could use. */
  familyBudget: number;
  /**
   * Preferred family names that are usable but did not fit: "waiting for
   * room". Best rank first.
   */
  waiting: string[];
  /**
   * Family names this rollout should start draining so the waiting names get
   * their slots (docs/edges.md "Names for the member's country"). Never a
   * preferred or proven name, never one only an address holds. A name marked
   * earlier that a listener still hands out (it was some listener's last name,
   * or its origin was busy) is named again, first.
   */
  displace: string[];
}

export interface PreferenceInputs {
  /** Each preferred name's best rank in any country's order (`bestRanks`). */
  preferred?: ReadonlyMap<string, number>;
  /** Names proven to work in some country. */
  proven?: ReadonlySet<string>;
  /** Names an origin hands out now, with how many listeners do. Only these can be drained. */
  handedOut?: ReadonlyMap<string, number>;
  /** At most this many names start draining per rollout (default `DISPLACE_PER_ROLLOUT`). */
  displaceMax?: number;
}

/**
 * The backend allowlist for one transport. `retained` = names on the transport today
 * that are not the family's but that an origin still hands out, or that are still
 * draining: they stay, whatever the family says. The family then fills what is
 * left under the cap minus the drain headroom, every node on the transport and
 * every listener seeing the same choice: an operator's preferred names first
 * (best rank, then `seq`), then the rest in `seq` order. A displaced name is
 * never added back while it is marked.
 *
 * Retained names are never pushed out. When preferred names still do not fit,
 * up to `displaceMax` retained family names that are neither preferred nor
 * proven are named to drain (fewest listeners handing them out first, then
 * the newest): once their drain ends they are no longer retained, and the
 * preferred names take their slots at a later rollout.
 */
export function planAllowlist(
  family: readonly FamilyNameLike[],
  retained: readonly string[],
  opts: { max?: number; headroom?: number } & PreferenceInputs = {},
): AllowlistPlan {
  const max = opts.max ?? PANEL_ALLOWLIST_MAX;
  const headroom = opts.headroom ?? DRAIN_HEADROOM;
  const preferred = opts.preferred ?? new Map<string, number>();
  const kept = [...new Set(retained)];
  const keptSet = new Set(kept);
  const priority = (n: FamilyNameLike): number => (preferred.has(n.name) ? 0 : 1);
  // A displaced name whose drain has ended leaves the transport (the rollout
  // that drops it clears the mark, and it is an ordinary name again).
  const eligible = family
    .filter((n) => n.status === 'active' && n.qualified && !n.displaced && !keptSet.has(n.name))
    .sort(
      (a, b) =>
        priority(a) - priority(b) ||
        (preferred.get(a.name) ?? 0) - (preferred.get(b.name) ?? 0) ||
        a.seq - b.seq,
    );
  const familyBudget = Math.max(0, max - headroom - kept.length);
  const chosen = eligible.slice(0, familyBudget).map((n) => n.name);
  const waiting = eligible
    .slice(familyBudget)
    .filter((n) => preferred.has(n.name))
    .map((n) => n.name);
  const handedOut = opts.handedOut ?? new Map<string, number>();
  const out = (n: FamilyNameLike) => (handedOut.get(n.name) ?? 0) > 0;
  // Names already draining for room (marked, and no listener hands them out
  // any more) count towards the waiting ones.
  const freeing = family.filter((n) => n.displaced && keptSet.has(n.name) && !out(n)).length;
  const want = Math.min(opts.displaceMax ?? DISPLACE_PER_ROLLOUT, waiting.length - freeing);
  const displace =
    want > 0
      ? family
          .filter(
            (n) =>
              keptSet.has(n.name) &&
              n.status === 'active' &&
              !preferred.has(n.name) &&
              !opts.proven?.has(n.name) &&
              out(n),
          )
          .sort(
            (a, b) =>
              Number(!a.displaced) - Number(!b.displaced) ||
              (handedOut.get(a.name) ?? 0) - (handedOut.get(b.name) ?? 0) ||
              b.seq - a.seq,
          )
          .slice(0, want)
          .map((n) => n.name)
      : [];
  return {
    names: [...kept, ...chosen],
    overflow: Math.max(0, eligible.length - chosen.length),
    familyBudget,
    waiting,
    displace,
  };
}

/**
 * Whether a transport's REALITY target fits a list's. A list with one cover
 * site (`static`) needs exactly that site. A cover-site router list
 * (`sni-router`) takes its default cover site (before its router is on) or
 * its router on the node (`127.0.0.1`, a port of `ROUTER_PORT_RANGE`).
 */
export function sameTarget(
  a: { address: string; port: number } | null | undefined,
  b: { kind?: 'static' | 'sni-router'; address: string; port: number },
): boolean {
  if (!a) return false;
  if (b.kind === 'sni-router' && routerPortOf(`${a.address}:${a.port}`) !== null) return true;
  return a.address.toLowerCase() === b.address.toLowerCase() && a.port === b.port;
}
