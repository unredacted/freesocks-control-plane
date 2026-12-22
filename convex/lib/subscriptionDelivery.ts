/**
 * What a member may be handed from a fetched backend body, decided ONE way for
 * every route that hands a configuration out: the fronted subscription
 * (`GET /api/v1/sub/<token>`), the sealed raw-config view
 * (`GET /api/v1/subscription/content`) and, later, the app's config endpoint.
 * A copy path that skipped this would hand out what the delivery gate, the
 * edge render or the leak check exist to withhold (docs/edges.md "Rendering").
 *
 * Every input that shapes the answer is explicit, so no caller keeps a piece of
 * it to itself:
 *  - `sub`: the delivery projection (the row id, its backend server, the STORED
 *    pin, the member's country: their answer, the stored guess and its revision);
 *  - `fetched`: the backend body; the node it names wins over the stored pin, a
 *    body that names none is judged against the stored pin, and a changed pin
 *    is recorded here;
 *  - `ua`: the client family the render rule follows (`classifyClient`; the raw
 *    view passes an empty one and gets the panel's default link format);
 *  - `location`: where the member is, from `locateMember` over the caller's own
 *    request (located at the STORED pin, for the caller's cache lookups; it may
 *    set or refresh the stored guess first, lib/memberCountry.ts). When the body
 *    resolves to another node (no pin yet, or a moved one), the country rules of
 *    THAT node's place (and the key's family there) are read again from the same
 *    request inputs before anything is rendered, and the outcome carries the
 *    location it rendered with. The guess is written once, at `locateMember`.
 */
import type { ActionCtx } from '../_generated/server';
import { internal } from '../_generated/api';
import type { Id } from '../_generated/dataModel';
import type { countryContextOf } from '../memberCountry';
import type { PlaceRenderContext } from '../edgeRender';
import { appNoticeFor, type AppNotice } from './appNotice';
import type { CountryContext } from './edges/assignment';
import { classifyClient } from './edges/clientFamilies';
import type { ListenerProto } from './edges/protocols';
import { normalizeAddress, sameAddress } from './edges/hosts';
import { decodeBase64Loose } from './edges/render/base64';
import { applyEdgeRender } from './edges/renderPipeline';
import { withheldNoteDue } from './edges/withheld';
import { bodyIsCacheable, type ResolvedWhere } from './edges/sni/country';
import { resolveClientIp, resolveCountry } from './http';
import { memberWhere, nextGuess, steeringCountry, type CountryFields } from './memberCountry';
import { relabelMemberEntries, type EntryNaming } from './memberEntryNames';
import { placeholderBody } from './nodePinning';
import { mergeBundleBodies, nameSlices } from './bundleMerge';
import { bundleCacheToken } from './bundleDelivery';
import { isOwnExit } from './ownExits';
import {
  askKaringKeyShare,
  askMlkemKeyShare,
  askMlkemKeyShareInLinks,
  isKaringUserAgent,
} from './realityKeyShares';
import { guardHysteria, type GuardOutcome } from './hysteriaGuard';
import { subscriptionNow, withinValidity } from './subscriptionEtag';

/**
 * The last touches of every body a member is handed, on every route, and again
 * when a cached one is served (a finished body comes back as it was):
 * member-facing names (docs/privacy.md), and the X25519MLKEM768 key share a
 * REALITY server needs from Xray v26.9.8 on (lib/realityKeyShares.ts): asked
 * for in every Mihomo body and every VLESS REALITY share link (for a Mihomo app
 * that imports one), and in a sing-box body only when `ua` is Karing's
 * (a mirror has no User-Agent, so its sing-box file never asks). Last, because
 * pinning and the edge render both read the original names.
 */
export function finishMemberBody(
  content: string,
  naming: EntryNaming | null,
  ua: string | null = null,
): string {
  const named = relabelMemberEntries(content, naming).content;
  const asked = askMlkemKeyShareInLinks(askMlkemKeyShare(named).content).content;
  return isKaringUserAgent(ua) ? askKaringKeyShare(asked).content : asked;
}

/**
 * The Hysteria guard over a body for one backend (lib/hysteriaGuard.ts): the
 * pins are read only when the body names Hysteria at all.
 */
export async function guardBody(
  ctx: ActionCtx,
  content: string,
  backendServerId: Id<'backendServers'> | null | undefined,
  /** The pins when already read (convex/deliveryContext.ts); null reads them if needed. */
  pins: { pinHex: string[]; spkiB64: string[] } | null = null,
): Promise<GuardOutcome> {
  const first = guardHysteria(content, { pinHex: [], spkiB64: [] });
  // Nothing Hysteria in it: as it was, no read.
  if (first.kind === 'kept' && first.dropped === 0) return first;
  return guardHysteria(
    content,
    pins ??
      (await ctx.runQuery(internal.subscriptions.hysteriaPinsFor, {
        backendServerId: backendServerId ?? undefined,
      })),
  );
}

/** The delivery projection of a subscription: what the decision reads from the row. */
export interface DeliverySubscription extends CountryFields {
  subscriptionId: Id<'subscriptions'>;
  backendServerId: Id<'backendServers'> | null;
  /** The node the row is pinned to (the decision's place when the body names none). */
  pinnedNode: string | null;
  /**
   * The revision of the stored country this request read (convex/memberCountry.ts):
   * a guess this request writes is applied only while it is still current.
   */
  countryRev?: number | null;
  /**
   * The row's `deliveryRev` this request read: a pin it records (and the
   * caller's cache write and delivery stamp) only land while the key has not
   * moved in place since (subscriptions.ts `invalidateDelivery`).
   */
  deliveryRev?: number;
}

export interface MemberLocation {
  /** The node this location was judged at (the place whose country rules apply). */
  node: string | null;
  /** The cache token of the member's place (`edgeRender.epochFor`), null when none applies. */
  edgeToken: string | null;
  /** Names are judged per country at this place (an inferred country then shapes the body). */
  sensitive: boolean;
  located: ResolvedWhere;
  /** The country the CDN reported for this request (null unless fronted): kept to re-locate. */
  inferred: string | null;
  /** The member's country fields this request located with (after any guess it wrote). */
  fields: CountryFields;
  /**
   * The country the member's EDGES are ordered by (delivery by country):
   * their STORED country while `delivery.country.steer` is on, else null.
   */
  edgeCountry: string | null;
}

/**
 * The member's location at one node of a backend (lib/memberCountry.ts
 * `memberWhere`): nothing for a key that is not freedom-family THERE; else
 * their own answer; else, with detection on, the stored guess; else, with
 * detection off, the CDN-reported country for this one response. Only a
 * country on the list counts, and only where an origin covers the place (the
 * place's curated countries, `edgeRender.renderContextFor`: none elsewhere, as
 * nothing is rendered there). A stored country is `source: 'override'` and keys
 * the cache; an inferred one is never cached (lib/edges/sni/country.ts).
 */
export async function locateAt(
  ctx: ActionCtx,
  a: {
    subscriptionId: Id<'subscriptions'>;
    backendServerId: Id<'backendServers'> | null;
    node: string | null;
    fields: CountryFields;
    inferred: string | null;
  },
): Promise<MemberLocation> {
  const [place, country] = await Promise.all([
    a.backendServerId
      ? ctx.runQuery(internal.edgeRender.renderContextFor, {
          backendServerId: a.backendServerId,
          nodeName: a.node ?? undefined,
        })
      : { token: null as string | null, curated: [] as string[], sensitive: false, covered: false },
    ctx.runQuery(internal.memberCountry.contextFor, {
      subscriptionId: a.subscriptionId,
      nodeName: a.node ?? undefined,
    }),
  ]);
  return locateFrom(a, place, country);
}

/**
 * The member's country context (`memberCountry.contextFor`). Typed from the
 * plain read, not `FunctionReturnType<typeof internal...>`: going through the
 * generated `api.d.ts` makes this alias reference itself once the bindings are
 * regenerated (the deploy's typecheck does that), and every `internal` type
 * downstream collapses to implicit `any`.
 */
export type MemberCountryContext = Awaited<ReturnType<typeof countryContextOf>>;
/** The place's render context (`edgeRender.renderContextFor`). */
export type PlaceContext = PlaceRenderContext;

/** `locateAt` over contexts already read (convex/deliveryContext.ts). */
export function locateFrom(
  a: { node: string | null; fields: CountryFields; inferred: string | null },
  place: PlaceContext,
  country: MemberCountryContext,
): MemberLocation {
  const located = memberWhere({
    family: country.family,
    sub: a.fields,
    cfg: country.cfg,
    listed: place.curated,
    now: Date.now(),
    reading: a.inferred,
    covered: place.covered,
  });
  return {
    node: a.node,
    edgeToken: place.token,
    sensitive: place.sensitive,
    located,
    inferred: a.inferred,
    fields: a.fields,
    edgeCountry: steeringCountry(country.cfg, located),
  };
}

/**
 * Where the member is, for server-name selection, and the cache token of their
 * place, from THIS request. One function for every route, so the raw view and
 * the subscription pick the same names. First the request's CDN country may set
 * or refresh the stored guess (lib/memberCountry.ts `nextGuess`; a reading from
 * one of FCP's own exits only keeps a guess alive): the client address is
 * compared HERE and only a yes/no goes on, and the write applies only at the
 * revision this request read (a transition in between wins).
 */
export async function locateMember(
  ctx: ActionCtx,
  sub: DeliverySubscription,
  req: Request,
): Promise<MemberLocation> {
  const reading = resolveCountry(req);
  let fields: CountryFields = {
    sniRegion: sub.sniRegion ?? null,
    regionSeenCountry: sub.regionSeenCountry ?? null,
    regionSeenFirstAt: sub.regionSeenFirstAt ?? null,
    regionSeenAt: sub.regionSeenAt ?? null,
    regionNextCountry: sub.regionNextCountry ?? null,
    regionNextAt: sub.regionNextAt ?? null,
  };
  const country = await ctx.runQuery(internal.memberCountry.contextFor, {
    subscriptionId: sub.subscriptionId,
    nodeName: sub.pinnedNode ?? undefined,
  });
  fields = await noteReading(ctx, sub, req, reading, fields, country);
  return locateAt(ctx, {
    subscriptionId: sub.subscriptionId,
    backendServerId: sub.backendServerId,
    node: sub.pinnedNode,
    fields,
    inferred: reading,
  });
}

/**
 * `locateMember` over the contexts the route's delivery context already read
 * (convex/deliveryContext.ts): the same reading and the same guess write, with
 * no further query. The country context is read once: a guess this request
 * writes moves the row's country fields (returned by the write), never the
 * family, the settings or the own-exit set.
 */
export async function locateMemberWith(
  ctx: ActionCtx,
  sub: DeliverySubscription,
  req: Request,
  pre: { country: MemberCountryContext; place: PlaceContext },
): Promise<MemberLocation> {
  const reading = resolveCountry(req);
  const fields = await noteReading(ctx, sub, req, reading, fieldsOfPlace(sub), pre.country);
  return locateFrom({ node: sub.pinnedNode, fields, inferred: reading }, pre.place, pre.country);
}

function fieldsOfPlace(sub: DeliverySubscription): CountryFields {
  return {
    sniRegion: sub.sniRegion ?? null,
    regionSeenCountry: sub.regionSeenCountry ?? null,
    regionSeenFirstAt: sub.regionSeenFirstAt ?? null,
    regionSeenAt: sub.regionSeenAt ?? null,
    regionNextCountry: sub.regionNextCountry ?? null,
    regionNextAt: sub.regionNextAt ?? null,
  };
}

/**
 * The request's CDN country may set or refresh the stored guess first
 * (lib/memberCountry.ts `nextGuess`); returns the fields to locate with.
 *
 * Best effort: a write that fails (it conflicted on every retry with another
 * write to the same row) locates with the fields this request read, as if no
 * reading were due, and the next poll asks again. Without this the whole
 * answer failed and the member's app went without its config until its next
 * poll, over a guess that only steers server names.
 */
async function noteReading(
  ctx: Pick<ActionCtx, 'runMutation'>,
  sub: DeliverySubscription,
  req: Request,
  reading: string | null,
  fields: CountryFields,
  country: MemberCountryContext,
): Promise<CountryFields> {
  const ownExit = isOwnExit(resolveClientIp(req), country.ownExits);
  if (nextGuess({ ...country, sub: fields, now: Date.now(), reading, ownExit }).kind === 'none')
    return fields;
  try {
    const after = await ctx.runMutation(internal.memberCountry.noteSeenCountry, {
      subscriptionId: sub.subscriptionId,
      countryRev: sub.countryRev ?? 0,
      country: reading,
      ownExit,
    });
    return after ?? fields;
  } catch {
    // A label only: the error text carries row ids, and the reading is a country.
    console.warn('[memberCountry.noteSeenCountry] stored guess not updated; located as read');
    return fields;
  }
}

export interface RenderSnapshot {
  epoch: number;
  family: string;
  listenerKeys: string[];
  primaryEdgeId?: Id<'edges'>;
  backupEdgeId?: Id<'edges'>;
  /** Whether the body got an auto group (its further server names and order); absent on older snapshots. */
  autoGroup?: boolean;
  /** How each endpoint was handed out where its listener has an encrypted twin (renderPipeline.ts). */
  primaryTwin?: 'fallback' | 'only' | 'plain';
  backupTwin?: 'fallback' | 'only' | 'plain';
  /** How the body named its encrypted entries (renderPipeline.ts `RenderSnapshot.twinNames`). */
  twinNames?: 'tagged';
  /** The connection method in the entries' names (a bundle key's body, lib/bundleMerge.ts `nameSlices`). */
  method?: string;
  /**
   * The member's STORED country the body was shaped for (names, and edges when
   * steered); never a transient reading (docs/privacy.md).
   */
  country?: string;
  /** Delivery by country: the tier each endpoint came from in `country`. */
  primaryTier?: number;
  backupTier?: number;
}

export type DeliveryOutcome =
  | {
      kind: 'serve';
      /** The body to hand out: rendered when an origin covers the place, relabelled always. */
      content: string;
      /** The node the body was judged for (the fetched pin, else the stored one). */
      node: string | null;
      /**
       * Never cached: the backend's placeholder handed out as it is, or a body
       * that names no node while the key has no pin either.
       */
      placeholder: boolean;
      /** The cache token it was rendered under (null: no origin covers the place). */
      relay: string | null;
      renderedEpoch: number | null;
      /** The earliest proof expiry among the fronts it hands out, null when none. */
      validUntil: number | null;
      render: RenderSnapshot | null;
      /** Where the member was located for this body (at `node`): what cacheability follows. */
      location: MemberLocation;
      /**
       * Never cached: a bundle key's body of several nodes (the cache is keyed
       * by one node's token). Absent = cacheable as usual.
       */
      uncached?: boolean;
      /**
       * A bundle key's other slices' edges: handed out too, so their first
       * exposure is recorded like the main snapshot's (convex/edgeTrust.ts).
       */
      otherEdgeIds?: Id<'edges'>[];
    }
  | { kind: 'refuse'; reason: string }
  | {
      /**
       * The body held no connection and the app is the reason
       * (lib/appNotice.ts): the caller answers the notice, never caches it.
       * Only with `notices` asked for; counted as `app_notice`.
       */
      kind: 'notice';
      notice: AppNotice;
      node: string | null;
    };

/** One served render's entries left out, and the origin to note them on. */
export interface WithheldNote {
  rctx: { relayId: Id<'relays'>; withheldNotedAt: number | null };
  names: Array<string | null>;
}

/**
 * Tell the operator a render left entries out (`PipelineResult.withheld`):
 * scheduled, never awaited, at most once a minute per origin (the decision
 * carries when it was last noted), and best effort like the refusal counter.
 */
export async function noteWithheldEntries(
  ctx: Pick<ActionCtx, 'scheduler'>,
  rctx: { relayId: Id<'relays'>; withheldNotedAt: number | null },
  withheld: ReadonlyArray<string | null> | undefined,
  now: number,
): Promise<void> {
  if (!withheld || withheld.length === 0 || !withheldNoteDue(rctx.withheldNotedAt, now)) return;
  try {
    await ctx.scheduler.runAfter(0, internal.edgeHostHides.noteWithheld, {
      relayId: rctx.relayId,
      count: withheld.length,
      remarks: withheld.filter((r): r is string => r !== null),
    });
  } catch {
    /* the note is best effort */
  }
}

/**
 * Address-like tokens of a body: bracketed IPv6, unbracketed IPv6 (possibly
 * with a `:port`), and dotted names (IPv4 literals included).
 */
const ADDRESS_TOKEN_RE =
  /\[[0-9a-fA-F:.]+\]|[0-9a-fA-F]*:[0-9a-fA-F:.]+|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.?/g;

/**
 * A base64 run inside a line: a `vmess://` JSON blob, a legacy `ss://`
 * credential, an `ssr://` blob, a whole wrapped line. It starts with a letter
 * or digit: base64 of text never starts with `+` `/` `-` `_` (a first byte of
 * 0xF8 or more), so `://` before a blob is not read as part of it.
 */
const BASE64_RUN_RE = /[A-Za-z0-9][A-Za-z0-9+/_-]{7,}={0,2}/g;
/** Decoded text one body may yield before the check stops and refuses it. */
const MAX_DECODED_CHARS = 4 * 1024 * 1024;
/** How many base64 layers deep a run is followed (an ssr:// blob holds base64 of its own). */
const MAX_BASE64_DEPTH = 3;
const NOT_TEXT_RE = /[\u0000-\u0008\u000e-\u001f\u007f\ufffd]/;

/**
 * The texts a body says things in: itself, its whole-body base64 decoding,
 * every base64 run of any of them that decodes to text (each line's own, so a
 * `vmess://` or legacy `ss://` line hides nothing), and the percent decoding of
 * each. Null past `MAX_DECODED_CHARS` of decoded text: the caller refuses.
 */
function bodyTexts(body: string): string[] | null {
  const texts = [body];
  const whole = decodeBase64Loose(body.trim());
  if (whole) texts.push(whole);
  let budget = MAX_DECODED_CHARS;
  const seen = new Set<string>();
  let frontier = [...texts];
  for (let depth = 0; depth < MAX_BASE64_DEPTH && frontier.length > 0; depth++) {
    const next: string[] = [];
    for (const t of frontier) {
      for (const m of t.matchAll(BASE64_RUN_RE)) {
        const run = m[0];
        // A path or a query may follow the blob: try it without a trailing separator too.
        const trimmed = run.replace(/[+/_-]+$/, '');
        for (const candidate of trimmed !== run ? [run, trimmed] : [run]) {
          if (seen.has(candidate)) continue;
          seen.add(candidate);
          const d = decodeBase64Loose(candidate);
          if (d === null || d.length === 0 || NOT_TEXT_RE.test(d)) continue;
          budget -= d.length;
          if (budget < 0) return null;
          texts.push(d);
          next.push(d);
        }
      }
    }
    frontier = next;
  }
  for (const t of [...texts]) {
    try {
      const unescaped = decodeURIComponent(t);
      if (unescaped !== t) texts.push(unescaped);
    } catch {
      /* not percent-encoded */
    }
  }
  return texts;
}

/**
 * Whether a body mentions any of the addresses anywhere in its text (or any
 * base64 or percent decoding of it, the whole body's and each line's own:
 * `bodyTexts`): the leak check of a body handed out unrendered, and the
 * second check of a bundle or mirror body. Every address-like token is
 * compared as the renderer compares addresses (`sameAddress`: case, brackets,
 * a trailing dot, any IPv6 spelling), so an address inside a URL, inside a
 * `vmess://` blob or a legacy `ss://` credential, or in a line or field no
 * codec reads, counts; the canonical text is also matched wherever no letter
 * or digit adjoins it (a name embedding the address counts). A false match
 * only refuses, and so does a body too large to decode.
 */
export function bodyMentionsAny(body: string, addresses: readonly string[]): boolean {
  const wanted = addresses.filter((a) => a.trim().length > 0);
  if (wanted.length === 0) return false;
  const canonical = wanted.map((a) => normalizeAddress(a));
  const texts = bodyTexts(body);
  if (texts === null) return true;
  // The canonical text with no letter or digit either side (so 203.0.113.7 is
  // not found in 203.0.113.70, but is in a name such as 203.0.113.7.nip.io).
  const bounded = canonical.map(
    (a) => new RegExp(`(^|[^0-9a-z])${a.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}($|[^0-9a-z])`),
  );
  for (const t of texts) {
    const lower = t.toLowerCase();
    if (bounded.some((re) => re.test(lower))) return true;
    for (const m of t.matchAll(ADDRESS_TOKEN_RE)) {
      const token = m[0];
      const portless = token.replace(/:\d{1,5}$/, '');
      const forms = portless !== token ? [token, portless] : [token];
      if (forms.some((f) => wanted.some((a) => sameAddress(f, a)))) return true;
    }
  }
  return false;
}

/**
 * Decide, render and relabel one fetched body. A place an origin covers gets a
 * rendered body that passed every check, or a refusal (a `DELIVERY_UNAVAILABLE_CODES`
 * reason, counted per reason here); a place none covers passes through. The
 * policy token is read before the decision and again after the render: one
 * re-render is allowed when it moved (or a front's proof lapsed meanwhile), a
 * second move refuses `policy_moved`.
 *
 * With `notices`, a body that holds no connection because of the app
 * (lib/appNotice.ts `appNoticeFor`) comes back as `notice`, at a covered place
 * (in place of the `no_entries` refusal) and at one no origin covers alike.
 */
export async function deliverBody(
  ctx: ActionCtx,
  input: {
    sub: DeliverySubscription;
    fetched: {
      content: string;
      pinnedNode?: string | null;
      nodeless?: boolean;
      /**
       * A bundle key's body ("Automatic") cut into one slice per mode, each one
       * node's entries (lib/nodePinning.ts `pinBundleSlices`): each slice is
       * judged and rendered at its own node, then they are merged.
       */
      slices?: { mode: string; node: string; content: string }[];
    };
    ua: string;
    /** From `locateMember` (at the stored pin); re-read here when the body resolves elsewhere. */
    location: MemberLocation;
    now: number;
    /** Answer an app that gets no connection with the app notice (the app's own fetch only). */
    notices?: boolean;
  },
): Promise<DeliveryOutcome> {
  const { sub, fetched, now } = input;
  // ONE node value drives everything below: the pin recorded on the row, the
  // render context, and the token the caller stores with the body. The pinner
  // reports a node for every known body shape, so the stored pin only covers
  // unknown shapes.
  const node = fetched.pinnedNode ?? sub.pinnedNode;
  const client = classifyClient(input.ua);
  const family = client.family;
  // Every edge-required refusal is counted per reason, with the node and the
  // client family it was for (deliveryRefusals.ts): dark members must be
  // visible to the operator, and where. Counting never changes the answer, nor
  // delays it: the write is scheduled, not awaited, so a burst of refusals
  // never waits on writes conflicting over the shared counter rows.
  const count = async (reason: string, at: string | null | undefined): Promise<void> => {
    try {
      await ctx.scheduler.runAfter(0, internal.deliveryRefusals.record, {
        reason,
        ...(at ? { node: at } : {}),
        family,
      });
    } catch {
      /* the counter is best effort */
    }
  };
  const refuse = async (reason: string): Promise<DeliveryOutcome> => {
    await count(reason, node);
    return { kind: 'refuse', reason };
  };
  // The app notice, counted beside the refusals (and as they are) so the
  // operator sees how many apps were told.
  const noticeOf = async (
    body: string,
    listeners: readonly ListenerProto[] | null,
  ): Promise<DeliveryOutcome | null> => {
    if (!input.notices) return null;
    const notice = appNoticeFor({ body, ua: input.ua, listeners });
    if (!notice) return null;
    await count('app_notice', node);
    return { kind: 'notice', notice, node };
  };
  // A backend placeholder (an expired or disabled key: every entry at a
  // placeholder host, no node named) carries nothing an origin serves and no
  // node address, so it passes through unrendered whatever the stored pin
  // says: the member keeps reading the backend's own "expired" entries
  // instead of a refusal once that node is bound. An EMPTY body is not one: it
  // is still judged (and refused), since an empty 200 would wipe the client.
  const passthrough = fetched.nodeless === true && placeholderBody(fetched.content);
  // Never cached: a placeholder passed through (whatever the stored pin), or
  // a nodeless body of a key with no pin at all.
  const placeholder = passthrough || (fetched.nodeless === true && !node);
  if (fetched.pinnedNode && fetched.pinnedNode !== sub.pinnedNode) {
    await ctx.runMutation(internal.subscriptions.recordPinnedNode, {
      subscriptionId: sub.subscriptionId,
      node: fetched.pinnedNode,
      deliveryRev: sub.deliveryRev,
    });
  }
  const slices = fetched.slices && fetched.slices.length > 1 ? fetched.slices : null;
  // The other modes' pins, beside the main one (lib/nodeKeyCounts.ts counts
  // them): none when only one mode has a node, so a pin a mode no longer has
  // does not stay counted (or keep the cache key on a node it left).
  if (fetched.slices)
    await ctx.runMutation(internal.subscriptions.recordBundlePins, {
      subscriptionId: sub.subscriptionId,
      pins: fetched.slices.slice(1).map((x) => ({ mode: x.mode, node: x.node })),
      deliveryRev: sub.deliveryRev,
    });
  let parts: PlacedBody[];
  // Every address a bundle key's parts were checked against, a refused part's
  // included: its node is in the panel body too, so no other part may name it.
  const bundleGuards: string[] = [];
  if (!slices) {
    const placed = await placeBody(ctx, {
      sub,
      content: fetched.content,
      node,
      passthrough,
      location: input.location,
      client,
      now,
      refuse,
      noticeOf,
    });
    if (placed.kind !== 'placed') return placed;
    // A bundle key with a node for one mode only is still named like one.
    const only = passthrough ? undefined : fetched.slices?.[0]?.mode;
    parts = [only === undefined ? placed : { ...placed, mode: only }];
  } else {
    // A slice that cannot be served here (its place refuses, or this app gets
    // no entry of that mode) leaves the body quietly; the others still go out.
    // Only when none can is the body refused, and counted.
    parts = [];
    let first: string | null = null;
    for (const x of slices) {
      const placed = await placeBody(ctx, {
        seen: bundleGuards,
        sub,
        content: x.content,
        node: x.node,
        passthrough: false,
        location: input.location,
        client,
        now,
        refuse: async (reason) => ({ kind: 'refuse', reason }),
        noticeOf: async () => null,
      });
      if (placed.kind === 'placed') parts.push({ ...placed, mode: x.mode });
      else first ??= placed.kind === 'refuse' ? placed.reason : 'no_entries';
    }
    if (parts.length === 0) {
      const reason = first ?? 'no_entries';
      const told = reason === 'no_entries' ? await noticeOf(fetched.content, null) : null;
      return told ?? refuse(reason);
    }
  }
  const main = parts[0]!;
  // The parts the served body really holds: every part of a merged body, the
  // main one alone where the format is not merged yet (lib/bundleMerge.ts).
  // Only those count below (proof expiry, withheld notes, exposures).
  // Member-facing names (docs/privacy.md), read once: a bundle key's parts take
  // them before the merge, with the method in each entry's name (also when one
  // part is left, so a name does not change as the others come and go).
  const naming = await ctx.runQuery(internal.subscriptions.entryNamingFor, {
    backendServerId: sub.backendServerId ?? undefined,
  });
  const bundled = parts.every((x) => x.mode !== undefined)
    ? nameSlices(
        parts.map((x) => ({ mode: x.mode!, content: x.content })),
        naming,
      )
    : null;
  const merged = bundled
    ? mergeBundleBodies(bundled.slices)
    : { content: main.content, merged: true };
  const served = merged.merged ? parts : [main];
  let content = merged.content;
  // A bundle body is checked once more against every part's origin and node
  // addresses, a refused part's included: each part passed its own check, but
  // the panel body holds every mode's node, and nothing of one may reach the
  // member through another's part (a comment line, a field no codec reads).
  if (slices && bodyMentionsAny(content, bundleGuards)) return refuse('leak_detected');
  // A body handed out as the backend sent it (a place no origin covers) that
  // holds no connection because the app is too old: told so too. A rendered
  // body always holds an entry, and a placeholder holds the backend's own.
  if (parts.every((x) => x.render === null) && !passthrough) {
    const told = await noticeOf(content, null);
    if (told) return told;
  }
  // Every Hysteria entry verifies the node by an expected pin, or it goes
  // (lib/hysteriaGuard.ts): its password is the member's VLESS id. Run on
  // whatever the steps above produced, the pinner's verbatim body included, so
  // nothing upstream can hand out an unverified entry. A body it cannot
  // repair is refused, never served as it came.
  const guarded = await guardBody(ctx, content, sub.backendServerId);
  if (guarded.kind === 'refuse') return refuse(guarded.reason);
  if (guarded.dropped > 0) await count('hysteria_dropped', node);
  content = guarded.content;
  // Member-facing names (docs/privacy.md): an entry the backend named after its
  // node and server name gets a neutral label; a Mihomo REALITY entry asks for
  // the key share. Last, because pinning and the edge render both read those
  // names.
  content = finishMemberBody(content, naming, input.ua);
  // The earliest proof expiry among every part's fronts.
  const expiries = served.map((x) => x.validUntil).filter((x): x is number => x !== null);
  const validUntil = expiries.length > 0 ? Math.min(...expiries) : null;
  // Judged once more before the body is kept or stamped: a proof that lapsed
  // after the render answers like a policy that moved.
  if (!withinValidity(validUntil, subscriptionNow())) return refuse('policy_moved');
  for (const x of served)
    if (x.withheld) await noteWithheldEntries(ctx, x.withheld.rctx, x.withheld.names, now);
  return {
    kind: 'serve',
    content,
    node: main.node,
    placeholder,
    // A bundle body is keyed by every part's token, in order (the route's
    // context builds the same key from the key's pins, convex/deliveryContext.ts).
    relay: slices
      ? bundleCacheToken(
          main.relay,
          served.slice(1).map((x) => ({ mode: x.mode!, node: x.node, token: x.relay })),
        )
      : main.relay,
    renderedEpoch: main.renderedEpoch,
    validUntil,
    render:
      main.render && bundled?.method ? { ...main.render, method: bundled.method } : main.render,
    location: main.location,
    // A bundle key's body short of a mode (its node refused it, or this
    // format is not merged) is not cached: its key would not tell when the
    // mode comes back. A whole one is, under every part's token.
    // Nor is one whose other part was shaped by a country it may not keep (an
    // inferred one, where names are judged per country): the route judges only
    // the main part's location.
    ...(slices &&
    (served.length < slices.length ||
      !merged.merged ||
      served.some((x) => !bodyIsCacheable(x.location.located.source, x.location.sensitive)))
      ? { uncached: true }
      : {}),
    // Exposed: only the other parts the served body holds.
    ...(served.length > 1
      ? {
          otherEdgeIds: served
            .slice(1)
            .flatMap((x) => [x.render?.primaryEdgeId, x.render?.backupEdgeId])
            .filter((x): x is Id<'edges'> => !!x),
        }
      : {}),
  };
}

/** One place's body, judged (and rendered where an origin covers it) at one node. */
interface PlacedBody {
  kind: 'placed';
  node: string | null;
  content: string;
  relay: string | null;
  renderedEpoch: number | null;
  validUntil: number | null;
  render: RenderSnapshot | null;
  withheld: WithheldNote | null;
  location: MemberLocation;
  /** The mode of a bundle key's slice. */
  mode?: string;
}

/**
 * Decide and render one body at one node (`deliverBody`, once per bundle
 * slice): the member located there, the policy token read before the decision
 * and again after the render (one re-render when it moved, then
 * `policy_moved`), a placeholder judged without a render.
 */
async function placeBody(
  ctx: ActionCtx,
  a: {
    sub: DeliverySubscription;
    content: string;
    node: string | null | undefined;
    passthrough: boolean;
    location: MemberLocation;
    client: ReturnType<typeof classifyClient>;
    now: number;
    /** Collects every origin and node address this place was judged against (bundle slices). */
    seen?: string[];
    refuse: (reason: string) => Promise<DeliveryOutcome>;
    noticeOf: (
      body: string,
      listeners: readonly ListenerProto[] | null,
    ) => Promise<DeliveryOutcome | null>;
  },
): Promise<PlacedBody | DeliveryOutcome> {
  const { sub, passthrough, client, now, refuse, noticeOf } = a;
  const node = a.node ?? null;
  const family = client.family;
  // The country rules are the place's: a body that resolved to another node
  // than the one the caller located at (a first fetch with no pin, a moved pin)
  // is located again there, from the same request inputs, before any render.
  // Otherwise a node-scoped origin would see an empty curated list and judge no
  // country at all (names blocked in the member's country could be picked).
  const location =
    a.location.node === node
      ? a.location
      : await locateAt(ctx, {
          subscriptionId: sub.subscriptionId,
          backendServerId: sub.backendServerId,
          node,
          fields: a.location.fields,
          inferred: a.location.inferred,
        });
  const where: CountryContext = location.located.where;
  let content = a.content;
  let relay: string | null = null;
  let renderedEpoch: number | null = null;
  let validUntil: number | null = null;
  let render: RenderSnapshot | null = null;
  // What the served pass left out, noted only once that pass is the one served.
  let withheld: WithheldNote | null = null;
  if (sub.backendServerId && !passthrough) {
    let renderedUnder: string | null = null;
    for (let pass = 0; pass < 2; pass++) {
      const before = await ctx.runQuery(internal.edgeRender.epochFor, {
        backendServerId: sub.backendServerId,
        nodeName: node ?? undefined,
      });
      const decision = await ctx.runQuery(internal.edgeRender.decideForSubscription, {
        subscriptionId: sub.subscriptionId,
        family,
        nodeName: node ?? undefined,
        ...(client.encryptionCap ? { encryptionCap: client.encryptionCap } : {}),
      });
      if (decision.kind === 'unavailable') return refuse(decision.reason);
      let body = a.content;
      let epoch: number | null = null;
      let passValidUntil: number | null = null;
      let snapshot: RenderSnapshot | null = null;
      let passWithheld: WithheldNote | null = null;
      if (decision.kind === 'render') {
        const rctx = decision.context;
        a.seen?.push(rctx.originAddress, ...(rctx.nodeAddresses ?? []));
        const renderKey =
          rctx.renderKey ??
          (await ctx.runMutation(internal.subscriptions.ensureRenderKey, {
            subscriptionId: sub.subscriptionId,
          }));
        if (!renderKey) return refuse('no_render_key');
        const out = applyEdgeRender(rctx, body, renderKey, {
          now,
          where,
          edgeCountry: location.edgeCountry,
        });
        if (out.delivery.kind !== 'serve') {
          // No entry at all because the app cannot speak what this place
          // serves: told so, in place of the refusal.
          const told =
            out.delivery.reason === 'no_entries'
              ? await noticeOf(
                  body,
                  rctx.matchers.map((m) => m.proto),
                )
              : null;
          return told ?? refuse(out.delivery.reason);
        }
        if (out.withheld?.length) passWithheld = { rctx, names: out.withheld };
        body = out.body;
        epoch = rctx.epoch;
        passValidUntil = out.validUntil;
        // The country goes on the snapshot only when it is STORED (the
        // member's choice or the stored guess): a transient reading is
        // written nowhere, the snapshot included.
        const stored =
          location.located.source === 'override' ? location.located.where.country : null;
        snapshot = {
          epoch: rctx.epoch,
          family,
          listenerKeys: out.snapshot.listenerKeys,
          primaryEdgeId: (out.snapshot.primaryEdgeId as Id<'edges'> | null) ?? undefined,
          backupEdgeId: (out.snapshot.backupEdgeId as Id<'edges'> | null) ?? undefined,
          autoGroup: out.snapshot.autoGroup,
          ...(out.snapshot.primaryTwin ? { primaryTwin: out.snapshot.primaryTwin } : {}),
          ...(out.snapshot.backupTwin ? { backupTwin: out.snapshot.backupTwin } : {}),
          ...(out.snapshot.twinNames ? { twinNames: out.snapshot.twinNames } : {}),
          ...(stored ? { country: stored } : {}),
          ...(stored && out.snapshot.primaryTier !== undefined
            ? { primaryTier: out.snapshot.primaryTier }
            : {}),
          ...(stored && out.snapshot.backupTier !== undefined
            ? { backupTier: out.snapshot.backupTier }
            : {}),
        };
      }
      const after = await ctx.runQuery(internal.edgeRender.epochFor, {
        backendServerId: sub.backendServerId,
        nodeName: node ?? undefined,
      });
      // A front whose proof lapsed while this body was rendered must not go
      // out: render again (that front is now ineligible), as for a moved token.
      if (after !== before || !withinValidity(passValidUntil, subscriptionNow())) continue;
      content = body;
      renderedEpoch = epoch;
      validUntil = passValidUntil;
      render = snapshot;
      withheld = passWithheld;
      renderedUnder = after;
      break;
    }
    if (
      renderedUnder === null &&
      (await ctx.runQuery(internal.edgeRender.epochFor, {
        backendServerId: sub.backendServerId,
        nodeName: node ?? undefined,
      })) !== null
    )
      return refuse('policy_moved');
    relay = renderedUnder;
  } else if (sub.backendServerId) {
    // A placeholder handed out as it is skips the renderer, so it gets the
    // decision and the leak check here, under the same policy token as a
    // render (read before the decision and again after, one retry when it
    // moved, then `policy_moved`): a place no origin can serve is refused, a
    // bound place with no edge left to serve it is refused `empty_pool`, and a
    // body that names the node by any address FCP knows for it (in any line or
    // field, the parts no codec reads included) is refused `leak_detected`, as
    // the renderer's own checks would.
    let settled = false;
    for (let pass = 0; pass < 2 && !settled; pass++) {
      const before = await ctx.runQuery(internal.edgeRender.epochFor, {
        backendServerId: sub.backendServerId,
        nodeName: node ?? undefined,
      });
      const decision = await ctx.runQuery(internal.edgeRender.decideForSubscription, {
        subscriptionId: sub.subscriptionId,
        family,
        nodeName: node ?? undefined,
        ...(client.encryptionCap ? { encryptionCap: client.encryptionCap } : {}),
      });
      if (decision.kind === 'unavailable') return refuse(decision.reason);
      if (decision.kind === 'render') {
        const rctx = decision.context;
        a.seen?.push(rctx.originAddress, ...(rctx.nodeAddresses ?? []));
        if (!rctx.published.some((e) => e.eligible !== false)) return refuse('empty_pool');
        if (bodyMentionsAny(a.content, [rctx.originAddress, ...(rctx.nodeAddresses ?? [])]))
          return refuse('leak_detected');
      }
      const after = await ctx.runQuery(internal.edgeRender.epochFor, {
        backendServerId: sub.backendServerId,
        nodeName: node ?? undefined,
      });
      settled = after === before;
    }
    if (!settled) return refuse('policy_moved');
  }
  return {
    kind: 'placed',
    node,
    content,
    relay,
    renderedEpoch,
    validUntil,
    render,
    withheld,
    location,
  };
}
