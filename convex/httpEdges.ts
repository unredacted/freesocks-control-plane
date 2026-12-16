/**
 * Admin HTTP surface for edges (the L4 load balancers in front of origins): `/api/v1/admin/edges/*`. One prefix
 * route per verb feeds a small dispatcher, so the HPKE policy is a clean
 * per-verb prefix rule (envelope.ts): GET reveals, POST seals both legs,
 * PATCH seals the body, DELETE carries nothing. Scopes: `admin:settings:*`
 * for the config namespace; everything else reads with `admin:servers:read`
 * and writes with `admin:servers:manage` (never the fleet token's
 * `admin:servers:write`); the POSTs that only compute (`render/preview`,
 * `templates/validate`, plans, preflights) need the READ scope. The POSTs
 * that reach a cloud provider / spend probe credits are rate-limited per
 * actor (`admin.edges.provider-call` / `admin.edges.probe`).
 * Responses are the shapes in src/shared/contracts/edges.ts.
 */
import { ConvexError } from 'convex/values';
import { mapBounded } from './lib/boundedMap';
import type { HttpRouter } from 'convex/server';
import { httpAction } from './_generated/server';
import type { ActionCtx } from './_generated/server';
import { internal } from './_generated/api';
import type { Id, TableNames } from './_generated/dataModel';
import { sealed } from './lib/hpke';
import { makeFail, notFound, throttle, unauth } from './lib/adminHttp';
import { errorJson, hasScope, json, readJson, resolveAdmin, type AdminAuth } from './lib/http';
import type { RateLimitPolicyKey } from './lib/rateLimitPolicy';
import type { InspectResult, Inventory } from './lib/edges/providers/types';
import { EDGE_DDOS_CHANGE_STATES } from './lib/edges/providers/types';
import { namedSpareWaivesTrust } from './lib/edges/rotation';
import { parseTargetKey } from './probes';
import { findLegacyField, LEGACY } from './lib/legacyFields';
import { SniBindRequest, SniManageRequest } from '../src/shared/contracts/sniRequests';
import { SniPreferencePut } from '../src/shared/contracts/sniPreferences';

const PREFIX = '/api/v1/admin/edges/';
/** Targets one probe request takes (`probes.requestMany`). */
const PROBE_BATCH = 50;

type Handler = (
  ctx: ActionCtx,
  req: Request,
  parts: string[],
  admin: AdminAuth,
  body: Record<string, unknown>,
  query: URLSearchParams,
) => Promise<Response>;

function statusFromCode(code: string): number {
  if (code === 'not_found') return 404;
  // The deployment does not accept test block evidence: not a conflict to retry.
  if (code === 'edge.simulator_disabled') return 403;
  // The backend (or a step that depends on it) failed: an upstream fault, not a refusal.
  if (code === 'backend.panel_read_failed' || code === 'edge.plan_step_failed') return 502;
  // The hourly budget of checks from inside a country is a quota, like the probes'.
  if (code === 'edge.sni.vantage_budget') return 429;
  // A network's ASNs or ranges that are not ones: the body, not a conflict.
  if (
    code === 'edge.network.bad_asn' ||
    code === 'edge.network.bad_prefix' ||
    code === 'edge.network.empty' ||
    code === 'edge.list.bad_url' ||
    code === 'edge.list.bad_asn'
  )
    return 400;
  // A paste part or a whole paste past its size: the body, like the request cap.
  if (code === 'edge.list.part_too_large' || code === 'edge.list.upload_too_large') return 413;
  if (code === 'conflict' || code.startsWith('edge.')) return 409;
  // The hourly probe budget is a quota: answer like a rate limit.
  if (code === 'probe.budget_exhausted') return 429;
  if (code === 'validation') return 400;
  return 400;
}

const fail = makeFail('edges', statusFromCode);

/**
 * First segments that are collections of their own; anything else is an edge
 * id. `profiles` (the removed protocol-profile collection) stays reserved so a
 * stale caller gets a clean 404 instead of an invalid-edge-id error.
 */
const RESERVED = new Set([
  'summary',
  // Address suspicion, counts only (convex/edgeTrust.ts).
  'trust',
  'config',
  'providers',
  'templates',
  'listeners',
  'profiles',
  'relays',
  'rotations',
  'probes',
  'render',
  'edges',
  'attention',
  'setup-status',
  'maintenance',
  'delivery-bindings',
  'automation',
  'freedom',
  'setup-runs',
  'sni',
  'countries',
  'networks',
  'client-check',
  // Country lists (convex/countryLists.ts).
  'lists',
]);

/**
 * Path → segments. Decoding happens BEFORE the scope check (a percent-encoded
 * `config` must still resolve to the settings scope) and returns null on a
 * malformed escape so the caller answers 400 instead of throwing (which was a
 * 500 on the unsealed DELETE route).
 */
function segments(req: Request): { parts: string[]; query: URLSearchParams } | null {
  const url = new URL(req.url);
  const rest = url.pathname.startsWith(PREFIX) ? url.pathname.slice(PREFIX.length) : '';
  let parts: string[];
  try {
    parts = rest.split('/').filter(Boolean).map(decodeURIComponent);
  } catch {
    return null;
  }
  // The edge collection sits at the prefix root: `list` lists, `<id>/…` addresses one edge.
  if (parts[0] === 'list') parts = ['edges'];
  else if (parts[0] && !RESERVED.has(parts[0])) parts = ['edges', ...parts];
  return { parts, query: url.searchParams };
}

/** POSTs that only compute over stored state (no write, no provider call): read scope. */
function isReadOnlyPost(parts: string[]): boolean {
  if (parts.length === 1 && parts[0] === 'setup-status') return true;
  if (parts.length === 4 && parts[0] === 'sni' && parts[1] === 'bindings' && parts[3] === 'plan')
    return true;
  if (parts.length === 3 && parts[0] === 'relays' && parts[2] === 'preflight') return true;
  // What a pick's address count would add and cost: nothing written.
  if (
    parts.length === 6 &&
    parts[0] === 'relays' &&
    parts[2] === 'providers' &&
    parts[4] === 'want' &&
    parts[5] === 'preview'
  )
    return true;
  // What a country's default picks would write and cost: nothing written.
  if (
    parts.length === 3 &&
    parts[0] === 'countries' &&
    parts[1] === 'defaults' &&
    parts[2] === 'preview'
  )
    return true;
  // What cutting a country over on a node would move: synthetic seats, nothing written.
  if (
    parts.length === 5 &&
    parts[0] === 'relays' &&
    parts[2] === 'own-pools' &&
    parts[4] === 'preview'
  )
    return true;
  // Reads an edge's DDoS protection at the provider; stores nothing.
  if (parts.length === 4 && parts[0] === 'edges' && parts[2] === 'ddos' && parts[3] === 'refresh')
    return true;
  // Asks the client-check service how it is; stores nothing but that answer.
  if (parts.length === 2 && parts[0] === 'client-check' && parts[1] === 'refresh') return true;
  // Which country lists hold some names or addresses: a read over stored versions.
  if (parts.length === 2 && parts[0] === 'lists' && parts[1] === 'lookup') return true;
  // What switching a location to only for its countries would do: nothing written.
  if (
    parts.length === 6 &&
    parts[0] === 'providers' &&
    parts[2] === 'locations' &&
    parts[4] === 'only' &&
    parts[5] === 'preview'
  )
    return true;
  // What a country's preferred edge locations would move: synthetic seats, nothing written.
  if (
    parts.length === 4 &&
    parts[0] === 'countries' &&
    /^[A-Za-z]{2}$/.test(parts[1] ?? '') &&
    parts[2] === 'preferences' &&
    parts[3] === 'estimate'
  )
    return true;
  // What saving a location's countries would move: synthetic seats, nothing written.
  if (
    parts.length === 6 &&
    parts[0] === 'providers' &&
    parts[2] === 'locations' &&
    parts[4] === 'countries' &&
    parts[5] === 'estimate'
  )
    return true;
  return (
    parts.length === 2 &&
    ((parts[0] === 'render' && parts[1] === 'preview') ||
      (parts[0] === 'templates' && parts[1] === 'validate'))
  );
}

/**
 * Config routes need the settings scope; everything else the servers scope,
 * and a write there `admin:servers:manage`: it changes a backend, an account
 * or an origin, or creates something billed. Deliberately not
 * `admin:servers:write`, which the node role's fleet token holds. No route
 * here takes `admin:edges:register`: the node role registers nothing under
 * this prefix (contract v2, docs/servers.md "Node registration").
 */
export function scopeFor(parts: string[], method: string): string {
  // The automation switch writes `edge.*` config: the settings scope, like `config`;
  // so does freedom delivery through edges (`edge.freedom.edgesOnly`).
  const settings =
    parts[0] === 'config' ||
    parts[0] === 'automation' ||
    parts[0] === 'freedom' ||
    (parts[0] === 'sni' && parts[1] === 'config');
  const write = method !== 'GET' && !(method === 'POST' && isReadOnlyPost(parts));
  if (settings) return `admin:settings:${write ? 'write' : 'read'}`;
  return write ? 'admin:servers:manage' : 'admin:servers:read';
}

/**
 * Which POSTs are throttled, and under which policy. `provider-call` = a live
 * call to a cloud provider / the backend (or a CPU-bound preview render);
 * `probe` = measurement runs that spend third-party credits.
 */
export function throttlePolicyFor(parts: string[]): RateLimitPolicyKey | null {
  const [a, b, c, d] = parts;
  // Qualifying server names opens sockets from the control plane.
  if (a === 'sni' && b === 'qualify' && !c) return 'admin.edges.provider-call';
  // A new list's SNIs are checked at once: handshakes from the control plane.
  if (a === 'sni' && b === 'start-list' && !c) return 'admin.edges.provider-call';
  // Finding names: a target's certificate is a handshake from the control plane;
  // a certificate-log read and a sweep call third-party services.
  if (a === 'sni' && b === 'hunt' && c === 'families' && d && parts[4] === 'cert' && !parts[5])
    return 'admin.edges.provider-call';
  if (a === 'sni' && b === 'hunt' && (c === 'ct' || c === 'sweep') && !d)
    return 'admin.edges.provider-call';
  // Finding a list for a name: a handshake with every list's cover site.
  if (a === 'sni' && b === 'names' && c === 'find-list' && !d) return 'admin.edges.provider-call';
  // Managing a transport's names resolves its target, and may read its certificate.
  if (a === 'sni' && b === 'transports' && c === 'manage' && !d) return 'admin.edges.provider-call';
  // Reading a network's announced ranges calls a third-party service.
  if (a === 'networks' && b && c === 'refresh' && !d) return 'admin.edges.provider-call';
  // A country list's fetch reaches its source; a finished paste is parsed and written.
  if (a === 'lists' && b && c === 'fetch' && !d) return 'admin.edges.provider-call';
  if (a === 'lists' && b && c === 'uploads' && d && parts[4] === 'finish' && !parts[5])
    return 'admin.edges.provider-call';
  // The parts of a paste come many in a row: their own, wider limit.
  if (a === 'lists' && b && c === 'uploads' && d && parts[4] === 'parts' && !parts[5])
    return 'admin.edges.list-upload';
  // Checking names from inside a country spends third-party measurements.
  if (a === 'sni' && b === 'families' && c && d === 'vantage' && !parts[4])
    return 'admin.edges.probe';
  // A rollout writes a backend profile; a test link fetches a credential body;
  // "Test again" starts FCP's client check through an address.
  if (
    a === 'sni' &&
    (b === 'bindings' || b === 'rollouts') &&
    (d === 'rollout' ||
      d === 'test-link' ||
      d === 'test-again' ||
      d === 'router' ||
      d === 'router-off' ||
      d === 'reprove')
  )
    return 'admin.edges.provider-call';
  if (a === 'providers' && (b === 'discover' || b === 'test-credentials') && !c) {
    return 'admin.edges.provider-call';
  }
  if (a === 'providers' && b && c === 'inventory' && d === 'refresh') {
    return 'admin.edges.provider-call';
  }
  // A location's choices and its creation ask the provider for its regions;
  // checking one again asks about its zone.
  if (a === 'providers' && b && c === 'locations' && (d === 'options' || !d)) {
    return 'admin.edges.provider-call';
  }
  if (a === 'providers' && b && c === 'locations' && d && parts[4] === 'check' && !parts[5]) {
    return 'admin.edges.provider-call';
  }
  // Reading a location's plans again asks the provider (or its public catalog) for prices.
  if (
    a === 'providers' &&
    b &&
    c === 'locations' &&
    d &&
    parts[4] === 'plans' &&
    parts[5] === 'refresh' &&
    !parts[6]
  ) {
    return 'admin.edges.provider-call';
  }
  // Listing what an account reaches (its zones, regions, TLS configurations).
  if (a === 'providers' && b && c === 'catalog' && d === 'refresh' && !parts[4]) {
    return 'admin.edges.provider-call';
  }
  // Credential rotation tests the new secret against the provider first.
  if (a === 'providers' && b && c === 'rotate-credentials' && !d) {
    return 'admin.edges.provider-call';
  }
  // Removing a zone's shared certificate deletes it (and its ACME record) at the provider.
  if (
    a === 'providers' &&
    b &&
    c === 'locations' &&
    d &&
    parts[4] === 'shared-certificate' &&
    parts[5] === 'remove' &&
    !parts[6]
  ) {
    return 'admin.edges.provider-call';
  }
  // The test link fetches the credential body and lists the backend Hosts.
  if (a === 'edges' && b && c === 'test-link' && !d) return 'admin.edges.provider-call';
  // FCP's own client check builds test links and runs real sessions through the address.
  if (a === 'edges' && b && c === 'client-check' && !d) return 'admin.edges.provider-call';
  if (a === 'client-check' && b === 'refresh' && !c) return 'admin.edges.provider-call';
  if (a === 'relays' && b === 'node-candidates' && c === 'refresh') {
    return 'admin.edges.provider-call';
  }
  // Importing a front inspects the provider resource first: an outbound call.
  if (a === 'relays' && b && c === 'adopt' && !d) return 'admin.edges.provider-call';
  // The quarantine resolver's live column lists the backend's Hosts.
  if (a === 'relays' && b && c === 'quarantine' && d === 'inspect')
    return 'admin.edges.provider-call';
  if (a === 'edges' && b && c === 'live' && d === 'refresh') return 'admin.edges.provider-call';
  // An edge's DDoS protection: reading it and changing it both ask the provider.
  if (a === 'edges' && b && c === 'ddos' && (!d || d === 'refresh') && !parts[4])
    return 'admin.edges.provider-call';
  // An authenticated session through the front: an outbound call like any other.
  if (a === 'edges' && b && c === 'qualify' && !d) return 'admin.edges.provider-call';
  if (a === 'render' && b === 'preview') return 'admin.edges.provider-call';
  if (a === 'edges' && b && c === 'probe') return 'admin.edges.probe';
  if (a === 'relays' && b && c === 'probe') return 'admin.edges.probe';
  // Test block evidence: rare operator writes, throttled like a probe request.
  // Ending one is cleanup (no probe credit, allowed even after the opt-in is
  // gone), so it is never held back by the quota.
  if (a === 'edges' && b && c === 'simulate-block' && !d) return 'admin.edges.probe';
  // Minting the L7 qualification credential creates a backend user.
  if (a === 'relays' && b && c === 'qualification-credential' && !d)
    return 'admin.edges.provider-call';
  if (a === 'probes' && !b) return 'admin.edges.probe';
  // A manual round from every checked country spends third-party measurements.
  if (a === 'countries' && b === 'check' && !c) return 'admin.edges.probe';
  // The setup plan lists the node's transports and Hosts from the backend.
  if (a === 'setup-runs' && b === 'plan' && !c) return 'admin.edges.provider-call';
  return null;
}

/**
 * The GETs that reach a backend or open sockets from the control plane (the
 * transport-candidates origin probe, the test link's credential body + Host
 * listing): throttled under the same policy as the provider-calling POSTs.
 */
export function throttlePolicyForGet(parts: string[]): RateLimitPolicyKey | null {
  const [a, b, c] = parts;
  if (a === 'relays' && b === 'inbound-candidates' && !c) return 'admin.edges.provider-call';
  // The country view reads the whole fleet once per country it builds (the summary
  // a few queries at a time): bounded per actor so a loop or a leaked read token
  // cannot keep the backend's query pool busy.
  if (a === 'countries' && b && (b === 'summary' || /^[A-Za-z]{2}$/.test(b)) && !c)
    return 'admin.edges.country-view';
  return null;
}

/** The most location ids a country preferences save or estimate takes (the whole set, never truncated). */
export const MAX_PREFERENCE_LOCATION_IDS = 1000;

/** Countries of the summary built at once: each is one query (a few of the backend's pool). */
export const COUNTRY_SUMMARY_PARALLEL = 4;

function wrap(handler: Handler, sealedRoute: boolean) {
  const inner = async (ctx: ActionCtx, req: Request): Promise<Response> => {
    const seg = segments(req);
    if (!seg) return errorJson('validation', 'Malformed path encoding', 400);
    const { parts, query } = seg;
    const method = req.method.toUpperCase();
    // PUT has one route (an SNI order): any other PUT is unrouted, before any auth.
    if (
      method === 'PUT' &&
      !(parts.length === 2 && parts[0] === 'sni' && parts[1] === 'preferences')
    )
      return notFound();
    const admin = await resolveAdmin(ctx, req, scopeFor(parts, method));
    if (!admin) return unauth();
    if (method === 'POST' || method === 'GET') {
      const policyKey = method === 'POST' ? throttlePolicyFor(parts) : throttlePolicyForGet(parts);
      if (policyKey) {
        const limited = await throttle(ctx, req, admin, policyKey);
        if (limited) return limited;
      }
    }
    let body: Record<string, unknown> = {};
    if (method !== 'GET' && method !== 'DELETE') {
      body = await readJson<Record<string, unknown>>(req);
    }
    try {
      return await handler(ctx, req, parts, admin, body, query);
    } catch (err) {
      return fail(err);
    }
  };
  return sealedRoute ? sealed(inner) : httpAction(inner);
}

const id = <T extends TableNames>(s: string | undefined) => (s ?? '') as Id<T>;

/**
 * An edge's DDoS protection at its provider (capability `ddosProtection`).
 * `refresh`: what it has now (a read). Otherwise a change: `{ action:
 * 'enable' | 'disable' | 'remove', profileTemplate?, bgp? }`, audited, then
 * read again for the answer (`EdgeDdosChangeResponse`).
 */
async function edgeDdos(
  ctx: ActionCtx,
  edgeId: Id<'edges'>,
  refresh: boolean,
  body: Record<string, unknown>,
  act: { actorAdminId?: Id<'adminUsers'> },
): Promise<Response> {
  const edge = await ctx.runQuery(internal.edges.get, { id: edgeId });
  if (!edge) return notFound();
  if (!edge.accountId)
    return errorJson('edge.unmanaged', 'An adopted edge has no provider account', 409);
  const accountId = edge.accountId;
  const ledger = { steps: edge.steps, resources: edge.resources };
  const view = () =>
    ctx.runAction(internal.edgeProviderOps.ddosView, { accountId, edgeId, ledger });
  if (refresh) return json(await view());

  const action = body.action;
  if (action !== 'enable' && action !== 'disable' && action !== 'remove')
    return errorJson('validation', 'action must be enable, disable or remove', 400);
  const tplRaw = body.profileTemplate;
  if (
    tplRaw !== undefined &&
    tplRaw !== null &&
    (typeof tplRaw !== 'string' || tplRaw.trim().length === 0 || tplRaw.length > 100)
  )
    return errorJson('validation', 'profileTemplate must be a short name or number', 400);
  if (body.bgp !== undefined && typeof body.bgp !== 'boolean')
    return errorJson('validation', 'bgp must be true or false', 400);
  if (!edge.managed)
    return errorJson('edge.unmanaged', 'An adopted edge is observed only, never changed', 409);
  if (!EDGE_DDOS_CHANGE_STATES.has(edge.status))
    return errorJson(
      'edge.ddos_not_live',
      'Only an edge that is up (checking, live, draining or held) can change its protection',
      409,
    );
  const profileTemplate = typeof tplRaw === 'string' ? tplRaw.trim() : undefined;
  const bgp = typeof body.bgp === 'boolean' ? body.bgp : undefined;
  const res = await ctx.runAction(internal.edgeProviderOps.ddosChange, {
    accountId,
    edgeId,
    ledger,
    action,
    ...(profileTemplate !== undefined ? { profileTemplate } : {}),
    ...(bgp !== undefined ? { bgp } : {}),
  });
  await ctx.runMutation(internal.edgeAdmin.recordDdosChange, {
    edgeId,
    action,
    state: res.state,
    profileTemplateSet: profileTemplate !== undefined,
    ...(bgp !== undefined ? { bgp } : {}),
    ...act,
  });
  // The change landed; a view that cannot be read now is the card's to retry.
  const after = await view().catch(() => null);
  return json({ state: res.state, view: after });
}

/** `[{locationId, want}]` from a body (want a number, null or absent), or null when malformed. */
function parseDefaultPicks(
  raw: unknown,
): Array<{ locationId: Id<'edgeLocations'>; want: number | null }> | null {
  if (!Array.isArray(raw)) return null;
  const out: Array<{ locationId: Id<'edgeLocations'>; want: number | null }> = [];
  for (const p of raw as unknown[]) {
    if (!p || typeof p !== 'object') return null;
    const { locationId, want } = p as { locationId?: unknown; want?: unknown };
    if (typeof locationId !== 'string') return null;
    if (want !== undefined && want !== null && typeof want !== 'number') return null;
    out.push({
      locationId: id<'edgeLocations'>(locationId),
      want: (want as number | null) ?? null,
    });
  }
  return out;
}
const actor = (admin: AdminAuth) => ({ actorAdminId: admin.adminUserId ?? undefined });

// --- GET ----------------------------------------------------------------------------------------

const getHandler: Handler = async (ctx, _req, parts, _admin, _body, query) => {
  const [a, b, c, d] = parts;
  if (!a || a === 'summary') return json(await ctx.runQuery(internal.edgeAdmin.summary, {}));
  // Server-name families (docs/edges.md "Server-name families").
  if (a === 'sni') {
    if (b === 'config' && !c) return json(await ctx.runQuery(internal.sniFamilies.configView, {}));
    // A country's order of names (`?country=XX`, `*` = Everywhere; sniPreferences.ts).
    if (b === 'preferences' && !c)
      return json(
        await ctx.runQuery(internal.sniPreferences.view, { country: query.get('country') ?? '' }),
      );
    if (b === 'families' && !c) return json(await ctx.runQuery(internal.sniFamilies.list, {}));
    if (b === 'families' && c && !d)
      return json(await ctx.runQuery(internal.sniFamilies.detail, { slug: c }));
    // "What a member gets": one sample member through the real assignment, per
    // port, and why each other name was not handed (docs/edges.md).
    if (b === 'sample' && !c) {
      const opt = (k: string) => {
        const x = query.get(k);
        return x && x.trim() ? x.trim() : undefined;
      };
      const args = {
        list: opt('list'),
        country: opt('country'),
        mode: opt('mode'),
        client: opt('client'),
        seed: opt('seed'),
      };
      return json(
        await ctx.runQuery(
          internal.sniPreview.sample,
          Object.fromEntries(Object.entries(args).filter(([, x]) => x !== undefined)),
        ),
      );
    }
    if (b === 'rollouts' && c && !d)
      return json(
        await ctx.runQuery(internal.sniRollouts.status, { rolloutId: id<'sniRollouts'>(c) }),
      );
    // A transport's cover-site router (docs/edges.md "A list with a site per name").
    if (b === 'bindings' && c && d === 'router' && !parts[4])
      return json(
        await ctx.runQuery(internal.sniRouter.status, { bindingId: id<'sniInboundBindings'>(c) }),
      );
    // A backend's REALITY transports and their names (docs/edges.md "A transport's names").
    if (b === 'transports' && !c) {
      const backend = query.get('backend');
      if (!backend) return errorJson('validation', 'backend is required', 400);
      return json(await ctx.runQuery(internal.sniTransports.status, { backendSlug: backend }));
    }
    // Finding names (docs/edges.md "Finding names").
    if (b === 'hunt' && !c) return json(await ctx.runQuery(internal.sniHunt.overview, {}));
    if (b === 'hunt' && (c === 'networks' || c === 'families') && d && !parts[4])
      return json(
        await ctx.runQuery(internal.sniHunt.scopeView, {
          ...(c === 'networks' ? { network: d } : { family: d }),
          ...huntViewQuery(query),
        }),
      );
    return notFound();
  }
  if (a === 'config') return json(await ctx.runQuery(internal.edgeAdmin.configView, {}));
  if (a === 'networks' && !b) return json(await ctx.runQuery(internal.edgeNetworks.list, {}));
  // Country lists (docs/edges.md "Country lists").
  if (a === 'lists' && !b) {
    const country = query.get('country');
    return json(await ctx.runQuery(internal.countryLists.list, country ? { country } : {}));
  }
  // What the watched allowlists say about one edge's addresses (docs/edges.md
  // "Edge addresses against allowlists").
  if (a === 'lists' && b === 'marks' && !c) {
    const edge = query.get('edge');
    if (!edge) return errorJson('validation', 'edge is required', 400);
    return json(
      await ctx.runQuery(internal.countryListEdges.forEdge, { edgeId: id<'edges'>(edge) }),
    );
  }
  if (a === 'lists' && b && !c)
    return json(
      await ctx.runQuery(internal.countryLists.detail, { listId: id<'countryLists'>(b) }),
    );
  if (a === 'attention' && !b) return json(await ctx.runQuery(internal.edgeOperator.attention, {}));
  // FCP's own client check: whether the service is set up, and its last health answer.
  if (a === 'client-check' && !b)
    return json(await ctx.runQuery(internal.edgeClientCheck.status, {}));
  if (a === 'setup-status' && !b) {
    const relaySlug = query.get('relay') ?? undefined;
    return json(
      await ctx.runQuery(internal.edgeOperator.setupStatus, {
        ...(relaySlug ? { relaySlug } : {}),
      }),
    );
  }
  if (a === 'maintenance' && !b) return json(await maintenanceView(ctx));
  if (a === 'delivery-bindings' && !b)
    return json(await ctx.runQuery(internal.edgeOperator.deliveryBindings, {}));
  // Freedom modes only through edges: the switch, and what turning it on would close.
  if (a === 'freedom' && !b) return json(await ctx.runQuery(internal.freedomDelivery.view, {}));
  if (a === 'freedom' && b === 'preview' && !c)
    return json(await ctx.runAction(internal.freedomDelivery.preview, {}));
  if (a === 'setup-runs') {
    if (!b) return json(await ctx.runQuery(internal.edgeSetupRuns.listForAdmin, {}));
    if (!c) {
      const run = await ctx.runQuery(internal.edgeSetupRuns.getForAdmin, {
        id: id<'edgeSetupRuns'>(b),
      });
      return run ? json(run) : notFound();
    }
    return notFound();
  }
  if (a === 'providers') {
    if (b === 'usage' && !c)
      return json(await ctx.runQuery(internal.edgeOperator.providersUsage, {}));
    if (!b) {
      const [accounts, credentialFields, optionSchemas] = await Promise.all([
        ctx.runQuery(internal.edgeProviderAccounts.listForAdmin, {}),
        ctx.runQuery(internal.edgeAdmin.credentialFields, {}),
        ctx.runQuery(internal.edgeAdmin.optionSchemas, {}),
      ]);
      return json({ accounts, credentialFields, optionSchemas });
    }
    if (c === 'inventory') {
      const location = query.get('location');
      const inv = await ctx.runQuery(internal.edgeProviderAccounts.getInventory, {
        id: id<'edgeProviderAccounts'>(b),
        ...(location ? { locationId: id<'edgeLocations'>(location) } : {}),
      });
      return json(inv ?? { locationId: null, inventory: null, inventoryAt: null });
    }
    if (c === 'locations' && !d)
      return json(
        await ctx.runQuery(internal.edgeLocations.listForAccount, {
          accountId: id<'edgeProviderAccounts'>(b),
        }),
      );
    // What the account's credentials reach, as last listed (the pickers' menu).
    if (c === 'catalog' && !d)
      return json(
        await ctx.runQuery(internal.edgeProviderCatalog.view, {
          accountId: id<'edgeProviderAccounts'>(b),
        }),
      );
    if (!c) {
      const acct = await ctx.runQuery(internal.edgeProviderAccounts.getForAdmin, {
        id: id<'edgeProviderAccounts'>(b),
      });
      return acct ? json(acct) : notFound();
    }
    return notFound();
  }
  if (a === 'templates' && !b) {
    // Read-only: provisioning falls back to the compiled adapter defaults when
    // no row exists (edgeTemplates.resolveTemplateFor); seeding rows is the
    // explicit `POST templates/ensure-defaults` (write scope).
    const [templates, schemas] = await Promise.all([
      ctx.runQuery(internal.edgeTemplates.list, {}),
      ctx.runQuery(internal.edgeTemplates.describeSchemas, {}),
    ]);
    return json({ templates, schemas });
  }
  // Address suspicion (docs/edges.md "Address enumeration"): counts only, never an account.
  if (a === 'trust' && !b) return json(await ctx.runAction(internal.edgeTrust.summary, {}));
  if (a === 'relays') {
    if (!b) return json(await ctx.runQuery(internal.relays.listForAdmin, {}));
    if (b === 'lookup' && !c) {
      // The CMS's full admin view by slug (servers:read only; never the register scope).
      const slug = query.get('slug');
      if (!slug) return errorJson('validation', 'slug is required', 400);
      const r = await ctx.runQuery(internal.edgeOperator.relayLookup, { slug });
      return r ? json(r) : notFound();
    }
    if (b === 'node-candidates' && !c) {
      const serverId = query.get('backendServerId');
      if (!serverId) return errorJson('validation', 'backendServerId is required', 400);
      return json(
        await ctx.runQuery(internal.edgeAdmin.nodeCandidates, {
          backendServerId: id<'backendServers'>(serverId),
        }),
      );
    }
    if (b === 'inbound-candidates' && !c) {
      // Discovery with the origin probe applied (throttled: a backend call plus sockets).
      const serverId = query.get('backendServerId');
      const nodeUuid = query.get('nodeUuid');
      if (!serverId || !nodeUuid)
        return errorJson('validation', 'backendServerId and nodeUuid are required', 400);
      return json(
        await ctx.runAction(internal.edgeOriginProbe.inboundCandidates, {
          backendServerId: id<'backendServers'>(serverId),
          nodeUuid,
        }),
      );
    }
    if (b === 'by-slug' && c && !d) {
      // The origin's projection by slug (the setup's Host plan reads it).
      const view = await ctx.runQuery(internal.edgeAdmin.relayBySlugView, { slug: c });
      return view ? json(view) : notFound();
    }
    if (c === 'endpoints') {
      const r = await ctx.runQuery(internal.edgeAdmin.endpoints, {
        relayId: id<'relays'>(b),
      });
      return r ? json(r) : notFound();
    }
    if (c === 'listeners' && !d) {
      const r = await ctx.runQuery(internal.edgeAdmin.relayListenersView, {
        relayId: id<'relays'>(b),
      });
      return r ? json(r) : notFound();
    }
    if (c === 'rotations') {
      return json(
        await ctx.runQuery(internal.edgeRotations.listByRelay, {
          relayId: id<'relays'>(b),
        }),
      );
    }
    if (c === 'providers' && !d) {
      const r = await ctx.runQuery(internal.edgeProviderSets.view, { relayId: id<'relays'>(b) });
      return r ? json(r) : notFound();
    }
    if (c === 'timeline' && !d)
      return json(
        await ctx.runQuery(internal.edgeOperator.timeline, {
          relayId: id<'relays'>(b),
          take: Number(query.get('take') ?? 100) || 100,
        }),
      );
    // One timeline row with what it was about (the node page's Activity details).
    if (c === 'timeline' && d) {
      const r = await ctx.runQuery(internal.edgeOperator.timelineEvent, {
        relayId: id<'relays'>(b),
        auditId: d,
      });
      return r ? json(r) : notFound();
    }
    if (c === 'quarantine' && !d)
      return json(
        await ctx.runQuery(internal.edgeOperator.quarantineView, { relayId: id<'relays'>(b) }),
      );
    // Address lanes: the targets and what each transport's lanes hold.
    if (c === 'lanes' && !d) {
      const r = await ctx.runQuery(internal.edgeLanes.lanesView, { relayId: id<'relays'>(b) });
      return r ? json(r) : notFound();
    }
    // The address pick and what switching it would move (the node page's dialog).
    if (c === 'edge-pick' && !d) {
      const r = await ctx.runQuery(internal.edgeAdmin.edgePickView, { relayId: id<'relays'>(b) });
      return r ? json(r) : notFound();
    }
    // Test block evidence on this origin (edgeSimulations.ts): accepted here at all, live, recent.
    if (c === 'simulations' && !d)
      return json(
        await ctx.runQuery(internal.edgeSimulations.viewForRelay, { relayId: id<'relays'>(b) }),
      );
    return notFound();
  }
  if (a === 'edges') {
    if (!b) {
      const relayId = query.get('relayId');
      if (!relayId) return errorJson('validation', 'relayId is required', 400);
      return json(
        await ctx.runQuery(internal.edges.listByRelayForAdmin, {
          relayId: id<'relays'>(relayId),
        }),
      );
    }
    if (c === 'live')
      return json(await ctx.runQuery(internal.edgeAdmin.liveView, { edgeId: id<'edges'>(b) }));
    if (c === 'verification-binding' && !d) {
      // What the operator is about to test, exactly as `POST .../verify` must
      // echo it back (the test-link builder reuses this).
      const b2 = await ctx.runQuery(internal.edgeVerification.binding, { edgeId: id<'edges'>(b) });
      return b2 ? json(b2) : notFound();
    }
    if (!c) {
      const detail = await ctx.runQuery(internal.edgeAdmin.edgeDetail, {
        edgeId: id<'edges'>(b),
      });
      return detail ? json(detail) : notFound();
    }
    return notFound();
  }
  if (a === 'rotations') {
    if (!b) {
      const relayId = query.get('relayId');
      if (!relayId) return errorJson('validation', 'relayId is required', 400);
      return json(
        await ctx.runQuery(internal.edgeRotations.listByRelay, {
          relayId: id<'relays'>(relayId),
          take: Number(query.get('take') ?? 20) || 20,
        }),
      );
    }
    const r = await ctx.runQuery(internal.edgeRotations.getForAdmin, {
      id: id<'edgeRotations'>(b),
    });
    return r ? json(r) : notFound();
  }
  // The country view (edgeCountryView.ts): every listed country with its totals,
  // or one country in full (origins -> transports -> addresses and names), with
  // the probe sources' health (a failing or capped source is why a country goes quiet).
  // A country's default picks (edgeCountryDefaults.ts), with their locations named.
  if (a === 'countries' && b === 'defaults' && !c)
    return json(await ctx.runQuery(internal.edgeCountryDefaults.listCountryDefaults, {}));
  // Country preferences (countryPreferences.ts): every country's exits and the
  // edge locations meant for it (short), or one country's, to edit.
  if (a === 'countries' && b === 'preferences' && !c)
    return json(await ctx.runQuery(internal.countryPreferences.summary, {}));
  if (a === 'countries' && b && /^[A-Za-z]{2}$/.test(b) && c === 'preferences' && !d)
    return json(await ctx.runQuery(internal.countryPreferences.view, { country: b }));
  if (a === 'countries' && b === 'summary' && !c) {
    // The frame, then each listed country in a query of its own, at most
    // COUNTRY_SUMMARY_PARALLEL at once: one query for every country ran past a
    // query's time limit, and one per country all at once could fill the pool.
    const [head, sources] = await Promise.all([
      ctx.runQuery(internal.edgeCountryView.summaryHead, {}),
      ctx.runQuery(internal.probes.sourceHealthView, {}),
    ]);
    const rows = await mapBounded(head.countries, COUNTRY_SUMMARY_PARALLEL, (country) =>
      ctx.runQuery(internal.edgeCountryView.summaryRow, { country }),
    );
    const { byCountry, ...keys } = head.keys;
    return json({
      generatedAt: head.generatedAt,
      switches: head.switches,
      controls: head.controls,
      origins: head.origins,
      countries: rows
        .filter((r) => r !== null)
        // How many keys are set to it: two numbers, nothing about any key.
        .map((r) => ({ ...r, keys: byCountry[r.country] ?? { answered: 0, guessed: 0 } })),
      // The numbers no country owns: the opt-out, and Freedom keys with neither.
      keys,
      sources: sources.sources,
    });
  }
  if (a === 'countries' && b && /^[A-Za-z]{2}$/.test(b) && !c) {
    const [view, sources] = await Promise.all([
      ctx.runQuery(internal.edgeCountryView.country, { country: b }),
      ctx.runQuery(internal.probes.sourceHealthView, {}),
    ]);
    return json({ ...view, sources: sources.sources });
  }
  if (a === 'countries' && !b) {
    // Per-country checks of edges (edgeCountry.ts): grades, tracks, marks, sources.
    const [overview, sources] = await Promise.all([
      ctx.runQuery(internal.edgeCountry.overview, {}),
      ctx.runQuery(internal.probes.sourceHealthView, {}),
    ]);
    return json({ ...overview, sources: sources.sources });
  }
  if (a === 'probes') {
    if (!b) {
      // Run history of one target: ?target=<kind>:<ref>
      const target = parseTargetKey(query.get('target') ?? '');
      if (!target) return errorJson('validation', 'target (<kind>:<ref>) is required', 400);
      return json({
        runs: await ctx.runQuery(internal.probes.listRuns, {
          target,
          take: Number(query.get('take') ?? 20) || 20,
        }),
      });
    }
    if (b === 'matrix' && !c) return json(await ctx.runQuery(internal.probes.matrix, {}));
    // The last 24 hours by country and by address (checkHistory), for the Countries tab.
    if (b === 'history' && !c) return json(await ctx.runQuery(internal.checkHistory.byCountry, {}));
    // Whether each enabled source is bringing back evidence (a failure is never a block).
    if (b === 'sources' && !c)
      return json(await ctx.runQuery(internal.probes.sourceHealthView, {}));
    if (b === 'summary' && !c) {
      // ?window=<ms> ending now, or ?from=<ms>[&to=<ms>] (the query clamps the span).
      const windowMs = Number(query.get('window') ?? '');
      const fromMs = Number(query.get('from') ?? '');
      const toMs = Number(query.get('to') ?? '');
      return json(
        await ctx.runAction(internal.probes.summary, {
          ...(Number.isFinite(fromMs) && fromMs > 0
            ? { sinceMs: fromMs, ...(Number.isFinite(toMs) && toMs > 0 ? { untilMs: toMs } : {}) }
            : { windowMs: Number.isFinite(windowMs) && windowMs > 0 ? windowMs : 7 * 86_400_000 }),
        }),
      );
    }
    if (b === 'targets' && !c)
      return json({ targets: await ctx.runQuery(internal.probeTargets.list, {}) });
    if (b === 'audit' && !c)
      return json({
        entries: await ctx.runQuery(internal.probes.auditFeed, {
          take: Number(query.get('take') ?? 50) || 50,
        }),
      });
    return notFound();
  }
  return notFound();
};

async function maintenanceView(ctx: ActionCtx) {
  const m = await ctx.runQuery(internal.edgeMaintenance.state, {});
  return {
    frozen: m.frozen,
    reason: m.reason,
    since: m.since ? new Date(m.since).toISOString() : null,
  };
}

// --- POST ----------------------------------------------------------------------------------------

async function refreshInventory(
  ctx: ActionCtx,
  accountId: Id<'edgeProviderAccounts'>,
  locationId?: Id<'edgeLocations'>,
): Promise<Response> {
  // The action records the pull on the location itself.
  const inventory: Inventory = await ctx.runAction(internal.edgeProviderOps.inventory, {
    accountId,
    ...(locationId ? { locationId } : {}),
  });
  const view = await ctx.runQuery(internal.edgeProviderAccounts.getInventory, {
    id: accountId,
    ...(locationId ? { locationId } : {}),
  });
  return json(view ?? { locationId: null, inventory, inventoryAt: new Date().toISOString() });
}

const postHandler: Handler = async (ctx, _req, parts, admin, body) => {
  const [a, b, c, d, e] = parts;
  const act = actor(admin);
  // Country lists (docs/edges.md "Country lists").
  if (a === 'lists') return postList(ctx, parts, body, act);
  // Networks (docs/edges.md "Networks").
  if (a === 'networks' && !b)
    return json(
      await ctx.runMutation(internal.edgeNetworks.create, {
        slug: String(body.slug ?? ''),
        label: String(body.label ?? ''),
        asns: Array.isArray(body.asns) ? body.asns.map((x: unknown) => String(x)) : [],
        ...(Array.isArray(body.manualPrefixes)
          ? { manualPrefixes: body.manualPrefixes.map((x: unknown) => String(x)) }
          : {}),
        ...act,
      }),
    );
  if (a === 'networks' && b && c === 'refresh' && !d)
    return json(await ctx.runAction(internal.edgeNetworks.refresh, { slug: b }));
  if (a === 'providers' && b && c === 'locations' && d && e === 'network' && !parts[5])
    return json(
      await ctx.runMutation(internal.edgeNetworks.setLocationNetwork, {
        locationId: id<'edgeLocations'>(d),
        network: typeof body.network === 'string' && body.network ? body.network : null,
        ...act,
      }),
    );
  // Where members are told a location is (docs/edges.md "Names in apps").
  if (a === 'providers' && b && c === 'locations' && d && e === 'member-place' && !parts[5])
    return json(
      await ctx.runMutation(internal.edgeLocations.setMemberPlace, {
        id: id<'edgeLocations'>(d),
        name: typeof body.name === 'string' ? body.name : null,
        country: typeof body.country === 'string' ? body.country : null,
        ...act,
      }),
    );
  // The countries a location is meant for (docs/edges.md "Locations meant for a
  // country"), and what saving them would move first (read only).
  if (a === 'providers' && b && c === 'locations' && d && e === 'countries') {
    const codes = Array.isArray(body.codes)
      ? body.codes.filter((x): x is string => typeof x === 'string').slice(0, 64)
      : null;
    if (!codes) return errorJson('validation', 'codes must be a list of country codes', 400);
    if (parts[5] === 'estimate' && !parts[6])
      return json(
        await ctx.runQuery(internal.edgeLocations.forCountriesEstimate, {
          id: id<'edgeLocations'>(d),
          codes,
        }),
      );
    if (!parts[5])
      return json(
        await ctx.runMutation(internal.edgeLocations.setForCountries, {
          id: id<'edgeLocations'>(d),
          codes,
          ...act,
        }),
      );
  }
  // Addresses only for these countries (docs/edges.md "Addresses only for
  // some countries"): switch on or off; first what it would do (read only).
  if (a === 'providers' && b && c === 'locations' && d && e === 'only') {
    if (parts[5] === 'preview' && !parts[6])
      return json(
        await ctx.runQuery(internal.edgeAudiences.onlyPreview, { id: id<'edgeLocations'>(d) }),
      );
    if (!parts[5]) {
      if (typeof body.only !== 'boolean')
        return errorJson('validation', 'only must be true or false', 400);
      return json(
        await ctx.runMutation(internal.edgeAudiences.setOnly, {
          id: id<'edgeLocations'>(d),
          only: body.only,
          ...act,
        }),
      );
    }
  }
  if (a === 'sni') {
    // Set up FCP: a list, its SNIs and the check started now, in one call.
    if (b === 'start-list' && !c)
      return json(
        await ctx.runMutation(internal.sniFamilies.startList, {
          slug: String(body.slug ?? ''),
          label: String(body.label ?? ''),
          targetAddress: String(body.targetAddress ?? ''),
          targetPort: Number(body.targetPort ?? 443),
          names: Array.isArray(body.names) ? body.names.map(String).slice(0, 200) : [],
          ...act,
        }),
      );
    if (b === 'families' && !c)
      return json(
        await ctx.runMutation(internal.sniFamilies.create, {
          slug: String(body.slug ?? ''),
          label: String(body.label ?? ''),
          targetAddress: String(body.targetAddress ?? ''),
          targetPort: Number(body.targetPort ?? 443),
          requireH2: body.requireH2 === true,
          ...(typeof body.network === 'string' && body.network ? { network: body.network } : {}),
          ...(body.targetKind === 'sni-router' ? { targetKind: 'sni-router' as const } : {}),
          ...act,
        }),
      );
    if (b === 'families' && c && d === 'names' && !e)
      return json(
        await ctx.runMutation(internal.sniFamilies.importNames, {
          slug: c,
          lines: Array.isArray(body.lines)
            ? body.lines.map(String)
            : String(body.text ?? '').split(/\r?\n/),
          ...act,
        }),
      );
    const NAME_ACTIONS = ['retire', 'reactivate', 'burn', 'recheck'] as const;
    const action = NAME_ACTIONS.find((x) => x === e);
    if (b === 'families' && c && d === 'names' && action)
      return json(
        await ctx.runMutation(internal.sniFamilies.setNames, {
          slug: c,
          names: snis(body),
          action,
          ...act,
        }),
      );
    // An operator's "use anyway" on names that resolve off the family's network.
    if (b === 'families' && c && d === 'names' && e === 'use-anyway' && !parts[5]) {
      if (typeof body.on !== 'boolean')
        return errorJson('validation', 'on must be true or false', 400);
      return json(
        await ctx.runMutation(internal.sniFamilies.setUseAnyway, {
          slug: c,
          names: snis(body),
          on: body.on,
          ...(typeof body.reason === 'string' && body.reason.trim() ? { reason: body.reason } : {}),
          ...act,
        }),
      );
    }
    // Move names to another list: requalified there, drained here.
    if (b === 'families' && c && d === 'names' && e === 'move' && !parts[5]) {
      if (typeof body.to !== 'string' || !body.to)
        return errorJson('validation', 'to is the slug of the list to move to', 400);
      return json(
        await ctx.runMutation(internal.sniFamilies.moveNames, {
          slug: c,
          names: snis(body),
          to: body.to,
          ...act,
        }),
      );
    }
    // "Find a list for it": the name against every list's cover site; nothing written.
    if (b === 'names' && c === 'find-list' && !d) {
      const name = snis(body)[0];
      if (!name) return errorJson('validation', 'sni is required', 400);
      return json(await ctx.runAction(internal.sniQualifyOps.findList, { name }));
    }
    // An operator's judgement of names in one curated country.
    if (b === 'families' && c && d === 'names' && e === 'country')
      return json(
        await ctx.runMutation(internal.sniFamilies.setCountry, {
          slug: c,
          names: snis(body),
          country: String(body.country ?? ''),
          state:
            body.state === 'proven' || body.state === 'blocked' ? body.state : ('unknown' as const),
          ...act,
        }),
      );
    // Checks from inside a country: "check now", and applying what they suggest.
    if (b === 'families' && c && d === 'vantage' && !e)
      return json(
        await ctx.runMutation(internal.sniVantage.requestNow, {
          slug: c,
          names: snis(body),
          country: String(body.country ?? ''),
          ...act,
        }),
      );
    if (b === 'families' && c && d === 'vantage' && e === 'apply')
      return json(
        await ctx.runMutation(internal.sniVantage.applySuggestions, {
          slug: c,
          names: snis(body),
          country: String(body.country ?? ''),
          ...act,
        }),
      );
    if (b === 'families' && c && d === 'bind' && !e) {
      // Contract words in, stored words on: an old `inboundTag` is refused by name.
      const old = findLegacyField(body, LEGACY.sniBind);
      if (old) return errorJson('validation', `${old} is no longer accepted`, 400);
      const parsed = SniBindRequest.safeParse(body);
      if (!parsed.success) return errorJson('validation', 'The bind body is not usable', 400);
      return json(
        await ctx.runMutation(internal.sniFamilies.bind, {
          slug: c,
          backendSlug: parsed.data.backendSlug,
          inboundTag: parsed.data.transportTag,
          ...(parsed.data.transportUuid ? { inboundUuid: parsed.data.transportUuid } : {}),
          ...(parsed.data.takeNames ? { importNames: true } : {}),
          ...act,
        }),
      );
    }
    // Manage a transport's names with FCP: a family with its own target, bound,
    // its names taken in (`dryRun`: only the network it would suggest).
    if (b === 'transports' && c === 'manage' && !d) {
      const parsed = SniManageRequest.safeParse(body);
      if (!parsed.success) return errorJson('validation', 'The manage body is not usable', 400);
      const m = parsed.data;
      return json(
        await ctx.runAction(internal.sniTransportOps.manage, {
          backendSlug: m.backendSlug,
          transportUuid: m.transportUuid,
          ...(m.dryRun ? { dryRun: true } : {}),
          ...(m.family ? { family: m.family } : {}),
          ...(m.network !== undefined ? { network: m.network } : {}),
          ...(m.label !== undefined ? { label: m.label } : {}),
          ...(m.requireH2 !== undefined ? { requireH2: m.requireH2 } : {}),
          ...(m.nodeUuid ? { nodeUuid: m.nodeUuid } : {}),
          ...act,
        }),
      );
    }
    if (b === 'hunt') {
      const r = await postHunt(ctx, parts, body, act);
      if (r) return r;
    }
    if (b === 'qualify' && !c) return json(await ctx.runAction(internal.sniQualifyOps.run, {}));
    if (b === 'bindings' && c && d === 'plan' && !e)
      return json(
        await ctx.runQuery(internal.sniRollouts.plan, { bindingId: id<'sniInboundBindings'>(c) }),
      );
    if (b === 'bindings' && c && d === 'rollout' && !e)
      return json(
        await ctx.runAction(internal.sniRollouts.start, {
          bindingId: id<'sniInboundBindings'>(c),
          ...act,
        }),
      );
    // A cover-site router: on (its own op, then proven node by node), off, and
    // fresh receipts without a write.
    if (b === 'bindings' && c && d === 'router' && !e)
      return json(
        await ctx.runAction(internal.sniRouter.convert, {
          bindingId: id<'sniInboundBindings'>(c),
          acknowledgeUnverified: body.acknowledgeUnverified === true,
          ...act,
        }),
      );
    if (b === 'bindings' && c && d === 'router-off' && !e)
      return json(
        await ctx.runAction(internal.sniRouter.revert, {
          bindingId: id<'sniInboundBindings'>(c),
          ...act,
        }),
      );
    if (b === 'bindings' && c && d === 'reprove' && !e)
      return json(
        await ctx.runMutation(internal.sniRouter.reprove, {
          bindingId: id<'sniInboundBindings'>(c),
          ...act,
        }),
      );
    if (b === 'rollouts' && c && d === 'test-link' && !e)
      return json(
        await ctx.runAction(internal.sniRollouts.issueReceipt, {
          rolloutId: id<'sniRollouts'>(c),
          edgeId: id<'edges'>(String(body.edgeId ?? '')),
          sni: typeof body.sni === 'string' ? body.sni : undefined,
          ...act,
        }),
      );
    // "Test again": more tries for FCP's own test of a send on one node (`{relaySlug}`).
    if (b === 'rollouts' && c && d === 'test-again' && !e)
      return json(
        await ctx.runMutation(internal.sniAutoConfirm.testAgain, {
          rolloutId: id<'sniRollouts'>(c),
          relaySlug: String(body.relaySlug ?? ''),
          ...act,
        }),
      );
    if (b === 'receipts' && c && d === 'confirm' && !e)
      return json(
        await ctx.runMutation(internal.sniRollouts.confirmReceipt, {
          receiptId: id<'sniAcceptanceReceipts'>(c),
          ...act,
        }),
      );
    return notFound();
  }
  if (a === 'setup-status' && !b) {
    // A draft: the wizard's intended origin + listeners before the origin exists (read-only).
    return json(
      await ctx.runQuery(internal.edgeOperator.setupStatus, {
        draft: (body.draft ?? body) as never,
      }),
    );
  }
  if (a === 'client-check' && b === 'refresh' && !c) {
    await ctx.runAction(internal.edgeClientCheck.refreshHealth, {});
    return json(await ctx.runQuery(internal.edgeClientCheck.status, {}));
  }
  if (a === 'maintenance' && (b === 'freeze' || b === 'thaw') && !c) {
    if (b === 'freeze')
      await ctx.runMutation(internal.edgeMaintenance.freeze, {
        reason: typeof body.reason === 'string' ? body.reason : undefined,
        ...act,
      });
    else await ctx.runMutation(internal.edgeMaintenance.thaw, { ...act });
    return json(await maintenanceView(ctx));
  }
  if (a === 'delivery-bindings' && b && c === 'release' && !d)
    return json(
      await ctx.runMutation(internal.relays.releaseDeliveryBinding, {
        id: id<'edgeDeliveryBindings'>(b),
        ...act,
      }),
    );
  // Freedom modes only through edges (settings scope): `{on: boolean, confirm?: boolean}`.
  if (a === 'freedom' && !b) {
    if (typeof body.on !== 'boolean') return errorJson('validation', 'on must be a boolean', 400);
    return json(
      await ctx.runMutation(internal.freedomDelivery.setEdgesOnly, {
        on: body.on,
        confirm: body.confirm === true,
        ...act,
      }),
    );
  }
  // The one automation switch (settings scope): `{on: boolean}`.
  if (a === 'automation' && !b) {
    if (typeof body.on !== 'boolean') return errorJson('validation', 'on must be a boolean', 400);
    return json(await ctx.runMutation(internal.edgeAdmin.setAutomation, { on: body.on, ...act }));
  }
  // Guided setup runs: plan (read-only over the backend), create, and the three
  // operator verbs on a run (cancel / retry / continue).
  if (a === 'setup-runs') {
    // The transports the operator chose on a node with more than one run takes.
    const listenerKeys = Array.isArray(body.listenerKeys)
      ? { listenerKeys: body.listenerKeys.filter((x): x is string => typeof x === 'string') }
      : {};
    // The provider set: the locations to protect the node from, in set order;
    // a pick may be `{locationId, options}` (or the options a `pickOptions` map).
    const picks = Array.isArray(body.picks)
      ? body.picks
          .map((x) =>
            typeof x === 'string'
              ? x
              : x &&
                  typeof x === 'object' &&
                  typeof (x as { locationId?: unknown }).locationId === 'string'
                ? (x as { locationId: string }).locationId
                : '',
          )
          .filter((x) => x.length > 0)
      : null;
    const setOptions = pickOptionsOf(body);
    // The public address of a node FCP does not manage (the plan checks it).
    const givenOrigin =
      typeof body.originAddress === 'string' && body.originAddress.trim()
        ? { originAddress: body.originAddress.trim().slice(0, 253) }
        : {};
    if (b === 'plan' && !c) {
      return json(
        await ctx.runAction(internal.edgeSetupPlan.plan, {
          backendServerId: id<'backendServers'>(String(body.backendServerId ?? '')),
          nodeUuid: String(body.nodeUuid ?? ''),
          ...listenerKeys,
          ...(picks && picks.length > 0 ? { picks } : {}),
          ...setOptions,
          ...givenOrigin,
        }),
      );
    }
    if (!b) {
      const uuids = Array.isArray(body.approvedHideUuids)
        ? body.approvedHideUuids.filter((x): x is string => typeof x === 'string')
        : [];
      return json(
        await ctx.runAction(internal.edgeSetupPlan.create, {
          backendServerId: id<'backendServers'>(String(body.backendServerId ?? '')),
          nodeUuid: String(body.nodeUuid ?? ''),
          ...listenerKeys,
          ...(picks && picks.length > 0 ? { picks: picks.map((p) => id<'edgeLocations'>(p)) } : {}),
          ...setOptions,
          ...(typeof body.accountId === 'string' && body.accountId
            ? { accountId: id<'edgeProviderAccounts'>(body.accountId) }
            : {}),
          ...(typeof body.locationId === 'string' && body.locationId
            ? { locationId: id<'edgeLocations'>(body.locationId) }
            : {}),
          planHash: String(body.planHash ?? ''),
          approvedHideUuids: uuids,
          ...(body.keepDirect === true ? { keepDirect: true } : {}),
          ...givenOrigin,
          ...act,
        }),
      );
    }
    const runId = id<'edgeSetupRuns'>(b);
    if (c === 'cancel' && !d)
      return json(await ctx.runAction(internal.edgeSetupRuns.cancel, { runId, ...act }));
    if (c === 'retry' && !d) {
      return json(
        await ctx.runMutation(internal.edgeSetupRuns.retry, {
          runId,
          ...(body.tryAnotherAddress === true ? { tryAnotherAddress: true } : {}),
          ...(body.checkAgain === true ? { checkAgain: true } : {}),
          ...(body.acceptPartial === true ? { acceptPartial: true } : {}),
          ...(typeof body.edgeId === 'string' && body.edgeId
            ? { edgeId: id<'edges'>(body.edgeId) }
            : {}),
          ...(typeof body.accountId === 'string' && body.accountId
            ? { accountId: id<'edgeProviderAccounts'>(body.accountId) }
            : {}),
          ...(typeof body.locationId === 'string' && body.locationId
            ? { locationId: id<'edgeLocations'>(body.locationId) }
            : {}),
          ...(body.replacePick && typeof body.replacePick === 'object'
            ? {
                replacePick: {
                  from: id<'edgeLocations'>(
                    String((body.replacePick as Record<string, unknown>).from ?? ''),
                  ),
                  to: id<'edgeLocations'>(
                    String((body.replacePick as Record<string, unknown>).to ?? ''),
                  ),
                },
              }
            : {}),
          ...act,
        }),
      );
    }
    if (c === 'continue' && !d) {
      const confirmations = Array.isArray(body.confirmations)
        ? body.confirmations.map((x) => {
            const o = (x ?? {}) as Record<string, unknown>;
            return {
              edgeId: id<'edges'>(String(o.edgeId ?? '')),
              endpoint: String(o.endpoint ?? ''),
              listenerRevision: Number(o.listenerRevision ?? -1),
              configHash: String(o.configHash ?? ''),
            };
          })
        : undefined;
      const uuids = Array.isArray(body.approvedHideUuids)
        ? body.approvedHideUuids.filter((x): x is string => typeof x === 'string')
        : undefined;
      return json(
        await ctx.runMutation(internal.edgeSetupRuns.resume, {
          runId,
          ...(confirmations ? { confirmations } : {}),
          ...(uuids ? { approvedHideUuids: uuids } : {}),
          ...(body.keepDirect === true ? { keepDirect: true } : {}),
          ...act,
        }),
      );
    }
    return notFound();
  }
  if (a === 'providers') {
    if (!b) {
      const created = (await ctx.runMutation(internal.edgeProviderAccounts.create, {
        ...body,
        ...act,
      } as never)) as { id: Id<'edgeProviderAccounts'> };
      // A new account is inventoried right away so its existing load balancers
      // show up in the origin import picker without a manual pull (fail-soft:
      // a scheduled action; bad credentials just leave the snapshot empty).
      await ctx.scheduler.runAfter(0, internal.edgeProviderOps.inventory, {
        accountId: created.id,
      });
      return json(created);
    }
    if (b === 'discover') {
      return json(
        await ctx.runAction(internal.edgeProviderOps.discoverOptions, {
          provider: String(body.provider ?? ''),
          credentials: body.credentials ?? {},
          settings: body.settings ?? {},
          accountId:
            typeof body.accountId === 'string' && body.accountId
              ? id<'edgeProviderAccounts'>(body.accountId)
              : undefined,
        }),
      );
    }
    if (b === 'test-credentials') {
      const accountId = id<'edgeProviderAccounts'>(String(body.accountId ?? ''));
      // The action records the outcome itself (code, provider answer, observed facts).
      const res = await ctx.runAction(internal.edgeProviderOps.testCredentials, { accountId });
      let regions: Array<{ id: string; label: string }> = [];
      if (res.ok) {
        try {
          regions = await ctx.runAction(internal.edgeProviderOps.listRegions, { accountId });
        } catch {
          regions = [];
        }
      }
      return json({ ok: res.ok, code: res.code ?? null, detail: res.detail ?? null, regions });
    }
    if (c === 'inventory' && d === 'refresh')
      return refreshInventory(
        ctx,
        id<'edgeProviderAccounts'>(b),
        typeof body.locationId === 'string' && body.locationId
          ? id<'edgeLocations'>(body.locationId)
          : undefined,
      );
    if (c === 'qualify') {
      // The effective template hash is computed server-side; a client-sent one is ignored.
      return json(
        await ctx.runMutation(internal.edgeProviderAccounts.setQualified, {
          id: id<'edgeProviderAccounts'>(b),
          qualified: body.qualified !== false,
          ...(typeof body.locationId === 'string' && body.locationId
            ? { locationId: id<'edgeLocations'>(body.locationId) }
            : {}),
          ...act,
        }),
      );
    }
    if (c === 'locations') {
      const accountId = id<'edgeProviderAccounts'>(b);
      // The location form's lists: regions this key can use, then networks,
      // subnets and flavors once a region is chosen (`defaults`: a region's
      // pick, completed the way creating it with `fill` would).
      if (d === 'options' && !parts[4])
        return json(
          await ctx.runAction(internal.edgeProviderOps.locationOptions, {
            accountId,
            placement: body.placement ?? {},
            ...(body.defaults === true ? { defaults: true } : {}),
          }),
        );
      if (!d)
        return json(
          await ctx.runAction(internal.edgeProviderOps.createLocation, {
            accountId,
            placement: body.placement ?? {},
            ...(body.fill === true ? { fill: true } : {}),
            ...(body.regionalParams !== undefined ? { regionalParams: body.regionalParams } : {}),
            ...(typeof body.maxLiveEdges === 'number' ? { maxLiveEdges: body.maxLiveEdges } : {}),
            ...(typeof body.costNote === 'string' ? { costNote: body.costNote } : {}),
            ...act,
          }),
        );
      if (d && parts[4] === 'qualify' && !parts[5])
        return json(
          await ctx.runMutation(internal.edgeLocations.setQualified, {
            id: id<'edgeLocations'>(d),
            qualified: body.qualified !== false,
            ...act,
          }),
        );
      // Read this place's plans and prices again (docs/edges.md § "Plans and prices").
      if (d && parts[4] === 'plans' && parts[5] === 'refresh' && !parts[6])
        return json(
          await ctx.runAction(internal.edgeProviderOps.refreshPlans, {
            accountId,
            locationId: id<'edgeLocations'>(d),
            force: true,
          }),
        );
      // Ask the provider about this place again (a zone's encryption mode).
      if (d && parts[4] === 'check' && !parts[5])
        return json(
          await ctx.runAction(internal.edgeProviderOps.checkLocation, {
            accountId,
            locationId: id<'edgeLocations'>(d),
          }),
        );
      // A zone's wildcard no live edge fronts through: deleted at the provider
      // with the ACME record FCP wrote for it (refused while one is in use).
      if (d && parts[4] === 'shared-certificate' && parts[5] === 'remove' && !parts[6])
        return json(
          await ctx.runAction(internal.edgeProviderOps.removeSharedCertificate, {
            accountId,
            locationId: id<'edgeLocations'>(d),
            ...act,
          }),
        );
      return notFound();
    }
    if (c === 'catalog' && d === 'refresh' && !parts[4])
      return json(
        await ctx.runAction(internal.edgeProviderOps.refreshCatalog, {
          accountId: id<'edgeProviderAccounts'>(b),
        }),
      );
    // What the operator says the account costs (`cost: null` = the default), and its cap.
    if (c === 'cost' && !d)
      return json(
        await ctx.runMutation(internal.edgePlans.setAccountCost, {
          id: id<'edgeProviderAccounts'>(b),
          cost: (body.cost ?? null) as never,
          ...act,
        }),
      );
    if (c === 'rotate-credentials' && !d) {
      // New secret (+ its non-secret identifiers) → tested against the provider,
      // applied only on a pass, qualification kept. The body is sealed in transit
      // (POST under the prefix); nothing of it is logged.
      return json(
        await ctx.runAction(internal.edgeProviderOps.rotateCredentials, {
          accountId: id<'edgeProviderAccounts'>(b),
          credentials: body.credentials ?? {},
          identifiers: body.identifiers ?? undefined,
          ...act,
        }),
      );
    }
    return notFound();
  }
  if (a === 'templates') {
    if (!b)
      return json(
        await ctx.runMutation(internal.edgeTemplates.create, { ...body, ...act } as never),
      );
    if (b === 'validate')
      return json(await ctx.runQuery(internal.edgeTemplates.validate, body as never));
    if (b === 'ensure-defaults' && !c)
      return json(await ctx.runMutation(internal.edgeTemplates.ensureDefaults, {}));
    return notFound();
  }
  if (a === 'listeners') {
    // Fleet-wide retirement of a burned name: ONE transaction over every listener.
    if (b === 'retire-name' && !c)
      return json(
        await ctx.runMutation(internal.relayListeners.retireNameEverywhere, {
          name: String(body.name ?? ''),
          ...act,
        }),
      );
    const lid = id<'relayListeners'>(b);
    if (c === 'retire-name')
      return json(
        await ctx.runMutation(internal.relayListeners.retireName, {
          id: lid,
          names: snis(body),
          ...act,
        }),
      );
    if (c === 'reactivate-name')
      return json(
        await ctx.runMutation(internal.relayListeners.reactivateName, {
          id: lid,
          names: snis(body),
          ...act,
        }),
      );
    if (c === 'sni-pick') {
      // The field is REQUIRED: `null` means "back to the legacy PRF", which
      // reshuffles nearly every member's name, so an empty body or a missing
      // field must never be read as that.
      if (!('version' in body))
        return errorJson('validation', "version is required: 'hrw1' or null", 400);
      const version = body.version;
      if (version !== null && version !== 'hrw1')
        return errorJson('validation', "version must be 'hrw1' or null", 400);
      return json(
        await ctx.runMutation(internal.relayListeners.setSniPick, { id: lid, version, ...act }),
      );
    }
    if (c === 'enable' || c === 'disable')
      return json(
        await ctx.runMutation(internal.relayListeners.setEnabled, {
          id: lid,
          enabled: c === 'enable',
          ...act,
        }),
      );
    return notFound();
  }
  if (a === 'relays') {
    if (!b) {
      // `deferBinding` / `setupOwned` are internal (a guided setup run); a request body never sets them.
      const { deferBinding: _defer, setupOwned: _owned, ...rest } = body;
      return json(await ctx.runMutation(internal.relays.create, { ...rest, ...act } as never));
    }
    if (b === 'node-candidates' && c === 'refresh') {
      const serverId = id<'backendServers'>(String(body.backendServerId ?? ''));
      const r = await ctx.runAction(internal.backendNodes.refreshNodeInventory, {
        backendServerId: serverId,
      });
      return json({
        ...r,
        ...(await ctx.runQuery(internal.edgeAdmin.nodeCandidates, { backendServerId: serverId })),
      });
    }
    const relayId = id<'relays'>(b);
    if (c === 'listeners' && d && e === 'adopt-host')
      return json(
        await ctx.runAction(internal.hostOps.adoptListenerHost, {
          relayId,
          listenerKey: d,
          hostUuid: String(body.hostUuid ?? ''),
          ...act,
        }),
      );
    if (c === 'quarantine' && d === 'inspect')
      return json(await ctx.runAction(internal.edgeOperator.quarantineInspect, { relayId }));
    if (c === 'preflight' && !d) {
      const kind = String(body.kind ?? '');
      if (!['provision', 'publish', 'replace', 'test-provision'].includes(kind))
        return errorJson(
          'validation',
          'kind must be provision, publish, replace or test-provision',
          400,
        );
      return json(
        await ctx.runQuery(internal.edgeOperator.preflight, {
          relayId,
          kind: kind as 'provision' | 'publish' | 'replace' | 'test-provision',
          edgeId:
            typeof body.edgeId === 'string' && body.edgeId ? id<'edges'>(body.edgeId) : undefined,
          listenerKey: typeof body.listenerKey === 'string' ? body.listenerKey : undefined,
          accountId:
            typeof body.accountId === 'string' && body.accountId
              ? id<'edgeProviderAccounts'>(body.accountId)
              : undefined,
          locationId:
            typeof body.locationId === 'string' && body.locationId
              ? id<'edgeLocations'>(body.locationId)
              : undefined,
          spareEdgeId:
            typeof body.spareEdgeId === 'string' && body.spareEdgeId
              ? id<'edges'>(body.spareEdgeId)
              : undefined,
          templateId:
            typeof body.templateId === 'string' && body.templateId
              ? id<'edgeTemplates'>(body.templateId)
              : undefined,
          ...(body.publish === false ? { publish: false } : {}),
          trigger: triggerOf(body.trigger),
        }),
      );
    }
    if (c === 'test-provision' && !d) {
      // The explicit bootstrap provision: a named, tested account (unqualified
      // allowed) on a named listener; never published.
      const listenerKey = String(body.listenerKey ?? '');
      const listeners = await ctx.runQuery(internal.relayListeners.listByRelay, { relayId });
      const l = listeners.find((x) => x.listenerKey === listenerKey && !x.retired);
      if (!l) return errorJson('edge.listener_not_found', 'Unknown listener', 404);
      const named =
        typeof body.locationId === 'string' && body.locationId
          ? id<'edgeLocations'>(body.locationId)
          : undefined;
      if ((typeof body.accountId !== 'string' || !body.accountId) && !named)
        return errorJson('validation', 'accountId is required', 400);
      return json(
        await ctx.runMutation(internal.edgeRotations.start, {
          relayId,
          kind: 'provision',
          trigger: 'manual',
          publishOnDone: false,
          listenerId: id<'relayListeners'>(l.id),
          ...(typeof body.accountId === 'string' && body.accountId
            ? { requestedAccountId: id<'edgeProviderAccounts'>(body.accountId) }
            : {}),
          ...(named ? { requestedLocationId: named } : {}),
          requestedTemplateId:
            typeof body.templateId === 'string' && body.templateId
              ? id<'edgeTemplates'>(body.templateId)
              : undefined,
          allowUnqualified: true,
          ...act,
        }),
      );
    }
    // Address lanes on (per transport `{open, trusted}`) or off (`null`). The
    // field is REQUIRED: off makes every trusted address open for good, so an
    // empty body must never be read as that.
    if (c === 'lanes' && !d) {
      if (!('lanes' in body))
        return errorJson('validation', 'lanes is required: {open, trusted} or null', 400);
      const lanes = body.lanes as unknown;
      const n = (x: unknown) => (typeof x === 'number' ? x : NaN);
      const parsed =
        lanes === null
          ? null
          : lanes && typeof lanes === 'object'
            ? {
                open: n((lanes as Record<string, unknown>).open),
                trusted: n((lanes as Record<string, unknown>).trusted),
              }
            : undefined;
      if (parsed === undefined)
        return errorJson('validation', 'lanes must be {open, trusted} or null', 400);
      return json(
        await ctx.runMutation(internal.edgeLanes.setLanes, { relayId, lanes: parsed, ...act }),
      );
    }
    // How members' addresses are picked from the pool. The field is REQUIRED:
    // `null` means "back to the legacy walk", which moves members, so an empty
    // body or a missing field must never be read as that.
    if (c === 'edge-pick' && !d) {
      if (!('version' in body))
        return errorJson('validation', "version is required: 'hrw1' or null", 400);
      const version = body.version;
      if (version !== null && version !== 'hrw1')
        return errorJson('validation', "version must be 'hrw1' or null", 400);
      return json(
        await ctx.runMutation(internal.edgeAdmin.setEdgePick, { relayId, version, ...act }),
      );
    }
    // Automatic replacement held for a transport (a replacement blocked again
    // soon after going into use): the operator resumes it, one transport or all.
    // Addresses per location (edgePickWants.ts): one pick's count (null clears
    // it), and first what saving it adds and costs (read only).
    if (c === 'providers' && d && parts[4] === 'want' && (!parts[5] || parts[5] === 'preview')) {
      const want =
        body.want === null ? null : typeof body.want === 'number' ? body.want : undefined;
      if (want === undefined) return errorJson('validation', 'want must be a number or null', 400);
      const args = { relayId, locationId: id<'edgeLocations'>(d), want };
      if (parts[5] === 'preview' && !parts[6])
        return json(await ctx.runQuery(internal.edgePickWants.wantPreview, args));
      if (!parts[5])
        return json(await ctx.runMutation(internal.edgePickWants.setPickWant, { ...args, ...act }));
    }
    // Countries with their own addresses (edgeAudiences.ts): one pick's entry
    // for some countries (`want` null = a place for theirs with no count of
    // its own; `remove: true` drops it), and whether the pick serves its
    // countries only.
    if (c === 'providers' && d && parts[4] === 'audiences' && !parts[5]) {
      if (!Array.isArray(body.codes) || body.codes.some((x: unknown) => typeof x !== 'string'))
        return errorJson('validation', 'codes must be a list of country codes', 400);
      const want =
        body.want === null || body.want === undefined
          ? null
          : typeof body.want === 'number'
            ? body.want
            : undefined;
      if (want === undefined) return errorJson('validation', 'want must be a number or null', 400);
      return json(
        await ctx.runMutation(internal.edgeAudiences.setPickAudience, {
          relayId,
          locationId: id<'edgeLocations'>(d),
          codes: body.codes as string[],
          want,
          ...(body.remove === true ? { remove: true } : {}),
          ...act,
        }),
      );
    }
    if (c === 'providers' && d && parts[4] === 'audience-only' && !parts[5]) {
      if (typeof body.only !== 'boolean')
        return errorJson('validation', 'only must be true or false', 400);
      return json(
        await ctx.runMutation(internal.edgeAudiences.setPickAudienceOnly, {
          relayId,
          locationId: id<'edgeLocations'>(d),
          only: body.only,
          ...act,
        }),
      );
    }
    // A country on its own addresses (edgeOwnPools.ts): cut it over on this node
    // (`own: true`, refused until it may be) or stop (`own: false`); first what it
    // changes for its members (read only); this node's own daily budget.
    if (c === 'own-pools' && d && parts[4] === 'preview' && !parts[5])
      return json(await ctx.runQuery(internal.edgeOwnPools.cutoverPreview, { relayId, code: d }));
    if (c === 'own-pools' && d && !parts[4]) {
      if (typeof body.own !== 'boolean')
        return errorJson('validation', 'own must be true or false', 400);
      return json(
        await ctx.runMutation(internal.edgeOwnPools.setOwnPool, {
          relayId,
          code: d,
          own: body.own,
          ...act,
        }),
      );
    }
    // A country's default picks: this node takes none for that country (or again).
    if (c === 'country-defaults' && d && !parts[4]) {
      if (typeof body.optOut !== 'boolean')
        return errorJson('validation', 'optOut must be true or false', 400);
      return json(
        await ctx.runMutation(internal.edgeCountryDefaults.setOptOut, {
          relayId,
          code: d,
          optOut: body.optOut,
          ...act,
        }),
      );
    }
    if (c === 'own-budget' && !d) {
      const perDay =
        body.perDay === null ? null : typeof body.perDay === 'number' ? body.perDay : undefined;
      if (perDay === undefined)
        return errorJson('validation', 'perDay must be a number or null', 400);
      return json(
        await ctx.runMutation(internal.edgeOwnPools.setOwnBudget, { relayId, perDay, ...act }),
      );
    }
    if (c === 'auto-replace' && d === 'resume' && !parts[4])
      return json(
        await ctx.runMutation(internal.edgeRotations.resumeAutoReplace, {
          relayId,
          ...(typeof body.listenerId === 'string' && body.listenerId
            ? { listenerId: id<'relayListeners'>(body.listenerId) }
            : {}),
          // Only fresh-name pauses: a re-block hold of the same transport stays.
          ...(body.scope === 'fresh' ? { scope: 'fresh' as const } : {}),
          ...act,
        }),
      );
    // "Skip restoring direct": a node delete whose restore is held at the
    // direct check goes on to finish without it (only there; edgeRestore.skipDirect).
    if (c === 'restore' && d === 'skip-direct' && !parts[4])
      return json(await ctx.runMutation(internal.edgeRestore.skipDirect, { relayId, ...act }));
    switch (c) {
      case 'rebalance':
        // Coverage at the cap: unpublish ONE duplicate back to standby so
        // upkeep can publish the uncovered listener. Never automatic.
        return json(await ctx.runMutation(internal.relays.rebalance, { relayId, ...act }));
      case 'require-edges':
        // The only path besides a setup run's go-live to the deferred binding:
        // the SAME activation policy (untested L4 endpoints come back as
        // pending instead of binding; then rehearsal + go-live).
        return json(
          await ctx.runMutation(internal.edgeSetupRuns.requireEdges, {
            relayId,
            ...(typeof body.accountId === 'string' && body.accountId
              ? { accountId: id<'edgeProviderAccounts'>(body.accountId) }
              : {}),
            ...(typeof body.locationId === 'string' && body.locationId
              ? { locationId: id<'edgeLocations'>(body.locationId) }
              : {}),
            ...act,
          }),
        );
      case 'providers': {
        // The node's provider set: add or remove locations (a live enrolled
        // node gets its new addresses through an `add` run).
        const ids = (x: unknown) =>
          Array.isArray(x)
            ? x
                .filter((y): y is string => typeof y === 'string' && y.length > 0)
                .map((y) => id<'edgeLocations'>(y))
            : undefined;
        return json(
          await ctx.runMutation(internal.edgeProviderSets.change, {
            relayId,
            ...(ids(body.add) ? { add: ids(body.add) } : {}),
            ...(ids(body.remove) ? { remove: ids(body.remove) } : {}),
            ...act,
          }),
        );
      }
      case 'reprotect':
        // "Protect again" on a live, bound enrolled node: a re-protect run
        // (fresh candidates, Try it, the approval when one is needed). Members
        // keep the committed delivery; a cancel drops only its candidates.
        return json(
          await ctx.runMutation(internal.edgeSetupRuns.reprotect, {
            relayId,
            ...(body.mode === 'add' || body.mode === 'replace_all' ? { mode: body.mode } : {}),
            ...(Array.isArray(body.addPicks)
              ? {
                  addPicks: body.addPicks
                    .filter((x): x is string => typeof x === 'string' && x.length > 0)
                    .map((x) => id<'edgeLocations'>(x)),
                }
              : {}),
            ...pickOptionsOf(body),
            ...act,
          }),
        );
      case 'serve-direct':
        // "Serve this node directly again": the restore workflow with purpose
        // `release_requirement` (binding released BEFORE any direct Host is
        // restored; edges and listeners kept).
        return json(await ctx.runMutation(internal.edgeRestore.serveDirect, { relayId, ...act }));
      case 'qualification-credential':
        // Mint (or re-mint) the backend account the L7 front qualification
        // authenticates with; the credential never leaves the server.
        return json(await ctx.runAction(internal.relayQualification.mint, { relayId, ...act }));
      case 'adopt': {
        // Importing a HOSTNAME front from a provider account: ask the adapter
        // what the resource really is FIRST (its real child ids and versions,
        // every hostname it serves, what it dials, whether it is shared). The
        // mutation then has an ownership proof and everything discovery,
        // qualification and a partial destroy will need; without it the import
        // would be an unqualifiable row.
        const accountId =
          typeof body.accountId === 'string' && body.accountId
            ? id<'edgeProviderAccounts'>(body.accountId)
            : null;
        const resourceId = typeof body.resourceId === 'string' ? body.resourceId.trim() : '';
        const hostname = typeof body.hostname === 'string' ? body.hostname.trim() : '';
        let inspected: {
          resources: Array<{ kind: string; resourceId: string; meta?: string }>;
          inspection: { hostnames: string[]; shared: boolean; content?: string };
        } | null = null;
        const locationId =
          typeof body.locationId === 'string' && body.locationId
            ? id<'edgeLocations'>(body.locationId)
            : undefined;
        if (accountId && resourceId && hostname) {
          const insp = await ctx.runAction(internal.edgeProviderOps.inspectForAdoption, {
            accountId,
            ...(locationId ? { locationId } : {}),
            resourceId,
            hostname,
          });
          inspected = {
            resources: insp.resources.map((r) => ({
              kind: r.kind,
              resourceId: r.resourceId,
              // The ledger stores `meta` as JSON, exactly as every step outcome does.
              ...(r.meta ? { meta: JSON.stringify(r.meta) } : {}),
            })),
            inspection: {
              hostnames: insp.hostnames,
              shared: insp.shared,
              ...(insp.content ? { content: insp.content } : {}),
            },
          };
        }
        // `resourceId` addresses the PROVIDER call above, not the mutation.
        const { resourceId: _picked, ...rest } = body;
        return json(
          await ctx.runMutation(internal.relays.adoptEdge, {
            ...rest,
            ...(inspected ?? {}),
            relayId,
            ...act,
          } as never),
        );
      }
      case 'listeners':
        // An admin-owned listener.
        return json(
          await ctx.runMutation(internal.relayListeners.upsert, {
            relayId,
            spec: body as never,
            ...act,
          }),
        );
      case 'provision': {
        // An explicit location: an untrusted one only for a spare that waits
        // unpublished (its first tested address trusts it).
        const locationId =
          typeof body.locationId === 'string' ? id<'edgeLocations'>(body.locationId) : undefined;
        return json(
          await ctx.runMutation(internal.edgeRotations.start, {
            relayId,
            kind: 'provision',
            trigger: 'manual',
            publishOnDone: body.publish !== false,
            listenerId:
              typeof body.listenerId === 'string'
                ? id<'relayListeners'>(body.listenerId)
                : undefined,
            ...(locationId ? { requestedLocationId: locationId } : {}),
            ...(namedSpareWaivesTrust({ locationId, publish: body.publish })
              ? { allowUnqualified: true }
              : {}),
            ...optionsOf(body),
            ...act,
          }),
        );
      }
      case 'rotate':
      case 'burn':
        return json(
          await ctx.runMutation(internal.edgeRotations.start, {
            relayId,
            kind: 'replace',
            trigger: 'manual',
            burn: c === 'burn',
            force: body.force === true,
            // Waives ONLY the affected-country evidence gate; the transport
            // proof, the TLS chain and every binding check still apply.
            forceGeoEvidence: body.forceGeoEvidence === true,
            targetEdgeId: id<'edges'>(String(body.edgeId ?? '')),
            // An explicit spare (L4) or location (an L7 front); Automatic otherwise.
            ...(typeof body.spareEdgeId === 'string'
              ? { requestedSpareEdgeId: id<'edges'>(body.spareEdgeId) }
              : {}),
            ...(typeof body.locationId === 'string'
              ? { requestedLocationId: id<'edgeLocations'>(body.locationId) }
              : {}),
            ...optionsOf(body),
            ...act,
          }),
        );
      case 'publish':
        return json(
          await ctx.runMutation(internal.edgeRotations.start, {
            relayId,
            kind: 'publish',
            trigger: 'manual',
            forceGeoEvidence: body.forceGeoEvidence === true,
            toEdgeId: id<'edges'>(String(body.edgeId ?? '')),
            ...act,
          }),
        );
      case 'cancel': {
        const origin = await ctx.runQuery(internal.relays.get, { id: relayId });
        if (!origin?.activeRotationId)
          return errorJson('edge.no_rotation', 'No rotation is running', 409);
        return json(
          await ctx.runMutation(internal.edgeRotations.requestCancel, {
            rotationId: origin.activeRotationId,
            ...act,
          }),
        );
      }
      case 'resolve-quarantine':
        return json(
          await ctx.runMutation(internal.edgeRotations.resolveQuarantine, {
            relayId,
            keep: body.keep === 'previous' ? 'previous' : 'current',
            reason: typeof body.reason === 'string' ? body.reason.slice(0, 200) : undefined,
            ...act,
          }),
        );
      case 'probe': {
        // Every published edge of the origin (+ the node itself when it opted in).
        const relay = await ctx.runQuery(internal.relays.get, { id: relayId });
        if (!relay) return notFound();
        const edges = await ctx.runQuery(internal.edgeAdmin.publishedEdgeIdsOf, { relayId });
        const targets: Array<{ kind: 'edge' | 'relay' | 'custom' | 'domain'; ref: string }> =
          edges.map((e) => ({ kind: 'edge', ref: e as string }));
        if (relay.probeNode) targets.push({ kind: 'relay', ref: relayId as string });
        // The base domains of its fronts' names, so a refused name reads beside its domain.
        for (const ref of await ctx.runMutation(internal.probeDomains.domainTargetsOf, {
          relayId,
        }))
          targets.push({ kind: 'domain', ref });
        if (targets.length === 0) return json({ runIds: [], skipped: [] });
        // One request takes at most 50 targets: a large pool goes in batches.
        // A batch nothing of fits is skipped whole; only when none fits is the
        // request refused, as one request would be.
        const runIds: string[] = [];
        const skipped: string[] = [];
        let refusal: unknown = null;
        for (let i = 0; i < targets.length; i += PROBE_BATCH) {
          const batch = targets.slice(i, i + PROBE_BATCH);
          try {
            const r = await ctx.runMutation(internal.probes.requestMany, {
              targets: batch,
              ...act,
            });
            runIds.push(...r.runIds);
            skipped.push(...r.skipped);
          } catch (err) {
            refusal ??= err;
            const code =
              err instanceof ConvexError
                ? String((err.data as { code?: string }).code ?? 'error')
                : 'error';
            skipped.push(...batch.map((t) => `${t.kind}:${t.ref}: ${code}`));
          }
        }
        if (runIds.length === 0 && refusal !== null) throw refusal;
        return json({ runIds, skipped });
      }
      default:
        return notFound();
    }
  }
  if (a === 'edges' && b) {
    const edgeId = id<'edges'>(b);
    if (c === 'live' && d === 'refresh') {
      const edge = await ctx.runQuery(internal.edges.get, { id: edgeId });
      if (!edge) return notFound();
      if (!edge.accountId)
        return errorJson(
          'edge.unmanaged',
          'An adopted edge has no provider account to inspect',
          409,
        );
      // The edge's own placement: its location, never the account's default.
      const res: InspectResult = await ctx.runAction(internal.edgeProviderOps.inspect, {
        accountId: edge.accountId,
        edgeId,
        ledger: { steps: edge.steps, resources: edge.resources },
      });
      await ctx.runMutation(internal.edgeAdmin.recordLive, {
        edgeId,
        snapshot: JSON.stringify(res),
        ...act,
      });
      return json(await ctx.runQuery(internal.edgeAdmin.liveView, { edgeId }));
    }
    if (c === 'ddos' && (!d || d === 'refresh') && !parts[4])
      return edgeDdos(ctx, edgeId, d === 'refresh', body, act);
    // The command to run on the node of an edge served by an agent there
    // (capability `nodeAgent`). It carries the node's token, so it is a POST
    // (sealed both ways, the manage scope), masked unless `reveal` is true; a
    // reveal is audited, the token never. Reads FCP's own store only.
    if (c === 'agent-command' && !d) {
      if (body.reveal !== undefined && typeof body.reveal !== 'boolean')
        return errorJson('validation', 'reveal must be true or false', 400);
      const view = await ctx.runMutation(internal.edgeAgentTokens.agentCommand, {
        edgeId,
        reveal: body.reveal === true,
        ...act,
      });
      return view ? json(view) : notFound();
    }
    const edge = await ctx.runQuery(internal.edges.get, { id: edgeId });
    if (!edge) return notFound();
    switch (c) {
      case 'simulate-block':
        // Test block evidence (edgeSimulations.ts): refused unless the deployment opts in.
        if (d === 'end')
          return json(await ctx.runMutation(internal.edgeSimulations.end, { edgeId, ...act }));
        if (d) return notFound();
        if (typeof body.country !== 'string')
          return errorJson('validation', 'country is required', 400);
        return json(
          await ctx.runMutation(internal.edgeSimulations.start, {
            edgeId,
            country: body.country,
            reporters: typeof body.reporters === 'number' ? body.reporters : undefined,
            minutes: typeof body.minutes === 'number' ? body.minutes : undefined,
            ...act,
          }),
        );
      case 'publish':
        // Pool index 0 on a Host-managed origin needs the flip → rotation machine.
        return json(
          body.direct === true
            ? await ctx.runMutation(internal.relays.publishEdge, {
                relayId: edge.relayId,
                edgeId,
                poolIndex: typeof body.poolIndex === 'number' ? body.poolIndex : undefined,
                ...act,
              })
            : await ctx.runMutation(internal.edgeRotations.start, {
                relayId: edge.relayId,
                kind: 'publish',
                trigger: 'manual',
                forceGeoEvidence: body.forceGeoEvidence === true,
                toEdgeId: edgeId,
                ...act,
              }),
        );
      case 'unpublish':
        return json(
          await ctx.runMutation(internal.relays.unpublishEdge, {
            relayId: edge.relayId,
            edgeId,
            keepActive: body.keepActive === true,
            ...act,
          }),
        );
      case 'test-link':
        if (d === 'release') {
          // The card closed or finished: the temporary credential behind the
          // link expires now instead of at its TTL (scoped to the edge's origin).
          if (typeof body.credentialId !== 'string')
            return errorJson('validation', 'credentialId is required', 400);
          await ctx.runMutation(internal.edgeTestCredentials.releaseForEdge, {
            edgeId,
            credentialId: id<'edgeTestCredentials'>(body.credentialId),
          });
          return json({ ok: true });
        }
        // The isolated test link: the candidate connection only, plus the same
        // binding `GET .../verification-binding` shows. A POST under the write
        // scope, not a GET: building it may mint the test credential (a backend
        // user, or a temporary Outline key) and record it. Throttled like the
        // other provider-calling POSTs.
        return json(await ctx.runAction(internal.edgeTestLinks.build, { edgeId }));
      case 'client-check':
        // FCP's own client check of this L4 address: real engines through its
        // test link, judged against an address members already use.
        if (d) return notFound();
        return json(await ctx.runAction(internal.edgeClientCheck.check, { edgeId, ...act }));
      case 'qualify':
        // Run the authenticated end-to-end session through this L7 front now and
        // store the verdict with the configuration it proved.
        return json(await ctx.runAction(internal.frontQualifyOps.run, { edgeId }));
      case 'verify': {
        // The operator's per-endpoint confirmation of an L4 edge: the body
        // echoes the binding `GET .../verification-binding` showed; the
        // mutation recomputes it and refuses a mismatch (`edge.verification_stale`).
        const method = body.method === 'named_connection' ? 'named_connection' : 'test_link';
        if (
          typeof body.endpoint !== 'string' ||
          typeof body.listenerRevision !== 'number' ||
          typeof body.configHash !== 'string'
        )
          return errorJson(
            'validation',
            'endpoint, listenerRevision and configHash are required',
            400,
          );
        return json(
          await ctx.runMutation(internal.edgeVerification.confirm, {
            edgeId,
            endpoint: body.endpoint,
            listenerRevision: body.listenerRevision,
            configHash: body.configHash,
            method,
            ...act,
          }),
        );
      }
      case 'retry-destroy':
        return json(
          await ctx.runMutation(internal.edgeReconcileMutations.retryDestroy, { edgeId, ...act }),
        );
      case 'name':
        // The address's name (edgeNames.ts): `renew` removes it from its zone
        // and makes a new one; `dismiss` closes a name FCP gave up on, once its
        // records were removed by hand.
        if (d === 'renew' && !parts[4])
          return json(await ctx.runMutation(internal.edgeNames.renew, { edgeId, ...act }));
        if (d === 'dismiss' && !parts[4])
          return json(await ctx.runMutation(internal.edgeNames.dismissParked, { edgeId, ...act }));
        return notFound();
      case 'resolve-operator': {
        const action = body.action;
        if (action !== 'destroy' && action !== 'forget' && action !== 'reactivate') {
          return errorJson('validation', 'action must be destroy, forget or reactivate', 400);
        }
        return json(
          await ctx.runMutation(internal.edgeAdmin.resolveOperator, { edgeId, action, ...act }),
        );
      }
      case 'probe': {
        // Through requestMany so the operator's request is audited with the
        // actor (requestProbes takes no actor arg). One target: a skip is an error.
        const r = await ctx.runMutation(internal.probes.requestMany, {
          targets: [{ kind: 'edge', ref: edgeId as string }],
          ...act,
        });
        if (r.runIds.length === 0 && r.skipped.length > 0) {
          const code = r.skipped[0].split(': ').pop() ?? 'error';
          return errorJson(code, 'The probe could not be requested', statusFromCode(code));
        }
        return json({ runIds: r.runIds });
      }
      default:
        return notFound();
    }
  }
  if (a === 'countries') {
    // A country's default picks (edgeCountryDefaults.ts): save one (`picks`,
    // in order, each `{locationId, want}`; want null = a fallback place),
    // remove one, or first see what they would write and cost (read only).
    if (b === 'defaults' && (!c || c === 'preview' || c === 'remove') && !d) {
      const codes = body.codes;
      if (
        (c !== 'preview' || codes !== undefined) &&
        (!Array.isArray(codes) || codes.some((x: unknown) => typeof x !== 'string'))
      )
        return errorJson('validation', 'codes must be a list of country codes', 400);
      const picks = parseDefaultPicks(body.picks);
      if (c === 'remove')
        return json(
          await ctx.runMutation(internal.edgeCountryDefaults.removeCountryDefault, {
            codes: codes as string[],
            ...act,
          }),
        );
      if (c === 'preview')
        return json(
          await ctx.runQuery(internal.edgeCountryDefaults.preview, {
            ...(codes !== undefined ? { codes: codes as string[] } : {}),
            ...(picks ? { picks } : {}),
          }),
        );
      if (!picks) return errorJson('validation', 'picks must be a list of {locationId, want}', 400);
      return json(
        await ctx.runMutation(internal.edgeCountryDefaults.setCountryDefault, {
          codes: codes as string[],
          picks,
          ...act,
        }),
      );
    }
    // Country preferences (countryPreferences.ts): save one country's exits
    // and the edge locations meant for it, or first see what the edge
    // locations would move (read only). Exits are a setting: a token also
    // needs the settings scope to change them.
    if (b && /^[A-Za-z]{2}$/.test(b) && c === 'preferences') {
      const ids = body.edgeLocationIds;
      if (ids !== undefined && (!Array.isArray(ids) || ids.some((x) => typeof x !== 'string')))
        return errorJson('validation', 'edgeLocationIds must be a list of location ids', 400);
      // The whole wanted set: never cut short (a cut would drop the rest's country).
      if (Array.isArray(ids) && ids.length > MAX_PREFERENCE_LOCATION_IDS)
        return errorJson(
          'validation',
          `edgeLocationIds may hold at most ${MAX_PREFERENCE_LOCATION_IDS} locations`,
          400,
        );
      if (d === 'estimate' && !parts[4]) {
        if (ids === undefined)
          return errorJson('validation', 'edgeLocationIds must be a list of location ids', 400);
        return json(
          await ctx.runQuery(internal.countryPreferences.estimate, {
            country: b,
            edgeLocationIds: ids as string[],
          }),
        );
      }
      if (!d) {
        const exits = body.exits;
        if (
          exits !== undefined &&
          (!Array.isArray(exits) || exits.some((x) => typeof x !== 'string'))
        )
          return errorJson('validation', 'exits must be a list of location codes', 400);
        if (
          exits !== undefined &&
          admin.tokenScopes &&
          !hasScope(admin.tokenScopes, 'admin:settings:write')
        )
          return errorJson('forbidden', 'Changing exit locations needs admin:settings:write', 403);
        return json(
          await ctx.runMutation(internal.countryPreferences.save, {
            country: b,
            ...(exits !== undefined ? { exits: exits as string[] } : {}),
            ...(ids !== undefined ? { edgeLocationIds: ids as string[] } : {}),
            ...act,
          }),
        );
      }
    }
    // A country on its own addresses on every node where it may be now (or
    // stopped on every node): one result per node that keeps addresses for it.
    if (b === 'own-pools' && c && !parts[3]) {
      if (typeof body.own !== 'boolean')
        return errorJson('validation', 'own must be true or false', 400);
      return json(
        await ctx.runMutation(internal.edgeOwnPools.setOwnPoolEverywhere, {
          code: c,
          own: body.own,
          ...act,
        }),
      );
    }
    if (b === 'marks' && !c) {
      // { scope: 'edge' | 'group', ref, country, state: 'proven' | 'blocked' | null }
      const scope = body.scope;
      const state = body.state ?? null;
      if (scope !== 'edge' && scope !== 'group')
        return errorJson('validation', 'scope must be edge or group', 400);
      if (state !== null && state !== 'proven' && state !== 'blocked')
        return errorJson('validation', 'state must be proven, blocked or null', 400);
      if (typeof body.ref !== 'string' || typeof body.country !== 'string')
        return errorJson('validation', 'ref and country are required', 400);
      return json(
        await ctx.runMutation(internal.edgeCountry.setMark, {
          scope,
          ref: body.ref,
          country: body.country,
          state,
          ...act,
        }),
      );
    }
    if (b === 'check' && !c) {
      if (typeof body.edgeId !== 'string')
        return errorJson('validation', 'edgeId is required', 400);
      return json(
        await ctx.runMutation(internal.probes.requestCountryCheck, {
          edgeId: id<'edges'>(body.edgeId),
          ...act,
        }),
      );
    }
    return notFound();
  }
  if (a === 'probes') {
    if (!b) {
      // Probe several targets now: { targets: ["edge:<id>", ...] | [{kind, ref}], sources? }
      const raw = Array.isArray(body.targets) ? body.targets : [];
      const targets = raw
        .map((t) => (typeof t === 'string' ? parseTargetKey(t) : t))
        .filter(
          (t): t is { kind: 'edge' | 'relay' | 'custom' | 'domain'; ref: string } =>
            !!t && typeof t === 'object' && 'kind' in t && 'ref' in t,
        );
      if (targets.length === 0) return errorJson('validation', 'targets is required', 400);
      return json(
        await ctx.runMutation(internal.probes.requestMany, {
          targets,
          sources: Array.isArray(body.sources) ? (body.sources as never) : undefined,
          ...act,
        }),
      );
    }
    if (b === 'targets' && !c)
      return json(
        await ctx.runMutation(internal.probeTargets.create, { ...body, ...act } as never),
      );
    return notFound();
  }
  if (a === 'render' && b === 'preview') {
    return json(
      await ctx.runQuery(internal.edgeAdmin.renderPreview, {
        relayId: id<'relays'>(String(body.relayId ?? '')),
        family: String(body.family ?? 'other'),
        sampleKey: typeof body.sampleKey === 'string' ? body.sampleKey : undefined,
        // "As a member in <country>" (a listed country).
        country: typeof body.country === 'string' ? body.country : undefined,
        // "As an open / a trusted member" on a node with address lanes.
        lane: body.lane === 'open' || body.lane === 'trusted' ? body.lane : undefined,
      }),
    );
  }
  return notFound();
};

function triggerOf(v: unknown): 'manual' | 'detector' | 'api' | 'reconcile' | undefined {
  return v === 'manual' || v === 'detector' || v === 'api' || v === 'reconcile' ? v : undefined;
}

/** Provider options for one address (`options`, an object), as a start's `requestedOptions`. */
function optionsOf(body: Record<string, unknown>): { requestedOptions?: unknown } {
  const o = body.options;
  return o && typeof o === 'object' && !Array.isArray(o) ? { requestedOptions: o } : {};
}

/**
 * Provider options per pick: a `pickOptions` map (location id -> values) and
 * any `{locationId, options}` entry of `picks`, the entry winning.
 */
function pickOptionsOf(body: Record<string, unknown>): { pickOptions?: Record<string, unknown> } {
  const out: Record<string, unknown> = {};
  const map = body.pickOptions;
  if (map && typeof map === 'object' && !Array.isArray(map))
    for (const [k, v] of Object.entries(map as Record<string, unknown>)) out[k] = v;
  if (Array.isArray(body.picks))
    for (const p of body.picks) {
      if (!p || typeof p !== 'object') continue;
      const { locationId, options } = p as { locationId?: unknown; options?: unknown };
      if (typeof locationId === 'string' && options !== undefined) out[locationId] = options;
    }
  return Object.keys(out).length > 0 ? { pickOptions: out } : {};
}

const strings = (raw: unknown): string[] => (Array.isArray(raw) ? raw.map(String) : []);

const HUNT_VIEW_STATES = ['new', 'added', 'ignored', 'gone', 'failing', 'all'] as const;
/** `?state=` and `?cursor=` of a candidates page (absent: the first page of `new`). */
function huntViewQuery(query: URLSearchParams) {
  const state = HUNT_VIEW_STATES.find((x) => x === query.get('state'));
  const cursor = query.get('cursor');
  return { ...(state ? { state } : {}), ...(cursor ? { cursor } : {}) };
}
const optString = (raw: unknown): string | undefined =>
  typeof raw === 'string' && raw ? raw : undefined;

/** `POST sni/hunt/...`: finding names (docs/edges.md "Finding names"). */
async function postHunt(
  ctx: ActionCtx,
  parts: string[],
  body: Record<string, unknown>,
  act: { actorAdminId?: Id<'adminUsers'> },
): Promise<Response | null> {
  const [, , c, d, e] = parts;
  if (c === 'sweep' && !d) return json(await ctx.runMutation(internal.sniHunt.startSweep, act));
  if (c === 'import' && !d) {
    const lines = Array.isArray(body.lines)
      ? strings(body.lines)
      : typeof body.text === 'string'
        ? body.text.split(/\r?\n/)
        : undefined;
    return json(
      await ctx.runMutation(internal.sniHunt.importCandidates, {
        ...(optString(body.network) ? { network: optString(body.network) } : {}),
        ...(optString(body.family) ? { family: optString(body.family) } : {}),
        ...(lines ? { lines } : {}),
        ...(body.seed !== undefined ? { seed: body.seed } : {}),
        ...act,
      }),
    );
  }
  if (c === 'ct' && !d)
    return json(
      await ctx.runMutation(internal.sniHunt.requestCt, {
        domains: strings(body.domains),
        ...(optString(body.network) ? { network: optString(body.network) } : {}),
        ...(optString(body.family) ? { family: optString(body.family) } : {}),
        ...act,
      }),
    );
  if (c === 'families' && d && e === 'cert' && !parts[5])
    return json(await ctx.runAction(internal.sniHuntOps.readCert, { slug: d, ...act }));
  if (c === 'networks' && d && !e)
    return json(
      await ctx.runMutation(internal.edgeNetworks.setHunt, {
        slug: d,
        enabled: body.enabled === true,
        ...(body.place && typeof body.place === 'object'
          ? {
              place: {
                country: String((body.place as Record<string, unknown>).country ?? ''),
                ...(optString((body.place as Record<string, unknown>).city)
                  ? { city: optString((body.place as Record<string, unknown>).city) }
                  : {}),
              },
            }
          : {}),
        ...act,
      }),
    );
  if (c === 'candidates' && d === 'add' && !e) {
    // Added through the family's normal path, so they are qualified like any pasted name.
    const slug = String(body.family ?? '');
    const names = strings(body.names);
    // The import marks the found names it added as `added` itself.
    return json(
      await ctx.runMutation(internal.sniFamilies.importNames, { slug, lines: names, ...act }),
    );
  }
  const CANDIDATE_ACTIONS = ['ignore', 'unignore', 'recheck', 'measure'] as const;
  const action = CANDIDATE_ACTIONS.find((x) => x === d);
  if (c === 'candidates' && action && !e)
    return json(
      await ctx.runMutation(internal.sniHunt.setCandidates, {
        ids: strings(body.ids),
        action,
        ...(body.kind === 'site' || body.kind === 'name' ? { kind: body.kind } : {}),
        ...act,
      }),
    );
  return null;
}

function snis(body: Record<string, unknown>): string[] {
  const raw = body.snis ?? body.sni;
  if (Array.isArray(raw)) return raw.map(String);
  return typeof raw === 'string' ? [raw] : [];
}

// --- PATCH ------------------------------------------------------------------------------------------

const patchHandler: Handler = async (ctx, _req, parts, admin, body) => {
  const [a, b, c] = parts;
  const act = actor(admin);
  if (a === 'config' && !b)
    return json(await ctx.runMutation(internal.edgeAdmin.patchConfig, { patch: body, ...act }));
  if (a === 'sni' && b === 'config' && !c)
    return json(await ctx.runMutation(internal.sniFamilies.patchConfig, { patch: body, ...act }));
  if (a === 'sni' && b === 'families' && c && !parts[3])
    return json(
      await ctx.runMutation(internal.sniFamilies.update, {
        slug: c,
        label: typeof body.label === 'string' ? body.label : undefined,
        enabled: typeof body.enabled === 'boolean' ? body.enabled : undefined,
        requireH2: typeof body.requireH2 === 'boolean' ? body.requireH2 : undefined,
        ...(body.network === null || typeof body.network === 'string'
          ? { network: (body.network as string | null) || null }
          : {}),
        ...act,
      }),
    );
  if (a === 'lists' && b && !c)
    return json(
      await ctx.runMutation(internal.countryLists.update, {
        listId: id<'countryLists'>(b),
        ...(typeof body.label === 'string' ? { label: body.label } : {}),
        ...(typeof body.country === 'string' ? { country: body.country } : {}),
        ...(body.regime === 'allowlist' || body.regime === 'blocklist'
          ? { regime: body.regime }
          : {}),
        ...(Array.isArray(body.networks)
          ? { networks: body.networks.map((x: unknown) => String(x)) }
          : {}),
        ...(typeof body.url === 'string' ? { url: body.url } : {}),
        ...(typeof body.fetchEveryHours === 'number'
          ? { fetchEveryHours: body.fetchEveryHours }
          : {}),
        ...(typeof body.enabled === 'boolean' ? { enabled: body.enabled } : {}),
        ...(typeof body.watchEdges === 'boolean' ? { watchEdges: body.watchEdges } : {}),
        ...(typeof body.preferNames === 'boolean' ? { preferNames: body.preferNames } : {}),
        ...act,
      }),
    );
  // Networks (docs/edges.md "Networks").
  if (a === 'networks' && b && !c)
    return json(
      await ctx.runMutation(internal.edgeNetworks.update, {
        slug: b,
        ...(typeof body.label === 'string' ? { label: body.label } : {}),
        ...(Array.isArray(body.asns) ? { asns: body.asns.map((x: unknown) => String(x)) } : {}),
        ...(Array.isArray(body.manualPrefixes)
          ? { manualPrefixes: body.manualPrefixes.map((x: unknown) => String(x)) }
          : {}),
        ...act,
      }),
    );
  if (a === 'probes' && b === 'targets' && c && !parts[3])
    return json(
      await ctx.runMutation(internal.probeTargets.update, {
        ...body,
        id: id<'probeTargets'>(c),
        ...act,
      } as never),
    );
  if (a === 'providers' && b && c === 'locations' && parts[3] && !parts[4])
    return json(
      await ctx.runMutation(internal.edgeLocations.update, {
        id: id<'edgeLocations'>(parts[3]),
        ...(typeof body.enabled === 'boolean' ? { enabled: body.enabled } : {}),
        ...(typeof body.label === 'string' ? { label: body.label } : {}),
        ...(body.maxLiveEdges === null || typeof body.maxLiveEdges === 'number'
          ? { maxLiveEdges: body.maxLiveEdges as number | null }
          : {}),
        ...(body.costNote === null || typeof body.costNote === 'string'
          ? { costNote: body.costNote as string | null }
          : {}),
        ...(body.regionalParams !== undefined ? { regionalParams: body.regionalParams } : {}),
        ...(body.defaultTemplateId === null ||
        (typeof body.defaultTemplateId === 'string' && body.defaultTemplateId)
          ? {
              defaultTemplateId: body.defaultTemplateId
                ? id<'edgeTemplates'>(body.defaultTemplateId as string)
                : null,
            }
          : {}),
        ...(body.makeDefault === true ? { makeDefault: true } : {}),
        ...act,
      }),
    );
  if (c) return notFound();
  if (a === 'providers' && b) {
    const res = await ctx.runMutation(internal.edgeProviderAccounts.update, {
      ...body,
      id: id<'edgeProviderAccounts'>(b),
      ...act,
    } as never);
    if (body.credentials !== undefined || body.settings !== undefined) {
      await ctx.scheduler.runAfter(0, internal.edgeProviderOps.inventory, {
        accountId: id<'edgeProviderAccounts'>(b),
      });
    }
    return json(res);
  }
  if (a === 'templates' && b)
    return json(
      await ctx.runMutation(internal.edgeTemplates.update, {
        ...body,
        id: id<'edgeTemplates'>(b),
        ...act,
      } as never),
    );
  if (a === 'relays' && b)
    return json(
      await ctx.runMutation(internal.relays.update, {
        ...body,
        id: id<'relays'>(b),
        ...act,
      } as never),
    );
  return notFound();
};

// --- DELETE --------------------------------------------------------------------------------------------

const deleteHandler: Handler = async (ctx, _req, parts, admin, _body, query) => {
  const [a, b, c, d, e] = parts;
  const act = actor(admin);
  if (a === 'networks' && b && !c)
    return json(await ctx.runMutation(internal.edgeNetworks.remove, { slug: b, ...act }));
  if (a === 'lists' && b && !c)
    return json(
      await ctx.runMutation(internal.countryLists.remove, {
        listId: id<'countryLists'>(b),
        ...act,
      }),
    );
  if (a === 'sni' && b === 'families' && c && !d)
    return json(await ctx.runMutation(internal.sniFamilies.remove, { slug: c, ...act }));
  if (a === 'sni' && b === 'hunt' && c === 'sweep' && !d)
    return json(await ctx.runMutation(internal.sniHunt.cancelSweep, act));
  if (a === 'sni' && b === 'bindings' && c && !d)
    return json(
      await ctx.runMutation(internal.sniFamilies.unbind, {
        bindingId: id<'sniInboundBindings'>(c),
        ...act,
      }),
    );
  if (a === 'providers' && b && c === 'locations' && d && !e)
    return json(
      await ctx.runMutation(internal.edgeLocations.remove, {
        id: id<'edgeLocations'>(d),
        ...act,
      }),
    );
  if (a === 'providers' && b && !c)
    return json(
      await ctx.runMutation(internal.edgeProviderAccounts.remove, {
        id: id<'edgeProviderAccounts'>(b),
        ...act,
      }),
    );
  if (a === 'templates' && b && !c)
    return json(
      await ctx.runMutation(internal.edgeTemplates.remove, {
        id: id<'edgeTemplates'>(b),
        ...act,
      }),
    );
  if (a === 'edges' && b && !c)
    return json(
      await ctx.runMutation(internal.edgeAdmin.deleteEdge, {
        edgeId: id<'edges'>(b),
        ...act,
      }),
    );
  if (a === 'probes' && b === 'targets' && c && !d)
    return json(
      await ctx.runMutation(internal.probeTargets.remove, { id: id<'probeTargets'>(c), ...act }),
    );
  if (a === 'relays' && b) {
    if (c === 'listeners' && d && !e)
      return json(
        await ctx.runMutation(internal.relayListeners.retire, {
          relayId: id<'relays'>(b),
          listenerKey: d,
          ...act,
        }),
      );
    if (c === 'qualification-credential' && !d)
      return json(
        await ctx.runAction(internal.relayQualification.revoke, {
          relayId: id<'relays'>(b),
          ...act,
        }),
      );
    if (!c)
      // The CMS says what happens to members of the origin (edge.delivery_disposition_required otherwise).
      return json(
        await ctx.runMutation(internal.relays.requestDelete, {
          id: id<'relays'>(b),
          disposition: dispositionOf(query),
          force: query.get('force') === 'true',
          ...act,
        }),
      );
  }
  return notFound();
};

/** The country-list POSTs: create, lookup, fetch, a paste in parts, a held version's decision. */
async function postList(
  ctx: ActionCtx,
  parts: string[],
  body: Record<string, unknown>,
  act: { actorAdminId?: Id<'adminUsers'> },
): Promise<Response> {
  const [, b, c, d, e] = parts;
  if (!b) {
    const regime = body.regime;
    if (regime !== 'allowlist' && regime !== 'blocklist')
      return errorJson('validation', 'regime is allowlist or blocklist', 400);
    const src = (body.source ?? {}) as Record<string, unknown>;
    const source =
      src.kind === 'url'
        ? { kind: 'url' as const, url: String(src.url ?? '') }
        : src.kind === 'paste'
          ? { kind: 'paste' as const }
          : null;
    if (!source) return errorJson('validation', 'source is a url or a paste', 400);
    return json(
      await ctx.runMutation(internal.countryLists.create, {
        label: String(body.label ?? ''),
        country: String(body.country ?? ''),
        regime,
        source,
        ...(Array.isArray(body.networks)
          ? { networks: body.networks.map((x: unknown) => String(x)) }
          : {}),
        ...(typeof body.fetchEveryHours === 'number'
          ? { fetchEveryHours: body.fetchEveryHours }
          : {}),
        ...(typeof body.enabled === 'boolean' ? { enabled: body.enabled } : {}),
        ...(typeof body.watchEdges === 'boolean' ? { watchEdges: body.watchEdges } : {}),
        ...act,
      }),
    );
  }
  if (b === 'lookup' && !c) {
    const entries = Array.isArray(body.entries) ? body.entries.map((x: unknown) => String(x)) : [];
    return json(await ctx.runQuery(internal.countryLists.lookup, { entries }));
  }
  const listId = id<'countryLists'>(b);
  if (c === 'fetch' && !d)
    return json(await ctx.runMutation(internal.countryLists.requestFetch, { listId, ...act }));
  if (c === 'uploads' && !d)
    return json(await ctx.runMutation(internal.countryLists.startUpload, { listId, ...act }));
  // Where its names go as finding-names candidates (docs/edges.md "Names into finding names").
  if (c === 'feeds' && !d) {
    const feeds = Array.isArray(body.feeds) ? body.feeds : [];
    return json(
      await ctx.runMutation(internal.countryListFeeds.setFeeds, {
        listId,
        feeds: feeds.map((f: unknown) => {
          const o = (f ?? {}) as Record<string, unknown>;
          return typeof o.network === 'string'
            ? { network: o.network }
            : typeof o.family === 'string'
              ? { family: o.family }
              : {};
        }),
        ...act,
      }),
    );
  }
  if (c === 'feeds' && d === 'again' && !e)
    return json(await ctx.runMutation(internal.countryListFeeds.feedAgain, { listId, ...act }));
  if (c === 'uploads' && d && e === 'parts' && !parts[5]) {
    if (typeof body.index !== 'number' || typeof body.text !== 'string')
      return errorJson('validation', 'A part is an index and its text', 400);
    return json(
      await ctx.runMutation(internal.countryLists.addUploadPart, {
        listId,
        uploadId: id<'countryListUploads'>(d),
        index: body.index,
        text: body.text,
      }),
    );
  }
  if (c === 'uploads' && d && e === 'finish' && !parts[5])
    return json(
      await ctx.runMutation(internal.countryLists.finishUpload, {
        listId,
        uploadId: id<'countryListUploads'>(d),
        ...act,
      }),
    );
  // "Seen it" on an edge address that left the list.
  if (c === 'marks' && d && e === 'seen' && !parts[5]) {
    if (typeof body.leftAt !== 'number')
      return errorJson('validation', 'leftAt is the departure seen', 400);
    return json(
      await ctx.runMutation(internal.countryListEdges.markSeen, {
        listId,
        markId: id<'countryListEdgeMarks'>(d),
        leftAt: body.leftAt,
        ...act,
      }),
    );
  }
  if (c === 'versions' && d && (e === 'approve' || e === 'reject') && !parts[5]) {
    const fn = e === 'approve' ? internal.countryLists.approve : internal.countryLists.reject;
    return json(
      await ctx.runMutation(fn, { listId, versionId: id<'countryListVersions'>(d), ...act }),
    );
  }
  return notFound();
}

// --- PUT ------------------------------------------------------------------------------------------

/** `PUT sni/preferences`: a country's whole order of names (src/shared/contracts/sniPreferences.ts). */
const putHandler: Handler = async (ctx, _req, parts, admin, body) => {
  const [a, b, c] = parts;
  if (a === 'sni' && b === 'preferences' && !c) {
    const parsed = SniPreferencePut.safeParse(body);
    if (!parsed.success)
      return errorJson('validation', 'country (XX or *) and names (a list) are required', 400);
    return json(
      await ctx.runMutation(internal.sniPreferences.put, {
        country: parsed.data.country,
        names: parsed.data.names,
        ...actor(admin),
      }),
    );
  }
  return notFound();
};

function dispositionOf(query: URLSearchParams): 'restore-direct' | 'keep-dark' | undefined {
  const d = query.get('disposition');
  return d === 'restore-direct' || d === 'keep-dark' ? d : undefined;
}

export function registerEdgeRoutes(http: HttpRouter): void {
  http.route({ pathPrefix: PREFIX, method: 'GET', handler: wrap(getHandler, true) });
  http.route({ pathPrefix: PREFIX, method: 'POST', handler: wrap(postHandler, true) });
  http.route({ pathPrefix: PREFIX, method: 'PATCH', handler: wrap(patchHandler, true) });
  http.route({ pathPrefix: PREFIX, method: 'PUT', handler: wrap(putHandler, true) });
  http.route({ pathPrefix: PREFIX, method: 'DELETE', handler: wrap(deleteHandler, false) });
}
