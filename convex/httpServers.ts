/**
 * Admin HTTP surface for server management: `/api/v1/admin/servers/*`. Same
 * shape as the edges surface (one prefix route per verb feeding a dispatcher,
 * so the HPKE policy is a clean per-verb prefix rule in envelope.ts): GET
 * reveals, POST seals both legs, PATCH seals the body. The responses carry node
 * and Host addresses, the same class of data the edges routes seal.
 *
 * Scopes: `admin:settings:*` for `config` and `{slug}/manage-consent`, `admin:servers:read` for every
 * other route here. This surface is READ-ONLY toward the backend: `refresh`
 * re-reads one backend (throttled, it is the only route that makes a backend call)
 * and `placements/validate` only computes over stored rows.
 *
 * `{slug}` is the backend server's slug. Responses are the shapes in
 * src/shared/contracts/servers.ts.
 */
import type { HttpRouter } from 'convex/server';
import { httpAction } from './_generated/server';
import type { ActionCtx } from './_generated/server';
import type { Id } from './_generated/dataModel';
import { internal } from './_generated/api';
import { installerFingerprint } from './httpNodeEnroll';
import { newTokenSecret } from './apiTokens';
import {
  makeFail,
  nodeWithinBoundary,
  notFound,
  registrationBoundaryOf,
  throttle,
  unauth,
} from './lib/adminHttp';
import { sealed } from './lib/hpke';
import { errorJson, json, readJson, resolveAdmin, type AdminAuth } from './lib/http';
import type { z } from 'zod';
import {
  AddressPatch,
  AddressWrite,
  BackendSetupInput,
  DirectTestConfirm,
  EgressBackendStatePatch,
  EgressConfigPatch,
  ResolverBackendStatePatch,
  ModeGroupPatch,
  ModeTwinRequest,
  ModeGroupWrite,
  NodeAppliedReport,
  NodeRegistration,
  NodeRenameRequest,
  ExtraModeRequest,
  NodeTwinRequest,
  NodeHandToRoleRequest,
  NodeEnrollCodeRequest,
  PortChangeAcknowledge,
  ProfilePatchApply,
  ProfilePatchPreviewRequest,
  type ProfilePatchOp,
  type ProfilePatchPreview,
  type TransportTemplateOp,
} from '../src/shared/contracts/serverRequests';
import { findLegacyField, LEGACY, type LegacySpec } from './lib/legacyFields';
import type { PatchOp, TransportTemplate } from './lib/backend/patchOps';
import { ConvexError } from 'convex/values';
import type { ProfilePatchPreviewView } from './backendWrites';

const PREFIX = '/api/v1/admin/servers/';

type Handler = (
  ctx: ActionCtx,
  parts: string[],
  admin: AdminAuth,
  body: Record<string, unknown>,
  query: URLSearchParams,
) => Promise<Response>;

function statusFromCode(code: string): number {
  if (code === 'not_found') return 404;
  if (code === 'egress.rules_invalid') return 400;
  if (code.startsWith('egress.')) return 409;
  if (code.startsWith('resolver.')) return 409;
  if (code === 'servers.manage_disabled') return 403;
  if (code === 'node_enroll.unavailable') return 503;
  // The backend could not be read: an upstream fault, not a refusal.
  if (code === 'backend.panel_read_failed') return 502;
  if (code === 'conflict' || code.startsWith('servers.')) return 409;
  return 400;
}

const fail = makeFail('servers', statusFromCode);

/** `{slug}/nodes/{intentId}/hand-to-role`: an adopted node handed to the node role. */
const HAND_TO_ROLE = 'hand-to-role';
/** `{slug}/manage-consent`: Set up FCP turns both server switches on (settings, not the backend). */
export const MANAGE_CONSENT = 'manage-consent';

/** POSTs that read or compute only: the read scope, like every GET. */
function isReadOnlyPost(parts: string[]): boolean {
  if (parts.length === 2 && parts[1] === 'refresh') return true;
  if (parts.length === 3 && parts[1] === 'placements' && parts[2] === 'validate') return true;
  // A preview reads the profile and computes; it writes nothing.
  if (parts.length === 4 && parts[1] === 'profiles' && parts[3] === 'preview') return true;
  // Looking at the backend again for an open op changes nothing on the backend.
  return parts.length === 4 && parts[1] === 'ops' && parts[3] === 'observe';
}

/**
 * `config` is a settings surface. Reads need `admin:servers:read`. A WRITE to a
 * backend needs `admin:servers:manage`, which is deliberately not
 * `admin:servers:write`: the node role's token holds that one. The role's
 * handoff report is the one write it may make here (it changes no backend).
 */
/** `{slug}/nodes/by-name/{name}[/verb]`: the node role's own routes (docs/servers.md "Node lifecycle"). */
export function isByNameRoute(parts: string[]): boolean {
  return parts.length >= 4 && parts[1] === 'nodes' && parts[2] === 'by-name' && !!parts[3];
}

/** `{slug}/nodes/enroll-codes[/{id}]`: the one-line installer's codes. */
export function isEnrollCodeRoute(parts: string[]): boolean {
  return (
    parts.length >= 3 && parts.length <= 4 && parts[1] === 'nodes' && parts[2] === 'enroll-codes'
  );
}

export function scopeFor(parts: string[], method: string): string | string[] {
  // Exactly `/config`: a longer path starting with `config` is a backend slug's
  // route and takes that route's own scope, never the settings one.
  if (parts.length === 1 && parts[0] === 'config')
    return method === 'GET' ? 'admin:settings:read' : 'admin:settings:write';
  // The consent writes the same two settings as PATCH `config`: the same scope.
  if (parts.length === 2 && parts[1] === MANAGE_CONSENT) return 'admin:settings:write';
  // The role's routes: its fleet token (which holds `write`, maybe not `read`, so
  // a GET takes either), or a register token confined to its boundary.
  if (isByNameRoute(parts))
    return method === 'GET'
      ? [
          'admin:servers:read',
          'admin:servers:write',
          'admin:edges:register',
          'admin:servers:manage',
        ]
      : ['admin:servers:write', 'admin:edges:register', 'admin:servers:manage'];
  if (method === 'GET' || (method === 'POST' && isReadOnlyPost(parts))) return 'admin:servers:read';
  // Making an installer code changes no backend: it is the node role's own write
  // scope (the POST also needs an admin session, the token's minter).
  if (method === 'POST' && isEnrollCodeRoute(parts)) return 'admin:servers:write';
  return 'admin:servers:manage';
}

function segments(req: Request): string[] | null {
  const url = new URL(req.url);
  const rest = url.pathname.startsWith(PREFIX) ? url.pathname.slice(PREFIX.length) : '';
  try {
    return rest.split('/').filter(Boolean).map(decodeURIComponent);
  } catch {
    return null;
  }
}

function wrap(handler: Handler, sealedRoute: boolean) {
  const inner = async (ctx: ActionCtx, req: Request): Promise<Response> => {
    const parts = segments(req);
    if (!parts) return errorJson('validation', 'Malformed path encoding', 400);
    const method = req.method.toUpperCase();
    const admin = await resolveAdmin(ctx, req, scopeFor(parts, method));
    if (!admin) return unauth();
    // Whatever reaches a backend is throttled per actor: reads and writes apart.
    const readOnly = method === 'GET' || (method === 'POST' && isReadOnlyPost(parts));
    // Of the role's routes only `bootstrap` reaches the backend (the node secret);
    // enrollment and reports are records, reconciled from FCP's own actions.
    const byName = isByNameRoute(parts);
    const reachesPanel = readOnly
      ? method === 'POST' && parts[1] !== 'placements'
      : byName
        ? parts[4] === 'bootstrap'
        : parts[0] !== 'config' &&
          parts[1] !== MANAGE_CONSENT &&
          parts[3] !== 'acknowledge' &&
          parts[3] !== HAND_TO_ROLE &&
          !isEnrollCodeRoute(parts);
    if (reachesPanel) {
      const limited = await throttle(
        ctx,
        req,
        admin,
        readOnly ? 'admin.servers.panel-read' : 'admin.servers.panel-write',
      );
      if (limited) return limited;
    }
    let body: Record<string, unknown> = {};
    if (method !== 'GET' && method !== 'DELETE')
      body = await readJson<Record<string, unknown>>(req);
    try {
      if (byName) return await byNameHandler(ctx, parts, admin, body, method);
      return await handler(ctx, parts, admin, body, new URL(req.url).searchParams);
    } catch (err) {
      return fail(err);
    }
  };
  return sealedRoute ? sealed(inner) : httpAction(inner);
}

/**
 * The node role's routes on `{slug}/nodes/by-name/{name}`: PUT enrolls or
 * reports observations, GET reads the node's own view, POST bootstrap serves
 * the machine configuration and the node secret, POST applied and POST wiped
 * are the role's reports, POST token renews the node's own token
 * (convex/nodeTokens.ts), DELETE asks for retirement. A register-scoped token
 * is confined to its boundary; nothing here is an admin decision.
 */
async function byNameHandler(
  ctx: ActionCtx,
  parts: string[],
  admin: AdminAuth,
  body: Record<string, unknown>,
  method: string,
): Promise<Response> {
  const [slug, , , name, verb, extra] = parts;
  if (!slug || !name || extra) return notFound();
  const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug });
  // Unbounded: the fleet token's scope for this verb (a GET takes read or write), while
  // the `nodes.fleetToken` setting allows it. Off, nothing but a cookie session is
  // unbounded: a token acts only for the nodes its boundary names.
  const fleetUnbounded = admin.tokenId
    ? await ctx.runQuery(internal.serverAdmin.fleetTokenActsForNodes, {})
    : true;
  const boundary = await registrationBoundaryOf(
    ctx,
    admin,
    !fleetUnbounded
      ? []
      : method === 'GET'
        ? ['admin:servers:read', 'admin:servers:write']
        : 'admin:servers:write',
  );
  if (!nodeWithinBoundary(boundary, instance.id, name))
    return errorJson('servers.registration_boundary', 'This token may not act for that node', 403);
  const view = async () => {
    const out = await ctx.runQuery(internal.nodeIntents.roleViewByName, {
      backendServerId: instance.id,
      name,
    });
    return out ? json(out) : notFound();
  };
  if (method === 'GET' && !verb) return view();
  if (method === 'PUT' && !verb) {
    const parsed = NodeRegistration.safeParse(body);
    if (!parsed.success) return errorJson('validation', 'The registration body is not usable', 400);
    await ctx.runMutation(internal.nodeIntents.enroll, {
      backendServerId: instance.id,
      name,
      label: parsed.data.label,
      machineName: parsed.data.machineName,
      mode: parsed.data.mode,
      contractVersion: parsed.data.roleContractVersion,
      observed: parsed.data.observed,
      tokenId: admin.tokenId ?? undefined,
    });
    return view();
  }
  if (method === 'DELETE' && !verb) {
    const intent = await ctx.runQuery(internal.nodeIntents.byName, {
      backendServerId: instance.id,
      name,
    });
    if (!intent) return notFound();
    await ctx.runMutation(internal.nodeIntents.requestRetirement, {
      intentId: intent._id,
      requestedBy: 'role',
    });
    return view();
  }
  if (method !== 'POST') return notFound();
  const intent = await ctx.runQuery(internal.nodeIntents.byName, {
    backendServerId: instance.id,
    name,
  });
  if (!intent) return notFound();
  if (verb === 'bootstrap') {
    // The one answer that carries a secret: never persisted by FCP, never audited.
    return json(await ctx.runAction(internal.nodeIntents.bootstrap, { intentId: intent._id }));
  }
  if (verb === 'applied') {
    const parsed = NodeAppliedReport.safeParse(body);
    if (!parsed.success) return errorJson('validation', 'The applied report is not usable', 400);
    await ctx.runMutation(internal.nodeIntents.applied, {
      intentId: intent._id,
      appliedRevision: parsed.data.appliedRevision,
      certificateReady: parsed.data.caddy?.certificateReady,
      nodeStarted: parsed.data.nodeStarted,
      firewallPorts: parsed.data.firewall?.ports.map((p) => ({
        port: p.port,
        protocol: p.protocol,
      })),
      egressWarp: parsed.data.egressWarp,
      nodeResolver: parsed.data.nodeResolver,
      routerPortsFree: parsed.data.routerPortsFree,
    });
    return view();
  }
  if (verb === 'wiped') {
    await ctx.runMutation(internal.nodeIntents.markWiped, { intentId: intent._id });
    return view();
  }
  if (verb === 'token') {
    // The node's own token renews itself (convex/nodeTokens.ts). The answer
    // carries the new token once: never stored in clear, never audited.
    if (!admin.tokenId)
      return errorJson('servers.token_not_renewable', 'Only a node token renews itself', 403);
    const secret = await newTokenSecret();
    const r = await ctx.runMutation(internal.nodeTokens.renew, {
      tokenId: admin.tokenId as Id<'apiTokens'>,
      intentId: intent._id,
      tokenHash: secret.tokenHash,
      tokenPrefix: secret.tokenPrefix,
    });
    if (!r.ok) {
      if (r.code === 'not_found') return notFound();
      return r.code === 'servers.token_replaced'
        ? errorJson(r.code, 'This token was replaced by a newer one: use that', 409)
        : errorJson(r.code, 'Only a token for this one node renews itself', 403);
    }
    const expiresAt = r.expiresAt === null ? null : new Date(r.expiresAt).toISOString();
    return json(
      r.renewed
        ? { renewed: true, token: secret.plaintext, expiresAt }
        : { renewed: false, expiresAt },
    );
  }
  return notFound();
}

const actorOf = (admin: AdminAuth) => ({ actorAdminId: admin.adminUserId ?? undefined });

/**
 * A write body, parsed. Obsolete renamed fields are refused BY NAME on the raw
 * input (zod would strip them silently), then the contract schema projects the
 * accepted fields. The internal mutations keep the stored names; the mapping
 * from the contract's words happens here, at the boundary.
 */
function parseWrite<T>(
  schema: z.ZodType<T>,
  body: unknown,
  legacy: LegacySpec,
): { ok: true; data: T } | { ok: false; res: Response } {
  const old = findLegacyField(body, legacy);
  if (old)
    return {
      ok: false,
      res: errorJson('validation', `${old} is no longer accepted (renamed in the admin API)`, 400),
    };
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    const where = parsed.error.issues[0]?.path.join('.') ?? '';
    return {
      ok: false,
      res: errorJson(
        'validation',
        `The request body is not usable${where ? `: ${where}` : ''}`,
        400,
      ),
    };
  }
  return { ok: true, data: parsed.data };
}

/**
 * Contract ops as the typed edits take them (`transportTag` -> `inboundTag`).
 * A REALITY template that names only its family is resolved here to the
 * family's target and the names usable today: what the preview answers, and
 * the apply then takes back verbatim.
 */
async function toPatchOps(ctx: ActionCtx, ops: readonly ProfilePatchOp[]): Promise<PatchOp[]> {
  const out: PatchOp[] = [];
  for (const o of ops) {
    if (o.op === 'setRealityServerNames')
      out.push({ op: o.op, inboundTag: o.transportTag, names: o.names });
    else if (o.op === 'setRealityTarget')
      out.push({ op: o.op, inboundTag: o.transportTag, target: o.target });
    else if (o.op === 'setInboundPort')
      out.push({ op: o.op, inboundTag: o.transportTag, port: o.port });
    else
      out.push({
        op: o.op,
        inboundTag: o.transportTag,
        template: await toTemplate(ctx, o.template),
      });
  }
  return out;
}

async function toTemplate(ctx: ActionCtx, t: TransportTemplateOp): Promise<TransportTemplate> {
  if (t.kind === 'ws')
    return { kind: 'ws', port: t.port, path: t.path, ...(t.encrypted ? { encrypted: true } : {}) };
  if (t.kind === 'hysteria')
    return { kind: 'hysteria', port: t.port, serverName: t.serverName, salamander: t.salamander };
  let target = t.target;
  let serverNames = t.serverNames;
  if (target === undefined || serverNames === undefined) {
    if (!t.familySlug)
      throw new ConvexError({
        code: 'servers.template_invalid',
        message: 'A REALITY transport takes its target and names from a server-name family',
      });
    const family = await ctx.runQuery(internal.backendWrites.familyForTemplate, {
      slug: t.familySlug,
    });
    if (!family)
      throw new ConvexError({ code: 'servers.family_missing', message: 'No such family' });
    if (family.names.length === 0)
      throw new ConvexError({
        code: 'servers.family_empty',
        message: 'That family has no usable name today',
      });
    target ??= family.target;
    serverNames ??= family.names;
  }
  return {
    kind: t.kind,
    port: t.port,
    target,
    serverNames,
    acceptProxyProtocol: t.acceptProxyProtocol === true,
  };
}

/** One typed edit in the contract's words. */
function opToContract(o: PatchOp): ProfilePatchOp {
  if (o.op === 'setRealityServerNames')
    return { op: o.op, transportTag: o.inboundTag, names: o.names };
  if (o.op === 'setRealityTarget')
    return { op: o.op, transportTag: o.inboundTag, target: o.target };
  // A cover-site router edit (lib/backend/sniRouter.ts) reads as the target it sets.
  if (o.op === 'setSniRouter')
    return { op: 'setRealityTarget', transportTag: o.inboundTag, target: o.target };
  if (o.op === 'setInboundPort') return { op: o.op, transportTag: o.inboundTag, port: o.port };
  return { op: o.op, transportTag: o.inboundTag, template: o.template };
}

/** The preview in the contract's words (`transport*`, never the backend's `inbound*`). */
function previewToContract(p: ProfilePatchPreviewView): ProfilePatchPreview {
  const {
    inboundUuids,
    changes,
    ops,
    needsMaterial: _n,
    ...rest
  } = p as ProfilePatchPreviewView & {
    needsMaterial?: boolean;
  };
  return {
    ...rest,
    transportUuids: inboundUuids,
    changes: changes.map(({ inboundTag, ...c }) => ({ ...c, transportTag: inboundTag })),
    ops: ops.map(opToContract),
  };
}

/** The mutation validated and claimed; now send once and look, and answer the op. */
async function runOp(ctx: ActionCtx, opId: Id<'panelOps'>) {
  await ctx.runAction(internal.backendWrites.run, { opId });
  return json(await ctx.runQuery(internal.backendLedger.view, { opId }));
}

/** An address write in the contract's words, as the internal mutation's (stored) field names. */
function hostFieldsOf(w: AddressPatch): Record<string, unknown> {
  const { transportUuid, ...rest } = w;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(rest)) if (v !== undefined) out[k] = v;
  if (transportUuid !== undefined) out.inboundUuid = transportUuid;
  return out;
}

/**
 * Egress routes (convex/egress.ts): `config/egress` (GET the card, PATCH the
 * settings) and `config/egress/backends/{id}` (PATCH one backend's state).
 * A refusal carries what the card shows with it (the nodes not ready, the
 * lines refused).
 */
async function egressRoute(
  ctx: ActionCtx,
  parts: string[],
  method: string,
  admin: AdminAuth,
  body: Record<string, unknown>,
): Promise<Response | null> {
  if (parts[0] !== 'config' || parts[1] !== 'egress') return null;
  const [, , c, d, e] = parts;
  try {
    if (method === 'GET' && !c) return json(await ctx.runQuery(internal.egress.view, {}));
    if (method === 'PATCH' && !c) {
      const w = EgressConfigPatch.safeParse(body);
      if (!w.success) return errorJson('validation', 'The request body is not usable', 400);
      return json(
        await ctx.runMutation(internal.egress.patchConfig, { ...w.data, ...actorOf(admin) }),
      );
    }
    if (method === 'PATCH' && c === 'backends' && d && !e) {
      const w = EgressBackendStatePatch.safeParse(body);
      if (!w.success) return errorJson('validation', 'The request body is not usable', 400);
      const id = await ctx.runQuery(internal.egress.backendId, { id: d });
      if (!id) return notFound();
      return json(
        await ctx.runMutation(internal.egress.setBackendState, {
          backendServerId: id,
          state: w.data.state,
          acknowledgeUnverified: w.data.acknowledgeUnverified,
          ...actorOf(admin),
        }),
      );
    }
    return notFound();
  } catch (err) {
    if (err instanceof ConvexError) {
      const data = err.data as {
        code?: string;
        message?: string;
        data?: Record<string, unknown>;
      };
      const code = data.code ?? 'error';
      if (code.startsWith('egress.') && data.data)
        return errorJson(code, data.message ?? 'Request failed', statusFromCode(code), data.data);
    }
    return fail(err);
  }
}

/**
 * The node-local DNS resolver (convex/nodeResolver.ts): `config/resolver` (GET
 * the card) and `config/resolver/backends/{id}` (PATCH one backend's state).
 * A refusal carries the nodes that are not ready.
 */
async function resolverRoute(
  ctx: ActionCtx,
  parts: string[],
  method: string,
  admin: AdminAuth,
  body: Record<string, unknown>,
): Promise<Response | null> {
  if (parts[0] !== 'config' || parts[1] !== 'resolver') return null;
  const [, , c, d, e] = parts;
  try {
    if (method === 'GET' && !c) return json(await ctx.runQuery(internal.nodeResolver.view, {}));
    if (method === 'PATCH' && c === 'backends' && d && !e) {
      const w = ResolverBackendStatePatch.safeParse(body);
      if (!w.success) return errorJson('validation', 'The request body is not usable', 400);
      const id = await ctx.runQuery(internal.nodeResolver.backendId, { id: d });
      if (!id) return notFound();
      return json(
        await ctx.runMutation(internal.nodeResolver.setBackendState, {
          backendServerId: id,
          state: w.data.state,
          immediately: w.data.immediately,
          ...actorOf(admin),
        }),
      );
    }
    return notFound();
  } catch (err) {
    if (err instanceof ConvexError) {
      const data = err.data as {
        code?: string;
        message?: string;
        data?: Record<string, unknown>;
      };
      const code = data.code ?? 'error';
      if (code.startsWith('resolver.') && data.data)
        return errorJson(code, data.message ?? 'Request failed', statusFromCode(code), data.data);
    }
    return fail(err);
  }
}

const getHandler: Handler = async (ctx, parts, admin, body) => {
  const routed =
    (await egressRoute(ctx, parts, 'GET', admin, body)) ??
    (await resolverRoute(ctx, parts, 'GET', admin, body));
  if (routed) return routed;
  const [a, b, c] = parts;
  if (!a || (a === 'summary' && !b))
    return json(await ctx.runQuery(internal.serverAdmin.summary, {}));
  if (a === 'config' && !b) return json(await ctx.runQuery(internal.serverAdmin.configView, {}));
  if (b === 'tree' && !c) return json(await ctx.runQuery(internal.serverAdmin.tree, { slug: a }));
  if (a && b === 'ops' && !c) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    return json({
      ops: await ctx.runQuery(internal.backendLedger.listForServer, {
        backendServerId: instance.id,
      }),
    });
  }
  if (a && b === 'setup' && !c) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    return json(await ctx.runQuery(internal.backendSetup.view, { backendServerId: instance.id }));
  }
  if (a && b === 'renames' && !c) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    return json({
      renames: await ctx.runQuery(internal.backendNodeRenames.listForServer, {
        backendServerId: instance.id,
      }),
    });
  }
  if (a && b === 'port-changes' && !c) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    return json({
      changes: await ctx.runQuery(internal.backendPortChanges.listForServer, {
        backendServerId: instance.id,
      }),
    });
  }
  // The enrolled nodes of an instance, and one node's review card.
  if (a && b === 'nodes' && c === 'intents' && !parts[4]) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    return json({
      intents: await ctx.runQuery(internal.serverAdmin.intentsView, {
        backendServerId: instance.id,
      }),
      holds: await ctx.runQuery(internal.nodeIntents.holdsView, {
        backendServerId: instance.id,
      }),
    });
  }
  // An installer code's state (never the code): the Add a node dialog's "code used".
  if (a && b === 'nodes' && c === 'enroll-codes' && parts[3] && !parts[4]) {
    const view = await ctx.runQuery(internal.nodeEnroll.status, { slug: a, id: parts[3] });
    return view ? json(view) : notFound();
  }
  if (a && b === 'nodes' && c === 'intents' && parts[3] && parts[4] === 'review' && !parts[5]) {
    const intentId = await ctx.runQuery(internal.serverAdmin.intentOnServer, {
      slug: a,
      intentId: parts[3],
    });
    if (!intentId) return notFound();
    return json(await ctx.runQuery(internal.nodeActivation.review, { intentId }));
  }
  return notFound();
};

const postHandler: Handler = async (ctx, parts, admin, body) => {
  const [a, b, c, d] = parts;
  // A one-line installer code (docs/servers.md "Installing a node with one line"),
  // shown once. The token it turns into is minted in this admin's name, so a
  // bare token cannot make one (as on Tokens).
  if (a && b === 'nodes' && c === 'enroll-codes' && !d) {
    if (!admin.adminUserId)
      return errorJson('auth.forbidden', 'Making an install code needs an admin session', 403);
    const w = parseWrite(NodeEnrollCodeRequest, body, {});
    if (!w.ok) return w.res;
    const minted = await ctx.runAction(internal.nodeEnroll.mintCode, {
      slug: a,
      ...w.data,
      adminUserId: admin.adminUserId,
    });
    // The script's address and hash, so the command shown checks it before running it.
    return json({ ...minted, installer: await installerFingerprint() });
  }
  // Set up FCP's "Let FCP manage this backend": both server switches on, audited
  // with the backend it was agreed for (setupFlow.consent). No backend call.
  if (a && b === MANAGE_CONSENT && !c)
    return json(
      await ctx.runMutation(internal.setupFlow.consent, { backendSlug: a, ...actorOf(admin) }),
    );
  if (a && b === 'profiles' && c && d === 'acknowledge') {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    return json(
      await ctx.runMutation(internal.backendObserve.acknowledgeForeignEdit, {
        backendServerId: instance.id,
        profileUuid: c,
        ...actorOf(admin),
      }),
    );
  }
  // A mode's encrypted twin (docs/servers.md "A mode's encrypted twin"): make a
  // transport of the profile the mode's, or take it away. The mode's group is
  // rewritten through the ledger; nothing is turned on for a node here.
  if (a && b === 'modes' && c && d === 'encrypted-twin' && !parts[4]) {
    const w = parseWrite(ModeTwinRequest, body, {});
    if (!w.ok) return w.res;
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    const args = {
      backendServerId: instance.id,
      slug: c,
      actorAdminId: admin.adminUserId ?? undefined,
    };
    const { opId } =
      w.data.action === 'attach'
        ? await ctx.runMutation(internal.backendTwins.attach, {
            ...args,
            transportTag: w.data.transportTag,
          })
        : await ctx.runMutation(internal.backendTwins.detach, args);
    if (!opId) return json({ op: null });
    await ctx.runAction(internal.backendWrites.run, { opId });
    // A detach forgets the twin only once the group is seen without it.
    if (w.data.action === 'detach')
      await ctx.runMutation(internal.backendTwins.settle, {
        backendServerId: instance.id,
        slug: c,
      });
    return json({ op: await ctx.runQuery(internal.backendLedger.view, { opId }) });
  }
  if (a && b === 'profiles' && c && (d === 'preview' || d === 'apply')) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    if (d === 'preview') {
      const w = parseWrite(ProfilePatchPreviewRequest, body, LEGACY.profilePreview);
      if (!w.ok) return w.res;
      const view = await ctx.runAction(internal.backendWrites.previewProfilePatch, {
        backendServerId: instance.id,
        profileUuid: c,
        ops: await toPatchOps(ctx, w.data.ops),
      });
      return json(previewToContract(view));
    }
    // Apply takes what the preview answered, verbatim: the write is conditioned
    // on the profile still having THAT token. A port change is staged instead
    // (`port-change`), and the claim refuses one that arrives here.
    const w = parseWrite(ProfilePatchApply, body, LEGACY.profileApply);
    if (!w.ok) return w.res;
    const { opId } = await ctx.runMutation(internal.backendWrites.requestProfilePatch, {
      backendServerId: instance.id,
      profileUuid: c,
      ops: await toPatchOps(ctx, w.data.ops),
      baseToken: w.data.baseToken,
      expectedToken: w.data.expectedToken,
      inboundUuids: w.data.transportUuids,
      unmanaged: w.data.unmanaged,
      ...actorOf(admin),
    });
    return runOp(ctx, opId);
  }
  // A port change (docs/servers.md "Firewall acknowledgement"): staged until
  // every node that will listen on the port has confirmed its firewall.
  if (a && b === 'profiles' && c && d === 'port-change' && !parts[4]) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    const w = parseWrite(ProfilePatchApply, body, LEGACY.profileApply);
    if (!w.ok) return w.res;
    if (w.data.expectedToken === null)
      return errorJson('validation', 'A port change always says what the profile becomes', 400);
    const { changeId } = await ctx.runMutation(internal.backendPortChanges.stage, {
      backendServerId: instance.id,
      profileUuid: c,
      ops: await toPatchOps(ctx, w.data.ops),
      baseToken: w.data.baseToken,
      expectedToken: w.data.expectedToken,
      inboundUuids: w.data.transportUuids,
      unmanaged: w.data.unmanaged,
      ...actorOf(admin),
    });
    return json(await ctx.runQuery(internal.backendPortChanges.view, { changeId }));
  }
  // A rename that holds on Host remarks the backend refused: try them again.
  if (a && b === 'renames' && c && d === 'retry' && !parts[4]) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    const renameId = await ctx.runQuery(internal.backendNodeRenames.onServer, {
      backendServerId: instance.id,
      renameId: c,
    });
    if (!renameId) return notFound();
    await ctx.runMutation(internal.backendNodeRenames.retry, { renameId, ...actorOf(admin) });
    return json(await ctx.runQuery(internal.backendNodeRenames.view, { renameId }));
  }
  if (a && b === 'port-changes' && c && (d === 'acknowledge' || d === 'cancel') && !parts[4]) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    const changeId = await ctx.runQuery(internal.backendPortChanges.onServer, {
      backendServerId: instance.id,
      changeId: c,
    });
    if (!changeId) return notFound();
    if (d === 'cancel')
      await ctx.runMutation(internal.backendPortChanges.cancel, { changeId, ...actorOf(admin) });
    else {
      const w = parseWrite(PortChangeAcknowledge, body, {});
      if (!w.ok) return w.res;
      await ctx.runMutation(internal.backendPortChanges.acknowledge, {
        changeId,
        nodeNames: w.data.nodeNames,
        ...actorOf(admin),
      });
    }
    return json(await ctx.runQuery(internal.backendPortChanges.view, { changeId }));
  }
  // Adopting a node that already serves members, as it is (docs/servers.md "Adopting a backend").
  if (a && b === 'nodes' && c === 'adopt' && !d) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    return json(
      await ctx.runMutation(internal.nodeIntents.adoptNode, {
        backendServerId: instance.id,
        nodeUuid: String(body.nodeUuid ?? ''),
        mode: String(body.mode ?? ''),
        externallyFronted: body.externallyFronted === true,
        // The addresses the admin named (else FCP finds them by name or address).
        ...(Array.isArray(body.hostUuids)
          ? { hostUuids: body.hostUuids.map((u) => String(u)) }
          : {}),
        // A WebSocket node's origin name: what its CDN fronts dial.
        ...(typeof body.originHostname === 'string' && body.originHostname.trim() !== ''
          ? { originHostname: body.originHostname }
          : {}),
        ...actorOf(admin),
      }),
    );
  }
  // Handing an adopted node to the node role (docs/servers.md "Handing an
  // adopted node to the node role"). Before the generic node writes: `c` is
  // the node's FCP id here, not its backend uuid.
  if (a && b === 'nodes' && c && d === HAND_TO_ROLE && parts.length === 4) {
    const intentId = await ctx.runQuery(internal.serverAdmin.intentOnServer, {
      slug: a,
      intentId: c,
    });
    if (!intentId) return notFound();
    const w = parseWrite(NodeHandToRoleRequest, body, {});
    if (!w.ok) return w.res;
    return json(
      await ctx.runMutation(internal.nodeTakeover.request, {
        intentId,
        machineName: w.data.machineName,
        ...actorOf(admin),
      }),
    );
  }
  // Releasing the hold a shared change put on nodes FCP does not manage.
  if (a && b === 'holds' && c && d === 'release')
    return json(
      await ctx.runMutation(internal.nodeIntents.releaseHold, {
        holdId: c as Id<'panelMaintenanceHolds'>,
        ...actorOf(admin),
      }),
    );
  // Node activation (docs/servers.md "Node lifecycle"): the isolated direct
  // test link, its bound confirmation, and the approval of a review. Before
  // the generic node writes: `nodes/intents/{id}/{verb}` is not a node uuid.
  if (a && b === 'nodes' && c === 'intents' && d) {
    const [, , , intentIdRaw, verb, extra] = parts;
    if (!verb || extra) return notFound();
    // The node must belong to the backend the path names.
    const intentId = await ctx.runQuery(internal.serverAdmin.intentOnServer, {
      slug: a,
      intentId: intentIdRaw ?? '',
    });
    if (!intentId) return notFound();
    if (verb === 'test-link') {
      const { link, links, binding } = await ctx.runAction(
        internal.nodeActivation.buildDirectTestLink,
        { intentId },
      );
      const { inboundUuid, ...rest } = binding;
      return json({ link, links, binding: { ...rest, transportUuid: inboundUuid } });
    }
    // FCP's app check on a direct node, again (it also starts by itself at machine_ready).
    if (verb === 'app-check') {
      await ctx.runAction(internal.nodeAppCheck.run, { intentId, force: true });
      return json({ ok: true });
    }
    if (verb === 'confirm') {
      const w = parseWrite(DirectTestConfirm, body, LEGACY.directConfirm);
      if (!w.ok) return w.res;
      const { transportUuid, ...binding } = w.data.binding;
      return json(
        await ctx.runMutation(internal.nodeActivation.confirmDirect, {
          intentId,
          binding: { ...binding, inboundUuid: transportUuid },
          ...actorOf(admin),
        }),
      );
    }
    if (verb === 'approve')
      return json(
        await ctx.runMutation(internal.nodeActivation.approve, {
          intentId,
          reviewHash: String(body.reviewHash ?? ''),
          ...(body.closeGate === true ? { closeGate: true } : {}),
          ...actorOf(admin),
        }),
      );
    if (verb === 'retire') {
      // With a disposition this is the admin's decision; without, a request.
      const disposition = body.disposition;
      // Moving a node's members to another node is not offered.
      if (disposition === 'migrate')
        throw new ConvexError({
          code: 'servers.migration_not_built',
          message: 'Migration is not available in this version; choose keep-dark',
        });
      if (disposition === 'keep-dark')
        return json(
          await ctx.runMutation(internal.nodeRetirement.decide, {
            intentId,
            disposition,
            ...actorOf(admin),
          }),
        );
      return json(
        await ctx.runMutation(internal.nodeIntents.requestRetirement, {
          intentId,
          requestedBy: 'admin',
          ...actorOf(admin),
        }),
      );
    }
    // An address the role reported for this node, held for the admin (nodeIntents.decideEndpoint).
    if (verb === 'endpoint') {
      if (typeof body.approve !== 'boolean' || typeof body.expectedAt !== 'string')
        return errorJson('validation', 'approve (true or false) and expectedAt are required', 400);
      return json(
        await ctx.runMutation(internal.nodeIntents.decideEndpoint, {
          intentId,
          approve: body.approve,
          expectedAt: body.expectedAt,
          ...actorOf(admin),
        }),
      );
    }
    // The node role asked to retire it and the admin says no: it keeps serving.
    if (verb === 'reject-retirement')
      return json(
        await ctx.runMutation(internal.nodeRetirement.reject, { intentId, ...actorOf(admin) }),
      );
    // A node FCP bootstrapped reports its own wipe (POST …/wiped, role token).
    // An admin confirms the machine is gone instead: at once for an adopted
    // node, whose machine the role never runs; for any other once the role's
    // ack is overdue (WIPE_ACK_GRACE_MS), and the retirement closes.
    if (verb === 'wiped')
      return json(
        await ctx.runMutation(internal.nodeIntents.markWiped, {
          intentId,
          byAdminId: admin.adminUserId ?? undefined,
        }),
      );
    // `{start: true}` closes the node for maintenance; without it, Finish maintenance.
    if (verb === 'maintenance')
      return json(
        body.start === true
          ? await ctx.runMutation(internal.nodeIntents.startMaintenance, {
              intentId,
              ...actorOf(admin),
            })
          : await ctx.runMutation(internal.nodeIntents.finishMaintenance, {
              intentId,
              ...actorOf(admin),
            }),
      );
    // A mode the node serves beside its own (docs/servers.md "A node serving an
    // extra mode"): add it (staged until its firewall is confirmed), confirm
    // the firewall of a node no role runs, or remove it.
    if (verb === 'extra-mode') {
      const w = parseWrite(ExtraModeRequest, body, {});
      if (!w.ok) return w.res;
      const args = { intentId, slug: w.data.mode, ...actorOf(admin) };
      if (w.data.action === 'add')
        return json(await ctx.runMutation(internal.nodeExtraModes.add, args));
      if (w.data.action === 'firewall-confirmed')
        return json(await ctx.runMutation(internal.nodeExtraModes.acknowledgeFirewall, args));
      return json(await ctx.runMutation(internal.nodeExtraModes.remove, args));
    }
    // Its mode's encrypted twin (docs/servers.md "A node serving the encrypted
    // twin"): serve it on this node (checked through each front before members
    // get it), or stop.
    if (verb === 'encrypted-twin') {
      const w = parseWrite(NodeTwinRequest, body, {});
      if (!w.ok) return w.res;
      const args = { intentId, ...actorOf(admin) };
      return json(
        w.data.action === 'add'
          ? await ctx.runMutation(internal.nodeTwins.add, args)
          : await ctx.runMutation(internal.nodeTwins.remove, args),
      );
    }
    if (verb === 'settings')
      return json(
        await ctx.runMutation(internal.nodeIntents.patchSettings, {
          intentId,
          patch: body.patch as never,
          maintenance: body.maintenance === true,
          ...actorOf(admin),
        }),
      );
    return notFound();
  }
  if (a && b === 'nodes') {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    if (!c) {
      const { opId } = await ctx.runMutation(internal.backendWrites.requestNodeCreate, {
        backendServerId: instance.id,
        name: String(body.name ?? ''),
        address: String(body.address ?? ''),
        port: typeof body.port === 'number' ? body.port : undefined,
        countryCode: typeof body.countryCode === 'string' ? body.countryCode : undefined,
        configProfileUuid: String(body.configProfileUuid ?? ''),
        activeInboundUuids: Array.isArray(body.activeInboundUuids)
          ? body.activeInboundUuids.map(String)
          : [],
        restore: body.restore === true,
        ...actorOf(admin),
      });
      return runOp(ctx, opId);
    }
    // A rename moves every reference to the name (docs/servers.md "Renaming a node").
    if (d === 'rename' && !parts[4]) {
      const w = parseWrite(NodeRenameRequest, body, {});
      if (!w.ok) return w.res;
      const { renameId } = await ctx.runMutation(internal.backendNodeRenames.request, {
        backendServerId: instance.id,
        nodeUuid: c,
        name: w.data.name,
        ...actorOf(admin),
      });
      return json(await ctx.runQuery(internal.backendNodeRenames.view, { renameId }));
    }
    if (d === 'enable' || d === 'disable' || d === 'restart') {
      const { opId } = await ctx.runMutation(internal.backendWrites.requestNodeAction, {
        backendServerId: instance.id,
        nodeUuid: c,
        action: d,
        ...actorOf(admin),
      });
      return runOp(ctx, opId);
    }
    return notFound();
  }
  if (a && (b === 'addresses' || b === 'modeGroups' || b === 'ops')) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    const sid = instance.id;
    if (b === 'addresses' && !c) {
      const w = parseWrite(AddressWrite, body, LEGACY.addressCreate);
      if (!w.ok) return w.res;
      const { restore, ...fields } = w.data;
      const { opId } = await ctx.runMutation(internal.backendWrites.requestAddressCreate, {
        backendServerId: sid,
        ...(hostFieldsOf(fields) as {
          remark: string;
          address: string;
          port: number;
          inboundUuid: string;
        }),
        restore: restore === true,
        ...actorOf(admin),
      });
      return runOp(ctx, opId);
    }
    if (b === 'addresses' && c === 'reorder' && !d) {
      const { opId } = await ctx.runMutation(internal.backendWrites.requestAddressReorder, {
        backendServerId: sid,
        hostUuids: Array.isArray(body.hostUuids) ? body.hostUuids.map(String) : [],
        ...actorOf(admin),
      });
      return runOp(ctx, opId);
    }
    if (b === 'modeGroups' && !c) {
      const w = parseWrite(ModeGroupWrite, body, LEGACY.modeGroup);
      if (!w.ok) return w.res;
      const { opId } = await ctx.runMutation(internal.backendWrites.requestModeGroupCreate, {
        backendServerId: sid,
        name: w.data.name,
        inboundUuids: w.data.transportUuids,
        restore: w.data.restore === true,
        ...actorOf(admin),
      });
      return runOp(ctx, opId);
    }
    if (b === 'ops' && c && d === 'observe') {
      const opId = c as Id<'panelOps'>;
      await ctx.runAction(internal.backendWrites.observe, { opId });
      return json(await ctx.runQuery(internal.backendLedger.view, { opId }));
    }
    if (b === 'ops' && c && d === 'recover') {
      const opId = c as Id<'panelOps'>;
      await ctx.runAction(internal.backendWrites.recoverOp, {
        opId,
        credentialsRevoked: body.credentialsRevoked === true,
        noInFlightExecutor: body.noInFlightExecutor === true,
        queueDrained: body.queueDrained === true,
        note: typeof body.note === 'string' ? body.note : undefined,
        ...actorOf(admin),
      });
      return json(await ctx.runQuery(internal.backendLedger.view, { opId }));
    }
    return notFound();
  }
  if (a && b === 'refresh' && !c) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    await ctx.runAction(internal.backendObserve.refresh, { backendServerId: instance.id });
    return json(await ctx.runQuery(internal.serverAdmin.tree, { slug: a }));
  }
  // Setting up a backend (docs/servers.md): start, resume, or adopt an existing one (typed).
  if (a && b === 'setup' && !c) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    const parsed = BackendSetupInput.safeParse(body);
    if (!parsed.success) return errorJson('validation', 'The setup input is not usable', 400);
    await ctx.runMutation(internal.backendSetup.start, {
      backendServerId: instance.id,
      input: parsed.data,
      ...actorOf(admin),
    });
    return json(await ctx.runQuery(internal.backendSetup.view, { backendServerId: instance.id }));
  }
  if (a && b === 'placements' && c === 'validate')
    return json(await ctx.runQuery(internal.serverAdmin.validatePlacements, { slug: a }));
  return notFound();
};

const patchHandler: Handler = async (ctx, parts, admin, body) => {
  const routed =
    (await egressRoute(ctx, parts, 'PATCH', admin, body)) ??
    (await resolverRoute(ctx, parts, 'PATCH', admin, body));
  if (routed) return routed;
  const [a, b, c, d] = parts;
  if (a && b === 'nodes' && c && !d) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    const { opId } = await ctx.runMutation(internal.backendWrites.requestNodeUpdate, {
      backendServerId: instance.id,
      nodeUuid: c,
      name: typeof body.name === 'string' ? body.name : undefined,
      address: typeof body.address === 'string' ? body.address : undefined,
      port: typeof body.port === 'number' ? body.port : undefined,
      countryCode: typeof body.countryCode === 'string' ? body.countryCode : undefined,
      configProfileUuid:
        typeof body.configProfileUuid === 'string' ? body.configProfileUuid : undefined,
      activeInboundUuids: Array.isArray(body.activeInboundUuids)
        ? body.activeInboundUuids.map(String)
        : undefined,
      ...actorOf(admin),
    });
    return runOp(ctx, opId);
  }
  if (a && c && !d && b === 'addresses') {
    const w = parseWrite(AddressPatch, body, LEGACY.addressPatch);
    if (!w.ok) return w.res;
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    const { opId } = await ctx.runMutation(internal.backendWrites.requestAddressUpdate, {
      backendServerId: instance.id,
      hostUuid: c,
      ...hostFieldsOf(w.data),
      ...actorOf(admin),
    });
    return runOp(ctx, opId);
  }
  if (a && c && !d && b === 'modeGroups') {
    const w = parseWrite(ModeGroupPatch, body, LEGACY.modeGroup);
    if (!w.ok) return w.res;
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    const { opId } = await ctx.runMutation(internal.backendWrites.requestModeGroupUpdate, {
      backendServerId: instance.id,
      squadUuid: c,
      name: w.data.name,
      inboundUuids: w.data.transportUuids,
      ...actorOf(admin),
    });
    return runOp(ctx, opId);
  }
  if (parts.length === 1 && parts[0] === 'config')
    return json(
      await ctx.runMutation(internal.serverAdmin.patchConfig, {
        patch: body,
        actorAdminId: admin.adminUserId ?? undefined,
      }),
    );
  return notFound();
};

const deleteHandler: Handler = async (ctx, parts, admin, _body, query) => {
  const [a, b, c, d] = parts;
  // Cancel a hand-over the node role has not enrolled for yet.
  if (a && b === 'nodes' && c && d === HAND_TO_ROLE && parts.length === 4) {
    const intentId = await ctx.runQuery(internal.serverAdmin.intentOnServer, {
      slug: a,
      intentId: c,
    });
    if (!intentId) return notFound();
    await ctx.runMutation(internal.nodeTakeover.cancel, { intentId, ...actorOf(admin) });
    return json({ ok: true });
  }
  if (a && b === 'nodes' && c && !d) {
    const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
    const { opId } = await ctx.runMutation(internal.backendWrites.requestNodeDelete, {
      backendServerId: instance.id,
      nodeUuid: c,
      // "Remove from backend" only; the default is "stop and remove".
      removeOnly: query.get('removeOnly') === '1',
      ...actorOf(admin),
    });
    return runOp(ctx, opId);
  }
  if (!a || !c || d || (b !== 'addresses' && b !== 'modeGroups')) return notFound();
  const instance = await ctx.runQuery(internal.serverAdmin.instanceBySlug, { slug: a });
  const { opId } =
    b === 'addresses'
      ? await ctx.runMutation(internal.backendWrites.requestAddressDelete, {
          backendServerId: instance.id,
          hostUuid: c,
          ...actorOf(admin),
        })
      : await ctx.runMutation(internal.backendWrites.requestModeGroupDelete, {
          backendServerId: instance.id,
          squadUuid: c,
          ...actorOf(admin),
        });
  return runOp(ctx, opId);
};

/** `PUT` carries only the node role's enrollment (dispatched by `byNameHandler` before this). */
const putHandler: Handler = async () => notFound();

export function registerServerRoutes(http: HttpRouter): void {
  http.route({ pathPrefix: PREFIX, method: 'GET', handler: wrap(getHandler, true) });
  http.route({ pathPrefix: PREFIX, method: 'POST', handler: wrap(postHandler, true) });
  http.route({ pathPrefix: PREFIX, method: 'PATCH', handler: wrap(patchHandler, true) });
  http.route({ pathPrefix: PREFIX, method: 'PUT', handler: wrap(putHandler, true) });
  http.route({ pathPrefix: PREFIX, method: 'DELETE', handler: wrap(deleteHandler, false) });
}
