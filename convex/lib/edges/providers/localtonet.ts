/**
 * LocalToNet TCP tunnels (API v2). Hand-rolled: LocalToNet publishes no SDK.
 *
 * Model. A LocalToNet tunnel gives a public `host:port` on one of its servers
 * (the location) that forwards to an AGENT running on the node, which dials a
 * local address there. So a front has two halves: FCP makes the tunnel through
 * the API, and the agent on the node, started with the origin's agent token,
 * serves it. FCP cannot reach a node's shell: an operator starts the agent
 * once per node and account from the command the admin shows
 * (lib/edges/agentCommand.ts). Until it connects, `describe` answers
 * `pending` / `agent_not_connected` and the edge waits in provisioning, never
 * published (capability `nodeAgent`).
 *
 * Three steps:
 *  1. `create_agent_token`: the origin's agent token, `fcp-agent-<origin>-<hex6>`. One
 *     per account and origin, shared by all its tunnels, so a replacement is
 *     served by the agent already running. LocalToNet shows a token's value only
 *     when it is made: the step hands it to the ops layer, which keeps it
 *     (edgeAgentTokens) and never lets it into the ledger. A token FCP holds is
 *     only looked for by name, in the step and in its discovery; a token gone at
 *     LocalToNet is made again under a new name (and the node's agent then needs
 *     the new one).
 *  2. `create_lb`: the TCP tunnel (`protocolType` 3) on the location's server,
 *     to the listener's port at `localIp` (the template's, loopback by default).
 *     The create body takes no name, so the ledger keeps the tunnel's id.
 *  3. `start_tunnel`: named after the edge (its title, the discovery key),
 *     started, and its public port reserved, so an agent restart keeps it. A
 *     refused reservation (no port before the agent connects) is asked again
 *     by `describe` while it reads `port_not_reserved`.
 *
 * Discovery. A tunnel whose create answer was lost has no name yet: the
 * account's tunnels on the origin's token, to the same local port, without a
 * title or titled for this edge, made after the step started, are its
 * candidates. One is the tunnel; more are an operator's to tell apart.
 * Absent only past the settle floor on a second quiet look.
 *
 * Addresses. The tunnel's server address (`serverIp`, an IPv4 the server may
 * change: LocalToNet advises its host name, which members cannot take on an L4
 * edge, so each describe reads it again) and its public port (`serverPort`,
 * which LocalToNet picks: recorded as the edge's port). No PROXY protocol: it is
 * off by default on a new tunnel and FCP never turns it on, so the node's
 * inbound must not expect one.
 *
 * Destroy is the tunnel alone (a DELETE, confirmed by a 404 on the re-issue).
 * The origin's token stays: other tunnels of the origin use it, and an agent
 * on a token that is gone is a node that serves nothing.
 */
import { z } from 'zod';
import type {
  ChildResource,
  DiscoverResult,
  Discovery,
  EdgeDescription,
  EdgeProvider,
  EdgeSpec,
  LocaltonetConfig,
  StepOutcome,
} from './types';
import { firstResource, metaOf, orderByKind, stepOf } from './types';
import { discoveryMaySettle } from './capabilities';
import {
  EdgeProviderError,
  credentialTestFailure,
  isProviderNotFound,
  noteDiscoverError,
  providerFetch,
  refusedCreate,
} from './http';
import {
  LocaltonetTemplate,
  LOCALTONET_TEMPLATE_FIELDS,
  type LocaltonetTemplateParams,
} from './templates';
import { addressFamily, isPublicIpLiteral } from '../ip';
import type { ProviderPlan } from '../pricing';

export const LOCALTONET_BASE = 'https://localtonet.com/api/v2';

/** LocalToNet's protocol type for a TCP tunnel (`ProtocolType` 3 = TCP). */
export const LOCALTONET_TCP = 3;

// --- schemas ------------------------------------------------------------------------

const Server = z
  .object({
    serverCode: z.string().nullish(),
    serverName: z.string().nullish(),
    serverDomain: z.string().nullish(),
  })
  .passthrough();
const ServerList = z.array(Server);

const Token = z.object({ id: z.number().nullish(), name: z.string().nullish() }).passthrough();
const TokenList = z.array(Token);

/** `status`: `0 = Passive, 1 = Active` (an integer; a word is taken too). */
const Status = z.union([z.number(), z.string()]).nullish();
const Tunnel = z
  .object({
    id: z.union([z.number(), z.string()]),
    title: z.string().nullish(),
    authTokenName: z.string().nullish(),
    url: z.string().nullish(),
    serverDomain: z.string().nullish(),
    serverIp: z.string().nullish(),
    serverPort: z.number().nullish(),
    isReserved: z.boolean().nullish(),
    clientIp: z.string().nullish(),
    clientPort: z.number().nullish(),
    protocolType: z.union([z.number(), z.string()]).nullish(),
    status: Status,
    connectionStatus: z.boolean().nullish(),
    createDate: z.string().nullish(),
  })
  .passthrough();
type TunnelRow = z.infer<typeof Tunnel>;
const TunnelList = z.array(Tunnel);

// --- helpers -------------------------------------------------------------------------

/** Every value a LocalToNet call must never echo into a detail: the key and the node's token. */
function secretsOf(cfg: LocaltonetConfig): string[] {
  return cfg.agentToken ? [cfg.agentToken.token] : [];
}

async function ltn<T>(
  cfg: LocaltonetConfig,
  step: string,
  method: 'GET' | 'POST' | 'PATCH' | 'DELETE',
  path: string,
  schema: z.ZodType<T>,
  body?: unknown,
  okStatuses?: number[],
): Promise<T> {
  return providerFetch({
    provider: 'localtonet',
    step,
    url: `${LOCALTONET_BASE}${path}`,
    method,
    headers: { authorization: `Bearer ${cfg.apiKey}` },
    body,
    schema,
    okStatuses,
    secrets: secretsOf(cfg),
  });
}

/** `GET /tunnels` answers 404 when the account has no tunnel at all: an empty list. */
async function listTunnels(cfg: LocaltonetConfig, step: string): Promise<TunnelRow[]> {
  const out = await ltn(cfg, step, 'GET', `/tunnels`, TunnelList, undefined, [404]);
  return out ?? [];
}

function getTunnel(cfg: LocaltonetConfig, step: string, id: string) {
  return ltn(cfg, step, 'GET', `/tunnels/${encodeURIComponent(id)}`, Tunnel);
}

/** The account's agent tokens by name (a 404 is read as none, like the tunnel list). */
async function tokenNames(cfg: LocaltonetConfig, step: string): Promise<Set<string>> {
  const list = await ltn(cfg, step, 'GET', `/auth-tokens`, TokenList, undefined, [404]);
  return new Set((list ?? []).flatMap((t) => (t.name ? [t.name] : [])));
}

/** Whether LocalToNet still lists the token FCP holds for the origin on this account. */
async function keptTokenListed(cfg: LocaltonetConfig, step: string): Promise<boolean> {
  return !!cfg.agentToken && (await tokenNames(cfg, step)).has(cfg.agentToken.name);
}

/**
 * Keep the tunnel's public port (`port-reserved?isReserve=true`). LocalToNet
 * refuses while the tunnel has no port yet (its agent never connected): a 4xx
 * is `false`, to be asked again by the next describe, never fatal.
 */
async function keepPort(cfg: LocaltonetConfig, step: string, id: string): Promise<boolean> {
  try {
    await ltn(
      cfg,
      step,
      'PATCH',
      `/tunnels/${encodeURIComponent(id)}/port-reserved?isReserve=true`,
      z.unknown(),
    );
    return true;
  } catch (e) {
    const status = e instanceof EdgeProviderError ? (e.meta.status ?? 0) : 0;
    if (status >= 400 && status < 500) return false;
    throw e;
  }
}

function stepError(step: string, code: string, message: string): EdgeProviderError {
  return new EdgeProviderError(`localtonet ${message}`, {
    provider: 'localtonet',
    step,
    code,
    retryable: false,
    timedOut: false,
  });
}

/**
 * A new token's name: the origin part of the edge's resource name
 * (`fcp-relay-<origin>-<nonce>`, accountSettings `edgeResourceName`) and a
 * fresh `suffix` (6 hex digits), so every token FCP makes has a name of its
 * own. A token whose create answer was lost then never passes for the one FCP
 * holds: FCP only ever looks for the name it kept.
 */
export function agentTokenName(edgeName: string, suffix: string): string {
  const origin = edgeName.replace(/^fcp-relay-/, '').replace(/-[0-9a-f]{8}$/, '');
  return `fcp-agent-${(origin || edgeName).slice(0, 48)}-${suffix}`;
}

/** 6 random hex digits for a new token's name. */
function tokenSuffix(): string {
  const b = crypto.getRandomValues(new Uint8Array(3));
  return [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
}

function isActive(status: TunnelRow['status']): boolean {
  return status === 1 || (typeof status === 'string' && /^(1|active)/i.test(status.trim()));
}

/** The tunnel's public IPv4: its server address, else the `url`'s host when that is one. */
export function localtonetPublicV4(t: TunnelRow): string | undefined {
  const fromUrl = (t.url ?? '').replace(/^[a-z]+:\/\//i, '').split(':')[0];
  for (const a of [t.serverIp, fromUrl]) {
    if (a && addressFamily(a) === 'v4' && isPublicIpLiteral(a)) return a;
  }
  return undefined;
}

/**
 * What one look at the tunnel says (exported for tests). A tunnel that is not
 * started before its start step is done is still being made; after it, it was
 * stopped (an empty balance stops tunnels) and is an error. Started, it waits
 * for the agent, then for its port, then for the port to be kept, then for an
 * address; then it is active at that address and port.
 */
export function localtonetDescription(t: TunnelRow, started: boolean): EdgeDescription {
  if (!isActive(t.status))
    return started
      ? { state: 'error', addresses: {}, health: 'offline', code: 'tunnel_stopped' }
      : { state: 'pending', addresses: {}, health: 'unknown', code: 'tunnel_not_started' };
  if (t.connectionStatus !== true)
    return { state: 'pending', addresses: {}, health: 'offline', code: 'agent_not_connected' };
  const port = t.serverPort ?? null;
  if (port === null || port < 1 || port > 65535)
    return { state: 'pending', addresses: {}, health: 'unknown', code: 'port_not_assigned' };
  if (t.isReserved === false)
    return { state: 'pending', addresses: {}, health: 'unknown', code: 'port_not_reserved' };
  const v4 = localtonetPublicV4(t);
  if (!v4) return { state: 'pending', addresses: {}, health: 'unknown', code: 'address_unknown' };
  return { state: 'active', addresses: { v4 }, health: 'unknown', edgePort: port };
}

/** The tunnel as an admin may see it: the token, credentials and local target stripped. */
function rawOf(t: TunnelRow): Record<string, unknown> {
  const {
    authToken: _t,
    authenticationUsername: _u,
    authenticationPassword: _p,
    ...rest
  } = t as Record<string, unknown>;
  return rest;
}

async function servers(cfg: LocaltonetConfig, step: string) {
  const list = await ltn(cfg, step, 'GET', `/servers`, ServerList);
  return list.flatMap((s) =>
    s.serverCode
      ? [
          {
            id: s.serverCode,
            label: s.serverName ? `${s.serverName} (${s.serverCode})` : s.serverCode,
            domain: s.serverDomain ?? null,
          },
        ]
      : [],
  );
}

// --- the adapter -------------------------------------------------------------------------

export const localtonetProvider: EdgeProvider<LocaltonetConfig, LocaltonetTemplateParams> = {
  id: 'localtonet',
  templateSchema: LocaltonetTemplate(),
  templateFields: LOCALTONET_TEMPLATE_FIELDS,
  defaultTemplate: LocaltonetTemplate().parse({}),

  async testCredentials(cfg) {
    try {
      await ltn(cfg, 'test', 'GET', `/auth-tokens`, TokenList);
      return { ok: true };
    } catch (e) {
      return credentialTestFailure(e);
    }
  },

  listRegions: async (cfg) =>
    (await servers(cfg, 'regions')).map(({ id, label }) => ({ id, label })),

  /** The servers are the only choice; the key alone lists them. */
  async discoverOptions(partial): Promise<DiscoverResult> {
    try {
      const list = await servers(partial as LocaltonetConfig, 'regions');
      return { regions: list.map(({ id, label }) => ({ id, label })) };
    } catch (e) {
      const out: DiscoverResult = {};
      noteDiscoverError(out, 'regions', e);
      return out;
    }
  },

  planProvision(_cfg, spec) {
    return [
      // The token's own name is the origin's (`agentTokenName`): one per origin.
      {
        id: 'token',
        kind: 'create_agent_token',
        resourceName: spec.name,
        discoverability: 'by_name',
      },
      { id: 'tunnel', kind: 'create_lb', resourceName: spec.name, discoverability: 'by_tag' },
      { id: 'start', kind: 'start_tunnel', resourceName: spec.name, discoverability: 'by_name' },
    ];
  },

  async runStep(cfg, step, spec, tpl, ledger): Promise<StepOutcome> {
    switch (step.kind) {
      case 'create_agent_token': {
        // A token FCP holds that LocalToNet still lists is the origin's token.
        if (await keptTokenListed(cfg, step.id)) return { status: 'done', resources: [] };
        const name = agentTokenName(spec.name, tokenSuffix());
        let token: string;
        try {
          token = await ltn(cfg, step.id, 'POST', `/auth-tokens`, z.string().min(16).max(256), {
            customName: name,
          });
        } catch (e) {
          const refused = refusedCreate(e, 'create_refused');
          if (refused) return refused;
          throw e;
        }
        return { status: 'done', resources: [], agentToken: { name, token } };
      }
      case 'create_lb': {
        if (!cfg.agentToken)
          throw stepError(step.id, 'agent_token_missing', 'create_lb: no agent token yet');
        const member = spec.listeners[0]?.members[0];
        if (!member) throw stepError(step.id, 'no_listener', 'create_lb: no listener');
        let t: TunnelRow;
        try {
          t = await ltn(
            cfg,
            step.id,
            'POST',
            `/tunnels/tcp-udp`,
            Tunnel,
            localtonetTunnelBody(cfg, spec, tpl),
          );
        } catch (e) {
          const refused = refusedCreate(e, 'create_refused');
          if (refused) return refused;
          throw e;
        }
        return {
          status: 'done',
          resources: [
            {
              kind: 'lb',
              resourceId: String(t.id),
              ownership: 'created',
              meta: { localIp: tpl.localIp, localPort: member.port, serverCode: cfg.serverCode },
            },
          ],
        };
      }
      case 'start_tunnel': {
        const tunnel = firstResource(ledger, 'lb');
        if (!tunnel) throw stepError(step.id, 'ledger_incomplete', 'start_tunnel: no tunnel');
        const id = encodeURIComponent(tunnel.resourceId);
        await ltn(cfg, step.id, 'PATCH', `/tunnels/${id}/title`, z.unknown(), {
          title: spec.name,
        });
        await ltn(cfg, step.id, 'POST', `/tunnels/${id}/actions/start`, z.unknown());
        // A tunnel made with a balance starts with its port kept; one made
        // before may not. Keeping it needs a port, which an agent not yet
        // connected may not have given it: a refusal here is asked again by
        // every describe that finds the port unkept, never fatal.
        await keepPort(cfg, step.id, tunnel.resourceId);
        return { status: 'done', resources: [] };
      }
      default:
        throw stepError(step.id, 'unknown_step', `unknown step kind ${step.kind}`);
    }
  },

  async discover(cfg, step, spec, ledger, attempt): Promise<Discovery> {
    const absent = (): Discovery =>
      discoveryMaySettle('localtonet', attempt, stepOf(ledger, step.id)?.startedAt)
        ? { status: 'confirmed_absent' }
        : { status: 'unresolved' };
    switch (step.kind) {
      // A token's value comes only with its create answer: found only when the
      // token FCP kept is still listed. With none kept, or the kept one gone
      // at LocalToNet, one more is made (an unused token costs nothing and
      // serves nothing; its own name never passes for the kept one).
      case 'create_agent_token':
        return (await keptTokenListed(cfg, step.id))
          ? { status: 'found', resources: [] }
          : { status: 'confirmed_absent' };
      case 'create_lb': {
        const port = spec.listeners[0]?.members[0]?.port;
        const tokenName = cfg.agentToken?.name;
        if (!tokenName) return absent();
        const since = (stepOf(ledger, step.id)?.startedAt ?? 0) - 60_000;
        const list = await listTunnels(cfg, step.id);
        const candidates: ChildResource[] = list
          .filter(
            (t) =>
              t.authTokenName === tokenName &&
              t.clientPort === port &&
              (!t.title || t.title === spec.name) &&
              (!t.createDate || Date.parse(t.createDate) >= since),
          )
          .map((t) => ({
            kind: 'lb',
            resourceId: String(t.id),
            ownership: 'created',
            meta: {
              localIp: t.clientIp ?? '127.0.0.1',
              localPort: port,
              serverCode: cfg.serverCode,
            },
          }));
        if (candidates.length === 1) return { status: 'found', resources: candidates };
        if (candidates.length > 1) return { status: 'ambiguous', candidates };
        return absent();
      }
      case 'start_tunnel': {
        const tunnel = firstResource(ledger, 'lb');
        if (!tunnel) return { status: 'confirmed_absent' };
        try {
          const t = await getTunnel(cfg, step.id, tunnel.resourceId);
          // Naming and starting again is harmless: anything short of both is absent.
          return t.title === spec.name && isActive(t.status)
            ? { status: 'found', resources: [] }
            : { status: 'confirmed_absent' };
        } catch (e) {
          if (isProviderNotFound(e)) return { status: 'confirmed_absent' };
          throw e;
        }
      }
      default:
        return { status: 'confirmed_absent' };
    }
  },

  async describe(cfg, ledger) {
    const tunnel = firstResource(ledger, 'lb');
    if (!tunnel) return { state: 'pending', addresses: {}, health: 'unknown', code: 'no_lb_yet' };
    let t: TunnelRow;
    try {
      t = await getTunnel(cfg, 'describe', tunnel.resourceId);
    } catch (e) {
      if (isProviderNotFound(e)) return { state: 'gone', addresses: {}, health: 'unknown' };
      throw e;
    }
    const started = ledger.steps.some((s) => s.kind === 'start_tunnel' && s.state === 'done');
    const d = localtonetDescription(t, started);
    // The port could not be kept while the agent was away (start_tunnel's
    // try was refused): ask again now that there is one, then look again.
    if (d.code !== 'port_not_reserved' || !(await keepPort(cfg, 'describe', tunnel.resourceId)))
      return d;
    return localtonetDescription(await getTunnel(cfg, 'describe', tunnel.resourceId), started);
  },

  async inspect(cfg, ledger) {
    const tunnel = firstResource(ledger, 'lb');
    if (!tunnel) throw stepError('inspect', 'no_lb', 'inspect: no tunnel in ledger');
    const t = await getTunnel(cfg, 'inspect', tunnel.resourceId);
    const meta = metaOf(tunnel);
    const v4 = localtonetPublicV4(t);
    return {
      summary: {
        status: isActive(t.status) ? 'started' : 'stopped',
        operatingStatus: t.connectionStatus ? 'agent connected' : 'agent not connected',
        region: cfg.serverCode,
        createdAt: t.createDate ?? undefined,
        addresses: v4 ? { v4 } : {},
        members: [
          {
            address: t.clientIp ?? String(meta.localIp ?? ''),
            port: t.clientPort ?? Number(meta.localPort ?? 0),
          },
        ],
        listeners: t.serverPort ? [{ port: t.serverPort, protocol: 'tcp' }] : [],
      },
      raw: rawOf(t),
    };
  },

  /** The location's tunnels: the account's, on the location's server (by its domain). */
  async inventory(cfg) {
    const [list, known] = await Promise.all([
      listTunnels(cfg, 'inventory'),
      servers(cfg, 'inventory').catch(() => []),
    ]);
    const domain = known.find((s) => s.id === cfg.serverCode)?.domain ?? null;
    return {
      loadBalancers: list
        .filter((t) => !domain || !t.serverDomain || t.serverDomain === domain)
        .map((t) => {
          const v4 = localtonetPublicV4(t);
          return {
            id: String(t.id),
            name: t.title || String(t.id),
            status: isActive(t.status) ? 'started' : 'stopped',
            addresses: v4 ? { v4 } : {},
            createdAt: t.createDate ?? undefined,
          };
        }),
      ips: [],
      flavors: [{ id: LOCALTONET_PLAN.size, label: LOCALTONET_PLAN.label }],
    };
  },

  /** One size, the pricing page's: a started tunnel billed by the hour, traffic not billed. */
  async plans() {
    return [LOCALTONET_PLAN];
  },

  planDestroy: (_cfg, ledger) => orderByKind(ledger, ['lb']),

  /** Idempotent DELETE: 404 → gone; a 204 is confirmed by the next re-issue's 404. */
  async runDestroy(cfg, r) {
    if (r.kind !== 'lb') return { status: 'unresolved' };
    try {
      const res = await ltn(
        cfg,
        'destroy',
        'DELETE',
        `/tunnels/${encodeURIComponent(r.resourceId)}`,
        z.unknown().transform(() => 'accepted' as const),
        undefined,
        [404],
      );
      return res === undefined ? { status: 'confirmed_gone' } : { status: 'delete_requested' };
    } catch (e) {
      if (isProviderNotFound(e)) return { status: 'confirmed_gone' };
      throw e;
    }
  },
};

/**
 * Pay as you go from a prepaid balance: $2 a tunnel a month, billed by the hour
 * ($0.0028) while the tunnel is started, whether or not its agent is connected;
 * traffic "not billed and not capped" with a balance. https://localtonet.com/pricing
 * (read 2026-12-16).
 */
export const LOCALTONET_PLAN: ProviderPlan = {
  size: 'tunnel',
  label: 'TCP tunnel',
  perHour: 0.0028,
  perMonth: 2,
  currency: 'USD',
  traffic: { kind: 'unlimited' },
  bandwidthMbps: null,
  acceptsOutsideNode: null,
  source: 'catalog',
  catalogAsOf: '2026-12-16',
};

/** The tunnel's create body (exported for tests): TCP, the location's server, the node's port. */
export function localtonetTunnelBody(
  cfg: LocaltonetConfig,
  spec: EdgeSpec,
  tpl: LocaltonetTemplateParams,
): Record<string, unknown> {
  return {
    authToken: cfg.agentToken?.token,
    serverCode: cfg.serverCode,
    protocolType: LOCALTONET_TCP,
    ip: tpl.localIp,
    port: spec.listeners[0]?.members[0]?.port,
  };
}
