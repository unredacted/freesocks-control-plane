/**
 * Client data layer for Admin -> Servers (`/api/v1/admin/servers/*`). The only
 * place these API paths are built. Three layers, as in edgesApi.ts:
 *   1. one typed function per route, through `apiClient` (which seals by the
 *      shared policy in envelope.ts);
 *   2. `serverKeys`, the TanStack key tree rooted at ['admin','servers'];
 *   3. `*Query()` wrappers with their polling cadence, plus invalidators.
 *
 * Cadence: the backend is only re-read every ten minutes (the healthcheck) or on
 * an explicit Refresh, so the cached tree is polled gently (60 s).
 */
import { createQueries, createQuery, type QueryClient } from '@tanstack/svelte-query';
import { z } from 'zod';
import { apiClient } from './api';
import {
  ActivationReview,
  DirectTestLink,
  NodeEnrollCodeMinted,
  NodeEnrollCodeView,
  type NodeEnrollCodeRequest,
  AdoptNodeResult,
  NodeIntentList,
  NodeTakeoverView,
  PanelOpList,
  OpView,
  BackendSetupView,
  PlacementValidation,
  NodeRenameList,
  NodeRenameView,
  PortChangeList,
  PortChangeView,
  ProfilePatchPreview,
  ServerSummary,
  ServerTree,
  EgressView,
  ResolverView,
  type EgressBackendStatePatch,
  type ResolverBackendStatePatch,
  type EgressConfigPatch,
  type BackendSetupInput,
  type AddressPatch,
  type AddressWrite,
  type ModeGroupPatch,
  type ModeGroupWrite,
  type ModeTwinRequest,
  type NodeWrite,
  type ProfilePatchApply,
  type ProfilePatchOp,
  type RecoveryAttestation,
  type ServerManageConfig,
} from '../../shared/contracts/servers';

const BASE = '/api/v1/admin/servers';
const slugPath = (slug: string) => `${BASE}/${encodeURIComponent(slug)}`;

export const fetchServerSummary = () => apiClient.get(`${BASE}/summary`, ServerSummary);
export const fetchServerTree = (slug: string) =>
  apiClient.get(`${slugPath(slug)}/tree`, ServerTree);
/** Re-read the backend now; answers the fresh tree. Rate-limited server-side. */
export const refreshServer = (slug: string) =>
  apiClient.post(`${slugPath(slug)}/refresh`, {}, ServerTree);
export const validatePlacements = (slug: string) =>
  apiClient.post(`${slugPath(slug)}/placements/validate`, {}, PlacementValidation);
export const patchServerConfig = (patch: Partial<ServerManageConfig>) =>
  apiClient.patch(`${BASE}/config`, patch, z.object({ changedKeys: z.array(z.string()) }));
/** Set up FCP's "Let FCP manage this backend": both switches on, audited with the backend. */
export const consentToManage = (slug: string) =>
  apiClient.post(
    `${slugPath(slug)}/manage-consent`,
    {},
    z.object({ changedKeys: z.array(z.string()) }),
  );
/** Set up FCP's Done: the first mode a node serves becomes the default (never an empty pool). */
export const pickServedDefault = () =>
  apiClient.post(
    '/api/v1/admin/connection-modes/served-default',
    {},
    z.object({ defaultMode: z.string(), changed: z.boolean(), served: z.boolean() }),
  );

// --- egress routes (docs/servers.md "Egress routes") ---------------------------------------------
export const fetchEgress = () => apiClient.get(`${BASE}/config/egress`, EgressView);
export const patchEgress = (patch: EgressConfigPatch) =>
  apiClient.patch(
    `${BASE}/config/egress`,
    patch,
    z.object({ changedKeys: z.array(z.string()), revision: z.number().nullable() }),
  );
export const setEgressBackendState = (backendId: string, body: EgressBackendStatePatch) =>
  apiClient.patch(
    `${BASE}/config/egress/backends/${encodeURIComponent(backendId)}`,
    body,
    z.object({ state: z.string(), revision: z.number().nullable() }),
  );

// --- the node-local DNS resolver (docs/servers.md "The node-local DNS resolver") ---------------
export const fetchResolver = () => apiClient.get(`${BASE}/config/resolver`, ResolverView);
export const setResolverBackendState = (backendId: string, body: ResolverBackendStatePatch) =>
  apiClient.patch(
    `${BASE}/config/resolver/backends/${encodeURIComponent(backendId)}`,
    body,
    z.object({ state: z.string(), revision: z.number().nullable() }),
  );

// --- writes. Every one answers the op it became (sent once, then looked at). -----------------
const Ok = z.object({ ok: z.literal(true) });
type Patch<T> = Partial<Omit<T, 'restore'>>;

export const fetchOps = (slug: string) => apiClient.get(`${slugPath(slug)}/ops`, PanelOpList);
export const observeOp = (slug: string, id: string) =>
  apiClient.post(`${slugPath(slug)}/ops/${encodeURIComponent(id)}/observe`, {}, OpView);
/** The server makes the fresh read itself; the operator attests the other three. */
export const recoverOp = (
  slug: string,
  id: string,
  attest: Omit<RecoveryAttestation, 'freshReadAt'>,
) => apiClient.post(`${slugPath(slug)}/ops/${encodeURIComponent(id)}/recover`, attest, OpView);

export const createAddress = (slug: string, address: AddressWrite) =>
  apiClient.post(`${slugPath(slug)}/addresses`, address, OpView);
export const updateAddress = (slug: string, uuid: string, fields: AddressPatch) =>
  apiClient.patch(`${slugPath(slug)}/addresses/${encodeURIComponent(uuid)}`, fields, OpView);
export const deleteAddress = (slug: string, uuid: string) =>
  apiClient.delete(`${slugPath(slug)}/addresses/${encodeURIComponent(uuid)}`, OpView);

export const createModeGroup = (slug: string, group: ModeGroupWrite) =>
  apiClient.post(`${slugPath(slug)}/modeGroups`, group, OpView);
export const updateModeGroup = (slug: string, uuid: string, fields: ModeGroupPatch) =>
  apiClient.patch(`${slugPath(slug)}/modeGroups/${encodeURIComponent(uuid)}`, fields, OpView);
export const deleteModeGroup = (slug: string, uuid: string) =>
  apiClient.delete(`${slugPath(slug)}/modeGroups/${encodeURIComponent(uuid)}`, OpView);

export const createNode = (slug: string, node: NodeWrite) =>
  apiClient.post(`${slugPath(slug)}/nodes`, node, OpView);
export const updateNode = (
  slug: string,
  uuid: string,
  fields: Patch<Omit<NodeWrite, 'configProfileUuid'>> & { configProfileUuid?: string },
) => apiClient.patch(`${slugPath(slug)}/nodes/${encodeURIComponent(uuid)}`, fields, OpView);
export const nodeAction = (slug: string, uuid: string, action: 'enable' | 'disable' | 'restart') =>
  apiClient.post(`${slugPath(slug)}/nodes/${encodeURIComponent(uuid)}/${action}`, {}, OpView);
/** `removeOnly`: take the row off the backend and say the process may keep running. */
export const deleteNode = (slug: string, uuid: string, removeOnly: boolean) =>
  apiClient.delete(
    `${slugPath(slug)}/nodes/${encodeURIComponent(uuid)}${removeOnly ? '?removeOnly=1' : ''}`,
    OpView,
  );

export const previewProfilePatch = (slug: string, profileUuid: string, ops: ProfilePatchOp[]) =>
  apiClient.post(
    `${slugPath(slug)}/profiles/${encodeURIComponent(profileUuid)}/preview`,
    { ops },
    ProfilePatchPreview,
  );
/** Apply takes what the preview answered, verbatim. */
export const applyProfilePatch = (
  slug: string,
  profileUuid: string,
  preview: ProfilePatchPreview,
  /** What happens to nodes FCP does not manage that run the touched transports. */
  unmanaged?: 'hold' | 'acknowledge',
) =>
  apiClient.post(
    `${slugPath(slug)}/profiles/${encodeURIComponent(profileUuid)}/apply`,
    {
      ops: preview.ops,
      baseToken: preview.baseToken,
      expectedToken: preview.expectedToken,
      transportUuids: preview.transportUuids,
      ...(unmanaged ? { unmanaged } : {}),
    } satisfies ProfilePatchApply,
    OpView,
  );

/**
 * Stage a previewed port change: nothing is sent until every node that will
 * listen on the port has confirmed its firewall (docs/servers.md).
 */
export const stagePortChange = (
  slug: string,
  profileUuid: string,
  preview: ProfilePatchPreview,
  unmanaged?: 'hold' | 'acknowledge',
) =>
  apiClient.post(
    `${slugPath(slug)}/profiles/${encodeURIComponent(profileUuid)}/port-change`,
    {
      ops: preview.ops,
      baseToken: preview.baseToken,
      expectedToken: preview.expectedToken,
      transportUuids: preview.transportUuids,
      ...(unmanaged ? { unmanaged } : {}),
    } satisfies ProfilePatchApply,
    PortChangeView,
  );
export const fetchPortChanges = (slug: string) =>
  apiClient.get(`${slugPath(slug)}/port-changes`, PortChangeList);
/** An admin confirms the firewall of nodes no role reports for. */
export const acknowledgePortChange = (slug: string, id: string, nodeNames: string[]) =>
  apiClient.post(
    `${slugPath(slug)}/port-changes/${encodeURIComponent(id)}/acknowledge`,
    { nodeNames },
    PortChangeView,
  );
export const cancelPortChange = (slug: string, id: string) =>
  apiClient.post(
    `${slugPath(slug)}/port-changes/${encodeURIComponent(id)}/cancel`,
    {},
    PortChangeView,
  );

/**
 * Rename a node: the backend row, every reference FCP keeps, the Host remarks
 * FCP wrote and members' pins, one step at a time (docs/servers.md).
 */
export const renameNode = (slug: string, uuid: string, name: string) =>
  apiClient.post(
    `${slugPath(slug)}/nodes/${encodeURIComponent(uuid)}/rename`,
    { name },
    NodeRenameView,
  );
/** Try again the Host remarks a rename holds on, once whatever refused them is fixed. */
export const retryRename = (slug: string, id: string) =>
  apiClient.post(`${slugPath(slug)}/renames/${encodeURIComponent(id)}/retry`, {}, NodeRenameView);
export const fetchRenames = (slug: string) =>
  apiClient.get(`${slugPath(slug)}/renames`, NodeRenameList);

/** Adopt a node that already serves members, as it is (live at once). */
export const adoptNode = (
  slug: string,
  body: {
    nodeUuid: string;
    mode: string;
    externallyFronted?: boolean;
    hostUuids?: string[];
    originHostname?: string;
  },
) => apiClient.post(`${slugPath(slug)}/nodes/adopt`, body, AdoptNodeResult);
/** Release the hold a shared change put on nodes FCP does not manage. */
export const releaseHold = (slug: string, holdId: string) =>
  apiClient.post(`${slugPath(slug)}/holds/${encodeURIComponent(holdId)}/release`, {}, Ok);

/** "I have looked at it": clears the edited-elsewhere flag of one profile. */
export const acknowledgeForeignEdit = (slug: string, profileUuid: string) =>
  apiClient.post(
    `${slugPath(slug)}/profiles/${encodeURIComponent(profileUuid)}/acknowledge`,
    {},
    Ok,
  );

// --- the bootstrap contract: setting up a backend, enrolled nodes, activation ---------------------
export const fetchSetup = (slug: string) =>
  apiClient.get(`${slugPath(slug)}/setup`, BackendSetupView);
export const startSetup = (slug: string, input: BackendSetupInput) =>
  apiClient.post(`${slugPath(slug)}/setup`, input, BackendSetupView);

export const fetchIntents = (slug: string) =>
  apiClient.get(`${slugPath(slug)}/nodes/intents`, NodeIntentList);
const intentPath = (slug: string, id: string) =>
  `${slugPath(slug)}/nodes/intents/${encodeURIComponent(id)}`;
export const fetchReview = (slug: string, id: string) =>
  apiClient.get(`${intentPath(slug, id)}/review`, ActivationReview);
export const buildDirectTestLink = (slug: string, id: string) =>
  apiClient.post(`${intentPath(slug, id)}/test-link`, {}, DirectTestLink);
/** A one-line installer code for a new node (shown once; docs/servers.md "Installing a node with one line"). */
export const mintEnrollCode = (slug: string, body: NodeEnrollCodeRequest) =>
  apiClient.post(`${slugPath(slug)}/nodes/enroll-codes`, body, NodeEnrollCodeMinted);
/** Whether that code was used: polled while the dialog waits for the machine. */
export const enrollCodeQuery = (slug: () => string | null, id: () => string | null) =>
  createQuery(() => ({
    queryKey: [...serverKeys.all, 'enrollCode', slug() ?? '', id() ?? ''] as const,
    queryFn: () =>
      apiClient.get(
        `${slugPath(slug()!)}/nodes/enroll-codes/${encodeURIComponent(id()!)}`,
        NodeEnrollCodeView,
      ),
    enabled: !!slug() && !!id(),
    refetchInterval: (q: { state: { data?: { state: string } } }) =>
      q.state.data && q.state.data.state !== 'waiting' ? false : 5_000,
  }));
/** FCP's app check on a direct node, again (it also starts by itself when the machine is ready). */
export const runAppCheck = (slug: string, id: string) =>
  apiClient.post(`${intentPath(slug, id)}/app-check`, {}, z.object({ ok: z.boolean() }));
export const confirmDirect = (slug: string, id: string, binding: DirectTestLink['binding']) =>
  apiClient.post(`${intentPath(slug, id)}/confirm`, { binding }, z.object({ stage: z.string() }));
/** `closeGate`: the approval closes a live node's gate itself (it needs it closed, nothing else). */
export const approveNode = (slug: string, id: string, reviewHash: string, closeGate = false) =>
  apiClient.post(
    `${intentPath(slug, id)}/approve`,
    { reviewHash, ...(closeGate ? { closeGate: true } : {}) },
    z.object({ runId: z.string() }),
  );
export const retireNode = (slug: string, id: string, decision?: { disposition: 'keep-dark' }) =>
  apiClient.post(`${intentPath(slug, id)}/retire`, decision ?? {}, z.object({ stage: z.string() }));
/**
 * Decide an address the node role reported for this node (held, written nowhere
 * until now): approve moves the node (closed for maintenance), reject drops it.
 */
export const decideNodeEndpoint = (
  slug: string,
  id: string,
  approve: boolean,
  /** The held report's `at`, so a newer report is never decided in its place. */
  expectedAt: string,
) =>
  apiClient.post(
    `${intentPath(slug, id)}/endpoint`,
    { approve, expectedAt },
    z.object({ approved: z.boolean() }),
  );
/** Turn down a retirement the node role asked for: the node keeps serving. */
export const rejectRetirement = (slug: string, id: string) =>
  apiClient.post(
    `${intentPath(slug, id)}/reject-retirement`,
    {},
    z.object({ stage: z.literal('rejected') }),
  );
/**
 * Hand an adopted node to the node role (docs/servers.md "Handing an adopted
 * node to the node role"): `machineName` is the inventory host the role runs
 * on. `cancelHandToRole` withdraws it while the role has not enrolled.
 */
const handToRolePath = (slug: string, id: string) =>
  `${slugPath(slug)}/nodes/${encodeURIComponent(id)}/hand-to-role`;
export const handToRole = (slug: string, id: string, machineName: string) =>
  apiClient.post(handToRolePath(slug, id), { machineName }, NodeTakeoverView);
export const cancelHandToRole = (slug: string, id: string) =>
  apiClient.delete(handToRolePath(slug, id), Ok);
/** An adopted node's machine is never run by the role: an admin confirms it is gone. */
export const confirmWiped = (slug: string, id: string) =>
  apiClient.post(`${intentPath(slug, id)}/wiped`, {}, z.object({ stage: z.string() }));
export const finishMaintenance = (slug: string, id: string) =>
  apiClient.post(`${intentPath(slug, id)}/maintenance`, {}, z.object({ ok: z.literal(true) }));
/**
 * A mode the node serves beside its own (docs/servers.md "A node serving an
 * extra mode"): add it, confirm the firewall of a node no role runs, or remove it.
 */
export const extraModeAction = (
  slug: string,
  id: string,
  mode: string,
  action: 'add' | 'firewall-confirmed' | 'remove',
) =>
  apiClient.post(
    `${intentPath(slug, id)}/extra-mode`,
    { mode, action },
    z.object({ state: z.string().nullable() }),
  );

/**
 * A mode's encrypted twin on a backend (docs/servers.md "A mode's encrypted
 * twin"): make a transport of the profile the mode's twin, or take it away.
 * `op` is null when there was nothing to change.
 */
export const modeTwinAction = (slug: string, mode: string, body: ModeTwinRequest) =>
  apiClient.post(
    `${slugPath(slug)}/modes/${encodeURIComponent(mode)}/encrypted-twin`,
    body,
    z.object({ op: OpView.nullable() }),
  );

/**
 * A node's encrypted twin (docs/servers.md "A node serving the encrypted
 * twin"): serve the mode's encrypted transport on this node, or stop.
 */
export const nodeTwinAction = (slug: string, id: string, action: 'add' | 'remove') =>
  apiClient.post(
    `${intentPath(slug, id)}/encrypted-twin`,
    { action },
    z.object({ state: z.string() }),
  );

const ROOT = ['admin', 'servers'] as const;
export const serverKeys = {
  all: ROOT,
  summary: [...ROOT, 'summary'] as const,
  tree: (slug: string) => [...ROOT, 'tree', slug] as const,
  ops: (slug: string) => [...ROOT, 'ops', slug] as const,
  setup: (slug: string) => [...ROOT, 'setup', slug] as const,
  intents: (slug: string) => [...ROOT, 'intents', slug] as const,
  placements: (slug: string) => [...ROOT, 'placements', slug] as const,
  review: (slug: string, id: string) => [...ROOT, 'review', slug, id] as const,
  portChanges: (slug: string) => [...ROOT, 'portChanges', slug] as const,
  renames: (slug: string) => [...ROOT, 'renames', slug] as const,
  egress: [...ROOT, 'egress'] as const,
  resolver: [...ROOT, 'resolver'] as const,
};

/** The egress card; polled gently (a role run or the hourly run moves it). */
export const egressQuery = () =>
  createQuery(() => ({
    queryKey: serverKeys.egress,
    queryFn: fetchEgress,
    refetchInterval: 60_000,
  }));

/** The node DNS card; polled gently (a role run or the hourly run moves it). */
export const resolverQuery = () =>
  createQuery(() => ({
    queryKey: serverKeys.resolver,
    queryFn: fetchResolver,
    refetchInterval: 60_000,
  }));

/** Polled faster while a rename runs. */
export const renamesQuery = (slug: () => string | null) =>
  createQuery(() => ({
    queryKey: serverKeys.renames(slug() ?? ''),
    queryFn: () => fetchRenames(slug()!),
    enabled: !!slug(),
    refetchInterval: (q: { state: { data?: { renames: { state: string }[] } } }) =>
      q.state.data?.renames.some((r) => r.state === 'running') ? 3_000 : 60_000,
  }));

/** Polled faster while a change waits: the role's report confirms it whenever the role runs. */
export const portChangesQuery = (slug: () => string | null) =>
  createQuery(() => ({
    queryKey: serverKeys.portChanges(slug() ?? ''),
    queryFn: () => fetchPortChanges(slug()!),
    enabled: !!slug(),
    refetchInterval: (q: { state: { data?: { changes: { state: string }[] } } }) =>
      q.state.data?.changes.some((c) => c.state === 'waiting' || c.state === 'applying')
        ? 5_000
        : 60_000,
  }));

/** Polled faster while a setup run holds its lease. */
export const setupQuery = (slug: () => string | null) =>
  createQuery(() => ({
    queryKey: serverKeys.setup(slug() ?? ''),
    queryFn: () => fetchSetup(slug()!),
    enabled: !!slug(),
    refetchInterval: (q: { state: { data?: { running: boolean } } }) =>
      q.state.data?.running ? 3_000 : 60_000,
  }));

/**
 * Polled faster while any node is between enrollment and live, or while
 * `watching` (Add a node waits for a node that has not called in yet).
 */
export const intentsQuery = (slug: () => string | null, watching?: () => boolean) =>
  createQuery(() => ({
    queryKey: serverKeys.intents(slug() ?? ''),
    queryFn: () => fetchIntents(slug()!),
    enabled: !!slug(),
    refetchInterval: (q: {
      state: {
        data?: { intents: { stage: string; state: string; twin?: { state: string } | null }[] };
      };
    }) =>
      watching?.() ||
      q.state.data?.intents.some(
        (i) =>
          i.stage !== 'live' ||
          i.state === 'pending' ||
          // An encrypted twin turning on or being removed moves by itself.
          (!!i.twin && i.twin.state !== 'serving'),
      )
        ? 5_000
        : 60_000,
  }));

/** The approval card's review: re-read every 10 s so its blockers follow the node. */
export const reviewQuery = (slug: () => string | null, id: () => string | null) =>
  createQuery(() => ({
    queryKey: serverKeys.review(slug() ?? '', id() ?? ''),
    queryFn: () => fetchReview(slug()!, id()!),
    enabled: !!slug() && !!id(),
    staleTime: 5_000,
    refetchInterval: 10_000,
  }));

/** The mode pools checked against this backend's mode groups (counts and names only); read when `enabled`. */
export const placementCheckQuery = (slug: () => string | null, enabled: () => boolean) =>
  createQuery(() => ({
    queryKey: serverKeys.placements(slug() ?? ''),
    queryFn: () => validatePlacements(slug()!),
    enabled: !!slug() && enabled(),
    staleTime: 30_000,
  }));

export const serverSummaryQuery = () =>
  createQuery(() => ({
    queryKey: serverKeys.summary,
    queryFn: fetchServerSummary,
    staleTime: 30_000,
    refetchInterval: 60_000,
  }));

export const serverTreeQuery = (slug: () => string | null) =>
  createQuery(() => ({
    queryKey: serverKeys.tree(slug() ?? ''),
    queryFn: () => fetchServerTree(slug()!),
    enabled: !!slug(),
    staleTime: 30_000,
    refetchInterval: 60_000,
  }));

/** Open ops are looked at by the server's own cron; the list is polled faster while one is open. */
export const opsQuery = (slug: () => string | null, enabled: () => boolean) =>
  createQuery(() => ({
    queryKey: serverKeys.ops(slug() ?? ''),
    queryFn: () => fetchOps(slug()!),
    enabled: !!slug() && enabled(),
    refetchInterval: (q: { state: { data?: { ops: { open: boolean }[] } } }) =>
      q.state.data?.ops.some((o) => o.open) ? 5_000 : 60_000,
  }));

// --- every backend at once (the Nodes table spans them). Same keys and cadence as the
// one-backend queries above, so a page that reads one backend shares their cache.
const intentsInterval = (q: {
  state: { data?: { intents: { stage: string; state: string }[] } };
}) =>
  q.state.data?.intents.some((i) => i.stage !== 'live' || i.state === 'pending') ? 5_000 : 60_000;

/** The trees of these backends, in the same order. */
export const serverTreesQuery = (slugs: () => readonly string[]) =>
  createQueries(() => ({
    queries: slugs().map((slug) => ({
      queryKey: serverKeys.tree(slug),
      queryFn: () => fetchServerTree(slug),
      staleTime: 30_000,
      refetchInterval: 60_000,
    })),
  }));

/** The enrolled nodes (and holds) of these backends, in the same order. */
export const intentsListsQuery = (slugs: () => readonly string[]) =>
  createQueries(() => ({
    queries: slugs().map((slug) => ({
      queryKey: serverKeys.intents(slug),
      queryFn: () => fetchIntents(slug),
      refetchInterval: intentsInterval,
    })),
  }));

/** The setup of these backends, in the same order. */
export const setupsQuery = (slugs: () => readonly string[]) =>
  createQueries(() => ({
    queries: slugs().map((slug) => ({
      queryKey: serverKeys.setup(slug),
      queryFn: () => fetchSetup(slug),
      refetchInterval: (q: { state: { data?: { running: boolean } } }) =>
        q.state.data?.running ? 3_000 : 60_000,
    })),
  }));

/** The recent changes of these backends, in the same order. */
export const opsListsQuery = (slugs: () => readonly string[]) =>
  createQueries(() => ({
    queries: slugs().map((slug) => ({
      queryKey: serverKeys.ops(slug),
      queryFn: () => fetchOps(slug),
      refetchInterval: (q: { state: { data?: { ops: { open: boolean }[] } } }) =>
        q.state.data?.ops.some((o) => o.open) ? 5_000 : 60_000,
    })),
  }));

export function invalidateServers(qc: QueryClient): void {
  void qc.invalidateQueries({ queryKey: serverKeys.all });
}
