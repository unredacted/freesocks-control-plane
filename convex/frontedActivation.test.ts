// @vitest-environment node
/// <reference types="vite/client" />
/**
 * A FRONTED node from enrollment to members (docs/servers.md "Node
 * lifecycle", docs/edges.md "Guided setup runs"), against the fake backend
 * and fake providers, with the real activation, setup run, rotation,
 * rehearsal, render and mirror code:
 *
 *  - the setup run parks at publish (`node_not_approved`) with nothing
 *    published, the approval over HTTP wakes exactly that run, and the commit
 *    opens the gate: a pinned member goes from `node_gated` to a rendered body
 *    carrying the edge, never the origin;
 *  - a live node's replacement stays a candidate (never in a member body, a
 *    cache or a mirror) through publication, a failed promotion and a
 *    re-approval, and its rehearsal renders the candidates;
 *  - "Protect again" over HTTP (a `reprotect` run): fresh candidates, members
 *    keep the committed delivery throughout, a cancel drops only the
 *    candidates and a failure hands the live origin back;
 *  - ownership vs attempt fencing: wakes and end hooks of an older attempt or
 *    an older run are no-ops;
 *  - the mirror barrier, and the refusals.
 *
 * The node environment is needed for the node-runtime modules (ingress check,
 * front qualification, mirrors). Fixtures are RFC 5737 / `*.example` only.
 */
import { cacheBlob } from './lib/subscriptionBodies.testing';
import { registerRelay } from './lib/edges/testing/fixtures';
import { convexTest, type TestConvex } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import { walkRelayCohorts } from './edgeCohorts';
import { selectionContext } from './edgeRotations';
import { MAX_DESIRED_PUBLISHED, resolveEdgeConfig } from './lib/edgeConfig';
import type { Id } from './_generated/dataModel';
import {
  FIXTURE_PANEL_SLUG,
  adoptL4Edge,
  createAccount,
  insertPanelServer,
  verifyL4Edge,
} from './lib/edges/testing/fixtures';
import { createFakeBackend, type FakeBackend } from './lib/edges/testing/fakeBackend';
import { createFakeUpcloud } from './lib/edges/testing/fakeEdgeWorld';
import { z } from 'zod';
import { __setEdgeProviderForTests } from './lib/edges/providers/registry';
import type { EdgeProvider, EdgeSpec, Ledger, LedgerResource } from './lib/edges/providers/types';
import { jsonRes, mockFetch, routeFetch, type PartialHandler } from './lib/edges/testing/mockFetch';
import { __setStageOpsForTests, type StageOps } from './edgeSetupRuns';
import { __setPlanOpsForTests, ORIGIN_PROBE_ATTEMPTS } from './edgeSetupPlan';
import { __setFrontIngressCheckForTests } from './nodeIntentOps';
import { __setFrontChecker } from './frontQualifyOps';
import { MIRROR_UNAVAILABLE_STUB, __setS3SendForTests, mirrorStub, type S3Op } from './storage';
import { mirrorFormatPath, type MirrorFormat } from '../src/shared/mirrorFormats';

/** The last write of a mirror's object in one format (the `links` one by default). */
function lastPut(
  calls: readonly { op: S3Op }[],
  format: MirrorFormat = 'links',
): { key: string; body: string } {
  const suffix = mirrorFormatPath('', format);
  const put = calls
    .map((c) => c.op)
    .filter(
      (op): op is Extract<S3Op, { kind: 'put' }> =>
        op.kind === 'put' && (suffix ? op.key.endsWith(suffix) : !/\.(?:yaml|json)$/.test(op.key)),
    )
    .at(-1)!;
  return { key: put.key, body: put.body };
}
import { REPAIR_GRACE_MS } from './mirrorUploads';
import { markOf } from './edgeTrust';
import { onSetupRunEnded } from './edgeSetupRuns';
import { publicationAdmission } from './nodeActivation';
import { resolveBuildFor } from './edgeTemplates';
import { signValue } from './lib/cookies';
import { profileTitleValue } from './lib/subscriptionTitle';
import { ActivationReview } from '../src/shared/contracts/servers';
import {
  SetupRunAdmin,
  SetupRunCancelResponse,
  SetupRunCreatedResponse,
} from '../src/shared/contracts/edges';
import {
  defaultLocationRow,
  deliveryBindingOf,
  gateOfNode,
  insertPlanned,
  openMirrorUploads,
} from './lib/edges/testing/reads';

const modules = import.meta.glob('./**/*.*s');
type T = TestConvex<typeof schema>;

beforeEach(() => {
  vi.stubEnv('SESSION_SIGNING_KEY', 'test-sign');
  vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', 'test-admin-sign');
  vi.stubEnv('IP_HASH_SALT', 'test-salt');
  vi.stubEnv('ACCOUNT_ID_PEPPER', 'test-pepper');
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.useRealTimers();
  __setStageOpsForTests(null);
  __setPlanOpsForTests(null);
  __setFrontIngressCheckForTests(null);
  __setFrontChecker(null);
  __setS3SendForTests(null);
});

const NODE = 'node-r';
const NODE_W = 'node-w';
/** The node's public address: what edges dial, never what a member is given. */
const ORIGIN_V4 = '203.0.113.20';
const ORIGIN_W_V4 = '203.0.113.30';
const ORIGIN_W_NAME = 'origin-w.example';
const SINGBOX_UA = 'SFA/1.10.0 (sing-box 1.10.0)';
const LINKS_UA = 'v2rayNG/1.8.29';

const setupInput = {
  profileName: 'FreeSocks-Config',
  modes: [
    {
      slug: 'freedom-reality',
      name: 'Freedom-Reality',
      shape: { transport: 'reality' as const, fronting: 'edge-l4' as const },
      familySlug: 'fam-fronted',
      acceptProxyProtocol: false,
    },
    {
      slug: 'freedom-ws',
      name: 'Freedom-WebSocket',
      shape: { transport: 'ws' as const, fronting: 'edge-l7' as const },
      acceptProxyProtocol: false,
      ws: { path: '/ws', port: 8443 },
    },
  ],
  originDns: null,
  adopt: false,
};

/**
 * A fake L7 adapter in place of the Cloudflare one: one DNS record, then a
 * hostname, recording what the machine asked for (the vendor's wire format is
 * pinned by its contract tests, not here).
 */
function installFakeL7(): {
  seen: Array<{ call: string; hostname?: string; originPort?: number }>;
  uninstall: () => void;
} {
  const seen: Array<{ call: string; hostname?: string; originPort?: number }> = [];
  // The hostname each DNS record was minted for (resource id -> hostname).
  const minted = new Map<string, string>();
  const provider = {
    id: 'cloudflare',
    templateSchema: z.object({}).passthrough(),
    templateFields: [],
    defaultTemplate: {},
    testCredentials: async () => ({ ok: true }),
    planProvision: (_cfg: unknown, spec: EdgeSpec) => {
      seen.push({ call: 'plan', hostname: spec.hostname });
      return [
        {
          id: 'dns',
          kind: 'create_dns_record',
          resourceName: spec.name,
          discoverability: 'by_name',
        },
      ];
    },
    runStep: async (_cfg: unknown, _step: unknown, spec: EdgeSpec) => {
      seen.push({
        call: 'runStep',
        hostname: spec.hostname,
        originPort: spec.listeners[0]?.members[0]?.port,
      });
      const resourceId = `rec-${minted.size + 1}`;
      if (spec.hostname) minted.set(resourceId, spec.hostname);
      return {
        status: 'done',
        resources: [{ kind: 'dns_record', resourceId, ownership: 'created' }],
        addresses: { hostname: spec.hostname },
      };
    },
    discover: async () => ({ status: 'unresolved' }),
    describe: async (_cfg: unknown, ledger: Ledger) => {
      const live = ledger.resources.find(
        (r: LedgerResource) => r.deleteState !== 'confirmed_gone' && minted.has(r.resourceId),
      );
      const hostname = live ? minted.get(live.resourceId) : undefined;
      return {
        state: hostname ? 'active' : 'pending',
        addresses: hostname ? { hostname } : {},
        health: 'unknown',
        readiness: { dns: 'ready', certificate: 'ready' },
      };
    },
    inspect: async () => ({ summary: { addresses: {}, members: [], listeners: [] }, raw: {} }),
    inventory: async () => ({ loadBalancers: [], ips: [], flavors: [] }),
    planDestroy: (_cfg: unknown, ledger: Ledger) =>
      ledger.resources.filter((r: LedgerResource) => r.deleteState !== 'confirmed_gone'),
    runDestroy: async () => ({ status: 'confirmed_gone' }),
  } as unknown as EdgeProvider;
  __setEdgeProviderForTests('cloudflare', provider);
  return { seen, uninstall: () => __setEdgeProviderForTests('cloudflare', null) };
}

// --- driving the scheduler -----------------------------------------------------------------------

/** Run every scheduled function (steps, rotations, reconciles, wakes) until `until` holds. */
async function drive<R>(t: T, read: () => Promise<R>, until: (r: R) => boolean, what: string) {
  for (let i = 0; i < 800; i++) {
    const r = await read();
    if (until(r)) return r;
    await vi.runAllTimersAsync();
    await t.finishInProgressScheduledFunctions();
  }
  const last = (await read()) as {
    stage?: string;
    state?: string;
    need?: unknown;
    events?: unknown[];
  };
  throw new Error(
    `drive: ${what} did not settle: ${JSON.stringify({
      stage: last?.stage,
      state: last?.state,
      need: last?.need,
      events: last?.events?.slice(-6),
    })}`,
  );
}

const intentOf = (t: T, id: Id<'panelNodeIntents'>) => t.run((c) => c.db.get(id)).then((r) => r!);
const setupRun = (t: T, id: Id<'edgeSetupRuns'>) =>
  t.query(internal.edgeSetupRuns.get, { id }).then((r) => r!);
const activationRun = (t: T, id: Id<'panelActivationRuns'>) =>
  t.run((c) => c.db.get(id)).then((r) => r!);
const parked = (r: { state: string; need?: { code: string } }) =>
  r.state === 'needs_you' || ['done', 'done_unbound', 'failed', 'cancelled'].includes(r.state);
/** Settled after an approval: finished, or waiting for something OTHER than the approval. */
const movedOn = (r: { state: string; need?: { code: string } }) =>
  ['done', 'done_unbound', 'failed', 'cancelled'].includes(r.state) ||
  (r.state === 'needs_you' && r.need?.code !== 'node_not_approved');

// --- the world -------------------------------------------------------------------------------------

interface World {
  t: T;
  serverId: Id<'backendServers'>;
  backend: FakeBackend;
  calls: {
    rehearsedEdges: string[][];
    s3: Array<{ op: S3Op; provider: string }>;
    /** Every restore workflow a setup run started (by purpose). */
    restores: string[];
  };
  hooks: {
    /** Runs once before the next rehearsal reads anything (a move while the run is at 7). */
    beforeRehearsal: (() => Promise<void>) | null;
    /** Runs once after the next rehearsal returned (a policy move between 7 and 8). */
    afterRehearsal: (() => Promise<void>) | null;
    /** While set, every rehearsal fails (the run waits at `rehearsal_failed`). */
    holdRehearsal: boolean;
    /** Runs once during the next S3 put (a policy move while an upload is in flight). */
    duringPut: (() => Promise<void>) | null;
    /** While set, the provider refuses every load-balancer create (a provider error). */
    failProviderCreate: boolean;
  };
}

/** Families on (a REALITY mode binds one), one family with a qualified name. */
async function seedFamily(t: T) {
  await t.mutation(internal.sniFamilies.patchConfig, { patch: { enabled: true } });
  await t.mutation(internal.sniFamilies.create, {
    slug: 'fam-fronted',
    label: 'fam-fronted',
    targetAddress: 'decoy-b.example',
    targetPort: 443,
  });
  await t.mutation(internal.sniFamilies.importNames, {
    slug: 'fam-fronted',
    lines: ['decoy-b.example'],
  });
  for (const n of (await t.query(internal.sniFamilies.dueForQualification, {})).names)
    await t.mutation(internal.sniFamilies.recordQualification, {
      id: n.id,
      ok: true,
      tlsVersion: 'TLSv1.3',
      alpn: 'h2',
    });
}

/** The fake backend + UpCloud (after any handler that answers first) as the one global fetch. */
function installFetch(backend: FakeBackend, first: PartialHandler[] = []) {
  const upcloud = createFakeUpcloud();
  mockFetch(routeFetch(...first, backend.handle, upcloud.handle));
  return upcloud;
}

async function world(): Promise<World> {
  vi.useFakeTimers();
  const t = convexTest(schema, modules);
  const serverId = await insertPanelServer(t);
  const backend = createFakeBackend();
  const hooks: World['hooks'] = {
    beforeRehearsal: null,
    afterRehearsal: null,
    holdRehearsal: false,
    duringPut: null,
    failProviderCreate: false,
  };
  installFetch(backend, [
    (c) =>
      hooks.failProviderCreate &&
      new URL(c.url).hostname === 'api.upcloud.com' &&
      c.path === '/1.3/load-balancer' &&
      c.method === 'POST'
        ? jsonRes({ error: { error_code: 'INTERNAL' } }, 500)
        : null,
  ]);
  await t.mutation(internal.seed.seedConnectionModes, {});
  await t.mutation(internal.serverAdmin.patchConfig, { patch: { 'manage.enabled': true } });
  await seedFamily(t);
  const started = await t.mutation(internal.backendSetup.start, {
    backendServerId: serverId,
    input: setupInput,
  });
  await drive(
    t,
    () => t.run((c) => c.db.get(started.setupId)),
    (s) => !!s && !s.claim && (s.state === 'ready' || s.state === 'failed'),
    'backend setup',
  );
  expect((await t.run((c) => c.db.get(started.setupId)))!.state).toBe('ready');
  const calls: World['calls'] = { rehearsedEdges: [], s3: [], restores: [] };
  return { t, serverId, backend, calls, hooks };
}

/** Enroll a node of `mode`, report it applied, and wait for `machine_ready`. */
async function enrollReady(
  w: World,
  opts: { name: string; mode: 'freedom-reality' | 'freedom-ws'; v4: string; hostname?: string },
) {
  const { t, serverId } = w;
  const { intentId } = await t.mutation(internal.nodeIntents.enroll, {
    backendServerId: serverId,
    name: opts.name,
    mode: opts.mode,
    contractVersion: 2,
    observed: {
      management: { address: '192.0.2.20', port: 2222 },
      publicIps: { v4: opts.v4 },
      capabilities: { caddy: opts.mode === 'freedom-ws', ipv6: false },
    },
  });
  await drive(
    t,
    () => intentOf(t, intentId),
    (i) => !i.claim,
    'enrollment',
  );
  let revision = 1;
  if (opts.hostname) {
    // A WebSocket node's origin name (no managed zone here): an FCP-owned setting.
    const r = await t.mutation(internal.nodeIntents.patchSettings, {
      intentId,
      patch: { explicitHostname: opts.hostname },
    });
    revision = r.machineRevision;
    await drive(
      t,
      () => intentOf(t, intentId),
      (i) => !i.claim,
      'the settings reconcile',
    );
  }
  await t.mutation(internal.nodeIntents.applied, {
    intentId,
    appliedRevision: revision,
    nodeStarted: true,
  });
  const intent = await drive(
    t,
    () => intentOf(t, intentId),
    (i) => !i.claim && i.activation.stage === 'machine_ready',
    'machine_ready',
  );
  expect(intent.delivery.disposition).toBe('staged');
  return intentId;
}

/** The probe round "lands" for an L4 standby: two outside vantages + a passing internal shape run. */
async function landPartialEvidence(t: T, edgeId: Id<'edges'>) {
  await t.run(async (ctx) => {
    const edge = (await ctx.db.get(edgeId))!;
    const listener = (await ctx.db.get(edge.listenerId))!;
    const now = Date.now();
    for (const country of ['DE', 'FR']) {
      await ctx.db.insert('probeReachability', {
        targetKind: 'edge',
        targetRef: edgeId as string,
        country,
        source: 'globalping',
        ipVersion: 4,
        addressKind: 'ip',
        probeProtocol: 'tcp',
        port: listener.originPort,
        okCount: 1,
        failCount: 0,
        lastOkAt: now,
        verdict: 'reachable',
        updatedAt: now,
      });
    }
    await ctx.db.insert('probeRuns', {
      targetKind: 'edge',
      targetRef: edgeId as string,
      source: 'internal',
      target: `${edge.addresses.v4}:${listener.originPort}`,
      port: listener.originPort,
      ipVersion: 4,
      addressKind: 'ip',
      probeProtocol: listener.security === 'none' ? 'tcp' : 'tls-sni',
      requestedFamily: 4,
      status: 'finished',
      trigger: 'qualification',
      requestedAt: now,
      finishedAt: now,
      results: [{ country: 'XX', vantageClass: 'datacenter', ok: true }],
    });
  });
}

/**
 * The seams this file uses, and only these: outside probe evidence, the WS
 * origin probe, the external-hop ingress check and the L7 proof's session (no
 * sockets here). Everything else (the qualification credential, the test link
 * the card shows, Host hides, the rehearsal over the backend's real bodies,
 * the rotations, go-live) is the production code.
 */
function installSeams(w: World) {
  const { t } = w;
  const ops: Partial<StageOps> = {
    requestVerificationProbes: async (_ctx, edgeId) => {
      await landPartialEvidence(t, edgeId);
    },
    rehearse: async (ctx, a) => {
      const before = w.hooks.beforeRehearsal;
      w.hooks.beforeRehearsal = null;
      if (before) await before();
      // The production rehearsal, with a record of which edges it rendered.
      const c = await ctx.runQuery(internal.edgeRehearsal.context, {
        relayId: a.relayId,
        darkCohortKeys: a.darkCohortKeys,
        ...(a.activationRunId ? { activationRunId: a.activationRunId } : {}),
        cohorts: await walkRelayCohorts(ctx, a.relayId),
      });
      w.calls.rehearsedEdges.push((c?.published ?? []).map((p) => p.edgeId as string).sort());
      const res = await ctx.runAction(internal.edgeRehearsal.run, a);
      const after = w.hooks.afterRehearsal;
      w.hooks.afterRehearsal = null;
      if (after) await after();
      if (w.hooks.holdRehearsal)
        return {
          ...res,
          ok: false,
          failures: [{ cohortKey: 'hold', format: 'links' as const, reason: 'hold' }],
        };
      return res;
    },
    restoreStart: async (_ctx, a) => {
      w.calls.restores.push(a.purpose);
    },
  };
  __setStageOpsForTests(ops);
  __setPlanOpsForTests({
    // Timers are fake here: a retried probe does not wait for them.
    pause: async () => {},
    probeOrigins: async (_ctx, a) =>
      a.targets.map((tg) => ({
        listenerKey: tg.listenerKey,
        originTransport: {
          scheme: 'https' as const,
          certPublic: true,
          certNames: [tg.originAddress],
          // The probe's strict reading (a decoy answering 404 at `/`): the
          // node's own verified ingress decides for an enrolled node.
          acceptsHostHeader: 'names' as const,
        },
      })),
  });
  __setFrontIngressCheckForTests(async (a) => ({
    resolves: true,
    answers: { v4: [a.expected.v4 ?? ''], v6: [] },
    tlsValid: true,
    certNames: [a.hostname],
    pathProxied: true,
    foreignHostAnswered: true,
  }));
  __setFrontChecker(async () => ({ ok: true, steps: [], checkedAt: Date.now() }));
  __setS3SendForTests(async (provider, op) => {
    w.calls.s3.push({ op, provider: provider.name });
    const during = w.hooks.duringPut;
    w.hooks.duringPut = null;
    if (op.kind === 'put' && during) await during();
  });
}

/** An admin HTTP caller with a full-privilege cookie (Servers and Edges routes). */
async function adminCookie(t: T): Promise<string> {
  const adminUserId = await t.run((ctx) =>
    ctx.db.insert('adminUsers', {
      username: `op-${Math.random().toString(36).slice(2, 6)}`,
      displayName: 'Op',
      isActive: true,
      updatedAt: Date.now(),
    }),
  );
  const sid = `asid-${Math.random().toString(36).slice(2)}`;
  await t.mutation(internal.sessions.create, { sid, kind: 'admin', adminUserId, ttlMs: 3_600_000 });
  return `fs_admin_session=${await signValue(sid, 'test-admin-sign')}`;
}

async function servers(t: T, cookie: string, method: string, path: string, body?: unknown) {
  return t.fetch(`/api/v1/admin/servers/${FIXTURE_PANEL_SLUG}/${path}`, {
    method,
    headers: { cookie, 'content-type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

/** Approve a node over HTTP exactly as the card does: read the review, approve its hash. */
async function approveOverHttp(t: T, cookie: string, intentId: Id<'panelNodeIntents'>) {
  const res = await servers(t, cookie, 'GET', `nodes/intents/${intentId}/review`);
  expect(res.status).toBe(200);
  const review = ActivationReview.parse(await res.json());
  expect(review.blockers).toEqual([]);
  const ok = await servers(t, cookie, 'POST', `nodes/intents/${intentId}/approve`, {
    reviewHash: review.reviewHash,
  });
  expect(ok.status).toBe(200);
  return {
    review,
    runId: (await ok.json()).runId as Id<'panelActivationRuns'>,
  };
}

/** Tick every pending test link exactly as the card would. */
async function tickAll(t: T, runId: Id<'edgeSetupRuns'>) {
  const r = await setupRun(t, runId);
  return t.mutation(internal.edgeSetupRuns.resume, {
    runId,
    confirmations: (r.testLinks ?? []).map((l) => ({
      edgeId: l.edgeId,
      endpoint: l.binding.endpoint,
      listenerRevision: l.binding.listenerRevision,
      configHash: l.binding.configHash,
    })),
  });
}

/** Protect a ready node: plan, create, drive through try_it, park at publish. */
async function protectToPark(
  w: World,
  opts: { nodeName: string; accountId: Id<'edgeProviderAccounts'> },
): Promise<Id<'edgeSetupRuns'>> {
  const { t, serverId } = w;
  const node = (
    await t.run((c) =>
      c.db
        .query('backendNodeInventory')
        .withIndex('by_server', (q) => q.eq('backendServerId', serverId))
        .collect(),
    )
  ).find((n) => n.name === opts.nodeName);
  // The inventory learned the node at enrollment (no manual refresh).
  expect(node).toBeTruthy();
  const plan = await t.action(internal.edgeSetupPlan.plan, {
    backendServerId: serverId,
    nodeUuid: node!.nodeUuid,
  });
  const res = await t.action(internal.edgeSetupPlan.create, {
    backendServerId: serverId,
    nodeUuid: node!.nodeUuid,
    accountId: opts.accountId,
    planHash: plan.planHash,
    approvedHideUuids: [],
  });
  const runId = res.runId as Id<'edgeSetupRuns'>;
  let r = await drive(t, () => setupRun(t, runId), parked, 'setup run');
  if (r.need?.code === 'try_it') {
    // The card's links are real: built from the node's own transport (no Host
    // exists before publication), pointing at the candidate edge, never the origin.
    for (const l of r.testLinks ?? []) {
      expect(l.method).toBe('test_link');
      expect(l.link).toMatch(/^vless:\/\/[0-9a-f-]+@198\.51\.100\.\d+:\d+\?.*security=reality/);
      // The flow the backend gives a REALITY account over raw TCP (Xray refuses any other).
      expect(l.link).toContain('flow=xtls-rprx-vision');
      expect(l.link).not.toContain('203.0.113.');
    }
    await tickAll(t, runId);
    r = await drive(t, () => setupRun(t, runId), parked, 'setup run after the ticks');
  }
  expect([r.stage, r.state, r.need?.code]).toEqual(['publish', 'needs_you', 'node_not_approved']);
  return runId;
}

/** A member whose key is pinned to `node` (one cohort), fetched over the real /sub route. */
async function seedMember(w: World, node: string, token = 'tok_member') {
  const { t, serverId, backend } = w;
  backend.users.push({
    uuid: '77777777-7777-4777-8777-777777777777',
    shortUuid: 'short-member',
    vlessUuid: 'aaaaaaaa-1111-4222-8333-444444444444',
    username: 'member',
    status: 'ACTIVE',
    subscriptionUrl: 'https://panel.example/api/sub/short-member',
  });
  return t.run(async (ctx) => {
    const tierId = await ctx.db.insert('tiers', {
      slug: 'free',
      name: 'Free',
      backend: 'remnawave',
      monthlyTrafficGb: 50,
      deviceLimit: 1,
      hwidLimit: 1,
      hwidEnabled: false,
      trafficStrategy: 'MONTH',
      isDefaultFree: true,
      isActive: true,
      priority: 0,
      expirationDaysAfterMembershipLapse: 0,
      updatedAt: Date.now(),
    });
    const userId = await ctx.db.insert('users', {
      tierId,
      status: 'active',
      supportId: 'SUP-1',
      updatedAt: Date.now(),
    });
    const subId = await ctx.db.insert('subscriptions', {
      userId,
      backend: 'remnawave',
      backendUserId: '77777777-7777-4777-8777-777777777777',
      backendShortId: 'short-member',
      backendServerId: serverId,
      subscriptionUrl: 'https://panel.example/api/sub/short-member',
      subscriptionMirrors: [],
      subToken: token,
      state: 'active',
      pinnedNode: node,
      updatedAt: Date.now(),
    });
    await ctx.db.patch(userId, { currentSubscriptionId: subId });
    return subId;
  });
}

const fetchSub = (t: T, ua = LINKS_UA, token = 'tok_member') =>
  t.fetch(`/api/v1/sub/${token}`, { headers: { 'user-agent': ua } });

/**
 * A tested UpCloud account (L4) and a tested Cloudflare account (L7, the fake
 * adapter). Cloudflare is a DNS provider, so it fronts only when set to DNS and fronting.
 */
async function accounts(t: T) {
  const l4 = await createAccount(t, { provider: 'upcloud', name: 'acct-l4' });
  await t.mutation(internal.edgeProviderAccounts.recordTest, { id: l4, ok: true });
  const l7 = await createAccount(t, {
    provider: 'cloudflare',
    name: 'acct-l7',
    frontsTraffic: true,
  });
  await t.mutation(internal.edgeProviderAccounts.recordTest, { id: l7, ok: true });
  // The zone's encryption mode, as the zone location's check observed it.
  await t.run(async (ctx) => {
    for (const zone of await ctx.db
      .query('edgeLocations')
      .withIndex('by_account', (q) => q.eq('accountId', l7))
      .collect())
      await ctx.db.patch(zone._id, {
        observed: JSON.stringify({ zoneSslMode: 'full' }),
        observedAt: Date.now(),
      });
  });
  return { l4, l7 };
}

async function relayOfRun(t: T, runId: Id<'edgeSetupRuns'>) {
  const r = await setupRun(t, runId);
  return (await t.run((c) => c.db.get(r.relayId!)))!;
}

const gateOf = (t: T, serverId: Id<'backendServers'>, nodeName = NODE) =>
  gateOfNode(t, { backendServerId: serverId, nodeName });

// --- the golden path ------------------------------------------------------------------------------

/** A live freedom-reality node with one member, through the whole golden path. */
async function liveL4(w: World) {
  const { t } = w;
  installSeams(w);
  const accts = await accounts(t);
  const intentId = await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
  const subId = await seedMember(w, NODE);
  const cookie = await adminCookie(t);
  const runId = await protectToPark(w, { nodeName: NODE, accountId: accts.l4 });
  const { runId: actId } = await approveOverHttp(t, cookie, intentId);
  const done = await drive(t, () => setupRun(t, runId), movedOn, 'setup run after approval');
  expect([done.stage, done.state]).toEqual(['done', 'done']);
  const act = await activationRun(t, actId);
  const e1 = act.resources.edgeIds[0] as Id<'edges'>;
  const relayId = done.relayId!;
  return { ...accts, intentId, subId, cookie, runId, actId, e1, relayId };
}

const edgeAddress = (t: T, id: Id<'edges'>) =>
  t.run((c) => c.db.get(id)).then((e) => e!.addresses.v4 ?? e!.addresses.hostname!);

describe('a fronted node goes from enrollment to members', () => {
  test('freedom-reality (L4): parked at publish with nothing published, approved over HTTP, live with the edge', async () => {
    const w = await world();
    const { t, serverId } = w;
    installSeams(w);
    const { l4 } = await accounts(t);
    const intentId = await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
    await seedMember(w, NODE);
    const cookie = await adminCookie(t);

    const runId = await protectToPark(w, { nodeName: NODE, accountId: l4 });
    // Parked, not failed: no publish rotation exists and nothing is published.
    const relay = await relayOfRun(t, runId);
    expect(relay.publishedEdgeIds.filter(Boolean)).toEqual([]);
    const rotations = await t.run((c) =>
      c.db
        .query('edgeRotations')
        .collect()
        .then((rs) => rs.filter((x) => x.relayId === relay._id && x.kind === 'publish')),
    );
    expect(rotations).toEqual([]);
    const held = await setupRun(t, runId);
    expect(held.events.some((e) => e.code === 'publish_held')).toBe(true);
    // The origin's credential is minted in the node's OWN mode, so its body
    // can ever carry this node's transport.
    const binding = await t.query(internal.relayQualification.ensureContext, {
      relayId: relay._id,
    });
    expect(binding?.modeSlug).toBe('freedom-reality');
    expect(held.need?.detail).toBe('machine_ready');
    // The progress view names the enrolled node the approval card calls.
    const view = SetupRunAdmin.parse(
      await t.query(internal.edgeSetupRuns.getForAdmin, { id: runId }),
    );
    expect(view.enrolled).toEqual({
      slug: FIXTURE_PANEL_SLUG,
      intentId: intentId as string,
      stage: 'machine_ready',
    });
    // Members are held off a node that is not live.
    expect((await gateOf(t, serverId)).state).toBe('blocked');
    expect((await fetchSub(t)).status).toBe(503);

    // The approval card: the review shows the standby, and approving wakes the run.
    const { review, runId: actId } = await approveOverHttp(t, cookie, intentId);
    expect(review.shape.listeners).toHaveLength(1);
    expect(review.display.standbys[0]).toMatchObject({ layer: 'l4', accountName: 'acct-l4' });
    const linked = await setupRun(t, runId);
    expect(linked.activationRunId).toBe(actId);
    expect((await activationRun(t, actId)).setupRunId).toBe(runId);

    const done = await drive(t, () => setupRun(t, runId), movedOn, 'setup run after approval');
    expect([done.stage, done.state]).toEqual(['done', 'done']);
    const act = await activationRun(t, actId);
    expect(act.state).toBe('committed');
    const intent = await intentOf(t, intentId);
    expect(intent.delivery.disposition).toBe('live');
    expect(intent.activation.stage).toBe('live');
    expect(intent.approved?.committed.edgeIds.length).toBe(1);
    expect((await gateOf(t, serverId)).state).toBe('open');
    expect(await deliveryBindingOf(t, { backendServerId: serverId, nodeName: NODE })).toBeTruthy();
    // The rehearsal rendered exactly the activation's candidates.
    expect(w.calls.rehearsedEdges.at(-1)).toEqual(act.resources.edgeIds.map(String).sort());

    // The member now gets the rendered body: the edge's PUBLIC address, never the origin.
    const address = await edgeAddress(t, act.resources.edgeIds[0] as Id<'edges'>);
    // Servers shows the address FCP put on the backend at once, not at the next read.
    const cachedHosts = await t.run((c) =>
      c.db
        .query('panelHosts')
        .withIndex('by_server', (q) => q.eq('backendServerId', serverId))
        .collect(),
    );
    expect(cachedHosts.map((h) => h.address)).toContain(address);
    for (const ua of [LINKS_UA, SINGBOX_UA]) {
      const res = await fetchSub(t, ua);
      expect(res.status).toBe(200);
      // A rendered body is titled like every other one: the site's name and the
      // member's connection mode (none stored here: the default, WebSocket).
      expect(res.headers.get('profile-title')).toBe(
        profileTitleValue('FreeSocks · Freedom WebSocket'),
      );
      const body = await res.text();
      expect(body).toContain(address);
      expect(body).not.toContain(ORIGIN_V4);
    }
  });

  test('freedom-ws (L7): an origin probe that got no answer is asked again; one that never answers reads "could not reach the origin", not "cannot carry"', async () => {
    const w = await world();
    const { t, serverId } = w;
    installSeams(w);
    const l7Fake = installFakeL7();
    try {
      const { l4, l7 } = await accounts(t);
      await enrollReady(w, {
        name: NODE_W,
        mode: 'freedom-ws',
        v4: ORIGIN_W_V4,
        hostname: ORIGIN_W_NAME,
      });
      const node = (
        await t.run((c) =>
          c.db
            .query('backendNodeInventory')
            .withIndex('by_server', (q) => q.eq('backendServerId', serverId))
            .collect(),
        )
      ).find((n) => n.name === NODE_W)!;
      let looks = 0;
      let answerFrom = 2;
      let failure = 'timeout';
      __setPlanOpsForTests({
        pause: async () => {},
        probeOrigins: async (_ctx, a) => {
          looks++;
          return a.targets.map((tg) => ({
            listenerKey: tg.listenerKey,
            ...(looks >= answerFrom
              ? {
                  originTransport: {
                    scheme: 'https' as const,
                    certPublic: true,
                    certNames: [tg.originAddress],
                    acceptsHostHeader: 'names' as const,
                  },
                }
              : { originTransport: null, reason: failure }),
          }));
        },
      });
      const plan = () =>
        t.action(internal.edgeSetupPlan.plan, {
          backendServerId: serverId,
          nodeUuid: node.nodeUuid,
        });
      // One dropped look: the second answers and the CDN account is offered.
      let p = await plan();
      expect(looks).toBe(2);
      expect(p.inbounds.find((i) => i.frontable)?.layers).toEqual(['l7']);
      expect(p.accounts.find((a) => a.id === (l7 as string))?.compatible).toBe(true);
      // A load balancer is never offered for a WebSocket node: one reason, for it and each location.
      const lb = p.accounts.find((a) => a.id === (l4 as string))!;
      expect([lb.compatible, lb.reasons]).toEqual([false, ['l4_not_for_websocket']]);
      expect(lb.locations?.map((l) => [l.compatible, l.reasons])).toEqual([
        [false, ['l4_not_for_websocket']],
      ]);
      // No answer at all: asked ORIGIN_PROBE_ATTEMPTS times, then said so.
      looks = 0;
      answerFrom = Infinity;
      p = await plan();
      expect(looks).toBe(ORIGIN_PROBE_ATTEMPTS);
      // Still the transport to protect, with no layer yet: never L4-only.
      const ws = p.inbounds.find((i) => i.frontable)!;
      expect(ws.layers).toEqual([]);
      expect(ws.probeFailed).toBe('timeout');
      const acct = p.accounts.find((a) => a.id === (l7 as string))!;
      expect(acct.compatible).toBe(false);
      expect(acct.reasons).toContain('origin_unreachable');
      expect(acct.reasons).not.toContain('layer_mismatch');
      expect(p.accounts.find((a) => a.id === (l4 as string))?.reasons).toEqual([
        'l4_not_for_websocket',
      ]);
      // An address the probe refuses outright is not asked again, and says so:
      // another look would give the same answer.
      looks = 0;
      failure = 'private_address';
      p = await plan();
      expect(looks).toBe(1);
      const refused = p.accounts.find((a) => a.id === (l7 as string))!;
      expect(refused.reasons).toContain('origin_not_public');
      expect(refused.reasons).not.toContain('origin_unreachable');
    } finally {
      l7Fake.uninstall();
    }
  });

  test('freedom-ws (L7): the loopback WebSocket is frontable at L7 by its origin name, and parks at publish without a tick', async () => {
    const w = await world();
    const { t, serverId } = w;
    installSeams(w);
    const l7Fake = installFakeL7();
    try {
      const { l4, l7 } = await accounts(t);
      const intentId = await enrollReady(w, {
        name: NODE_W,
        mode: 'freedom-ws',
        v4: ORIGIN_W_V4,
        hostname: ORIGIN_W_NAME,
      });
      await seedMember(w, NODE_W);
      // The plan reads the node from its intent: the origin NAME (never the
      // management address) and the ingress that makes the loopback WS frontable.
      const node = (
        await t.run((c) =>
          c.db
            .query('backendNodeInventory')
            .withIndex('by_server', (q) => q.eq('backendServerId', serverId))
            .collect(),
        )
      ).find((n) => n.name === NODE_W)!;
      const plan = await t.action(internal.edgeSetupPlan.plan, {
        backendServerId: serverId,
        nodeUuid: node.nodeUuid,
      });
      expect(plan.originAddress).toBe(ORIGIN_W_NAME);
      expect(plan.enrolled).toBe(true);
      const ws = plan.inbounds.filter((i) => i.frontable);
      expect(ws).toHaveLength(1);
      expect(ws[0]!.layers).toEqual(['l7']);
      expect(plan.accounts.find((a) => a.id === (l7 as string))?.compatible).toBe(true);

      // A load balancer is refused for it, however it is named: the members'
      // server name would be the node's own (docs/edges.md § Layers).
      const l4Location = (await defaultLocationRow(t, l4))!._id;
      const planWith = (picks?: Id<'edgeLocations'>[]) =>
        t.action(internal.edgeSetupPlan.plan, {
          backendServerId: serverId,
          nodeUuid: node.nodeUuid,
          ...(picks ? { picks } : {}),
        });
      expect((await planWith([l4Location])).set?.problems.map((x) => x.reason)).toEqual([
        'l4_not_for_websocket',
      ]);
      for (const named of [
        { picks: [l4Location] },
        { accountId: l4 },
        { locationId: l4Location },
      ]) {
        const shown = await planWith('picks' in named ? named.picks : undefined);
        await expect(
          t.action(internal.edgeSetupPlan.create, {
            backendServerId: serverId,
            nodeUuid: node.nodeUuid,
            ...named,
            planHash: shown.planHash,
            approvedHideUuids: [],
          }),
        ).rejects.toThrow(/edge\.l4_not_for_websocket/);
      }

      const runId = await protectToPark(w, { nodeName: NODE_W, accountId: l7 });
      // Nor can the run switch to one before its address is published.
      await expect(
        t.mutation(internal.edgeSetupRuns.retry, { runId, locationId: l4Location }),
      ).rejects.toThrow(/edge\.l4_not_for_websocket/);
      const parkedRun = await setupRun(t, runId);
      // A WebSocket front node has no direct address: its status says so.
      const att = await t.query(internal.edgeOperator.attention, {});
      expect(
        att.origins.find((o) => o.relayId === (parkedRun.relayId as string))?.status.fronted,
      ).toBe(true);
      // An L7 front is proven by its own session, never ticked by hand.
      expect(parkedRun.testLinks ?? []).toEqual([]);
      expect(parkedRun.listeners.every((l) => l.layer === 'l7' && l.verify === 'verified')).toBe(
        true,
      );
      expect(l7Fake.seen.some((x) => x.call === 'runStep')).toBe(true);

      const cookie = await adminCookie(t);
      const { runId: actId } = await approveOverHttp(t, cookie, intentId);
      const done = await drive(t, () => setupRun(t, runId), movedOn, 'L7 run after approval');
      expect([done.stage, done.state]).toEqual(['done', 'done']);
      expect((await activationRun(t, actId)).state).toBe('committed');
      expect((await gateOf(t, serverId, NODE_W)).state).toBe('open');
      const front = await edgeAddress(
        t,
        (await activationRun(t, actId)).resources.edgeIds[0] as Id<'edges'>,
      );
      // The listener's Host says TLS over the loopback transport's plaintext:
      // without it the backend renders `security=none` and nothing resolves.
      const host = w.backend.hosts.find((h) => String(h.remark).startsWith(`${NODE_W}-`));
      expect(host?.securityLayer).toBe('TLS');
      const res = await fetchSub(t, SINGBOX_UA);
      expect(res.status).toBe(200);
      const body = await res.text();
      expect(body).toContain(front);
      expect(body).not.toContain(ORIGIN_W_V4);

      // Live: Protect again from a load balancer, or one added to its set, is refused.
      const relayId = parkedRun.relayId as Id<'relays'>;
      await expect(
        t.mutation(internal.edgeSetupRuns.reprotect, {
          relayId,
          mode: 'add',
          addPicks: [l4Location],
        }),
      ).rejects.toThrow(/edge\.l4_not_for_websocket/);
      await expect(
        t.mutation(internal.edgeProviderSets.change, { relayId, add: [l4Location] }),
      ).rejects.toThrow(/edge\.l4_not_for_websocket/);
      // One CDN: no backup at another provider, and only a second CDN gives one.
      const reduced = (await t.query(internal.edgeOperator.attention, {})).items.find(
        (i) => i.kind === 'reduced_resilience' && i.relayId === (relayId as string),
      );
      expect(reduced?.code).toBe('second_cdn_needed');
    } finally {
      l7Fake.uninstall();
    }
  });
});

// --- a live node's replacement --------------------------------------------------------------------

describe("a live node's replacement stays a candidate until its commit", () => {
  test('through publication, a failed promotion and a re-approval: never in a member body, a cache or a mirror; its rehearsal renders the candidates', async () => {
    const w = await world();
    const { t, serverId } = w;
    const live = await liveL4(w);
    const e1Address = await edgeAddress(t, live.e1);
    // A mirror the member already holds.
    await t.run(async (ctx) => {
      await ctx.db.insert('mirrorProviders', {
        name: 'p1',
        endpoint: 'https://s3.example',
        bucket: 'b',
        publicUrl: 'https://cdn.example',
        region: 'auto',
        accessKeyId: 'ak',
        secretAccessKey: 'sk',
        isActive: true,
        priority: 0,
        updatedAt: Date.now(),
      });
      await ctx.db.patch(live.subId, {
        subscriptionMirrors: [
          {
            provider: 'p1',
            publicUrl: 'https://cdn.example/mirrors/m1',
            objectPath: 'mirrors/m1',
            status: 'ok',
          },
        ],
      });
    });
    const accountB = await createAccount(t, { provider: 'upcloud', name: 'acct-l4-b' });
    await t.mutation(internal.edgeProviderAccounts.recordTest, { id: accountB, ok: true });

    // A protect run on the live node's origin with ANOTHER account: a shape
    // the committed approval never named. (The origin is handed to the run
    // here; reaching it from the UI is not this test's subject.)
    await t.run((c) => c.db.patch(live.relayId, { setupOwned: true, setupStage: 'provision' }));
    const runId = await protectToPark(w, { nodeName: NODE, accountId: accountB });
    const parked1 = await setupRun(t, runId);
    const e2 = parked1.listeners[0]!.edgeId!;
    expect(e2).not.toBe(live.e1);
    const e2Address = await edgeAddress(t, e2);

    // A live listener whose Host pointer is not a committed edge cannot take a
    // candidate with the gate open: the review asks for maintenance first.
    const listenerId = (await t.run((c) => c.db.get(live.e1)))!.listenerId;
    await t.run((c) => c.db.patch(listenerId, { templateEdgeId: undefined }));
    const isolation = await t.query(internal.nodeActivation.review, { intentId: live.intentId });
    expect(isolation.blockers).toContain('servers.maintenance_required');
    await t.run((c) => c.db.patch(listenerId, { templateEdgeId: live.e1 }));

    // Approve; the candidate is published; the promotion fails (a revision
    // moved between the rehearsal and go-live): the activation is blocked.
    w.hooks.afterRehearsal = () =>
      t.run((c) => c.db.patch(live.intentId, { deliveryRevision: 'moved' })).then(() => {});
    const { runId: act2 } = await approveOverHttp(t, live.cookie, live.intentId);
    expect((await activationRun(t, act2)).resources.edgeIds).toEqual([e2]);
    const blocked = await drive(
      t,
      () => setupRun(t, runId),
      (r) => movedOn(r) || (r.stage === 'go_live' && r.state === 'needs_you'),
      'run to the failed promotion',
    );
    expect(blocked.state).toBe('needs_you');
    expect(blocked.need).toEqual({ code: 'node_not_approved', detail: 'servers.revision_moved' });
    expect((await activationRun(t, act2)).state).toBe('blocked');
    const relay = (await t.run((c) => c.db.get(live.relayId)))!;
    expect(relay.publishedEdgeIds).toContain(e2);
    // The rehearsal rendered the CANDIDATE, not the committed edge members hold.
    expect(w.calls.rehearsedEdges.at(-1)).toEqual([e2 as string]);
    // Members still get the committed edge, and nothing else: body, cache, mirror.
    const intent = await intentOf(t, live.intentId);
    expect(intent.delivery.disposition).toBe('live');
    for (const ua of [LINKS_UA, SINGBOX_UA]) {
      const body = await (await fetchSub(t, ua)).text();
      expect(body).toContain(e1Address);
      expect(body).not.toContain(e2Address);
    }
    const cache = (await t.run((c) => cacheBlob(c.db, live.subId))) ?? '';
    expect(cache).toContain(e1Address);
    expect(cache).not.toContain(e2Address);
    await t.action(internal.storage.refreshMirrorsForSubscription, {
      subscriptionId: live.subId,
      force: true,
    });
    const put = lastPut(w.calls.s3);
    expect(put.body).toContain(e1Address);
    expect(put.body).not.toContain(e2Address);

    // A re-approval is a new candidate: the run returns to the rehearsal (a
    // fresh one), then commits. Only now do members get the replacement.
    const rehearsalsBefore = w.calls.rehearsedEdges.length;
    const { runId: act3 } = await approveOverHttp(t, live.cookie, live.intentId);
    expect((await activationRun(t, act2)).state).toBe('superseded');
    const done = await drive(t, () => setupRun(t, runId), movedOn, 'run after the re-approval');
    expect([done.stage, done.state]).toEqual(['done', 'done']);
    expect(done.events.some((e) => e.code === 'approved' && e.detail === 'back at rehearse')).toBe(
      true,
    );
    expect(w.calls.rehearsedEdges.length).toBeGreaterThan(rehearsalsBefore);
    expect(w.calls.rehearsedEdges.at(-1)).toEqual([e2 as string]);
    expect((await activationRun(t, act3)).state).toBe('committed');
    const member = await t.query(internal.edgeRender.decideForSubscription, {
      subscriptionId: live.subId,
      family: 'other',
    });
    expect(member.kind).toBe('render');
    if (member.kind === 'render')
      expect(member.context.published.map((p) => p.edgeId)).toContain(e2);
    expect((await gateOf(t, serverId)).candidates.edgeIds).toEqual([]);
    // The commit promoted exactly the reviewed delivery snapshot: the new
    // address (the one it replaced drains at go-live, so it is not part of it),
    // and the next review is not mistaken for a new Host.
    const after = await intentOf(t, live.intentId);
    expect([...after.approved!.committed.edgeIds]).toEqual([e2 as string]);
    expect((await activationRun(t, act3)).delivery?.edgeIds).toEqual([e2 as string]);
    // The run still owns what it created; nothing else.
    expect((await activationRun(t, act3)).resources.edgeIds).toEqual([e2 as string]);
    const next = await t.query(internal.nodeActivation.review, { intentId: live.intentId });
    expect(next.blockers).not.toContain('servers.maintenance_required');
  });

  test('a re-protect within the approved shape reaches done without a new approval', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    // The same account and template: the replacement address reuses the approval.
    await t.run((c) => c.db.patch(live.relayId, { setupOwned: true, setupStage: 'provision' }));
    const node = (await t.run((c) => c.db.query('backendNodeInventory').collect())).find(
      (n) => n.name === NODE,
    )!;
    const plan = await t.action(internal.edgeSetupPlan.plan, {
      backendServerId: w.serverId,
      nodeUuid: node.nodeUuid,
    });
    const res = await t.action(internal.edgeSetupPlan.create, {
      backendServerId: w.serverId,
      nodeUuid: node.nodeUuid,
      accountId: live.l4,
      planHash: plan.planHash,
      approvedHideUuids: [],
    });
    const runId = res.runId as Id<'edgeSetupRuns'>;
    let r = await drive(t, () => setupRun(t, runId), parked, 're-protect');
    if (r.need?.code === 'try_it') {
      await tickAll(t, runId);
      r = await drive(t, () => setupRun(t, runId), parked, 're-protect after the ticks');
    }
    expect([r.stage, r.state]).toEqual(['done', 'done']);
    expect(r.activationRunId).toBeUndefined();
    const runs = await t.run((c) => c.db.query('panelActivationRuns').collect());
    expect(runs.filter((x) => x.state === 'committed')).toHaveLength(1);
  });
});

// --- re-protect: its own run kind -------------------------------------------------------------------

/** POST an Edges admin route exactly as the node page does (admin cookie, JSON body). */
async function edgesPost(t: T, cookie: string, path: string, body: unknown = {}) {
  return t.fetch(`/api/v1/admin/edges/${path}`, {
    method: 'POST',
    headers: { cookie, 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
}

/** "Protect again" on the node page: the run it started. */
async function reprotectOverHttp(t: T, cookie: string, relayId: Id<'relays'>) {
  const res = await edgesPost(t, cookie, `relays/${relayId}/reprotect`);
  expect(res.status).toBe(200);
  const created = SetupRunCreatedResponse.parse(await res.json());
  expect(created.stage).toBe('prepare');
  return created.runId as Id<'edgeSetupRuns'>;
}

/** The refusal code of an Edges admin response. */
const errorCode = async (res: Response) =>
  ((await res.json()) as { error: { code: string } }).error.code;

/** What a pinned member's links body holds now: the committed address, never the origin. */
async function memberBody(t: T, committed: string, absent: string[] = []) {
  const res = await fetchSub(t);
  expect(res.status).toBe(200);
  const body = await res.text();
  expect(body).toContain(committed);
  expect(body).not.toContain(ORIGIN_V4);
  for (const a of absent) expect(body).not.toContain(a);
  return body;
}

const relayRow = (t: T, id: Id<'relays'>) => t.run((c) => c.db.get(id)).then((r) => r!);
const bindingOf = (t: T, serverId: Id<'backendServers'>) =>
  deliveryBindingOf(t, { backendServerId: serverId, nodeName: NODE });

/** A re-protect run driven to its first card, with the fresh candidate it provisioned. */
async function reprotectToTryIt(w: World, live: Awaited<ReturnType<typeof liveL4>>) {
  const { t } = w;
  const runId = await reprotectOverHttp(t, live.cookie, live.relayId);
  const r = await drive(t, () => setupRun(t, runId), parked, 're-protect to the card');
  expect([r.stage, r.state, r.need?.code]).toEqual(['try_it', 'needs_you', 'try_it']);
  const e2 = r.listeners[0]!.edgeId!;
  return { runId, run: r, e2, e2Address: await edgeAddress(t, e2) };
}

describe('re-protect a live node (its own run kind)', () => {
  test('within the approved shape, over HTTP: a fresh candidate with a real test link, members keep the committed edge at every step, done without a new approval', async () => {
    const w = await world();
    const { t, serverId } = w;
    const live = await liveL4(w);
    const e1Address = await edgeAddress(t, live.e1);
    await memberBody(t, e1Address);

    const desiredBefore = (await relayRow(t, live.relayId)).desiredPublished;
    const { runId, run, e2, e2Address } = await reprotectToTryIt(w, live);
    const view = SetupRunAdmin.parse(
      await t.query(internal.edgeSetupRuns.getForAdmin, { id: runId }),
    );
    expect(view.kind).toBe('reprotect');
    expect(view.relayId).toBe(live.relayId);
    // A NEW address, never the committed one (no reuse of what members hold).
    expect(e2).not.toBe(live.e1);
    expect(e2Address).not.toBe(e1Address);
    // A real test link for it (a fresh address, so no named-connection retest).
    expect(run.testLinks).toHaveLength(1);
    const link = run.testLinks![0]!;
    expect(link.method).toBe('test_link');
    expect(link.edgeId).toBe(e2);
    expect(link.link).toMatch(/^vless:\/\/[0-9a-f-]+@198\.51\.100\.\d+:\d+\?.*security=reality/);
    expect(link.link).toContain(e2Address);
    expect(link.link).not.toContain(ORIGIN_V4);
    // The origin is owned while the run lasts; members keep exactly what they had.
    expect((await relayRow(t, live.relayId)).setupOwned).toBe(true);
    expect((await gateOf(t, serverId)).state).toBe('open');
    await memberBody(t, e1Address, [e2Address]);

    // After the publish (the committed approval admits a replacement address
    // in its shape), checked as the rehearsal starts.
    let atRehearsal: { body: string; published: Array<Id<'edges'> | null> } | null = null;
    w.hooks.beforeRehearsal = async () => {
      atRehearsal = {
        body: await (await fetchSub(t)).text(),
        published: (await relayRow(t, live.relayId)).publishedEdgeIds,
      };
    };
    await tickAll(t, runId);
    const done = await drive(t, () => setupRun(t, runId), movedOn, 're-protect after the ticks');
    expect([done.stage, done.state]).toEqual(['done', 'done']);
    expect(done.activationRunId).toBeUndefined();
    const seen = atRehearsal as { body: string; published: Array<Id<'edges'> | null> } | null;
    expect(seen?.published).toContain(e2);
    expect(seen?.body).toContain(e1Address);
    expect(seen?.body).not.toContain(ORIGIN_V4);

    // Done: the new address took the old one's place (it drains, as after a
    // Replace), the pool is its old size again, the node is handed back.
    const relay = await relayRow(t, live.relayId);
    expect(relay.publishedEdgeIds.filter(Boolean)).toEqual([e2]);
    expect((await t.run((c) => c.db.get(live.e1)))!.publication).toBe('draining');
    expect(relay.desiredPublished).toBe(desiredBefore);
    expect(relay.setupOwned).toBeUndefined();
    expect(relay.setupStage).toBeUndefined();
    expect(await bindingOf(t, serverId)).toBeTruthy();
    expect((await gateOf(t, serverId)).state).toBe('open');
    await memberBody(t, e2Address, [e1Address]);
    // No new approval was needed: the one committed activation is the original.
    const acts = await t.run((c) => c.db.query('panelActivationRuns').collect());
    expect(acts.map((a) => a.state)).toEqual(['committed']);
    const started = await t.run((c) =>
      c.db
        .query('auditLog')
        .filter((q) => q.eq(q.field('action'), 'edge.setup_run.started'))
        .collect(),
    );
    expect(started.at(-1)?.payload).toMatchObject({ kind: 'reprotect', stage: 'prepare' });
  });

  test('outside the approved shape: parks for the approval, the candidate stays isolated until go-live promotes it', async () => {
    const w = await world();
    const { t, serverId } = w;
    const live = await liveL4(w);
    const e1Address = await edgeAddress(t, live.e1);
    // The node's delivery moved since its commit: the committed approval no
    // longer admits a new address, so the candidate needs a review.
    await t.run((c) => c.db.patch(live.intentId, { deliveryRevision: 'moved' }));

    const { runId, e2, e2Address } = await reprotectToTryIt(w, live);
    await tickAll(t, runId);
    const held = await drive(t, () => setupRun(t, runId), parked, 're-protect to the approval');
    expect([held.stage, held.state, held.need?.code]).toEqual([
      'publish',
      'needs_you',
      'node_not_approved',
    ]);
    expect((await relayRow(t, live.relayId)).publishedEdgeIds).not.toContain(e2);
    await memberBody(t, e1Address, [e2Address]);

    // Approved over HTTP: the candidate publishes, isolated from members.
    let atRehearsal: { body: string; published: Array<Id<'edges'> | null> } | null = null;
    w.hooks.beforeRehearsal = async () => {
      atRehearsal = {
        body: await (await fetchSub(t)).text(),
        published: (await relayRow(t, live.relayId)).publishedEdgeIds,
      };
    };
    const { review, runId: actId } = await approveOverHttp(t, live.cookie, live.intentId);
    expect(review.display.standbys[0]).toMatchObject({ layer: 'l4', accountName: 'acct-l4' });
    expect((await activationRun(t, actId)).resources.edgeIds).toEqual([e2]);
    const done = await drive(t, () => setupRun(t, runId), movedOn, 're-protect after approval');
    expect([done.stage, done.state]).toEqual(['done', 'done']);
    const seen = atRehearsal as { body: string; published: Array<Id<'edges'> | null> } | null;
    expect(seen?.published).toContain(e2);
    expect(seen?.body).toContain(e1Address);
    expect(seen?.body).not.toContain(e2Address);
    expect(seen?.body).not.toContain(ORIGIN_V4);
    expect(w.calls.rehearsedEdges.at(-1)).toEqual([e2 as string]);

    // Promoted at go-live: members get the replacement, which took the old
    // address's place (the old one drains, as after a Replace).
    expect((await activationRun(t, actId)).state).toBe('committed');
    expect((await gateOf(t, serverId)).candidates.edgeIds).toEqual([]);
    await memberBody(t, e2Address, [e1Address]);
    expect((await t.run((c) => c.db.get(live.e1)))!.publication).toBe('draining');
    expect((await relayRow(t, live.relayId)).setupOwned).toBeUndefined();
  });

  test('cancel at the card drops only the candidate: binding, committed edge, gate and members untouched, nothing deleted or restored', async () => {
    const w = await world();
    const { t, serverId } = w;
    const live = await liveL4(w);
    const e1Address = await edgeAddress(t, live.e1);
    const bindingBefore = await bindingOf(t, serverId);
    const { runId, e2, e2Address } = await reprotectToTryIt(w, live);
    // While the run owns the origin, the pool takes no write by hand: the
    // committed address and the run's slot stay where they are.
    for (const path of [`${live.e1}/unpublish`, `relays/${live.relayId}/rebalance`]) {
      const refused = await edgesPost(t, live.cookie, path);
      expect(refused.status).toBe(409);
      expect(await errorCode(refused)).toBe('edge.setup_owned');
    }
    expect((await relayRow(t, live.relayId)).publishedEdgeIds).toContain(live.e1);

    const res = await edgesPost(t, live.cookie, `setup-runs/${runId}/cancel`);
    expect(res.status).toBe(200);
    expect(SetupRunCancelResponse.parse(await res.json())).toEqual({
      ok: true,
      disposition: 'candidates',
    });
    expect((await setupRun(t, runId)).state).toBe('cancelled');
    // The candidate is cancelled for the reconcile destroy; the committed edge stays.
    expect((await t.run((c) => c.db.get(e2)))!.status).toBe('cancelled');
    const e1 = (await t.run((c) => c.db.get(live.e1)))!;
    expect([e1.publication, e1.status]).toEqual(['published', 'active']);
    const relay = await relayRow(t, live.relayId);
    expect(relay.publishedEdgeIds).toContain(live.e1);
    expect(relay.deleting).toBeFalsy();
    expect(relay.restore).toBeUndefined();
    expect(relay.setupOwned).toBeUndefined();
    expect(w.calls.restores).toEqual([]);
    const binding = await bindingOf(t, serverId);
    expect(binding?.state).toBe('active');
    expect(binding?.policyVersion).toBe(bindingBefore?.policyVersion);
    expect((await gateOf(t, serverId)).state).toBe('open');
    expect((await intentOf(t, live.intentId)).delivery.disposition).toBe('live');
    await memberBody(t, e1Address, [e2Address]);
    const cancelled = await t.run((c) =>
      c.db
        .query('auditLog')
        .filter((q) => q.eq(q.field('action'), 'edge.setup_run.cancelled'))
        .collect(),
    );
    expect(cancelled.at(-1)?.payload).toMatchObject({ disposition: 'candidates' });
    // The node is handed back: it can be protected again at once.
    expect((await edgesPost(t, live.cookie, `relays/${live.relayId}/reprotect`)).status).toBe(200);
  });

  test('cancel after the approval drains the published candidate and blocks the activation; the committed delivery stays', async () => {
    const w = await world();
    const { t, serverId } = w;
    const live = await liveL4(w);
    const e1Address = await edgeAddress(t, live.e1);
    await t.run((c) => c.db.patch(live.intentId, { deliveryRevision: 'moved' }));
    const { runId, e2, e2Address } = await reprotectToTryIt(w, live);
    await tickAll(t, runId);
    await drive(t, () => setupRun(t, runId), parked, 're-protect to the approval');
    // The run publishes the approved candidate and then waits at its rehearsal.
    w.hooks.holdRehearsal = true;
    const { runId: actId } = await approveOverHttp(t, live.cookie, live.intentId);
    const held = await drive(t, () => setupRun(t, runId), movedOn, 'run to the held rehearsal');
    expect([held.stage, held.need?.code]).toEqual(['rehearse', 'rehearsal_failed']);
    expect((await relayRow(t, live.relayId)).publishedEdgeIds).toContain(e2);
    expect((await gateOf(t, serverId)).candidates.edgeIds).toEqual([e2 as string]);
    await memberBody(t, e1Address, [e2Address]);

    const res = await edgesPost(t, live.cookie, `setup-runs/${runId}/cancel`);
    expect(res.status).toBe(200);
    expect(SetupRunCancelResponse.parse(await res.json()).disposition).toBe('candidates');
    // The candidate left the pool to drain; the committed edge is untouched.
    const cand = (await t.run((c) => c.db.get(e2)))!;
    expect([cand.publication, cand.status]).toEqual(['draining', 'draining']);
    const relay = await relayRow(t, live.relayId);
    expect(relay.publishedEdgeIds).not.toContain(e2);
    expect(relay.publishedEdgeIds).toContain(live.e1);
    expect(relay.setupOwned).toBeUndefined();
    expect(relay.restore).toBeUndefined();
    expect(w.calls.restores).toEqual([]);
    // The activation it was bound to is blocked; the live node keeps serving.
    const act = await activationRun(t, actId);
    expect([act.state, act.code]).toEqual(['blocked', 'servers.setup_run_cancelled']);
    expect((await intentOf(t, live.intentId)).delivery.disposition).toBe('live');
    expect((await gateOf(t, serverId)).state).toBe('open');
    expect((await bindingOf(t, serverId))?.state).toBe('active');
    await memberBody(t, e1Address, [e2Address]);
  });

  test('a failure leaves the live node live and hands the origin back; retry claims it again', async () => {
    const w = await world();
    const { t, serverId } = w;
    const live = await liveL4(w);
    const e1Address = await edgeAddress(t, live.e1);
    w.hooks.failProviderCreate = true;
    const runId = await reprotectOverHttp(t, live.cookie, live.relayId);
    const failed = await drive(t, () => setupRun(t, runId), parked, 're-protect to the failure');
    expect([failed.stage, failed.state, failed.need?.code]).toEqual([
      'provision',
      'failed',
      'provider_failed',
    ]);
    const relay = await relayRow(t, live.relayId);
    expect(relay.setupOwned).toBeUndefined();
    expect(relay.setupStage).toBeUndefined();
    expect(relay.publishedEdgeIds).toContain(live.e1);
    expect((await bindingOf(t, serverId))?.state).toBe('active');
    expect((await gateOf(t, serverId)).state).toBe('open');
    await memberBody(t, e1Address);

    // Switched off since the failure: the retry does not claim it again.
    await t.run((c) => c.db.patch(live.relayId, { enabled: false }));
    const off = await edgesPost(t, live.cookie, `setup-runs/${runId}/retry`);
    expect(off.status).toBe(409);
    expect(await errorCode(off)).toBe('edge.relay_disabled');
    expect((await relayRow(t, live.relayId)).setupOwned).toBeUndefined();
    await t.run((c) => c.db.patch(live.relayId, { enabled: true }));

    // The provider recovers: retry claims the origin again and carries on.
    w.hooks.failProviderCreate = false;
    const retried = await edgesPost(t, live.cookie, `setup-runs/${runId}/retry`);
    expect(retried.status).toBe(200);
    const owned = await relayRow(t, live.relayId);
    expect([owned.setupOwned, owned.setupStage]).toEqual([true, 'provision']);
    const again = await drive(t, () => setupRun(t, runId), parked, 're-protect after the retry');
    expect([again.stage, again.need?.code]).toEqual(['try_it', 'try_it']);
    expect(again.listeners[0]!.edgeId).not.toBe(live.e1);
    await memberBody(t, e1Address);
  });

  test('refusals: a second run, an unmanaged node and a deleting origin, as HTTP codes', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    const runId = await reprotectOverHttp(t, live.cookie, live.relayId);
    const second = await edgesPost(t, live.cookie, `relays/${live.relayId}/reprotect`);
    expect(second.status).toBe(409);
    expect(await errorCode(second)).toBe('edge.setup_run_active');
    expect((await edgesPost(t, live.cookie, `setup-runs/${runId}/cancel`)).status).toBe(200);
    // A failed run's retry claims the origin again only while nothing else owns it.
    await t.run((c) => c.db.patch(live.relayId, { setupOwned: true }));
    await t.run((c) => c.db.patch(runId, { state: 'failed' }));
    await expect(t.mutation(internal.edgeSetupRuns.retry, { runId })).rejects.toThrow(
      /setup_run_active/,
    );
    await t.run((c) => c.db.patch(live.relayId, { setupOwned: undefined }));
    // Not while the node is being renamed (its rotations would be refused mid-run).
    const renameId = await t.run((c) =>
      c.db.insert('panelNodeRenames', {
        backendServerId: w.serverId,
        nodeUuid: '00000000-0000-4000-8000-000000000001',
        from: NODE,
        to: 'node-renamed',
        relayIds: [live.relayId],
        state: 'running',
        step: 'backend',
        createdAt: Date.now(),
        updatedAt: Date.now(),
      }),
    );
    await t.run((c) => c.db.patch(live.relayId, { renaming: { renameId, since: Date.now() } }));
    const renaming = await edgesPost(t, live.cookie, `relays/${live.relayId}/reprotect`);
    expect(renaming.status).toBe(409);
    expect(await errorCode(renaming)).toBe('edge.panel_op_running');
    await t.run((c) => c.db.patch(live.relayId, { renaming: undefined }));
    // A node the role never enrolled is not protected again from here.
    await t.run((c) => c.db.delete(live.intentId));
    const unmanaged = await edgesPost(t, live.cookie, `relays/${live.relayId}/reprotect`);
    expect(unmanaged.status).toBe(409);
    expect(await errorCode(unmanaged)).toBe('edge.reprotect_not_enrolled');
    // An origin being deleted is gone.
    await t.run((c) => c.db.patch(live.relayId, { deleting: true }));
    const gone = await edgesPost(t, live.cookie, `relays/${live.relayId}/reprotect`);
    expect(gone.status).toBe(404);
    expect(await errorCode(gone)).toBe('not_found');
  });

  test('cancel drops every new address of the run, also one a committed admission already published', async () => {
    const w = await world();
    const { t, serverId } = w;
    const live = await liveL4(w);
    const e1Address = await edgeAddress(t, live.e1);
    const desiredBefore = (await relayRow(t, live.relayId)).desiredPublished;
    const { runId, e2, e2Address } = await reprotectToTryIt(w, live);
    // Within the approved shape the new address is published under the
    // committed admission (no candidate), then the run waits at its rehearsal.
    w.hooks.holdRehearsal = true;
    await tickAll(t, runId);
    const held = await drive(t, () => setupRun(t, runId), parked, 'run to the held rehearsal');
    expect([held.stage, held.need?.code]).toEqual(['rehearse', 'rehearsal_failed']);
    expect((await relayRow(t, live.relayId)).publishedEdgeIds).toContain(e2);
    expect((await gateOf(t, serverId)).candidates.edgeIds).toEqual([]);

    const res = await edgesPost(t, live.cookie, `setup-runs/${runId}/cancel`);
    expect(res.status).toBe(200);
    expect(SetupRunCancelResponse.parse(await res.json()).disposition).toBe('candidates');
    // The run's own address leaves the pool to drain; the committed one stays.
    const dropped = (await t.run((c) => c.db.get(e2)))!;
    expect([dropped.publication, dropped.status]).toEqual(['draining', 'draining']);
    const relay = await relayRow(t, live.relayId);
    expect(relay.publishedEdgeIds.filter(Boolean)).toEqual([live.e1]);
    expect(relay.desiredPublished).toBe(desiredBefore);
    expect(relay.setupOwned).toBeUndefined();
    expect((await bindingOf(t, serverId))?.state).toBe('active');
    await memberBody(t, e1Address, [e2Address]);
  });

  test('a full pool gets room for the new address, and Protect again twice in a row goes live both times', async () => {
    const w = await world();
    const { t, serverId } = w;
    const live = await liveL4(w);
    // Nothing free in the pool: each new address must be given room.
    await t.run((c) => c.db.patch(live.relayId, { desiredPublished: 1 }));
    let current = live.e1;
    for (const round of [1, 2]) {
      const { runId, e2, e2Address } = await reprotectToTryIt(w, live);
      expect((await relayRow(t, live.relayId)).desiredPublished).toBe(2);
      await tickAll(t, runId);
      const done = await drive(t, () => setupRun(t, runId), movedOn, `re-protect ${round}`);
      expect([done.stage, done.state]).toEqual(['done', 'done']);
      // The new address took the old one's place; the room is given back,
      // with no hole left below it (a hole would admit a second publication).
      const relay = await relayRow(t, live.relayId);
      expect(relay.publishedEdgeIds).toEqual([e2]);
      expect((await t.run((c) => c.db.get(e2)))!.poolIndex).toBe(0);
      expect(relay.desiredPublished).toBe(1);
      expect((await t.run((c) => c.db.get(current)))!.publication).toBe('draining');
      expect((await bindingOf(t, serverId))?.state).toBe('active');
      await memberBody(t, e2Address);
      current = e2;
    }
  });

  test('a full pool gets temporary room for the run; a node served through several accounts is protected again from its set', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    // A pool past the cap is not a supported shape: refused.
    const cap = MAX_DESIRED_PUBLISHED;
    const over = Array.from({ length: cap + 1 }, () => live.e1);
    await t.run((c) =>
      c.db.patch(live.relayId, { publishedEdgeIds: over, desiredPublished: cap + 1 }),
    );
    const noRoom = await edgesPost(t, live.cookie, `relays/${live.relayId}/reprotect`);
    expect(noRoom.status).toBe(409);
    expect(await errorCode(noRoom)).toBe('edge.reprotect_no_room');
    expect((await relayRow(t, live.relayId)).setupOwned).toBeFalsy();
    // At the cap, the run's own addresses are room above it, given back later.
    const full = Array.from({ length: cap }, () => live.e1);
    await t.run((c) => c.db.patch(live.relayId, { publishedEdgeIds: full, desiredPublished: cap }));
    const atCap = await edgesPost(t, live.cookie, `relays/${live.relayId}/reprotect`);
    expect(atCap.status).toBe(200);
    expect((await relayRow(t, live.relayId)).desiredPublished).toBe(cap + 1);
    const { runId: first } = (await atCap.json()) as { runId: string };
    await edgesPost(t, live.cookie, `setup-runs/${first}/cancel`);
    await t.run((c) =>
      c.db.patch(live.relayId, { publishedEdgeIds: [live.e1], desiredPublished: 2 }),
    );
    // A second transport served through another account: no longer refused.
    // The run's picks are the node's set; its targets cover both transports.
    await t.run(async (c) => {
      const e1 = (await c.db.get(live.e1))!;
      const l1 = (await c.db.get(e1.listenerId))!;
      const { _id: _l, _creationTime: _lc, ...listener } = l1;
      const l2 = await c.db.insert('relayListeners', { ...listener, listenerKey: 'second' });
      const { _id: _e, _creationTime: _ec, ...edge } = e1;
      const e2 = await c.db.insert('edges', { ...edge, listenerId: l2, accountId: live.l7 });
      await c.db.patch(l2, { templateEdgeId: e2 });
      await c.db.patch(live.relayId, { publishedEdgeIds: [live.e1, e2], desiredPublished: 3 });
    });
    const mixed = await edgesPost(t, live.cookie, `relays/${live.relayId}/reprotect`);
    expect(mixed.status).toBe(200);
    const { runId } = (await mixed.json()) as { runId: string };
    const run = await setupRun(t, runId as Id<'edgeSetupRuns'>);
    const set = (await relayRow(t, live.relayId)).providerSet!.map((p) => p.locationId);
    expect(run.picks!.map((p) => p.locationId)).toEqual(set);
    const firstKey = (await t.run(
      async (c) => (await c.db.get((await c.db.get(live.e1))!.listenerId))!.listenerKey,
    ))!;
    expect(run.listeners.map((l) => l.listenerKey).sort()).toEqual([firstKey, 'second'].sort());
  });

  test('a node not live behind its origin yet is refused: protect it first', async () => {
    const w = await world();
    const { t } = w;
    installSeams(w);
    const { l4 } = await accounts(t);
    await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
    const cookie = await adminCookie(t);
    const runId = await protectToPark(w, { nodeName: NODE, accountId: l4 });
    const relay = await relayOfRun(t, runId);
    expect(relay.bindingDeferred).toBe(true);
    const res = await edgesPost(t, cookie, `relays/${relay._id}/reprotect`);
    expect(res.status).toBe(409);
    expect(await errorCode(res)).toBe('edge.reprotect_not_bound');
    // The first protection is untouched by the refusal.
    expect((await setupRun(t, runId)).state).toBe('needs_you');
  });
});

// --- after a maintenance: approve on the addresses the node has ------------------------------------

describe('after a maintenance, Approve takes the node live on the addresses it has', () => {
  /** Start and Finish maintenance over HTTP, as the node page does. */
  async function maintain(t: T, cookie: string, intentId: Id<'panelNodeIntents'>) {
    const path = `nodes/intents/${intentId}/maintenance`;
    expect((await servers(t, cookie, 'POST', path, { start: true })).status).toBe(200);
    expect((await servers(t, cookie, 'POST', path, {})).status).toBe(200);
    await drive(
      t,
      () => intentOf(t, intentId),
      (i) => !i.claim,
      'the reconcile after maintenance',
    );
  }
  /** What the node owns at its edges: nothing is bought or started by this approval. */
  const owned = (t: T) =>
    t.run(async (c) => ({
      edges: (await c.db.query('edges').collect()).map((e) => e._id as string).sort(),
      setupRuns: (await c.db.query('edgeSetupRuns').collect()).length,
    }));
  const reviewOf = (t: T, intentId: Id<'panelNodeIntents'>) =>
    t.query(internal.nodeActivation.review, { intentId });
  const rekey = (t: T, intentId: Id<'panelNodeIntents'>) =>
    t.run((c) => c.db.patch(intentId, { authRevision: 'auth-moved' }));

  test('with its confirmations current, the approval itself takes it live: nothing bought, no setup run, members served again', async () => {
    const w = await world();
    const { t, serverId } = w;
    const live = await liveL4(w);
    const e1Address = await edgeAddress(t, live.e1);
    await memberBody(t, e1Address);
    const before = await owned(t);
    const rehearsals = w.calls.rehearsedEdges.length;

    await maintain(t, live.cookie, live.intentId);
    const closed = await intentOf(t, live.intentId);
    expect(closed.delivery.disposition).toBe('staged');
    expect(closed.approved).toBeUndefined();
    expect((await gateOf(t, serverId)).state).toBe('blocked');
    expect((await fetchSub(t)).headers.get('x-fcp-delivery')).toBe('node_gated');

    // The card lists the address it keeps and says the approval takes it live itself.
    const { review, runId } = await approveOverHttp(t, live.cookie, live.intentId);
    expect(review.display.atOnce).toBe('kept');
    expect(review.display.standbys.map((s) => s.endpoint)).toEqual([
      expect.stringContaining(e1Address),
    ]);
    // Live in the approval's own transaction: no run waits at publish.
    const after = await intentOf(t, live.intentId);
    expect([after.activation.stage, after.delivery.disposition]).toEqual(['live', 'live']);
    expect(after.approved?.committed.edgeIds).toEqual([live.e1]);
    expect(after.activation.evidence.some((e) => e.kind === 'standbys_verified')).toBe(true);
    expect((await activationRun(t, runId)).state).toBe('committed');
    expect((await gateOf(t, serverId)).state).toBe('open');
    expect(await bindingOf(t, serverId)).toBeTruthy();
    expect(await owned(t)).toEqual(before);
    // Nothing to rehearse: each address's check is what proves it.
    expect(w.calls.rehearsedEdges).toHaveLength(rehearsals);
    await memberBody(t, e1Address);
    const approvals = await t.run((c) =>
      c.db
        .query('auditLog')
        .filter((q) => q.eq(q.field('action'), 'servers.node.approved'))
        .collect(),
    );
    expect(approvals.at(-1)?.payload).toMatchObject({ kept: 1 });
    // Upkeep is admitted again under the new commitment, within its shape.
    const e1 = (await t.run((c) => c.db.get(live.e1)))!;
    const listener = (await t.run((c) => c.db.get(e1.listenerId)))!;
    expect(
      (
        await t.run((ctx) =>
          publicationAdmission(ctx, serverId, NODE, {
            listenerKey: listener.listenerKey,
            accountId: String(live.l4),
            locationId: e1.locationId ? String(e1.locationId) : null,
            templateHash: e1.templateHash ?? null,
          }),
        )
      ).kind,
    ).toBe('committed');
  });

  test('a key change while it was closed still blocks until each address is tried again with the new key', async () => {
    const w = await world();
    const { t, serverId } = w;
    const live = await liveL4(w);
    const before = await owned(t);
    await maintain(t, live.cookie, live.intentId);
    // The node's key moved meanwhile (its digest; Finish's reconcile reads the backend's key).
    await rekey(t, live.intentId);

    const review = await reviewOf(t, live.intentId);
    expect(review.blockers).toContain('servers.standbys_unverified:key_changed');
    // No address is offered as kept: the key it was tried with is gone.
    expect(review.display.standbys).toEqual([]);
    await expect(
      t.mutation(internal.nodeActivation.approve, {
        intentId: live.intentId,
        reviewHash: review.reviewHash,
      }),
    ).rejects.toThrow(/servers\.standbys_unverified/);
    const still = await intentOf(t, live.intentId);
    expect(still.delivery.disposition).toBe('staged');
    expect(still.activation.currentRunId).toBeUndefined();
    expect((await gateOf(t, serverId)).state).toBe('blocked');

    // Tried again with the new key (the node in Edges): the approval follows, still buying nothing.
    await verifyL4Edge(t, live.e1);
    await approveOverHttp(t, live.cookie, live.intentId);
    expect((await intentOf(t, live.intentId)).delivery.disposition).toBe('live');
    expect(await owned(t)).toEqual(before);
    await memberBody(t, await edgeAddress(t, live.e1));
  });

  test('an address that changed since its test asks for a retest; a live node, an unbound origin or one with nothing published keep Protect again', async () => {
    const w = await world();
    const { t, serverId } = w;
    const live = await liveL4(w);
    // Live, no run: nothing is reused (a re-approval of a live node needs its run).
    expect((await reviewOf(t, live.intentId)).blockers).toContain('servers.standbys_missing');

    await maintain(t, live.cookie, live.intentId);
    expect((await reviewOf(t, live.intentId)).blockers).toEqual([]);
    const e1 = (await t.run((c) => c.db.get(live.e1)))!;
    // The provider gave the address another IPv4: its confirmation no longer describes it.
    await t.run((c) =>
      c.db.patch(live.e1, { addresses: { ...e1.addresses, v4: '198.51.100.250' } }),
    );
    expect((await reviewOf(t, live.intentId)).blockers).toContain(
      'servers.standbys_unverified:retest',
    );
    await t.run((c) => c.db.patch(live.e1, { addresses: e1.addresses }));
    expect((await reviewOf(t, live.intentId)).blockers).toEqual([]);

    // The origin no longer bound to the node: nothing of it is reused.
    const binding = (await bindingOf(t, serverId))!;
    await t.run((c) => c.db.patch(binding._id, { state: 'released' }));
    expect((await reviewOf(t, live.intentId)).blockers).toContain('servers.standbys_missing');
    await t.run((c) => c.db.patch(binding._id, { state: binding.state }));

    // An older run superseded before a retry that committed the same address still
    // lists it: the address was committed, so it is reused all the same.
    const committed = await activationRun(t, live.actId);
    const olderId = await t.run((c) => {
      const { _id, _creationTime, ...row } = committed;
      void _id;
      void _creationTime;
      return c.db.insert('panelActivationRuns', { ...row, state: 'superseded' });
    });
    expect((await gateOf(t, serverId)).candidates.edgeIds).toEqual([live.e1]);
    expect((await reviewOf(t, live.intentId)).blockers).toEqual([]);
    await t.run((c) => c.db.delete(olderId));

    // An address that is a candidate of an activation never reached members: not reused.
    await t.run((c) =>
      c.db.patch(live.actId, {
        state: 'superseded',
        resources: { hostUuids: [], edgeIds: [live.e1] },
      }),
    );
    expect((await reviewOf(t, live.intentId)).blockers).toContain('servers.standbys_missing');
  });
});

// --- fencing ----------------------------------------------------------------------------------------

describe('ownership links and attempt fencing', () => {
  test('approve, wake, retry, cancel: the cancel blocks exactly the bound activation; stale wakes and end hooks do nothing', async () => {
    const w = await world();
    const { t, serverId } = w;
    installSeams(w);
    const { l4 } = await accounts(t);
    const intentId = await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
    const cookie = await adminCookie(t);
    const runId = await protectToPark(w, { nodeName: NODE, accountId: l4 });
    w.hooks.holdRehearsal = true;
    const approvedAt = (await setupRun(t, runId)).generation;
    const { runId: actId } = await approveOverHttp(t, cookie, intentId);
    const held = await drive(t, () => setupRun(t, runId), movedOn, 'run to the held rehearsal');
    expect(held.need?.code).toBe('rehearsal_failed');
    expect(held.activationRunId).toBe(actId);
    // A wake of the approval-time attempt is a no-op now.
    expect(
      await t.mutation(internal.edgeSetupRuns.wakeForApproval, {
        setupRunId: runId,
        activationRunId: actId,
        generation: approvedAt,
      }),
    ).toEqual({ acted: false, reason: 'generation' });
    // Retry: a new attempt, the same ownership.
    const before = await setupRun(t, runId);
    await t.mutation(internal.edgeSetupRuns.retry, { runId });
    const again = await drive(t, () => setupRun(t, runId), movedOn, 'run after the retry');
    expect(again.generation).toBe(before.generation + 1);
    expect(again.activationRunId).toBe(actId);
    // An end hook for the replaced attempt does nothing.
    await t.run((ctx) => onSetupRunEnded(ctx, before, before.generation));
    expect((await activationRun(t, actId)).state).toBe('running');
    // An end hook from ANOTHER (older) setup run never touches this activation.
    const older = await t.run(async (ctx) => {
      const id = await ctx.db.insert('edgeSetupRuns', {
        ...(({ _id, _creationTime, ...rest }) => rest)(before),
        state: 'failed',
        generation: 1,
      });
      return (await ctx.db.get(id))!;
    });
    await t.run((ctx) => onSetupRunEnded(ctx, older, 1));
    expect((await activationRun(t, actId)).state).toBe('running');

    // Cancel after the approval: the activation it was bound to is blocked,
    // and the node parks for a fresh approval with nothing served.
    await t.action(internal.edgeSetupRuns.cancel, { runId });
    const act = await activationRun(t, actId);
    expect(act.state).toBe('blocked');
    expect(act.code).toBe('servers.setup_run_cancelled');
    const intent = await intentOf(t, intentId);
    expect(intent.activation.stage).toBe('awaiting_approval');
    expect(intent.activation.currentRunId).toBeUndefined();
    expect(intent.delivery.disposition).toBe('staged');
    expect((await gateOf(t, serverId)).state).toBe('blocked');
  });

  test('a candidate that stops fitting its approval before it publishes blocks the activation: a fresh approval is possible and wakes the run', async () => {
    const w = await world();
    const { t } = w;
    installSeams(w);
    const { l4 } = await accounts(t);
    const intentId = await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
    const cookie = await adminCookie(t);
    const runId = await protectToPark(w, { nodeName: NODE, accountId: l4 });
    const parkedAt = (await setupRun(t, runId)).generation;
    const { runId: actId } = await approveOverHttp(t, cookie, intentId);
    // Before the wake publishes, the standby is moved to another account under it.
    const other = await createAccount(t, { provider: 'upcloud', name: 'acct-l4-other' });
    const edgeId = (await setupRun(t, runId)).listeners[0]!.edgeId!;
    await t.run((c) => c.db.patch(edgeId, { accountId: other }));
    const held = await drive(
      t,
      () => setupRun(t, runId),
      (r) =>
        (r.generation > parkedAt && r.state === 'needs_you') ||
        ['done', 'failed', 'cancelled'].includes(r.state),
      'run to the refused publication',
    );
    expect([held.stage, held.need?.code]).toEqual(['publish', 'node_not_approved']);
    expect((await activationRun(t, actId)).state).toBe('blocked');
    expect((await activationRun(t, actId)).code).toBe('servers.review_stale');
    expect((await intentOf(t, intentId)).activation.stage).toBe('awaiting_approval');
    // The review describes the new shape and can be approved; that approval wakes the run.
    const { runId: act2 } = await approveOverHttp(t, cookie, intentId);
    const done = await drive(t, () => setupRun(t, runId), movedOn, 'run after the re-approval');
    expect([done.stage, done.state]).toEqual(['done', 'done']);
    expect((await activationRun(t, act2)).state).toBe('committed');
  });

  test('an activation superseded while the run rehearses waits for the next approval, which wakes it', async () => {
    const w = await world();
    const { t } = w;
    installSeams(w);
    const { l4 } = await accounts(t);
    const intentId = await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
    const cookie = await adminCookie(t);
    const runId = await protectToPark(w, { nodeName: NODE, accountId: l4 });
    // A maintenance pass on the node while the run is at its rehearsal.
    w.hooks.beforeRehearsal = async () => {
      await t.mutation(internal.nodeIntents.startMaintenance, { intentId });
      await t.mutation(internal.nodeIntents.finishMaintenance, { intentId });
    };
    const { runId: act1 } = await approveOverHttp(t, cookie, intentId);
    const waiting = await drive(
      t,
      () => setupRun(t, runId),
      (r) => movedOn(r) || (r.stage === 'rehearse' && r.state === 'needs_you'),
      'run to the superseded rehearsal',
    );
    expect([waiting.stage, waiting.state, waiting.need?.code]).toEqual([
      'rehearse',
      'needs_you',
      'node_not_approved',
    ]);
    expect((await activationRun(t, act1)).state).toBe('superseded');
    await drive(
      t,
      () => intentOf(t, intentId),
      (i) => !i.claim,
      'the reconcile after maintenance',
    );
    const { runId: act2 } = await approveOverHttp(t, cookie, intentId);
    const done = await drive(t, () => setupRun(t, runId), movedOn, 'run after the next approval');
    expect([done.stage, done.state]).toEqual(['done', 'done']);
    expect((await activationRun(t, act2)).state).toBe('committed');
  });

  test('a cancel at publish when nothing ever reached members removes the origin, and its unused spares are not drained', async () => {
    const w = await world();
    const { t, serverId } = w;
    installSeams(w);
    const { l4 } = await accounts(t);
    await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
    const runId = await protectToPark(w, { nodeName: NODE, accountId: l4 });
    const parkedRun = await setupRun(t, runId);
    expect(parkedRun.stage).toBe('publish');
    const relayId = parkedRun.relayId!;
    const candidates = async () =>
      (await t.query(internal.edgeAdmin.nodeCandidates, { backendServerId: serverId })).nodes.find(
        (n) => n.name === NODE,
      )!;
    // A run is working on it: protected, not a leftover.
    expect(await candidates()).toMatchObject({ leftover: false });
    expect((await candidates()).relaySlug).not.toBeNull();
    // Had the run stopped, the protect sheet would pick the origin up again.
    await t.run((c) => c.db.patch(runId, { state: 'failed' }));
    expect(await candidates()).toMatchObject({ leftover: true });
    await t.run((c) => c.db.patch(runId, { state: parkedRun.state }));
    const spares = (
      await t.run((c) =>
        c.db
          .query('edges')
          .withIndex('by_relay_status', (q) => q.eq('relayId', relayId))
          .collect(),
      )
    ).filter((e) => e.status === 'active');
    expect(spares.length).toBeGreaterThan(0);
    expect(spares.every((e) => e.publishedAt === undefined)).toBe(true);
    const res = await t.action(internal.edgeSetupRuns.cancel, { runId });
    // Nothing to restore and nothing worth keeping: removed, not left half set up.
    expect(res.disposition).toBe('deleted');
    expect(w.calls.restores).toEqual([]);
    expect((await t.run((c) => c.db.get(relayId)))?.deleting).toBe(true);
    for (const e of spares) {
      const after = (await t.run((c) => c.db.get(e._id)))!;
      expect(after.status).toBe('draining');
      expect(after.drainUntil!).toBeLessThanOrEqual(await t.run(async () => Date.now()));
    }
  });

  test('a go-live waiting for a fresh approval can be cancelled; nothing was bound', async () => {
    const w = await world();
    const { t, serverId } = w;
    installSeams(w);
    const { l4 } = await accounts(t);
    const intentId = await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
    const cookie = await adminCookie(t);
    const runId = await protectToPark(w, { nodeName: NODE, accountId: l4 });
    // The candidate goes stale between the rehearsal and go-live.
    w.hooks.afterRehearsal = () =>
      t.run((c) => c.db.patch(intentId, { deliveryRevision: 'moved' })).then(() => {});
    const { runId: actId } = await approveOverHttp(t, cookie, intentId);
    const waiting = await drive(
      t,
      () => setupRun(t, runId),
      (r) => r.stage === 'go_live' && r.state === 'needs_you',
      'run to the stale candidate',
    );
    expect(waiting.need?.code).toBe('node_not_approved');
    expect((await activationRun(t, actId)).state).toBe('blocked');
    const res = await t.action(internal.edgeSetupRuns.cancel, { runId });
    expect(res.disposition).toBe('restore');
    expect((await setupRun(t, runId)).state).toBe('cancelled');
    expect(await deliveryBindingOf(t, { backendServerId: serverId, nodeName: NODE })).toBeNull();
    expect((await gateOf(t, serverId)).state).toBe('blocked');
  });

  test('approve during try_it is refused; an approval that lands before the publish check never parks', async () => {
    const w = await world();
    const { t } = w;
    installSeams(w);
    const { l4 } = await accounts(t);
    const intentId = await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
    const node = (await t.run((c) => c.db.query('backendNodeInventory').collect())).find(
      (n) => n.name === NODE,
    )!;
    const plan = await t.action(internal.edgeSetupPlan.plan, {
      backendServerId: w.serverId,
      nodeUuid: node.nodeUuid,
    });
    const { runId: created } = await t.action(internal.edgeSetupPlan.create, {
      backendServerId: w.serverId,
      nodeUuid: node.nodeUuid,
      accountId: l4,
      planHash: plan.planHash,
      approvedHideUuids: [],
    });
    const runId = created as Id<'edgeSetupRuns'>;
    const tryIt = await drive(t, () => setupRun(t, runId), parked, 'run to try_it');
    expect(tryIt.need?.code).toBe('try_it');
    const review = await t.query(internal.nodeActivation.review, { intentId });
    expect(review.blockers).toContain('servers.standbys_unverified');
    await expect(
      t.mutation(internal.nodeActivation.approve, { intentId, reviewHash: review.reviewHash }),
    ).rejects.toThrow(/standbys_unverified/);
    // The ticks land and the approval follows at once, before the publish step runs.
    await tickAll(t, runId);
    const ready = await t.query(internal.nodeActivation.review, { intentId });
    expect(ready.blockers).toEqual([]);
    const { runId: actId } = await t.mutation(internal.nodeActivation.approve, {
      intentId,
      reviewHash: ready.reviewHash,
    });
    // What the approval named is the shape: an edge of another account is a new review.
    const standby = (await t.run((c) => c.db.get(tryIt.listeners[0]!.edgeId!)))!;
    const listener = (await t.run((c) => c.db.get(standby.listenerId)))!;
    expect(
      await t.run((ctx) =>
        publicationAdmission(ctx, w.serverId, NODE, {
          listenerKey: listener.listenerKey,
          accountId: 'another-account',
          locationId: standby.locationId ? String(standby.locationId) : null,
          templateHash: standby.templateHash ?? null,
        }),
      ),
    ).toEqual({ kind: 'refused', code: 'servers.review_stale' });
    const done = await drive(t, () => setupRun(t, runId), movedOn, 'run after an early approval');
    expect([done.stage, done.state]).toEqual(['done', 'done']);
    expect(done.events.some((e) => e.code === 'publish_held')).toBe(false);
    expect((await activationRun(t, actId)).state).toBe('committed');
  });
});

// --- refusals ---------------------------------------------------------------------------------------

describe('enrollment', () => {
  test('a settings change while the enrollment reconcile runs hands the claim over to the new generation', async () => {
    const w = await world();
    const { t, serverId } = w;
    installSeams(w);
    const { intentId } = await t.mutation(internal.nodeIntents.enroll, {
      backendServerId: serverId,
      name: NODE_W,
      mode: 'freedom-ws',
      contractVersion: 2,
      observed: {
        management: { address: '192.0.2.20', port: 2222 },
        publicIps: { v4: ORIGIN_W_V4 },
        capabilities: { caddy: true, ipv6: false },
      },
    });
    // The operator's origin name lands while the enrollment's reconcile holds the claim.
    expect((await intentOf(t, intentId)).claim).toBeTruthy();
    const { machineRevision } = await t.mutation(internal.nodeIntents.patchSettings, {
      intentId,
      patch: { explicitHostname: ORIGIN_W_NAME },
    });
    const settled = await drive(
      t,
      () => intentOf(t, intentId),
      (i) => !i.claim,
      'the claim',
    );
    expect(settled.machineRevision).toBe(machineRevision);
    await t.mutation(internal.nodeIntents.applied, {
      intentId,
      appliedRevision: machineRevision,
      nodeStarted: true,
    });
    const ready = await drive(
      t,
      () => intentOf(t, intentId),
      (i) => !i.claim && i.activation.stage === 'machine_ready',
      'machine_ready',
    );
    expect(ready.activation.evidence.some((e) => e.kind === 'ingress_verified')).toBe(true);
  });
});

describe('refusals', () => {
  test('keepDirect is refused for an enrolled fronted node at create and at resume', async () => {
    const w = await world();
    const { t, serverId } = w;
    installSeams(w);
    const { l4 } = await accounts(t);
    await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
    const node = (await t.run((c) => c.db.query('backendNodeInventory').collect())).find(
      (n) => n.name === NODE,
    )!;
    const plan = await t.action(internal.edgeSetupPlan.plan, {
      backendServerId: serverId,
      nodeUuid: node.nodeUuid,
    });
    await expect(
      t.action(internal.edgeSetupPlan.create, {
        backendServerId: serverId,
        nodeUuid: node.nodeUuid,
        accountId: l4,
        planHash: plan.planHash,
        approvedHideUuids: [],
        keepDirect: true,
      }),
    ).rejects.toThrow(/keep_direct_enrolled/);
    const runId = await protectToPark(w, { nodeName: NODE, accountId: l4 });
    // The one resume path that could finish unbound (a changed Host review).
    await t.run((c) => c.db.patch(runId, { need: { code: 'review_changed' } }));
    await expect(
      t.mutation(internal.edgeSetupRuns.resume, { runId, keepDirect: true }),
    ).rejects.toThrow(/keep_direct_enrolled/);
    expect((await setupRun(t, runId)).state).toBe('needs_you');
  });

  test('a publication outside the approved shape is refused: another account for a candidate or a committed node', async () => {
    const w = await world();
    const { t, serverId } = w;
    const live = await liveL4(w);
    const e1 = (await t.run((c) => c.db.get(live.e1)))!;
    const listener = (await t.run((c) => c.db.get(e1.listenerId)))!;
    const admission = (
      accountId: string | null,
      templateHash = e1.templateHash ?? null,
      locationId: string | null = e1.locationId ? String(e1.locationId) : null,
    ) =>
      t.run((ctx) =>
        publicationAdmission(ctx, serverId, NODE, {
          listenerKey: listener.listenerKey,
          accountId,
          locationId,
          templateHash,
        }),
      );
    // A replacement address in the committed shape reuses the approval.
    expect((await admission(String(live.l4))).kind).toBe('committed');
    // Another account, location or template needs a review.
    expect(await admission(String(live.l7))).toEqual({
      kind: 'refused',
      code: 'servers.node_not_approved',
    });
    expect(await admission(String(live.l4), undefined, 'another-location')).toEqual({
      kind: 'refused',
      code: 'servers.node_not_approved',
    });
    expect(await admission(String(live.l4), 'another-template')).toEqual({
      kind: 'refused',
      code: 'servers.node_not_approved',
    });
    // Revisions moved since the commit: no publication rides the old approval.
    await t.run((c) => c.db.patch(live.intentId, { deliveryRevision: 'moved' }));
    expect((await admission(String(live.l4))).kind).toBe('refused');
  });
});

describe("an L4 endpoint tick binds to the enrolled node's REALITY key", () => {
  /** The node's REALITY key (or a short id, or a clock bound) moves: its auth digest changes. */
  const rekey = (t: T, intentId: Id<'panelNodeIntents'>) =>
    t.run((c) => c.db.patch(intentId, { authRevision: 'auth-moved' }));

  test('a key move before approval: approval refuses until each address is tried again, then succeeds', async () => {
    const w = await world();
    const { t } = w;
    installSeams(w);
    const accts = await accounts(t);
    const intentId = await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
    await seedMember(w, NODE);
    const cookie = await adminCookie(t);
    // freedom-reality ships dark: the protect review says no member can pick it.
    const inventory = await t.run((c) =>
      c.db
        .query('backendNodeInventory')
        .withIndex('by_server', (q) => q.eq('backendServerId', w.serverId))
        .collect(),
    );
    const plan = await t.action(internal.edgeSetupPlan.plan, {
      backendServerId: w.serverId,
      nodeUuid: inventory.find((n) => n.name === NODE)!.nodeUuid,
    });
    expect(plan.modesOff).toEqual([{ slug: 'freedom-reality', label: null }]);
    const runId = await protectToPark(w, { nodeName: NODE, accountId: accts.l4 });
    const l4 = (await setupRun(t, runId)).listeners
      .filter((l) => l.layer === 'l4')
      .map((l) => l.edgeId as Id<'edges'>);
    expect(l4.length).toBeGreaterThan(0);
    // Ticked and approvable before the key moves.
    expect((await t.query(internal.nodeActivation.review, { intentId })).blockers).toEqual([]);

    await rekey(t, intentId);
    const review = await t.query(internal.nodeActivation.review, { intentId });
    // The review card says why; the refusal keeps its code.
    expect(review.blockers).toContain('servers.standbys_unverified:key_changed');
    await expect(
      t.mutation(internal.nodeActivation.approve, { intentId, reviewHash: review.reviewHash }),
    ).rejects.toThrow(/servers\.standbys_unverified/);
    const stale = (await t.query(internal.edgeOperator.attention, {})).items.filter(
      (i) => i.kind === 'retest_needed',
    );
    expect(stale.map((i) => i.code)).toEqual(l4.map(() => 'reality_key_changed'));
    // The binding a client echoes keeps its shape: the digest is folded in, never shown.
    const binding = (await t.query(internal.edgeVerification.binding, { edgeId: l4[0]! }))!;
    expect(JSON.stringify(binding)).not.toContain('auth-moved');

    // Try it again with the new key: the tick binds to it, and the approval follows.
    for (const e of l4) await verifyL4Edge(t, e);
    const rec = (await t.run((c) => c.db.get(l4[0]!)))!.verification!;
    expect(rec.authRevision).toBe('auth-moved');
    await approveOverHttp(t, cookie, intentId);
    const done = await drive(t, () => setupRun(t, runId), movedOn, 'setup run after approval');
    expect([done.stage, done.state]).toEqual(['done', 'done']);
  });

  test('an L7 front (proven by its own session) is not held by a key move', async () => {
    const w = await world();
    const { t } = w;
    installSeams(w);
    const l7Fake = installFakeL7();
    try {
      const { l7 } = await accounts(t);
      const intentId = await enrollReady(w, {
        name: NODE_W,
        mode: 'freedom-ws',
        v4: ORIGIN_W_V4,
        hostname: ORIGIN_W_NAME,
      });
      await seedMember(w, NODE_W);
      await protectToPark(w, { nodeName: NODE_W, accountId: l7 });
      await rekey(t, intentId);
      const review = await t.query(internal.nodeActivation.review, { intentId });
      expect(review.blockers.filter((b) => b.startsWith('servers.standbys'))).toEqual([]);
    } finally {
      l7Fake.uninstall();
    }
  });

  test('a key move on a LIVE node is drift: it closes exactly as before, and its addresses need the tick again', async () => {
    const w = await world();
    const { t, serverId } = w;
    const live = await liveL4(w);
    expect((await fetchSub(t)).status).toBe(200);
    const intent = (await t.run((c) => c.db.get(live.intentId)))!;
    await t.run((c) =>
      c.db.patch(live.intentId, { claim: { attemptId: 'a-1', expiresAt: Date.now() + 60_000 } }),
    );
    const r = await t.mutation(internal.nodeIntents.observeRevisions, {
      intentId: live.intentId,
      generation: intent.generation,
      attemptId: 'a-1',
      configRevision: intent.configRevision!,
      authRevision: 'auth-moved',
      hostMoved: false,
      ownChange: true,
    });
    expect(r).toEqual({ ok: true, drift: true });
    const after = (await t.run((c) => c.db.get(live.intentId)))!;
    expect(after.delivery.disposition).toBe('unavailable');
    expect(after.maintenance?.reason).toBe('drift');
    expect((await gateOf(t, serverId)).state).toBe('blocked');
    // Members were held off by the drift, as before: the gate, not the tick, answers.
    const res = await fetchSub(t);
    expect(res.status).toBe(503);
    expect(res.headers.get('x-fcp-delivery')).toBe('node_gated');
    // The served address's tick no longer counts under the new key.
    const view = await t.query(internal.edgeVerification.binding, { edgeId: live.e1 });
    expect(view?.verification.current).toBe(false);
  });
});

describe('the operator hears about a node that waits on them', () => {
  test('ready to protect, then waiting for approval, then its dark mode once live, then nothing', async () => {
    const w = await world();
    const { t } = w;
    installSeams(w);
    const accts = await accounts(t);
    const intentId = await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
    const nodeItems = async () =>
      (await t.query(internal.edgeOperator.attention, {})).items.filter((i) =>
        i.kind.startsWith('node_'),
      );
    const ready = await nodeItems();
    expect(ready).toEqual([
      expect.objectContaining({
        id: `node_ready_to_protect:${intentId}`,
        kind: 'node_ready_to_protect',
        action: 'protect_node',
        facts: expect.objectContaining({ serverSlug: FIXTURE_PANEL_SLUG, node: NODE }),
      }),
    ]);
    await seedMember(w, NODE);
    const cookie = await adminCookie(t);
    // freedom-reality ships dark: the protect review says no member can pick it.
    const inventory = await t.run((c) =>
      c.db
        .query('backendNodeInventory')
        .withIndex('by_server', (q) => q.eq('backendServerId', w.serverId))
        .collect(),
    );
    const plan = await t.action(internal.edgeSetupPlan.plan, {
      backendServerId: w.serverId,
      nodeUuid: inventory.find((n) => n.name === NODE)!.nodeUuid,
    });
    expect(plan.modesOff).toEqual([{ slug: 'freedom-reality', label: null }]);
    const runId = await protectToPark(w, { nodeName: NODE, accountId: accts.l4 });
    const viewOf = async () =>
      (await t.query(internal.serverAdmin.intentsView, { backendServerId: w.serverId })).find(
        (i) => i.id === intentId,
      )!;
    // A run in progress is the protection; nothing stopped.
    expect((await viewOf()).protection?.runId).toBe(runId);
    expect((await viewOf()).stoppedRun).toBeNull();
    expect(await nodeItems()).toEqual([
      expect.objectContaining({
        kind: 'node_awaiting_approval',
        code: 'node_not_approved',
        action: 'open_node',
        facts: expect.objectContaining({ runId }),
      }),
    ]);
    // The same run stopped: the page links to it as stopped, not as in progress.
    const parked = (await t.run((c) => c.db.get(runId)))!;
    await t.run((c) =>
      c.db.patch(runId, { state: 'failed', need: { code: 'internal_error', detail: 'x' } }),
    );
    expect((await viewOf()).protection).toBeNull();
    expect((await viewOf()).stoppedRun).toEqual({
      runId,
      stage: parked.stage,
      need: 'internal_error',
    });
    await t.run((c) => c.db.patch(runId, { state: parked.state, need: parked.need }));
    await approveOverHttp(t, cookie, intentId);
    await drive(t, () => setupRun(t, runId), movedOn, 'setup run after approval');
    // Live and protected, yet nobody is given it: the mode is still off.
    expect(await nodeItems()).toEqual([
      expect.objectContaining({
        id: `node_mode_disabled:${intentId}`,
        kind: 'node_mode_disabled',
        action: 'open_modes',
        facts: expect.objectContaining({ mode: 'freedom-reality', node: NODE }),
      }),
    ]);
    const view = await t.query(internal.serverAdmin.intentsView, { backendServerId: w.serverId });
    expect(view.find((i) => i.id === intentId)!.modeEnabled).toBe(false);
    await t.mutation(internal.connectionModes.updateMode, {
      slug: 'freedom-reality',
      enabled: true,
    });
    expect(await nodeItems()).toEqual([]);
    expect(
      (await t.query(internal.serverAdmin.intentsView, { backendServerId: w.serverId })).find(
        (i) => i.id === intentId,
      )!.modeEnabled,
    ).toBe(true);
  });
});

describe('a node approved without a per-listener review uses the locations assigned to it', () => {
  /**
   * A live node whose approval names no per-listener shape (an adopted node,
   * an older review): its shape is what its members are served through now.
   * Place A holds its one address in use; Place B and Place C are two more
   * locations of the same account. `reviewed`: keep the stored review instead.
   */
  async function node(opts: { reviewed?: boolean } = {}) {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    if (!opts.reviewed)
      await t.run(async (c) => {
        const run = (await c.db.get(live.actId))!;
        const review = JSON.parse(run.candidate.review) as Record<string, unknown>;
        delete review.listeners;
        await c.db.patch(run._id, {
          candidate: { ...run.candidate, review: JSON.stringify(review) },
        });
      });
    const e1 = (await t.run((c) => c.db.get(live.e1)))!;
    const listener = (await t.run((c) => c.db.get(e1.listenerId)))!;
    const place = async (zone: string, label: string) =>
      (
        await t.mutation(internal.edgeLocations.create, {
          accountId: live.l4,
          placement: { zone },
          label,
        })
      ).id as Id<'edgeLocations'>;
    const b = await place('aa-bbb1', 'Place B');
    const c = await place('aa-ccc1', 'Place C');
    /** Put a location among the node's own picks (its provider set). */
    const assign = (locationId: Id<'edgeLocations'>) =>
      t.run(async (ctx) => {
        const relay = (await ctx.db.get(live.relayId))!;
        await ctx.db.patch(live.relayId, {
          providerSet: [...(relay.providerSet ?? []), { locationId, addedAt: Date.now() }],
        });
      });
    /** What an address at a location is built with for this node now. */
    const hashAt = (locationId: Id<'edgeLocations'>, accountId = live.l4) =>
      t.run(async (ctx) => {
        const account = (await ctx.db.get(accountId))!;
        const location = (await ctx.db.get(locationId))!;
        return (
          await resolveBuildFor(
            ctx,
            account.provider,
            null,
            account.defaultTemplateId ?? null,
            account._id,
            location,
            null,
          )
        ).hash;
      });
    const admission = async (
      locationId: Id<'edgeLocations'>,
      over: { accountId?: Id<'edgeProviderAccounts'>; templateHash?: string } = {},
    ) => {
      const templateHash = over.templateHash ?? (await hashAt(locationId, over.accountId));
      return t.run((ctx) =>
        publicationAdmission(ctx, w.serverId, NODE, {
          listenerKey: listener.listenerKey,
          accountId: String(over.accountId ?? live.l4),
          locationId: String(locationId),
          templateHash,
        }),
      );
    };
    /** A tested spare of the node at a location, built with what that location builds now. */
    const spareAt = async (locationId: Id<'edgeLocations'>, ipv4: string) => {
      const { edgeId } = await t.mutation(internal.relays.adoptEdge, {
        relayId: live.relayId,
        listenerId: e1.listenerId,
        ipv4,
        accountId: live.l4,
        locationId,
        verified: true,
      });
      const templateHash = await hashAt(locationId);
      await t.run((ctx) => ctx.db.patch(edgeId as Id<'edges'>, { templateHash }));
      // The operator's own test of it, bound to the node as it is now.
      await verifyL4Edge(t, edgeId as Id<'edges'>);
      return edgeId as Id<'edges'>;
    };
    const refused = { kind: 'refused', code: 'servers.node_not_approved' };
    return { w, t, live, e1, listener, b, c, assign, hashAt, admission, spareAt, refused };
  }

  test('an assigned location fits; one nobody assigned, switched off or untrusted by hand does not', async () => {
    const n = await node();
    const { t, b, c } = n;
    // What is served now fits as before.
    expect((await n.admission(n.e1.locationId!)).kind).toBe('committed');
    // Place B is not one of the node's locations yet.
    expect(await n.admission(b)).toEqual(n.refused);
    await n.assign(b);
    expect((await n.admission(b)).kind).toBe('committed');
    // Nobody assigned Place C to this node.
    expect(await n.admission(c)).toEqual(n.refused);
    // Trusted by hand: assigned too, without being one of the picks.
    await t.run((ctx) =>
      ctx.db.patch(c, { qualified: true, qualification: { by: 'admin', at: Date.now() } }),
    );
    expect((await n.admission(c)).kind).toBe('committed');
    // Untrusted by hand, or switched off: not assigned, whatever the picks say.
    await t.run((ctx) => ctx.db.patch(b, { autoQualifyHold: true }));
    expect(await n.admission(b)).toEqual(n.refused);
    await t.run((ctx) => ctx.db.patch(b, { autoQualifyHold: undefined, enabled: false }));
    expect(await n.admission(b)).toEqual(n.refused);
  });

  test('another account or another template still needs a review', async () => {
    const n = await node();
    const { t, b, live } = n;
    await n.assign(b);
    // A location of another account, though assigned to the node.
    const other = await createAccount(t, { provider: 'upcloud', name: 'acct-l4-b' });
    await t.mutation(internal.edgeProviderAccounts.recordTest, { id: other, ok: true });
    const elsewhere = (await defaultLocationRow(t, other))!._id;
    await n.assign(elsewhere);
    expect(await n.admission(elsewhere, { accountId: other })).toEqual(n.refused);
    // An address built with something else than the location builds now.
    expect(await n.admission(b, { templateHash: 'another-template' })).toEqual(n.refused);
    // The address in use was built before a change of what its own location
    // builds: nothing shows the template is the one it serves, so nothing fits.
    await t.run((ctx) => ctx.db.patch(live.e1, { templateHash: 'built-before-an-edit' }));
    expect(await n.admission(b)).toEqual(n.refused);
  });

  test('a node with a stored per-listener review keeps exactly that shape', async () => {
    const n = await node({ reviewed: true });
    await n.assign(n.b);
    expect((await n.admission(n.e1.locationId!)).kind).toBe('committed');
    expect(await n.admission(n.b)).toEqual(n.refused);
  });

  test('a spare in an assigned location is put in use by hand; one in another location is not', async () => {
    const n = await node();
    const { t, live, b, c } = n;
    await n.assign(b);
    await t.run((ctx) => ctx.db.patch(live.relayId, { desiredPublished: 3 }));
    const spare = await n.spareAt(b, '198.51.100.61');
    // A spare in Place C, which is not one of the node's locations. The
    // operator's test of it trusted Place C by hand (that assigns it too), so
    // the operator untrusts it again: nobody assigned it to this node.
    const stray = await n.spareAt(c, '198.51.100.62');
    await t.run((ctx) => ctx.db.patch(c, { qualified: false, autoQualifyHold: true }));
    await expect(
      t.mutation(internal.edgeRotations.start, {
        relayId: live.relayId,
        kind: 'publish',
        trigger: 'manual',
        toEdgeId: stray,
      }),
    ).rejects.toThrow(/not approved for delivery/);
    const started = await t.mutation(internal.edgeRotations.start, {
      relayId: live.relayId,
      kind: 'publish',
      trigger: 'manual',
      toEdgeId: spare,
    });
    expect(started.rotationId).toBeTruthy();
  });

  test('upkeep refills an assigned location that holds no address, and a replace may use it', async () => {
    const n = await node();
    const { t, live, b, e1 } = n;
    await n.assign(b);
    await t.mutation(internal.edgeLocations.setQualified, { id: b, qualified: true });
    await t.mutation(internal.relays.ensureCapacity, { relayId: live.relayId });
    // The hold this node had ("outside what it was approved for") is gone.
    expect(
      await t.query(internal.edgeRotations.upkeepFillRefusal, { relayId: live.relayId }),
    ).toBeNull();
    const select = (kind: 'provision' | 'replace') =>
      t.run(async (ctx) =>
        selectionContext(
          ctx,
          kind === 'provision'
            ? { kind, trigger: 'reconcile', listenerId: e1.listenerId, publishOnDone: true }
            : { kind, trigger: 'manual', listenerId: e1.listenerId },
          (await ctx.db.get(live.relayId))!,
          kind === 'replace' ? e1 : null,
          await resolveEdgeConfig(ctx.db),
        ),
      );
    expect((await select('provision')).account?.locationId).toBe(b);
    const view = (await t.query(internal.edgeProviderSets.view, { relayId: live.relayId }))!;
    expect(view.upkeepHold).toBeNull();
    // A replace of the only address in use stays where it is (its location's
    // last address): both locations fit, and that one would be left empty.
    expect((await select('replace')).account?.locationId).toBe(e1.locationId);
  });
});

describe('automatic work on a live node stays in its approved shape', () => {
  test('a replace or a pool fill picks only an account (or a spare) the node was approved for, else it is refused', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    // A second L4 account, trusted and preferred: outside the committed shape.
    const other = await createAccount(t, { provider: 'upcloud', name: 'acct-l4-b' });
    await t.mutation(internal.edgeProviderAccounts.recordTest, { id: other, ok: true });
    for (const id of [live.l4, other])
      await t.mutation(internal.edgeProviderAccounts.setQualified, { id, qualified: true });
    // (A lower priority number is picked first.)
    await t.run((c) => c.db.patch(other, { priority: -100 }));
    const e1 = (await t.run((c) => c.db.get(live.e1)))!;
    const select = (kind: 'replace' | 'provision') =>
      t.run(async (ctx) => {
        const origin = (await ctx.db.get(live.relayId))!;
        return selectionContext(
          ctx,
          kind === 'replace'
            ? { kind, trigger: 'manual', listenerId: e1.listenerId }
            : { kind, trigger: 'reconcile', listenerId: e1.listenerId, publishOnDone: true },
          origin,
          kind === 'replace' ? e1 : null,
          await resolveEdgeConfig(ctx.db),
        );
      });
    // The preferred account is passed over: only the approved one fits.
    expect((await select('replace')).account?.id).toBe(live.l4);
    expect((await select('provision')).account?.id).toBe(live.l4);
    // A standby provision (not published by the run) is not held to the shape.
    const standby = await t.run(async (ctx) =>
      selectionContext(
        ctx,
        { kind: 'provision', trigger: 'reconcile', listenerId: e1.listenerId },
        (await ctx.db.get(live.relayId))!,
        null,
        await resolveEdgeConfig(ctx.db),
      ),
    );
    // Automatic work stays inside the node's provider set (its picks since go-live).
    expect(standby.account?.id).toBe(live.l4);
    // A pick added to the set is in reach (and preferred here by its priority).
    const otherLocation = (await defaultLocationRow(t, other))!._id;
    await t.run(async (c) => {
      const relay = (await c.db.get(live.relayId))!;
      await c.db.patch(live.relayId, {
        providerSet: [...(relay.providerSet ?? []), { locationId: otherLocation, addedAt: 1 }],
      });
    });
    const inSet = await t.run(async (ctx) =>
      selectionContext(
        ctx,
        { kind: 'provision', trigger: 'reconcile', listenerId: e1.listenerId },
        (await ctx.db.get(live.relayId))!,
        null,
        await resolveEdgeConfig(ctx.db),
      ),
    );
    expect(inSet.account?.id).toBe(other);
    // What the set now lacks (an address at the added pick) is outside what the
    // node was approved for. A fill that goes in use cannot be made there, and
    // one anywhere else could only be a spare: the selection names the approval
    // (it said `pool_reserved`, so upkeep bought nothing and nobody was told why).
    const wantedBefore = (await t.run((c) => c.db.get(live.relayId)))!.desiredPublished;
    await t.mutation(internal.relays.ensureCapacity, { relayId: live.relayId });
    expect(await select('provision')).toMatchObject({
      account: null,
      accountFailure: 'outside_approved_shape',
    });
    expect(await t.query(internal.edgeRotations.upkeepFillRefusal, { relayId: live.relayId })).toBe(
      'outside_approved_shape',
    );
    // A count's fill at that location (`onlyLocationId`) is named the same way:
    // the fitting picks are other locations, so no run is started only to fail.
    const onlyThere = await t.run(async (ctx) =>
      selectionContext(
        ctx,
        {
          kind: 'provision',
          trigger: 'reconcile',
          listenerId: e1.listenerId,
          publishOnDone: true,
          onlyLocationId: otherLocation,
        },
        (await ctx.db.get(live.relayId))!,
        null,
        await resolveEdgeConfig(ctx.db),
      ),
    );
    expect(onlyThere).toMatchObject({ account: null, accountFailure: 'outside_approved_shape' });
    expect(
      await t.query(internal.edgeRotations.upkeepFillRefusal, {
        relayId: live.relayId,
        listenerId: e1.listenerId,
        onlyLocationId: otherLocation,
      }),
    ).toBe('outside_approved_shape');
    const lacking = await t.query(internal.edgeOperator.attention, {});
    expect(lacking.items.find((i) => i.kind === 'pool_below_desired')).toMatchObject({
      code: 'outside_approved_shape',
      action: 'open_relay',
    });
    expect(
      (await t.query(internal.edgeProviderSets.view, { relayId: live.relayId }))!.upkeepHold,
    ).toEqual({ code: 'outside_approved_shape' });
    await t.run((c) => c.db.patch(live.relayId, { desiredPublished: wantedBefore }));
    // (Back to the set the node went live with.)
    await t.run(async (c) => {
      const relay = (await c.db.get(live.relayId))!;
      await c.db.patch(live.relayId, {
        providerSet: (relay.providerSet ?? []).filter((p) => p.locationId !== otherLocation),
      });
    });
    // The approved account gone: nothing fits, and a new review is the way forward.
    await t.run((c) => c.db.patch(live.l4, { enabled: false }));
    expect(await select('replace')).toMatchObject({
      account: null,
      accountFailure: 'outside_approved_shape',
    });
    // An automatic pool fill is refused at the start (no failed rotation every tick).
    await expect(
      t.mutation(internal.edgeRotations.start, {
        relayId: live.relayId,
        kind: 'provision',
        trigger: 'reconcile',
        publishOnDone: true,
        listenerId: e1.listenerId,
      }),
    ).rejects.toThrow(/approved for/);
    const rotations = await t.run((c) =>
      c.db
        .query('edgeRotations')
        .withIndex('by_relay', (q) => q.eq('relayId', live.relayId))
        .collect(),
    );
    expect(rotations.every((r) => r.trigger !== 'reconcile')).toBe(true);
    // Where the result is published the approval is checked again: an edge
    // outside the shape (here an import from the other account) stays a
    // standby and the pool is untouched.
    const spare = await t.mutation(internal.relays.adoptEdge, {
      relayId: live.relayId,
      listenerId: e1.listenerId,
      ipv4: '198.51.100.88',
      verified: true,
      accountId: other,
    });
    const before = (await t.run((c) => c.db.get(live.relayId)))!;
    const rotationId = await t.run((ctx) =>
      ctx.db.insert('edgeRotations', {
        relayId: live.relayId,
        kind: 'provision',
        trigger: 'reconcile',
        publishOnDone: true,
        burn: false,
        force: false,
        toEdgeId: spare.edgeId as Id<'edges'>,
        listenerId: e1.listenerId,
        phase: 'publishing',
        stepVersion: 1,
        cancelRequested: false,
        hostPlan: [],
        flipAttempts: 0,
        rollbackAttempts: 0,
        pollAttempts: 0,
        events: [],
        startedAt: Date.now(),
        updatedAt: Date.now(),
      }),
    );
    await t.run((c) => c.db.patch(live.relayId, { activeRotationId: rotationId }));
    const res = await t.mutation(internal.edgeRotations.applyPublish, {
      rotationId,
      stepVersion: 1,
    });
    expect(res).toMatchObject({ ok: true, poolIndex: null });
    const after = (await t.run((c) => c.db.get(live.relayId)))!;
    expect(after.publishedEdgeIds).toEqual(before.publishedEdgeIds);
    expect(after.standbyEdgeIds).toContain(spare.edgeId);
    const rot = (await t.run((c) => c.db.get(rotationId)))!;
    expect(rot.events.map((e) => e.code)).toContain('outside_approved_shape');
    await t.run((c) => c.db.patch(live.relayId, { activeRotationId: undefined }));

    // A REPLACE whose new edge lands outside the shape keeps its target served:
    // nothing was swapped, so the finalize drains nothing and records no rotation.
    const replaceId = await t.run((ctx) =>
      ctx.db.insert('edgeRotations', {
        relayId: live.relayId,
        kind: 'replace',
        trigger: 'detector',
        burn: true,
        force: false,
        targetEdgeId: live.e1,
        toEdgeId: spare.edgeId as Id<'edges'>,
        listenerId: e1.listenerId,
        phase: 'publishing',
        stepVersion: 1,
        cancelRequested: false,
        hostPlan: [],
        flipAttempts: 0,
        rollbackAttempts: 0,
        pollAttempts: 0,
        events: [],
        startedAt: Date.now(),
        updatedAt: Date.now(),
      }),
    );
    await t.run((c) => c.db.patch(live.relayId, { activeRotationId: replaceId }));
    expect(
      await t.mutation(internal.edgeRotations.applyPublish, {
        rotationId: replaceId,
        stepVersion: 1,
      }),
    ).toMatchObject({ ok: true, poolIndex: null });
    expect(
      await t.mutation(internal.edgeRotations.finalize, { rotationId: replaceId, stepVersion: 2 }),
    ).toEqual({ ok: true });
    const target = (await t.run((c) => c.db.get(live.e1)))!;
    expect([target.publication, target.status, target.burnedAt]).toEqual([
      'published',
      'active',
      undefined,
    ]);
    expect((await t.run((c) => c.db.get(live.relayId)))!.publishedEdgeIds).toEqual(
      before.publishedEdgeIds,
    );
    const rotated = await t.run((ctx) =>
      ctx.db
        .query('auditLog')
        .filter((q) => q.eq(q.field('action'), 'edge.rotated'))
        .collect(),
    );
    expect(
      rotated.some((a) => (a.payload as { rotationId?: string }).rotationId === replaceId),
    ).toBe(false);

    // Pool upkeep's direct standby publish holds the spare to the shape too:
    // with a free slot, the out-of-shape spare stays a spare...
    await t.run((c) => c.db.patch(live.relayId, { desiredPublished: 2 }));
    expect(
      await t.mutation(internal.edgeReconcileMutations.publishStandby, {
        relayId: live.relayId,
        candidates: [spare.edgeId as Id<'edges'>],
      }),
    ).toEqual({ published: false, rotationId: null, awaitingVerification: false, ready: false });
    expect((await t.run((c) => c.db.get(spare.edgeId as Id<'edges'>)))!.publication).toBe(
      'unpublished',
    );
    // ...and the same spare in the approved shape is published.
    await t.run((c) =>
      c.db.patch(spare.edgeId as Id<'edges'>, {
        accountId: live.l4,
        locationId: e1.locationId,
        placeKey: e1.placeKey,
        placement: e1.placement,
        templateHash: e1.templateHash,
      }),
    );
    await t.run((c) => c.db.patch(live.l4, { enabled: true }));
    // (The account change moved the endpoint's configuration: confirm it again.)
    await verifyL4Edge(t, spare.edgeId as Id<'edges'>);
    expect(
      await t.mutation(internal.edgeReconcileMutations.publishStandby, {
        relayId: live.relayId,
        candidates: [spare.edgeId as Id<'edges'>],
      }),
    ).toMatchObject({ published: true });
  });
});

// --- the mirror barrier -----------------------------------------------------------------------------

describe('the mirror barrier', () => {
  async function withMirrorProvider(t: T) {
    await t.run((ctx) =>
      ctx.db.insert('mirrorProviders', {
        name: 'p1',
        endpoint: 'https://s3.example',
        bucket: 'b',
        publicUrl: 'https://cdn.example',
        region: 'auto',
        accessKeyId: 'ak',
        secretAccessKey: 'sk',
        isActive: true,
        priority: 0,
        updatedAt: Date.now(),
      }),
    );
  }

  test('a refresh whose upload a policy move overtook stays open, and the next pass re-renders it under the policy that holds', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    await withMirrorProvider(t);
    await t.run((ctx) =>
      ctx.db.patch(live.subId, {
        subscriptionMirrors: [
          {
            provider: 'p1',
            publicUrl: 'https://cdn.example/mirrors/m1',
            objectPath: 'mirrors/m1',
            status: 'ok',
          },
        ],
      }),
    );
    // The node closes for maintenance WHILE the rendered body is uploading.
    w.hooks.duringPut = () =>
      t.mutation(internal.nodeIntents.startMaintenance, { intentId: live.intentId }).then(() => {});
    await t.action(internal.storage.refreshMirrorsForSubscription, {
      subscriptionId: live.subId,
      force: true,
    });
    const stale = lastPut(w.calls.s3);
    expect(stale.body).toContain(await edgeAddress(t, live.e1));
    const open = await openMirrorUploads(t, { subscriptionId: live.subId });
    expect(open).toHaveLength(1);
    expect(open[0]!.kind).toBe('refresh');

    // Within the in-flight grace the repair leaves it alone; after it, the
    // object is re-rendered under the CURRENT policy: the node is gated, so
    // the mirror stops serving the edge (the unavailable stub).
    await t.action(internal.storage.repairMirrorUploads, {});
    expect(await openMirrorUploads(t, { subscriptionId: live.subId })).toHaveLength(1);
    vi.advanceTimersByTime(REPAIR_GRACE_MS + 1_000);
    await t.action(internal.storage.repairMirrorUploads, {});
    const repaired = lastPut(w.calls.s3);
    expect(repaired.body).toBe(MIRROR_UNAVAILABLE_STUB);
    expect(await openMirrorUploads(t, { subscriptionId: live.subId })).toEqual([]);
  });

  test("a first mirror's upload overtaken by a policy move is repaired the same way", async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    await withMirrorProvider(t);
    const userId = (await t.run((c) => c.db.get(live.subId)))!.userId;
    w.hooks.duringPut = () =>
      t.mutation(internal.nodeIntents.startMaintenance, { intentId: live.intentId }).then(() => {});
    const res = await t.action(internal.storage.provisionMirror, { userId, countryCode: null });
    expect(res.status).toBe('ok');
    const open = await openMirrorUploads(t, { subscriptionId: live.subId });
    expect(open.map((o) => o.kind)).toEqual(['initial']);
    vi.advanceTimersByTime(REPAIR_GRACE_MS + 1_000);
    await t.action(internal.storage.repairMirrorUploads, {});
    const repaired = lastPut(w.calls.s3);
    expect(repaired.body).toBe(MIRROR_UNAVAILABLE_STUB);
    expect(await openMirrorUploads(t, { subscriptionId: live.subId })).toEqual([]);
  });

  /**
   * Address lanes on the live node, its one address trusted and the member
   * trusted (any age counts): until a demotion, the member's mirror carries it.
   */
  async function trustedMember(w: World, live: Awaited<ReturnType<typeof liveL4>>) {
    const { t } = w;
    await t.run(async (ctx) => {
      await ctx.db.patch(live.relayId, {
        edgePick: 'hrw1',
        lanes: { open: 1, trusted: 1 },
        lanesSince: 1,
      });
      await ctx.db.patch(live.e1, { lane: 'trusted' });
      await ctx.db.insert('appSettings', {
        key: 'edge.trust.promoteAfterDays',
        value: '0',
        updatedAt: Date.now(),
      });
    });
    return (await t.run((c) => c.db.get(live.subId)))!.userId;
  }
  /** Three strikes a day apart: suspected, so the open lane (which has no address here). */
  const demote = (t: T, userId: Id<'users'>) =>
    t.run(async (ctx) => {
      const now = Date.now();
      await ctx.db.insert('edgeTrust', {
        mark: markOf(userId)!,
        strikes: [now - 3 * 86_400_000, now - 2 * 86_400_000, now - 86_400_000],
        expiresAt: now + 30 * 86_400_000,
      });
    });

  test('a demotion while a mirror refresh uploads leaves it open, and the repair renders it for the open lane', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    await withMirrorProvider(t);
    const userId = await trustedMember(w, live);
    await t.run((ctx) =>
      ctx.db.patch(live.subId, {
        subscriptionMirrors: [
          {
            provider: 'p1',
            publicUrl: 'https://cdn.example/mirrors/m1',
            objectPath: 'mirrors/m1',
            status: 'ok',
          },
        ],
      }),
    );
    w.hooks.duringPut = () => demote(t, userId);
    await t.action(internal.storage.refreshMirrorsForSubscription, {
      subscriptionId: live.subId,
      force: true,
    });
    const stale = lastPut(w.calls.s3);
    expect(stale.body).toContain(await edgeAddress(t, live.e1));
    expect(await openMirrorUploads(t, { subscriptionId: live.subId })).toHaveLength(1);
    // An upload a move overtook was never accepted: the account is not held to it.
    expect(await t.run((c) => c.db.query('edgeExposures').collect())).toEqual([]);
    w.hooks.duringPut = null;
    vi.advanceTimersByTime(REPAIR_GRACE_MS + 1_000);
    await t.action(internal.storage.repairMirrorUploads, {});
    const repaired = lastPut(w.calls.s3);
    expect(repaired.body).toBe(MIRROR_UNAVAILABLE_STUB);
    expect(await openMirrorUploads(t, { subscriptionId: live.subId })).toEqual([]);
  });

  test('an accepted mirror upload records what it hands out', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    await withMirrorProvider(t);
    const userId = await trustedMember(w, live);
    expect(
      (await t.action(internal.storage.provisionMirror, { userId, countryCode: null })).status,
    ).toBe('ok');
    expect(
      (await t.run((c) => c.db.query('edgeExposures').collect())).map((r) => r.edgeId),
    ).toEqual([live.e1]);
  });

  test('a demotion while a first mirror uploads is repaired the same way', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    await withMirrorProvider(t);
    const userId = await trustedMember(w, live);
    w.hooks.duringPut = () => demote(t, userId);
    const res = await t.action(internal.storage.provisionMirror, { userId, countryCode: null });
    expect(res.status).toBe('ok');
    expect((await openMirrorUploads(t, { subscriptionId: live.subId })).map((o) => o.kind)).toEqual(
      ['initial'],
    );
    w.hooks.duringPut = null;
    vi.advanceTimersByTime(REPAIR_GRACE_MS + 1_000);
    await t.action(internal.storage.repairMirrorUploads, {});
    const repaired = lastPut(w.calls.s3);
    expect(repaired.body).toBe(MIRROR_UNAVAILABLE_STUB);
    expect(await openMirrorUploads(t, { subscriptionId: live.subId })).toEqual([]);
  });

  test('a provider that keeps failing keeps ONE open record for its copy (the repair retries it), and it settles once that copy is rewritten', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    await withMirrorProvider(t);
    await t.run(async (ctx) => {
      await ctx.db.insert('mirrorProviders', {
        name: 'p2',
        endpoint: 'https://s3-2.example',
        bucket: 'b2',
        publicUrl: 'https://cdn-2.example',
        region: 'auto',
        accessKeyId: 'ak2',
        secretAccessKey: 'sk2',
        isActive: true,
        priority: 1,
        updatedAt: Date.now(),
      });
      await ctx.db.patch(live.subId, {
        subscriptionMirrors: [
          {
            provider: 'p1',
            publicUrl: 'https://cdn.example/mirrors/m1',
            objectPath: 'mirrors/m1',
            status: 'ok',
          },
          {
            provider: 'p2',
            publicUrl: 'https://cdn-2.example/mirrors/m1',
            objectPath: 'mirrors/m1',
            status: 'ok',
          },
        ],
      });
    });
    __setS3SendForTests(async (provider) => {
      if (provider.name === 'p2') throw new Error('provider down');
    });
    for (let i = 0; i < 3; i++)
      await t.action(internal.storage.refreshMirrorsForSubscription, {
        subscriptionId: live.subId,
        force: true,
      });
    // The copy that was not rewritten may still serve an older policy's body.
    const left = await openMirrorUploads(t, { subscriptionId: live.subId });
    expect(left.map((o) => o.providers)).toEqual([['p2']]);
    // The provider recovers: the repair rewrites its copy and the record settles.
    __setS3SendForTests(async () => {});
    vi.advanceTimersByTime(REPAIR_GRACE_MS + 1_000);
    await t.action(internal.storage.repairMirrorUploads, {});
    expect(await openMirrorUploads(t, { subscriptionId: live.subId })).toEqual([]);
    // A policy that keeps moving under the uploads leaves ONE open record, not one per pass.
    __setS3SendForTests(async () => {
      await t.run((c) =>
        c.db.patch(live.intentId, { updatedAt: Date.now() }).then(() =>
          c.db
            .query('panelSetups')
            .withIndex('by_server', (q) => q.eq('backendServerId', w.serverId))
            .unique()
            .then((s) => c.db.patch(s!._id, { gateVersion: s!.gateVersion + 1 })),
        ),
      );
    });
    for (let i = 0; i < 3; i++) {
      vi.advanceTimersByTime(REPAIR_GRACE_MS + 1_000);
      await t.action(internal.storage.refreshMirrorsForSubscription, {
        subscriptionId: live.subId,
        force: true,
      });
      await t.action(internal.storage.repairMirrorUploads, {});
    }
    expect((await openMirrorUploads(t, { subscriptionId: live.subId })).length).toBeLessThanOrEqual(
      1,
    );
  });

  test('a re-issue that carries the mirror takes its open record along: the repair rewrites the object, never withdraws it', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    await withMirrorProvider(t);
    await t.run((ctx) =>
      ctx.db.patch(live.subId, {
        subscriptionMirrors: [
          {
            provider: 'p1',
            publicUrl: 'https://cdn.example/mirrors/m1',
            objectPath: 'mirrors/m1',
            status: 'ok',
          },
        ],
      }),
    );
    w.hooks.duringPut = () =>
      t.mutation(internal.nodeIntents.startMaintenance, { intentId: live.intentId }).then(() => {});
    await t.action(internal.storage.refreshMirrorsForSubscription, {
      subscriptionId: live.subId,
      force: true,
    });
    expect(await openMirrorUploads(t, { subscriptionId: live.subId })).toHaveLength(1);
    // The member's key is re-issued: the mirror moves to the new row.
    const old = (await t.run((c) => c.db.get(live.subId)))!;
    const newSub = await t.mutation(internal.subscriptions.insertSubscription, {
      userId: old.userId,
      backend: 'remnawave',
      backendUserId: old.backendUserId,
      backendShortId: old.backendShortId,
      backendServerId: old.backendServerId,
      subscriptionUrl: old.subscriptionUrl,
      subscriptionMirrors: [],
      carrySubTokenFromId: live.subId,
    });
    expect(await openMirrorUploads(t, { subscriptionId: newSub })).toHaveLength(1);
    const deletesBefore = w.calls.s3.filter((x) => x.op.kind === 'delete').length;
    vi.advanceTimersByTime(REPAIR_GRACE_MS + 1_000);
    await t.action(internal.storage.repairMirrorUploads, {});
    expect(w.calls.s3.filter((x) => x.op.kind === 'delete').length).toBe(deletesBefore);
    const rewritten = lastPut(w.calls.s3);
    expect(rewritten.body).toBe(MIRROR_UNAVAILABLE_STUB);
    expect(await openMirrorUploads(t, { subscriptionId: newSub })).toEqual([]);
  });

  test('a residue copy whose delete fails stays open until the delete goes through', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    await withMirrorProvider(t);
    // An upload of a copy nothing references any more (a lost first mirror).
    const { id } = await t.mutation(internal.mirrorUploads.open, {
      subscriptionId: live.subId,
      objectPath: 'mirrors/orphan',
      providers: ['p1'],
      tokenBefore: null,
      kind: 'initial',
    });
    __setS3SendForTests(async (_p, op) => {
      if (op.kind === 'delete') throw new Error('provider down');
    });
    vi.advanceTimersByTime(REPAIR_GRACE_MS + 1_000);
    await t.action(internal.storage.repairMirrorUploads, {});
    const still = await openMirrorUploads(t, { subscriptionId: live.subId });
    expect(still.map((o) => o._id)).toEqual([id]);
    __setS3SendForTests(async (provider, op) => {
      w.calls.s3.push({ op, provider: provider.name });
    });
    vi.advanceTimersByTime(REPAIR_GRACE_MS + 1_000);
    await t.action(internal.storage.repairMirrorUploads, {});
    // Every format's object of the orphan goes.
    expect(w.calls.s3.slice(-3)).toEqual(
      ['mirrors/orphan', 'mirrors/orphan.yaml', 'mirrors/orphan.json'].map((key) => ({
        op: { kind: 'delete', key },
        provider: 'p1',
      })),
    );
    expect(await openMirrorUploads(t, { subscriptionId: live.subId })).toEqual([]);
  });

  test('closing a live node for maintenance rewrites its mirrors under the closed gate', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    await withMirrorProvider(t);
    await t.run((ctx) =>
      ctx.db.patch(live.subId, {
        subscriptionMirrors: [
          {
            provider: 'p1',
            publicUrl: 'https://cdn.example/mirrors/m1',
            objectPath: 'mirrors/m1',
            status: 'ok',
          },
        ],
      }),
    );
    const before = w.calls.s3.length;
    await t.mutation(internal.nodeIntents.startMaintenance, { intentId: live.intentId });
    await vi.runAllTimersAsync();
    await t.finishInProgressScheduledFunctions();
    const puts = w.calls.s3.slice(before).filter((x) => x.op.kind === 'put');
    expect(puts.length).toBeGreaterThan(0);
    expect(lastPut(puts).body).toBe(MIRROR_UNAVAILABLE_STUB);
    // Every format's object is the stub of its own format.
    expect(lastPut(puts, 'clash').body).toBe(mirrorStub('clash'));
    expect(lastPut(puts, 'singbox').body).toBe(mirrorStub('singbox'));
  });

  test('an upload under a stable policy settles at once', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    await withMirrorProvider(t);
    const userId = (await t.run((c) => c.db.get(live.subId)))!.userId;
    expect(
      (await t.action(internal.storage.provisionMirror, { userId, countryCode: null })).status,
    ).toBe('ok');
    expect(await openMirrorUploads(t, { subscriptionId: live.subId })).toEqual([]);
  });
});

describe('retention of the workflow rows (convex/retention.ts)', () => {
  const OLD = 100 * 86_400_000;
  const strip = <D extends { _id: unknown; _creationTime: number }>(d: D) => {
    const { _id, _creationTime, ...rest } = d;
    return rest;
  };

  test('terminal rows past the window go; every row something still reads stays', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    const old = Date.now() - OLD;
    const intent = await intentOf(t, live.intentId);
    const act = await activationRun(t, live.actId);
    const run = await setupRun(t, live.runId);

    // Setup runs: the node's newest run stays whatever its age; an older finished one goes.
    const newestRun = await t.run(async (c) => {
      await c.db.patch(live.runId, { updatedAt: old });
      return c.db.insert('edgeSetupRuns', { ...strip(run), state: 'failed', updatedAt: old });
    });

    // Activation runs.
    const planned = await insertPlanned(t, {
      relayId: live.relayId,
      listenerId: (await t.run((c) => c.db.get(live.e1)))!.listenerId,
      accountId: live.l4,
      templateHash: 'h',
      listeners: [{ edgePort: 443, originAddress: ORIGIN_V4, originPort: 443 }],
      steps: [],
    });
    const acts = await t.run(async (c) => {
      const base = { ...strip(act), updatedAt: old };
      const other = (hash: string) => ({ ...base.candidate, reviewHash: hash });
      return {
        // Committed under an older approval: nothing reads it.
        staleCommit: await c.db.insert('panelActivationRuns', {
          ...base,
          candidate: other('older-review'),
        }),
        // Committed under the node's current approval: admission reads its review.
        approvalCommit: await c.db.insert('panelActivationRuns', { ...base }),
        // Superseded with a candidate edge still alive: it stays isolated only while the row exists.
        liveCandidate: await c.db.insert('panelActivationRuns', {
          ...base,
          state: 'superseded',
          resources: { hostUuids: [], edgeIds: [planned.id] },
        }),
        // Superseded with only committed resources: nothing left to isolate.
        spent: await c.db.insert('panelActivationRuns', { ...base, state: 'failed' }),
      };
    });

    // Ledger ops: a claimed one stays, an open one stays, the other settled ones go.
    const ops = await t.run(async (c) => {
      const all = await c.db
        .query('panelOps')
        .withIndex('by_server', (q) => q.eq('backendServerId', w.serverId))
        .collect();
      const closed = all.filter((o) => !o.open);
      expect(closed.length).toBeGreaterThan(1);
      for (const o of closed) await c.db.patch(o._id, { updatedAt: old });
      await c.db.insert('panelClaims', {
        backendServerId: w.serverId,
        key: 'test:claimed',
        opId: closed[0]!._id,
        generation: 1,
        claimedAt: old,
      });
      const open = await c.db.insert('panelOps', { ...strip(closed[1]!), open: true });
      return { claimed: closed[0]!._id, gone: closed.slice(1).map((o) => o._id), open };
    });

    // Host hides: the newest row of a Host stays; an older one of the same Host goes;
    // every row of a deleted origin goes.
    const hides = await t.run(async (c) => {
      const row = {
        relayId: live.relayId,
        backendServerId: w.serverId,
        hostUuid: 'host-1',
        observed: {
          remark: 'r',
          address: ORIGIN_V4,
          port: 443,
          sni: null,
          host: null,
          inboundUuid: null,
          isDisabled: false,
        },
        intent: 'disable' as const,
        state: 'released' as const,
        attempt: 1,
        updatedAt: old,
      };
      const older = await c.db.insert('edgeHostHides', row);
      const newest = await c.db.insert('edgeHostHides', row);
      const relay = (await c.db.get(live.relayId))!;
      const goneRelay = await c.db.insert('relays', { ...strip(relay), slug: 'gone-relay' });
      await c.db.delete(goneRelay);
      const orphan = await c.db.insert('edgeHostHides', { ...row, relayId: goneRelay });
      return { older, newest, orphan };
    });

    // Port changes: a finished one goes with its requirements; one whose op is open stays.
    const ports = await t.run(async (c) => {
      const base = {
        backendServerId: w.serverId,
        profileUuid: 'p',
        profileName: 'p',
        inboundTag: 'tag',
        inboundUuid: 'u',
        toPort: 8443,
        ops: '[]',
        baseToken: 'b',
        expectedToken: 'e',
        inboundUuids: {},
        createdAt: old,
        updatedAt: old,
      };
      const cancelled = await c.db.insert('panelPortChanges', { ...base, state: 'cancelled' });
      const requirement = await c.db.insert('panelPortRequirements', {
        backendServerId: w.serverId,
        changeId: cancelled,
        nodeName: NODE,
        port: 8443,
        confirmedBy: 'role',
        state: 'cancelled',
        createdAt: old,
        updatedAt: old,
      });
      const applying = await c.db.insert('panelPortChanges', {
        ...base,
        state: 'applying',
        opId: ops.open,
      });
      return { cancelled, requirement, applying };
    });

    await t.mutation(internal.retention.sweepEdgeSetupRuns, {});
    await t.mutation(internal.retention.sweepActivationRuns, {});
    await t.mutation(internal.retention.sweepHostHides, {});
    await t.mutation(internal.retention.sweepPortChanges, {});
    await t.mutation(internal.retention.sweepPanelOps, {});
    await t.finishAllScheduledFunctions(vi.runAllTimers);

    const exists = (id: string) =>
      t.run(async (c) => (await c.db.get(id as Id<'edgeSetupRuns'>)) !== null);
    expect(await exists(live.runId)).toBe(false);
    expect(await exists(newestRun)).toBe(true);

    expect(intent.approved?.reviewHash).toBe(act.candidate.reviewHash);
    expect(await exists(acts.staleCommit)).toBe(false);
    expect(await exists(acts.approvalCommit)).toBe(true);
    expect(await exists(acts.liveCandidate)).toBe(true);
    expect(await exists(acts.spent)).toBe(false);
    // The node's current run is never swept.
    if (intent.activation.currentRunId)
      expect(await exists(intent.activation.currentRunId)).toBe(true);
    // The live candidate goes once its edge is destroyed.
    await t.run((c) => c.db.patch(planned.id, { status: 'destroyed' }));
    await t.mutation(internal.retention.sweepActivationRuns, {});
    await t.finishAllScheduledFunctions(vi.runAllTimers);
    expect(await exists(acts.liveCandidate)).toBe(false);

    expect(await exists(hides.older)).toBe(false);
    expect(await exists(hides.newest)).toBe(true);
    expect(await exists(hides.orphan)).toBe(false);

    expect(await exists(ports.cancelled)).toBe(false);
    expect(await exists(ports.requirement)).toBe(false);
    expect(await exists(ports.applying)).toBe(true);

    expect(await exists(ops.claimed)).toBe(true);
    expect(await exists(ops.open)).toBe(true);
    for (const id of ops.gone) expect(await exists(id)).toBe(false);

    // Members keep the committed delivery throughout.
    expect((await gateOfNode(t, { backendServerId: w.serverId, nodeName: NODE })).state).toBe(
      'open',
    );
  });
});

describe('the maintenance switch holds new edge work around a migration', () => {
  test('a fronted approval and a require-edges run are refused while frozen; completion goes on', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    await t.mutation(internal.edgeMaintenance.freeze, { reason: 'locations-migration' });
    await expect(
      t.mutation(internal.nodeActivation.approve, { intentId: live.intentId, reviewHash: 'x' }),
    ).rejects.toThrow(/maintenance/);
    await expect(
      t.mutation(internal.edgeSetupRuns.requireEdges, { relayId: live.relayId }),
    ).rejects.toThrow(/maintenance/);
    // Members keep being served while it is held.
    await memberBody(t, (await t.run((c) => c.db.get(live.e1)))!.addresses.v4!);
    await t.mutation(internal.edgeMaintenance.thaw, {});
  });
});

describe("a node's provider set, edited by hand", () => {
  test('adding a location to a live node: an add run, a review for the new place, the rehearsal renders the whole future pool, nothing retired', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    const firstLoc = (await relayRow(t, live.relayId)).providerSet![0]!.locationId;
    const second = (
      await t.mutation(internal.edgeLocations.create, {
        accountId: live.l4,
        placement: { zone: 'nl-ams1' },
        label: 'Zone two',
      })
    ).id as Id<'edgeLocations'>;
    const res = await edgesPost(t, live.cookie, `relays/${live.relayId}/providers`, {
      add: [second],
    });
    expect(res.status).toBe(200);
    const { runId } = (await res.json()) as { runId: Id<'edgeSetupRuns'> };
    const card = await drive(t, () => setupRun(t, runId), parked, 'add run to the card');
    expect([card.stage, card.need?.code]).toEqual(['try_it', 'try_it']);
    // Only what the larger set lacks: one address, in the new location.
    expect(card.listeners.map((l) => l.locationId)).toEqual([second]);
    const e2 = card.listeners[0]!.edgeId!;
    await tickAll(t, runId);
    // A new location is a new shape: the node's review.
    const held = await drive(t, () => setupRun(t, runId), parked, 'add run to the approval');
    expect(held.need?.code).toBe('node_not_approved');
    const { review, runId: actId } = await approveOverHttp(t, live.cookie, live.intentId);
    expect(review.display.standbys).toEqual([
      expect.objectContaining({ locationLabel: 'Zone two' }),
    ]);
    const done = await drive(t, () => setupRun(t, runId), movedOn, 'add run after approval');
    expect([done.stage, done.state]).toEqual(['done', 'done']);
    // The rehearsal rendered the whole future pool, and the commit is exactly it.
    expect([...w.calls.rehearsedEdges.at(-1)!].sort()).toEqual([live.e1 as string, e2].sort());
    const act = await activationRun(t, actId);
    expect([...act.delivery!.edgeIds].sort()).toEqual([live.e1 as string, e2].sort());
    expect(act.resources.edgeIds).toEqual([e2]);
    expect([...(await intentOf(t, live.intentId)).approved!.committed.edgeIds].sort()).toEqual(
      [live.e1 as string, e2].sort(),
    );
    // Nothing retired; the set is the union.
    expect((await t.run((c) => c.db.get(live.e1)))!.publication).toBe('published');
    const set = (await relayRow(t, live.relayId)).providerSet!;
    expect(set.map((p) => p.locationId)).toEqual([firstLoc, second]);
    // The joining pick starts from its account's defaults, copied in: never a
    // pick from before options (which would follow the account's defaults live).
    expect(set[1]!.options).toBe('{}');
  });

  test("an address published since the last commit is in the add run's snapshot and its commit", async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    // A second address in the first location, published after the commit
    // (outside `committed.edgeIds`, same shape as the first).
    const e1 = (await t.run((c) => c.db.get(live.e1)))!;
    const extra = (
      await adoptL4Edge(t, live.relayId, e1.listenerId, {
        ipv4: '198.51.100.78',
        accountId: live.l4,
        verified: false,
      })
    ).edgeId as Id<'edges'>;
    await t.run((c) =>
      c.db.patch(extra, {
        locationId: e1.locationId,
        placeKey: e1.placeKey,
        placement: e1.placement,
        templateHash: e1.templateHash,
      }),
    );
    await verifyL4Edge(t, extra);
    await t.run(async (c) => {
      const relay = (await c.db.get(live.relayId))!;
      await c.db.patch(extra, {
        publication: 'published',
        poolIndex: relay.publishedEdgeIds.length,
      });
      await c.db.patch(live.relayId, {
        publishedEdgeIds: [...relay.publishedEdgeIds, extra],
        desiredPublished: relay.publishedEdgeIds.length + 1,
      });
    });
    expect((await intentOf(t, live.intentId)).approved!.committed.edgeIds).not.toContain(extra);
    const second = (
      await t.mutation(internal.edgeLocations.create, {
        accountId: live.l4,
        placement: { zone: 'nl-ams1' },
        label: 'Zone two',
      })
    ).id as Id<'edgeLocations'>;
    const res = await edgesPost(t, live.cookie, `relays/${live.relayId}/providers`, {
      add: [second],
    });
    expect(res.status).toBe(200);
    const { runId } = (await res.json()) as { runId: Id<'edgeSetupRuns'> };
    const card = await drive(t, () => setupRun(t, runId), parked, 'add run to the card');
    const e2 = card.listeners[0]!.edgeId!;
    await tickAll(t, runId);
    await drive(t, () => setupRun(t, runId), parked, 'add run to the approval');
    const { runId: actId } = await approveOverHttp(t, live.cookie, live.intentId);
    const done = await drive(t, () => setupRun(t, runId), movedOn, 'add run after approval');
    expect([done.stage, done.state]).toEqual(['done', 'done']);
    const all = [live.e1 as string, extra as string, e2].sort();
    expect([...w.calls.rehearsedEdges.at(-1)!].sort()).toEqual(all);
    expect([...(await activationRun(t, actId)).delivery!.edgeIds].sort()).toEqual(all);
    expect([...(await intentOf(t, live.intentId)).approved!.committed.edgeIds].sort()).toEqual(all);
    expect((await t.run((c) => c.db.get(extra)))!.publication).toBe('published');
  });

  test('a kept address that stops serving between the rehearsal and go-live: the run rehearses a new snapshot and commits exactly it', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    const second = (
      await t.mutation(internal.edgeLocations.create, {
        accountId: live.l4,
        placement: { zone: 'nl-ams1' },
        label: 'Zone two',
      })
    ).id as Id<'edgeLocations'>;
    const res = await edgesPost(t, live.cookie, `relays/${live.relayId}/providers`, {
      add: [second],
    });
    const { runId } = (await res.json()) as { runId: Id<'edgeSetupRuns'> };
    const card = await drive(t, () => setupRun(t, runId), parked, 'add run to the card');
    const e2 = card.listeners[0]!.edgeId!;
    await tickAll(t, runId);
    await drive(t, () => setupRun(t, runId), parked, 'add run to the approval');
    // Right after the rehearsal, the kept address stops serving (still in the pool).
    w.hooks.afterRehearsal = () =>
      t.run(async (c) => {
        await c.db.patch(live.e1, { status: 'failed' });
      });
    const { runId: actId } = await approveOverHttp(t, live.cookie, live.intentId);
    const done = await drive(t, () => setupRun(t, runId), movedOn, 'add run after approval');
    expect([done.stage, done.state]).toEqual(['done', 'done']);
    expect(
      done.events.some((e) => e.code === 'vector_drift' || e.code === 'delivery_changed'),
    ).toBe(true);
    // The second rehearsal's snapshot, exactly what was committed.
    const act = await activationRun(t, actId);
    expect(act.state).toBe('committed');
    expect(act.delivery!.edgeIds).toEqual([e2]);
    expect((await intentOf(t, live.intentId)).approved!.committed.edgeIds).toEqual([e2]);
  });

  test('cooling keeps automatic selection out of a pick; every pick cooling is set_picks_cooling', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    const firstLoc = (await relayRow(t, live.relayId)).providerSet![0]!.locationId;
    const second = (
      await t.mutation(internal.edgeLocations.create, {
        accountId: live.l4,
        placement: { zone: 'nl-ams1' },
        label: 'Zone two',
      })
    ).id as Id<'edgeLocations'>;
    await t.mutation(internal.edgeLocations.setQualified, { id: second, qualified: true });
    const until = Date.now() + 60 * 60_000;
    await t.run((c) =>
      c.db.patch(live.relayId, {
        providerSet: [
          { locationId: firstLoc, addedAt: 1 },
          { locationId: second, addedAt: 2 },
        ],
        cooling: [{ locationId: firstLoc, until }],
      }),
    );
    const e1 = (await t.run((c) => c.db.get(live.e1)))!;
    const select = (trigger: 'reconcile' | 'manual') =>
      t.run(async (ctx) =>
        selectionContext(
          ctx,
          { kind: 'provision', trigger, listenerId: e1.listenerId },
          (await ctx.db.get(live.relayId))!,
          null,
          await resolveEdgeConfig(ctx.db),
        ),
      );
    expect((await select('reconcile')).account?.locationId).toBe(second);
    await t.run((c) =>
      c.db.patch(live.relayId, {
        cooling: [
          { locationId: firstLoc, until },
          { locationId: second, until },
        ],
      }),
    );
    expect(await select('reconcile')).toMatchObject({
      account: null,
      accountFailure: 'set_picks_cooling',
    });
    // An operator's own request is not held.
    expect((await select('manual')).account).not.toBeNull();
  });

  test('removing a location: refused while only an untested spare holds the rest; allowed once a tested address is published there; its addresses drain', async () => {
    const w = await world();
    const { t } = w;
    const live = await liveL4(w);
    const firstLoc = (await relayRow(t, live.relayId)).providerSet![0]!.locationId;
    const second = (
      await t.mutation(internal.edgeLocations.create, {
        accountId: live.l4,
        placement: { zone: 'nl-ams1' },
        label: 'Zone two',
      })
    ).id as Id<'edgeLocations'>;
    await t.run((c) =>
      c.db.patch(live.relayId, {
        providerSet: [
          { locationId: firstLoc, addedAt: 1 },
          { locationId: second, addedAt: 2 },
        ],
      }),
    );
    const listenerId = (await t.run((c) => c.db.get(live.e1)))!.listenerId;
    const spare = await adoptL4Edge(t, live.relayId, listenerId, {
      ipv4: '198.51.100.77',
      accountId: live.l4,
      verified: false,
    });
    const spareId = spare.edgeId as Id<'edges'>;
    await t.run((c) => c.db.patch(spareId, { locationId: second, placeKey: 'nl-ams1' }));
    const refused = await edgesPost(t, live.cookie, `relays/${live.relayId}/providers`, {
      remove: [firstLoc],
    });
    expect(refused.status).toBe(409);
    expect(await errorCode(refused)).toBe('edge.set_would_uncover');
    expect((await t.run((c) => c.db.get(live.e1)))!.publication).toBe('published');
    // Tested and published in the other location: now the removal goes through.
    await verifyL4Edge(t, spareId);
    await t.run(async (c) => {
      const relay = (await c.db.get(live.relayId))!;
      await c.db.patch(spareId, {
        publication: 'published',
        poolIndex: relay.publishedEdgeIds.length,
      });
      await c.db.patch(live.relayId, {
        publishedEdgeIds: [...relay.publishedEdgeIds, spareId],
        desiredPublished: relay.publishedEdgeIds.length + 1,
      });
    });
    const ok = await edgesPost(t, live.cookie, `relays/${live.relayId}/providers`, {
      remove: [firstLoc],
    });
    expect(ok.status).toBe(200);
    expect((await t.run((c) => c.db.get(live.e1)))!.publication).toBe('draining');
    const relay = await relayRow(t, live.relayId);
    expect(relay.providerSet!.map((p) => p.locationId)).toEqual([second]);
    expect(relay.desiredPublished).toBeGreaterThanOrEqual(1);
    const audit = await t.run((c) =>
      c.db
        .query('auditLog')
        .filter((q) => q.eq(q.field('action'), 'edge.relay.providers_changed'))
        .collect(),
    );
    expect(audit.at(-1)?.payload).toMatchObject({ removed: 1, drained: 1, picks: 1 });
  });
});

describe('changing the setup of a backend with a live node and a published edge', () => {
  const setupRowOf = (t: T, serverId: Id<'backendServers'>) =>
    t
      .run((c) =>
        c.db
          .query('panelSetups')
          .withIndex('by_server', (q) => q.eq('backendServerId', serverId))
          .unique(),
      )
      .then((r) => r!);
  const xhttpMode = {
    slug: 'freedom-xhttp',
    name: 'Freedom-XHTTP',
    shape: { transport: 'xhttp-reality' as const, fronting: 'edge-l4' as const },
    familySlug: 'fam-fronted',
    acceptProxyProtocol: false,
  };
  /** Add Freedom-XHTTP's transport to the profile, as Add a transport does (no node serves it). */
  async function addXhttpTransport(t: T, cookie: string, profileUuid: string) {
    const preview = await servers(t, cookie, 'POST', `profiles/${profileUuid}/preview`, {
      ops: [
        {
          op: 'addInboundFromTemplate',
          transportTag: 'FREEDOM_XHTTP',
          template: { kind: 'xhttp-reality', port: 443, familySlug: 'fam-fronted' },
        },
      ],
    });
    expect(preview.status).toBe(200);
    const p = (await preview.json()) as {
      ops: unknown[];
      baseToken: string;
      transportUuids: Record<string, string>;
    };
    const applied = await servers(t, cookie, 'POST', `profiles/${profileUuid}/apply`, {
      ops: p.ops,
      baseToken: p.baseToken,
      expectedToken: null,
      transportUuids: p.transportUuids,
    });
    expect(applied.status).toBe(200);
    expect(((await applied.json()) as { state: string }).state).toBe('done');
  }

  test('origin names land in place and an added mode runs the setup again: the live node, its edge, its gate and its member never move', async () => {
    const w = await world();
    const { t, serverId, backend } = w;
    const live = await liveL4(w);
    const address = await edgeAddress(t, live.e1);
    const setupRow = () => setupRowOf(t, serverId);
    /** Everything a member, the edge or the live node rely on. */
    const relied = async () => {
      const intent = await intentOf(t, live.intentId);
      const relay = await relayRow(t, live.relayId);
      return {
        body: await memberBody(t, address),
        gate: await gateOf(t, serverId),
        binding: await bindingOf(t, serverId),
        published: relay.publishedEdgeIds,
        edges: (await t.run((c) => c.db.query('edges').collect())).map((e) => ({
          id: e._id,
          addresses: e.addresses,
          publication: e.publication,
        })),
        intent: {
          generation: intent.generation,
          revisions: [
            intent.machineRevision,
            intent.configRevision,
            intent.authRevision,
            intent.deliveryRevision,
          ],
          delivery: intent.delivery,
          stage: intent.activation.stage,
          approved: intent.approved,
          maintenance: intent.maintenance,
        },
        nodes: structuredClone(backend.nodes),
        hosts: structuredClone(backend.hosts),
        groups: structuredClone(backend.squads),
      };
    };
    const placements = () =>
      t.run(async (c) =>
        Object.fromEntries(
          (await c.db.query('modePlacements').collect()).map((p) => [p.modeSlug, p.config]),
        ),
      );
    const placementAudits = () =>
      t.run(async (c) =>
        (await c.db.query('auditLog').collect())
          .filter((a) => a.action === 'admin.backend.mode_placement.update')
          .map((a) => (a.payload as { modeSlug: string }).modeSlug),
      );

    // 1. Origin names for WebSocket nodes, added to the ready backend: in place.
    const before = await relied();
    const first = await setupRow();
    let writes = backend.writes.length;
    const r1 = await t.mutation(internal.backendSetup.start, {
      backendServerId: serverId,
      input: { ...setupInput, originDns: { accountId: live.l7 } },
    });
    expect(r1).toMatchObject({ state: 'ready', started: false, generation: first.generation + 1 });
    await vi.runAllTimersAsync();
    await t.finishInProgressScheduledFunctions();
    expect(backend.writes.length).toBe(writes);
    const r1Row = await setupRow();
    expect(r1Row).toMatchObject({ state: 'ready', originDns: { zoneName: 'example.org' } });
    expect(r1Row.modes).toEqual(first.modes);
    expect(await relied()).toEqual(before);

    // 2. A new mode: its transport first (no node serves it), then the setup
    //    runs again at a new generation. Only the new mode's group and
    //    placement are written; every mode already set up is found as it is.
    await addXhttpTransport(t, live.cookie, first.profileUuid!);
    const withTransport = await relied();
    const placed = await placements();
    const audits = (await placementAudits()).length;
    writes = backend.writes.length;
    const xhttp = xhttpMode;
    const r2 = await t.mutation(internal.backendSetup.start, {
      backendServerId: serverId,
      input: {
        ...setupInput,
        modes: [...setupInput.modes, xhttp],
        originDns: { accountId: live.l7 },
      },
    });
    expect(r2).toMatchObject({ started: true, generation: first.generation + 2 });
    // While it runs, the modes already set up keep what was found for them.
    const running = await setupRow();
    expect(running.state).toBe('pending');
    expect(running.modes.slice(0, 2)).toEqual(first.modes);
    const done = await drive(
      t,
      setupRow,
      (s) => !s.claim && (s.state === 'ready' || s.state === 'failed'),
      'the changed setup',
    );
    expect(done).toMatchObject({ state: 'ready', adopted: false });
    expect(done.code).toBeUndefined();
    expect(done.modes.slice(0, 2)).toEqual(first.modes);
    expect(done.modes[2]).toMatchObject({
      slug: 'freedom-xhttp',
      placement: 'bound',
      family: 'bound',
    });
    expect(backend.writes.slice(writes).map((x) => x.call)).toEqual(['POST /api/internal-squads']);
    expect(backend.writes.at(-1)!.body.name).toBe('Freedom-XHTTP');
    const after = await placements();
    expect(after['freedom-reality']).toBe(placed['freedom-reality']);
    expect(after['freedom-ws']).toBe(placed['freedom-ws']);
    expect(after['freedom-xhttp']).toBeDefined();
    expect((await placementAudits()).slice(audits)).toEqual(['freedom-xhttp']);
    const now = await relied();
    expect({ ...now, groups: undefined }).toEqual({ ...withTransport, groups: undefined });
    expect(now.groups.slice(0, withTransport.groups.length)).toEqual(withTransport.groups);
    const changed = (await t.run((c) => c.db.query('auditLog').collect()))
      .filter((a) => a.action === 'servers.setup.changed')
      .map((a) => (a.payload as { change: string }).change);
    expect(changed).toEqual(['origin', 'modes']);
  });
  test('a set-up mode whose group changed on the backend stops a change: refused from the last look, and the run never rewrites it', async () => {
    const w = await world();
    const { t, serverId, backend } = w;
    const live = await liveL4(w);
    const address = await edgeAddress(t, live.e1);
    const first = await setupRowOf(t, serverId);
    await addXhttpTransport(t, live.cookie, first.profileUuid!);
    const input = { ...setupInput, modes: [...setupInput.modes, xhttpMode] };
    const group = backend.squads.find((g) => g.name === 'Freedom-Reality')!;
    const stray = backend.squads.find((g) => g.name === 'Freedom-WebSocket')!.inbounds[0];
    const start = () =>
      t.mutation(internal.backendSetup.start, { backendServerId: serverId, input });

    // Seen on the last look: refused before anything starts.
    group.inbounds.push(stray);
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    let writes = backend.writes.length;
    await expect(start()).rejects.toThrow(/setup_mode_drifted:freedom-reality/);
    expect(await setupRowOf(t, serverId)).toMatchObject({
      state: 'ready',
      generation: first.generation,
    });
    expect(backend.writes.length).toBe(writes);

    // Not seen yet: the change starts, and its run stops at that group
    // without writing it. Members keep what they have.
    group.inbounds.pop();
    await t.action(internal.backendObserve.refresh, { backendServerId: serverId });
    group.inbounds.push(stray);
    writes = backend.writes.length;
    expect(await start()).toMatchObject({ started: true });
    const stopped = await drive(
      t,
      () => setupRowOf(t, serverId),
      (s) => !s.claim && s.state !== 'pending',
      'the stopped change',
    );
    expect(stopped).toMatchObject({
      state: 'failed',
      code: 'servers.setup_mode_drifted:freedom-reality',
    });
    expect(backend.writes.slice(writes)).toEqual([]);
    expect(group.inbounds).toHaveLength(2);
    await memberBody(t, address);
    expect((await gateOf(t, serverId)).state).toBe('open');

    // Put right on the backend, the same request goes through: only the new group is written.
    group.inbounds.pop();
    writes = backend.writes.length;
    await start();
    const done = await drive(
      t,
      () => setupRowOf(t, serverId),
      (s) => !s.claim && s.state !== 'pending',
      'the change again',
    );
    expect(done.state).toBe('ready');
    expect(backend.writes.slice(writes).map((x) => x.call)).toEqual(['POST /api/internal-squads']);
    await memberBody(t, address);
  });
});

describe('a node whose mode is a direct one', () => {
  test('is not fronted: the plan says so and a run is refused before anything is made', async () => {
    const w = await world();
    const { t } = w;
    installSeams(w);
    const accts = await accounts(t);
    await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
    // The backend's mode becomes a direct one (members reach the node itself).
    await t.run(async (c) => {
      const setup = (await c.db
        .query('panelSetups')
        .withIndex('by_server', (q) => q.eq('backendServerId', w.serverId))
        .unique())!;
      await c.db.patch(setup._id, {
        modes: setup.modes.map((m) =>
          m.slug === 'freedom-reality' ? { ...m, shape: { ...m.shape, fronting: 'direct' } } : m,
        ),
      } as never);
    });
    const node = (
      await t.run((c) =>
        c.db
          .query('backendNodeInventory')
          .withIndex('by_server', (q) => q.eq('backendServerId', w.serverId))
          .collect(),
      )
    ).find((n) => n.name === NODE)!;
    const plan = await t.action(internal.edgeSetupPlan.plan, {
      backendServerId: w.serverId,
      nodeUuid: node.nodeUuid,
    });
    expect(plan.directMode).toEqual({ slug: 'freedom-reality', label: null });
    await expect(
      t.action(internal.edgeSetupPlan.create, {
        backendServerId: w.serverId,
        nodeUuid: node.nodeUuid,
        accountId: accts.l4,
        planHash: plan.planHash,
        approvedHideUuids: [],
      }),
    ).rejects.toThrow(/node_mode_direct/);
    // Nothing was bought.
    expect(await t.run((c) => c.db.query('edges').collect())).toHaveLength(0);
  });

  test('an origin a run left behind before go-live is no exemption; a live one is', async () => {
    const w = await world();
    const { t } = w;
    installSeams(w);
    await enrollReady(w, { name: NODE, mode: 'freedom-reality', v4: ORIGIN_V4 });
    const node = (
      await t.run((c) =>
        c.db
          .query('backendNodeInventory')
          .withIndex('by_server', (q) => q.eq('backendServerId', w.serverId))
          .collect(),
      )
    ).find((n) => n.name === NODE)!;
    await t.run(async (c) => {
      const setup = (await c.db
        .query('panelSetups')
        .withIndex('by_server', (q) => q.eq('backendServerId', w.serverId))
        .unique())!;
      await c.db.patch(setup._id, {
        modes: setup.modes.map((m) =>
          m.slug === 'freedom-reality' ? { ...m, shape: { ...m.shape, fronting: 'direct' } } : m,
        ),
      } as never);
    });
    const { relayId } = await registerRelay(t, {
      slug: 'node-r-origin',
      nodeName: NODE,
      originAddress: ORIGIN_V4,
    });
    const relay = await t.run((c) => c.db.get(relayId));
    expect(relay).toBeTruthy();
    const plan = () =>
      t.action(internal.edgeSetupPlan.plan, {
        backendServerId: w.serverId,
        nodeUuid: node.nodeUuid,
      });
    // Left behind by a run that never went live.
    await t.run((c) => c.db.patch(relay!._id, { setupOwned: true, setupStage: 'prepare' }));
    expect((await plan()).directMode).toEqual({ slug: 'freedom-reality', label: null });
    // Live (its run cleared the ownership at go-live).
    await t.run((c) => c.db.patch(relay!._id, { setupOwned: undefined, setupStage: undefined }));
    expect((await plan()).directMode).toBeNull();
  });
});
