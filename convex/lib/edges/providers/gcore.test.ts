import { afterEach, describe, expect, test, vi } from 'vitest';
import { GcoreTemplate, gcoreLbAddresses, gcoreLbBody, gcoreProvider } from './gcore';
import { EDGE_PROVIDER_CAPABILITIES } from './capabilities';
import type { GcoreConfig, Ledger } from './types';
import { errorBlob, jsonRes, mockFetch } from '../testing/mockFetch';

afterEach(() => vi.unstubAllGlobals());

const cfg: GcoreConfig = { type: 'gcore', apiKey: 'SECRET_GCORE_KEY', projectId: 11, regionId: 22 };
const spec = {
  name: 'fcp-relay-o1-deadbeef',
  listeners: [{ edgePort: 443, members: [{ address: '198.51.100.7', port: 443 }] }],
};
const tpl = GcoreTemplate().parse({});
const emptyLedger: Ledger = { steps: [], resources: [] };

describe('gcore: request shapes', () => {
  test('create body: one TCP listener with an inline pool + TCP health monitor, tagged with the edge name', () => {
    const body = gcoreLbBody(cfg, spec, tpl);
    expect(body).toMatchObject({
      name: spec.name,
      flavor: 'lb1-1-2',
      vip_ip_family: 'dual',
      tags: { fcp_edge: spec.name },
    });
    expect(body).not.toHaveProperty('vip_network_id');
    const l = body.listeners[0];
    expect(l).toMatchObject({ protocol: 'TCP', protocol_port: 443 });
    expect(l.pools[0]).toMatchObject({
      protocol: 'TCP',
      lb_algorithm: 'ROUND_ROBIN',
      members: [{ address: '198.51.100.7', protocol_port: 443, weight: 1 }],
      healthmonitor: { type: 'TCP', delay: 10, timeout: 5, max_retries: 3, max_retries_down: 3 },
    });
  });

  test('an IPv6-only family is refused at template validation (publishing needs an IPv4)', () => {
    expect(GcoreTemplate().safeParse({ ipFamily: 'ipv6' }).success).toBe(false);
    expect(GcoreTemplate().safeParse({ ipFamily: 'ipv4' }).success).toBe(true);
    expect(GcoreTemplate().safeParse({ ipFamily: 'dual' }).success).toBe(true);
  });

  test('a private VIP is never surfaced as the public v4; the floating ip is', () => {
    expect(gcoreLbAddresses({ vip_address: '10.0.0.5', vip_ipv6_address: '2001:db8::5' })).toEqual({
      v6: '2001:db8::5',
    });
    expect(
      gcoreLbAddresses({
        vip_address: '10.0.0.5',
        floating_ips: [{ floating_ip_address: '203.0.113.50' }],
      }),
    ).toEqual({ v4: '203.0.113.50' });
    expect(gcoreLbAddresses({ vip_address: '203.0.113.9', vip_ipv6_address: 'fd00::1' })).toEqual({
      v4: '203.0.113.9',
    });
  });

  test('private VIP mode requires a network + subnet and adds a new floating ip', () => {
    const priv = GcoreTemplate().parse({ vipMode: 'private' });
    expect(() => gcoreLbBody(cfg, spec, priv)).toThrow(/networkId/);
    const body = gcoreLbBody({ ...cfg, networkId: 'net', subnetId: 'sub' }, spec, priv);
    expect(body).toMatchObject({
      vip_network_id: 'net',
      vip_subnet_id: 'sub',
      floating_ip: { source: 'new' },
    });
  });
});

describe('gcore: options', () => {
  test('options left unset send a TCP check and no check port', () => {
    const pool = gcoreLbBody(cfg, spec, tpl).listeners[0]!.pools[0]!;
    expect(pool.healthmonitor).toEqual({
      type: 'TCP',
      delay: 10,
      timeout: 5,
      max_retries: 3,
      max_retries_down: 3,
    });
    expect(pool.members[0]).toEqual({ address: '198.51.100.7', protocol_port: 443, weight: 1 });
  });

  test('the node timeouts stay on the listener, where FCP always sent them', () => {
    const l = gcoreLbBody(cfg, spec, GcoreTemplate().parse({ timeoutMemberDataMs: 120_000 }))
      .listeners[0]!;
    expect(l).toMatchObject({ timeout_member_connect: 5000, timeout_member_data: 120_000 });
    // Nothing nobody chose is added to the pool: a replacement sends what it did.
    expect(l.pools[0]).not.toHaveProperty('timeout_member_connect');
    expect(l.pools[0]).not.toHaveProperty('timeout_member_data');
  });

  test('an HTTP check carries its fields and a check port reaches the member', () => {
    const pool = gcoreLbBody(
      cfg,
      spec,
      GcoreTemplate().parse({
        healthMonitor: {
          delay: 10,
          timeout: 5,
          maxRetries: 3,
          maxRetriesDown: 3,
          type: 'HTTP',
          port: 8080,
          httpVersion: '1.1',
        },
      }),
    ).listeners[0]!.pools[0]!;
    expect(pool.healthmonitor).toMatchObject({
      type: 'HTTP',
      http_method: 'GET',
      url_path: '/',
      expected_codes: '200',
      http_version: '1.1',
    });
    expect(pool.members[0]).toMatchObject({ monitor_port: 8080 });
  });

  test('a second VIP reported under additional_vips is the IPv6 address', () => {
    expect(
      gcoreLbAddresses({
        vip_address: '203.0.113.5',
        additional_vips: [{ ip_address: '2001:db8::5' }],
      }),
    ).toEqual({ v4: '203.0.113.5', v6: '2001:db8::5' });
  });
});

describe('gcore: provisioning steps', () => {
  test('runStep POSTs with the APIKey header and returns the task as opRef', async () => {
    const stub = mockFetch(() => jsonRes({ tasks: ['task-1'] }));
    const [step] = gcoreProvider.planProvision(cfg, spec, tpl);
    const out = await gcoreProvider.runStep(cfg, step, spec, tpl, emptyLedger);
    expect(out).toEqual({ status: 'requested', opRef: 'task-1', resources: [] });
    expect(stub.calls[0]).toMatchObject({ path: '/cloud/v1/loadbalancers/11/22', method: 'POST' });
    expect(stub.calls[0].headers.authorization).toBe('APIKey SECRET_GCORE_KEY');
  });

  test('a create Gcore refuses for good (400 validation-error) stops the run with its words; a conflict, a rate limit, a fault or a timeout stay unknown', async () => {
    const [step] = gcoreProvider.planProvision(cfg, spec, tpl);
    const refusal = {
      error_code: 'validation-error',
      message: '1 input is not valid',
      errors: [{ loc: 'listeners.0.allowed_cidrs.0', msg: '192.0.2.10/24 has host bits set' }],
    };
    mockFetch(() => jsonRes(refusal, 400));
    const out = await gcoreProvider.runStep(cfg, step, spec, tpl, emptyLedger);
    expect(out).toMatchObject({
      status: 'partial',
      resources: [],
      code: 'create_refused',
      refused: true,
    });
    const detail = out.status === 'partial' ? (out.detail ?? '') : '';
    expect(detail).toContain('1 input is not valid');
    expect(detail).toContain('has host bits set');
    // Address literals and the key never travel.
    expect(detail).not.toContain('192.0.2.10');
    expect(detail).not.toContain('SECRET_GCORE_KEY');
    for (const status of [408, 409, 429, 500, 503]) {
      mockFetch(() => jsonRes({ message: 'try later' }, status));
      const err = await gcoreProvider.runStep(cfg, step, spec, tpl, emptyLedger).catch((e) => e);
      expect(err.meta.status).toBe(status);
    }
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw Object.assign(new Error('aborted'), { name: 'AbortError' });
      }),
    );
    const timedOut = await gcoreProvider.runStep(cfg, step, spec, tpl, emptyLedger).catch((e) => e);
    expect(timedOut.meta).toMatchObject({ timedOut: true });
  });

  test('pollStep maps FINISHED → done with every created resource, ERROR → partial, else requested', async () => {
    const [step] = gcoreProvider.planProvision(cfg, spec, tpl);
    mockFetch(() =>
      jsonRes({
        id: 't',
        state: 'FINISHED',
        created_resources: { loadbalancers: ['lb-1'], floatingips: ['fip-1'] },
      }),
    );
    expect(await gcoreProvider.pollStep!(cfg, step, 't', emptyLedger)).toEqual({
      status: 'done',
      resources: [
        { kind: 'lb', resourceId: 'lb-1', ownership: 'created' },
        { kind: 'floating_ip', resourceId: 'fip-1', ownership: 'created' },
      ],
    });
    mockFetch(() =>
      jsonRes({ id: 't', state: 'ERROR', created_resources: { loadbalancers: ['lb-1'] } }),
    );
    expect(await gcoreProvider.pollStep!(cfg, step, 't', emptyLedger)).toMatchObject({
      status: 'partial',
      code: 'task_error',
      resources: [{ resourceId: 'lb-1' }],
    });
    mockFetch(() => jsonRes({ id: 't', state: 'RUNNING' }));
    expect(await gcoreProvider.pollStep!(cfg, step, 't', emptyLedger)).toMatchObject({
      status: 'requested',
      opRef: 't',
    });
  });
});

describe('gcore: discovery', () => {
  const [step] = gcoreProvider.planProvision(cfg, spec, tpl);

  test('with a known task: running → unresolved, finished → found', async () => {
    const ledger: Ledger = {
      steps: [
        {
          stepId: 'lb',
          kind: 'create_lb',
          resourceName: spec.name,
          state: 'unresolved',
          opRef: 'task-9',
          attempt: 1,
        },
      ],
      resources: [],
    };
    mockFetch(() => jsonRes({ id: 'task-9', state: 'RUNNING' }));
    expect(await gcoreProvider.discover(cfg, step, spec, ledger, 1)).toEqual({
      status: 'unresolved',
    });
    mockFetch(() =>
      jsonRes({ id: 'task-9', state: 'FINISHED', created_resources: { loadbalancers: ['lb-7'] } }),
    );
    expect(await gcoreProvider.discover(cfg, step, spec, ledger, 1)).toMatchObject({
      status: 'found',
      resources: [{ resourceId: 'lb-7' }],
    });
  });

  test('without a task: name match → found (adopted); absence is unresolved first, confirmed on the second look', async () => {
    mockFetch(() =>
      jsonRes({
        results: [{ id: 'lb-x', name: spec.name, vip_address: '203.0.113.9', floating_ips: [] }],
      }),
    );
    const found = await gcoreProvider.discover(cfg, step, spec, emptyLedger, 1);
    expect(found).toMatchObject({
      status: 'found',
      resources: [{ kind: 'lb', resourceId: 'lb-x', ownership: 'adopted' }],
      addresses: { v4: '203.0.113.9' },
    });
    mockFetch(() => jsonRes({ results: [{ id: 'other', name: 'someone-else' }] }));
    expect(await gcoreProvider.discover(cfg, step, spec, emptyLedger, 1)).toEqual({
      status: 'unresolved',
    });
    // Without any reference time the settle floor cannot be proven (a lost
    // settle must not let a 40-second-old create be declared absent): stays
    // unresolved. The orchestrator always supplies a fallback startedAt.
    expect(await gcoreProvider.discover(cfg, step, spec, emptyLedger, 2)).toEqual({
      status: 'unresolved',
    });
  });

  test('absence needs BOTH two quiet looks AND the settle floor since the step started', async () => {
    const settle = EDGE_PROVIDER_CAPABILITIES.gcore.discoverySettleMs;
    const ledgerAt = (startedAt: number): Ledger => ({
      steps: [
        {
          stepId: 'lb',
          kind: 'create_lb',
          resourceName: spec.name,
          state: 'unresolved',
          attempt: 1,
          startedAt,
        },
      ],
      resources: [],
    });
    mockFetch(() => jsonRes({ results: [] }));
    // Two looks ~40s apart are not enough: the create may still be registering.
    expect(await gcoreProvider.discover(cfg, step, spec, ledgerAt(Date.now() - 40_000), 2)).toEqual(
      { status: 'unresolved' },
    );
    expect(await gcoreProvider.discover(cfg, step, spec, ledgerAt(Date.now() - 40_000), 5)).toEqual(
      { status: 'unresolved' },
    );
    // Enough wall clock but only one look: still unresolved.
    expect(
      await gcoreProvider.discover(cfg, step, spec, ledgerAt(Date.now() - settle - 1000), 1),
    ).toEqual({ status: 'unresolved' });
    expect(
      await gcoreProvider.discover(cfg, step, spec, ledgerAt(Date.now() - settle - 1000), 2),
    ).toEqual({ status: 'confirmed_absent' });
  });

  test('a task in ERROR with no created resources still consults the by-name listing', async () => {
    const ledger: Ledger = {
      steps: [
        {
          stepId: 'lb',
          kind: 'create_lb',
          resourceName: spec.name,
          state: 'unresolved',
          opRef: 'task-err',
          attempt: 1,
          startedAt: Date.now(),
        },
      ],
      resources: [],
    };
    const stub = mockFetch((c) => {
      if (c.path === '/cloud/v1/tasks/task-err')
        return jsonRes({ id: 'task-err', state: 'ERROR', created_resources: {} });
      if (c.path === '/cloud/v1/loadbalancers/11/22')
        return jsonRes({
          results: [{ id: 'lb-late', name: spec.name, vip_address: '203.0.113.11' }],
        });
      throw new Error(`unexpected ${c.method} ${c.url}`);
    });
    expect(await gcoreProvider.discover(cfg, step, spec, ledger, 1)).toMatchObject({
      status: 'found',
      resources: [{ kind: 'lb', resourceId: 'lb-late', ownership: 'adopted' }],
    });
    expect(stub.calls.map((c) => c.path)).toEqual([
      '/cloud/v1/tasks/task-err',
      '/cloud/v1/loadbalancers/11/22',
    ]);
    // Same errored task, nothing listed, just started: unresolved (not absent).
    mockFetch((c) =>
      c.path === '/cloud/v1/tasks/task-err'
        ? jsonRes({ id: 'task-err', state: 'ERROR' })
        : jsonRes({ results: [] }),
    );
    expect(await gcoreProvider.discover(cfg, step, spec, ledger, 1)).toEqual({
      status: 'unresolved',
    });
  });
});

describe('gcore: describe / destroy', () => {
  const ledger: Ledger = {
    steps: [],
    resources: [
      {
        stepId: 'lb',
        kind: 'lb',
        resourceId: 'lb-1',
        ownership: 'created',
        deleteState: 'present',
      },
    ],
  };

  test('describe maps statuses, splits v4/v6 and adopts a floating ip the ledger lacks', async () => {
    mockFetch(() =>
      jsonRes({
        id: 'lb-1',
        provisioning_status: 'ACTIVE',
        operating_status: 'ONLINE',
        vip_address: '203.0.113.5',
        vip_ipv6_address: '2001:db8::5',
        floating_ips: [{ id: 'fip-2', floating_ip_address: '203.0.113.50' }],
      }),
    );
    const d = await gcoreProvider.describe(cfg, ledger);
    expect(d).toMatchObject({
      state: 'active',
      health: 'online',
      addresses: { v4: '203.0.113.50', v6: '2001:db8::5' },
      resources: [{ kind: 'floating_ip', resourceId: 'fip-2' }],
    });
    mockFetch(() =>
      jsonRes({ id: 'lb-1', provisioning_status: 'PENDING_CREATE', operating_status: 'OFFLINE' }),
    );
    expect(await gcoreProvider.describe(cfg, ledger)).toMatchObject({
      state: 'pending',
      health: 'offline',
    });
    mockFetch(() => jsonRes({ message: 'nope' }, 404));
    expect(await gcoreProvider.describe(cfg, ledger)).toMatchObject({ state: 'gone' });
  });

  test('planDestroy: the lb goes before a floating ip describe() appended after it', () => {
    const l: Ledger = {
      steps: [],
      resources: [
        ledger.resources[0],
        {
          stepId: 'describe',
          kind: 'floating_ip',
          resourceId: 'fip-2',
          ownership: 'created',
          deleteState: 'present',
        },
      ],
    };
    expect(gcoreProvider.planDestroy(cfg, l).map((r) => r.resourceId)).toEqual(['lb-1', 'fip-2']);
  });

  test('destroy requests a delete task; confirm reads PENDING_DELETE as unresolved, ACTIVE as still_present, 404 as gone', async () => {
    // The balancer is read first (with its DDoS profile) and the addresses'
    // profiles listed: none, so the delete goes out.
    const stub = mockFetch((c) =>
      c.method === 'DELETE'
        ? jsonRes({ tasks: ['del-1'] })
        : c.path.startsWith('/cloud/v1/ddos/')
          ? jsonRes({ results: [] })
          : jsonRes({ id: 'lb-1', provisioning_status: 'ACTIVE', vip_address: '203.0.113.5' }),
    );
    const out = await gcoreProvider.runDestroy(cfg, ledger.resources[0], ledger);
    expect(out).toEqual({ status: 'delete_requested', opRef: 'del-1' });
    expect(stub.calls.filter((c) => c.method === 'DELETE')).toMatchObject([
      { method: 'DELETE', path: '/cloud/v1/loadbalancers/11/22/lb-1' },
    ]);
    mockFetch(() => jsonRes({ id: 'lb-1', provisioning_status: 'PENDING_DELETE' }));
    expect(await gcoreProvider.confirmDestroyed!(cfg, ledger.resources[0], ledger)).toEqual({
      status: 'unresolved',
    });
    // Still ACTIVE after the request: the delete never landed → re-issue.
    mockFetch(() => jsonRes({ id: 'lb-1', provisioning_status: 'ACTIVE' }));
    expect(await gcoreProvider.confirmDestroyed!(cfg, ledger.resources[0], ledger)).toEqual({
      status: 'still_present',
    });
    mockFetch(() => jsonRes({}, 404));
    expect(await gcoreProvider.confirmDestroyed!(cfg, ledger.resources[0], ledger)).toEqual({
      status: 'confirmed_gone',
    });
    // A floating ip is read back the same way.
    const fip = {
      stepId: 'lb',
      kind: 'floating_ip',
      resourceId: 'fip-1',
      ownership: 'created' as const,
      deleteState: 'delete_requested' as const,
    };
    const s2 = mockFetch(() => jsonRes({ id: 'fip-1', status: 'ACTIVE' }));
    expect(await gcoreProvider.confirmDestroyed!(cfg, fip, ledger)).toEqual({
      status: 'still_present',
    });
    expect(s2.calls[0].path).toBe('/cloud/v1/floatingips/11/22/fip-1');
    // Unknown kinds are never assumed gone.
    const odd = { ...fip, kind: 'mystery' };
    expect(await gcoreProvider.runDestroy(cfg, odd, ledger)).toEqual({ status: 'unresolved' });
    expect(await gcoreProvider.confirmDestroyed!(cfg, odd, ledger)).toEqual({
      status: 'unresolved',
    });
  });

  test('destroy: DELETE throws (unknown outcome), then confirm reads 404 → gone', async () => {
    mockFetch(() => jsonRes({ message: 'busy' }, 503));
    await expect(gcoreProvider.runDestroy(cfg, ledger.resources[0], ledger)).rejects.toMatchObject({
      meta: { status: 503, retryable: true },
    });
    mockFetch(() => jsonRes({}, 404));
    expect(await gcoreProvider.confirmDestroyed!(cfg, ledger.resources[0], ledger)).toEqual({
      status: 'confirmed_gone',
    });
  });

  test('errors never leak the api key or host', async () => {
    mockFetch(() => jsonRes({ message: 'bad key SECRET_GCORE_KEY' }, 401));
    let err: unknown;
    try {
      await gcoreProvider.describe(cfg, ledger);
    } catch (e) {
      err = e;
    }
    const blob = errorBlob(err);
    expect(blob).not.toContain('SECRET_GCORE_KEY');
    expect(blob).not.toContain('api.gcore.com');
    expect(blob).toContain('401');
  });

  test('discoverOptions lists projects + regions from the key alone, and networks with their subnets once both are chosen', async () => {
    mockFetch((c) => {
      if (c.path === '/cloud/v1/projects')
        return jsonRes({
          results: [
            { id: 11, name: 'Project A' },
            { id: 12, name: 'Project B' },
          ],
        });
      if (c.path === '/cloud/v1/regions')
        return jsonRes({ results: [{ id: 22, display_name: 'Region X' }] });
      if (c.path === '/cloud/v1/networks/11/22')
        return jsonRes({ results: [{ id: 'net-1', name: 'private' }] });
      if (c.path === '/cloud/v1/subnets/11/22')
        return jsonRes({
          results: [{ id: 'sub-1', name: 's', network_id: 'net-1', cidr: '10.0.0.0/24' }],
        });
      throw new Error(`unexpected ${c.method} ${c.url}`);
    });
    const keyOnly = await gcoreProvider.discoverOptions!({
      type: 'gcore',
      apiKey: 'SECRET_GCORE_KEY',
    });
    expect(keyOnly.projects).toEqual([
      { id: '11', label: 'Project A' },
      { id: '12', label: 'Project B' },
    ]);
    expect(keyOnly.regions).toEqual([{ id: '22', label: 'Region X' }]);
    expect(keyOnly.networks).toBeUndefined();
    const full = await gcoreProvider.discoverOptions!({ ...cfg });
    expect(full.networks).toEqual([
      { id: 'net-1', label: 'private', subnets: [{ id: 'sub-1', label: 's (10.0.0.0/24)' }] },
    ]);
  });

  test('discoverOptions reports a failing list as a code and still returns the others', async () => {
    mockFetch((c) => {
      if (c.path === '/cloud/v1/projects') return jsonRes({ message: 'nope' }, 403);
      if (c.path === '/cloud/v1/regions')
        return jsonRes({ results: [{ id: 22, display_name: 'R' }] });
      throw new Error(`unexpected ${c.method} ${c.url}`);
    });
    const r = await gcoreProvider.discoverOptions!({ type: 'gcore', apiKey: 'k' });
    expect(r.projects).toBeUndefined();
    expect(r.regions).toEqual([{ id: '22', label: 'R' }]);
    expect(r.errors?.projects).toBeDefined();
  });

  test('discoverOptions offers only ACTIVE regions that answer the load balancer listing', async () => {
    const probed: string[] = [];
    mockFetch((c) => {
      if (c.path === '/cloud/v1/projects') return jsonRes({ results: [{ id: 11, name: 'P' }] });
      if (c.path === '/cloud/v1/regions')
        return jsonRes({
          results: [
            { id: 26, display_name: 'Usable', state: 'ACTIVE' },
            { id: 112, display_name: 'Refused', state: 'ACTIVE' },
            { id: 7, display_name: 'Maintenance', state: 'MAINTENANCE' },
            { id: 9, display_name: 'Flaky', state: 'ACTIVE' },
          ],
        });
      const m = /^\/cloud\/v1\/loadbalancers\/11\/(\d+)$/.exec(c.path);
      if (m) {
        probed.push(m[1]);
        if (m[1] === '112') return jsonRes({ message: 'Region is not available' }, 400);
        if (m[1] === '9') return jsonRes({ message: 'try later' }, 503);
        return jsonRes({ results: [] });
      }
      throw new Error(`unexpected ${c.method} ${c.url}`);
    });
    const r = await gcoreProvider.discoverOptions!({ type: 'gcore', apiKey: 'k' });
    // Refused is dropped; a 5xx says nothing about the region, so Flaky stays.
    expect(r.regions).toEqual([
      { id: '26', label: 'Usable' },
      { id: '9', label: 'Flaky' },
    ]);
    expect(probed.sort()).toEqual(['112', '26', '9']);
  });

  test('a failing credential test carries the redacted provider answer', async () => {
    mockFetch(() =>
      jsonRes({ message: 'Region 112 is not available for 203.0.113.9 key SECRET_GCORE_KEY' }, 400),
    );
    const r = await gcoreProvider.testCredentials(cfg);
    expect(r).toMatchObject({ ok: false, code: '400' });
    expect(r.detail).toContain('Region 112 is not available');
    expect(r.detail).not.toContain('203.0.113.9');
    expect(r.detail).not.toContain('SECRET_GCORE_KEY');
  });
});
