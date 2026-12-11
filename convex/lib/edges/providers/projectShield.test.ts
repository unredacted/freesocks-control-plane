// @vitest-environment node
/**
 * The Project Shield adapter against an in-memory DNS zone, a scripted
 * serving probe and a stubbed site API: what it plans, the records it writes
 * and whose they are, the wait for the site to serve the name, what a
 * describe and a destroy do, and what the account and location checks refuse.
 */
import { afterEach, describe, expect, test, vi } from 'vitest';
import { emptyRes, jsonRes, mockFetch } from '../testing/mockFetch';
import { fakeDnsZone, type FakeDnsZone } from '../testing/fakeCloudFront';
import {
  __setProjectShieldDnsClientFactory,
  __setProjectShieldServingProbe,
  assertProjectShieldPlan,
  projectShieldHostnameOf,
  projectShieldProvider as p,
} from './projectShield';
import { EdgeProviderError } from './http';
import type {
  ChildResource,
  EdgeSpec,
  Ledger,
  ProjectShieldConfig,
  ReadinessState,
  ResourceStep,
  StepOutcome,
} from './types';

const ZONE = 'fronts.example.org';
const HOST = 'one.fronts.example.org';
const KEY = 'SECRET_SHIELD_KEY';
const SITE = '1234567890123456';
const V4 = '203.0.113.10';
const V6 = '2001:db8::10';

const cfg = (over: Partial<ProjectShieldConfig> = {}): ProjectShieldConfig => ({
  type: 'projectShield',
  apiKey: KEY,
  siteId: SITE,
  hostnames: [HOST, 'two.fronts.example.org', 'other.example.net'],
  zoneId: 'a'.repeat(32),
  zoneName: ZONE,
  ipv4: V4,
  ipv6: V6,
  dns: { apiToken: 'SECRET_DNS', zoneId: 'a'.repeat(32), zoneName: ZONE, accountId: 'dns' },
  ...over,
});

const spec = (over: Partial<EdgeSpec> = {}): EdgeSpec => ({
  name: 'fcp-relay-node-0123abcd',
  hostname: HOST,
  listeners: [{ edgePort: 443, members: [{ address: 'node.origin.example', port: 443 }] }],
  originTransport: {
    scheme: 'https',
    certPublic: true,
    certNames: ['node.origin.example'],
    acceptsHostHeader: 'any',
  },
  ...over,
});

let zone: FakeDnsZone;
let serving: ReadinessState;
let probed: Array<{ address: string; hostname: string }>;

function world(seed: Parameters<typeof fakeDnsZone>[1] = []) {
  zone = fakeDnsZone(cfg().dns!, seed);
  serving = 'ready';
  probed = [];
  __setProjectShieldDnsClientFactory(() => zone);
  __setProjectShieldServingProbe(async ({ address, hostname }) => {
    probed.push({ address, hostname });
    return serving;
  });
}

afterEach(() => {
  __setProjectShieldDnsClientFactory(null);
  __setProjectShieldServingProbe(null);
  vi.unstubAllGlobals();
});

/** Fold a step outcome into the ledger the way the orchestrator's mutation does. */
function apply(ledger: Ledger, step: ResourceStep, out: StepOutcome): Ledger {
  const resources: ChildResource[] = 'resources' in out ? out.resources : [];
  return {
    steps: [
      ...ledger.steps,
      {
        stepId: step.id,
        kind: step.kind,
        resourceName: step.resourceName,
        state: out.status === 'done' ? 'done' : 'requested',
        attempt: 1,
      },
    ],
    resources: [
      ...ledger.resources,
      ...resources.map((r) => ({
        stepId: step.id,
        kind: r.kind,
        resourceId: r.resourceId,
        ownership: r.ownership,
        deleteState: 'present' as const,
        ...(r.meta ? { meta: JSON.stringify(r.meta) } : {}),
      })),
    ],
  };
}

async function build(c = cfg(), s = spec()): Promise<Ledger> {
  let ledger: Ledger = { steps: [], resources: [] };
  for (const step of p.planProvision(c, s, {})) {
    const out = await p.runStep(c, step, s, {}, ledger);
    expect(out.status).toBe('done');
    ledger = apply(ledger, step, out);
  }
  return ledger;
}

describe('project shield: the plan', () => {
  test('an A record, an AAAA record where the site has an IPv6, then the wait', () => {
    expect(p.planProvision(cfg(), spec(), {}).map((s) => [s.id, s.kind])).toEqual([
      ['dns-a', 'create_dns_record'],
      ['dns-aaaa', 'create_dns_record'],
      ['await-tls', 'await_tls'],
    ]);
    expect(p.planProvision(cfg({ ipv6: undefined }), spec(), {}).map((s) => s.id)).toEqual([
      'dns-a',
      'await-tls',
    ]);
    // Every step is found again by the hostname.
    for (const s of p.planProvision(cfg(), spec(), {})) {
      expect(s.resourceName).toBe(HOST);
      expect(s.discoverability).toBe('by_name');
    }
  });

  test('refused before any call: a name outside the zone, no site address, an address sent as Host', () => {
    const code = (fn: () => void) => {
      try {
        fn();
      } catch (e) {
        return (e as EdgeProviderError).meta.code;
      }
      return null;
    };
    expect(code(() => assertProjectShieldPlan(cfg(), spec(), {}))).toBeNull();
    expect(
      code(() => assertProjectShieldPlan(cfg(), spec({ hostname: 'other.example.net' }), {})),
    ).toBe('hostname_not_in_zone');
    // One label under the zone only: Shield's own certificate covers no deeper name.
    expect(code(() => assertProjectShieldPlan(cfg(), spec({ hostname: `a.b.${ZONE}` }), {}))).toBe(
      'hostname_not_in_zone',
    );
    expect(code(() => assertProjectShieldPlan(cfg({ ipv4: '' }), spec(), {}))).toBe(
      'shield_address_missing',
    );
    expect(
      code(() => assertProjectShieldPlan(cfg(), spec({ originTransport: undefined }), {})),
    ).toBe('origin_transport_missing');
    const byAddress = spec({
      listeners: [{ edgePort: 443, members: [{ address: '198.51.100.7', port: 443 }] }],
    });
    expect(code(() => assertProjectShieldPlan(cfg(), byAddress, { overrideHost: 'origin' }))).toBe(
      'origin_not_a_name',
    );
    expect(code(() => assertProjectShieldPlan(cfg(), byAddress, {}))).toBeNull();
  });
});

describe('project shield: the records', () => {
  test('each record points at the site address, unproxied, marked with the edge name', async () => {
    world();
    const ledger = await build();
    expect(zone.rows).toEqual([
      expect.objectContaining({
        type: 'A',
        name: HOST,
        content: V4,
        proxied: false,
        comment: spec().name,
      }),
      expect.objectContaining({
        type: 'AAAA',
        name: HOST,
        content: V6,
        proxied: false,
        comment: spec().name,
      }),
    ]);
    expect(ledger.resources.map((r) => [r.kind, r.ownership])).toEqual([
      ['dns_record', 'created'],
      ['dns_record', 'created'],
    ]);
    expect(projectShieldHostnameOf(ledger)).toBe(HOST);
  });

  test('a record TTL from the template is sent; the default leaves it to the zone', async () => {
    world();
    const [a] = p.planProvision(cfg(), spec(), {});
    await p.runStep(cfg(), a!, spec(), { dnsTtl: 300 }, { steps: [], resources: [] });
    expect(zone.rows[0]).toMatchObject({ ttl: 300 });
    world();
    await p.runStep(cfg(), a!, spec(), { dnsTtl: 1 }, { steps: [], resources: [] });
    expect(zone.rows[0]).not.toHaveProperty('ttl');
  });

  test('a step run again adopts its own record instead of writing a second', async () => {
    world();
    const [a] = p.planProvision(cfg(), spec(), {});
    const empty: Ledger = { steps: [], resources: [] };
    await p.runStep(cfg(), a!, spec(), {}, empty);
    const again = await p.runStep(cfg(), a!, spec(), {}, empty);
    expect(again).toMatchObject({ status: 'done', resources: [{ ownership: 'adopted' }] });
    expect(zone.rows).toHaveLength(1);
  });

  test("its own record pointing elsewhere is moved; another's record at the name is never touched", async () => {
    world([
      {
        id: 'mine',
        type: 'A',
        name: HOST,
        content: '203.0.113.99',
        proxied: false,
        comment: spec().name,
      },
    ]);
    const [a] = p.planProvision(cfg(), spec(), {});
    const moved = await p.runStep(cfg(), a!, spec(), {}, { steps: [], resources: [] });
    expect(moved.status).toBe('done');
    expect(zone.rows).toEqual([expect.objectContaining({ id: 'mine', content: V4 })]);

    for (const foreign of [
      { type: 'A' as const, content: '198.51.100.9' },
      { type: 'CNAME' as const, content: 'elsewhere.example.net' },
    ]) {
      world([{ id: 'theirs', name: HOST, proxied: false, comment: 'someone-else', ...foreign }]);
      const out = await p.runStep(cfg(), a!, spec(), {}, { steps: [], resources: [] });
      expect(out).toMatchObject({ status: 'partial', code: 'dns_record_exists', refused: true });
      expect(zone.rows).toHaveLength(1);
      expect(zone.rows[0]).toMatchObject({ id: 'theirs', comment: 'someone-else' });
    }
  });

  test('a hand-made record at the site address is taken over: marked, unproxied, removed with the front', async () => {
    // What Shield's own setup leaves behind: both records, no comment, one behind the proxy.
    world([
      { id: 'hand4', type: 'A', name: HOST, content: V4, proxied: true },
      {
        id: 'hand6',
        type: 'AAAA',
        name: HOST,
        content: '2001:0db8:0000:0000:0000:0000:0000:0010',
        proxied: false,
      },
    ]);
    const empty: Ledger = { steps: [], resources: [] };
    const [a] = p.planProvision(cfg(), spec(), {});
    // Not the edge's yet, and nothing to stop for: the step runs.
    expect(await p.discover(cfg(), a!, spec(), empty, 1)).toEqual({ status: 'confirmed_absent' });
    const ledger = await build();
    expect(zone.rows).toHaveLength(2);
    expect(zone.rows.map((r) => [r.id, r.comment, r.proxied])).toEqual([
      ['hand4', spec().name, false],
      ['hand6', spec().name, false],
    ]);
    expect(ledger.resources.map((r) => [r.resourceId, r.ownership])).toEqual([
      ['hand4', 'adopted'],
      ['hand6', 'adopted'],
    ]);
    expect(await p.discover(cfg(), a!, spec(), empty, 1)).toMatchObject({ status: 'found' });
    for (const r of p.planDestroy(cfg(), ledger)) await p.runDestroy(cfg(), r, ledger);
    expect(zone.rows).toHaveLength(0);
  });

  test('never taken over: a marked record, another address, a second record, a CNAME, a zone that cannot mark', async () => {
    const [a] = p.planProvision(cfg(), spec(), {});
    const empty: Ledger = { steps: [], resources: [] };
    const hand = { type: 'A' as const, name: HOST, content: V4, proxied: false };
    const cases: Array<Parameters<typeof fakeDnsZone>[1]> = [
      [{ id: 'x', ...hand, comment: 'another-edge' }],
      [{ id: 'x', ...hand, content: '198.51.100.9' }],
      [
        { id: 'x', ...hand },
        { id: 'y', ...hand, content: '198.51.100.9' },
      ],
      [
        { id: 'x', ...hand },
        { id: 'y', ...hand },
      ],
      [{ id: 'x', ...hand, type: 'CNAME', content: 'elsewhere.example.net' }],
    ];
    for (const seed of cases) {
      world(seed);
      const before = JSON.stringify(zone.rows);
      expect((await p.discover(cfg(), a!, spec(), empty, 1)).status).toBe('ambiguous');
      const out = await p.runStep(cfg(), a!, spec(), {}, empty);
      expect(out).toMatchObject({ status: 'partial', code: 'dns_record_exists', refused: true });
      expect(JSON.stringify(zone.rows)).toBe(before);
    }
    // A client that cannot change a record in place cannot mark one either.
    world([{ id: 'x', ...hand }]);
    delete (zone as { updateRecord?: unknown }).updateRecord;
    expect((await p.discover(cfg(), a!, spec(), empty, 1)).status).toBe('ambiguous');
    expect(await p.runStep(cfg(), a!, spec(), {}, empty)).toMatchObject({
      code: 'dns_record_exists',
    });
    expect(zone.rows).toEqual([{ id: 'x', ...hand }]);
  });

  test('an address the DNS provider stores in another spelling is still the same address', async () => {
    // The location holds the IPv6 expanded; the zone answers it compressed (as Gandi does).
    const expanded = cfg({ ipv6: '2001:0db8:0000:0000:0000:0000:0000:0010' });
    world();
    const original = zone.createRecord.bind(zone);
    zone.createRecord = async (args) =>
      original({ ...args, content: args.type === 'AAAA' ? V6 : args.content });
    const ledger = await build(expanded);
    expect(zone.rows.find((r) => r.type === 'AAAA')).toMatchObject({ content: V6 });
    // Ready, not forever pending on a spelling.
    expect(await p.describe(expanded, ledger)).toMatchObject({
      state: 'active',
      readiness: { dns: 'ready', certificate: 'ready' },
    });
    // The step and its discovery see their own record as done, and write nothing more.
    const aaaa = p.planProvision(expanded, spec(), {}).find((s) => s.id === 'dns-aaaa')!;
    const empty: Ledger = { steps: [], resources: [] };
    expect(await p.discover(expanded, aaaa, spec(), empty, 1)).toMatchObject({ status: 'found' });
    expect(await p.runStep(expanded, aaaa, spec(), {}, empty)).toMatchObject({
      status: 'done',
      resources: [{ ownership: 'adopted' }],
    });
    expect(zone.rows).toHaveLength(2);
  });

  test('discovery: absent, found by its comment, ambiguous for a record of another owner', async () => {
    world();
    const [a, aaaa] = p.planProvision(cfg(), spec(), {});
    const empty: Ledger = { steps: [], resources: [] };
    expect(await p.discover(cfg(), a!, spec(), empty, 1)).toEqual({ status: 'confirmed_absent' });
    await p.runStep(cfg(), a!, spec(), {}, empty);
    expect(await p.discover(cfg(), a!, spec(), empty, 1)).toMatchObject({
      status: 'found',
      resources: [{ kind: 'dns_record', ownership: 'adopted' }],
      addresses: { hostname: HOST },
    });
    // The A record is not the AAAA step's.
    expect(await p.discover(cfg(), aaaa!, spec(), empty, 1)).toEqual({
      status: 'confirmed_absent',
    });
    world([
      { id: 'theirs', type: 'A', name: HOST, content: V4, proxied: false, comment: 'someone-else' },
    ]);
    const found = await p.discover(cfg(), a!, spec(), empty, 1);
    expect(found.status).toBe('ambiguous');
    if (found.status === 'ambiguous') expect(found.candidates[0]!.meta?.candidate).toBe(true);
  });
});

describe('project shield: waiting for the site to serve the name', () => {
  test('held with `hostname_not_served` until a valid certificate answers at the site address', async () => {
    world();
    serving = 'pending';
    const steps = p.planProvision(cfg(), spec(), {});
    const wait = steps.find((s) => s.kind === 'await_tls')!;
    const empty: Ledger = { steps: [], resources: [] };
    const first = await p.runStep(cfg(), wait, spec(), {}, empty);
    expect(first).toEqual({
      status: 'requested',
      opRef: HOST,
      resources: [],
      code: 'hostname_not_served',
    });
    expect(probed).toEqual([{ address: V4, hostname: HOST }]);
    // No answer at all is held the same way: nothing was proven.
    serving = 'unknown';
    expect(await p.pollStep!(cfg(), wait, HOST, empty)).toMatchObject({ status: 'requested' });
    expect(await p.discover(cfg(), wait, spec(), empty, 2)).toEqual({ status: 'unresolved' });
    serving = 'ready';
    expect(await p.pollStep!(cfg(), wait, HOST, empty)).toEqual({
      status: 'done',
      resources: [],
      addresses: { hostname: HOST },
    });
    expect(await p.discover(cfg(), wait, spec(), empty, 2)).toMatchObject({ status: 'found' });
  });
});

describe('project shield: describe, inspect and destroy', () => {
  test('active once the records point at the site and the site serves the name', async () => {
    world();
    const ledger = await build();
    expect(await p.describe(cfg(), ledger)).toEqual({
      state: 'active',
      addresses: { hostname: HOST },
      health: 'unknown',
      readiness: { dns: 'ready', certificate: 'ready' },
    });
    serving = 'pending';
    expect(await p.describe(cfg(), ledger)).toMatchObject({
      state: 'pending',
      code: 'hostname_not_served',
      readiness: { dns: 'ready', certificate: 'pending' },
    });
    // A record someone changed by hand no longer points at the site.
    serving = 'ready';
    zone.rows[0]!.content = '198.51.100.1';
    expect(await p.describe(cfg(), ledger)).toMatchObject({
      state: 'pending',
      readiness: { dns: 'pending', certificate: 'ready' },
    });
  });

  test('nothing built yet is pending; every record gone is gone', async () => {
    world();
    expect(await p.describe(cfg(), { steps: [], resources: [] })).toMatchObject({
      state: 'pending',
      code: 'no_service_yet',
    });
    const ledger = await build();
    zone.rows.splice(0);
    expect(await p.describe(cfg(), ledger)).toMatchObject({ state: 'gone' });
  });

  test('destroy removes its own records and nothing else, and is confirmed by running again', async () => {
    world([
      {
        id: 'theirs',
        type: 'A',
        name: 'other.fronts.example.org',
        content: V4,
        proxied: false,
        comment: 'someone-else',
      },
    ]);
    const ledger = await build();
    const withCandidate: Ledger = {
      ...ledger,
      resources: [
        ...ledger.resources,
        {
          stepId: 'dns-a',
          kind: 'dns_record',
          resourceId: 'theirs',
          ownership: 'adopted',
          deleteState: 'present',
          meta: JSON.stringify({ candidate: true, recordId: 'theirs' }),
        },
      ],
    };
    const plan = p.planDestroy(cfg(), withCandidate);
    expect(plan.map((r) => r.resourceId)).toEqual(
      ledger.resources.map((r) => r.resourceId).reverse(),
    );
    for (const r of plan)
      expect(await p.runDestroy(cfg(), r, withCandidate)).toEqual({ status: 'delete_requested' });
    for (const r of plan)
      expect(await p.runDestroy(cfg(), r, withCandidate)).toEqual({ status: 'confirmed_gone' });
    expect(zone.rows.map((r) => r.id)).toEqual(['theirs']);
    // A kind the adapter never made is not assumed gone.
    expect(
      await p.runDestroy(
        cfg(),
        { stepId: 'x', kind: 'lb', resourceId: 'x', ownership: 'created', deleteState: 'present' },
        ledger,
      ),
    ).toEqual({ status: 'unresolved' });
  });

  test("inspect shows the records and the site's last hour; a refused traffic read is reported, not thrown", async () => {
    world();
    const ledger = await build();
    const api = mockFetch((c) => {
      if (c.path.endsWith('/recaptcha')) return jsonRes({ enable_recaptcha: false });
      if (c.path.startsWith('/api/metrics/site/'))
        return jsonRes({
          data: {
            '2026-12-11T04:00:00+00:00': {
              site_traffic: null,
              http_status_codes: null,
              origin_status_codes: null,
            },
            '2026-12-11T04:01:00+00:00': {
              site_traffic: { http_oks: 0.5, http_errors: 0.05 },
              http_status_codes: { '101': 0.5, '502': 0.05 },
              origin_status_codes: {},
            },
          },
        });
      return emptyRes(404);
    });
    const seen = await p.inspect(cfg(), ledger);
    expect(seen.summary).toMatchObject({
      status: 'records_present',
      addresses: { hostname: HOST },
      listeners: [{ port: 443, protocol: 'https' }],
    });
    expect(seen.raw).toEqual({
      records: [
        { type: 'A', name: HOST, content: V4 },
        { type: 'AAAA', name: HOST, content: V6 },
      ],
      site: {
        recaptcha: false,
        trafficLastHour: {
          minutes: 2,
          requests: 33,
          errors: 3,
          statuses: { '101': 30, '502': 3 },
          originStatuses: {},
        },
      },
    });
    api.route((c) =>
      c.path.endsWith('/recaptcha')
        ? jsonRes({ enable_recaptcha: false })
        : new Response('', { status: 429 }),
    );
    const limited = await p.inspect(cfg(), ledger);
    expect(limited.raw).toMatchObject({ site: { trafficLastHour: 'rate_limited' } });
  });

  test('nothing is listed at the provider', async () => {
    expect(await p.inventory(cfg())).toEqual({ loadBalancers: [], ips: [], flavors: [] });
  });
});

describe('project shield: the account and location checks', () => {
  const site = (recaptcha: boolean) =>
    mockFetch((c) => {
      if (c.path === `/api/sites/${SITE}/ip-allowlists`) return jsonRes([{ id: 1, name: 'x' }]);
      if (c.path === `/api/sites/${SITE}/recaptcha`)
        return jsonRes({ enable_recaptcha: recaptcha });
      return emptyRes(404);
    });

  test('the key is the site’s: the test passes and records the reCAPTCHA switch', async () => {
    const api = site(false);
    expect(await p.testCredentials(cfg())).toEqual({
      ok: true,
      detail: 'recaptcha=off; allowlists=1',
      observed: { shieldRecaptcha: 'off' },
    });
    // The key goes in a header, never in a URL, and no redirect is followed.
    for (const c of api.calls) {
      expect(c.headers['x-api-key']).toBe(KEY);
      expect(c.url).not.toContain(KEY);
      expect(c.redirect).toBe('manual');
    }
  });

  test('a refused key is `token_rejected`, with Shield’s sentence and never the key', async () => {
    mockFetch(
      () =>
        new Response(
          `"api_key" is incorrect, "site_id" is invalid, or API access is not enabled for this site. ${KEY}`,
          { status: 401 },
        ),
    );
    const res = await p.testCredentials(cfg());
    expect(res).toMatchObject({ ok: false, code: 'token_rejected' });
    expect(res.detail).toContain('API access is not enabled');
    expect(JSON.stringify(res)).not.toContain(KEY);
  });

  test('a location: the zone is read through the DNS account, and reCAPTCHA must be off', async () => {
    world();
    site(false);
    expect(await p.checkLocation!(cfg())).toEqual({
      ok: true,
      detail: '',
      observed: {
        zoneStatus: 'active',
        shieldRecaptcha: 'off',
        // Two of the three listed names sit one label under this zone.
        shieldHostnames: '2',
        zonePlan: 'free',
      },
      label: ZONE,
      zoneName: ZONE,
    });
    site(true);
    expect(await p.checkLocation!(cfg())).toMatchObject({
      ok: false,
      code: 'shield_recaptcha_on',
      observed: { shieldRecaptcha: 'on' },
    });
    site(false);
    expect(await p.checkLocation!(cfg({ zoneName: 'elsewhere.example.org' }))).toMatchObject({
      ok: false,
      code: 'zone_name_mismatch',
    });
    expect(await p.checkLocation!(cfg({ hostnames: [] }))).toMatchObject({
      ok: true,
      observed: { shieldHostnames: '0' },
    });
  });

  test('a location whose key is refused reads as refused; an outage is thrown', async () => {
    world();
    mockFetch(() => new Response('Api key is missing.', { status: 401 }));
    expect(await p.checkLocation!(cfg())).toMatchObject({ ok: false, code: 'token_rejected' });
    mockFetch(() => new Response('', { status: 503 }));
    await expect(p.checkLocation!(cfg())).rejects.toBeInstanceOf(EdgeProviderError);
  });
});
