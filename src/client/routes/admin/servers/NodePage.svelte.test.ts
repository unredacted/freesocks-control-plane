import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount, type Component } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { router } from '@client/stores/router.svelte';
import { realityClientRefusal } from '@shared/contracts/realityClients';
import { mountWithQuery } from '../../../testing/mountWithQuery';
import * as acknowledgments from './lib/acknowledgments.svelte';
import NodePage from './NodePage.svelte';
import RelayPage from '../edges/RelayPage.svelte';
import OriginPage from '../edges/simple/NodePage.svelte';

/**
 * A node's page end to end against canned API answers: the header and its six
 * tabs, the transport cards, and the old origin details address finding the
 * node page (or an origin added by hand's own page) at runtime.
 */
vi.hoisted(() => {
  window.matchMedia ??= ((query: string) => ({
    matches: false,
    media: query,
    onchange: null,
    addEventListener() {},
    removeEventListener() {},
    addListener() {},
    removeListener() {},
    dispatchEvent: () => false,
  })) as never;
  Element.prototype.scrollIntoView ??= () => {};
});

const NOW = '2026-11-09T00:00:00.000Z';
const state = { observedAt: NOW, attemptedAt: NOW, ok: true, errorCode: null, counts: null };
const relay = (slug: string, origin: unknown) => ({
  id: `id-${slug}`,
  slug,
  label: null,
  origin,
  originAddress: 'x',
  locationCode: null,
  hostMode: 'none',
  enabled: true,
  autoRotate: true,
  publishedCount: 1,
  desiredPublished: 2,
  wantedPublished: 2,
  publishedEdgeIds: [],
  standbyEdgeIds: [],
  quarantine: null,
  deleting: false,
  activeRotationId: null,
  suspicion: null,
  qualificationCredential: false,
});
const fronted = relay('node-a', {
  kind: 'panel-node',
  backendServerId: 'b-1',
  nodeName: 'node-a',
  nodeUuid: 'n-1',
});
const manual = relay('office-box', { kind: 'manual' });

const ANSWERS: Record<string, unknown> = {
  '/api/v1/admin/servers/summary': {
    config: { 'manage.observe': true, 'manage.enabled': false },
    instances: [
      {
        ...state,
        id: 'b-1',
        slug: 'panel-a',
        name: 'Panel A',
        backend: 'remnawave',
        isActive: true,
        observable: true,
        writable: true,
        setUp: true,
      },
    ],
  },
  '/api/v1/admin/servers/panel-a/tree': {
    instance: { id: 'b-1', slug: 'panel-a', name: 'Panel A' },
    observable: true,
    state,
    nodes: [
      {
        nodeUuid: 'n-1',
        name: 'node-a',
        address: null,
        port: null,
        countryCode: 'NL',
        online: true,
        isDisabled: false,
        usersOnline: 7,
        tags: [],
        xrayVersion: null,
        frontKeys: null,
        profile: { profileUuid: 'p', name: 'Default', transportCount: 1, changedAt: null },
        transports: [
          {
            tag: 'reality-in',
            transportUuid: 't-1',
            protocol: 'vless',
            port: 443,
            listen: null,
            network: 'raw',
            security: 'reality',
            serverNames: ['a.example'],
            realityTarget: null,
            tlsServerName: null,
            path: null,
            serviceName: null,
            realityPublicKey: null,
            realityPublicKeyMismatch: false,
            addresses: [],
            modeGroups: [{ groupUuid: 'g', name: 'free-group' }],
            realityRefusal: null,
          },
        ],
      },
    ],
    profiles: [],
    modeGroups: [],
    addresses: [],
    unattached: { profiles: [], addresses: [] },
  },
  '/api/v1/admin/servers/panel-a/nodes/intents': { intents: [], holds: [] },
  '/api/v1/admin/servers/panel-a/renames': { renames: [] },
  '/api/v1/admin/servers/panel-a/port-changes': { changes: [] },
  '/api/v1/admin/edges/summary': {
    counts: {},
    relays: [
      { relay: fronted, pool: [], standbys: 0, draining: 0, needsOperator: 0, rotation: null },
    ],
    generatedAt: NOW,
  },
  '/api/v1/admin/edges/relays/lookup?slug=node-a': fronted,
  '/api/v1/admin/edges/relays/lookup?slug=office-box': manual,
};

const failing = new Set<string>();

vi.mock('@client/lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/api')>()),
  apiClient: {
    get: (path: string) =>
      path in ANSWERS && !failing.has(path)
        ? Promise.resolve(ANSWERS[path])
        : // A failure takes a moment, as over the network.
          new Promise((_, reject) => setTimeout(() => reject(new Error(`no ${path}`)), 5)),
    post: () => Promise.reject(new Error('no writes')),
    patch: () => Promise.reject(new Error('no writes')),
    put: () => Promise.reject(new Error('no writes')),
    delete: () => Promise.reject(new Error('no writes')),
  },
}));

let app: ReturnType<typeof mountWithQuery> | null = null;

async function mount(url: string, component: Component<never>, props: object): Promise<string> {
  router.navigate(url, { replace: true });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  app = mountWithQuery(client, component, props as never);
  for (let i = 0; i < 12; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await tick();
  }
  flushSync();
  return (document.body.textContent ?? '').replace(/\s+/g, ' ');
}

afterEach(() => {
  failing.clear();
  vi.restoreAllMocks();
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

describe('the node page', () => {
  test('a header and six tabs; Overview by default', async () => {
    const text = await mount('/admin/servers/nodes/n-1?backend=panel-a', NodePage as never, {
      uuid: 'n-1',
    });
    const bar = document.querySelector('nav[aria-label="Node"]')!;
    expect(
      [...bar.querySelectorAll('a')].map((a) => a.textContent?.replace(/\d+/g, '').trim()),
    ).toEqual(['Overview', 'Addresses', 'Transports', 'Checks', 'Activity', 'Advanced']);
    expect(bar.querySelector('[aria-current="page"]')?.textContent).toContain('Overview');
    expect(document.querySelector('h1')?.textContent?.trim()).toBe('node-a');
    expect(document.querySelector('[data-slot=status-pill]')?.textContent).toContain('Online');
    expect(text).toContain('Member delivery is unknown');
    expect(text).toContain('Fronted');
    expect(text).toContain('Netherlands');
    expect(text).toContain('Backend Panel A');
    expect(document.querySelector('[data-testid="ways-strip"]')).not.toBeNull();
    expect(text).toContain('Modes it serves');
    expect(text).toContain('free-group');
    expect(text).toContain('Action needed');
    expect(text.match(/Check now/g)).toHaveLength(1);
    expect(text).toContain('Partial status');
  });

  test('a tab link carries the page query and names the tab', async () => {
    await mount('/admin/servers/nodes/n-1?backend=panel-a', NodePage as never, { uuid: 'n-1' });
    const hrefs = [...document.querySelectorAll('nav[aria-label="Node"] a')].map((a) =>
      a.getAttribute('href'),
    );
    expect(hrefs[1]).toBe('/admin/servers/nodes/n-1?backend=panel-a&tab=ways');
    expect(hrefs[5]).toBe('/admin/servers/nodes/n-1?backend=panel-a&tab=advanced');
    (document.querySelectorAll('nav[aria-label="Node"] a')[4] as HTMLAnchorElement).click();
    await tick();
    expect(router.search).toBe('?backend=panel-a&tab=activity');
  });

  test('Advanced opens on Identity, with the raw ids in mono', async () => {
    const text = await mount(
      '/admin/servers/nodes/n-1?backend=panel-a&tab=advanced',
      NodePage as never,
      { uuid: 'n-1' },
    );
    const menu = document.querySelector('nav[aria-label="Advanced"]')!;
    expect([...menu.querySelectorAll('a')].map((a) => a.textContent?.trim())).toEqual([
      'Identity',
      'What apps receive',
      'Backend addresses',
      'Profile and groups',
      'Overrides',
      'Logging and egress',
      'Replacements',
      'Pause or remove',
    ]);
    expect(menu.querySelector('[aria-current="page"]')?.textContent?.trim()).toBe('Identity');
    expect(text).toContain('Node id');
    expect(text).toContain('n-1');
  });

  test('the group review returns to the same backend, node and advanced part and stays read-only', async () => {
    const start = '/admin/servers/nodes/n-1?backend=panel-a&tab=advanced&part=transports';
    await mount(start, NodePage as never, { uuid: 'n-1' });
    const link = document.querySelector<HTMLAnchorElement>(
      '[data-testid=node-advanced] a[href*="review=groups"]',
    )!;
    expect(link.getAttribute('href')).toBe(start + '&review=groups');
    link.click();
    await tick();
    expect(document.body.textContent).toContain('This view is read-only');
    expect(document.body.textContent).not.toContain('Add a group');
    expect(document.querySelector('header a')?.getAttribute('href')).toBe(start);
  });

  test('the backend audit scope is available for a fronted node', async () => {
    await mount('/admin/servers/nodes/n-1?backend=panel-a&tab=activity', NodePage as never, {
      uuid: 'n-1',
    });
    // Under "Changes on the backend", after this node's own events.
    const backendLink = [...document.querySelectorAll('a[href^="/admin/audit"]')].find(
      (a) => a.textContent?.trim() === 'View backend audit log',
    );
    expect(backendLink?.getAttribute('href')).toBe(
      '/admin/audit?targetType=backend_server&targetId=b-1&node=n-1&backend=panel-a',
    );
    expect(document.querySelector('details summary')?.textContent).toContain(
      'Changes on the backend',
    );
  });

  test('?tab=transports shows a card per transport', async () => {
    await mount('/admin/servers/nodes/n-1?backend=panel-a&tab=transports', NodePage as never, {
      uuid: 'n-1',
    });
    expect(document.querySelectorAll('[data-testid="transport-card"]')).toHaveLength(1);
    const facts = document.querySelector('[data-testid="transport-facts"]')!.textContent ?? '';
    expect(facts.replace(/\s+/g, ' ')).toMatch(
      /Mode free-group.*Reached .*SNI list .*Encryption REALITY, end to end/,
    );
  });
});

describe('a fronted transport: what members get', () => {
  const TREE = '/api/v1/admin/servers/panel-a/tree';
  const SUMMARY = '/api/v1/admin/servers/summary';
  const SNI = '/api/v1/admin/edges/sni/transports?backend=panel-a';
  const address = (remark: string, over: Record<string, unknown> = {}) => ({
    addressUuid: `h-${remark}`,
    remark,
    address: `${remark}.example`,
    port: 443,
    sni: 'template-sni.example',
    host: null,
    path: null,
    alpn: null,
    fingerprint: null,
    securityLayer: null,
    isDisabled: false,
    isHidden: false,
    tag: null,
    viewPosition: 0,
    configProfileUuid: 'p',
    transportUuid: 't-1',
    nodeUuids: [],
    operatorFront: false,
    fcpOwned: false,
    ...over,
  });
  const managed = {
    switches: {
      names: true,
      findNames: false,
      backendChanges: true,
      backendSetUp: true,
      autoTest: 'off',
    },
    transports: [
      {
        transportUuid: 't-1',
        tag: 'reality-in',
        profileUuid: 'p',
        profileName: 'Default',
        port: 443,
        coverSite: 'cover.example:443',
        listed: 1,
        profileNodes: [{ nodeUuid: 'n-1', name: 'node-a' }],
        list: {
          slug: 'shared-cover',
          label: 'Shared cover',
          enabled: true,
          bindingId: 'bind-1',
          counts: {
            inUse: 1,
            waitingTest: 0,
            toSend: 0,
            idle: 0,
            checking: 0,
            failing: 0,
            off: 0,
          },
          suggestions: 0,
        },
        send: null,
        nodes: [],
        sameCoverSite: [],
      },
    ],
  };
  type Tree = { nodes: { transports: { addresses: unknown[]; security: string }[] }[] };
  const saved = { tree: '', summary: '' };

  /** The page with these addresses on the node's one transport, changes allowed. */
  async function page(addresses: unknown[], over: { security?: string; sni?: unknown } = {}) {
    saved.tree = JSON.stringify(ANSWERS[TREE]);
    saved.summary = JSON.stringify(ANSWERS[SUMMARY]);
    const tree = JSON.parse(saved.tree) as Tree;
    tree.nodes[0]!.transports[0]!.addresses = addresses;
    if (over.security) tree.nodes[0]!.transports[0]!.security = over.security;
    ANSWERS[TREE] = tree;
    const summary = JSON.parse(saved.summary) as { config: Record<string, boolean> };
    summary.config['manage.enabled'] = true;
    ANSWERS[SUMMARY] = summary;
    if (over.sni !== undefined) ANSWERS[SNI] = over.sni;
    await mount('/admin/servers/nodes/n-1?backend=panel-a&tab=transports', NodePage as never, {
      uuid: 'n-1',
    });
    const section = document.querySelector<HTMLElement>('[data-testid="node-transports"]')!;
    return {
      section,
      text: (section.textContent ?? '').replace(/\s+/g, ' '),
      line: section.querySelector('[data-testid="fronted-addresses"]'),
      buttons: [...section.querySelectorAll('button')].map((b) => b.textContent?.trim()),
    };
  }
  afterEach(() => {
    ANSWERS[TREE] = JSON.parse(saved.tree);
    ANSWERS[SUMMARY] = JSON.parse(saved.summary);
    delete ANSWERS[SNI];
    delete ANSWERS['/api/v1/admin/edges/attention'];
    delete ANSWERS['/api/v1/admin/edges/list?relayId=id-node-a'];
  });

  test('one REALITY alert can be acknowledged, restored and reviewed across node tabs', async () => {
    const prefs = new acknowledgments.Acknowledgments('node-test');
    vi.spyOn(acknowledgments, 'useAcknowledgments').mockReturnValue(() => prefs);
    const kind = 'reality_refuses_clients';
    const refusal = realityClientRefusal({ minClientVer: '1.8.1', maxClientVer: null }, '26.9.9')!;
    ANSWERS['/api/v1/admin/edges/attention'] = {
      origins: [
        {
          relaySlug: fronted.slug,
          status: { kind: 'needs-you', code: kind, dot: 'amber', delivery: { kind: 'serving' } },
        },
      ],
      items: [
        {
          id: 'reality-1',
          kind,
          severity: 'warning',
          relaySlug: fronted.slug,
          relayId: fronted.id,
          action: 'open_relay',
          since: NOW,
          code: null,
          facts: {
            count: 1,
            refuses: refusal.refuses,
            transports: [{ tag: 'reality-in', refusal }],
          },
        },
      ],
    };
    ANSWERS['/api/v1/admin/edges/list?relayId=id-node-a'] = [];
    await page([address('node-a-relay', { fcpOwned: true })]);
    const banner = () => document.querySelector('section[aria-label="Member availability"]');
    const click = async (selector: string) => {
      const button = document.querySelector<HTMLElement>(selector);
      expect(button, selector).toBeTruthy();
      button!.click();
      await tick();
    };
    const acknowledge = 'button[aria-label^="Acknowledge: REALITY"]';
    expect(banner()?.textContent).toContain('1 transport · sing-box');
    await click('nav[aria-label="Node"] a:first-of-type');
    expect(banner()).toBeNull();
    expect(document.body.textContent?.match(/REALITY client compatibility/g)).toHaveLength(1);
    expect(document.body.textContent).toContain('reality-in · Xray 26.9.9');
    expect(document.body.textContent).toContain('Use another node for sing-box users');
    expect(document.body.textContent).not.toMatch(/Open the node|Mihomo/);
    await click(acknowledge);
    expect(document.activeElement).toBe(document.querySelector('[data-ack-summary]'));
    expect(document.body.textContent).not.toContain('REALITY client compatibility');
    await click('nav[aria-label="Node"] a[href*="tab=transports"]');
    expect(banner()).toBeNull();
    await click('nav[aria-label="Node"] a:first-of-type');
    await click('[data-ack-summary]');
    await click('button[aria-label^="Restore REALITY"]');
    expect(document.querySelector(acknowledge)).toBeTruthy();
    await click('nav[aria-label="Node"] a[href*="tab=transports"]');
    await click(acknowledge);
    expect(banner()).toBeNull();
    localStorage.removeItem(prefs.key!);
  });

  test("the Host FCP keeps is not an address to edit: one line says the node's addresses and its SNI list", async () => {
    const p = await page([address('node-a-relay', { fcpOwned: true })], { sni: managed });
    expect(p.line?.textContent?.replace(/\s+/g, ' ').trim()).toBe(
      "One of this node's addresses, with an SNI from the SNI list Shared cover.",
    );
    // The template's own remark, address and SNI are not shown as what members get.
    expect(p.text).not.toContain('node-a-relay');
    expect(p.text).not.toContain('template-sni.example');
    expect(p.text).not.toContain('None yet.');
    expect(p.buttons).not.toContain('node-a-relay');
    const links = [...p.line!.querySelectorAll('a')].map((a) => [
      a.textContent?.trim(),
      a.getAttribute('href'),
    ]);
    expect(links).toEqual([
      ["this node's addresses", '/admin/servers/nodes/n-1?backend=panel-a&tab=ways'],
      ['Shared cover', '/admin/servers/snis/lists/shared-cover'],
    ]);
    // The SNI list is a fact on the card, a link to the list.
    expect(p.text).toContain('SNI list Shared cover');
  });

  test('no SNI list manages the transport: its SNIs are set by hand, on its card', async () => {
    const byHand = { ...managed, transports: [{ ...managed.transports[0]!, list: null }] };
    const p = await page([address('node-a-relay', { fcpOwned: true })], { sni: byHand });
    expect(p.line?.textContent?.replace(/\s+/g, ' ').trim()).toBe(
      "One of this node's addresses, with one of the SNIs set on it by hand.",
    );
    expect([...p.line!.querySelectorAll('a')].map((a) => a.getAttribute('href'))).toEqual([
      '/admin/servers/nodes/n-1?backend=panel-a&tab=ways',
    ]);
    expect(p.text).toContain('SNI list 1 SNI, set by hand');
    expect(p.section.querySelector('[data-testid="transport-snis"]')).not.toBeNull();
  });

  test('a failed SNI read is never said as set by hand', async () => {
    // No answer for the SNI read: whether a list manages the transport is not known.
    const p = await page([address('node-a-relay', { fcpOwned: true })]);
    for (let i = 0; i < 5; i++) {
      await new Promise((r) => setTimeout(r, 20));
      await tick();
    }
    const line = p.section.querySelector('[data-testid="fronted-addresses"]')!;
    expect(line.textContent?.replace(/\s+/g, ' ').trim()).toBe(
      "One of this node's addresses, with one of its SNIs.",
    );
    expect(line.textContent).not.toMatch(/by hand|SNI list/);
    expect([...line.querySelectorAll('a')].map((a) => a.getAttribute('href'))).toEqual([
      '/admin/servers/nodes/n-1?backend=panel-a&tab=ways',
    ]);
    const facts = p.section.querySelector('[data-testid="transport-facts"]')!.textContent ?? '';
    expect(facts).not.toMatch(/by hand/);
  });

  test('a transport without SNIs says the addresses only', async () => {
    const p = await page([address('node-a-relay', { fcpOwned: true })], { security: 'tls' });
    expect(p.line?.textContent?.replace(/\s+/g, ' ').trim()).toBe("One of this node's addresses.");
  });

  test('addresses made by hand and the operator fronts: in Details, each with Edit', async () => {
    const p = await page(
      [
        address('node-a-relay', { fcpOwned: true }),
        address('by-hand'),
        address('own-lb', { operatorFront: true }),
      ],
      { sni: managed },
    );
    expect(p.line).not.toBeNull();
    const labels = [...p.section.querySelectorAll('button')].map((b) =>
      b.getAttribute('aria-label'),
    );
    expect(labels).toEqual(expect.arrayContaining(['Edit by-hand', 'Edit own-lb']));
    expect(labels).not.toContain('Edit node-a-relay');
    // The row is fronted: an address by hand is in Details, not the row's first action.
    const inDetails = [...p.section.querySelectorAll('details button')].map((b) =>
      b.textContent?.trim(),
    );
    expect(inDetails).toContain('Add an address');
    expect(p.text).toContain('1 old front is left out of subscriptions.');
    expect(p.text).toContain('Old fronts');
    expect(p.text).toContain('Reached Fronted');
  });

  test('a node nothing fronts: direct addresses and the shared port change are separate', async () => {
    const p = await page([address('by-hand')]);
    expect(p.line).toBeNull();
    expect(p.text).toContain('Reached Direct, 1 address');
    expect(p.text).toContain('Members get 1 address of this node.');
    expect(p.text).toContain('by-hand.example:443 · template-sni.example');
    expect(p.text).toContain('Running');
    expect(p.text).toContain('tcp/443');
    const card = p.section.querySelector('[data-testid="transport-card"]')!;
    const details = card.querySelector('[data-testid="transport-details"]')!;
    expect(details.querySelector('[aria-label="Edit by-hand"]')).not.toBeNull();
    expect(details.textContent).toContain('Add an address');
    expect(details.textContent).not.toContain('Change port');
    expect(card.textContent).toContain('Change port');
    expect(p.section.querySelector('a[href*="part=transports"]')?.getAttribute('href')).toBe(
      '/admin/servers/nodes/n-1?backend=panel-a&tab=advanced&part=transports',
    );
  });
});

describe('Transports grouped by mode: the encrypted twin on its row', () => {
  const TREE = '/api/v1/admin/servers/panel-a/tree';
  const SUMMARY = '/api/v1/admin/servers/summary';
  const INTENTS = '/api/v1/admin/servers/panel-a/nodes/intents';
  const saved = { tree: '', summary: '', intents: '' };
  const host = (remark: string) => ({
    addressUuid: `h-${remark}`,
    remark,
    address: `${remark}.example`,
    port: 443,
    sni: null,
    host: null,
    path: null,
    alpn: null,
    fingerprint: null,
    securityLayer: null,
    isDisabled: false,
    isHidden: false,
    tag: null,
    viewPosition: 0,
    configProfileUuid: 'p',
    transportUuid: null,
    nodeUuids: [],
    operatorFront: false,
    fcpOwned: true,
  });
  const ws = (tag: string, over: Record<string, unknown>) => ({
    tag,
    transportUuid: `t-${tag}`,
    protocol: 'vless',
    port: 8443,
    listen: '127.0.0.1',
    network: 'ws',
    security: 'none',
    serverNames: null,
    realityTarget: null,
    tlsServerName: null,
    path: '/ws',
    serviceName: null,
    realityPublicKey: null,
    realityPublicKeyMismatch: false,
    encrypted: false,
    addresses: [host(`tmpl-${tag}`)],
    modeGroups: [{ groupUuid: 'g', name: 'Freedom-WebSocket' }],
    twin: false,
    realityRefusal: null,
    ...over,
  });
  const intent = {
    id: 'i-1',
    name: 'node-a',
    machineName: null,
    mode: {
      slug: 'freedom-ws',
      name: 'Freedom-WebSocket',
      shape: { transport: 'ws', fronting: 'edge-l7' },
    },
    modeEnabled: true,
    state: 'ready',
    code: null,
    stage: 'live',
    disposition: 'live',
    machineRevision: 1,
    appliedRevision: 1,
    registeredAt: NOW,
    roleSeenAt: NOW,
    nodeUuid: 'n-1',
    addressUuids: [],
    adopted: false,
    origin: { hostname: null, dns: 'none' },
    maintenance: false,
    run: null,
    protection: null,
    retirement: null,
    extraModes: [],
    staleRoutes: [],
    twin: {
      state: 'serving',
      code: null,
      route: { path: '/wse', port: 8444 },
      routeBy: 'role',
      routeServed: true,
      fronts: { checked: 3, published: 3 },
      since: NOW,
    },
    updatedAt: NOW,
  };

  afterEach(() => {
    ANSWERS[TREE] = JSON.parse(saved.tree);
    ANSWERS[SUMMARY] = JSON.parse(saved.summary);
    ANSWERS[INTENTS] = JSON.parse(saved.intents);
  });

  async function page(manage: boolean) {
    saved.tree = JSON.stringify(ANSWERS[TREE]);
    saved.summary = JSON.stringify(ANSWERS[SUMMARY]);
    saved.intents = JSON.stringify(ANSWERS[INTENTS]);
    const tree = JSON.parse(saved.tree) as { nodes: { transports: unknown[] }[] };
    tree.nodes[0]!.transports = [
      ws('FREEDOM_WEBSOCKET_E', { twin: true, encrypted: true, port: 8444, path: '/wse' }),
      ws('FREEDOM_WEBSOCKET', {}),
    ];
    ANSWERS[TREE] = tree;
    const summary = JSON.parse(saved.summary) as { config: Record<string, boolean> };
    summary.config['manage.enabled'] = manage;
    ANSWERS[SUMMARY] = summary;
    ANSWERS[INTENTS] = { intents: [intent], holds: [] };
    await mount('/admin/servers/nodes/n-1?backend=panel-a&tab=transports', NodePage as never, {
      uuid: 'n-1',
    });
    const section = document.querySelector<HTMLElement>('[data-testid="node-transports"]')!;
    const rows = [...section.querySelectorAll('[data-testid="transport-card"]')];
    return {
      section,
      rows,
      rowText: rows.map((r) => (r.textContent ?? '').replace(/\s+/g, ' ')),
    };
  }

  test("the node's mode on each card, the plain transport first, the twin's status on its card", async () => {
    const p = await page(true);
    expect(p.rows).toHaveLength(2);
    expect(p.rowText[0]).toContain("Mode Freedom-WebSocket · this node's mode");
    expect(p.rowText[0]).toContain("Members get it through this node's fronts.");
    expect(p.rowText[0]).toContain('Encryption Twin on, old apps plain');
    expect(p.rowText[1]).toContain('Freedom-WebSocket, encrypted');
    expect(p.rowText[1]).toContain('Encryption Encrypted twin');
    expect(p.rowText[1]).toContain('Serving. Members get it through 3 fronts.');
    expect(p.rowText[1]).toContain('Route on the node’s front server: /wse to 127.0.0.1:8444.');
    expect(p.rowText[1]).toContain('path /wse · port 8444 behind the front server');
    // Its Stop is in the card's ⋯ menu; no address by hand on the twin.
    const twinButtons = [...p.rows[1]!.querySelectorAll('button')].map(
      (b) => b.textContent?.trim() || b.getAttribute('aria-label'),
    );
    expect(twinButtons).toContain('More for Freedom-WebSocket, encrypted');
    expect(twinButtons).not.toContain('Add an address');
  });

  test('changes off: the same cards, no Edit', async () => {
    const p = await page(false);
    expect(p.rows).toHaveLength(2);
    const labels = [...p.section.querySelectorAll('button')].map((b) => b.textContent?.trim());
    expect(labels).not.toContain('Edit');
    expect(labels).not.toContain('Add a transport');
  });
});

describe('review fixes', () => {
  test('an uncertain port operation never reports the change as sent', async () => {
    const path = '/api/v1/admin/servers/panel-a/port-changes';
    const saved = ANSWERS[path];
    try {
      ANSWERS[path] = {
        changes: [
          {
            id: 'c',
            profileUuid: 'p',
            transportTag: 'SECURE',
            fromPort: 443,
            toPort: 8443,
            state: 'applying',
            code: null,
            nodes: [],
            op: { state: 'outcome_unknown' },
          },
        ],
      };
      await mount('/admin/servers/nodes/n-1?backend=panel-a&tab=transports', NodePage as never, {
        uuid: 'n-1',
      });
      const change = document.querySelector('[aria-labelledby="port-changes"]')!;
      expect(change.textContent).toContain('outcome unknown');
      expect(change.textContent).not.toContain('Sent.');
      expect(change.querySelector('button')).toBeNull();
    } finally {
      ANSWERS[path] = saved;
    }
  });
  test('a failed edge summary read is an error with Retry, never "reach this node directly"', async () => {
    failing.add('/api/v1/admin/edges/summary');
    await mount('/admin/servers/nodes/n-1?backend=panel-a&tab=ways', NodePage as never, {
      uuid: 'n-1',
    });
    for (let i = 0; i < 5; i++) {
      await new Promise((r) => setTimeout(r, 20));
      await tick();
    }
    const text = (document.body.textContent ?? '').replace(/\s+/g, ' ');
    expect(text).not.toContain('Members reach this node directly');
    expect(text).not.toContain('Front this node');
    const buttons = [...document.querySelectorAll('button')].map((b) => b.textContent ?? '');
    expect(buttons.some((b) => /Retry|Try again/.test(b))).toBe(true);
  });

  test('Activity says the fronting read failed, never that nothing fronts the node', async () => {
    failing.add('/api/v1/admin/edges/summary');
    await mount('/admin/servers/nodes/n-1?backend=panel-a&tab=activity', NodePage as never, {
      uuid: 'n-1',
    });
    for (let i = 0; i < 5; i++) {
      await new Promise((r) => setTimeout(r, 20));
      await tick();
    }
    const text = (document.body.textContent ?? '').replace(/\s+/g, ' ');
    expect(text).toContain('Whether anything fronts this node could not be read yet.');
    expect(text).not.toContain('A node nobody fronts');
  });
});

describe('the old origin details address', () => {
  test('manual nodes keep old Hosts links but point to their own ports', async () => {
    await mount('/admin/servers/origins/office-box?tab=advanced&part=hosts', OriginPage as never, {
      slug: 'office-box',
    });
    const section = document.querySelector('[data-testid="node-advanced"]')!;
    expect(section.textContent).toContain('no backend addresses');
    const link = section.querySelector<HTMLAnchorElement>('a[href*="part=transports"]')!;
    expect(link.textContent).toContain('Ports and Hosts plan');
    link.click();
    await tick();
    expect(router.search).toBe('?tab=advanced&part=transports');
  });

  test('the replacement link carries the run to the new page', async () => {
    await mount(
      '/admin/servers/origins/node-a/details?tab=rotations&rotation=r1',
      RelayPage as never,
      { slug: 'node-a' },
    );
    expect(router.search).toBe('?backend=panel-a&rotation=r1&tab=advanced&part=replacements');
  });

  test('a backend node lands on its node page, at the tab that holds it now', async () => {
    await mount('/admin/servers/origins/node-a/details?tab=edges&edge=e1', RelayPage as never, {
      slug: 'node-a',
    });
    expect(router.pathname).toBe('/admin/servers/nodes/n-1');
    expect(router.search).toBe('?backend=panel-a&edge=e1&tab=ways');
  });

  test('the Overview tab lands on Overview', async () => {
    await mount('/admin/servers/origins/node-a/details?tab=overview', RelayPage as never, {
      slug: 'node-a',
    });
    expect(router.search).toBe('?backend=panel-a');
  });

  test('an origin added by hand lands on its own page, which has no Transports tab', async () => {
    await mount('/admin/servers/origins/office-box/details', RelayPage as never, {
      slug: 'office-box',
    });
    expect(router.pathname).toBe('/admin/servers/origins/office-box');
    expect(router.search).toBe('?tab=advanced');
    unmount(app!);
    app = null;
    document.body.innerHTML = '';
    const text = await mount('/admin/servers/origins/office-box', OriginPage as never, {
      slug: 'office-box',
    });
    expect(text).toContain('Added by hand');
    const bar = document.querySelector('nav[aria-label="Node"]')!;
    expect(
      [...bar.querySelectorAll('a')].map((a) => a.textContent?.replace(/\d+/g, '').trim()),
    ).toEqual(['Overview', 'Addresses', 'Checks', 'Activity', 'Advanced']);
  });
});
