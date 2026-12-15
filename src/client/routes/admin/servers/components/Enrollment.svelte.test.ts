import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { router } from '@client/stores/router.svelte';
import { mountWithQuery } from '@client/testing/mountWithQuery';
import { ModeSetupView } from '@shared/contracts/servers';
import AddNodeDialog from './AddNodeDialog.svelte';
import AdoptNodeDialog from './AdoptNodeDialog.svelte';
import type { OriginKind } from '../../edges/forms/origin';
import NewRelayDialog from '../../edges/forms/NewRelayDialog.svelte';

vi.hoisted(() => {
  window.matchMedia ??= ((media: string) => ({
    matches: false,
    media,
    addEventListener() {},
    removeEventListener() {},
    addListener() {},
    removeListener() {},
  })) as never;
});

const post = vi.fn<(path: string, body: unknown) => Promise<unknown>>();
let intents: unknown[] = [];
let lost = false;
vi.mock('@client/lib/api', async (original) => ({
  ...(await original<typeof import('@client/lib/api')>()),
  apiClient: {
    post: (path: string, body: unknown) => post(path, body),
    get: async (path: string) => {
      if (path.endsWith('/nodes/intents')) {
        if (lost) throw new Error('offline');
        return { intents };
      }
      if (path.includes('/enroll-codes/')) return { state: 'waiting' };
      if (path.endsWith('/backend-servers')) return { servers: [] };
      if (path.endsWith('/connection-modes')) return { modes: [], families: [] };
      throw new Error('Unexpected read');
    },
  },
}));

const mode = ModeSetupView.parse({
  name: 'Direct',
  slug: 'direct',
  shape: { transport: 'reality', fronting: 'direct' },
  familySlug: null,
  acceptProxyProtocol: false,
  ws: null,
  tag: 'example',
  group: { uuid: null, renamedFrom: null },
  placement: 'bound',
  transport: null,
  family: 'none',
});
const modes = [mode, { ...mode, slug: 'other', name: 'Other' }];
const backends = ['east', 'west'].map((slug) => ({
  slug,
  id: slug,
  name: slug,
  modes,
  takenNames: ['cedar-01'],
}));
const route = '/admin/servers/nodes?add=node&server=east&mode=direct&name=cedar-02&step=';
const code = { id: 'sample', code: 'DEMO-ONLY', expiresAt: '2099-01-01T00:00:00Z' };
let app: ReturnType<typeof mountWithQuery>;
let client: QueryClient;
const pause = vi.fn();
beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  intents = [];
  lost = false;
});
afterEach(() => {
  if (app) unmount(app);
  client.clear();
  document.body.innerHTML = '';
  post.mockReset();
  pause.mockReset();
});
async function settle() {
  for (let i = 0; i < 5; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await tick();
  }
  flushSync();
}
async function fresh(step = 'run') {
  router.navigate(route + step, { replace: true });
  app = mountWithQuery(client, AddNodeDialog, {
    backends,
    onClose: vi.fn(),
    onPause: pause,
    onByHand: vi.fn(),
    onFront: vi.fn(),
    onAdopt: vi.fn(),
  });
  await settle();
}
const text = () => document.body.textContent?.replace(/\s+/g, ' ');
async function click(label: string) {
  const b = [...document.querySelectorAll('button')].find((el) => el.textContent?.trim() === label);
  expect(b, label).toBeDefined();
  b!.click();
  await settle();
}
function fill(suffix: string, value: string) {
  const field = document.querySelector<HTMLInputElement>(`input[id$="-${suffix}"]`)!;
  field.value = value;
  field.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
}

test('a duplicate stays editable and installation requires an explicit code request', async () => {
  await fresh('name');
  fill('name', 'cedar-01');
  await click('Continue');
  expect(text()).toContain('This name is taken');
  expect(document.activeElement?.id).toMatch(/-name$/);
  fill('name', 'cedar-03');
  await click('Continue');
  expect(post).not.toHaveBeenCalled();
  post.mockResolvedValue(code);
  await click('Create code');
  expect(post).toHaveBeenCalledWith('/api/v1/admin/servers/east/nodes/enroll-codes', {
    name: 'cedar-03',
    mode: 'direct',
  });
  expect(text()).toContain(code.code);
  expect(router.search).not.toContain(code.code);
  await click('Track activation');
  await click('Close');
  expect(pause).toHaveBeenCalledWith({
    step: 'online',
    server: 'east',
    reach: 'direct',
    name: 'cedar-03',
    mode: 'direct',
  });
});

test.each([
  ['server=east', 'server=west'],
  ['mode=direct', 'mode=other'],
])('changing %s and back discards codes and late replies', async (from, to) => {
  await fresh();
  post.mockResolvedValueOnce(code);
  await click('Create code');
  expect(text()).toContain(code.code);
  let reply!: (v: unknown) => void;
  post.mockImplementationOnce(
    () =>
      new Promise((r) => {
        reply = r;
      }),
  );
  await click('Make a new code');
  router.navigate(route.replace(from, to) + 'run', { replace: true });
  await settle();
  expect(text()).not.toContain(code.code);
  router.navigate(route + 'run', { replace: true });
  await settle();
  reply(code);
  await settle();
  expect(text()).not.toContain(code.code);
  expect(post).toHaveBeenCalledTimes(2);
});

test('an expired command is hidden and replacement is explicit', async () => {
  post
    .mockResolvedValueOnce({ ...code, expiresAt: '2000-01-01T00:00:00Z' })
    .mockResolvedValueOnce(code);
  await fresh();
  await click('Create code');
  expect(text()).toContain('Expired at');
  expect(text()).not.toContain(code.code);
  await click('Make a new code');
  expect(text()).toContain(code.code);
});

const active = {
  stage: 'live',
  state: 'ready',
  name: 'cedar-02',
  mode,
  modeEnabled: true,
  disposition: 'live',
  registeredAt: code.expiresAt,
};
test.each([{ maintenance: true }, { modeEnabled: false }, { disposition: 'unavailable' }])(
  'a live stage alone cannot promise member access with %j',
  async (hold) => {
    intents = [{ ...active, ...hold }];
    await fresh('online');
    expect(text()).toContain('Member access on hold');
    expect(text()).not.toContain('Members can now use');
  },
);
test('retry after a lost connection reads status and names the usable mode', async () => {
  lost = true;
  await fresh('online');
  expect(text()).toContain('Connection lost');
  lost = false;
  intents = [active];
  await click('Try again');
  expect(text()).toContain('Members can now use Direct through cedar-02 on east');
  expect(post).not.toHaveBeenCalled();
});

// --- one flow: how members reach it, Fronts, Done ---------------------------------------------
const fronted = (slug: string, transport: 'reality' | 'ws', name: string) =>
  ModeSetupView.parse({
    ...mode,
    slug,
    name,
    shape: { transport, fronting: transport === 'ws' ? 'edge-l7' : 'edge-l4' },
  });
const reachBackend = {
  slug: 'east',
  id: 'east',
  name: 'east',
  modes: [
    { ...mode, slug: 'privacy-reality', name: 'Privacy-Reality' },
    fronted('freedom-reality', 'reality', 'Freedom-Reality'),
    fronted('freedom-ws', 'ws', 'Freedom-WebSocket'),
  ],
  takenNames: [],
};
async function flow(query: string) {
  router.navigate('/admin/servers/nodes?add=node&server=east&' + query, { replace: true });
  app = mountWithQuery(client, AddNodeDialog, {
    backends: [reachBackend],
    onClose: vi.fn(),
    onPause: pause,
    onByHand: vi.fn(),
    onFront: vi.fn(),
    onAdopt: vi.fn(),
  });
  await settle();
}
function choose(label: string) {
  const input = [...document.querySelectorAll<HTMLLabelElement>('label')]
    .find((l) => l.querySelector('b')?.textContent?.trim() === label)
    ?.querySelector('input');
  expect(input, label).toBeDefined();
  input!.click();
  flushSync();
}

test('Add a node starts with how members reach it and names modes as members see them', async () => {
  await flow('step=serves');
  expect(text()).toContain('How will members reach it?');
  for (const card of ['Direct', 'Behind fronts', 'Both']) expect(text()).toContain(card);
  choose('Behind fronts');
  await settle();
  expect(router.searchParams.get('reach')).toBe('fronted');
  // Two fronted modes: the choice is asked, in Connection modes' names.
  expect(text()).toContain('Which mode?');
  expect(text()).toContain('Freedom Mode · WebSocket');
  expect(text()).not.toContain('Freedom-WebSocket');
  expect(text()).not.toContain('Privacy Mode · REALITY');
  choose('Freedom Mode · WebSocket');
  await click('Continue');
  expect(router.searchParams.get('step')).toBe('name');
  expect(router.searchParams.get('mode')).toBe('freedom-ws');
  expect(router.searchParams.get('reach')).toBe('fronted');
  // Direct has one mode: it is shown, not asked.
  router.navigate('/admin/servers/nodes?add=node&server=east&step=serves&reach=direct', {
    replace: true,
  });
  await settle();
  expect(text()).not.toContain('Which mode?');
  expect(text()).toContain('Privacy Mode · REALITY');
});

const ready = {
  ...active,
  name: 'cedar-02',
  stage: 'machine_ready',
  state: 'pending',
  nodeUuid: 'n-9',
  mode: fronted('freedom-ws', 'ws', 'Freedom-WebSocket'),
  protection: null,
};
test('a node behind fronts goes on from activation into Fronts with the node picked', async () => {
  intents = [ready];
  await flow('step=online&reach=fronted&mode=freedom-ws&name=cedar-02');
  expect(text()).toContain('Set up fronting');
  await click('Choose provider addresses');
  expect(router.searchParams.get('step')).toBe('front');
  // Front a node, inside this flow's rail: its place is the note on Fronts.
  expect(text()).toContain('New node');
  expect(text()).toContain('How members reach it');
  expect(text()).toContain('Fronts');
  expect(text()).toContain('Reading the node');
  expect(text()).toContain('Choose a node');
  await click('Back');
  expect(router.searchParams.get('step')).toBe('online');
  expect(post).not.toHaveBeenCalled();
});

test('the done page lists the next steps for a node behind fronts', async () => {
  intents = [{ ...ready, stage: 'live', state: 'ready' }];
  await flow('step=done&reach=fronted&mode=freedom-ws&name=cedar-02');
  expect(text()).toContain('cedar-02 is ready');
  expect(text()).toContain('Members can now use Freedom Mode · WebSocket through cedar-02 on east');
  const links = [...document.querySelectorAll<HTMLAnchorElement>('[data-slot=done] a')].map((a) => [
    a.textContent?.replace(/\s+/g, ' ').trim(),
    a.getAttribute('href'),
  ]);
  expect(links.map(([t]) => t?.split(' ').slice(0, 3).join(' '))).toEqual([
    'See its addresses',
    'Add a location',
    'Set country preferences',
  ]);
  expect(links[1]![1]).toContain('wayAction=location');
  await click('Done');
  expect(pause).toHaveBeenCalledTimes(0);
});

test('Both ends the direct node with the node behind fronts as the next step', async () => {
  intents = [{ ...active, mode: { ...mode, slug: 'privacy-reality' }, nodeUuid: 'n-1' }];
  await flow('step=done&reach=both&mode=privacy-reality&name=cedar-02');
  const second = [...document.querySelectorAll('[data-slot=done] button')].find((b) =>
    b.textContent?.includes('Add the node behind fronts'),
  ) as HTMLButtonElement;
  expect(second).toBeDefined();
  second.click();
  await settle();
  expect(router.searchParams.get('step')).toBe('serves');
  expect(router.searchParams.get('reach')).toBe('fronted');
  expect(router.searchParams.has('name')).toBe(false);
  expect(router.searchParams.has('mode')).toBe(false);
});

test('closing a Both flow keeps Both for Resume, so Done still offers the second node', async () => {
  intents = [
    {
      ...active,
      stage: 'machine_ready',
      state: 'pending',
      mode: { ...mode, slug: 'privacy-reality' },
    },
  ];
  await flow('step=online&reach=both&mode=privacy-reality&name=cedar-02');
  await click('Close');
  expect(pause).toHaveBeenCalledWith({
    step: 'online',
    server: 'east',
    reach: 'both',
    mode: 'privacy-reality',
    name: 'cedar-02',
  });
});

test('a resumed Fronts step opens the run that stopped, not a new plan', async () => {
  intents = [{ ...ready, stoppedRun: { runId: 'run-stopped', stage: 'publish', need: null } }];
  await flow('step=front&reach=fronted&mode=freedom-ws&name=cedar-02');
  // The Run step (ProtectProgress) reads that run; nothing plans again.
  expect(text()).not.toContain('Choose a node');
  expect(text()).toContain('Run, 3 of 3');
  expect(post).not.toHaveBeenCalled();
});

test('review and back never adopt until the operator confirms', async () => {
  app = mountWithQuery(client, AdoptNodeDialog, {
    open: true,
    slug: 'east',
    node: { nodeUuid: 'n', name: 'cedar-02' },
    modes,
    tree: null,
  });
  await settle();
  const select = document.querySelector('select')!;
  select.value = 'direct';
  select.dispatchEvent(new Event('change', { bubbles: true }));
  await settle();
  await click('Review adoption');
  expect(text()).toContain('live immediately');
  await click('Back');
  await click('Review adoption');
  expect(post).not.toHaveBeenCalled();
  post.mockResolvedValue({ addresses: 1, carried: 0 });
  await click('Confirm adoption');
  expect(post).toHaveBeenCalledWith('/api/v1/admin/servers/east/nodes/adopt', {
    mode: 'direct',
    nodeUuid: 'n',
    externallyFronted: false,
  });
});

test('a manual address can be reviewed and created without optional listeners', async () => {
  app = mountWithQuery(client, NewRelayDialog, {
    open: true,
    kinds: ['manual', 'backend-server'] satisfies OriginKind[],
    onCreated: vi.fn(),
  });
  await settle();
  expect(text()).toContain('You distribute');
  expect(document.querySelector('details')?.open).toBe(false);
  fill('address', 'cedar.example');
  fill('slug', 'cedar');
  await click('Review origin');
  expect(post).not.toHaveBeenCalled();
  post.mockResolvedValue({ id: 'origin' });
  await click('Create origin');
  expect(post).toHaveBeenCalledWith('/api/v1/admin/edges/relays', {
    slug: 'cedar',
    origin: { kind: 'manual' },
    originAddress: 'cedar.example',
  });
});
