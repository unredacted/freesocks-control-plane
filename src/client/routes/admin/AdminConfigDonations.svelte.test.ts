import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { queryKeys } from '../../lib/queries';
import { mountWithQuery } from '../../testing/mountWithQuery';
import type { ConfigDonationsResponse } from '../../../shared/contracts/configDonations';
import AdminConfigDonations from './AdminConfigDonations.svelte';

let view: ConfigDonationsResponse;
const sent: { method: string; path: string; body: unknown }[] = [];

vi.mock('@client/lib/api', async (importOriginal) => {
  const answer = (method: string) => (path: string, body: unknown) => {
    sent.push({ method, path, body });
    return Promise.resolve(
      path.endsWith('test-connection') ? { ok: true, total: 4, active: 3 } : { ok: true },
    );
  };
  return {
    ...(await importOriginal<typeof import('@client/lib/api')>()),
    apiClient: {
      get: (path: string) => {
        if (path.endsWith('/config-donations')) return Promise.resolve(structuredClone(view));
        if (path.endsWith('/tiers')) return Promise.resolve({ tiers });
        return new Promise(() => undefined);
      },
      patch: answer('PATCH'),
      post: answer('POST'),
    },
  };
});

const tier = (id: string, name: string, gb: number, extra = {}) => ({
  id,
  slug: name.toLowerCase(),
  name,
  backend: 'remnawave',
  monthlyTrafficGb: gb,
  trafficStrategy: 'MONTH',
  isActive: true,
  ...extra,
});
const tiers = [tier('t-free', 'Free', 50), tier('t-member', 'Member', 0)];

const config = (o: Partial<ConfigDonationsResponse['configs'][number]>) => ({
  id: 'c1',
  platform: 'mahsaserver' as const,
  name: 'Site 1A2B',
  node: 'node-one',
  state: 'live' as const,
  problem: null,
  withdrawReason: null,
  active: true,
  tested: true,
  healthPercent: 90,
  deliveries: 1234,
  usedBytes: 1024 ** 3,
  limitBytes: null,
  createdAt: '2026-01-05T12:00:00.000Z',
  updatedAt: '2026-01-05T12:00:00.000Z',
  ...o,
});

function base(): ConfigDonationsResponse {
  return {
    platforms: [
      {
        id: 'mahsaserver',
        label: 'MahsaServer',
        enabled: true,
        tokenSet: true,
        adsUrl: 't.me/name',
        tierId: 't-member',
        nodeIds: ['n1'],
        target: 2,
        dailyLimit: 5,
        donatedToday: 1,
        pause: null,
        heldNodeIds: [],
        lastRunAt: null,
        lastHealthAt: null,
      },
    ],
    nodes: [
      {
        id: 'n1',
        name: 'node-one',
        server: 'panel',
        mode: 'freedom-ws',
        reason: null,
        tierIds: null,
        exposesNode: false,
      },
      {
        id: 'n2',
        name: 'node-two',
        server: 'panel',
        mode: 'privacy-reality',
        reason: null,
        tierIds: ['t-member'],
        exposesNode: true,
      },
      {
        id: 'n3',
        name: 'node-three',
        server: 'panel',
        mode: 'freedom-ws',
        reason: 'needs_edge',
        tierIds: null,
        exposesNode: false,
      },
    ],
    configs: [config({})],
  };
}

let app: ReturnType<typeof mountWithQuery> | null = null;
let client: QueryClient;
async function settle() {
  for (let i = 0; i < 8; i++) {
    await new Promise((r) => setTimeout(r, 0));
    await tick();
  }
  flushSync();
}
async function mount(v = base()) {
  view = v;
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  app = mountWithQuery(client, AdminConfigDonations, {});
  await settle();
}
/** Someone else changed the settings, and the page's own refresh brings them in. */
async function changedElsewhere(patch: Partial<ConfigDonationsResponse['platforms'][number]>) {
  Object.assign(view.platforms[0]!, patch);
  await client.invalidateQueries({ queryKey: queryKeys.adminConfigDonations });
  await settle();
}
afterEach(async () => {
  if (app) await unmount(app);
  app = null;
  sent.length = 0;
  document.body.innerHTML = '';
});

const text = () => document.body.textContent!.replace(/\s+/g, ' ');
const button = (name: string) =>
  [...document.querySelectorAll('button')].find((b) => b.textContent!.trim() === name)!;
const checkbox = (name: string) =>
  [...document.querySelectorAll('label')]
    .find((l) => l.textContent!.includes(name))!
    .querySelector<HTMLButtonElement>('[role="checkbox"]')!;
async function type(selector: string, value: string) {
  const el = document.querySelector<HTMLInputElement>(selector)!;
  el.value = value;
  el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true }));
  await settle();
}

describe('Config donations page', () => {
  test('shows what is live, and never a token', async () => {
    await mount();
    expect(text()).toContain('1 of 2 live');
    expect(text()).toContain('Handed out 1,234 times');
    const token = document.querySelector<HTMLInputElement>('#cd-token')!;
    expect([token.type, token.value]).toEqual(['password', '']);
    expect(button('Save').disabled).toBe(true);
  });

  test('sends only what changed', async () => {
    await mount();
    await type('#cd-target', '10');
    checkbox('node-two').click();
    await settle();
    button('Save').click();
    await settle();
    expect(sent).toEqual([
      {
        method: 'PATCH',
        path: '/api/v1/admin/config-donations/mahsaserver',
        body: { target: 10, nodeIds: ['n1', 'n2'] },
      },
    ]);
  });

  test('each node says what picking it means; one that cannot serve cannot be picked', async () => {
    await mount();
    const line = (name: string) =>
      [...document.querySelectorAll('fieldset li')].find((l) => l.textContent!.includes(name))!
        .textContent!;
    expect(line('node-one')).toContain('Also serves members');
    expect(line('node-two')).toContain('Its own address becomes public');
    expect(line('node-two')).not.toContain('Also serves members');
    expect(line('node-three')).toContain('Needs a working edge');
    expect(checkbox('node-three').disabled).toBe(true);
    // A location that only takes members has no room for a free-tier config.
    await type('#cd-tier', 't-free');
    expect(line('node-two')).toContain('does not take the tier');
    expect(text()).toContain('Capped at 50 GB a month');
  });

  test('says what needs the admin', async () => {
    const v = base();
    v.platforms[0]!.pause = { code: 'auth', until: null };
    v.platforms[0]!.heldNodeIds = ['n1'];
    v.configs = [
      config({ problem: 'out_of_traffic' }),
      config({ id: 'c2', name: 'Site 3C4D', state: 'done', withdrawReason: 'dropped' }),
    ];
    await mount(v);
    expect(text()).toContain('refused the API token');
    expect(text()).toContain('failed on node-one');
    expect(text()).toContain('Out of traffic');
    expect(text()).toContain('Withdrawn lately (1)');
    expect(text()).toContain('The platform dropped it');
  });

  test('withdrawing all asks first, and does not put the old number back', async () => {
    await mount();
    button('Withdraw all').click();
    await settle();
    expect(sent).toEqual([]);
    expect(text()).toContain('Withdraw every config from MahsaServer?');
    [...document.querySelectorAll('button')]
      .filter((b) => b.textContent!.trim() === 'Withdraw all')
      .at(-1)!
      .click();
    view.platforms[0]!.target = 0;
    await settle();
    expect(sent.map((s) => s.body)).toEqual([{ platform: 'mahsaserver', all: true }]);
    expect(document.querySelector<HTMLInputElement>('#cd-target')!.value).toBe('0');
    expect(button('Save').disabled).toBe(true);
  });

  test('a page left open does not put back what another admin changed', async () => {
    await mount();
    await changedElsewhere({ target: 0, enabled: false, nodeIds: [] });
    expect(document.querySelector<HTMLInputElement>('#cd-target')!.value).toBe('0');
    expect(button('Save').disabled).toBe(true);
    await type('#cd-token', 'typed-token-1');
    button('Save').click();
    await settle();
    expect(sent.map((s) => s.body)).toEqual([{ token: 'typed-token-1' }]);
  });

  test('an edit survives a refresh, without undoing a node removed meanwhile', async () => {
    await mount();
    await type('#cd-target', '10');
    checkbox('node-two').click();
    await settle();
    // node-one was retired elsewhere.
    await changedElsewhere({ nodeIds: [], dailyLimit: 9 });
    button('Save').click();
    await settle();
    expect(sent.map((s) => s.body)).toEqual([{ target: 10, nodeIds: ['n2'] }]);
  });

  test('a token can be tried before it is saved', async () => {
    await mount();
    await type('#cd-token', 'typed-token-1');
    button('Test connection').click();
    await settle();
    expect(sent[0]!.body).toEqual({ platform: 'mahsaserver', token: 'typed-token-1' });
    expect(text()).toContain('The token works. This account has 4 configs there, 3 active.');
  });
});
