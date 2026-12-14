import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import { NODE_NUMBERS_UNKNOWN } from '../../../../../shared/contracts/servers';
import ServersTopbar from './ServersTopbar.svelte';

const q = (data: unknown) => ({
  data,
  isPending: false,
  isError: false,
  error: null,
  dataUpdatedAt: Date.now(),
  refetch: () => Promise.resolve(),
});

const node = (name: string, online: boolean) => ({
  nodeUuid: `u-${name}`,
  name,
  profile: { profileUuid: 'p', name: 'P', transportCount: 1, changedAt: null },
  address: null,
  countryCode: 'NL',
  online,
  isDisabled: false,
  usersOnline: 3,
  // What the contract's defaults give a node read from an older server.
  numbers: NODE_NUMBERS_UNKNOWN,
  checks: null,
  transports: [
    {
      tag: 't',
      addresses: [{ address: name === 'ams-front-2' ? '203.0.113.14' : 'x' }],
      modeGroups: [],
    },
  ],
});

const attention = (id: string, severity: string, kind = 'block_suspected') => ({
  id,
  kind,
  severity,
  relaySlug: `node-${id}`,
  relayId: id,
  edgeId: null,
  listenerKey: null,
  listenerTag: null,
  accountId: null,
  rotationId: null,
  code: null,
  facts: {},
  action: 'open_relay',
  since: null,
});

vi.mock('@client/lib/edgesApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/edgesApi')>()),
  edgeSummaryQuery: () => q({ relays: [] }),
  attentionQuery: () =>
    q({
      items: [
        attention('a', 'warning'),
        attention('b', 'warning'), // same kind: one line
        attention('c', 'info', 'spare_untested'),
      ],
      origins: [],
      fleet: null,
    }),
  countryViewSummaryQuery: () =>
    q({
      countries: [
        {
          country: 'IR',
          totals: { originsAtRisk: 0, addresses: { blocked: 0 }, names: { blocked: 0 } },
          meantFor: { locations: 0, blocked: 0 },
        },
      ],
    }),
  providersQuery: () => q({ accounts: [] }),
}));

const tree = {
  state: { ok: true, observedAt: new Date().toISOString() },
  nodes: [node('ams-front-2', true), node('hel-direct-1', false)],
  profiles: [],
  unattached: { addresses: [] },
};

vi.mock('@client/lib/serversApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/serversApi')>()),
  serverSummaryQuery: () =>
    q({
      config: {},
      instances: [
        {
          id: 'b1',
          slug: 'main',
          name: 'Main',
          isActive: true,
          observable: true,
          writable: true,
          setUp: true,
        },
      ],
    }),
  serverTreesQuery: () => [q(tree)],
  intentsListsQuery: () => [q({ intents: [] })],
  // The backend's own reads (BackendFeed), for the Action needed count.
  serverTreeQuery: () => q(tree),
  intentsQuery: () => q({ intents: [], holds: [] }),
  setupQuery: () => q({ exists: true, state: 'ready', running: false, code: null }),
  opsQuery: () => q({ ops: [] }),
  portChangesQuery: () => q({ changes: [] }),
}));

vi.mock('@client/lib/sniApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/sniApi')>()),
  transportsQuery: () => q(undefined),
}));

let client: QueryClient;
let app: ReturnType<typeof mountWithQuery> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  client.clear();
});

async function mount() {
  client = new QueryClient();
  app = mountWithQuery(client, ServersTopbar, {});
  flushSync();
  await tick();
  flushSync();
}

describe('Servers top bar', () => {
  test("the fleet chip says the Overview's Action needed count and opens the Overview", async () => {
    await mount();
    const chip = document.querySelector('[data-slot="fleet-chip"]');
    // Two warnings share an issue. The note stays out of the urgent count.
    expect(chip?.textContent).toMatch(/1 issue/);
    expect(chip?.getAttribute('href')).toBe('/admin/servers');
  });

  test('Ctrl+K opens the search; typing finds nodes, countries and addresses', async () => {
    await mount();
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true }));
    flushSync();
    await tick();
    const input = document.querySelector<HTMLInputElement>('input[role="combobox"]');
    expect(input).not.toBeNull();
    input!.value = '203';
    input!.dispatchEvent(new Event('input', { bubbles: true }));
    flushSync();
    const options = [...document.querySelectorAll('[role="option"]')].map((o) =>
      o.textContent?.replace(/\s+/g, ' ').trim(),
    );
    expect(options).toEqual(['203.0.113.14 ams-front-2']);
  });
});

test('search follows the keyboard selection and stays out of other dialogs', async () => {
  await mount();
  const shortcut = () => {
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true }));
    flushSync();
  };
  const dialog = document.createElement('div');
  dialog.setAttribute('role', 'dialog');
  dialog.setAttribute('data-state', 'open');
  document.body.append(dialog);
  shortcut();
  dialog.remove();
  expect(document.querySelector('input[role=combobox]')).toBeNull();
  shortcut();
  await tick();
  const input = document.querySelector<HTMLInputElement>('input[role=combobox]')!;
  input.value = '-';
  input.dispatchEvent(new Event('input', { bubbles: true }));
  flushSync();
  const options = document.querySelectorAll<HTMLElement>('[role=option]');
  const last = options[options.length - 1]!;
  last.scrollIntoView = vi.fn();
  input.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowUp', bubbles: true }));
  await tick();
  await tick();
  expect(last.getAttribute('aria-selected')).toBe('true');
  expect(input.getAttribute('aria-activedescendant')).toBe(last.id);
  expect(last.scrollIntoView).toHaveBeenCalledWith({ block: 'nearest' });
});
