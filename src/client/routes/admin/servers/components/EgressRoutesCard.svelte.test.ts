import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { egressQuery } from '@client/lib/serversApi';
import type { EgressView } from '@shared/contracts/servers';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import EgressRoutesCard from './EgressRoutesCard.svelte';

vi.mock('@client/lib/serversApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/serversApi')>()),
  egressQuery: vi.fn(),
}));

type Backend = EgressView['backends'][number];

function backend(over: Partial<Backend>): Backend {
  return {
    id: over.name ?? 'b',
    name: 'b',
    slug: over.name ?? 'b',
    state: 'off',
    setUp: true,
    freedomTransports: 1,
    nodes: [],
    attention: [],
    profiles: [],
    ...over,
  };
}

function view(backends: Backend[]): EgressView {
  return {
    config: { rules: ['domain:example.com'], dropQuic: true, probeUrl: '', revision: 1 },
    defaults: { rules: ['domain:example.com'] },
    port: 40000,
    maxRules: 200,
    manageEnabled: true,
    backends,
  };
}

let app: ReturnType<typeof mountWithQuery> | null = null;

function mount(data: EgressView): string {
  vi.mocked(egressQuery).mockReturnValue({ data, isError: false, isPending: false } as never);
  app = mountWithQuery(new QueryClient(), EgressRoutesCard, {});
  flushSync();
  return (document.body.textContent ?? '').replace(/\s+/g, ' ');
}

afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

describe('EgressRoutesCard', () => {
  test('backends FCP has not set up are one line, not one row each', () => {
    const text = mount(
      view([
        backend({ name: 'west' }),
        backend({ name: 'east', setUp: false }),
        backend({ name: 'north', setUp: false }),
      ]),
    );
    expect(text).toContain('FCP has not set up 2 backends: east and north.');
    expect(text).not.toContain('FCP has not set up this backend');
    // Only the set-up backend gets its stage buttons.
    expect(document.querySelectorAll('[role="group"]').length).toBe(1);
    expect(document.querySelector('[aria-label="Egress routes on west"]')).not.toBeNull();
  });

  test('no last line when every backend is set up; one sentence of copy shows', () => {
    const text = mount(view([backend({ name: 'west' })]));
    expect(text).not.toContain('FCP has not set up');
    expect(text).toContain('Only Freedom modes use Cloudflare WARP for these sites');
    expect(text).not.toContain('Privacy modes never use it');
    expect(text).not.toContain('—');
  });
});

test('reset prepares an unsaved list and discard restores the saved sites', () => {
  const data = view([]);
  data.defaults.rules = ['domain:example.net'];
  expect(mount(data)).toContain('Custom list');
  const button = (label: string) =>
    [...document.querySelectorAll('button')].find((b) => b.textContent?.trim() === label)!;
  button('Reset to defaults').click();
  flushSync();
  expect(document.querySelector('textarea')?.value).toBe('domain:example.net');
  expect(document.body.textContent).toContain('Unsaved');
  expect(button('Save sites').disabled).toBe(false);
  button('Discard').click();
  flushSync();
  expect(document.querySelector('textarea')?.value).toBe('domain:example.com');
  expect(button('Save sites').disabled).toBe(true);
});

test('read only links to the specific permission and cannot save', () => {
  const data = view([backend({})]);
  data.manageEnabled = false;
  mount(data);
  expect(document.querySelector('a')?.getAttribute('href')).toBe(
    '/admin/servers/settings?field=manage.enabled',
  );
  expect(document.querySelector('textarea')?.disabled).toBe(true);
  expect(document.querySelector<HTMLButtonElement>('#egress-quic')?.disabled).toBe(true);
  expect(document.body.textContent).not.toContain('Save sites');
});
