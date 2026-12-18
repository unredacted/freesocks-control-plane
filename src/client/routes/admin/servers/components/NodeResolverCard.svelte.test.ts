import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { resolverQuery } from '@client/lib/serversApi';
import type { ResolverView } from '@shared/contracts/servers';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import NodeResolverCard from './NodeResolverCard.svelte';

vi.mock('@client/lib/serversApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@client/lib/serversApi')>()),
  resolverQuery: vi.fn(),
}));

type Backend = ResolverView['backends'][number];

function backend(over: Partial<Backend>): Backend {
  return {
    id: over.name ?? 'b',
    name: 'b',
    slug: over.name ?? 'b',
    state: 'off',
    drainUntil: null,
    templatesViaNode: false,
    setUp: true,
    nodes: [],
    attention: [],
    profiles: [],
    ...over,
  };
}

function view(backends: Backend[], manageEnabled = true): ResolverView {
  return {
    address: '127.0.0.1',
    port: 53,
    placeholder: '192.0.2.53',
    drainMs: 7 * 86_400_000,
    revision: 1,
    manageEnabled,
    backends,
  };
}

let app: ReturnType<typeof mountWithQuery> | null = null;

function mount(data: ResolverView): string {
  vi.mocked(resolverQuery).mockReturnValue({ data, isError: false, isPending: false } as never);
  app = mountWithQuery(new QueryClient(), NodeResolverCard, {});
  flushSync();
  return (document.body.textContent ?? '').replace(/\s+/g, ' ');
}

const button = (label: string, name: string) =>
  [...document.querySelectorAll(`[aria-label="Node DNS on ${name}"] button`)].find(
    (b) => b.textContent?.trim() === label,
  ) as HTMLButtonElement | undefined;

afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

describe('NodeResolverCard', () => {
  test('one row per set-up backend; the others are one line', () => {
    const text = mount(view([backend({ name: 'west' }), backend({ name: 'east', setUp: false })]));
    expect(text).toContain('FCP has not set up east.');
    expect(document.querySelectorAll('[role="group"]').length).toBe(1);
    expect(button('On', 'west')).toBeDefined();
    expect(button('Off', 'west')?.getAttribute('aria-pressed')).toBe('true');
  });

  test('says how many nodes reported the resolver, and which ones the role does not run', () => {
    const text = mount(
      view([
        backend({
          name: 'west',
          nodes: [
            { name: 'amber', state: 'ready', verifiedAt: null },
            { name: 'birch', state: 'waiting', verifiedAt: null },
            { name: 'cedar', state: 'unverified', reason: 'adopted', verifiedAt: null },
          ],
        }),
      ]),
    );
    expect(text).toContain('Resolver ready on 1 of 2 nodes');
    expect(text).toContain('The node role does not run cedar, so it cannot be turned on yet');
    expect(text).toContain('Hand an adopted node to the node role from its node page');
    expect(text).toContain('birch: waiting for the node role to report the resolver.');
  });

  test('while on, a node without a confirmed resolver is called out', () => {
    const text = mount(
      view([
        backend({
          name: 'west',
          state: 'active',
          nodes: [{ name: 'birch', state: 'waiting', verifiedAt: null }],
          attention: ['birch'],
          templatesViaNode: true,
          profiles: [{ state: 'applied', carried: true, reason: null, updatedAt: 0 }],
        }),
      ]),
    );
    expect(text).toContain('birch: resolver not confirmed.');
    expect(text).toContain('In the config: DNS goes to each node.');
    expect(text).toContain('App configs send DNS to 192.0.2.53, which only the nodes answer.');
  });

  test('draining reads as Off, says until when, and offers to take it out now', () => {
    const text = mount(
      view([
        backend({
          name: 'west',
          state: 'draining',
          drainUntil: Date.UTC(2026, 11, 24, 12),
          profiles: [{ state: 'applied', carried: true, reason: null, updatedAt: 0 }],
        }),
      ]),
    );
    expect(button('Off', 'west')?.getAttribute('aria-pressed')).toBe('true');
    expect(button('On', 'west')?.disabled).toBe(false);
    expect(button('Take it out now', 'west')).toBeDefined();
    expect(text).toContain('App configs name the usual resolver again');
    expect(text).toContain('for apps that have not refreshed yet');
  });

  test('a refused profile says why, in words', () => {
    const text = mount(
      view([
        backend({
          name: 'west',
          state: 'active',
          profiles: [{ state: 'refused', carried: false, reason: 'foreign_dns', updatedAt: 0 }],
        }),
      ]),
    );
    expect(text).toContain('Not written: its config already has its own DNS settings.');
    expect(text).not.toContain('foreign_dns');
  });

  test('read only while backend changes are off', () => {
    const text = mount(view([backend({ name: 'west' })], false));
    expect(text).toContain('Read only.');
    expect(button('On', 'west')?.disabled).toBe(true);
    expect(text).not.toContain('—');
  });
});
