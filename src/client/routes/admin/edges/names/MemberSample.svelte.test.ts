import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import { sniKeys } from '@client/lib/sniApi';
import { SniSample } from '../../../../../shared/contracts/sni';
import { mountWithQuery } from '../../../../testing/mountWithQuery';
import MemberSample from './MemberSample.svelte';

let client: QueryClient;
let app: ReturnType<typeof mountWithQuery> | null = null;

const port = (relaySlug: string, keys: number | null) => ({
  relaySlug,
  relayLabel: null,
  listenerKey: 'a',
  transportTag: 'REALITY_IN',
  list: null,
  keys,
  skip: null,
  endpoints: [],
  handed: [],
  notHanded: [],
});

/** The answer to the page's first ask (no mode picked, seed 1). */
function show(over: Record<string, unknown>) {
  const sample = SniSample.parse({
    seed: '1',
    country: null,
    client: 'other',
    clients: ['other'],
    mode: { slug: 'second', label: 'Second', family: 'freedom' },
    modes: [
      { slug: 'first', label: 'First', family: 'freedom', ports: false },
      { slug: 'second', label: 'Second', family: 'freedom', ports: true },
    ],
    byMode: true,
    namesByCountry: true,
    steered: false,
    countries: [],
    truncated: false,
    ports: [],
    ...over,
  });
  client.setQueryData(sniKeys.sample({ seed: '1' }), sample);
  app = mountWithQuery(client, MemberSample, {});
  flushSync();
}
const text = () => document.body.textContent ?? '';

beforeEach(() => {
  client = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: Infinity, refetchInterval: false } },
  });
});
afterEach(() => {
  if (app) unmount(app);
  app = null;
  client.clear();
});

describe('what a member gets', () => {
  test('the picker shows the mode the sample used, and marks a mode with no SNI here', () => {
    show({ skippedDefault: { slug: 'first', label: 'First' } });
    const select = [...document.querySelectorAll('select')].find((s) =>
      [...s.options].some((o) => o.value === 'second'),
    )!;
    expect(select.value).toBe('second');
    expect([...select.options].map((o) => o.textContent?.trim())).toEqual([
      'First (hands out no SNIs)',
      'Second',
    ]);
    expect(text()).toContain('The default mode, First, hands out no SNIs here');
  });

  test('a port says how many keys sit on its node, and when nobody is there', () => {
    show({ ports: [port('busy', 8037), port('empty', 0), port('unknown', null)] });
    expect(text()).toContain('8,037 keys of this mode on this node.');
    expect(text()).toContain('No member has a key of this mode on this node now.');
    expect(text().match(/of this mode on this node/g)).toHaveLength(2);
  });
});
