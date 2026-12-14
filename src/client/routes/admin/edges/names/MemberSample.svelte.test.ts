import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { sniKeys } from '@client/lib/sniApi';
import { sniPreferenceKeys } from '@client/lib/sniPreferencesApi';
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
function show(over: Record<string, unknown>, onFix?: (sni: string) => void) {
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
  app = mountWithQuery(client, MemberSample, { onFix });
  flushSync();
  return sample;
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
      'First (no SNIs)',
      'Second',
    ]);
    expect(text()).toContain('Default mode skipped. First has no SNIs here.');
  });

  test('a port says how many keys sit on its node, and when nobody is there', () => {
    show({ ports: [port('busy', 8037), port('empty', 0), port('unknown', null)] });
    const picker = document.querySelector<HTMLSelectElement>('select[id$="-port"]')!;
    expect(text()).toContain('8,037 keys in this mode');
    expect(text()).not.toContain('Preview only');
    picker.selectedIndex = 1;
    picker.dispatchEvent(new Event('change', { bubbles: true }));
    flushSync();
    expect(text()).toContain('Preview only · no keys in this mode');
    expect(text()).not.toContain('8,037');
    picker.selectedIndex = 2;
    picker.dispatchEvent(new Event('change', { bubbles: true }));
    flushSync();
    expect(text()).not.toContain('keys in this mode');
  });

  test('keeps app order and collapses many alternatives into one explanation per cause', () => {
    const endpoint = { location: 'Location A', meantFor: false, front: null };
    const fix = vi.fn();
    show(
      {
        ports: [
          {
            ...port('busy', 321),
            endpoints: [
              { ...endpoint, role: 'backup', first: true, edgeId: 'e1', names: ['first.example'] },
              {
                ...endpoint,
                role: 'primary',
                first: false,
                edgeId: 'e2',
                names: ['next.example', 'last.example'],
              },
            ],
            notHanded: [
              ...Array.from({ length: 80 }, (_, i) => ({
                name: `more-${i}.example`,
                reason: 'outside_slots',
                code: null,
              })),
              { name: 'cert.example', reason: 'cover_refuses', code: 'q_cert' },
              { name: 'second.example', reason: 'cover_refuses', code: 'q_cert' },
              { name: 'other.example', reason: 'cover_refuses', code: 'q_timeout' },
            ],
            notHandedMore: 4,
          },
        ],
      },
      fix,
    );
    expect([...document.querySelectorAll('ol li')].map((n) => n.textContent)).toEqual([
      'first.example',
      'next.example',
      'last.example',
    ]);
    const details = document.querySelector('details')!;
    expect(details.open).toBe(false);
    expect(details.querySelector('summary')!.textContent).toContain('Other SNIs (87)');
    expect(details.querySelector('summary')!.textContent).toContain('Available alternatives · 80');
    expect(details.querySelector('summary')!.textContent).toContain('4 more SNIs not shown.');
    details.querySelector('summary')!.click();
    flushSync();
    expect(details.open).toBe(true);
    expect(text().match(/The selection varies/g)).toHaveLength(1);
    expect(text().match(/no valid certificate/g)).toHaveLength(1);
    expect(text()).toContain('did not answer in time');
    const actions = details.querySelectorAll('button');
    expect(actions).toHaveLength(3);
    actions[1]!.click();
    expect(fix).toHaveBeenCalledWith('second.example');
  });

  test('shows omitted SNIs even when the response has no room for explanations', () => {
    show({ ports: [{ ...port('later', null), skip: 'no_address', notHandedMore: 75 }] });
    expect(text()).toContain('No address is available for this member.');
    expect(text()).toContain('75 more SNIs not shown.');
  });

  test('sampling another member retains the chosen transport even when the order changes', async () => {
    const alpha = port('alpha', 10);
    const beta = port('beta', 15);
    const sample = show({ ports: [alpha, beta] });
    client.setQueryData(
      sniKeys.sample({ seed: '2' }),
      SniSample.parse({
        ...sample,
        seed: '2',
        ports: [{ ...beta, keys: 16 }, alpha],
      }),
    );
    const transport = document.querySelector<HTMLSelectElement>('select[id$="-port"]')!;
    transport.selectedIndex = 1;
    transport.dispatchEvent(new Event('change', { bubbles: true }));
    flushSync();
    expect(text()).toContain('15 keys in this mode');
    document.querySelector<HTMLButtonElement>('[data-slot="card-head"] button')!.click();
    await vi.waitFor(() => expect(text()).toContain('16 keys in this mode'));
    expect(document.querySelector<HTMLSelectElement>('select[id$="-port"]')!.selectedIndex).toBe(0);
  });

  test('a first SNI tied with others in the order says why it is first', () => {
    client.setQueryData(sniPreferenceKeys.country('*'), { country: '*', spread: 3, names: [] });
    client.setQueryData(sniPreferenceKeys.country('IR'), {
      country: 'IR',
      spread: 3,
      names: ['a.example', 'b.example', 'c.example', 'd.example'].map((name, i) => ({
        name,
        rank: i + 1,
        state: 'active',
      })),
    });
    const endpoint = (first: boolean, names: string[]) => ({
      role: first ? 'primary' : 'backup',
      first,
      edgeId: first ? 'e1' : 'e2',
      location: null,
      meantFor: false,
      names,
      front: null,
    });
    show({
      country: 'IR',
      ports: [
        {
          ...port('busy', 3),
          endpoints: [endpoint(true, ['b.example', 'd.example']), endpoint(false, ['a.example'])],
          handed: ['b.example', 'd.example', 'a.example'],
          notHanded: [{ name: 'c.example', reason: 'outside_slots', code: null }],
        },
      ],
    });
    expect(text()).toContain(
      'Tied: b.example shares one priority with a.example and c.example. That is why it comes before a.example, first in the order.',
    );
  });

  test('no tie line when the mode ignores the country', () => {
    client.setQueryData(sniPreferenceKeys.country('IR'), {
      country: 'IR',
      spread: 3,
      names: [
        { name: 'a.example', rank: 1, state: 'active' },
        { name: 'b.example', rank: 2, state: 'active' },
      ],
    });
    show({
      country: 'IR',
      namesByCountry: false,
      ports: [
        {
          ...port('busy', 3),
          endpoints: [
            {
              role: 'primary',
              first: true,
              edgeId: 'e1',
              location: null,
              meantFor: false,
              names: ['b.example'],
              front: null,
            },
          ],
        },
      ],
    });
    expect(text()).toContain('b.example');
    expect(text()).not.toContain('Tied:');
  });
});
