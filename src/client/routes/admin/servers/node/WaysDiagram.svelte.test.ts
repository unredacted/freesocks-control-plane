import { flushSync, mount, unmount } from 'svelte';
import { afterEach, expect, test, vi } from 'vitest';
import { COUNTRY_CODES, countryName } from '@client/lib/countries';
import type { WayEntry } from '../lib/waysWords';
import WaysDiagram from './WaysDiagram.svelte';

let app: ReturnType<typeof mount>;
afterEach(async () => {
  await unmount(app);
  vi.unstubAllGlobals();
  document.body.replaceChildren();
});

function show(countries: string[], count: number, seen: string | null = null) {
  // Resize the panel independently of the window, as when the sidebar opens.
  let resize: (width: number) => void;
  vi.stubGlobal(
    'ResizeObserver',
    class {
      constructor(callback: (entries: { contentRect: { width: number } }[]) => void) {
        resize = (width) => flushSync(() => callback([{ contentRect: { width } }]));
      }
      observe() {}
      disconnect() {}
    },
  );
  const entries = Array.from({ length: count }, (_, i): WayEntry => ({
    id: `way-${i}`,
    title: `Route ${i}`,
    kind: 'address',
    state: 'in_use',
    address: `192.0.2.${i + 1}`,
    seen: countries.map((country, j) => ({
      country,
      tone: j === 0 ? 'ok' : j === 1 ? 'bad' : j === 2 ? 'warn' : 'idle',
      label: country,
      detail: null,
    })),
  }));
  const onSeen = vi.fn();
  const onSelect = vi.fn();
  app = mount(WaysDiagram, {
    target: document.body,
    props: {
      countries,
      entries,
      selected: 'way-0',
      seen,
      node: { name: 'Node', country: null },
      onSeen,
      onSelect,
    },
  });
  flushSync();
  return {
    resize: resize!,
    onSelect,
    onSeen,
    countries: [...document.querySelectorAll<HTMLButtonElement>('button[title]')],
    routes: [...document.querySelectorAll<HTMLButtonElement>('li button')],
    lines: () => document.querySelectorAll('path[vector-effect]'),
  };
}

const ordinary = ['CA', 'FR', 'DE', 'GB'];

test('four countries keep the diagram when it fits and the same controls on a phone', () => {
  const view = show(ordinary, 2);
  view.resize(734);
  expect(view.lines()).toHaveLength(4 * 2 + 2);
  expect(document.querySelectorAll('path.stroke-destructive')).toHaveLength(2);
  const route = view.routes[0]!;
  route.focus();
  view.resize(320);
  expect(view.lines()).toHaveLength(0);
  expect(document.activeElement).toBe(route);
  expect(route.getAttribute('aria-pressed')).toBe('true');
  expect(route.textContent).toContain('Reachable (1)');
  expect(route.textContent).toContain('Blocked (1)');
  expect(route.textContent).toContain('Some networks (1)');
  expect(route.textContent).toContain('Not checked yet (1)');
  view.countries[2]!.focus();
  view.resize(1070);
  expect(document.activeElement).toBe(view.countries[2]);
  expect(view.lines()).toHaveLength(10);
});

test('30 countries stay individually selectable and reflect the active filter', () => {
  const codes = COUNTRY_CODES.slice(0, 30);
  const view = show(codes, 2, codes[1]);
  view.resize(1070);
  expect(view.lines()).toHaveLength(0);
  expect(view.countries).toHaveLength(30);
  expect(view.countries[1]!.getAttribute('aria-pressed')).toBe('true');
  expect(view.routes[0]!.textContent).toContain('Blocked');
  expect(view.routes[0]!.textContent).not.toContain('Reachable');
  expect(view.routes[0]!.getAttribute('aria-label')).toContain('192.0.2.1: blocked');
  view.countries[1]!.click();
  expect(view.onSeen).toHaveBeenLastCalledWith(null);
  expect(view.countries[29]!.getAttribute('aria-label')).toBe(countryName(codes[29]!, 'en'));
  view.countries[29]!.click();
  expect(view.onSeen).toHaveBeenLastCalledWith(codes[29]);
});

test('compact country labels fit a wider panel but still need room for each button', () => {
  const view = show(COUNTRY_CODES.slice(0, 10), 1);
  view.resize(1070);
  expect(view.lines()).toHaveLength(11);
  view.resize(734);
  expect(view.lines()).toHaveLength(0);
  expect(view.countries).toHaveLength(10);
});

test('the addresses alone can require a list even when the countries fit', () => {
  const view = show(ordinary, 5, 'CA');
  view.resize(1070);
  expect(view.lines()).toHaveLength(10);
  view.resize(734);
  expect(view.lines()).toHaveLength(0);
  expect(view.routes[4]!.textContent).toContain('192.0.2.5');
  expect(view.routes[4]!.textContent).toContain('Reachable');
  view.routes[4]!.click();
  expect(view.onSelect).toHaveBeenCalledWith('way-4');
});

test('a long list retains every route even with no country checks', () => {
  const view = show([], 32);
  view.resize(1070);
  expect(view.lines()).toHaveLength(0);
  expect(view.routes).toHaveLength(32);
  expect(document.body.textContent).toContain('No country checks yet');
  view.routes[31]!.click();
  expect(view.onSelect).toHaveBeenCalledWith('way-31');
});
