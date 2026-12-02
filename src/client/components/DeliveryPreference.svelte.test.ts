import { flushSync, mount, tick, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import DeliveryPreference from './DeliveryPreference.svelte';
import type { PickerFamily, PickerMode } from '../lib/connectionModeGroups';

// Reduced motion on (svelte/motion reads it when first imported): the reorder
// has no slide, so jsdom never needs the Web Animations API.
vi.hoisted(() => {
  window.matchMedia = ((query: string) => ({
    matches: true,
    media: query,
    addEventListener: () => {},
    removeEventListener: () => {},
  })) as unknown as typeof window.matchMedia;
});

let app: ReturnType<typeof mount> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

function mode(over: Partial<PickerMode> & Pick<PickerMode, 'id'>): PickerMode {
  return {
    family: 'freedom',
    deliveryStyle: 'url',
    label: null,
    description: null,
    isDefault: false,
    isFamilyDefault: false,
    availableBackends: ['remnawave'],
    available: true,
    ...over,
  };
}

const FAMILIES: PickerFamily[] = [
  { id: 'freedom', label: 'Beat censorship', description: null, audience: null, iconId: 'zap' },
  {
    id: 'privacy',
    label: 'Maximum privacy',
    description: null,
    audience: null,
    iconId: 'shield-check',
  },
];
const MODES: PickerMode[] = [
  mode({ id: 'freedom-ws', label: 'WebSocket', isDefault: true, isFamilyDefault: true }),
  mode({ id: 'freedom-reality', label: 'REALITY' }),
  mode({ id: 'freedom-xhttp', label: 'XHTTP' }),
  mode({
    id: 'privacy-reality',
    label: 'Private REALITY',
    family: 'privacy',
    isFamilyDefault: true,
  }),
];

/** The family cards, top to bottom. */
const cards = () => [...document.querySelectorAll<HTMLElement>('[role="presentation"]')];
const cardTitles = () => cards().map((c) => c.querySelector('button')!.textContent!.trim());
/** The transport chips of the open family, in order. */
const chips = () => [...document.querySelectorAll<HTMLElement>('[role="radio"]')];
const chipNames = () => chips().map((c) => c.querySelector('[data-name]')!.textContent!.trim());
/** The number shown on each chip of the open family (null: none). */
const chipNumbers = () =>
  chips().map((c) => c.querySelector('[data-number]')?.textContent?.trim() ?? null);

function render(initial: { selected?: string; ranking?: string[] } = {}) {
  const props = $state({
    selected: initial.selected ?? 'freedom-ws',
    ranking: initial.ranking ?? [],
  });
  const onChoose = vi.fn((id: string) => (props.selected = id));
  app = mount(DeliveryPreference, {
    target: document.body,
    props: {
      modes: MODES,
      families: FAMILIES,
      get selected() {
        return props.selected;
      },
      get ranking() {
        return props.ranking;
      },
      onChoose,
    },
  });
  flushSync();
  return { props, onChoose };
}

describe('DeliveryPreference country order', () => {
  test('no ranking: catalog order, nothing glows, no recommendation words', () => {
    render();
    expect(cardTitles()[0]).toContain('Beat censorship');
    expect(cardTitles()[1]).toContain('Maximum privacy');
    expect(chipNames()).toEqual(['WebSocket', 'REALITY', 'XHTTP']);
    expect(document.querySelectorAll('[data-glow]')).toHaveLength(0);
    expect(chipNumbers()).toEqual([null, null, null]);
    expect(document.body.textContent).not.toContain('Recommended for you');
  });

  test("the country's modes come first, in order, and each glows a step dimmer", () => {
    render({ ranking: ['privacy-reality', 'freedom-xhttp', 'freedom-reality'] });
    // Cards follow their best-ranked transport.
    expect(cardTitles()[0]).toContain('Maximum privacy');
    expect(cardTitles()[1]).toContain('Beat censorship');
    expect(cards().map((c) => c.dataset.glow)).toEqual(['1', '2']);
    expect(cards()[0]!.textContent).toContain('Recommended for you');
    expect(cards()[1]!.textContent).toContain('Also recommended');
    // Inside a family: ranked transports first, the rest in catalog order.
    expect(chipNames()).toEqual(['XHTTP', 'REALITY', 'WebSocket']);
    // Numbered within the row, so "1" is the one to pick here even though
    // Privacy leads overall; the glow follows the same numbers.
    expect(chipNumbers()).toEqual(['1', '2', null]);
    expect(chips().map((c) => c.dataset.glow ?? null)).toEqual(['1', '2', null]);
    // The ranking is in words for screen readers too, not only the glow.
    expect(chips()[0]!.textContent).toContain('Also recommended');
    expect(chips()[2]!.textContent).not.toContain('recommended');
    expect(document.body.textContent).not.toContain('—');
  });

  test('ranks past the fourth share the faintest glow', () => {
    const many = ['a', 'b', 'c', 'd', 'e'].map((id) =>
      mode({ id, family: undefined, label: id.toUpperCase() }),
    );
    app = mount(DeliveryPreference, {
      target: document.body,
      props: {
        modes: many,
        families: [],
        selected: 'a',
        ranking: ['e', 'd', 'c', 'b', 'a'],
        onChoose: () => {},
      },
    });
    flushSync();
    expect(cards().map((c) => c.dataset.glow)).toEqual(['1', '2', '3', '4', '4']);
    expect(cards().map((c) => c.dataset.rank)).toEqual(['1', '2', '3', '4', '5']);
  });

  test('a pick never reorders; only a new ranking does', () => {
    const { props } = render({ ranking: ['freedom-xhttp'] });
    expect(chipNames()).toEqual(['XHTTP', 'WebSocket', 'REALITY']);
    chips()[2]!.click(); // REALITY
    flushSync();
    expect(props.selected).toBe('freedom-reality');
    expect(chipNames()).toEqual(['XHTTP', 'WebSocket', 'REALITY']);
    expect(cardTitles()[0]).toContain('Beat censorship');
    // A new country answer: a new ranking, a new order. The pick stays.
    props.ranking = ['privacy-reality', 'freedom-reality'];
    flushSync();
    expect(cardTitles()[0]).toContain('Maximum privacy');
    expect(chipNames()).toEqual(['REALITY', 'WebSocket', 'XHTTP']);
    expect(chips().find((c) => c.getAttribute('aria-checked') === 'true')!.textContent).toContain(
      'REALITY',
    );
  });

  test('focus and the selection survive a reorder', async () => {
    const { props } = render({ ranking: [] });
    const freedomHead = cards()[0]!.querySelector('button')!;
    freedomHead.focus();
    expect(document.activeElement).toBe(freedomHead);
    props.ranking = ['privacy-reality'];
    flushSync();
    await tick();
    expect(cardTitles()[1]).toContain('Beat censorship');
    expect(document.activeElement).toBe(freedomHead);
    expect(freedomHead.getAttribute('aria-pressed')).toBe('true');
  });

  test('an older server: the single suggestion still leads and glows', () => {
    app = mount(DeliveryPreference, {
      target: document.body,
      props: {
        modes: MODES,
        families: FAMILIES,
        selected: 'freedom-ws',
        suggested: 'privacy-reality',
        onChoose: () => {},
      },
    });
    flushSync();
    expect(cardTitles()[0]).toContain('Maximum privacy');
    expect(cards()[0]!.dataset.glow).toBe('1');
    expect(cards()[1]!.dataset.glow).toBeUndefined();
  });
});
