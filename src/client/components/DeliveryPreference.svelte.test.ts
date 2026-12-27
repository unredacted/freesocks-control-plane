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
  // jsdom has no Web Animations API; the "More details" slide asks for it when
  // a card opens. A finished no-op animation is enough.
  Element.prototype.animate ??= function () {
    const a = { cancel() {}, finish() {}, onfinish: null as null | (() => void) };
    queueMicrotask(() => a.onfinish?.());
    return a as unknown as Animation;
  };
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
/** Which chips carry the solid "recommended 1". */
const solid = () => chips().map((c) => c.querySelector('[data-solid]') !== null);

/** Open a family card's "More details" (closed until asked for). */
function openDetails(card: HTMLElement) {
  [...card.querySelectorAll<HTMLElement>('button[aria-expanded]')][0]!.click();
  flushSync();
}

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

describe('DeliveryPreference: plain first', () => {
  test('each card says what it is for; the method names wait behind "More details"', () => {
    app = mount(DeliveryPreference, {
      target: document.body,
      props: {
        modes: MODES.map((m) => ({ ...m, label: null })),
        families: FAMILIES.map((f) => ({ ...f, label: null })),
        selected: 'freedom-ws',
        signup: true,
        onChoose: () => {},
      },
    });
    flushSync();
    const text = () => document.body.textContent!;
    expect(text()).toContain("Keep the one that's already picked");
    expect(text()).toContain('Pick this if websites, apps or VPNs are blocked where you are');
    expect(text()).toContain('Not made to get past blocking');
    expect(text()).not.toMatch(/WebSocket|REALITY|XHTTP|CDN|UDP/);
    openDetails(cards()[0]!);
    expect(chipNames()).toEqual(['WebSocket', 'REALITY', 'XHTTP']);
    expect(text()).toContain('A good first choice');
  });
});

describe('DeliveryPreference country order', () => {
  test('no ranking: catalog order, numbered, nothing solid, no recommendation words', () => {
    render();
    expect(cardTitles()[0]).toContain('Beat censorship');
    expect(cardTitles()[1]).toContain('Maximum privacy');
    openDetails(cards()[0]!);
    expect(chipNames()).toEqual(['WebSocket', 'REALITY', 'XHTTP']);
    expect(chipNumbers()).toEqual(['1', '2', '3']);
    expect(solid()).toEqual([false, false, false]);
    expect(document.body.textContent).not.toContain('Recommended for you');
  });

  test("inside a card the country's methods come first, numbered; the cards keep their order", () => {
    render({ ranking: ['privacy-reality', 'freedom-xhttp', 'freedom-reality'] });
    // The family cards keep the catalog order, whatever the country says.
    expect(cardTitles()[0]).toContain('Beat censorship');
    expect(cardTitles()[1]).toContain('Maximum privacy');
    // The card holding the top mode says so; the other says nothing.
    expect(cards()[1]!.textContent).toContain('Recommended for you');
    expect(cards()[0]!.textContent).not.toContain('Recommended for you');
    // Inside a family: ranked methods first, the rest in catalog order.
    openDetails(cards()[0]!);
    expect(chipNames()).toEqual(['XHTTP', 'REALITY', 'WebSocket']);
    // Every method numbered by its place; the recommended "1" is solid.
    expect(chipNumbers()).toEqual(['1', '2', '3']);
    expect(solid()).toEqual([true, false, false]);
    // No ranked styling beyond the numbers.
    expect(document.querySelectorAll('[data-glow]')).toHaveLength(0);
    // The ranking is in words for screen readers too.
    expect(chips()[0]!.textContent).toContain('Also recommended');
    expect(chips()[2]!.textContent).not.toContain('recommended');
    expect(document.body.textContent).not.toContain('—');
  });

  test("picking a family card selects the country's top method in it, not the family default", () => {
    const { props, onChoose } = render({
      selected: 'privacy-reality',
      ranking: ['freedom-xhttp', 'freedom-reality'],
    });
    cards()[0]!.querySelector('button')!.click(); // Beat censorship
    flushSync();
    expect(onChoose).toHaveBeenCalledWith('freedom-xhttp');
    expect(props.selected).toBe('freedom-xhttp');
  });

  test('a pick never reorders; only a new ranking does', () => {
    const { props } = render({ ranking: ['freedom-xhttp'] });
    openDetails(cards()[0]!);
    expect(chipNames()).toEqual(['XHTTP', 'WebSocket', 'REALITY']);
    chips()[2]!.click(); // REALITY
    flushSync();
    expect(props.selected).toBe('freedom-reality');
    expect(chipNames()).toEqual(['XHTTP', 'WebSocket', 'REALITY']);
    // A new country answer: a new ranking, a new order. The pick stays.
    props.ranking = ['freedom-reality', 'freedom-ws'];
    flushSync();
    expect(chipNames()).toEqual(['REALITY', 'WebSocket', 'XHTTP']);
    expect(chipNumbers()).toEqual(['1', '2', '3']);
    expect(cardTitles()[0]).toContain('Beat censorship');
    expect(chips().find((c) => c.getAttribute('aria-checked') === 'true')!.textContent).toContain(
      'REALITY',
    );
  });

  test('focus and the selection survive a reorder', async () => {
    const { props } = render({ selected: 'freedom-reality', ranking: [] });
    openDetails(cards()[0]!);
    const reality = chips().find((c) => c.textContent?.includes('REALITY'))!;
    reality.focus();
    expect(document.activeElement).toBe(reality);
    props.ranking = ['freedom-reality'];
    flushSync();
    await tick();
    expect(chipNames()[0]).toBe('REALITY');
    expect(document.activeElement).toBe(reality);
    expect(reality.getAttribute('aria-checked')).toBe('true');
  });

  test('an older server: the single suggestion still leads, solid and named', () => {
    app = mount(DeliveryPreference, {
      target: document.body,
      props: {
        modes: MODES,
        families: FAMILIES,
        selected: 'freedom-ws',
        suggested: 'freedom-xhttp',
        onChoose: () => {},
      },
    });
    flushSync();
    openDetails(cards()[0]!);
    expect(chipNames()[0]).toBe('XHTTP');
    expect(chipNumbers()).toEqual(['1', '2', '3']);
    expect(solid()).toEqual([true, false, false]);
    expect(cards()[0]!.textContent).toContain('Recommended for you');
  });
});

describe('DeliveryPreference: Automatic', () => {
  test('selected, it says which ways it tries and what to do in a plain-list app', () => {
    app = mount(DeliveryPreference, {
      target: document.body,
      props: {
        modes: [
          mode({
            id: 'freedom-auto',
            label: 'Automatic',
            bundle: ['freedom-ws', 'freedom-reality'],
          }),
          ...MODES,
        ],
        families: FAMILIES,
        selected: 'freedom-auto',
        onChoose: () => {},
      },
    });
    flushSync();
    openDetails(cards()[0]!);
    const text = cards()[0]!.textContent!;
    expect(text).toContain('Includes WebSocket, REALITY.');
    expect(text).toContain('If one stops working, pick another in your app.');
    // A plain mode says neither.
    expect(cards()[1]!.textContent).not.toContain('Includes');
  });
});
