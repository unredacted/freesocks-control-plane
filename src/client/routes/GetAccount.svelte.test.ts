/**
 * Sign-up's country question against the mode picker (Admin → Connection
 * modes → Country preferences): the member's country survives any pick of a
 * mode, and the first key carries it.
 *
 * The region view (`connection-region?mode=`) is judged per mode only through
 * the mode's family. It used to be keyed by the mode, so picking another
 * freedom mode than the one the view was read for refetched it: the question
 * left the page while it loaded, and when that read failed the first key went
 * out with no country.
 */
import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, tick, unmount } from 'svelte';
import { afterEach, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest';
import { apiClient } from '@client/lib/api';
import { setConnectionModePref } from '@client/lib/connectionModePref.svelte';
import { mountWithQuery } from '../testing/mountWithQuery';
import GetAccount from './GetAccount.svelte';

vi.mock('@client/lib/api', async (importOriginal) => {
  const real = await importOriginal<typeof import('@client/lib/api')>();
  return { ...real, apiClient: { ...real.apiClient, get: vi.fn(), post: vi.fn() } };
});
// The question is asked only by a build that can seal the answer.
vi.mock('@client/lib/hpke', async (importOriginal) => {
  const real = await importOriginal<typeof import('@client/lib/hpke')>();
  return { ...real, sealingEnabled: () => true };
});

beforeAll(() => {
  Element.prototype.animate ??= function () {
    const animation = {
      onfinish: null as null | (() => void),
      cancel() {},
      finished: Promise.resolve(),
      currentTime: 0,
    };
    setTimeout(() => animation.onfinish?.(), 0);
    return animation as unknown as Animation;
  };
  Element.prototype.scrollIntoView ??= () => {};
});

const mode = (id: string, family: string, isDefault = false) => ({
  id,
  family,
  available: true,
  availableBackends: ['remnawave'],
  deliveryStyle: 'url',
  description: null,
  isDefault,
  isFamilyDefault: isDefault,
  label: null,
});

const CONFIG = {
  analytics: { enabled: false },
  backends: {
    defaultBackend: 'remnawave',
    labels: { remnawave: 'Xray' },
    list: [
      {
        id: 'remnawave',
        label: 'Xray',
        enabled: true,
        capabilities: { accessKeyOnly: false, devices: true, switchServer: true },
      },
    ],
    outlineEnabled: false,
    userChoiceEnabled: false,
  },
  billing: { enabled: false },
  captcha: { apiEndpoint: '/cap', siteKey: '' },
  clientGuidance: {},
  clients: [],
  connectionModeFamilies: [
    { id: 'freedom', iconId: 'zap', audience: null, description: null, label: null },
    { id: 'privacy', iconId: 'shield-check', audience: null, description: null, label: null },
  ],
  connectionModes: [
    mode('freedom-ws', 'freedom', true),
    mode('freedom-reality', 'freedom'),
    mode('freedom-xhttp', 'freedom'),
    { ...mode('privacy-reality', 'privacy'), isFamilyDefault: true },
  ],
  countryQuestion: true,
  devices: { enforcementEnabled: false },
  environment: 'development',
  freeTierDays: 90,
  locations: [
    {
      code: 'mci',
      label: 'Kansas City, MO',
      online: true,
      load: 'unknown',
      coords: null,
      tiers: null,
    },
    { code: 'ist', label: 'Istanbul', online: true, load: 'unknown', coords: null, tiers: null },
  ],
  mirrorsEnabled: false,
  referrals: { enabled: false },
  site: { supportEmail: '' },
  telegram: null,
  theme: { hue: null, preset: 'emerald' },
  tiers: [],
  verification: { showPanel: false },
};

const ACCOUNT = {
  user: {
    status: 'active',
    connectionModeId: null,
    currentMode: null,
    membership: null,
    tier: { slug: 'free', name: 'Free', deviceLimited: false },
  },
  subscription: null,
  suggestedModeId: 'freedom-ws',
  geoCountry: 'US',
  geoCountryCensored: false,
};

const LISTED = ['IR', 'RU'];
// Iran: XHTTP first (the operator's country preference), exits in Istanbul.
// As the contract parses it (`modeIds` defaults to []): the API client is
// mocked here, so nothing fills the default in.
const SUGGESTIONS = {
  IR: { modeId: 'freedom-xhttp', modeIds: ['freedom-xhttp'], locations: ['ist'] },
  RU: { modeId: 'freedom-reality', modeIds: ['freedom-reality'], locations: [] },
  ZZ: { modeId: 'freedom-ws', modeIds: ['freedom-ws'], locations: [] },
};
const familyOf = (id: string) => CONFIG.connectionModes.find((m) => m.id === id)?.family;

/** The sealed region view for `?mode=`, as the server answers it. */
function regionView(modeSlug: string) {
  const applies = familyOf(modeSlug) === 'freedom';
  return {
    applies,
    choice: null,
    guess: null,
    effective: null,
    source: 'none',
    options: applies ? LISTED : [],
    detect: false,
    stickyDays: 30,
    exit: null,
    suggestions: applies ? SUGGESTIONS : {},
  };
}

let client: QueryClient;
let app: ReturnType<typeof mountWithQuery> | null = null;
/** Region reads by `?mode=`, in order. */
let regionReads: string[] = [];
/** Modes whose region read fails (a dropped request on a censored network). */
let failingModes = new Set<string>();

beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  regionReads = [];
  failingModes = new Set();
  // The member has not picked yet: the pick is the catalog default.
  setConnectionModePref('freedom-ws');
  vi.mocked(apiClient.get).mockReset();
  vi.mocked(apiClient.post).mockReset();
  vi.mocked(apiClient.get).mockImplementation(async (path: string) => {
    if (path === '/api/v1/me') return { authenticated: true } as never;
    if (path === '/api/v1/config') return CONFIG as never;
    if (path === '/api/v1/account') return ACCOUNT as never;
    const region = /^\/api\/v1\/account\/connection-region\?mode=(.*)$/.exec(path);
    if (region) {
      const m = decodeURIComponent(region[1]!);
      regionReads.push(m);
      if (failingModes.has(m)) throw new Error('network');
      return regionView(m) as never;
    }
    throw new Error(`unexpected GET ${path}`);
  });
  vi.mocked(apiClient.post).mockResolvedValue({} as never);
});
afterEach(() => {
  if (app) unmount(app);
  app = null;
  client.clear();
});

async function settle() {
  for (let i = 0; i < 10; i++) {
    await new Promise((r) => setTimeout(r, 0));
    flushSync();
  }
  await tick();
}

const country = () => document.getElementById('get-account-country') as HTMLSelectElement | null;
// A method button holds its number, its name (`[data-name]`) and, when
// recommended, words for screen readers: match the name.
const radio = (label: string) =>
  [...document.querySelectorAll<HTMLButtonElement>('[role="radio"]')].find(
    (b) => (b.querySelector('[data-name]')?.textContent ?? b.textContent)?.trim() === label,
  )!;
/** Open the selected card's "More details": the methods wait behind it. */
async function openMethods() {
  const card = document.querySelector(
    '[role="presentation"] button[aria-pressed="true"]',
  )!.parentElement!;
  const toggle = card.querySelector<HTMLButtonElement>('button[aria-expanded]')!;
  if (toggle.getAttribute('aria-expanded') !== 'true') toggle.click();
  await settle();
}
const button = (label: string) =>
  [...document.querySelectorAll<HTMLButtonElement>('button')].find((b) =>
    b.textContent?.includes(label),
  )!;

async function open() {
  app = mountWithQuery(client, GetAccount, {});
  await settle();
  expect(country(), 'the question is asked for the default (freedom) mode').not.toBeNull();
}

async function answer(code: string) {
  const select = country()!;
  select.value = code;
  select.dispatchEvent(new Event('change', { bubbles: true }));
  await settle();
}

async function pick(label: string) {
  await openMethods();
  radio(label).click();
  await settle();
}

/** The body the first key was asked for with. */
async function getKey() {
  button('Get my free key').click();
  await settle();
  const call = vi
    .mocked(apiClient.post)
    .mock.calls.find(([path]) => path === '/api/v1/account/regenerate');
  expect(call, 'the first key was asked for').toBeDefined();
  return call![1] as { region?: string };
}

describe('sign-up: picking a mode keeps the country', () => {
  test('another mode of the same family keeps the question and the answer on the page', async () => {
    await open();
    await answer('IR');
    // Not the mode Iran prefers (XHTTP), and not the one the view was read for.
    failingModes.add('freedom-reality');
    await pick('REALITY');
    expect(country(), 'the question is still on the page').not.toBeNull();
    expect(country()!.value).toBe('IR');
    expect(regionReads, 'the view is not read again for a mode of the same family').toEqual([
      'freedom-ws',
    ]);
    expect((await getKey()).region).toBe('IR');
  });

  test('every freedom mode in turn, then the key: Iran goes with it', async () => {
    await open();
    await answer('IR');
    for (const label of ['REALITY', 'XHTTP', 'WebSocket', 'REALITY']) {
      await pick(label);
      expect(country()?.value, `after ${label}`).toBe('IR');
    }
    expect((await getKey()).region).toBe('IR');
  });

  test('a privacy pick hides the question; back to freedom, Iran is still the answer', async () => {
    await open();
    await answer('IR');
    // The family card: the whole card selects it.
    button('Privacy Mode').click();
    await settle();
    expect(country(), 'privacy keys hold no country').toBeNull();
    button('Freedom Mode').click();
    await settle();
    expect(country()?.value).toBe('IR');
    expect((await getKey()).region).toBe('IR');
  });

  test("the country never moves the member's own mode pick", async () => {
    await open();
    await pick('REALITY');
    await answer('IR');
    expect(radio('REALITY').getAttribute('aria-checked')).toBe('true');
    expect(radio('XHTTP').getAttribute('aria-checked')).toBe('false');
    await answer('RU');
    expect(radio('REALITY').getAttribute('aria-checked')).toBe('true');
    await getKey();
    const modeCall = vi
      .mocked(apiClient.post)
      .mock.calls.find(([path]) => path === '/api/v1/account/connection-mode');
    expect(modeCall?.[1]).toMatchObject({ modeId: 'freedom-reality' });
  });
});

describe('sign-up: a Privacy mode from a censored country', () => {
  const warning = () => document.querySelector('[data-testid="privacy-warning"]');

  test('the answer warns, and one press goes back to the mode that country prefers', async () => {
    await open();
    await answer('IR');
    expect(warning()).toBeNull();
    button('Privacy Mode').click();
    await settle();
    expect(warning()?.textContent).toContain("Privacy Mode probably won't connect from Iran");
    warning()!.querySelector<HTMLButtonElement>('button')!.click();
    await settle();
    expect(warning()).toBeNull();
    await openMethods();
    expect(radio('XHTTP').getAttribute('aria-checked')).toBe('true');
    expect((await getKey()).region).toBe('IR');
  });

  test('"Somewhere else" is not warned', async () => {
    await open();
    await answer('ZZ');
    button('Privacy Mode').click();
    await settle();
    expect(warning()).toBeNull();
  });
});

describe('the key page', () => {
  const KEY = {
    status: 'active',
    backend: 'remnawave',
    subToken: 'tok',
    url: '',
    mirrors: [],
    devices: [],
    expiresAt: null,
    trafficLimitBytes: null,
    trafficUsedBytes: 0,
    location: null,
    noServers: false,
    udpUnavailable: false,
    bundleUnavailable: [],
  };
  async function openKey(over: Partial<typeof KEY> = {}) {
    const subscription = { ...KEY, ...over };
    const before = vi.mocked(apiClient.get).getMockImplementation()!;
    vi.mocked(apiClient.get).mockImplementation((async (path: string, ...rest: never[]) => {
      if (path === '/api/v1/account') return { ...ACCOUNT, subscription };
      // Billing on with a membership tier: the offer is on the page too.
      if (path === '/api/v1/config')
        return {
          ...CONFIG,
          billing: { enabled: true, tierSlug: 'member', currency: 'usd', durations: [] },
          tiers: [{ slug: 'member', name: 'Member', monthlyTrafficGb: 0 }],
        };
      if (path === '/api/v1/account/node-status')
        return {
          node: {
            online: true,
            label: null,
            location: null,
            load: null,
            checkedAt: null,
            relay: null,
          },
        };
      if (path.startsWith('/api/v1/account/usage')) return { usage: null };
      return (before as (p: string, ...r: never[]) => unknown)(path, ...rest);
    }) as never);
    app = mountWithQuery(client, GetAccount, {});
    await settle();
  }
  const at = (text: string) => document.body.textContent!.indexOf(text);
  const calledOnline = () =>
    [...document.querySelectorAll('[role="status"]')].some(
      (n) => n.textContent!.trim() === 'Online',
    );

  test('the app steps come before the link, the help and the membership offer', async () => {
    await openKey();
    const steps = at('Set up your VPN app');
    expect(steps).toBeGreaterThan(-1);
    for (const later of ['Your link', 'Trouble connecting?', 'See membership']) {
      expect(at(later), later).toBeGreaterThan(steps);
    }
    expect(at('has no servers right now')).toBe(-1);
    expect(calledOnline()).toBe(true);
  });

  test('"Trouble connecting?" offers another mode, and switching asks first', async () => {
    await openKey();
    button('Trouble connecting?').click();
    await settle();
    // On WebSocket: the next Freedom mode the server says is available.
    button('Switch to REALITY').click();
    await settle();
    expect(vi.mocked(apiClient.post)).not.toHaveBeenCalled();
    vi.mocked(apiClient.post).mockResolvedValue({
      subscriptionUrl: '',
      shortUuid: 's',
      mode: { id: 'freedom-reality', label: null },
      oldSubscriptionDeletedAt: null,
    } as never);
    button('Switch mode').click();
    await settle();
    const [path, body] = vi.mocked(apiClient.post).mock.calls[0]!;
    expect(path).toBe('/api/v1/account/switch-mode');
    expect(body).toMatchObject({ modeId: 'freedom-reality', confirm: true });
  });

  test('a key that names no server says so first, and is not called online', async () => {
    await openKey({ noServers: true });
    const note = at('This connection mode has no servers right now');
    expect(note).toBeGreaterThan(-1);
    expect(note).toBeLessThan(at('Set up your VPN app'));
    expect(calledOnline()).toBe(false);
    expect(
      [...document.querySelectorAll('[role="alert"] a')].map((a) => a.getAttribute('href')),
    ).toEqual(['/account']);
  });
});
