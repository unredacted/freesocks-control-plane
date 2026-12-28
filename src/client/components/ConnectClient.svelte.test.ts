import { QueryClient } from '@tanstack/svelte-query';
import { flushSync, unmount } from 'svelte';
import { afterEach, beforeEach, describe, expect, test } from 'vitest';
import { queryKeys } from '@client/lib/queries';
import { DEFAULT_CLIENTS } from '../../../convex/lib/clientCatalog';
import { mountWithQuery } from '../testing/mountWithQuery';
import ConnectClient from './ConnectClient.svelte';

const MAIN = 'https://site.example/api/v1/sub/token-1';
const MIRROR = 'https://cdn-1.example/mirrors/aaaa';
const ALL = ['android', 'ios', 'windows', 'desktop'];
const app = (name: string, schemeId: string | null, extra: Record<string, unknown> = {}) => ({
  name,
  platforms: ALL,
  backends: ['remnawave'],
  homepageUrl: `https://${name.toLowerCase()}.example`,
  schemeId,
  hwid: true,
  openSource: true,
  autoRefresh: 'on',
  ...extra,
});

let client: QueryClient;
let mounted: ReturnType<typeof mountWithQuery> | null = null;
const props = $state<{
  subscriptionUrl: string;
  mirror?: { publicUrl: string; formats?: string[] } | null;
  modeId?: string;
  deviceLimited?: boolean;
  country?: string | null;
}>({
  subscriptionUrl: MAIN,
});

beforeEach(() => {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
  client.setQueryData(queryKeys.config, {
    clients: [
      app('Hiddify', 'hiddify', { format: 'links' }),
      app('sing-box', 'sing-box', { format: 'singbox' }),
      app('Clash', 'clash', { format: 'clash' }),
      // Paste only: no import button, so its own mirror link is all it has.
      app('FlClash', null, { format: 'clash' }),
    ],
    backends: { list: [] },
  });
  props.subscriptionUrl = MAIN;
  props.mirror = undefined;
  props.modeId = undefined;
  props.deviceLimited = undefined;
  props.country = undefined;
});
afterEach(() => {
  if (mounted) unmount(mounted);
  mounted = null;
  client.clear();
});

/**
 * Every app on the panel by name: the top pick's card and each folded row
 * (under "Other apps that work" or "Not recommended").
 */
const blocks = (): Record<string, Element> => {
  const out: Record<string, Element> = {};
  const top = document.querySelector('[data-testid="top-pick"]');
  if (top) out[top.querySelector('.text-2xl')!.textContent!.trim()] = top;
  for (const d of document.querySelectorAll('details[data-app]'))
    out[d.getAttribute('data-app')!] = d;
  return out;
};
/** The top pick, then the other recommended apps, in order. */
const recommendedNames = () => {
  const top = document.querySelector('[data-testid="top-pick"] .text-2xl')?.textContent?.trim();
  const others = [...document.querySelectorAll('[data-testid="other-apps"] details[data-app]')].map(
    (d) => d.getAttribute('data-app'),
  );
  return [...(top ? [top] : []), ...others];
};

/**
 * Each app's "Add to" link, the link its "Copy key" copies (if any) and
 * whether it says its mirror link is not ready yet.
 */
const cards = (): Record<string, { href: string | undefined; key: string | null; note: boolean }> =>
  Object.fromEntries(
    Object.entries(blocks()).map(([name, el]) => [
      name,
      {
        href: [...el.querySelectorAll('a')].find((a) => a.textContent?.includes('Add to'))?.href,
        key: el.querySelector('[data-copy]')?.getAttribute('data-copy') ?? null,
        note: el.textContent?.includes('still being set up') ?? false,
      },
    ]),
  );

describe('which link each app imports', () => {
  test('no pick: every app imports the main link, no notes', () => {
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    const c = cards();
    expect(c['Hiddify']!.href).toContain(MAIN);
    expect(c['sing-box']!.href).toContain(encodeURIComponent(MAIN));
    expect(c['FlClash']!.key).toBe(MAIN);
    expect(Object.values(c).some((x) => x.note)).toBe(false);
  });

  test('one app first with its steps; the others folded; technical details folded too', () => {
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    const top = document.querySelector('[data-testid="top-pick"]')!;
    expect(top.textContent).toContain('Our pick for');
    expect(top.querySelector('.text-2xl')?.textContent).toBe('Hiddify');
    // One button per step: install (named for where it goes), add, connect.
    expect(top.textContent).toContain('Install Hiddify');
    expect(top.textContent).toContain('Go to the download page');
    expect(top.textContent).toContain('Add to Hiddify');
    expect(top.textContent).toContain('Open Hiddify and tap Connect');
    // No row of tags: the facts live under a folded "About".
    const about = top.querySelector<HTMLDetailsElement>('details')!;
    expect(about.open).toBe(false);
    expect(about.querySelector('summary')?.textContent).toContain('About Hiddify');
    expect(about.textContent).toContain('Open source');
    const others = document.querySelector<HTMLDetailsElement>('[data-testid="other-apps"]')!;
    expect(others.open).toBe(false);
    expect(others.querySelector('summary')?.textContent).toContain('Other apps that work');
    expect(recommendedNames()).toEqual(['Hiddify', 'sing-box', 'Clash', 'FlClash']);
  });

  test("a platform's own install link comes first, the homepage as the way round a block", () => {
    const home = 'https://github.com/x/y/releases/latest';
    const installUrls = {
      android: 'https://play.google.com/store/apps/details?id=x',
      ios: 'https://apps.apple.com/app/x/id1',
    };
    client.setQueryData(queryKeys.config, {
      clients: [app('Hiddify', 'hiddify', { homepageUrl: home, installUrls })],
      backends: { list: [] },
    });
    mounted = mountWithQuery(client, ConnectClient, props);
    const links = (tab: string) => {
      document.querySelector<HTMLButtonElement>(`#connect-tab-${tab}`)!.click();
      flushSync();
      return [...document.querySelectorAll('[data-testid="top-pick"] a[target="_blank"]')].map(
        (a) => [a.textContent!.trim(), a.getAttribute('href')],
      );
    };
    expect(links('android')).toEqual([
      ['Get it on Google Play', installUrls.android],
      ['Download from GitHub', home],
    ]);
    // An iPhone can't install from GitHub: the App Store alone.
    expect(links('ios')).toEqual([['Get it on App Store', installUrls.ios]]);
    expect(links('windows')).toEqual([['Download from GitHub', home]]);
  });

  test('a paste-only app gets one "Copy key" button and where to paste it', () => {
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    const flclash = blocks()['FlClash']!;
    expect(flclash.textContent).toContain('add a subscription and paste your key');
    expect(flclash.querySelector('[data-copy]')?.textContent).toContain('Copy key');
    // In the order the member does it: copy, then paste.
    expect(flclash.textContent!.indexOf('Copy key')).toBeLessThan(
      flclash.textContent!.indexOf('paste your key'),
    );
    expect(flclash.textContent).not.toContain('Show QR code');
  });

  test('the QR code opens under the import button', () => {
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    const top = document.querySelector('[data-testid="top-pick"]')!;
    const qr = [...top.querySelectorAll('button')].find((b) =>
      b.textContent?.includes('Show QR code'),
    )!;
    expect(qr.getAttribute('aria-expanded')).toBe('false');
    qr.click();
    flushSync();
    expect(qr.getAttribute('aria-expanded')).toBe('true');
    expect(top.textContent).toContain('Scan with the phone you want to set up');
  });

  test('a mirror picked: every app imports it in its own format', () => {
    props.mirror = { publicUrl: MIRROR, formats: ['links', 'clash', 'singbox'] };
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    const c = cards();
    expect(c['Hiddify']!.href).toContain(MIRROR);
    expect(c['Hiddify']!.href).not.toContain(`${MIRROR}.`);
    // "Copy key" hands each app the mirror in its own format too.
    expect(c['Hiddify']!.key).toBe(MIRROR);
    expect(c['sing-box']!.href).toContain(encodeURIComponent(`${MIRROR}.json`));
    expect(c['sing-box']!.key).toBe(`${MIRROR}.json`);
    expect(c['Clash']!.href).toContain(encodeURIComponent(`${MIRROR}.yaml`));
    expect(c['Clash']!.key).toBe(`${MIRROR}.yaml`);
    // An app with no import button gets the link to paste.
    expect(c['FlClash']!.href).toBeUndefined();
    expect(c['FlClash']!.key).toBe(`${MIRROR}.yaml`);
    expect(Object.values(c).some((x) => x.note)).toBe(false);
  });

  test('a mirror from before formats: apps of another format keep the main link, and say why', () => {
    props.mirror = { publicUrl: MIRROR, formats: ['links'] };
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    const c = cards();
    expect(c['Hiddify']!.href).toContain(MIRROR);
    expect(c['Hiddify']!.note).toBe(false);
    for (const name of ['sing-box', 'Clash']) {
      expect(c[name]!.href).toContain(encodeURIComponent(MAIN));
      expect(c[name]!.href).not.toContain(encodeURIComponent(MIRROR));
      expect(c[name]!.key).toBe(MAIN);
      expect(c[name]!.note).toBe(true);
    }
    expect(c['FlClash']!.note).toBe(true);
  });

  test('the main link picked: the same as no pick', () => {
    props.mirror = { publicUrl: MAIN, formats: ['links', 'clash', 'singbox'] };
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    const c = cards();
    expect(c['Hiddify']!.href).toContain(MAIN);
    expect(Object.values(c).some((x) => x.note)).toBe(false);
  });
});

describe('which apps an XHTTP mode offers', () => {
  const XHTTP_LINE = 'Only apps that work with XHTTP are shown';
  const names = recommendedNames;
  const lineShown = () => document.body.textContent?.includes(XHTTP_LINE) ?? false;
  const pickTab = (key: string) => {
    document.querySelector<HTMLButtonElement>(`#connect-tab-${key}`)!.click();
    flushSync();
  };

  beforeEach(() => {
    client.setQueryData(queryKeys.config, {
      clients: [
        app('Hiddify', 'hiddify', { xhttp: true }),
        app('sing-box', 'sing-box', { xhttp: false }),
        app('Karing', 'karing', { xhttp: false, hwid: true }),
        // Untested: no flag.
        app('Shadowrocket', 'shadowrocket', { hwid: false }),
      ],
      backends: { list: [] },
    });
  });

  test('freedom-xhttp: apps that cannot use it are left out, untested ones stay, one line says why', () => {
    props.modeId = 'freedom-xhttp';
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    expect(names()).toEqual(['Hiddify', 'Shadowrocket']);
    expect(lineShown()).toBe(true);
    // The first app left is the pick.
    expect(document.querySelector('[data-testid="top-pick"]')?.textContent).toContain('Hiddify');
  });

  test('another mode offers every app and says nothing', () => {
    props.modeId = 'freedom-reality';
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    expect(names()).toEqual(['Hiddify', 'sing-box', 'Karing', 'Shadowrocket']);
    expect(lineShown()).toBe(false);
  });

  test('no mode yet: every app', () => {
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    expect(names()).toHaveLength(4);
    expect(lineShown()).toBe(false);
  });

  test('the line shows only on a platform where something was left out', () => {
    client.setQueryData(queryKeys.config, {
      clients: [
        app('Hiddify', 'hiddify', { xhttp: true }),
        app('sing-box', 'sing-box', { xhttp: false, platforms: ['ios'] }),
      ],
      backends: { list: [] },
    });
    props.modeId = 'freedom-xhttp';
    mounted = mountWithQuery(client, ConnectClient, props);
    pickTab('windows');
    expect(names()).toEqual(['Hiddify']);
    expect(lineShown()).toBe(false);
    pickTab('ios');
    expect(names()).toEqual(['Hiddify']);
    expect(lineShown()).toBe(true);
  });

  test('a device-limited plan with no device-limit app left: the first app is the pick, and warns', () => {
    props.modeId = 'freedom-xhttp';
    props.deviceLimited = true;
    // Karing was the only HWID app, and it can't use XHTTP.
    client.setQueryData(queryKeys.config, {
      clients: [
        app('Hiddify', 'hiddify', { xhttp: true, hwid: false }),
        app('Karing', 'karing', { xhttp: false, hwid: true }),
      ],
      backends: {
        list: [
          {
            id: 'remnawave',
            label: 'Remnawave',
            enabled: true,
            capabilities: { devices: true, accessKeyOnly: false, switchServer: true },
          },
        ],
      },
    });
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    expect(names()).toEqual(['Hiddify']);
    expect(document.querySelector('[data-testid="top-pick"] details')?.textContent).toContain(
      "doesn't identify your device",
    );
  });
});

describe('which apps a Hysteria mode offers', () => {
  const names = recommendedNames;
  const text = () => document.body.textContent ?? '';

  test('only apps with Hysteria evidence; untested and false ones are left out, one line says why', () => {
    client.setQueryData(queryKeys.config, {
      clients: [
        app('Unable App', 'hiddify', { hysteria2: false }),
        app('v2rayNG', 'v2rayng', { hysteria2: true }),
        // Untested: no flag. Unlike XHTTP, it is not offered.
        app('Shadowrocket', 'shadowrocket'),
      ],
      backends: { list: [] },
    });
    props.modeId = 'privacy-hysteria';
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    expect(names()).toEqual(['v2rayNG']);
    expect(text()).toContain('Only apps we have checked with Hysteria are shown');
    expect(text()).not.toContain('use any compatible client');
  });

  test('none checked on this platform: it says to pick another mode, never "any compatible client"', () => {
    client.setQueryData(queryKeys.config, {
      clients: [
        app('Unable App', 'hiddify', { hysteria2: false }),
        app('Shadowrocket', 'shadowrocket'),
      ],
      backends: { list: [] },
    });
    props.modeId = 'privacy-hysteria';
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    expect(names()).toEqual([]);
    expect(text()).toContain('No app we have checked with Hysteria runs on this platform yet');
    expect(text()).not.toContain('use any compatible client');
    expect(text()).not.toContain('Only apps we have checked with Hysteria are shown');
  });

  test('the REALITY mode of the same family offers every app', () => {
    client.setQueryData(queryKeys.config, {
      clients: [
        app('Unable App', 'hiddify', { hysteria2: false }),
        app('Shadowrocket', 'shadowrocket'),
      ],
      backends: { list: [] },
    });
    props.modeId = 'privacy-reality';
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    expect(names()).toEqual(['Unable App', 'Shadowrocket']);
  });
});

describe('apps that do not refresh by themselves', () => {
  // The recommended apps vs the ones inside the collapsed group.
  const mainNames = recommendedNames;
  const group = () => document.querySelector<HTMLDetailsElement>('[data-testid="not-recommended"]');
  const groupNames = () =>
    [...(group()?.querySelectorAll('details[data-app]') ?? [])].map((d) =>
      d.getAttribute('data-app'),
    );

  beforeEach(() => {
    client.setQueryData(queryKeys.config, {
      clients: [
        app('Hiddify', 'hiddify'),
        app('v2rayNG', 'v2rayng', { autoRefresh: 'off' }),
        app('Anywhere', 'anywhere', { autoRefresh: 'never' }),
        app('Shadowrocket', 'shadowrocket', { autoRefresh: undefined, openSource: false }),
      ],
      backends: { list: [] },
    });
  });

  test('only apps that refresh by themselves are recommended; the rest are collapsed, by reason', () => {
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    expect(mainNames()).toEqual(['Hiddify']);
    // Said once, in the intro, not as a tag on each app. It never promises that
    // an app stays connected: most need a hand when their server goes away.
    expect(document.body.textContent).toContain(
      'disconnect, update your key in the app, then connect again',
    );
    expect(document.body.textContent).not.toContain('so you stay connected');
    expect(document.body.textContent).not.toContain('Updates by itself');
    const g = group()!;
    expect(g.open).toBe(false);
    expect(g.querySelector('summary')?.textContent).toContain('Not recommended');
    expect(groupNames()).toEqual(['v2rayNG', 'Anywhere', 'Shadowrocket']);
    const text = g.textContent ?? '';
    // Each reason with its explanation, in order.
    const off = text.indexOf('Need an update from you');
    const hand = text.indexOf('Need a manual refresh');
    const unchecked = text.indexOf('Not checked yet');
    expect(off).toBeGreaterThan(-1);
    expect(hand).toBeGreaterThan(off);
    expect(unchecked).toBeGreaterThan(hand);
    expect(text).toContain('refresh your subscription');
    // Each app in the group opens to the same steps.
    expect(group()!.querySelector('details[data-app="v2rayNG"]')?.textContent).toContain(
      'Add to v2rayNG',
    );
  });

  test('the operator wording replaces the default, field by field', () => {
    const cfg = client.getQueryData<Record<string, unknown>>(queryKeys.config)!;
    client.setQueryData(queryKeys.config, {
      ...cfg,
      clientGuidance: { title: 'Older apps', manualOnlyBody: 'Tap Update yourself.' },
    });
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    const text = group()!.textContent ?? '';
    expect(group()!.querySelector('summary')?.textContent).toContain('Older apps');
    expect(text).toContain('Tap Update yourself.');
    // Fields left unset keep the default.
    expect(text).toContain('Need an update from you');
  });

  test('nothing recommended on a platform: the group opens by itself and says so', () => {
    client.setQueryData(queryKeys.config, {
      clients: [app('v2rayNG', 'v2rayng', { autoRefresh: 'off' })],
      backends: { list: [] },
    });
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    expect(mainNames()).toEqual([]);
    expect(group()!.open).toBe(true);
    expect(group()!.textContent).toContain('None of the apps for this device');
    expect(document.body.textContent).not.toContain('No recommended apps for this platform');
  });

  test('on a picked mirror, an app that refreshes only through the header moves to the group', () => {
    client.setQueryData(queryKeys.config, {
      clients: [
        app('Hiddify', 'hiddify', { format: 'links', refreshViaHeader: true }),
        app('FlClash', null, { format: 'clash' }),
        app('Clash Party', null, { format: 'clash', refreshViaHeader: true }),
      ],
      backends: { list: [] },
    });
    // The mirror holds the links object only: the Clash apps keep the main link.
    mounted = mountWithQuery(client, ConnectClient, {
      ...props,
      mirror: { publicUrl: MIRROR, formats: ['links'] },
    });
    flushSync();
    expect(mainNames()).toEqual(['FlClash', 'Clash Party']);
    expect(groupNames()).toEqual(['Hiddify']);
    expect(group()!.textContent).toContain('Need an update from you');
  });

  test('without a mirror the same app is recommended', () => {
    client.setQueryData(queryKeys.config, {
      clients: [app('Hiddify', 'hiddify', { format: 'links', refreshViaHeader: true })],
      backends: { list: [] },
    });
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    expect(mainNames()).toEqual(['Hiddify']);
    expect(group()).toBeNull();
  });

  test('a device-limited plan still warns about apps in the group that skip the device id', () => {
    client.setQueryData(queryKeys.config, {
      clients: [
        app('Karing', 'karing', { hwid: true }),
        app('v2rayNG', 'v2rayng', { autoRefresh: 'off', hwid: false }),
        app('Throne', null, { autoRefresh: 'off', hwid: true }),
      ],
      backends: {
        list: [
          {
            id: 'remnawave',
            label: 'Remnawave',
            enabled: true,
            capabilities: { devices: true, accessKeyOnly: false, switchServer: true },
          },
        ],
      },
    });
    mounted = mountWithQuery(client, ConnectClient, { ...props, deviceLimited: true });
    flushSync();
    const g = group()!;
    const about = (name: string) =>
      g.querySelector(`details[data-app="${name}"] details`)?.textContent ?? '';
    expect(about('v2rayNG')).toContain("doesn't identify your device");
    expect(about('Throne')).not.toContain("doesn't identify your device");
    // The device-limit app is the pick.
    expect(mainNames()).toEqual(['Karing']);
  });

  test('v2rayNG and v2rayN say how to get back online on every tab', () => {
    client.setQueryData(queryKeys.config, {
      clients: [
        app('Hiddify', 'hiddify'),
        app('v2rayNG', 'v2rayng', { autoRefresh: 'off' }),
        app('v2rayN', null, { autoRefresh: 'off' }),
        app('Throne', null, { autoRefresh: 'off' }),
      ],
      backends: { list: [] },
    });
    mounted = mountWithQuery(client, ConnectClient, props);
    document.querySelector<HTMLButtonElement>('#connect-tab-windows')!.click();
    flushSync();
    const all = blocks();
    const fix = (name: string) => all[name]!.querySelector('[data-fix-steps]')?.textContent ?? null;
    expect(fix('v2rayNG')).toContain('tap the round arrow next to FreeSocks');
    expect(fix('v2rayN')).toContain('choose Update subscriptions without proxy');
    expect(fix('Hiddify')).toBeNull();
    expect(fix('Throne')).toBeNull();
    // A pasted key brings no servers into v2rayN until the member updates it.
    expect(all['v2rayN']!.textContent).toContain('press Ctrl+V');
    expect(all['v2rayN']!.textContent).not.toContain('add a subscription and paste your key');
    expect(all['Throne']!.textContent).toContain('add a subscription and paste your key');
    // v2rayN's update setting is folded under its "About"; v2rayNG's is not offered.
    const auto = [...document.querySelectorAll('[data-auto-update]')];
    expect(auto).toHaveLength(1);
    expect(all['v2rayN']!.contains(auto[0]!)).toBe(true);
    expect(auto[0]!.closest('details')!.querySelector('summary')!.textContent).toContain(
      'About v2rayN',
    );
  });

  test('the recommended apps say how to get back online on the Android tab only', () => {
    // By catalog name: a renamed app would lose its steps without an error.
    const steps: Record<string, string> = {
      Hiddify: 'tap the round arrow next to FreeSocks',
      'sing-box': 'Under Profiles, tap the round arrow',
      'Clash Meta for Android': 'tap the round arrows at the top',
      FlClash: 'Tap the round arrow next to Profile',
      Karing: 'tap the cloud next to the date',
      Outline: 'Tap Disconnect, then Connect',
    };
    const names = DEFAULT_CLIENTS.map((c) => c.name);
    client.setQueryData(queryKeys.config, {
      clients: Object.keys(steps).map((name) => app(name, null)),
      backends: { list: [] },
    });
    mounted = mountWithQuery(client, ConnectClient, props);
    const fix = (tab: string) => {
      document.querySelector<HTMLButtonElement>(`#connect-tab-${tab}`)!.click();
      flushSync();
      return Object.entries(blocks()).map(([name, el]) => [
        name,
        el.querySelector('[data-fix-steps]')?.textContent ?? null,
      ]);
    };
    const android = Object.fromEntries(fix('android'));
    for (const [name, words] of Object.entries(steps)) {
      expect(names).toContain(name);
      expect(android[name]).toContain(words);
    }
    for (const tab of ['ios', 'windows', 'desktop'])
      expect(fix(tab)).toEqual(Object.keys(steps).map((name) => [name, null]));
  });

  test('a raw-config mode has no link to refresh: every app listed, no group', () => {
    mounted = mountWithQuery(client, ConnectClient, { ...props, rawConfigFirst: true });
    flushSync();
    expect(group()).toBeNull();
    expect(mainNames()).toEqual(['Hiddify', 'v2rayNG', 'Anywhere', 'Shadowrocket']);
    // Nothing to import: step 2 points at the configuration on the page.
    expect(document.querySelector('[data-testid="top-pick"]')?.textContent).toContain(
      'enter the configuration',
    );
    expect(document.body.textContent).not.toContain('Add to Hiddify');
    expect(document.querySelector('[data-fix-steps]')).toBeNull();
  });
});

describe("an app the member's App Store lacks (iPhone)", () => {
  const show = (tab = 'ios') => {
    client.setQueryData(queryKeys.config, {
      clients: [
        app('Hiddify', 'hiddify', { appStoreMissing: ['CN', 'RU'] }),
        app('Karing', 'karing', { appStoreMissing: ['CN'] }),
      ],
      backends: { list: [] },
    });
    mounted = mountWithQuery(client, ConnectClient, props);
    flushSync();
    document.querySelector<HTMLButtonElement>(`#connect-tab-${tab}`)!.click();
    flushSync();
  };
  const missing = () => document.querySelector<HTMLDetailsElement>('[data-testid="not-in-store"]');
  const names = (el: Element | null) =>
    [...(el?.querySelectorAll('details[data-app]') ?? [])].map((d) => d.getAttribute('data-app'));

  test('one the store has comes first; the missing one is folded away, and named as such', () => {
    props.country = 'RU';
    show();
    expect(recommendedNames()).toEqual(['Karing']);
    expect(missing()!.open).toBe(false);
    expect(missing()!.textContent).toContain('Not in the App Store in Russia');
    expect(names(missing())).toEqual(['Hiddify']);
    expect(document.querySelector('[data-testid="none-in-store"]')).toBeNull();
  });

  test('none in the store: the apps stay in place, under a note on how to get one', () => {
    props.country = 'CN';
    show();
    // Whoever already has one of them can add the key right there.
    expect(recommendedNames()).toEqual(['Hiddify', 'Karing']);
    expect(document.querySelector('[data-testid="top-pick"]')!.textContent).toContain(
      'Add to Hiddify',
    );
    expect(missing()).toBeNull();
    const note = document.querySelector('[data-testid="none-in-store"]')!;
    expect(note.textContent).toContain("The App Store in China doesn't have these apps");
    expect(note.textContent).toContain('Already have Hiddify or Karing?');
    // The account steps are detail: closed until asked for, and Apple's own page.
    const how = note.querySelector('details')!;
    expect(how.open).toBe(false);
    expect(how.querySelector('a')!.getAttribute('href')).toBe('https://account.apple.com');
    expect(how.textContent).toContain('Only use an account you made yourself');
    // "Try one of the other apps" would send them to another missing one.
    expect(document.body.textContent).not.toContain('Not in your App Store?');
  });

  test('only the iPhone tab is touched, and an unknown country hides nothing', () => {
    props.country = 'CN';
    show('android');
    expect(recommendedNames()).toEqual(['Hiddify', 'Karing']);
    expect(missing()).toBeNull();
    unmount(mounted!);
    props.country = null;
    show();
    expect(recommendedNames()).toEqual(['Hiddify', 'Karing']);
    // Their Apple Account may still be of a country without it.
    expect(document.body.textContent).toContain('Not in your App Store?');
  });
});
