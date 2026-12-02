import { flushSync, mount, unmount } from 'svelte';
import { afterEach, describe, expect, test, vi } from 'vitest';
import SubscriptionHero from './SubscriptionHero.svelte';

let app: ReturnType<typeof mount> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
  vi.unstubAllGlobals();
});

const relay = (refreshSuggested: boolean) => ({
  refreshSuggested,
  connections: [{ label: 'Spruce', base: 'Spruce', role: 'primary', family: 'name' }],
});

const show = (props: {
  refreshSuggested: boolean;
  manualRefreshApp?: { name: string; refresh: 'off' | 'never' } | null;
}) => {
  app = mount(SubscriptionHero, {
    target: document.body,
    props: {
      subscriptionUrl: 'https://example.org/api/v1/sub/tok',
      tierName: 'Free',
      showQr: false,
      nodeRelay: relay(props.refreshSuggested),
      manualRefreshApp: props.manualRefreshApp,
    },
  });
  flushSync();
};
const line = () => document.querySelector('[data-manual-refresh]');
const text = () => document.body.textContent ?? '';

describe('SubscriptionHero: an app that never refreshes by itself', () => {
  test('a red line under the refresh notice names the app and links to the app list', () => {
    show({ refreshSuggested: true, manualRefreshApp: { name: 'Anywhere', refresh: 'never' } });
    expect(text()).toContain('New connection details are available.');
    const p = line()!;
    expect(p.className).toContain('text-destructive');
    expect(p.textContent).toContain('Anywhere does not update by itself.');
    expect(p.textContent).toContain('Update this subscription in Anywhere by hand now');
    expect(p.textContent).not.toContain('—');
    const a = p.querySelector('a')!;
    expect(a.getAttribute('href')).toBe('#setup-apps');
    expect(a.textContent).toContain('See recommended apps');
    // It follows the notice.
    const notice = [...document.querySelectorAll('[role="status"]')].find((n) =>
      n.textContent?.includes('New connection details'),
    )!;
    expect(notice.compareDocumentPosition(p) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  test('an app whose refresh is off until turned on says it can be turned on', () => {
    show({ refreshSuggested: true, manualRefreshApp: { name: 'v2rayNG', refresh: 'off' } });
    expect(line()!.textContent).toContain(
      'v2rayNG does not update by itself unless you turn that on in its settings.',
    );
  });

  test('no line for an unknown or refreshing app', () => {
    show({ refreshSuggested: true, manualRefreshApp: null });
    expect(line()).toBeNull();
  });

  test('no line while there is nothing new to update to', () => {
    show({ refreshSuggested: false, manualRefreshApp: { name: 'Anywhere', refresh: 'never' } });
    expect(line()).toBeNull();
    expect(text()).not.toContain('New connection details');
  });

  test('the link scrolls to the app list and moves focus there', () => {
    vi.stubGlobal('matchMedia', () => ({ matches: true }));
    const target = document.createElement('section');
    target.id = 'setup-apps';
    const title = document.createElement('h2');
    title.tabIndex = -1;
    title.setAttribute('data-setup-title', '');
    target.append(title);
    document.body.append(target);
    const scrolled = vi.fn();
    target.scrollIntoView = scrolled;
    show({ refreshSuggested: true, manualRefreshApp: { name: 'Anywhere', refresh: 'never' } });
    line()!.querySelector('a')!.click();
    expect(scrolled).toHaveBeenCalledWith({ behavior: 'auto', block: 'start' });
    expect(document.activeElement).toBe(title);
  });
});
