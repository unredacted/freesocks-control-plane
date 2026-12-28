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

const show = (props: {
  refreshSuggested: boolean;
  manualRefreshApp?: { name: string; refresh: 'off' | 'never' } | null;
}) => {
  app = mount(SubscriptionHero, {
    target: document.body,
    props: {
      subscriptionUrl: 'https://example.org/api/v1/sub/tok',
      showQr: false,
      nodeRelay: { refreshSuggested: props.refreshSuggested },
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

  test('an app whose refresh is off until turned on says how to get the new servers', () => {
    show({ refreshSuggested: true, manualRefreshApp: { name: 'v2rayNG', refresh: 'off' } });
    expect(line()!.textContent).toContain(
      'Update your key in v2rayNG, then disconnect and connect again.',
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

describe('SubscriptionHero: one status line, and what is wrong before the link', () => {
  const status = (props: Record<string, unknown>) => {
    app = mount(SubscriptionHero, {
      target: document.body,
      props: {
        subscriptionUrl: 'https://example.org/api/v1/sub/tok',
        showQr: false,
        nodeOnline: true,
        nodeLocationLabel: 'Spruce Falls',
        nodeLocationCode: 'SPF',
        ...props,
      },
    });
    flushSync();
    return document.querySelector('h2 + p')!.textContent!.replace(/\s+/g, ' ').trim();
  };
  const statusLink = () => document.querySelector('a[href="/status#loc-SPF"]');
  const beforeLink = (words: string) => {
    const note = [...document.querySelectorAll('div')].find(
      (d) => d.childElementCount <= 1 && d.textContent?.includes(words),
    )!;
    const link = document.getElementById('primary-url')!;
    return !!(note.compareDocumentPosition(link) & Node.DOCUMENT_POSITION_FOLLOWING);
  };

  test('online: up and where, nothing else', () => {
    expect(status({ nodeLoad: 'quiet' })).toBe('Online · Spruce Falls');
    expect(statusLink()).toBeNull();
  });

  test('the load is said when it is a reason to switch', () => {
    expect(status({ nodeLoad: 'crowded' })).toBe('Online · Spruce Falls · Crowded');
  });

  test('offline: said on the line and explained before the link, with the status page', () => {
    expect(status({ nodeOnline: false, nodeLoad: 'busy' })).toBe('Offline · Spruce Falls');
    expect(beforeLink('The problem is on our side')).toBe(true);
    expect(statusLink()).not.toBeNull();
  });

  test('unknown: said, with the status page', () => {
    expect(status({ nodeOnline: null })).toContain('Server status unknown · Spruce Falls');
    expect(statusLink()).not.toBeNull();
  });

  test.each([
    ['limited', "You've used all your data"],
    ['expired', 'This key has expired'],
    ['disabled', 'This key is currently disabled'],
  ])('a %s key says why before the link', (state, words) => {
    status({ status: state });
    expect(beforeLink(words)).toBe(true);
  });
});
