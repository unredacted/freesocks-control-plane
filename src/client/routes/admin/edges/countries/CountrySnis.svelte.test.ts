import { flushSync, mount, unmount } from 'svelte';
import { afterEach, describe, expect, test } from 'vitest';
import type {
  CountryViewName,
  CountryViewOrigin,
  CountryViewResponse,
  CountryViewSni,
} from '@shared/contracts/edges';
import CountrySnis from './CountrySnis.svelte';

/**
 * A country's SNIs tab is read only: one word per SNI (the SNIs page's rule,
 * ../lib/sniStatus.ts), and every row links to the SNI on the SNIs page,
 * where its marks and its place in the order are changed.
 */

let app: ReturnType<typeof mount> | null = null;
afterEach(() => {
  if (app) unmount(app);
  app = null;
  document.body.innerHTML = '';
});

const name = (n: string, over: Partial<CountryViewName> = {}): CountryViewName => ({
  name: n,
  family: 'fam-a',
  familyLabel: 'List A',
  status: 'active',
  drainUntil: null,
  qualified: true,
  state: 'unknown',
  basis: 'none',
  markAt: null,
  offered: true,
  preferred: false,
  blockedElsewhere: [],
  checks: null,
  reports: null,
  realHost: null,
  lists: null,
  handed: 0,
  ...over,
});

const node = (id: string, names: CountryViewName[]): CountryViewOrigin =>
  ({
    relayId: id,
    slug: id,
    label: id,
    kind: 'panel-node',
    nodeName: null,
    enabled: true,
    direct: null,
    atRisk: false,
    listeners: [
      {
        listenerId: `${id}-l`,
        key: 'a',
        protocol: 'vless',
        streamTransport: 'raw',
        security: 'reality',
        usable: true,
        names,
        addresses: [],
        members: {},
        openMembers: null,
        targetAdds: null,
      },
    ],
  }) as unknown as CountryViewOrigin;

function show(origins: CountryViewOrigin[], snis: CountryViewSni[] = []) {
  const view = {
    country: 'AA',
    generatedAt: Date.parse('2026-12-14T00:00:00Z'),
    curated: snis.length > 0,
    snis,
    origins,
    listed: null,
    namePool: null,
  } as unknown as CountryViewResponse;
  app = mount(CountrySnis, { target: document.body, props: { view } });
  flushSync();
}

const rowOf = (sni: string) =>
  [...document.querySelectorAll('ul[aria-label="SNIs"] > li')].find((li) =>
    li.textContent?.includes(sni),
  )!;
const text = (el: Element) => el.textContent?.replace(/\s+/g, ' ').trim() ?? '';

describe('a country SNIs tab', () => {
  test('every row links to the SNI on the SNIs page, in this country', () => {
    show([
      node('alpha', [
        name('works.example', { state: 'proven', basis: 'mark' }),
        name('quiet.example'),
      ]),
    ]);
    for (const sni of ['works.example', 'quiet.example']) {
      const link = rowOf(sni).querySelector<HTMLAnchorElement>(':scope > a')!;
      expect(link.getAttribute('href')).toBe(`/admin/servers/snis?country=AA&sni=${sni}`);
      expect(link.textContent?.trim()).toBe('Open');
    }
    expect(
      document.querySelector('a[href="/admin/servers/snis?country=AA"]')?.textContent,
    ).toContain('Edit order');
    expect(document.body.textContent).toContain('Read only.');
  });

  test('a suggestion reads as the SNIs page reads it, and asks for a review there', () => {
    show([
      node('alpha', [
        name('suggested.example', { state: 'proven', basis: 'checks' }),
        name('listed.example', {
          state: 'blocked',
          basis: 'checks',
          lists: { allow: false, block: true, suggestion: 'blocked' },
        }),
        name('reported.example', { reports: { weight: 3, suspect: true } }),
      ]),
    ]);
    expect(text(rowOf('suggested.example'))).toContain('May work');
    expect(text(rowOf('listed.example'))).toContain('May be blocked');
    expect(text(rowOf('reported.example'))).toContain('Reported');
    for (const sni of ['suggested.example', 'listed.example', 'reported.example']) {
      const link = rowOf(sni).querySelector<HTMLAnchorElement>(':scope > a')!;
      expect(link.textContent?.trim()).toBe('Review');
      expect(link.getAttribute('aria-label')).toBe(`Review ${sni} on SNIs`);
    }
  });

  test('transports that disagree keep the country-wide word and say so', () => {
    const summary: CountryViewSni = {
      name: 'split.example',
      family: 'fam-a',
      familyLabel: 'List A',
      state: 'blocked',
      basis: 'mark',
      scope: 'shared',
      blockedElsewhere: [],
      handed: 0,
      transports: 2,
      preferred: false,
      preferDoubt: null,
    };
    show(
      [
        node('alpha', [name('split.example', { state: 'blocked', basis: 'mark' })]),
        node('beta', [name('split.example')]),
      ],
      [summary],
    );
    const row = text(rowOf('split.example'));
    expect(row).toContain('Blocked');
    expect(row).not.toContain('Mixed');
    expect(row).toContain('Differs by transport');
    expect(rowOf('split.example').querySelector(':scope > a')?.textContent?.trim()).toBe('Review');
  });
});
