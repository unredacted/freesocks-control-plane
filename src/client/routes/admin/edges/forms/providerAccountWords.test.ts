import { describe, expect, test } from 'vitest';
import {
  ACCOUNT_WORDS,
  accountSteps,
  setupLayers,
  providerCardHint,
  regionCountry,
} from './providerAccountWords';

test('setup suggests layers from chosen modes without treating a direct mode as an edge', () => {
  expect(setupLayers('privacy-reality')).toEqual([]);
  expect(setupLayers('freedom-ws')).toEqual(['l7']);
  expect(setupLayers('freedom-reality,freedom-ws')).toEqual(['l4', 'l7']);
});

describe('the rail', () => {
  test('Provider, Connect, First location; Connect says connected only once it is', () => {
    const before = accountSteps({
      providerLabel: 'UpCloud',
      name: 'Main',
      connected: false,
      placeWord: 'location',
    });
    expect(before.map((s) => [s.id, s.title])).toEqual([
      ['provider', 'Provider'],
      ['connect', 'Connect'],
      ['location', 'First location'],
    ]);
    expect(before[0]!.summary).toBe('UpCloud');
    expect(before[1]!.summary).toBeUndefined();
    expect(before[2]!.note).toBe('optional');

    const after = accountSteps({
      providerLabel: 'Fastly',
      name: ' Main ',
      connected: true,
      placeWord: 'zone',
    });
    expect(after[1]!.summary).toBe('Main · connected');
    expect(after[2]!.title).toBe('First zone');
  });
});

describe('the words', () => {
  test('a provider card says what an account there does', () => {
    expect(providerCardHint({ role: 'edge', layer: 'l4' }, false)).toBe(
      'Forwards connections to the node by address.',
    );
    expect(providerCardHint({ role: 'edge', layer: 'l7' }, false)).toBe(
      'Fronts WebSocket and HTTP transports by name.',
    );
    expect(providerCardHint({ role: 'dns', layer: 'l7' }, false)).toMatch(/names/);
    expect(providerCardHint({ role: 'edge', layer: 'l4' }, true)).toBe(
      ACCOUNT_WORDS.provider.cantCarry,
    );
  });

  test('the first location step is optional, by place word', () => {
    expect(ACCOUNT_WORDS.location.heading('zone')).toBe('A first zone');
    expect(ACCOUNT_WORDS.location.lead('location')).toMatch(/^Optional\./);
    expect(ACCOUNT_WORDS.location.regionNear('Finland')).toBe(
      'The node is in Finland. A region close to it keeps the extra hop short.',
    );
    expect(ACCOUNT_WORDS.location.regionNear(null)).toMatch(/^A region close/);
  });
});

describe('a region names its country only where the provider ids say it', () => {
  test.each([
    ['upcloud', 'de-fra1', 'DE'],
    ['upcloud', 'fi-hel1', 'FI'],
    ['upcloud', 'uk-lon1', 'GB'],
    ['scaleway', 'fr-par-1', 'FR'],
    ['scaleway', 'nl-ams', 'NL'],
  ])('%s %s -> %s', (provider, id, cc) => {
    expect(regionCountry(provider, id)).toBe(cc);
  });

  test.each([
    // Not a country: no flag rather than a wrong one.
    ['upcloud', 'zz-dev1'],
    ['upcloud', 'garbage'],
    // Providers whose ids are not country-led.
    ['gcore', '22'],
    ['ovh', 'GRA'],
    ['cloudflare', 'de-fra1'],
  ])('%s %s -> none', (provider, id) => {
    expect(regionCountry(provider, id)).toBeNull();
  });
});
