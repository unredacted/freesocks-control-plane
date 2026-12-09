import { describe, expect, test } from 'vitest';
import {
  NEW_BACKEND,
  advancedChanged,
  backendPayload,
  newBackendProblem,
  slugOf,
  testBody,
  type BackendFormValues,
} from './backendForm';

const form = (over: Partial<BackendFormValues> = {}): BackendFormValues => ({
  ...NEW_BACKEND,
  name: 'EU North 1',
  slug: 'eu-north-1',
  baseUrl: 'https://panel.example.org',
  apiToken: 'tok',
  ...over,
});

describe('slugOf', () => {
  test('lowercase, digits and single hyphens', () => {
    expect(slugOf('EU North 1')).toBe('eu-north-1');
    expect(slugOf('  Zürich -- main!! ')).toBe('zurich-main');
    expect(slugOf('')).toBe('');
    expect(slugOf('a'.repeat(60)).length).toBe(48);
  });
});

describe('advancedChanged', () => {
  test('nothing changed on a new form; the slug the name gives does not count', () => {
    expect(advancedChanged(form())).toBe(0);
  });
  test('each changed advanced field counts once', () => {
    expect(advancedChanged(form({ slug: 'custom', priority: 2, maxKeys: '500' }))).toBe(3);
    expect(advancedChanged(form({ allowedTierIds: ['t'], isActive: false }))).toBe(2);
    expect(advancedChanged(form({ locationLat: ' ', locationLabel: 'Kansas City' }))).toBe(1);
  });
  test('Prometheus counts for Outline only', () => {
    expect(advancedChanged(form({ prometheusUrl: 'https://p' }))).toBe(0);
    expect(advancedChanged(form({ backend: 'outline', prometheusUrl: 'https://p' }))).toBe(1);
  });
});

describe('testBody', () => {
  test('a new Remnawave panel needs both fields', () => {
    expect(testBody(form({ apiToken: '' }))).toEqual({
      error: 'Enter the address and an API token to test.',
    });
    expect(testBody(form({ baseUrl: ' https://p.example ' }))).toEqual({
      backend: 'remnawave',
      baseUrl: 'https://p.example',
      apiToken: 'tok',
    });
  });
  test('an edit sends only what was typed', () => {
    expect(testBody(form({ baseUrl: '', apiToken: '' }), 'id-1')).toEqual({
      backend: 'remnawave',
      id: 'id-1',
    });
  });
  test('Outline', () => {
    expect(testBody(form({ backend: 'outline' }))).toEqual({ error: 'Enter the API URL to test.' });
    expect(testBody(form({ backend: 'outline', apiUrl: 'https://h:1/s' }))).toEqual({
      backend: 'outline',
      apiUrl: 'https://h:1/s',
      websocketEnabled: false,
      websocketDomain: null,
    });
  });
});

describe('backendPayload', () => {
  test('blank place, map and cap are cleared; secrets sent when typed', () => {
    expect(backendPayload(form())).toEqual({
      name: 'EU North 1',
      slug: 'eu-north-1',
      isActive: true,
      priority: 0,
      location: null,
      locationLabel: null,
      locationLat: null,
      locationLng: null,
      maxKeys: null,
      allowedTierIds: [],
      baseUrl: 'https://panel.example.org',
      apiToken: 'tok',
    });
  });
  test('map coordinates travel as a pair of numbers', () => {
    expect(() => backendPayload(form({ locationLat: '39.1' }))).toThrow(/both map coordinates/);
    expect(() => backendPayload(form({ locationLat: 'x', locationLng: '1' }))).toThrow(/decimal/);
    expect(backendPayload(form({ locationLat: '39.1', locationLng: '-94.6' }))).toMatchObject({
      locationLat: 39.1,
      locationLng: -94.6,
    });
  });
  test('a cap below one is no cap', () => {
    expect(backendPayload(form({ maxKeys: '0' })).maxKeys).toBeNull();
    expect(backendPayload(form({ maxKeys: '250' })).maxKeys).toBe(250);
  });
});

describe('newBackendProblem', () => {
  test('a name, then the connection', () => {
    expect(newBackendProblem(form({ name: ' ' }))).toBe('Give it a name.');
    expect(newBackendProblem(form({ apiToken: '' }))).toBe('Enter the address and an API token.');
    expect(newBackendProblem(form({ backend: 'outline' }))).toBe('Enter the API URL.');
    expect(newBackendProblem(form({ name: '!!!', slug: '' }))).toBe(
      'Give it a slug under Advanced.',
    );
    expect(newBackendProblem(form())).toBeNull();
  });
});
