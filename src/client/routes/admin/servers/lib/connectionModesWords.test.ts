import { describe, expect, test } from 'vitest';
import { modeLine, modesVerdict, servedPill, type ModeFacts } from './connectionModesWords';

const mode = (m: Partial<ModeFacts>): ModeFacts => ({
  id: 'privacy-reality',
  enabled: true,
  isDefault: false,
  servedNodes: 0,
  servedUnknown: false,
  placed: true,
  ...m,
});

describe('servedPill', () => {
  test('one pill per mode, from what a read saw', () => {
    expect(servedPill(mode({ servedNodes: 3 }))).toEqual({
      kind: 'ok',
      label: 'Served by 3 nodes',
    });
    expect(servedPill(mode({ servedNodes: 1 }))).toEqual({ kind: 'ok', label: 'Served by 1 node' });
    expect(servedPill(mode({ servedUnknown: true }))).toEqual({
      kind: 'info',
      label: 'Not read yet',
    });
    expect(servedPill(mode({}))).toEqual({ kind: 'warn', label: 'No node yet' });
    expect(servedPill(mode({ enabled: false, servedNodes: 2 }))).toEqual({
      kind: 'muted',
      label: 'Off',
    });
    expect(servedPill(mode({ placed: false })).label).toBe('Served by its backend');
  });
});

describe('modeLine', () => {
  test('its own description (first sentence), else the built-in line', () => {
    expect(modeLine({ id: 'x', description: 'Fast. And more words here.' })).toBe('Fast.');
    expect(modeLine({ id: 'freedom-ws', description: null })).toBe(
      'Through a CDN address, for censored networks.',
    );
    expect(modeLine({ id: 'custom', description: null })).toBe('');
  });
});

describe('modesVerdict', () => {
  const name = (id: string) => id.toUpperCase();
  test('what a new member gets', () => {
    expect(modesVerdict([mode({ isDefault: true, configuredDefault: true })], name)).toEqual({
      line: 'New members get PRIVACY-REALITY.',
      warn: false,
    });
    expect(
      modesVerdict(
        [mode({ id: 'a', configuredDefault: true }), mode({ id: 'b', isDefault: true })],
        name,
      ),
    ).toEqual({ line: 'New members get B until a node serves A, the default.', warn: true });
    expect(modesVerdict([mode({})], name).warn).toBe(true);
  });
});
