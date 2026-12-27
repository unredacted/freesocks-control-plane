import { describe, expect, test } from 'vitest';
import { modeToTry } from './modeToTry';
import type { PickerMode } from './connectionModeGroups';

const mode = (id: string, over: Partial<PickerMode> = {}): PickerMode => ({
  id,
  family: id.split('-')[0],
  deliveryStyle: 'url',
  label: null,
  description: null,
  isDefault: false,
  isFamilyDefault: false,
  availableBackends: [],
  available: true,
  ...over,
});
const AUTO = mode('freedom-auto', { bundle: ['freedom-ws', 'freedom-reality'] });
const WS = mode('freedom-ws');
const REALITY = mode('freedom-reality');
const PRIVACY = mode('privacy-reality', { deliveryStyle: 'rawConfig' });

describe('modeToTry', () => {
  test("the country's order first, then Automatic, then the catalog's order", () => {
    const modes = [WS, REALITY, AUTO];
    expect(
      modeToTry({ modes, current: 'freedom-ws', ranking: ['freedom-ws', 'freedom-reality'] })?.id,
    ).toBe('freedom-reality');
    expect(modeToTry({ modes, current: 'freedom-ws' })?.id).toBe('freedom-auto');
    expect(modeToTry({ modes: [WS, REALITY], current: 'freedom-ws' })?.id).toBe('freedom-reality');
  });

  test('never one the server says is unavailable, one already tried, or a privacy mode', () => {
    const off = { ...REALITY, available: false };
    expect(modeToTry({ modes: [WS, off, PRIVACY], current: 'freedom-ws' })).toBeNull();
    expect(
      modeToTry({ modes: [WS, REALITY], current: 'freedom-reality', tried: ['freedom-ws'] }),
    ).toBeNull();
    // Even when the country ranks it.
    expect(
      modeToTry({ modes: [WS, PRIVACY], current: 'freedom-ws', ranking: ['privacy-reality'] }),
    ).toBeNull();
  });

  test('on Automatic, not the ways it already tries', () => {
    const xhttp = mode('freedom-xhttp');
    expect(modeToTry({ modes: [AUTO, WS, REALITY], current: 'freedom-auto' })).toBeNull();
    expect(modeToTry({ modes: [AUTO, WS, REALITY, xhttp], current: 'freedom-auto' })?.id).toBe(
      'freedom-xhttp',
    );
  });
});
