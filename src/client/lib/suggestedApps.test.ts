import { describe, expect, test } from 'vitest';
import { DEFAULT_CLIENTS, publicClients } from '../../../convex/lib/clientCatalog';
import type { PublicConfig } from '../../shared/contracts/auth';
import { suggestedApps } from './suggestedApps';

const config = (modeId: string, backend = 'remnawave') =>
  ({
    clients: publicClients(DEFAULT_CLIENTS),
    backends: { defaultBackend: backend },
    connectionModes: [{ id: modeId, isDefault: true }],
  }) as unknown as PublicConfig;

describe('the apps the home page names', () => {
  test("the shipped catalog's first two for the device", () => {
    expect(suggestedApps(config('freedom-ws'), 'android')).toEqual(['Hiddify', 'Karing']);
    expect(suggestedApps(config('freedom-ws'), 'ios')).toEqual(['Hiddify', 'Karing']);
  });

  test('only apps for the default backend that work on the default mode', () => {
    expect(suggestedApps(config('freedom-ws', 'outline'), 'windows')).toEqual(['Outline']);
    expect(suggestedApps(config('freedom-xhttp'), 'android')).not.toContain('Karing');
  });

  test('nothing to name before the config is here', () => {
    expect(suggestedApps(undefined, 'ios')).toEqual([]);
  });
});
