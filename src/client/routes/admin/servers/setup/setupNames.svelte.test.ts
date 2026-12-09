import { describe, expect, test } from 'vitest';
import { adminModeFullName } from '@client/lib/connectionModeCopy';
import { MEMBER_CARDS, MORE_MODES } from './setupModel';
import { setupModeName } from './setupNames';

const families = [
  { id: 'freedom', label: null },
  { id: 'privacy', label: null },
];
const mode = (id: string, family: string, label: string | null = null) =>
  ({ id, family, label }) as never;

describe('set-up mode names', () => {
  test('each card is named as Connection modes names it', () => {
    const catalog = {
      families,
      modes: [...MEMBER_CARDS.map((c) => c.mode), ...MORE_MODES.map((c) => c.mode)].map((id) =>
        mode(id, id.split('-')[0]!),
      ),
    } as never;
    for (const id of [...MEMBER_CARDS, ...MORE_MODES].map((c) => c.mode)) {
      expect(setupModeName(id, catalog)).toBe(
        adminModeFullName(mode(id, id.split('-')[0]!), families),
      );
    }
    expect(setupModeName('privacy-reality', catalog)).toBe('Privacy Mode · REALITY');
    expect(setupModeName('freedom-ws', catalog)).toBe('Freedom Mode · WebSocket');
  });

  test('a renamed mode or group shows its new name', () => {
    const catalog = {
      families: [{ id: 'privacy', label: 'Private' }],
      modes: [mode('privacy-reality', 'privacy'), mode('freedom-ws', 'freedom', 'Fronted')],
    } as never;
    expect(setupModeName('privacy-reality', catalog)).toBe('Private · REALITY');
    expect(setupModeName('freedom-ws', catalog)).toBe('Freedom Mode · Fronted');
  });

  test('before the catalogue loads: the built-in name', () => {
    expect(setupModeName('freedom-reality', undefined)).toBe('Freedom Mode · REALITY');
  });
});
