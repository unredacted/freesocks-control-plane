import { expect, test } from 'vitest';
import { EVERYDAY_IDS } from './everyday';
import { settingEntries } from './fields';
import { SETTINGS_GROUPS } from './groups';
import { topicsFor } from './topics';

test('every advanced setting has one reachable editor and an exclusive save scope', () => {
  const entries = settingEntries(['singbox', 'mihomo']).filter((e) => !EVERYDAY_IDS.has(e.id));
  const topics = SETTINGS_GROUPS.flatMap((g) => topicsFor(g.id, entries));
  const ids = topics.flatMap((t) => t.ids);
  expect(topics.every((t) => t.ids.length && t.label !== 'Other settings')).toBe(true);
  expect(ids.sort()).toEqual(entries.map((e) => e.id).sort());
  const paths = entries.flatMap((e) => e.paths);
  expect(new Set(paths).size).toBe(paths.length);
});
