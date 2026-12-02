import { describe, expect, test } from 'vitest';
import { MAX_DESIRED_PUBLISHED } from '../edgeConfig';
import {
  followingPoolSize,
  followsLocations,
  locationsWanted,
  wantedPublished,
} from './poolCapacity';
import { requirementOf, type SetPick } from './providerSet';

const pick = (id: string, provider: string, extra: Partial<SetPick> = {}): SetPick => ({
  locationId: id,
  provider,
  locationKey: `${provider}:${id}`,
  ...extra,
});
const one = (carriers: string[]) => [{ listenerKey: 'reality', carriers }];

describe('locationsWanted', () => {
  test('one address per location, whatever the providers', () => {
    // Two regions of one provider (the prod case), then four locations.
    const two = [pick('chi', 'gcore'), pick('ist', 'gcore')];
    expect(locationsWanted(requirementOf(one(['chi', 'ist']), two), 1)).toBe(2);
    const four = [...two, pick('fra', 'acme'), pick('ams', 'globex')];
    expect(locationsWanted(requirementOf(one(['chi', 'ist', 'fra', 'ams']), four), 1)).toBe(4);
  });

  test("a location's count asks for that many there", () => {
    const picks = [pick('chi', 'gcore', { want: 3 }), pick('ist', 'gcore')];
    expect(locationsWanted(requirementOf(one(['chi', 'ist']), picks), 1)).toBe(4);
  });

  test('a cooling location asks for nothing until it can be used again', () => {
    const picks = [pick('chi', 'gcore'), pick('ist', 'gcore')];
    expect(locationsWanted(requirementOf(one(['chi', 'ist']), picks, new Set(['ist'])), 1)).toBe(1);
  });

  test('never fewer than the transports, never more than the cap', () => {
    const picks = [pick('chi', 'gcore')];
    expect(locationsWanted(requirementOf(one([]), picks), 3)).toBe(3);
    const big = [pick('chi', 'gcore', { want: 8 }), pick('ist', 'acme', { want: 8 })];
    const two = [
      { listenerKey: 'a', carriers: ['chi', 'ist'] },
      { listenerKey: 'b', carriers: ['chi', 'ist'] },
      { listenerKey: 'c', carriers: ['chi', 'ist'] },
      { listenerKey: 'd', carriers: ['chi', 'ist'] },
      { listenerKey: 'e', carriers: ['chi', 'ist'] },
    ];
    expect(locationsWanted(requirementOf(two, big), 5)).toBe(Math.min(MAX_DESIRED_PUBLISHED, 80));
  });
});

describe('followsLocations / wantedPublished', () => {
  const base = { desiredPublished: 4, followWanted: 2 };
  test('a node with locations and lanes off follows them', () => {
    const node = { ...base, providerSet: [{}] };
    expect(followsLocations(node)).toBe(true);
    expect(wantedPublished(node)).toBe(2);
  });

  test('no locations, or lanes on: the node keeps its own total', () => {
    expect(followsLocations({ ...base, providerSet: undefined })).toBe(false);
    expect(wantedPublished({ ...base, providerSet: [] })).toBe(4);
    const lanes = { ...base, providerSet: [{}], lanes: { open: 1, trusted: 1 }, lanesSince: 1 };
    expect(followsLocations(lanes)).toBe(false);
    expect(wantedPublished(lanes)).toBe(4);
  });

  test('before the reconcile has written its count, the total stands', () => {
    expect(wantedPublished({ desiredPublished: 4, providerSet: [{}] })).toBe(4);
  });
});

describe('followingPoolSize', () => {
  test('down to what the locations want, never below an index in use', () => {
    expect(followingPoolSize(2, ['a', 'b'])).toBe(2);
    expect(followingPoolSize(2, ['a', null, null, 'd'])).toBe(4);
    expect(followingPoolSize(3, ['a'])).toBe(3);
  });

  test('keeps a free slot for each location still waiting for its address', () => {
    // Count met by two addresses in one place, one location empty.
    expect(followingPoolSize(2, ['a', 'b'], 1)).toBe(3);
    // A gap below the highest index already holds it.
    expect(followingPoolSize(2, ['a', null, 'c'], 1)).toBe(3);
  });
});
