import { describe, expect, it } from 'vitest';
import {
  ACCOUNT_TAB_LABELS,
  ACCOUNT_TABS,
  accountPart,
  accountSearch,
  accountTab,
  sortAccounts,
} from './accountList';

describe('sortAccounts', () => {
  it('puts enabled accounts first, then sorts by name', () => {
    const sorted = sortAccounts([
      { id: '1', enabled: false, name: 'Alpha' },
      { id: '2', enabled: true, name: 'Zulu' },
      { id: '3', enabled: true, name: 'Bravo' },
    ]);
    expect(sorted.map((a) => a.id)).toEqual(['3', '2', '1']);
  });
  it('does not change the list it was given', () => {
    const list = [
      { enabled: true, name: 'b' },
      { enabled: true, name: 'a' },
    ];
    sortAccounts(list);
    expect(list[0]!.name).toBe('b');
  });
});

describe('account tabs', () => {
  it('has three tabs', () => {
    expect(ACCOUNT_TABS).toEqual(['overview', 'locations', 'settings']);
    expect(ACCOUNT_TAB_LABELS.settings).toBe('Settings');
  });
  it('reads a tab value, and falls back to the overview', () => {
    expect(accountTab('locations')).toBe('locations');
    expect(accountTab('settings')).toBe('settings');
    expect(accountTab('templates')).toBe('overview');
    expect(accountTab('')).toBe('overview');
    expect(accountTab(null)).toBe('overview');
  });
  it('reads a Settings part', () => {
    expect(accountPart('templates')).toBe('templates');
    expect(accountPart('inventory')).toBe('inventory');
    for (const section of ['cost', 'pool', 'limits']) expect(accountPart(section)).toBe(section);
    expect(accountPart('nope')).toBeNull();
  });
});

describe('accountSearch: the old six tabs land on the new three', () => {
  it.each([
    ['?tab=countries', '?tab=locations'],
    ['?tab=credentials', '?tab=settings'],
    ['?tab=inventory', '?tab=settings&part=inventory'],
    ['?tab=templates&template=t1', '?tab=settings&template=t1&part=templates'],
    ['?tab=templates&part=x', '?tab=settings&part=templates'],
  ])('%s -> %s', (from, to) => {
    expect(accountSearch(from)).toBe(to);
  });
  it.each(['', '?tab=overview', '?tab=locations', '?tab=settings&part=templates', '?x=1'])(
    '%s stays',
    (s) => {
      expect(accountSearch(s)).toBeNull();
    },
  );
});
