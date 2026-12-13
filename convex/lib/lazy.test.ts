import { describe, expect, test } from 'vitest';
import { lazy, lazyRecord } from './lazy';

describe('lazy', () => {
  test('builds on the first call only and returns the same value after', () => {
    let builds = 0;
    const get = lazy(() => {
      builds++;
      return { n: builds };
    });
    expect(builds).toBe(0);
    const first = get();
    expect(get()).toBe(first);
    expect(builds).toBe(1);
  });

  test('keeps a falsy value without building it again', () => {
    let builds = 0;
    const get = lazy(() => {
      builds++;
      return undefined;
    });
    get();
    get();
    expect(builds).toBe(1);
  });
});

describe('lazyRecord', () => {
  test('lists its keys without building anything, then builds each key once on read', () => {
    const built: string[] = [];
    const rec = lazyRecord({
      a: () => (built.push('a'), 1),
      b: () => (built.push('b'), 'two'),
    });
    expect(Object.keys(rec)).toEqual(['a', 'b']);
    expect('a' in rec).toBe(true);
    expect(built).toEqual([]);
    expect(rec.a).toBe(1);
    expect(rec.a).toBe(1);
    expect(built).toEqual(['a']);
    expect(Object.entries(rec)).toEqual([
      ['a', 1],
      ['b', 'two'],
    ]);
    expect(built).toEqual(['a', 'b']);
  });

  test('is frozen', () => {
    const rec = lazyRecord({ a: () => 1 });
    expect(Object.isFrozen(rec)).toBe(true);
  });
});
