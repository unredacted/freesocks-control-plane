import { describe, expect, test } from 'vitest';
import { confirmWordMatches } from './confirmWord';

describe('confirmWordMatches', () => {
  test('case and surrounding spaces do not matter, the word does', () => {
    expect(confirmWordMatches('  Delete ', 'delete')).toBe(true);
    expect(confirmWordMatches('УДАЛИТЬ', 'удалить')).toBe(true);
    expect(confirmWordMatches('حذف', 'حذف')).toBe(true);
    expect(confirmWordMatches('删除', '删除')).toBe(true);
    expect(confirmWordMatches('delet', 'delete')).toBe(false);
    expect(confirmWordMatches('', 'delete')).toBe(false);
  });

  test('an untranslated (empty) word never matches', () => {
    expect(confirmWordMatches('', '')).toBe(false);
    expect(confirmWordMatches('  ', ' ')).toBe(false);
  });
});
