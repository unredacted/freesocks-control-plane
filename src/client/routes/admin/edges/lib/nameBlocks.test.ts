import { describe, expect, test } from 'vitest';
import { NAME_BLOCKS } from '../../../../../shared/contracts/edgeCodes';
import { codeExplain, codeFix, codeLabel } from '../../../../lib/edgeCodes';
import {
  NAME_BLOCK_SHORT,
  NAME_BLOCK_TONE,
  nameBlockIn,
  nameBlockLines,
  nameBlocksFrom,
} from './nameBlocks';

describe('name block words', () => {
  test('short, plain words for each kind', () => {
    expect(codeLabel('subdomain_blocked')).toBe('Name blocked');
    expect(codeLabel('domain_blocked')).toBe('Whole domain blocked');
    expect(NAME_BLOCK_SHORT).toEqual({
      subdomain_blocked: 'name only',
      domain_blocked: 'whole domain',
    });
    expect(NAME_BLOCK_TONE.domain_blocked).toBe('danger');
    expect(NAME_BLOCK_TONE.subdomain_blocked).toBe('warning');
  });

  test('every kind has an explanation, and the whole domain says what to do', () => {
    for (const k of NAME_BLOCKS) expect(codeExplain(k)).not.toBe('');
    expect(codeFix('domain_blocked')).toContain('another domain');
  });

  test('no em-dash and no internal code in the words', () => {
    for (const k of NAME_BLOCKS) {
      const all = `${codeLabel(k)} ${codeExplain(k)} ${codeFix(k) ?? ''} ${NAME_BLOCK_SHORT[k]}`;
      expect(all).not.toContain('—');
      expect(all).not.toMatch(/_blocked/);
    }
  });
});

describe('nameBlockLines', () => {
  test('the whole domain first, countries sorted and once each', () => {
    expect(
      nameBlockLines([
        { country: 'RU', block: 'subdomain_blocked' },
        { country: 'IR', block: 'domain_blocked' },
        { country: 'CN', block: 'domain_blocked' },
        { country: 'IR', block: 'domain_blocked' },
      ]),
    ).toEqual([
      { kind: 'domain_blocked', text: 'Whole domain blocked in CN, IR' },
      { kind: 'subdomain_blocked', text: 'Name blocked in RU' },
    ]);
  });
  test('nothing to say', () => {
    expect(nameBlockLines([])).toEqual([]);
    expect(nameBlockLines(undefined)).toEqual([]);
  });
});

describe('nameBlocksFrom / nameBlockIn', () => {
  test('separate country lists become one list', () => {
    const blocks = nameBlocksFrom({ nameBlocked: ['RU'], domainBlocked: ['IR'] });
    expect(nameBlockIn(blocks, 'IR')).toBe('domain_blocked');
    expect(nameBlockIn(blocks, 'RU')).toBe('subdomain_blocked');
    expect(nameBlockIn(blocks, 'CN')).toBeNull();
    expect(nameBlocksFrom({})).toEqual([]);
  });
});
