import { describe, expect, test } from 'vitest';
import {
  TEMPLATE_DNS_DEFAULTS,
  nameserverLines,
  parseTemplateDns,
  resolverAddress,
  sameTemplateDns,
  templateDnsFrom,
} from './dns';

describe('a resolver address', () => {
  test('is a public IPv4 literal, trimmed', () => {
    expect(resolverAddress(' 9.9.9.9 ')).toBe('9.9.9.9');
    expect(resolverAddress('1.1.1.1')).toBe('1.1.1.1');
  });

  test('is never a name, a private or reserved address, an IPv6 literal, a port or a URL', () => {
    for (const bad of [
      'dns.example',
      '10.0.0.1',
      '192.168.1.1',
      '127.0.0.1',
      '169.254.1.1',
      '100.64.0.1',
      '0.0.0.0',
      '224.0.0.1',
      '2606:4700:4700::1111',
      '1.1.1.1:53',
      'https://1.1.1.1/dns-query',
      '1.1.1',
      '01.1.1.1',
      '',
      ' ',
      null,
      undefined,
      1,
      ['1.1.1.1'],
    ])
      expect(resolverAddress(bad), String(bad)).toBeNull();
  });
});

describe('a write', () => {
  test('is taken whole: both fields, in the order given', () => {
    expect(parseTemplateDns({ direct: ['9.9.9.9', ' 1.1.1.1 '], tunnel: '8.8.8.8' })).toEqual({
      ok: true,
      value: { direct: ['9.9.9.9', '1.1.1.1'], tunnel: '8.8.8.8' },
    });
  });

  test('is refused for an empty or over-long list, a repeat, or one unusable entry', () => {
    const tunnel = '1.1.1.1';
    expect(parseTemplateDns({ direct: [], tunnel })).toMatchObject({ ok: false, field: 'direct' });
    expect(
      parseTemplateDns({ direct: ['1.1.1.1', '8.8.8.8', '9.9.9.9', '1.0.0.1', '8.8.4.4'], tunnel }),
    ).toMatchObject({ ok: false, field: 'direct' });
    expect(parseTemplateDns({ direct: ['1.1.1.1', '1.1.1.1'], tunnel })).toMatchObject({
      ok: false,
      field: 'direct',
    });
    expect(parseTemplateDns({ direct: ['1.1.1.1', '10.0.0.1'], tunnel })).toEqual({
      ok: false,
      field: 'direct',
      message: '"10.0.0.1" is not a public IPv4 address',
    });
    expect(parseTemplateDns({ direct: 'x', tunnel })).toMatchObject({ ok: false, field: 'direct' });
  });

  test('is refused for an unusable tunnel resolver, and quotes back only a short piece of it', () => {
    const r = parseTemplateDns({ direct: ['1.1.1.1'], tunnel: `dns.example/${'x'.repeat(200)}` });
    expect(r).toMatchObject({ ok: false, field: 'tunnel' });
    if (!r.ok) expect(r.message.length).toBeLessThan(90);
    expect(parseTemplateDns({ direct: ['1.1.1.1'] })).toMatchObject({ ok: false, field: 'tunnel' });
  });

  test('accepts the defaults', () => {
    expect(parseTemplateDns(TEMPLATE_DNS_DEFAULTS)).toEqual({
      ok: true,
      value: TEMPLATE_DNS_DEFAULTS,
    });
  });
});

describe('what is stored, read fail-safe', () => {
  test('nothing stored is the defaults', () => {
    expect(templateDnsFrom({})).toEqual(TEMPLATE_DNS_DEFAULTS);
  });

  test('a field that does not parse is the default for that field alone', () => {
    expect(templateDnsFrom({ direct: ['9.9.9.9'], tunnel: 'nope' })).toEqual({
      direct: ['9.9.9.9'],
      tunnel: TEMPLATE_DNS_DEFAULTS.tunnel,
    });
    expect(templateDnsFrom({ direct: ['9.9.9.9', '10.0.0.1'], tunnel: '8.8.8.8' })).toEqual({
      direct: TEMPLATE_DNS_DEFAULTS.direct,
      tunnel: '8.8.8.8',
    });
    expect(templateDnsFrom({ direct: [], tunnel: 5 })).toEqual(TEMPLATE_DNS_DEFAULTS);
  });

  test('never hands out the defaults array itself', () => {
    const a = templateDnsFrom({});
    a.direct.push('9.9.9.9');
    expect(TEMPLATE_DNS_DEFAULTS.direct).toEqual(['1.1.1.1', '8.8.8.8']);
  });
});

test('sameTemplateDns compares both fields, order included', () => {
  const a = { direct: ['1.1.1.1', '8.8.8.8'], tunnel: '1.1.1.1' };
  expect(sameTemplateDns(a, { ...a, direct: [...a.direct] })).toBe(true);
  expect(sameTemplateDns(a, { ...a, direct: ['8.8.8.8', '1.1.1.1'] })).toBe(false);
  expect(sameTemplateDns(a, { ...a, tunnel: '9.9.9.9' })).toBe(false);
});

test('nameserverLines is one YAML list entry per resolver, at the templates’ indent', () => {
  expect(nameserverLines({ direct: ['9.9.9.9', '1.1.1.1'], tunnel: '1.1.1.1' })).toBe(
    '    - 9.9.9.9\n    - 1.1.1.1',
  );
});
