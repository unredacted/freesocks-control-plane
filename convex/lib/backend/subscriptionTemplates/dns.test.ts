import { describe, expect, test } from 'vitest';
import {
  RETIRED_DIRECT_KEY,
  TEMPLATE_DNS_DEFAULTS,
  TEMPLATE_DNS_KEYS,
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
  test('takes a public IPv4 tunnel resolver, trimmed', () => {
    expect(parseTemplateDns({ tunnel: ' 9.9.9.9 ' })).toEqual({
      ok: true,
      value: { tunnel: '9.9.9.9' },
    });
  });

  test('refuses anything else, quoting no more than was typed', () => {
    for (const tunnel of ['dns.example', '10.0.0.1', '', undefined, 5])
      expect(parseTemplateDns({ tunnel }).ok, String(tunnel)).toBe(false);
    const long = 'x'.repeat(200);
    const r = parseTemplateDns({ tunnel: long });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.message.length).toBeLessThan(100);
  });
});

describe('what is stored, read fail-safe', () => {
  test('a usable value is used; anything else is the default', () => {
    expect(templateDnsFrom({ tunnel: '9.9.9.9' })).toEqual({ tunnel: '9.9.9.9' });
    expect(templateDnsFrom({ tunnel: '10.0.0.1' })).toEqual(TEMPLATE_DNS_DEFAULTS);
    expect(templateDnsFrom({})).toEqual(TEMPLATE_DNS_DEFAULTS);
  });

  test('the only setting is the tunnel resolver', () => {
    expect(TEMPLATE_DNS_DEFAULTS).toEqual({ tunnel: '1.1.1.1' });
    // The on-device list is retired: no key of the setting reads it.
    expect(Object.values(TEMPLATE_DNS_KEYS)).not.toContain(RETIRED_DIRECT_KEY);
  });
});

test('two settings are the same when their tunnel resolvers are', () => {
  expect(sameTemplateDns({ tunnel: '1.1.1.1' }, { tunnel: '1.1.1.1' })).toBe(true);
  expect(sameTemplateDns({ tunnel: '1.1.1.1' }, { tunnel: '9.9.9.9' })).toBe(false);
});
