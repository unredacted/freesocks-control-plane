import { describe, expect, test } from 'vitest';
import { cleanAdsUrl, donatedLink } from './link';

const SCHEMES = ['vless', 'trojan', 'ss', 'vmess'];
const link = (q = 'encryption=none&security=reality', name = 'node-one') =>
  `vless://11111111-2222-4333-8444-555555555555@198.51.100.1:443?${q}#${name}`;

describe('donatedLink', () => {
  test('one link, under the donated config’s own name', () => {
    const out = donatedLink([link(), link(undefined, 'second')].join('\n'), SCHEMES, 'Site 1A2B')!;
    expect(out).toBe(link().replace('#node-one', '#Site%201A2B'));
    expect(out).not.toContain('node-one');
  });

  test('reads a base64 body, and names a link that had no name', () => {
    const bare = link().replace(/#.*/, '');
    expect(donatedLink(btoa(bare), SCHEMES, 'N')).toBe(`${bare}#N`);
  });

  test('skips what the platform or an unknown app cannot use', () => {
    const encrypted = link('encryption=mlkem768x25519plus.native.0rtt.abc&security=tls');
    const plain = link('encryption=none&security=tls', 'plain');
    expect(donatedLink([encrypted, plain].join('\n'), SCHEMES, 'N')).toContain('encryption=none');
    expect(donatedLink(encrypted, SCHEMES, 'N')).toBeNull();
    expect(donatedLink(link(), ['trojan'], 'N')).toBeNull();
    expect(donatedLink('not a list', SCHEMES, 'N')).toBeNull();
    expect(donatedLink('', SCHEMES, 'N')).toBeNull();
  });
});

describe('cleanAdsUrl', () => {
  test('takes a channel or a site, without its scheme', () => {
    expect(cleanAdsUrl(' https://t.me/name ')).toBe('t.me/name');
    expect(cleanAdsUrl('site.example')).toBe('site.example');
  });

  test('never a share link, a handle or free text', () => {
    for (const bad of [
      link(),
      '@name',
      'a b.example',
      '',
      'user@site.example',
      `t.me/${'x'.repeat(200)}`,
    ])
      expect(cleanAdsUrl(bad), bad).toBeNull();
  });
});
