import { afterEach, describe, expect, it, vi } from 'vitest';
import { ipBucket, ipBucketHash } from './ipBucket';

describe('ipBucket', () => {
  it('keeps an IPv4 address whole', () => {
    expect(ipBucket('192.0.2.7')).toBe('192.0.2.7');
    expect(ipBucket(' 192.0.2.7 ')).toBe('192.0.2.7');
  });

  it('counts an IPv4-mapped IPv6 address as its IPv4', () => {
    expect(ipBucket('::ffff:192.0.2.7')).toBe('192.0.2.7');
    expect(ipBucket('::ffff:c000:207')).toBe('192.0.2.7');
  });

  it('groups IPv6 by /64 by default, whatever the spelling', () => {
    const a = ipBucket('2001:db8:1:2:aaaa::1');
    expect(a).toBe('2001:db8:1:2::/64');
    expect(ipBucket('2001:0DB8:0001:0002:ffff:ffff:ffff:ffff')).toBe(a);
    expect(ipBucket('[2001:db8:1:2::9]')).toBe(a);
    expect(ipBucket('2001:db8:1:3::1')).not.toBe(a);
  });

  it('groups by /56 and /48 when asked', () => {
    expect(ipBucket('2001:db8:1:2ff::1', 56)).toBe('2001:db8:1:200::/56');
    expect(ipBucket('2001:db8:1:200::1', 56)).toBe('2001:db8:1:200::/56');
    expect(ipBucket('2001:db8:1:300::1', 56)).toBe('2001:db8:1:300::/56');
    expect(ipBucket('2001:db8:1:ffff::1', 48)).toBe('2001:db8:1::/48');
  });

  it('keeps a non-literal as written', () => {
    expect(ipBucket('unknown-ip')).toBe('unknown-ip');
  });
});

describe('ipBucketHash', () => {
  afterEach(() => vi.unstubAllEnvs());

  it('gives every address of one /64 the same subject', async () => {
    vi.stubEnv('IP_HASH_SALT', 'salt');
    const a = await ipBucketHash('2001:db8::1');
    expect(await ipBucketHash('2001:db8::ffff:1234')).toBe(a);
    expect(await ipBucketHash('2001:db8:0:1::1')).not.toBe(a);
  });

  it('fails closed without a salt', async () => {
    vi.stubEnv('IP_HASH_SALT', '');
    await expect(ipBucketHash('192.0.2.1')).rejects.toThrow(/IP_HASH_SALT/);
  });
});
