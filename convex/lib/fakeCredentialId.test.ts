import { describe, expect, test } from 'vitest';
import { fakeCredentialId } from './fakeCredentialId';

describe('fakeCredentialId', () => {
  test('is base64url at a real credential id size, stable per username', async () => {
    const lengths = new Set<number>();
    for (let i = 0; i < 64; i++) {
      const id = await fakeCredentialId('salt', `user-${i}`);
      expect(id).toMatch(/^[A-Za-z0-9_-]+$/);
      // 16, 20, 32 and 64 bytes, unpadded.
      expect([22, 27, 43, 86]).toContain(id.length);
      expect(await fakeCredentialId('salt', `user-${i}`)).toBe(id);
      lengths.add(id.length);
    }
    // The size varies across usernames, as real authenticators do.
    expect(lengths.size).toBeGreaterThan(1);
  });

  test('differs per username and per salt', async () => {
    const a = await fakeCredentialId('salt', 'ghost');
    expect(await fakeCredentialId('salt', 'phantom')).not.toBe(a);
    expect(await fakeCredentialId('other', 'ghost')).not.toBe(a);
  });
});
