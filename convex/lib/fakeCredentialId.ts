import { hmacSha256Hex } from './crypto';

/**
 * Credential id sizes authenticators commonly mint, in bytes: synced passkey
 * providers use 16 or 20, platform authenticators 32, security keys 64 and up.
 */
const ID_BYTES = [16, 20, 32, 64] as const;

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function base64url(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * The stand-in credential id the admin username fallback offers for a username
 * that names no active admin. Shaped like a real one (base64url, no padding, a
 * size real authenticators use), and stable per username across probes like a
 * real admin's ids are, so the options answer cannot tell the two apart.
 */
export async function fakeCredentialId(salt: string, username: string): Promise<string> {
  const [a, b, size] = await Promise.all([
    hmacSha256Hex(salt, `wa-fake-cred:${username}`),
    hmacSha256Hex(salt, `wa-fake-cred:2:${username}`),
    hmacSha256Hex(salt, `wa-fake-cred-size:${username}`),
  ]);
  const bytes = hexToBytes(a + b);
  const length = ID_BYTES[parseInt(size.slice(0, 2), 16) % ID_BYTES.length]!;
  return base64url(bytes.subarray(0, length));
}
