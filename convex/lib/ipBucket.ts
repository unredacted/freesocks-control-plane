/**
 * The rate-limit bucket a client address falls into (pure; unit-tested).
 *
 * IPv4: the address itself. IPv6: the prefix it sits in, because one
 * customer is handed a whole /64 (a VPS, most home lines) or more (a free
 * tunnel-broker /48), and keying on the full address would give every request
 * from that block a fresh bucket. An IPv4-mapped IPv6 address counts as its
 * IPv4. Anything that is not an IP literal (the `unknown-ip` placeholder) is
 * kept as written.
 *
 * Every per-IP limit hashes this through `ipBucketHash`, so no site can drift
 * back to the full address.
 */
import { hmacSha256Hex } from './crypto';
import { canonicalIp } from './edges/ip';
import { v6Hextets } from './ownExits';

/** The IPv6 prefix lengths a limit may group by. */
export type V6Bucket = 48 | 56 | 64;

/** /64 for most limits: one subscriber's LAN or one VPS. */
export const V6_BUCKET_DEFAULT: V6Bucket = 64;
/**
 * /56 for free-account creation, the scarcest budget: a home line is usually
 * handed a /56 or a /48, and a single /64 is not where an attacker stops.
 */
export const V6_BUCKET_ACCOUNT_CREATE: V6Bucket = 56;

export function ipBucket(ip: string, v6Bits: V6Bucket = V6_BUCKET_DEFAULT): string {
  const canonical = canonicalIp(ip);
  if (canonical === null) return ip.trim();
  if (!canonical.includes(':')) return canonical;
  const h = v6Hextets(canonical);
  if (!h) return canonical;
  const full = Math.floor(v6Bits / 16);
  const rem = v6Bits % 16;
  const kept = h.slice(0, full);
  if (rem) kept.push(h[full]! & (0xffff << (16 - rem)) & 0xffff);
  return `${kept.map((g) => g.toString(16)).join(':')}::/${v6Bits}`;
}

/**
 * HMAC(IP_HASH_SALT, bucket): the subject a per-IP limit counts under. Throws
 * when the salt is unset (fail closed, like every IP-hash site).
 */
export async function ipBucketHash(
  ip: string,
  v6Bits: V6Bucket = V6_BUCKET_DEFAULT,
): Promise<string> {
  const salt = process.env.IP_HASH_SALT;
  if (!salt) throw new Error('IP_HASH_SALT must be set (bunx convex env set ...)');
  return hmacSha256Hex(salt, ipBucket(ip, v6Bits));
}
