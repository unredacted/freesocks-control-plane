import { hmacSha256Hex } from './crypto';

/**
 * The origin detector's dedupe mark for one member (convex/issueReports.ts):
 * HMAC(pepper, member), so the member id never reaches the mark row. Shared by
 * the report route that claims it and the account deletion that removes it.
 * No pepper configured -> null (the report then counts for nothing, fail closed).
 */
export async function relayReportMarkKey(userId: string): Promise<string | null> {
  const pepper = process.env.EDGE_MARK_PEPPER || process.env.IP_HASH_SALT || '';
  return pepper ? hmacSha256Hex(pepper, `relay-mark:${userId}`) : null;
}
