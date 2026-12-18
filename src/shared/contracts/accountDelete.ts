/**
 * `POST /api/v1/account/delete` request rules, zod-free so the backend's hot
 * HTTP module can check a body without building the account contract
 * (convex/moduleWeight.test.ts). The zod shape for the SPA lives in
 * ./account.ts and uses the same constant.
 */

/** The fixed string the SPA sends once the member typed the confirm word. */
export const ACCOUNT_DELETE_CONFIRM = 'delete-my-account' as const;

/** The checked body, or null when the confirmation is missing or malformed. */
export function parseAccountDeleteRequest(
  body: unknown,
): { acknowledgePaidMembership: boolean } | null {
  if (typeof body !== 'object' || body === null) return null;
  const b = body as Record<string, unknown>;
  if (b.confirm !== ACCOUNT_DELETE_CONFIRM) return null;
  if (b.acknowledgePaidMembership !== undefined && typeof b.acknowledgePaidMembership !== 'boolean')
    return null;
  return { acknowledgePaidMembership: b.acknowledgePaidMembership === true };
}
