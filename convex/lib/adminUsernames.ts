/**
 * The synthetic admin row automation tokens are minted under
 * (adminApi.mintAutomationToken): no passkey, an audit anchor only. A person
 * must never be invited or bootstrapped onto it, or their sign-ins and the
 * automation tokens would share one admin in the audit log.
 */
export const AUTOMATION_ADMIN_USERNAME = 'automation';

/** A username no person may take (compared trimmed, case-insensitively). */
export function isReservedAdminUsername(username: string): boolean {
  return username.trim().toLowerCase() === AUTOMATION_ADMIN_USERNAME;
}
