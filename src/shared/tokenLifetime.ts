import { tokenIsWide } from './contracts/scopes';

/**
 * When an API token needs the operator's attention: the Tokens page's badges
 * and the operator alerts (convex/alerts.ts `systemSignals`) read the same
 * rules, so the page and the alert never disagree.
 *
 * A token "in use" was used in the last TOKEN_IN_USE_DAYS: automation runs on
 * it, so its end breaks something. A token nobody uses ends quietly.
 */

/** A token in use that ends within this many days is flagged. */
export const TOKEN_EXPIRY_WARN_DAYS = 30;
/** At or under this many days left, the flag is critical (the alert repeats). */
export const TOKEN_EXPIRY_CRITICAL_DAYS = 7;
/** A token used within this many days is in use. */
export const TOKEN_IN_USE_DAYS = 30;

const DAY_MS = 86_400_000;

/**
 * A node's own token (the one the installer's code is traded for) expires
 * NODE_TOKEN_DAYS after it was minted. Each role run renews a token older than
 * NODE_TOKEN_RENEW_AFTER_DAYS (convex/nodeTokens.ts); the old one keeps working
 * until the new one is first used, then NODE_TOKEN_OVERLAP_HOURS more. A
 * replaced token is deleted NODE_TOKEN_REPLACED_KEEP_DAYS after it was replaced.
 */
export const NODE_TOKEN_DAYS = 365;
export const NODE_TOKEN_RENEW_AFTER_DAYS = 30;
export const NODE_TOKEN_OVERLAP_HOURS = 24;
export const NODE_TOKEN_REPLACED_KEEP_DAYS = 30;

export type TokenStatus =
  | 'active'
  | 'revoked'
  | 'expired'
  /** A wide token whose maker was deactivated: it stopped working with them. */
  | 'minter_inactive'
  /** A node token a renewal replaced, the new one already in use: it ends soon on its own. */
  | 'replaced';

export type TokenWarning = 'expiring' | 'minter_inactive' | null;

export interface TokenLifetimeInput {
  scopes: readonly string[];
  expiresAt: number | null;
  lastUsedAt: number | null;
  revokedAt: number | null;
  /** Whether the admin who minted it is still active. */
  minterActive: boolean;
  /** Whether a renewal replaced it and the replacement is in use. */
  replaced?: boolean;
}

export interface TokenLifetime {
  status: TokenStatus;
  /** Whole days left before it expires (0 on its last day); null without an expiry. */
  daysLeft: number | null;
  inUse: boolean;
  /** What to warn about; null when nothing. */
  warning: TokenWarning;
  /** The warning is critical: it ends within TOKEN_EXPIRY_CRITICAL_DAYS. */
  critical: boolean;
}

/** A node's own token: the register scope alone. The role renews one it installed with. */
export function isNodeToken(scopes: readonly string[]): boolean {
  return scopes.length === 1 && scopes[0] === 'admin:edges:register';
}

export function tokenLifetime(t: TokenLifetimeInput, now = Date.now()): TokenLifetime {
  const inUse = t.lastUsedAt !== null && now - t.lastUsedAt <= TOKEN_IN_USE_DAYS * DAY_MS;
  const daysLeft =
    t.expiresAt === null ? null : Math.max(0, Math.floor((t.expiresAt - now) / DAY_MS));
  const status: TokenStatus =
    t.revokedAt !== null
      ? 'revoked'
      : t.expiresAt !== null && t.expiresAt <= now
        ? 'expired'
        : tokenIsWide(t.scopes) && !t.minterActive
          ? 'minter_inactive'
          : t.replaced
            ? 'replaced'
            : 'active';
  let warning: TokenWarning = null;
  if (inUse && status === 'minter_inactive') warning = 'minter_inactive';
  else if (inUse && status === 'active' && daysLeft !== null && daysLeft < TOKEN_EXPIRY_WARN_DAYS)
    warning = 'expiring';
  return {
    status,
    daysLeft,
    inUse,
    warning,
    critical:
      warning === 'minter_inactive' ||
      (warning === 'expiring' && daysLeft !== null && daysLeft < TOKEN_EXPIRY_CRITICAL_DAYS),
  };
}
