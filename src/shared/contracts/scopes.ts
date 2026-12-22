import { z } from 'zod';

/**
 * Capability vocabulary for admin-issued API tokens.
 * Wildcards are not supported in v1. List each scope explicitly.
 */
export const ApiScope = z.enum([
  // Member-equivalent scopes (a service token can act on behalf of any user when granted these)
  'subscription:read',
  'subscription:write',
  'account:read',
  'account:write',

  // Admin scopes
  'admin:tiers:read',
  'admin:tiers:write',
  'admin:users:read',
  'admin:users:write',
  'admin:admins:read',
  'admin:admins:write',
  'admin:audit:read',
  'admin:tokens:read',
  'admin:tokens:write',
  'admin:settings:read',
  'admin:settings:write',
  'admin:servers:read',
  'admin:servers:write',
  // Server management WRITES to a panel (Hosts, squads, later nodes and
  // profiles) and every Edges write. Separate from `admin:servers:write` on
  // purpose: the node role's token holds that one and must not gain the power
  // to change a panel, an account or an origin here.
  'admin:servers:manage',
  // The node role's bounded token: the Servers `{slug}/nodes/by-name/{name}`
  // routes only, confined to the token's registration boundary (backend servers
  // and, optionally, node names; apiTokens.edgeRegistration).
  'admin:edges:register',
  'admin:status:read',
  // Giving keys to an outside platform (docs/config-donations.md). Its own pair,
  // so no token minted for settings or servers can hand configs out.
  'admin:donations:read',
  'admin:donations:write',
]);
export type ApiScope = z.infer<typeof ApiScope>;

export const ApiScopeArray = z.array(ApiScope);

export const SCOPE_GROUPS = {
  member: ['subscription:read', 'subscription:write', 'account:read', 'account:write'] as const,
  admin: [
    'admin:tiers:read',
    'admin:tiers:write',
    'admin:users:read',
    'admin:users:write',
    'admin:admins:read',
    'admin:admins:write',
    'admin:audit:read',
    'admin:tokens:read',
    'admin:tokens:write',
    'admin:settings:read',
    'admin:settings:write',
    'admin:servers:read',
    'admin:servers:write',
    'admin:servers:manage',
    'admin:edges:register',
    'admin:status:read',
    'admin:donations:read',
    'admin:donations:write',
  ] as const,
};

/** The longest a token holding a wide admin scope may live, in days. */
export const ADMIN_TOKEN_MAX_DAYS = 365;

/**
 * Whether a token reaches past a node's own registration: any scope but the
 * bounded `admin:edges:register`. Such a token dies with the admin who minted
 * it (apiTokens.byTokenHash) and, minted on the Tokens page, needs an expiry
 * of at most ADMIN_TOKEN_MAX_DAYS. A node's register-only token outlives its
 * minter: it acts for its own node, nothing else.
 */
export function tokenIsWide(scopes: readonly string[]): boolean {
  return scopes.some((s) => s !== 'admin:edges:register');
}

/** Whether a token minted on the Tokens page must carry an expiry. */
export function tokenNeedsExpiry(scopes: readonly string[]): boolean {
  return scopes.some((s) => s.startsWith('admin:') && s !== 'admin:edges:register');
}
