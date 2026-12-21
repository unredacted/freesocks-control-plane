/**
 * Admin + passkey data layer (P6c). The WebAuthn ceremonies themselves live in
 * convex/webauthn.ts (a "use node" action module, since @simplewebauthn needs
 * Node); this file holds the queries + mutations they orchestrate via
 * ctx.runQuery/runMutation. Challenge consume + counter bump are mutations so
 * they're race-safe (serializable), giving the replay/TOCTOU guarantees the old
 * Hono+D1 code relied on transactions for.
 */
import {
  internalMutation,
  internalQuery,
  type MutationCtx,
  type QueryCtx,
} from './_generated/server';
import { internal } from './_generated/api';
import { recordHeartbeat } from './cronHeartbeat';
import type { Doc, Id } from './_generated/dataModel';
import { ConvexError, v } from 'convex/values';
import { writeAuditLog } from './lib/audit';
import { tokenIsWide } from '../src/shared/contracts/scopes';
import { isReservedAdminUsername } from './lib/adminUsernames';

/** Matches retention.ts: bound the immediate re-run chain (see sweepExpiredInvites). */
const MAX_DRAIN_ROUNDS = 50;

// --- bootstrap status (drives the SPA's bootstrap-vs-login decision, served
//     via GET /api/admin/auth/status; internal so the raw channel can't read it) ---

/**
 * Whether any admin has completed registration (≥1 passkey), and whether the
 * first-run bootstrap path is open. An admin_users row with no credential is an
 * abandoned bootstrap attempt and doesn't count. `signedIn` is added by the
 * HTTP layer (it reads the cookie); this query is cookie-blind.
 */
export const bootstrapStatus = internalQuery({
  args: {},
  handler: async (ctx) => {
    const oneCred = await ctx.db.query('passkeyCredentials').take(1);
    const hasAdmins = oneCred.length > 0;
    return {
      hasAdmins,
      bootstrapAvailable: !hasAdmins && Boolean(process.env.ADMIN_BOOTSTRAP_SECRET),
    };
  },
});

/** Internal boolean for the node actions' TOCTOU re-checks. */
export const hasActiveAdmin = internalQuery({
  args: {},
  handler: async (ctx) => (await ctx.db.query('passkeyCredentials').take(1)).length > 0,
});

// --- admin rows ---

export const byUsername = internalQuery({
  args: { username: v.string() },
  handler: (ctx, { username }) =>
    ctx.db
      .query('adminUsers')
      .withIndex('by_username', (q) => q.eq('username', username))
      .unique(),
});

export const getById = internalQuery({
  args: { adminUserId: v.id('adminUsers') },
  handler: (ctx, { adminUserId }) => ctx.db.get(adminUserId),
});

/** Reuse a row from an abandoned bootstrap attempt with the same username. */
export const upsertByUsername = internalMutation({
  args: { username: v.string(), displayName: v.string() },
  handler: async (ctx, { username, displayName }) => {
    const existing = await ctx.db
      .query('adminUsers')
      .withIndex('by_username', (q) => q.eq('username', username))
      .unique();
    if (existing) return existing._id;
    return ctx.db.insert('adminUsers', {
      username,
      displayName,
      isActive: true,
      updatedAt: Date.now(),
    });
  },
});

export const touchLogin = internalMutation({
  args: { adminUserId: v.id('adminUsers') },
  handler: async (ctx, { adminUserId }) => {
    await ctx.db.patch(adminUserId, { lastLoginAt: Date.now(), updatedAt: Date.now() });
    return null;
  },
});

// --- registration challenges ---

export const insertRegistrationChallenge = internalMutation({
  args: {
    adminUserId: v.id('adminUsers'),
    inviteId: v.union(v.id('adminInvites'), v.null()),
    challenge: v.string(),
    ttlMs: v.number(),
  },
  handler: async (ctx, { adminUserId, inviteId, challenge, ttlMs }) => {
    await ctx.db.insert('webauthnRegistrationChallenges', {
      adminUserId,
      inviteId,
      challenge,
      expiresAt: Date.now() + ttlMs,
    });
    return null;
  },
});

/**
 * Consume the newest valid registration challenge for an admin and return its
 * challenge string. Marked consumed BEFORE the caller verifies (replay guard);
 * a legitimate retry just restarts the ceremony. Returns null if none valid.
 */
export const consumeLatestRegistrationChallenge = internalMutation({
  args: { adminUserId: v.id('adminUsers'), inviteId: v.union(v.id('adminInvites'), v.null()) },
  handler: async (ctx, { adminUserId, inviteId }) => {
    const now = Date.now();
    // Range-scan only the unexpired suffix (TTL is minutes, so this is a handful
    // of rows at most) instead of collecting the admin's full challenge history.
    const rows = await ctx.db
      .query('webauthnRegistrationChallenges')
      .withIndex('by_admin_expires', (q) => q.eq('adminUserId', adminUserId).gt('expiresAt', now))
      .collect();
    const row = rows
      .filter((r) => r.consumedAt === undefined && r.inviteId === inviteId)
      .sort((a, b) => b._creationTime - a._creationTime)[0];
    if (!row) return null;
    await ctx.db.patch(row._id, { consumedAt: now });
    return { challenge: row.challenge };
  },
});

// --- credentials ---

const credentialFields = {
  credentialId: v.string(),
  publicKey: v.string(),
  counter: v.number(),
  transports: v.optional(v.string()),
  deviceLabel: v.optional(v.string()),
  aaguid: v.optional(v.string()),
};

/**
 * Bootstrap-only credential insert: atomically re-checks that NO credential
 * exists yet and inserts the first one. The registerBootstrapVerify action does
 * the slow crypto verify FIRST (after its own pre-check), so two parties racing
 * the ceremony can both pass the earlier query-time check — but only one wins
 * this serializable claim; the loser gets auth.forbidden and must restart.
 */
export const bootstrapInsertCredential = internalMutation({
  args: {
    adminUserId: v.id('adminUsers'),
    ...credentialFields,
  },
  handler: async (ctx, a) => {
    if ((await ctx.db.query('passkeyCredentials').take(1)).length > 0) {
      throw new ConvexError({
        code: 'auth.forbidden',
        message: 'Bootstrap closed: an admin already exists',
      });
    }
    await ctx.db.patch(a.adminUserId, { pendingInviteId: undefined });
    await ctx.db.insert('passkeyCredentials', a);
    return null;
  },
});

export const credentialIdsByAdmin = internalQuery({
  args: { adminUserId: v.id('adminUsers') },
  handler: async (ctx, { adminUserId }) => {
    const rows = await ctx.db
      .query('passkeyCredentials')
      .withIndex('by_admin', (q) => q.eq('adminUserId', adminUserId))
      .collect();
    return rows.map((r) => r.credentialId);
  },
});

export const credentialByCredentialId = internalQuery({
  args: { credentialId: v.string() },
  handler: (ctx, { credentialId }) =>
    ctx.db
      .query('passkeyCredentials')
      .withIndex('by_credential_id', (q) => q.eq('credentialId', credentialId))
      .unique(),
});

// --- assertion challenges (replaces the webauthn:assert:<id> KV entry) ---

export const insertAuthChallenge = internalMutation({
  args: {
    challengeId: v.string(),
    challenge: v.string(),
    adminUserId: v.optional(v.id('adminUsers')),
    ttlMs: v.number(),
  },
  handler: async (ctx, { challengeId, challenge, adminUserId, ttlMs }) => {
    // Uniqueness read-check (the codebase convention): cryptographically
    // unreachable, but the `.unique()` reader throws on any dup, so fail the
    // insert instead of poisoning the lookup.
    const clash = await ctx.db
      .query('webauthnAuthChallenges')
      .withIndex('by_challenge_id', (q) => q.eq('challengeId', challengeId))
      .unique();
    if (clash) throw new Error('webauthn challenge id collision');
    await ctx.db.insert('webauthnAuthChallenges', {
      challengeId,
      challenge,
      adminUserId,
      expiresAt: Date.now() + ttlMs,
    });
    return null;
  },
});

/** Consume an assertion challenge by id (consume-before-verify). Returns its challenge string. */
export const consumeAuthChallenge = internalMutation({
  args: { challengeId: v.string() },
  handler: async (ctx, { challengeId }) => {
    const now = Date.now();
    const row = await ctx.db
      .query('webauthnAuthChallenges')
      .withIndex('by_challenge_id', (q) => q.eq('challengeId', challengeId))
      .unique();
    if (!row || row.consumedAt || row.expiresAt <= now) return null;
    await ctx.db.patch(row._id, { consumedAt: now });
    return { challenge: row.challenge };
  },
});

// --- admin management + invites (multi-admin onboarding) ---

/**
 * Every admin row with its passkey count + pending-invite flag, for the admins
 * management page. Timestamps are ISO strings (the wire convention). The set of
 * admins is small (operators), so the per-admin credential/invite reads are fine.
 */
/** How many of an admin's live token names the admins list carries. */
const LIVE_TOKEN_NAMES = 5;

export const listAdminsWithCounts = internalQuery({
  args: {},
  handler: async (ctx) => {
    const now = Date.now();
    const admins = await ctx.db.query('adminUsers').collect();
    const out = [];
    for (const a of admins) {
      const creds = await ctx.db
        .query('passkeyCredentials')
        .withIndex('by_admin', (q) => q.eq('adminUserId', a._id))
        .collect();
      const invite = a.pendingInviteId ? await ctx.db.get(a.pendingInviteId) : null;
      // The wide tokens this admin minted that work now: deactivating them ends
      // these too (apiTokens.byTokenHash), so the confirm dialog names them.
      const minted = await ctx.db
        .query('apiTokens')
        .withIndex('by_creator', (q) => q.eq('createdByAdminId', a._id))
        .collect();
      const liveTokens = minted.filter(
        (t) => !t.revokedAt && !(t.expiresAt && t.expiresAt <= now) && tokenIsWide(t.scopes),
      );
      out.push({
        id: a._id,
        username: a.username,
        displayName: a.displayName,
        isActive: a.isActive,
        passkeyCount: creds.length,
        pendingInvite:
          creds.length === 0 &&
          invite?.adminUserId === a._id &&
          invite.consumedAt === undefined &&
          invite.expiresAt > now,
        lastLoginAt: a.lastLoginAt ? new Date(a.lastLoginAt).toISOString() : null,
        createdAt: new Date(a._creationTime).toISOString(),
        liveTokenCount: liveTokens.length,
        liveTokenNames: liveTokens.slice(0, LIVE_TOKEN_NAMES).map((t) => t.name),
      });
    }
    return out;
  },
});

// --- admin lifecycle (W3-8a): deactivate / reactivate + per-passkey revoke ----

/**
 * Count the admins who can ACTUALLY sign in right now — active rows that still
 * have ≥1 passkey. The last-admin guard keys off this so a deactivate or a
 * passkey-revoke can never lock everyone out (the bootstrap secret is the only
 * other way back in, and it may be unset in prod, so we never rely on it).
 * `excludeAdminId` drops one admin from the tally (the one being deactivated);
 * `excludeCredentialId` drops one credential (the one being revoked) when
 * judging whether its owner would still be signable afterwards.
 */
async function effectiveAdminCount(
  ctx: MutationCtx,
  opts: { excludeAdminId?: Id<'adminUsers'>; excludeCredentialId?: Id<'passkeyCredentials'> } = {},
): Promise<number> {
  const admins = await ctx.db.query('adminUsers').collect();
  let n = 0;
  for (const a of admins) {
    if (!a.isActive) continue;
    if (opts.excludeAdminId && a._id === opts.excludeAdminId) continue;
    const creds = await ctx.db
      .query('passkeyCredentials')
      .withIndex('by_admin', (q) => q.eq('adminUserId', a._id))
      .collect();
    const usable = creds.filter((c) => c._id !== opts.excludeCredentialId);
    if (usable.length > 0) n++;
  }
  return n;
}

/** A masked passkey list for one admin (drives the management UI's revoke). */
export const listCredentials = internalQuery({
  args: { adminUserId: v.id('adminUsers') },
  handler: async (ctx, { adminUserId }) => {
    const rows = await ctx.db
      .query('passkeyCredentials')
      .withIndex('by_admin', (q) => q.eq('adminUserId', adminUserId))
      .collect();
    // Never return publicKey/counter — only the non-secret display fields.
    return rows.map((r) => ({
      id: r._id as string,
      deviceLabel: r.deviceLabel ?? null,
      aaguid: r.aaguid ?? null,
      lastUsedAt: r.lastUsedAt ? new Date(r.lastUsedAt).toISOString() : null,
      createdAt: new Date(r._creationTime).toISOString(),
    }));
  },
});

/**
 * Activate / deactivate an admin. A deactivated admin is rejected by
 * `resolveAdmin` (existing sessions die on their next request) AND by the login
 * verify path (no fresh session). LAST-ADMIN GUARD: refuse to deactivate the
 * final admin who can still sign in — that would lock everyone out.
 * Reactivation is unguarded. Idempotent (no-op + audit skip when unchanged).
 */
export const setAdminActive = internalMutation({
  args: {
    adminUserId: v.id('adminUsers'),
    isActive: v.boolean(),
    actorAdminId: v.id('adminUsers'),
  },
  handler: async (ctx, { adminUserId, isActive, actorAdminId }) => {
    const target = await ctx.db.get(adminUserId);
    if (!target) throw new ConvexError({ code: 'not_found', message: 'Admin not found' });
    if (target.isActive === isActive) {
      return { ok: true as const, isActive, username: target.username };
    }
    if (!isActive && (await effectiveAdminCount(ctx, { excludeAdminId: adminUserId })) < 1) {
      throw new ConvexError({
        code: 'admin.last_admin',
        message:
          'Cannot deactivate the last admin who can still sign in. Add or activate another admin with a passkey first.',
      });
    }
    // Deactivating moves the session generation on, so a later reactivation
    // does not bring back the sessions open at the time. (The admin's wide
    // tokens stop resolving while inactive: apiTokens.byTokenHash.)
    await ctx.db.patch(adminUserId, {
      isActive,
      ...(isActive ? {} : { sessionGeneration: (target.sessionGeneration ?? 0) + 1 }),
      updatedAt: Date.now(),
    });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId,
      action: isActive ? 'admin.admin.reactivate' : 'admin.admin.deactivate',
      targetType: 'adminUser',
      targetId: adminUserId,
      payload: { username: target.username },
    });
    return { ok: true as const, isActive, username: target.username };
  },
});

/**
 * Revoke (delete) one passkey credential. LAST-ADMIN GUARD: refuse if removing
 * it would leave zero admins able to sign in (it is the owner's last passkey
 * AND no other active admin has one). Idempotent: a missing credential is a
 * no-op, not an error.
 */
export const revokeCredential = internalMutation({
  args: { credentialId: v.id('passkeyCredentials'), actorAdminId: v.id('adminUsers') },
  handler: async (ctx, { credentialId, actorAdminId }) => {
    const cred = await ctx.db.get(credentialId);
    if (!cred) return { ok: true as const, revoked: false };
    if ((await effectiveAdminCount(ctx, { excludeCredentialId: credentialId })) < 1) {
      throw new ConvexError({
        code: 'admin.last_admin',
        message:
          'Cannot revoke the last passkey that can sign in. Register another passkey (or admin) first.',
      });
    }
    await ctx.db.patch(cred.adminUserId, {
      pendingInviteId: undefined,
      legacySessionsRevoked: true,
    });
    await ctx.db.delete(credentialId);
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: actorAdminId,
      action: 'admin.passkey.revoke',
      targetType: 'adminUser',
      targetId: cred.adminUserId,
      payload: { deviceLabel: cred.deviceLabel ?? null },
    });
    return { ok: true as const, revoked: true };
  },
});

/** Export the current approved administrator credentials through the instance-admin CLI. */
export const recoveryPasskeyInventory = internalQuery({
  args: {},
  handler: async (ctx) => {
    const active = new Map(
      (await ctx.db.query('adminUsers').collect())
        .filter((admin) => admin.isActive)
        .map((admin) => [admin._id, admin.username]),
    );
    const credentials = await ctx.db.query('passkeyCredentials').collect();
    return {
      approved: credentials.flatMap((credential) => {
        const username = active.get(credential.adminUserId);
        return username
          ? [{ username, credentialId: credential.credentialId, publicKey: credential.publicKey }]
          : [];
      }),
    };
  },
});

/** Reconcile a restored snapshot against a separately maintained current inventory. */
export const reconcileRestoredAdmins = internalMutation({
  args: {
    approved: v.array(
      v.object({ username: v.string(), credentialId: v.string(), publicKey: v.string() }),
    ),
  },
  handler: async (ctx, { approved }) => {
    const credentials = await ctx.db.query('passkeyCredentials').collect();
    const admins = await ctx.db.query('adminUsers').collect();
    const usernames = new Map(admins.map((admin) => [admin._id, admin.username]));
    const allowed = new Map(approved.map((credential) => [credential.credentialId, credential]));
    if (allowed.size !== approved.length) throw new Error('Duplicate approved credential');

    const retained = credentials.filter((credential) => {
      const reference = allowed.get(credential.credentialId);
      return (
        reference &&
        reference.username === usernames.get(credential.adminUserId) &&
        reference.publicKey === credential.publicKey
      );
    });
    if (retained.length === 0)
      throw new Error('No approved administrator passkey in this snapshot');

    const retainedIds = new Set(retained.map((credential) => credential._id));
    const activeAdminIds = new Set(retained.map((credential) => credential.adminUserId));
    for (const credential of credentials) {
      if (!retainedIds.has(credential._id)) await ctx.db.delete(credential._id);
    }
    const now = Date.now();
    for (const admin of admins) {
      await ctx.db.patch(admin._id, {
        isActive: activeAdminIds.has(admin._id),
        pendingInviteId: undefined,
        legacySessionsRevoked: true,
        sessionGeneration: (admin.sessionGeneration ?? 0) + 1,
        updatedAt: now,
      });
    }
    await writeAuditLog(ctx, {
      actorType: 'system',
      action: 'admin.restore.reconciled',
      targetType: 'adminUser',
      payload: { activeAdmins: activeAdminIds.size, retainedPasskeys: retained.length },
    });
    return { activeAdmins: activeAdminIds.size, retainedPasskeys: retained.length };
  },
});

function firstCredential(ctx: QueryCtx, adminUserId: Id<'adminUsers'>) {
  return ctx.db
    .query('passkeyCredentials')
    .withIndex('by_admin', (q) => q.eq('adminUserId', adminUserId))
    .first();
}

// The lookup and the final write both consult the administrator's current grant.
async function pendingInviteTarget(ctx: QueryCtx, invite: Doc<'adminInvites'> | null) {
  if (!invite || invite.consumedAt !== undefined || invite.expiresAt <= Date.now()) return null;
  const admin = await ctx.db.get(invite.adminUserId);
  if (!admin || admin.pendingInviteId !== invite._id || (await firstCredential(ctx, admin._id)))
    return null;
  return admin;
}

export const insertInvite = internalMutation({
  args: {
    adminUserId: v.id('adminUsers'),
    tokenHash: v.string(),
    tokenPrefix: v.string(),
    createdByAdminId: v.id('adminUsers'),
    ttlMs: v.number(),
    requestId: v.optional(v.string()),
  },
  handler: async (
    ctx,
    { adminUserId, tokenHash, tokenPrefix, createdByAdminId, ttlMs, requestId },
  ) => {
    const admin = await ctx.db.get(adminUserId);
    if (!admin) throw new ConvexError({ code: 'validation', message: 'Invite target missing' });
    // The automation tokens' row (lib/adminUsernames.ts) never takes a person.
    if (isReservedAdminUsername(admin.username))
      throw new ConvexError({ code: 'validation', message: 'That username is reserved' });
    if (await firstCredential(ctx, adminUserId)) {
      throw new ConvexError({
        code: 'validation',
        message: 'That username already has a registered admin',
      });
    }
    // Uniqueness read-check (the codebase convention): cryptographically
    // unreachable, but the `.unique()` reader throws on any dup.
    const clash = await ctx.db
      .query('adminInvites')
      .withIndex('by_token_hash', (q) => q.eq('tokenHash', tokenHash))
      .unique();
    if (clash) throw new Error('admin invite token collision');
    const now = Date.now();
    const expiresAtMs = now + ttlMs;
    const pendingInviteId = await ctx.db.insert('adminInvites', {
      adminUserId,
      tokenHash,
      tokenPrefix,
      createdByAdminId,
      expiresAt: expiresAtMs,
      updatedAt: now,
    });
    await ctx.db.patch(adminUserId, { pendingInviteId, updatedAt: now });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: createdByAdminId,
      action: 'admin.invite.created',
      requestId,
      payload: { username: admin.username },
    });
    return expiresAtMs;
  },
});

/** Resolve a valid (unconsumed, unexpired) invite by its token hash. */
export const inviteByTokenHash = internalQuery({
  args: { tokenHash: v.string() },
  handler: async (ctx, { tokenHash }) => {
    const row = await ctx.db
      .query('adminInvites')
      .withIndex('by_token_hash', (q) => q.eq('tokenHash', tokenHash))
      .unique();
    const admin = await pendingInviteTarget(ctx, row);
    if (!row || !admin) return null;
    return {
      inviteId: row._id,
      adminUserId: admin._id,
      username: admin.username,
      displayName: admin.displayName,
    };
  },
});

/** Commit a verified attestation and retire all of this target's invitations
 * in one transaction. A failed insert leaves the current invite available. */
export const enrollWithInvite = internalMutation({
  args: {
    inviteId: v.id('adminInvites'),
    credential: v.object(credentialFields),
    requestId: v.optional(v.string()),
  },
  handler: async (ctx, { inviteId, credential, requestId }) => {
    const invite = await ctx.db.get(inviteId);
    const admin = await pendingInviteTarget(ctx, invite);
    if (!admin)
      throw new ConvexError({ code: 'auth.forbidden', message: 'Invalid or expired invite' });
    const clash = await ctx.db
      .query('passkeyCredentials')
      .withIndex('by_credential_id', (q) => q.eq('credentialId', credential.credentialId))
      .unique();
    if (clash) throw new Error('credential id collision');
    const now = Date.now();
    await ctx.db.insert('passkeyCredentials', { ...credential, adminUserId: admin._id });
    await ctx.db.patch(inviteId, { consumedAt: now, updatedAt: now });
    await ctx.db.patch(admin._id, { pendingInviteId: undefined, updatedAt: now });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: admin._id,
      action: 'admin.invite.redeemed',
      requestId,
      payload: { username: admin.username },
    });
    return { ok: true as const, username: admin.username };
  },
});

/** Cron: delete a page of expired invite rows (consumed ones age out by expiry
 *  too). A FULL page re-runs immediately (drain-chain, same pattern as
 *  retention.ts). */
export const sweepExpiredInvites = internalMutation({
  args: { limit: v.optional(v.number()), rounds: v.optional(v.number()) },
  handler: async (ctx, { limit, rounds }) => {
    await recordHeartbeat(ctx, 'admin-invite-sweep');
    const page = limit ?? 500;
    const expired = await ctx.db
      .query('adminInvites')
      .withIndex('by_expires', (q) => q.lt('expiresAt', Date.now()))
      .take(page);
    for (const row of expired) await ctx.db.delete(row._id);
    if (expired.length === page) {
      const n = rounds ?? 0;
      if (n >= MAX_DRAIN_ROUNDS)
        console.warn('[admin-invite-sweep] drain cap hit; remainder next run');
      else await ctx.scheduler.runAfter(0, internal.admins.sweepExpiredInvites, { rounds: n + 1 });
    }
    return { removed: expired.length };
  },
});
