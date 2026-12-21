/**
 * Admin passkey ceremonies (P6c), in the default V8 runtime. Since v14
 * @simplewebauthn/server verifies with Web Crypto and its own base64/CBOR
 * helpers, so it needs no Node built-in. Keep it that way (no `Buffer`, no
 * `node:` import): a `"use node"` action shares the backend's process and can
 * read its secrets, a V8 action cannot (docs/convex-security.md).
 * Ported from providers/webauthn/server.ts + routes/api/admin/auth.ts. The data
 * layer (admins.ts) holds the queries/mutations; this file is just the ceremonies +
 * session mint. First-run BOOTSTRAP is gated by a constant-time
 * ADMIN_BOOTSTRAP_SECRET check and LOCKS FOREVER once any credential exists
 * (re-checked at both options and verify to close the TOCTOU window).
 *
 * Expected auth failures are raised as ConvexError({code,message}) so the HTTP
 * layer maps them to status codes without parsing error strings.
 */
import { internalAction } from './_generated/server';
import { internal } from './_generated/api';
import { v, ConvexError } from 'convex/values';
import type { Id } from './_generated/dataModel';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { isoBase64URL } from '@simplewebauthn/server/helpers';
import { randomHex, sha256Hex, timingSafeEqual } from './lib/crypto';
import { ipBucketHash } from './lib/ipBucket';
import { fakeCredentialId } from './lib/fakeCredentialId';
import { isReservedAdminUsername } from './lib/adminUsernames';
import { passkeyChallenge } from '../src/shared/crypto/pop';
import { signValue } from './lib/cookies';

const ADMIN_TTL_MS = 12 * 3_600_000; // 12 hours, matches the old fs_admin_session.

function webauthnConfig() {
  const rpId = process.env.WEBAUTHN_RP_ID;
  const rpName = process.env.WEBAUTHN_RP_NAME ?? 'FreeSocks Admin';
  const originRaw = process.env.WEBAUTHN_ORIGIN;
  if (!rpId || !originRaw) {
    throw new Error('WEBAUTHN_RP_ID and WEBAUTHN_ORIGIN must be set (bunx convex env set ...)');
  }
  const origins = originRaw
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);
  return { rpId, rpName, origins };
}

// --- bootstrap registration -------------------------------------------------

function requireBootstrapSecret(bootstrapSecret: string) {
  const secret = process.env.ADMIN_BOOTSTRAP_SECRET;
  if (!secret || !timingSafeEqual(bootstrapSecret, secret)) {
    throw new ConvexError({ code: 'auth.forbidden', message: 'Bootstrap secret required' });
  }
}

export const registerBootstrapOptions = internalAction({
  args: {
    bootstrapSecret: v.string(),
    username: v.string(),
    displayName: v.optional(v.string()),
  },
  handler: async (
    ctx,
    { bootstrapSecret, username, displayName },
  ): Promise<{ options: PublicKeyCredentialCreationOptionsJSON; adminId: Id<'adminUsers'> }> => {
    requireBootstrapSecret(bootstrapSecret);
    if (await ctx.runQuery(internal.admins.hasActiveAdmin, {})) {
      throw new ConvexError({
        code: 'auth.forbidden',
        message: 'Bootstrap closed: an admin already exists',
      });
    }
    if (!username) throw new ConvexError({ code: 'validation', message: 'username required' });
    if (isReservedAdminUsername(username))
      throw new ConvexError({ code: 'validation', message: 'That username is reserved' });

    const adminId = await ctx.runMutation(internal.admins.upsertByUsername, {
      username,
      displayName: displayName ?? username,
    });
    const { rpId, rpName } = webauthnConfig();
    const options = await generateRegistrationOptions({
      rpName,
      rpID: rpId,
      userID: new TextEncoder().encode(adminId),
      userName: username,
      userDisplayName: displayName ?? username,
      attestationType: 'none',
      // residentKey:'required' makes the passkey DISCOVERABLE, which is what lets
      // the admin sign in later with no username (the authenticator can surface
      // it without an allowCredentials hint). userVerification is 'required' for
      // the ADMIN realm: a stolen PIN-less authenticator must not yield full
      // admin — possession alone is not enough (Review A#4).
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
    });
    await ctx.runMutation(internal.admins.insertRegistrationChallenge, {
      adminUserId: adminId,
      inviteId: null,
      challenge: options.challenge,
      ttlMs: 5 * 60_000,
    });
    return { options, adminId };
  },
});

export const registerBootstrapVerify = internalAction({
  args: {
    bootstrapSecret: v.string(),
    adminId: v.id('adminUsers'),
    response: v.any(),
    deviceLabel: v.optional(v.string()),
  },
  handler: async (
    ctx,
    { bootstrapSecret, adminId, response, deviceLabel },
  ): Promise<{ ok: true }> => {
    requireBootstrapSecret(bootstrapSecret);
    // Defence in depth: a TOCTOU window exists between options→verify. Lock here
    // too so two parties racing through options can still only register one admin.
    if (await ctx.runQuery(internal.admins.hasActiveAdmin, {})) {
      throw new ConvexError({
        code: 'auth.forbidden',
        message: 'Bootstrap closed: an admin already exists',
      });
    }
    const consumed = await ctx.runMutation(internal.admins.consumeLatestRegistrationChallenge, {
      adminUserId: adminId,
      inviteId: null,
    });
    if (!consumed) throw new ConvexError({ code: 'validation', message: 'No valid challenge' });

    const { rpId, origins } = webauthnConfig();
    const verification = await verifyRegistrationResponse({
      response: response as RegistrationResponseJSON,
      expectedChallenge: consumed.challenge,
      expectedOrigin: origins.length === 1 ? origins[0]! : origins,
      expectedRPID: rpId,
    });
    if (!verification.verified || !verification.registrationInfo) {
      throw new ConvexError({ code: 'validation', message: 'Verification failed' });
    }
    const cred = verification.registrationInfo.credential;
    // The claim itself is serializable: two concurrent verifies can both pass
    // the pre-check above, but only one wins this mutation (TOCTOU closed).
    await ctx.runMutation(internal.admins.bootstrapInsertCredential, {
      adminUserId: adminId,
      credentialId: cred.id,
      publicKey: isoBase64URL.fromBuffer(cred.publicKey, 'base64'),
      counter: cred.counter,
      transports: JSON.stringify(cred.transports ?? []),
      deviceLabel: deviceLabel ?? 'unnamed',
      aaguid: verification.registrationInfo.aaguid,
    });
    return { ok: true as const };
  },
});

// --- authentication ---------------------------------------------------------

export const authenticateOptions = internalAction({
  // `username` is optional: omit it for the usernameless / discoverable-credential
  // flow (the default UX). A username is still accepted as a fallback for
  // authenticators that did not make the passkey discoverable (it narrows
  // allowCredentials), without leaking whether that admin exists.
  args: { username: v.optional(v.string()), ip: v.optional(v.string()) },
  handler: async (
    ctx,
    { username, ip },
  ): Promise<{ options: PublicKeyCredentialRequestOptionsJSON; challengeId: string }> => {
    // Per-IP throttle to bound credential-stuffing / enumeration (policy-driven,
    // admin-tunable like every other limit).
    if (ip) {
      const ipHash = await ipBucketHash(ip);
      const rl = await ctx.runMutation(internal.rateLimits.enforce, {
        policyKey: 'admin.auth.ip',
        subject: ipHash,
      });
      if (!rl.allowed) {
        throw new ConvexError({
          code: 'rate_limit.exceeded',
          message: 'Too many sign-in attempts',
        });
      }
    }

    // Usernameless (the default): no allowCredentials, so the authenticator
    // offers every resident passkey for this RP and the user just picks one —
    // verify then identifies the admin from the chosen credential. With a
    // username (fallback) we narrow to that admin's credentials. An unknown or
    // inactive username gets a DETERMINISTIC FAKE id (HMAC-derived, stable
    // across probes, base64url at a real authenticator's size:
    // lib/fakeCredentialId.ts), so the options shape is uniform and can't be
    // used to enumerate admin usernames.
    let allowCredentialIds: string[] = [];
    let boundAdminId: Id<'adminUsers'> | undefined;
    if (username) {
      const admin = await ctx.runQuery(internal.admins.byUsername, { username });
      const active = admin?.isActive ? admin : null;
      if (active) {
        boundAdminId = active._id;
        allowCredentialIds = await ctx.runQuery(internal.admins.credentialIdsByAdmin, {
          adminUserId: active._id,
        });
      } else {
        const salt = process.env.IP_HASH_SALT;
        if (!salt) throw new Error('IP_HASH_SALT must be set');
        allowCredentialIds = [await fakeCredentialId(salt, username)];
      }
    }

    const { rpId } = webauthnConfig();
    const options = await generateAuthenticationOptions({
      rpID: rpId,
      // Admin realm: demand user verification (PIN/biometric) on every
      // assertion — possession of the authenticator alone is not enough.
      userVerification: 'required',
      // Omit (not []) when usernameless so the browser does discoverable-credential
      // selection rather than restricting to a (empty) list.
      allowCredentials: allowCredentialIds.length
        ? allowCredentialIds.map((id: string) => ({ id }))
        : undefined,
    });
    const challengeId = randomHex(16);
    await ctx.runMutation(internal.admins.insertAuthChallenge, {
      challengeId,
      challenge: options.challenge,
      adminUserId: boundAdminId,
      ttlMs: 60_000,
    });
    return { options, challengeId };
  },
});

export const authenticateVerify = internalAction({
  args: {
    challengeId: v.string(),
    response: v.any(),
    requestId: v.optional(v.string()),
    // PoP (Phase 2): the admin client's session public key. Admin inherits PoP
    // via the shared verify path once bound here.
    popPublicKey: v.string(),
    /** The PoP algorithm ('EdDSA' | 'ES256') for popPublicKey; stored on the session. */
    popAlg: v.string(),
  },
  handler: async (
    ctx,
    { challengeId, response, requestId, popPublicKey, popAlg },
  ): Promise<{
    ok: true;
    username: string;
    signedCookieValue: string;
    maxAgeSec: number;
    popSessionToken: string;
  }> => {
    const consumed = await ctx.runMutation(internal.admins.consumeAuthChallenge, { challengeId });
    if (!consumed)
      throw new ConvexError({ code: 'validation', message: 'Invalid or expired challenge' });

    const resp = response as AuthenticationResponseJSON;
    const credRow = await ctx.runQuery(internal.admins.credentialByCredentialId, {
      credentialId: resp.id,
    });
    if (!credRow) throw new ConvexError({ code: 'validation', message: 'Unknown credential' });

    const { rpId, origins } = webauthnConfig();
    const verification = await verifyAuthenticationResponse({
      response: resp,
      expectedChallenge: await passkeyChallenge('admin', consumed.challenge, popPublicKey, popAlg),
      expectedOrigin: origins.length === 1 ? origins[0]! : origins,
      expectedRPID: rpId,
      credential: {
        id: credRow.credentialId,
        publicKey: isoBase64URL.toBuffer(credRow.publicKey, 'base64'),
        counter: credRow.counter,
      },
    });
    if (!verification.verified)
      throw new ConvexError({ code: 'validation', message: 'Verification failed' });

    const adminUserId = credRow.adminUserId as Id<'adminUsers'>;
    const admin = await ctx.runQuery(internal.admins.getById, { adminUserId });
    if (!admin) throw new ConvexError({ code: 'validation', message: 'Admin user not found' });
    // A deactivated admin cannot mint a fresh session, even with a valid passkey
    // (W3-8a — pairs with the resolveAdmin per-request isActive gate).
    if (!admin.isActive)
      throw new ConvexError({
        code: 'auth.forbidden',
        message: 'This admin account is deactivated.',
      });
    await ctx.runMutation(internal.admins.touchLogin, { adminUserId });

    const sid = randomHex(32);
    const popSessionToken = randomHex(16);
    await ctx.runMutation(internal.sessions.create, {
      sid,
      kind: 'admin',
      adminUserId,
      ttlMs: ADMIN_TTL_MS,
      verifiedAdminPasskey: {
        id: credRow._id,
        previousCounter: credRow.counter,
        newCounter: verification.authenticationInfo.newCounter,
      },
      popPublicKey,
      popAlg,
      popSessionToken,
    });
    await ctx.runMutation(internal.audit.record, {
      actorType: 'admin',
      actorId: adminUserId,
      action: 'admin.login',
      requestId,
    });
    const signingKey = process.env.ADMIN_SESSION_SIGNING_KEY;
    if (!signingKey) throw new Error('ADMIN_SESSION_SIGNING_KEY must be set');
    const signedCookieValue = await signValue(sid, signingKey);
    return {
      ok: true,
      username: admin.username,
      signedCookieValue,
      maxAgeSec: ADMIN_TTL_MS / 1000,
      popSessionToken,
    };
  },
});

// --- multi-admin onboarding via invite links --------------------------------

const INVITE_TTL_MS = 24 * 3_600_000; // 24h to open the link + register a passkey.

// Separate new invites from still-live tokens that may have appeared in a legacy URL.
const inviteHash = (token: string) => sha256Hex(`admin-invite-fragment-v1:${token}`);

/**
 * Mint a single-use invite for a NEW admin (called by an authenticated admin).
 * Creates (or reuses a credential-less) adminUsers row and stores the invite
 * HASHED; the raw token is returned ONCE for the inviter to share as a link.
 * Rejects a username that already has a registered passkey (can't invite over an
 * existing admin).
 */
export const createInvite = internalAction({
  args: {
    username: v.string(),
    displayName: v.optional(v.string()),
    createdByAdminId: v.id('adminUsers'),
    requestId: v.optional(v.string()),
  },
  handler: async (
    ctx,
    { username, displayName, createdByAdminId, requestId },
  ): Promise<{ inviteToken: string; username: string; expiresAtMs: number }> => {
    const name = username.trim();
    if (!name) throw new ConvexError({ code: 'validation', message: 'username required' });
    if (isReservedAdminUsername(name))
      throw new ConvexError({ code: 'validation', message: 'That username is reserved' });

    const adminUserId = await ctx.runMutation(internal.admins.upsertByUsername, {
      username: name,
      displayName: displayName?.trim() || name,
    });

    const token = randomHex(32); // 256-bit, single-use; only the hash is stored.
    const tokenHash = await inviteHash(token);
    const expiresAtMs = await ctx.runMutation(internal.admins.insertInvite, {
      adminUserId,
      tokenHash,
      tokenPrefix: token.slice(0, 8),
      createdByAdminId,
      ttlMs: INVITE_TTL_MS,
      requestId,
    });
    return { inviteToken: token, username: name, expiresAtMs };
  },
});

/**
 * Invite-gated registration options. The invite token is the authorization (the
 * invitee has no session yet). Resident key required so the new passkey is
 * discoverable for usernameless sign-in afterwards.
 */
export const registerInviteOptions = internalAction({
  args: { invite: v.string(), ip: v.optional(v.string()) },
  handler: async (
    ctx,
    { invite, ip },
  ): Promise<{ options: PublicKeyCredentialCreationOptionsJSON }> => {
    if (ip) {
      const ipHash = await ipBucketHash(ip);
      const rl = await ctx.runMutation(internal.rateLimits.enforce, {
        policyKey: 'admin.register.ip',
        subject: ipHash,
      });
      if (!rl.allowed) {
        throw new ConvexError({ code: 'rate_limit.exceeded', message: 'Too many attempts' });
      }
    }
    const found = await ctx.runQuery(internal.admins.inviteByTokenHash, {
      tokenHash: await inviteHash(invite),
    });
    if (!found)
      throw new ConvexError({ code: 'auth.forbidden', message: 'Invalid or expired invite' });
    const { rpId, rpName } = webauthnConfig();
    const options = await generateRegistrationOptions({
      rpName,
      rpID: rpId,
      userID: new TextEncoder().encode(found.adminUserId),
      userName: found.username,
      userDisplayName: found.displayName,
      attestationType: 'none',
      authenticatorSelection: { residentKey: 'required', userVerification: 'preferred' },
      excludeCredentials: [],
    });
    await ctx.runMutation(internal.admins.insertRegistrationChallenge, {
      adminUserId: found.adminUserId,
      inviteId: found.inviteId,
      challenge: options.challenge,
      ttlMs: 5 * 60_000,
    });
    return { options };
  },
});

/**
 * Invite-gated registration verify. Order matters for single-use semantics
 * without burning the invite on a benign failure: verify the attestation FIRST
 * (a crypto failure leaves the invite usable for a retry via /options), THEN
 * recheck eligibility, consume the invite and insert the credential together.
 */
export const registerInviteVerify = internalAction({
  args: {
    invite: v.string(),
    response: v.any(),
    deviceLabel: v.optional(v.string()),
    requestId: v.optional(v.string()),
  },
  handler: async (
    ctx,
    { invite, response, deviceLabel, requestId },
  ): Promise<{ ok: true; username: string }> => {
    const found = await ctx.runQuery(internal.admins.inviteByTokenHash, {
      tokenHash: await inviteHash(invite),
    });
    if (!found)
      throw new ConvexError({ code: 'auth.forbidden', message: 'Invalid or expired invite' });

    const consumedChallenge = await ctx.runMutation(
      internal.admins.consumeLatestRegistrationChallenge,
      { adminUserId: found.adminUserId, inviteId: found.inviteId },
    );
    if (!consumedChallenge)
      throw new ConvexError({ code: 'validation', message: 'No valid challenge' });

    const { rpId, origins } = webauthnConfig();
    const verification = await verifyRegistrationResponse({
      response: response as RegistrationResponseJSON,
      expectedChallenge: consumedChallenge.challenge,
      expectedOrigin: origins.length === 1 ? origins[0]! : origins,
      expectedRPID: rpId,
    });
    if (!verification.verified || !verification.registrationInfo) {
      throw new ConvexError({ code: 'validation', message: 'Verification failed' });
    }

    const cred = verification.registrationInfo.credential;
    return ctx.runMutation(internal.admins.enrollWithInvite, {
      inviteId: found.inviteId,
      requestId,
      credential: {
        credentialId: cred.id,
        publicKey: isoBase64URL.fromBuffer(cred.publicKey, 'base64'),
        counter: cred.counter,
        transports: JSON.stringify(cred.transports ?? []),
        deviceLabel: deviceLabel ?? 'unnamed',
        aaguid: verification.registrationInfo.aaguid,
      },
    });
  },
});
