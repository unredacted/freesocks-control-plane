/// <reference types="vite/client" />
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import {
  passkeyNonce,
  passkeyExamples,
  credentialPublicKey,
  signedAssertion,
} from '../tests/fixtures/passkeyAssertion';
import { bytesToB64Url, kidFromPublicKey, routePolicy } from '../src/shared/crypto/envelope';
import { serializePublicKey, serverKeyPairFromSeed } from '../src/shared/crypto/hpke';
import { clientPrepareRequest } from '../src/shared/crypto/channel';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { hmacSha256Hex, sha256Hex } from './lib/crypto';
import { verifyRegistrationResponse } from '@simplewebauthn/server';
import { passkeyChallenge } from '../src/shared/crypto/pop';
import {
  COSE_ALG,
  createSoftAuthenticator,
  tamperSignature,
} from '../tests/fixtures/softAuthenticator';

// The real verifiers by default (signed fixtures, the software authenticator);
// a test that only exercises the post-verify logic overrides one call with
// mockResolvedValueOnce.
vi.mock('@simplewebauthn/server', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@simplewebauthn/server')>();
  return {
    ...actual,
    verifyRegistrationResponse: vi.fn(actual.verifyRegistrationResponse),
    verifyAuthenticationResponse: vi.fn(actual.verifyAuthenticationResponse),
  };
});

const modules = import.meta.glob('./**/*.*s');

const IP_SALT = 'test-ip-salt';
const binding = { popPublicKey: passkeyExamples.admin.pub, popAlg: passkeyExamples.admin.alg };

beforeEach(() => {
  vi.stubEnv('WEBAUTHN_RP_ID', 'localhost');
  vi.stubEnv('WEBAUTHN_ORIGIN', 'http://localhost:5173');
  vi.stubEnv('ADMIN_BOOTSTRAP_SECRET', 'correct-secret');
  vi.stubEnv('IP_HASH_SALT', IP_SALT);
});
afterEach(() => vi.unstubAllEnvs());

type T = ReturnType<typeof convexTest>;

/** Seed an active admin plus one registered passkey (so hasActiveAdmin is true). */
async function seedAdminWithCredential(
  t: T,
  username = 'admin',
  credentialId = 'cred-1',
): Promise<{ adminId: Id<'adminUsers'>; credentialId: string }> {
  const adminId = await t.run(async (ctx) => {
    const id = await ctx.db.insert('adminUsers', {
      username,
      displayName: username,
      isActive: true,
      updatedAt: Date.now(),
    });
    await ctx.db.insert('passkeyCredentials', {
      adminUserId: id,
      credentialId,
      publicKey: credentialPublicKey,
      counter: 0,
    });
    return id;
  });
  return { adminId, credentialId };
}

describe('registerBootstrapOptions', () => {
  test('rejects a wrong bootstrap secret', async () => {
    const t = convexTest(schema, modules);
    await expect(
      t.action(internal.webauthn.registerBootstrapOptions, {
        bootstrapSecret: 'wrong',
        username: 'admin',
      }),
    ).rejects.toThrow(/Bootstrap secret required/);
  });

  test('rejects when no bootstrap secret is configured', async () => {
    vi.stubEnv('ADMIN_BOOTSTRAP_SECRET', '');
    const t = convexTest(schema, modules);
    await expect(
      t.action(internal.webauthn.registerBootstrapOptions, {
        bootstrapSecret: 'anything',
        username: 'admin',
      }),
    ).rejects.toThrow(/Bootstrap secret required/);
  });

  test('is closed once an admin credential exists', async () => {
    const t = convexTest(schema, modules);
    await seedAdminWithCredential(t);
    await expect(
      t.action(internal.webauthn.registerBootstrapOptions, {
        bootstrapSecret: 'correct-secret',
        username: 'admin2',
      }),
    ).rejects.toThrow(/Bootstrap closed/);
  });

  test('requires a username', async () => {
    const t = convexTest(schema, modules);
    await expect(
      t.action(internal.webauthn.registerBootstrapOptions, {
        bootstrapSecret: 'correct-secret',
        username: '',
      }),
    ).rejects.toThrow(/username required/);
  });

  test('returns options + adminId and stores a registration challenge on the happy path', async () => {
    const t = convexTest(schema, modules);
    const res = await t.action(internal.webauthn.registerBootstrapOptions, {
      bootstrapSecret: 'correct-secret',
      username: 'admin',
    });
    expect(typeof res.options.challenge).toBe('string');
    expect(res.adminId).toBeTruthy();
    const { admins, challenges } = await t.run(async (ctx) => ({
      admins: await ctx.db.query('adminUsers').collect(),
      challenges: await ctx.db.query('webauthnRegistrationChallenges').collect(),
    }));
    expect(admins.map((a) => a.username)).toContain('admin');
    expect(challenges).toHaveLength(1);
    expect(challenges[0]!.adminUserId).toBe(res.adminId);
  });
});

describe('registerBootstrapVerify', () => {
  test('re-checks the bootstrap lock (TOCTOU) and rejects when an admin exists', async () => {
    const t = convexTest(schema, modules);
    const { adminId } = await seedAdminWithCredential(t);
    await expect(
      t.action(internal.webauthn.registerBootstrapVerify, {
        bootstrapSecret: 'correct-secret',
        adminId,
        response: { id: 'x', rawId: 'x', response: {}, type: 'public-key' },
      }),
    ).rejects.toThrow(/Bootstrap closed/);
  });

  test('rejects when there is no valid registration challenge', async () => {
    const t = convexTest(schema, modules);
    // An admin row with no credential (abandoned bootstrap): lock is still open,
    // but there is no pending challenge to consume.
    const adminId = await t.run((ctx) =>
      ctx.db.insert('adminUsers', {
        username: 'admin',
        displayName: 'admin',
        isActive: true,
        updatedAt: Date.now(),
      }),
    );
    await expect(
      t.action(internal.webauthn.registerBootstrapVerify, {
        bootstrapSecret: 'correct-secret',
        adminId,
        response: { id: 'x', rawId: 'x', response: {}, type: 'public-key' },
      }),
    ).rejects.toThrow(/No valid challenge/);
  });

  test('happy path: a verified attestation inserts the credential (post-verify logic)', async () => {
    const t = convexTest(schema, modules);
    // Lock open (admin row, no credential yet) + a pending registration challenge.
    const adminId = await t.run(async (ctx) => {
      const id = await ctx.db.insert('adminUsers', {
        username: 'first',
        displayName: 'First',
        isActive: true,
        updatedAt: Date.now(),
      });
      await ctx.db.insert('webauthnRegistrationChallenges', {
        adminUserId: id,
        inviteId: null,
        challenge: 'stored-challenge',
        expiresAt: Date.now() + 60_000,
      });
      return id;
    });
    vi.mocked(verifyRegistrationResponse).mockResolvedValueOnce({
      verified: true,
      registrationInfo: {
        credential: {
          id: 'new-cred-id',
          publicKey: new Uint8Array([1, 2, 3, 4]),
          counter: 0,
          transports: [],
        },
        aaguid: 'aaguid-test',
      },
    } as unknown as Awaited<ReturnType<typeof verifyRegistrationResponse>>);

    const res = await t.action(internal.webauthn.registerBootstrapVerify, {
      bootstrapSecret: 'correct-secret',
      adminId,
      response: { id: 'new-cred-id', rawId: 'new-cred-id', response: {}, type: 'public-key' },
      deviceLabel: 'My Key',
    });
    expect(res.ok).toBe(true);
    const creds = await t.run(async (ctx) =>
      (await ctx.db.query('passkeyCredentials').collect()).filter((c) => c.adminUserId === adminId),
    );
    expect(creds).toHaveLength(1);
    expect(creds[0]!.credentialId).toBe('new-cred-id');
    expect(creds[0]!.counter).toBe(0);
    expect(creds[0]!.deviceLabel).toBe('My Key');
  });
});

describe('authenticateOptions (M4 anti-enumeration + throttle)', () => {
  test('an unknown username gets a deterministic fake credential (uniform shape, no oracle)', async () => {
    const t = convexTest(schema, modules);
    const res = await t.action(internal.webauthn.authenticateOptions, { username: 'ghost' });
    expect(typeof res.options.challenge).toBe('string');
    expect(typeof res.challengeId).toBe('string');
    // One fake id, indistinguishable in shape from a real credential id
    // (base64url, no padding, at a size real authenticators mint)…
    const fake = res.options.allowCredentials?.map((c) => c.id) ?? [];
    expect(fake).toHaveLength(1);
    expect(fake[0]).toMatch(/^[A-Za-z0-9_-]+$/);
    expect([22, 27, 43, 86]).toContain(fake[0]!.length);
    // …deterministic across probes (a real admin's ids are stable too)…
    const again = await t.action(internal.webauthn.authenticateOptions, { username: 'ghost' });
    expect(again.options.allowCredentials?.map((c) => c.id)).toEqual(fake);
    // …but distinct per username (no cross-username correlation).
    const other = await t.action(internal.webauthn.authenticateOptions, { username: 'phantom' });
    expect(other.options.allowCredentials?.map((c) => c.id)).not.toEqual(fake);
    // The stored challenge is not tied to any admin (no existence leak).
    const row = await t.run(async (ctx) =>
      (await ctx.db.query('webauthnAuthChallenges').collect()).find(
        (r) => r.challengeId === res.challengeId,
      ),
    );
    expect(row?.adminUserId).toBeUndefined();
  });

  test('usernameless: no username yields discoverable options (no allowCredentials), admin-blind challenge', async () => {
    const t = convexTest(schema, modules);
    await seedAdminWithCredential(t, 'admin', 'cred-1');
    // The default sign-in flow: omit the username entirely. The authenticator
    // picks from its resident passkeys, so the server sends no allowCredentials
    // hint and the challenge is not tied to any admin (verify resolves the admin
    // from the chosen credential).
    const res = await t.action(internal.webauthn.authenticateOptions, {});
    expect(typeof res.options.challenge).toBe('string');
    expect(typeof res.challengeId).toBe('string');
    expect(res.options.allowCredentials ?? []).toHaveLength(0);
    const row = await t.run(async (ctx) =>
      (await ctx.db.query('webauthnAuthChallenges').collect()).find(
        (r) => r.challengeId === res.challengeId,
      ),
    );
    expect(row?.adminUserId).toBeUndefined();
  });

  test('a known admin (username fallback) yields the same shape but with its credentials listed', async () => {
    const t = convexTest(schema, modules);
    await seedAdminWithCredential(t, 'admin', 'cred-1');
    const res = await t.action(internal.webauthn.authenticateOptions, { username: 'admin' });
    // Same response shape as the unknown case (options + challengeId)...
    expect(typeof res.options.challenge).toBe('string');
    expect(typeof res.challengeId).toBe('string');
    // ...but allowCredentials now lists the admin's credential.
    expect(res.options.allowCredentials?.map((c) => c.id)).toContain('cred-1');
  });

  test('throttles per IP once the policy window cap is reached', async () => {
    const t = convexTest(schema, modules);
    const ipHash = await hmacSha256Hex(IP_SALT, '203.0.113.9');
    await t.run((ctx) =>
      ctx.db.insert('rateLimits', {
        bucket: `admin.auth.ip:${ipHash}`,
        count: 20, // at the cap (policy max 20)
        expiresAt: Date.now() + 3_600_000,
      }),
    );
    await expect(
      t.action(internal.webauthn.authenticateOptions, { username: 'admin', ip: '203.0.113.9' }),
    ).rejects.toThrow(/Too many sign-in attempts/);
  });

  test('the throttle is policy-driven (an admin override changes the cap)', async () => {
    const t = convexTest(schema, modules);
    await t.run((ctx) =>
      ctx.db.insert('appSettings', {
        key: 'ratelimit.admin.auth.ip',
        value: JSON.stringify({ max: 1, windowMs: 3_600_000, enabled: true }),
        updatedAt: Date.now(),
      }),
    );
    const ip = '203.0.113.10';
    await t.action(internal.webauthn.authenticateOptions, { ip });
    await expect(t.action(internal.webauthn.authenticateOptions, { ip })).rejects.toThrow(
      /Too many sign-in attempts/,
    );
  });
});

describe('bootstrapInsertCredential (serializable TOCTOU claim)', () => {
  test('the first insert wins; a concurrent second claim is refused', async () => {
    const t = convexTest(schema, modules);
    const adminId = await t.run((ctx) =>
      ctx.db.insert('adminUsers', {
        username: 'op',
        displayName: 'Op',
        isActive: true,
        updatedAt: Date.now(),
      }),
    );
    const cred = {
      credentialId: 'cred-first',
      publicKey: 'pk',
      counter: 0,
      deviceLabel: 'key',
    };
    await t.mutation(internal.admins.bootstrapInsertCredential, { adminUserId: adminId, ...cred });
    // A second racing claim (same verify window) must lose, not mint a second admin.
    await expect(
      t.mutation(internal.admins.bootstrapInsertCredential, {
        adminUserId: adminId,
        ...cred,
        credentialId: 'cred-second',
      }),
    ).rejects.toThrow(/already exists/i);
    expect(await t.run((ctx) => ctx.db.query('passkeyCredentials').collect())).toHaveLength(1);
  });
});

describe('authenticateVerify', () => {
  test('rejects an invalid or expired challenge id', async () => {
    const t = convexTest(schema, modules);
    await expect(
      t.action(internal.webauthn.authenticateVerify, {
        ...binding,
        challengeId: 'does-not-exist',
        response: { id: 'cred-1', rawId: 'cred-1', response: {}, type: 'public-key' },
      }),
    ).rejects.toThrow(/Invalid or expired challenge/);
  });

  test('rejects an unknown credential after consuming a valid challenge', async () => {
    const t = convexTest(schema, modules);
    await t.run((ctx) =>
      ctx.db.insert('webauthnAuthChallenges', {
        challengeId: 'ch-1',
        challenge: 'a-fake-challenge',
        expiresAt: Date.now() + 60_000,
      }),
    );
    await expect(
      t.action(internal.webauthn.authenticateVerify, {
        ...binding,
        challengeId: 'ch-1',
        response: { id: 'unregistered-cred', rawId: 'x', response: {}, type: 'public-key' },
      }),
    ).rejects.toThrow(/Unknown credential/);
    // The challenge is single-use: it was consumed before the credential lookup.
    const row = await t.run(async (ctx) =>
      (await ctx.db.query('webauthnAuthChallenges').collect()).find(
        (r) => r.challengeId === 'ch-1',
      ),
    );
    expect(row?.consumedAt).toBeTypeOf('number');
  });

  test.each([
    ['both fields', {}],
    ['public key', { fsPopAlg: binding.popAlg }],
    ['algorithm', { fsPopPub: binding.popPublicKey }],
  ] as const)('rejects a verify request missing %s', async (_, fields) => {
    const t = convexTest(schema, modules);
    const res = await t.fetch('/api/admin/auth/authenticate/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        challengeId: 'ch-auth',
        response: signedAssertion('admin'),
        ...fields,
      }),
    });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: { code: 'validation' } });
    expect(res.headers.get('set-cookie')).toBeNull();
    expect(await t.run((ctx) => ctx.db.query('sessions').collect())).toHaveLength(0);
  });

  test.each(['original', 'changed key', 'changed algorithm', 'bare nonce'] as const)(
    'checks the admin signing-key binding: %s',
    async (input) => {
      vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', 'test-admin-signing-key');
      const t = convexTest(schema, modules);
      const { adminId } = await seedAdminWithCredential(t, 'admin', 'cred-1');
      await t.run((ctx) =>
        ctx.db.insert('webauthnAuthChallenges', {
          challengeId: 'ch-auth',
          // For the legacy case, the fixture signed the stored nonce directly.
          challenge: input === 'bare nonce' ? passkeyExamples.admin.challenge : passkeyNonce,
          expiresAt: Date.now() + 60_000,
        }),
      );
      const result = t.action(internal.webauthn.authenticateVerify, {
        challengeId: 'ch-auth',
        response: signedAssertion('admin'),
        popPublicKey:
          input === 'changed key' ? passkeyExamples.admin.alternatePub : binding.popPublicKey,
        popAlg: input === 'changed algorithm' ? 'EdDSA' : binding.popAlg,
      });
      if (input !== 'original') {
        await expect(result).rejects.toThrow(
          input === 'changed algorithm' ? /key or algorithm/i : /challenge/i,
        );
        expect(await t.run((ctx) => ctx.db.query('sessions').collect())).toHaveLength(0);
        return;
      }
      const res = await result;
      expect(res.ok).toBe(true);
      expect(res.username).toBe('admin');
      expect(typeof res.signedCookieValue).toBe('string');
      // The counter advanced to the verifier's value + an admin session row minted.
      const cred = await t.run(async (ctx) =>
        (await ctx.db.query('passkeyCredentials').collect()).find(
          (c) => c.credentialId === 'cred-1',
        ),
      );
      expect(cred?.counter).toBe(7);
      const sessions = await t.run(async (ctx) =>
        (await ctx.db.query('sessions').collect()).filter(
          (s) => s.kind === 'admin' && s.adminUserId === adminId,
        ),
      );
      expect(sessions).toHaveLength(1);
      expect(sessions[0]).toMatchObject({ ...binding, popSessionToken: res.popSessionToken });
      expect(res.popSessionToken).toMatch(/^[0-9a-f]{32}$/);
    },
  );
});

describe('createInvite (multi-admin onboarding)', () => {
  async function seedCreator(t: T): Promise<Id<'adminUsers'>> {
    return t.run((ctx) =>
      ctx.db.insert('adminUsers', {
        username: 'root',
        displayName: 'Root',
        isActive: true,
        updatedAt: Date.now(),
      }),
    );
  }

  test('mints an invite for a new admin and returns a one-time token (stored hashed)', async () => {
    const t = convexTest(schema, modules);
    const creator = await seedCreator(t);
    const res = await t.action(internal.webauthn.createInvite, {
      username: 'alex',
      createdByAdminId: creator,
    });
    expect(res.inviteToken).toMatch(/^[0-9a-f]{64}$/);
    expect(res.username).toBe('alex');
    const { admins, invites } = await t.run(async (ctx) => ({
      admins: await ctx.db.query('adminUsers').collect(),
      invites: await ctx.db.query('adminInvites').collect(),
    }));
    expect(admins.map((a) => a.username)).toContain('alex');
    expect(invites).toHaveLength(1);
    // Only the hash is persisted — never the raw token.
    expect(invites[0]!.tokenHash).toBe(
      await sha256Hex(`admin-invite-fragment-v1:${res.inviteToken}`),
    );
    expect(invites[0]!.tokenHash).not.toBe(res.inviteToken);
  });

  test('reissuing an invite retires the old link and requires fresh options', async () => {
    const t = convexTest(schema, modules);
    const createdByAdminId = await seedCreator(t);
    const issue = (username: string) =>
      t.action(internal.webauthn.createInvite, { username, createdByAdminId });
    const old = await issue('alex');
    const other = await issue('another');
    await t.action(internal.webauthn.registerInviteOptions, { invite: old.inviteToken });
    const current = await issue('alex');
    await expect(
      t.action(internal.webauthn.registerInviteOptions, { invite: old.inviteToken }),
    ).rejects.toThrow(/Invalid or expired invite/);
    await expect(
      t.action(internal.webauthn.registerInviteVerify, { invite: old.inviteToken, response: {} }),
    ).rejects.toThrow(/Invalid or expired invite/);
    await expect(
      t.action(internal.webauthn.registerInviteVerify, {
        invite: current.inviteToken,
        response: {},
      }),
    ).rejects.toThrow(/No valid challenge/);
    for (const invite of [current.inviteToken, other.inviteToken]) {
      expect(
        (await t.action(internal.webauthn.registerInviteOptions, { invite })).options.challenge,
      ).toBeTruthy();
    }
  });

  test('rejects a username that already has a registered passkey', async () => {
    const t = convexTest(schema, modules);
    const creator = await seedCreator(t);
    await seedAdminWithCredential(t, 'taken', 'cred-x');
    await expect(
      t.action(internal.webauthn.createInvite, { username: 'taken', createdByAdminId: creator }),
    ).rejects.toThrow(/already has a registered admin/);
  });

  test("refuses the automation tokens' username, however it is spelled", async () => {
    const t = convexTest(schema, modules);
    const creator = await seedCreator(t);
    for (const username of ['automation', ' Automation ', 'AUTOMATION']) {
      await expect(
        t.action(internal.webauthn.createInvite, { username, createdByAdminId: creator }),
      ).rejects.toThrow(/reserved/);
    }
    // The insert itself refuses too (the row automation tokens are minted under).
    const automation = await t.mutation(internal.admins.upsertByUsername, {
      username: 'automation',
      displayName: 'Automation (service)',
    });
    await expect(
      t.mutation(internal.admins.insertInvite, {
        adminUserId: automation,
        tokenHash: 'h',
        tokenPrefix: 'p',
        createdByAdminId: creator,
        ttlMs: 60_000,
      }),
    ).rejects.toThrow(/reserved/);
    expect(await t.run((ctx) => ctx.db.query('adminInvites').collect())).toHaveLength(0);
  });
});

describe('registerInviteOptions / registerInviteVerify (invite gating)', () => {
  async function seedInvite(
    t: T,
    opts: { token?: string; expired?: boolean; consumed?: boolean; legacy?: boolean } = {},
  ): Promise<{ adminUserId: Id<'adminUsers'>; inviteId: Id<'adminInvites'>; token: string }> {
    const token = opts.token ?? 'a'.repeat(64);
    const adminUserId = await t.run((ctx) =>
      ctx.db.insert('adminUsers', {
        username: 'alex',
        displayName: 'Alex',
        isActive: true,
        updatedAt: Date.now(),
      }),
    );
    const tokenHash = await sha256Hex(opts.legacy ? token : `admin-invite-fragment-v1:${token}`);
    const inviteId = await t.run((ctx) =>
      ctx.db.insert('adminInvites', {
        adminUserId,
        tokenHash,
        tokenPrefix: token.slice(0, 8),
        createdByAdminId: adminUserId,
        expiresAt: opts.expired ? Date.now() - 1000 : Date.now() + 3_600_000,
        consumedAt: opts.consumed ? Date.now() : undefined,
        updatedAt: Date.now(),
      }),
    );
    await t.run((ctx) => ctx.db.patch(adminUserId, { pendingInviteId: inviteId }));
    return { adminUserId, token, inviteId };
  }

  const credential = { credentialId: 'fixture-key', publicKey: 'fixture-public-key', counter: 0 };

  test('overlapping first-enrollment commits accept only the current invite once', async () => {
    const t = convexTest(schema, modules);
    const { adminUserId, inviteId: old } = await seedInvite(t);
    const replacement = await t.action(internal.webauthn.createInvite, {
      username: 'alex',
      createdByAdminId: adminUserId,
    });
    const grant = await t.query(internal.admins.inviteByTokenHash, {
      tokenHash: await sha256Hex(`admin-invite-fragment-v1:${replacement.inviteToken}`),
    });
    expect(grant).not.toBeNull();
    const current = grant!.inviteId;
    const claim = (inviteId: Id<'adminInvites'>, credentialId: string) =>
      t.mutation(internal.admins.enrollWithInvite, {
        inviteId,
        credential: { ...credential, credentialId },
      });
    const [earlier, ...latest] = await Promise.allSettled([
      claim(old, 'old'),
      claim(current, 'current-a'),
      claim(current, 'current-b'),
    ]);
    expect(earlier.status).toBe('rejected');
    expect(latest.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(await t.run((ctx) => ctx.db.query('passkeyCredentials').collect())).toMatchObject([
      { adminUserId, credentialId: expect.stringMatching(/^current-/) },
    ]);
    await expect(claim(old, 'after-enrollment')).rejects.toThrow(/Invalid or expired invite/);
    expect((await t.run((ctx) => ctx.db.get(adminUserId)))?.pendingInviteId).toBeUndefined();
    expect((await t.run((ctx) => ctx.db.get(current)))?.consumedAt).toEqual(expect.any(Number));
    expect(await t.run((ctx) => ctx.db.query('auditLog').collect())).toMatchObject([
      { action: 'admin.invite.created' },
      { action: 'admin.invite.redeemed', actorId: adminUserId },
    ]);
  });

  test('pre-upgrade links stay retired for a credential-less target until an operator reissues', async () => {
    const t = convexTest(schema, modules);
    const { token, inviteId, adminUserId } = await seedInvite(t);
    // A prior deployment could leave an unconsumed sibling after enrollment
    // and last-passkey revocation. There is no recorded grant in that database.
    await t.run((ctx) => ctx.db.patch(adminUserId, { pendingInviteId: undefined }));
    await expect(
      t.action(internal.webauthn.registerInviteOptions, { invite: token }),
    ).rejects.toThrow(/Invalid or expired invite/);
    await expect(
      t.mutation(internal.admins.enrollWithInvite, { inviteId, credential }),
    ).rejects.toThrow(/Invalid or expired invite/);
    expect(await t.query(internal.admins.listAdminsWithCounts, {})).toMatchObject([
      { pendingInvite: false },
    ]);
    const fresh = await t.action(internal.webauthn.createInvite, {
      username: 'alex',
      createdByAdminId: adminUserId,
    });
    expect(await t.query(internal.admins.listAdminsWithCounts, {})).toMatchObject([
      { pendingInvite: true },
    ]);
    const allowed = await t.query(internal.admins.inviteByTokenHash, {
      tokenHash: await sha256Hex(`admin-invite-fragment-v1:${fresh.inviteToken}`),
    });
    await expect(
      t.mutation(internal.admins.enrollWithInvite, { inviteId: allowed!.inviteId, credential }),
    ).resolves.toEqual({ ok: true, username: 'alex' });
  });

  test('the final commit rechecks expiry and existing enrollment', async () => {
    const t = convexTest(schema, modules);
    const { inviteId, token, adminUserId } = await seedInvite(t);
    await t.action(internal.webauthn.registerInviteOptions, { invite: token });
    const claim = () => t.mutation(internal.admins.enrollWithInvite, { inviteId, credential });
    await t.run((ctx) => ctx.db.patch(inviteId, { expiresAt: Date.now() - 1 }));
    await expect(claim()).rejects.toThrow(/Invalid or expired invite/);
    await t.run(async (ctx) => {
      await ctx.db.patch(inviteId, { expiresAt: Date.now() + 60_000 });
      await ctx.db.insert('passkeyCredentials', {
        ...credential,
        adminUserId,
        credentialId: 'existing',
      });
    });
    await expect(claim()).rejects.toThrow(/Invalid or expired invite/);
    await expect(
      t.action(internal.webauthn.registerInviteOptions, { invite: token }),
    ).rejects.toThrow(/Invalid or expired invite/);
    expect(await t.run((ctx) => ctx.db.query('passkeyCredentials').collect())).toHaveLength(1);
  });

  test('a credential collision rolls back redemption and the invite can be retried', async () => {
    const t = convexTest(schema, modules);
    const { inviteId } = await seedInvite(t);
    await seedAdminWithCredential(t, 'another', credential.credentialId);
    await expect(
      t.mutation(internal.admins.enrollWithInvite, { inviteId, credential }),
    ).rejects.toThrow(/collision/);
    expect((await t.run((ctx) => ctx.db.get(inviteId)))?.consumedAt).toBeUndefined();
    await expect(
      t.mutation(internal.admins.enrollWithInvite, {
        inviteId,
        credential: { ...credential, credentialId: 'retry' },
      }),
    ).resolves.toEqual({ ok: true, username: 'alex' });
  });

  test('bootstrap cannot consume an invitation challenge for the same admin', async () => {
    const t = convexTest(schema, modules);
    const { adminUserId, token } = await seedInvite(t);
    await t.action(internal.webauthn.registerInviteOptions, { invite: token });
    await expect(
      t.action(internal.webauthn.registerBootstrapVerify, {
        bootstrapSecret: 'correct-secret',
        adminId: adminUserId,
        response: {},
      }),
    ).rejects.toThrow(/No valid challenge/);
  });

  test('options: an invalid invite is rejected', async () => {
    const t = convexTest(schema, modules);
    await expect(
      t.action(internal.webauthn.registerInviteOptions, { invite: 'not-a-real-token' }),
    ).rejects.toThrow(/Invalid or expired invite/);
  });

  test('options: a valid invite returns registration options + stores a challenge', async () => {
    const t = convexTest(schema, modules);
    const { adminUserId, token } = await seedInvite(t);
    const res = await t.action(internal.webauthn.registerInviteOptions, { invite: token });
    expect(typeof res.options.challenge).toBe('string');
    const challenges = await t.run((ctx) =>
      ctx.db
        .query('webauthnRegistrationChallenges')
        .withIndex('by_admin_expires', (q) => q.eq('adminUserId', adminUserId))
        .collect(),
    );
    expect(challenges).toHaveLength(1);
  });

  test('a sealed verification registers the credential and consumes the invite once', async () => {
    const t = convexTest(schema, modules);
    const { token, adminUserId } = await seedInvite(t);
    const { options } = await t.action(internal.webauthn.registerInviteOptions, { invite: token });
    const seed = new Uint8Array(32).fill(5);
    vi.stubEnv('FS_SERVER_HPKE_SK', bytesToB64Url(seed));
    const { publicKey } = await serverKeyPairFromSeed(seed);
    const path = '/api/admin/auth/register/verify';
    const response = { id: 'invite-key', rawId: 'invite-key', type: 'public-key', response: {} };
    const prepared = await clientPrepareRequest({
      serverPub: publicKey,
      serverKid: await kidFromPublicKey(await serializePublicKey(publicKey)),
      method: 'POST',
      path,
      policy: routePolicy(path, 'POST')!,
      bodyObj: { invite: token, response, deviceLabel: 'My key' },
    });
    vi.mocked(verifyRegistrationResponse).mockResolvedValueOnce({
      verified: true,
      registrationInfo: {
        credential: { id: 'invite-key', publicKey: new Uint8Array([1, 2, 3]), counter: 0 },
        aaguid: 'test-aaguid',
      },
    } as Awaited<ReturnType<typeof verifyRegistrationResponse>>);
    const submit = () =>
      t.fetch(path, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(prepared.body),
      });
    const res = await submit();
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, username: 'alex' });
    expect(verifyRegistrationResponse).toHaveBeenCalledWith(
      expect.objectContaining({ response, expectedChallenge: options.challenge }),
    );
    expect((await submit()).status).toBe(403);
    expect(await t.run((ctx) => ctx.db.query('passkeyCredentials').collect())).toMatchObject([
      { adminUserId, credentialId: 'invite-key', deviceLabel: 'My key' },
    ]);
  });

  test('a still-live legacy query token cannot authorize either registration step', async () => {
    const t = convexTest(schema, modules);
    const { token } = await seedInvite(t, { legacy: true });
    await expect(
      t.action(internal.webauthn.registerInviteOptions, { invite: token }),
    ).rejects.toThrow(/Invalid or expired invite/);
    await expect(
      t.action(internal.webauthn.registerInviteVerify, { invite: token, response: {} }),
    ).rejects.toThrow(/Invalid or expired invite/);
  });

  test('options: an expired invite is rejected', async () => {
    const t = convexTest(schema, modules);
    const { token } = await seedInvite(t, { expired: true });
    await expect(
      t.action(internal.webauthn.registerInviteOptions, { invite: token }),
    ).rejects.toThrow(/Invalid or expired invite/);
  });

  test('options: a consumed invite is rejected', async () => {
    const t = convexTest(schema, modules);
    const { token } = await seedInvite(t, { consumed: true });
    await expect(
      t.action(internal.webauthn.registerInviteOptions, { invite: token }),
    ).rejects.toThrow(/Invalid or expired invite/);
  });

  test('verify: an invalid invite is rejected', async () => {
    const t = convexTest(schema, modules);
    await expect(
      t.action(internal.webauthn.registerInviteVerify, { invite: 'nope', response: {} }),
    ).rejects.toThrow(/Invalid or expired invite/);
  });

  test('verify: a valid invite with no pending challenge fails before any crypto', async () => {
    const t = convexTest(schema, modules);
    const { token } = await seedInvite(t);
    await expect(
      t.action(internal.webauthn.registerInviteVerify, {
        invite: token,
        response: { id: 'x', rawId: 'x', response: {}, type: 'public-key' },
      }),
    ).rejects.toThrow(/No valid challenge/);
  });
});

// The cryptographic happy-path (a genuine attestation/assertion passing
// @simplewebauthn verification, the counter bump, the session mint + signed
// cookie) requires a real or virtual authenticator and belongs in an e2e
// browser test, not convex-test.
test.todo('e2e: full passkey registration + authentication happy-path with a real authenticator');

describe('passkey ceremonies run in V8', () => {
  // Vitest's edge-runtime environment still defines Buffer, so the tests above
  // would pass with a Node global back in these modules; Convex's isolate has no
  // Buffer, and `"use node"` would move them back into the backend's process.
  const sources = import.meta.glob<string>(['./webauthn.ts', './memberWebauthn.ts'], {
    query: '?raw',
    import: 'default',
    eager: true,
  });

  test.each(['./webauthn.ts', './memberWebauthn.ts'])('%s has no "use node" and no Buffer', (f) => {
    const src = sources[f]!;
    expect(src).toBeTruthy();
    expect(src).not.toMatch(/^\s*['"]use node['"]/m);
    expect(src).not.toMatch(/\bBuffer\s*\./);
  });
});

describe('real passkeys (software authenticator, real verifier)', () => {
  const ORIGIN = 'http://localhost:5173';

  test.each(['ES256', 'RS256', 'EdDSA'] as const)(
    '%s: none-attestation bootstrap, sign-in bumps the counter, a tampered signature is refused',
    async (alg) => {
      vi.stubEnv('ADMIN_SESSION_SIGNING_KEY', 'test-admin-signing-key');
      const t = convexTest(schema, modules);
      const authenticator = await createSoftAuthenticator(alg);

      const { options, adminId } = await t.action(internal.webauthn.registerBootstrapOptions, {
        bootstrapSecret: 'correct-secret',
        username: 'first',
      });
      expect(options.pubKeyCredParams.map((p) => p.alg)).toContain(COSE_ALG[alg]);
      expect(options.attestation).toBe('none');
      await expect(
        t.action(internal.webauthn.registerBootstrapVerify, {
          bootstrapSecret: 'correct-secret',
          adminId,
          response: await authenticator.register(options, ORIGIN),
          deviceLabel: 'Soft key',
        }),
      ).resolves.toEqual({ ok: true });
      const stored = async () =>
        t.run(async (ctx) =>
          (await ctx.db.query('passkeyCredentials').collect()).find(
            (c) => c.credentialId === authenticator.credentialId,
          ),
        );
      // Stored as the authenticator's COSE key in standard base64, counter 0.
      expect(await stored()).toMatchObject({
        adminUserId: adminId,
        publicKey: authenticator.cosePublicKeyBase64,
        counter: 0,
        deviceLabel: 'Soft key',
      });

      const signIn = async (tamper = false) => {
        const { options, challengeId } = await t.action(internal.webauthn.authenticateOptions, {});
        const challenge = await passkeyChallenge(
          'admin',
          options.challenge,
          binding.popPublicKey,
          binding.popAlg,
        );
        const response = await authenticator.assert(challenge, 'localhost', ORIGIN);
        return t.action(internal.webauthn.authenticateVerify, {
          ...binding,
          challengeId,
          response: tamper ? tamperSignature(response) : response,
        });
      };
      const adminSessions = () =>
        t.run(async (ctx) =>
          (await ctx.db.query('sessions').collect()).filter((s) => s.kind === 'admin'),
        );

      await expect(signIn(true)).rejects.toThrow();
      expect(await adminSessions()).toHaveLength(0);
      expect((await stored())?.counter).toBe(0);

      const first = await signIn();
      expect(first).toMatchObject({ ok: true, username: 'first' });
      const afterFirst = authenticator.nextCounter - 1;
      expect((await stored())?.counter).toBe(afterFirst);

      await signIn();
      expect((await stored())?.counter).toBe(afterFirst + 1);
      expect(await adminSessions()).toHaveLength(2);
    },
  );
});
