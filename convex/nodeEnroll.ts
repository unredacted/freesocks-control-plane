/**
 * The one-line node installer's enrollment codes (docs/servers.md "Installing a
 * node with one line"). An admin makes a code on Add a node ("On the machine");
 * the installer on the machine trades it, once, for the node role's own token.
 *
 *   mintCode  an admin's code for one backend + mode + node name (+ ACME email,
 *             public address); replaces an unused older code for that name
 *   status    the dialog's view of a code: waiting, used or expired
 *   consume   the exchange: look the code up, mark it used and mint the token in
 *             ONE transaction, so of two exchanges at once exactly one wins
 *   sweep     the daily retention sweep, 7 days after a code expired (and the
 *             node tokens a renewal replaced, convex/nodeTokens.ts)
 *
 * Only the code's peppered hash is stored (lib/nodeEnrollCode.ts). The token is
 * the one "With Ansible" mints: `admin:edges:register` bound to this backend and
 * node name, minted in the name of the admin who made the code
 * (apiTokens.insertApiToken, audited `admin.token.mint` like every mint).
 */
import { ConvexError, v } from 'convex/values';
import { internalAction, internalMutation, internalQuery } from './_generated/server';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { insertApiToken } from './apiTokens';
import { NODE_TOKEN_TTL_MS, sweepReplacedTokens } from './nodeTokens';
import { modeOf } from './backendSetup';
import { recordHeartbeat } from './cronHeartbeat';
import { readySetup } from './nodeIntents';
import { writeAuditLog } from './lib/audit';
import {
  ENROLL_CODE_KEEP_MS,
  ENROLL_CODE_TTL_MS,
  enrollPepper,
  generateNodeEnrollCode,
  nodeEnrollCodeHash,
} from './lib/nodeEnrollCode';
import { resolveServerConfig } from './lib/serverConfig';

const REGISTER_SCOPE = 'admin:edges:register';
/** The node role's rule for a node name: it never rewrites one, so FCP refuses first. */
const NODE_NAME = /^(?=.{3,30}$)[a-z0-9]+(?:-[a-z0-9]+)*$/;
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const EMAIL = /^[^\s@]{1,64}@[^\s@]+\.[^\s@]+$/;
const SWEEP_PAGE = 500;
const MAX_DRAIN_ROUNDS = 50;

const refuse = (code: string, message: string): never => {
  throw new ConvexError({ code, message });
};

/** The installer token's name on Tokens. */
export const installerTokenName = (nodeName: string, backendName: string) =>
  `Node role: ${nodeName} on ${backendName} (installer)`;

/**
 * Make a code: the action draws it (CSPRNG) and hashes it, `insertCode` checks
 * and stores the hash. Answers the plaintext ONCE; it is never stored.
 */
export const mintCode = internalAction({
  args: {
    slug: v.string(),
    mode: v.string(),
    name: v.string(),
    acmeEmail: v.optional(v.string()),
    publicAddress: v.optional(v.string()),
    adminUserId: v.id('adminUsers'),
  },
  handler: async (ctx, a): Promise<{ id: string; code: string; expiresAt: string }> => {
    const pepper = enrollPepper();
    if (!pepper) return refuse('node_enroll.unavailable', 'This FCP cannot make install codes');
    for (let attempt = 0; ; attempt++) {
      const code = generateNodeEnrollCode();
      try {
        const { id, expiresAt } = await ctx.runMutation(internal.nodeEnroll.insertCode, {
          ...a,
          codeHash: await nodeEnrollCodeHash(pepper, code),
        });
        return { id, code, expiresAt: new Date(expiresAt).toISOString() };
      } catch (err) {
        // A refusal is final; only a hash collision is drawn again.
        if (err instanceof ConvexError || attempt === 2) throw err;
      }
    }
  },
});

export const insertCode = internalMutation({
  args: {
    slug: v.string(),
    mode: v.string(),
    name: v.string(),
    acmeEmail: v.optional(v.string()),
    publicAddress: v.optional(v.string()),
    codeHash: v.string(),
    adminUserId: v.id('adminUsers'),
  },
  handler: async (ctx, a): Promise<{ id: Id<'nodeEnrollCodes'>; expiresAt: number }> => {
    const server = await ctx.db
      .query('backendServers')
      .withIndex('by_slug', (q) => q.eq('slug', a.slug))
      .unique();
    if (!server) return refuse('not_found', 'Backend server not found');
    const cfg = await resolveServerConfig(ctx.db);
    if (!cfg.manage.enabled)
      refuse('servers.manage_disabled', 'Server changes are switched off in Servers settings');
    const setup = await readySetup(ctx, server._id);
    if (!setup) return refuse('servers.panel_not_set_up', 'Set up this backend in Servers first');
    const mode = modeOf(setup, a.mode);
    if (!mode?.transport)
      refuse('servers.mode_unknown', `This backend is not set up for a mode "${a.mode}"`);
    const name = a.name.trim();
    if (!NODE_NAME.test(name))
      refuse('validation', 'A node name is 3 to 30 lowercase letters and digits, single hyphens');
    const email = a.acmeEmail?.trim() || undefined;
    if (email !== undefined) {
      if (mode!.shape.transport !== 'ws')
        refuse('validation', 'Only a WebSocket node takes a certificate email');
      if (email.length > 254 || !EMAIL.test(email)) refuse('validation', 'That email looks wrong');
    }
    const address = a.publicAddress?.trim() || undefined;
    if (address !== undefined && !IPV4.test(address))
      refuse('validation', 'A public address is an IPv4 address');

    // A code is 40 random bits: a hash already stored is a collision, retried with a new code.
    const clash = await ctx.db
      .query('nodeEnrollCodes')
      .withIndex('by_code_hash', (q) => q.eq('codeHash', a.codeHash))
      .first();
    if (clash) throw new Error('enroll code collision');

    // A new code for this name replaces an unused older one.
    const older = await ctx.db
      .query('nodeEnrollCodes')
      .withIndex('by_server_name', (q) => q.eq('backendServerId', server._id).eq('nodeName', name))
      .collect();
    for (const row of older) if (row.usedAt === undefined) await ctx.db.delete(row._id);

    const expiresAt = Date.now() + ENROLL_CODE_TTL_MS;
    const id = await ctx.db.insert('nodeEnrollCodes', {
      codeHash: a.codeHash,
      backendServerId: server._id,
      mode: a.mode,
      nodeName: name,
      ...(email ? { acmeEmail: email } : {}),
      ...(address ? { publicAddress: address } : {}),
      createdByAdminId: a.adminUserId,
      expiresAt,
    });
    await writeAuditLog(ctx, {
      actorType: 'admin',
      actorId: a.adminUserId,
      action: 'admin.node_enroll_code.mint',
      targetType: 'backend_server',
      targetId: server._id,
      payload: {
        backendSlug: server.slug,
        name,
        mode: a.mode,
        withEmail: email !== undefined,
        withAddress: address !== undefined,
      },
    });
    return { id, expiresAt };
  },
});

export type EnrollCodeState = 'waiting' | 'used' | 'expired';

/** The dialog's view of one code on this backend (null when gone or under another backend). */
export const status = internalQuery({
  args: { slug: v.string(), id: v.string() },
  handler: async (ctx, { slug, id }) => {
    const codeId = ctx.db.normalizeId('nodeEnrollCodes', id);
    if (!codeId) return null;
    const row = await ctx.db.get(codeId);
    if (!row) return null;
    const server = await ctx.db.get(row.backendServerId);
    if (!server || server.slug !== slug) return null;
    const state: EnrollCodeState =
      row.usedAt !== undefined ? 'used' : row.expiresAt <= Date.now() ? 'expired' : 'waiting';
    return {
      id: row._id as string,
      name: row.nodeName,
      mode: row.mode,
      state,
      expiresAt: new Date(row.expiresAt).toISOString(),
      usedAt: row.usedAt !== undefined ? new Date(row.usedAt).toISOString() : null,
    };
  },
});

export type ConsumeResult =
  | { ok: false; code: 'node_enroll.unknown' | 'node_enroll.used' | 'node_enroll.expired' }
  | {
      ok: true;
      backendSlug: string;
      mode: string;
      nodeName: string;
      acmeEmail: string | null;
      publicAddress: string | null;
    };

/**
 * The exchange, in one transaction: a code that is unknown, used or expired (in
 * that order) is refused and nothing is written; otherwise the token is minted
 * (the action made its secret) and the code marked used. Two exchanges at once
 * conflict on the code row and Convex runs them one after the other, so the
 * second reads `usedAt` and is refused.
 */
export const consume = internalMutation({
  args: { codeHash: v.string(), tokenHash: v.string(), tokenPrefix: v.string() },
  handler: async (ctx, a): Promise<ConsumeResult> => {
    const row = await ctx.db
      .query('nodeEnrollCodes')
      .withIndex('by_code_hash', (q) => q.eq('codeHash', a.codeHash))
      .first();
    const server = row ? await ctx.db.get(row.backendServerId) : null;
    if (!row || !server) return { ok: false, code: 'node_enroll.unknown' };
    if (row.usedAt !== undefined) return { ok: false, code: 'node_enroll.used' };
    if (row.expiresAt <= Date.now()) return { ok: false, code: 'node_enroll.expired' };
    // A code made by an admin who has since been deactivated is dead: the
    // exchange would mint a node credential in their name.
    if (!(await ctx.db.get(row.createdByAdminId))?.isActive)
      return { ok: false, code: 'node_enroll.unknown' };
    const tokenId = await insertApiToken(ctx, {
      name: installerTokenName(row.nodeName, server.name),
      tokenHash: a.tokenHash,
      tokenPrefix: a.tokenPrefix,
      createdByAdminId: row.createdByAdminId,
      scopes: [REGISTER_SCOPE],
      subjectType: 'service',
      // Each role run renews it well before then (convex/nodeTokens.ts).
      expiresAt: Date.now() + NODE_TOKEN_TTL_MS,
      edgeRegistration: { backendServerIds: [server._id], nodeNames: [row.nodeName] },
    });
    await ctx.db.patch(row._id, { usedAt: Date.now(), tokenId });
    await writeAuditLog(ctx, {
      actorType: 'anonymous',
      action: 'admin.node_enroll_code.exchange',
      targetType: 'backend_server',
      targetId: server._id,
      payload: { backendSlug: server.slug, name: row.nodeName, mode: row.mode },
    });
    return {
      ok: true,
      backendSlug: server.slug,
      mode: row.mode,
      nodeName: row.nodeName,
      acmeEmail: row.acmeEmail ?? null,
      publicAddress: row.publicAddress ?? null,
    };
  },
});

/** Daily: drop codes 7 days after they expired, used or not (a bounded page, re-run to drain). */
export const sweep = internalMutation({
  args: { rounds: v.optional(v.number()) },
  handler: async (ctx, { rounds }) => {
    await recordHeartbeat(ctx, 'node-enroll-sweep');
    const old = await ctx.db
      .query('nodeEnrollCodes')
      .withIndex('by_expires', (q) => q.lt('expiresAt', Date.now() - ENROLL_CODE_KEEP_MS))
      .take(SWEEP_PAGE);
    for (const row of old) await ctx.db.delete(row._id);
    // Node tokens a renewal replaced, a while after (convex/nodeTokens.ts).
    const replaced = await sweepReplacedTokens(ctx, SWEEP_PAGE);
    if (old.length === SWEEP_PAGE || replaced === SWEEP_PAGE) {
      const n = rounds ?? 0;
      if (n >= MAX_DRAIN_ROUNDS) console.warn('[node-enroll-sweep] drain cap hit; rest next run');
      else await ctx.scheduler.runAfter(0, internal.nodeEnroll.sweep, { rounds: n + 1 });
    }
    return { removed: old.length, replacedTokens: replaced };
  },
});
