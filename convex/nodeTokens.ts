/**
 * A node's own token renews itself (docs/servers.md "The node's token").
 *
 * The one-line installer trades its code for a token that acts for that one
 * node (nodeEnroll.consume) and expires NODE_TOKEN_DAYS later. Each role run
 * calls POST `{slug}/nodes/by-name/{name}/token` with it:
 *
 *   younger than NODE_TOKEN_RENEW_AFTER_DAYS  nothing changes ({renewed: false})
 *   older                                     a successor is minted with the same
 *                                             name, scope, boundary and maker,
 *                                             expiring NODE_TOKEN_DAYS from now
 *
 * The old token keeps working until the successor's first use, then
 * NODE_TOKEN_OVERLAP_HOURS more (apiTokens.touchLastUsed cuts its expiry and
 * stamps `replacedAt`, `replacePredecessor` there). So a run that renews and dies before saving the new
 * token leaves the node on the old one; its next renewal drops the successor
 * nobody holds, so at most one unused successor exists. The daily sweep
 * (nodeEnroll.sweep) deletes a replaced token NODE_TOKEN_REPLACED_KEEP_DAYS
 * after it was replaced. Only a token acting for this one node renews: the
 * fleet token and a token for several nodes are refused.
 */
import { v } from 'convex/values';
import { internalMutation } from './_generated/server';
import type { MutationCtx } from './_generated/server';
import type { Doc, Id } from './_generated/dataModel';
import { insertApiToken } from './apiTokens';
import {
  NODE_TOKEN_DAYS,
  NODE_TOKEN_RENEW_AFTER_DAYS,
  NODE_TOKEN_REPLACED_KEEP_DAYS,
} from '../src/shared/tokenLifetime';

const DAY_MS = 86_400_000;
export const NODE_TOKEN_TTL_MS = NODE_TOKEN_DAYS * DAY_MS;
const RENEW_AFTER_MS = NODE_TOKEN_RENEW_AFTER_DAYS * DAY_MS;
const REPLACED_KEEP_MS = NODE_TOKEN_REPLACED_KEEP_DAYS * DAY_MS;
/** How many token ids a node intent remembers (the newest last). */
const NODE_TOKEN_IDS = 20;

/** A node intent's token list with `tokenId` appended (moved to the end if present). */
export function withToken(
  ids: Id<'apiTokens'>[] | undefined,
  tokenId: Id<'apiTokens'>,
): Id<'apiTokens'>[] {
  return [...(ids ?? []).filter((t) => t !== tokenId), tokenId].slice(-NODE_TOKEN_IDS);
}

/**
 * The token acts for this one node and nothing else: the register scope alone,
 * one backend, and names that are all this node's (its name, or one it had
 * before a rename: a rename adds the new name to the token's boundary and keeps
 * the old, lib/backend/nodeRename.ts).
 */
export function actsOnlyForNode(
  t: Doc<'apiTokens'>,
  node: Pick<Doc<'panelNodeIntents'>, 'backendServerId' | 'name' | 'formerNames'>,
): boolean {
  const b = t.edgeRegistration;
  const names = new Set([node.name, ...(node.formerNames ?? [])]);
  return (
    t.scopes.length === 1 &&
    t.scopes[0] === 'admin:edges:register' &&
    b?.backendServerIds.length === 1 &&
    b.backendServerIds[0] === node.backendServerId &&
    !!b.nodeNames?.length &&
    b.nodeNames.every((n) => names.has(n))
  );
}

export type RenewResult =
  | { ok: true; renewed: false; expiresAt: number | null }
  | { ok: true; renewed: true; expiresAt: number }
  | { ok: false; code: 'servers.token_not_renewable' | 'servers.token_replaced' | 'not_found' };

/** The renewal, in one transaction (the HTTP action made the successor's secret). */
export const renew = internalMutation({
  args: {
    tokenId: v.id('apiTokens'),
    intentId: v.id('panelNodeIntents'),
    tokenHash: v.string(),
    tokenPrefix: v.string(),
  },
  handler: async (ctx, a): Promise<RenewResult> => {
    const intent = await ctx.db.get(a.intentId);
    if (!intent) return { ok: false, code: 'not_found' };
    const t = await ctx.db.get(a.tokenId);
    if (!t || t.revokedAt || !actsOnlyForNode(t, intent))
      return { ok: false, code: 'servers.token_not_renewable' };
    // Its successor is in use: whoever still holds this one should not.
    if (t.replacedAt !== undefined) return { ok: false, code: 'servers.token_replaced' };
    const now = Date.now();
    if (now - t._creationTime < RENEW_AFTER_MS)
      return { ok: true, renewed: false, expiresAt: t.expiresAt ?? null };
    let tokenIds = intent.tokenIds ?? [];
    if (t.renewedToId) {
      // An earlier renewal whose answer never landed (its token was never used,
      // or this one would be replaced): nobody holds it.
      const unused = await ctx.db.get(t.renewedToId);
      if (unused) await ctx.db.delete(unused._id);
      tokenIds = tokenIds.filter((id) => id !== t.renewedToId);
    }
    const expiresAt = now + NODE_TOKEN_TTL_MS;
    const id = await insertApiToken(ctx, {
      name: t.name,
      tokenHash: a.tokenHash,
      tokenPrefix: a.tokenPrefix,
      createdByAdminId: t.createdByAdminId,
      scopes: [...t.scopes],
      subjectType: t.subjectType,
      expiresAt,
      edgeRegistration: {
        backendServerIds: [...t.edgeRegistration!.backendServerIds],
        nodeNames: [...(t.edgeRegistration!.nodeNames ?? [])],
      },
      renewedFromId: t._id,
    });
    await ctx.db.patch(t._id, { renewedToId: id, updatedAt: now });
    await ctx.db.patch(intent._id, { tokenIds: withToken(tokenIds, id) });
    return { ok: true, renewed: true, expiresAt };
  },
});

/** One page of replaced tokens past their keep time, deleted. Returns how many. */
export async function sweepReplacedTokens(ctx: MutationCtx, page: number): Promise<number> {
  const old = await ctx.db
    .query('apiTokens')
    .withIndex('by_replaced', (q) =>
      q.gt('replacedAt', 0).lt('replacedAt', Date.now() - REPLACED_KEEP_MS),
    )
    .take(page);
  for (const row of old) await ctx.db.delete(row._id);
  return old.length;
}
