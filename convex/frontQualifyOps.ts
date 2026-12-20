'use node';
/**
 * Front qualification executor — the `"use node"` half.
 *
 * One bounded operation per invocation: read what the session needs through an
 * internal query, run the authenticated test session through the edge
 * (lib/edges/frontCheck), hand the verdict back to a mutation. No origin state
 * is read or written here, and nothing member-owned is touched: the credential
 * is FCP's own qualification account and the tunnel fetches a neutral 204.
 *
 * The Node runtime is required by the check itself (TLS with SNI and full chain
 * verification, HTTP/2 for gRPC, raw frames for ws/httpupgrade), not by a
 * dependency: the checker adds no npm package.
 */
import { v } from 'convex/values';
import type { FunctionReturnType } from 'convex/server';
import { internalAction } from './_generated/server';
import type { ActionCtx } from './_generated/server';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import {
  qualifyFront,
  type FrontCheckResult,
  type QualifyFrontArgs,
  type FrontCheckDeps,
} from './lib/edges/frontCheck';

type Checker = (args: QualifyFrontArgs, deps?: FrontCheckDeps) => Promise<FrontCheckResult>;

let checker: Checker = qualifyFront;

/** Test seam: run the state machine without opening a socket. */
export function __setFrontChecker(f: Checker | null): void {
  checker = f ?? qualifyFront;
}

function refusal(code: string, checkedAt: number): FrontCheckResult {
  return { ok: false, code, steps: [], checkedAt };
}

/**
 * A provider's own refusal, named for what the operator must do: Cloudflare
 * answers a gRPC call with 403 while the zone's gRPC switch is off (a
 * dashboard-only setting FCP cannot read or flip).
 */
export function providerVerdict(
  provider: string | null,
  streamTransport: string,
  result: FrontCheckResult,
): FrontCheckResult {
  if (
    provider === 'cloudflare' &&
    streamTransport === 'grpc' &&
    result.code === 'front_error' &&
    result.detail === '403'
  )
    return { ...result, code: 'grpc_disabled' };
  return result;
}

/**
 * The session authenticates as the origin's test account: a used-up one (a
 * test profile left connected in a client) is reset first
 * (relayQualification.keepUsable), and one that cannot be reset is named
 * `test_account_used_up`, not reported as a front that does not answer.
 */
async function accountUsable(ctx: ActionCtx, relayId: Id<'relays'>): Promise<boolean> {
  return (await ctx.runAction(internal.relayQualification.keepUsable, { relayId })).ok;
}

type QualifyContext = NonNullable<FunctionReturnType<typeof internal.frontQualify.context>>;

/** One authenticated session through the edge's front, as the context describes it. */
async function session(ctx: ActionCtx, c: QualifyContext): Promise<FrontCheckResult> {
  const checkedAt = Date.now();
  if (!c.carried) return refusal('unsupported_protocol', checkedAt);
  if (!c.credential)
    return {
      ...refusal('no_qualification_credential', checkedAt),
      // Distinguishes "never minted" from "minted but not a usable UUID", with
      // no identifier in the string.
      detail: c.credentialConfigured ? 'id_shape' : 'absent',
    };
  if (!(await accountUsable(ctx, c.relayId))) return refusal('test_account_used_up', checkedAt);
  return providerVerdict(
    c.provider,
    c.proto.streamTransport,
    await checker({
      hostname: c.hostname,
      proto: c.proto,
      params: c.params,
      credential: c.credential,
      stepTimeoutMs: c.stepTimeoutMs,
    }),
  );
}

export const run = internalAction({
  args: { edgeId: v.id('edges') },
  handler: async (ctx, { edgeId }): Promise<{ ok: boolean; code: string | null }> => {
    const c = await ctx.runQuery(internal.frontQualify.context, { edgeId });
    // No row, no frozen intent, or an L4 edge: there is nothing to qualify and
    // nothing to record against.
    if (!c) return { ok: false, code: 'not_qualifiable' };
    const result = await session(ctx, c);
    return await ctx.runMutation(internal.frontQualify.record, {
      edgeId,
      result,
      binding: c.binding,
    });
  },
});

/**
 * The same session, recorded nowhere: the block detector asks it before it
 * replaces a front (convex/edgeDetector.ts, the `origin_unreachable` veto),
 * and the answer must not move the front out of members' subscriptions on its
 * own. `qualifiable: false` = nothing to check (no intent, or an L4 edge).
 */
export const check = internalAction({
  args: { edgeId: v.id('edges') },
  handler: async (
    ctx,
    { edgeId },
  ): Promise<{ qualifiable: boolean; ok: boolean; code: string | null; detail: string | null }> => {
    const c = await ctx.runQuery(internal.frontQualify.context, { edgeId });
    if (!c) return { qualifiable: false, ok: false, code: 'not_qualifiable', detail: null };
    const r = await session(ctx, c);
    return { qualifiable: true, ok: r.ok, code: r.code ?? null, detail: r.detail ?? null };
  },
});

/**
 * The same session for a listener's ENCRYPTED TWIN (convex/nodeTwins.ts): the
 * listener's own front, name, account and transport, at the twin's path and
 * spoken with the twin's client string. It proves the three things a twin
 * needs through this front at once: the node's front server routes the path,
 * the twin's transport is on, and the front carries the encrypted stream.
 *
 * Nothing is recorded on the edge: its own qualification is the listener's
 * plain path. The caller keeps the verdict (`relayListeners.encryptedTwin.edges`).
 */
export const runTwin = internalAction({
  args: { edgeId: v.id('edges'), path: v.string(), encryption: v.string() },
  handler: async (
    ctx,
    { edgeId, path, encryption },
  ): Promise<{ ok: boolean; code: string | null; detail: string | null }> => {
    const c = await ctx.runQuery(internal.frontQualify.context, { edgeId });
    const refused = (code: string) => ({ ok: false, code, detail: null });
    if (!c) return refused('not_qualifiable');
    if (!c.carried || c.proto.protocol !== 'vless' || c.proto.streamTransport !== 'ws')
      return refused('unsupported_protocol');
    if (!c.credential || c.credential.kind !== 'vless')
      return refused('no_qualification_credential');
    if (!(await accountUsable(ctx, c.relayId))) return refused('test_account_used_up');
    const result = providerVerdict(
      c.provider,
      c.proto.streamTransport,
      await checker({
        hostname: c.hostname,
        proto: c.proto,
        params: { ...c.params, path },
        credential: { kind: 'vless', uuid: c.credential.uuid, encryption },
        stepTimeoutMs: c.stepTimeoutMs,
      }),
    );
    return { ok: result.ok, code: result.code ?? null, detail: result.detail ?? null };
  },
});
