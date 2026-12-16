/**
 * The node agent's token (capability `nodeAgent`, LocalToNet): kept once, given
 * to the adapter only, shown masked unless revealed, never audited; and the
 * edge's learned public port and agent wait as the rotation records them.
 */
import { convexTest } from 'convex-test';
import { describe, expect, test } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { adoptL4Edge, seedEdgeFixture } from './lib/edges/testing/fixtures';

const modules = import.meta.glob('./**/*.*s');
const TOKEN = 'SECRETAGENTTOKEN0123456789abcdefg';

/** An origin with one LocalToNet edge being made: its tunnel exists, its agent is not connected. */
async function seed(opts: { tunnel?: boolean } = {}) {
  const t = convexTest(schema, modules);
  const fx = await seedEdgeFixture(t);
  const { edgeId } = await adoptL4Edge(t, fx.relayId, fx.listenerId, {
    ipv4: '198.51.100.9',
    accountId: fx.accountId,
    verified: false,
  });
  const id = edgeId as Id<'edges'>;
  await t.run(async (ctx) => {
    await ctx.db.patch(id, {
      provider: 'localtonet',
      managed: true,
      status: 'provisioning',
      addresses: {},
      waiting: { step: 'agent', code: 'agent_not_connected', since: Date.now() },
      resources:
        opts.tunnel === false
          ? []
          : [
              {
                stepId: 'tunnel',
                kind: 'lb',
                resourceId: '4242',
                ownership: 'created',
                deleteState: 'present',
                meta: JSON.stringify({ localIp: '127.0.0.1', localPort: 443, serverCode: 'DE' }),
              },
            ],
    });
  });
  return { ...fx, t, edgeId: id };
}

async function auditRows(t: ReturnType<typeof convexTest>) {
  return t.run((ctx) => ctx.db.query('auditLog').collect());
}

describe('the node agent token', () => {
  test('kept for the origin on the account, given to the adapter, replaced by a newer one', async () => {
    const { t, edgeId, accountId } = await seed();
    expect(await t.query(internal.edgeAgentTokens.forEdge, { edgeId, accountId })).toBeNull();
    await t.mutation(internal.edgeAgentTokens.store, {
      edgeId,
      accountId,
      name: 'fcp-agent-node-one',
      token: TOKEN,
    });
    expect(await t.query(internal.edgeAgentTokens.forEdge, { edgeId, accountId })).toEqual({
      name: 'fcp-agent-node-one',
      token: TOKEN,
    });
    await t.mutation(internal.edgeAgentTokens.store, {
      edgeId,
      accountId,
      name: 'fcp-agent-node-one',
      token: `${TOKEN}x`,
    });
    const rows = await t.run((ctx) => ctx.db.query('edgeAgentTokens').collect());
    expect(rows).toHaveLength(1);
    expect(rows[0]!.token).toBe(`${TOKEN}x`);
    // Audited by name, never by value.
    expect(JSON.stringify(await auditRows(t))).not.toContain(TOKEN);
  });

  test('the command is masked unless revealed; a reveal is audited without the token', async () => {
    const { t, edgeId, accountId } = await seed();
    await t.mutation(internal.edgeAgentTokens.store, {
      edgeId,
      accountId,
      name: 'fcp-agent-node-one',
      token: TOKEN,
    });
    const masked = await t.mutation(internal.edgeAgentTokens.agentCommand, {
      edgeId,
      reveal: false,
    });
    expect(masked).toMatchObject({
      state: 'ready',
      revealed: false,
      localIp: '127.0.0.1',
      localPort: 443,
      waiting: true,
    });
    expect(JSON.stringify(masked)).not.toContain(TOKEN);
    const auditsBefore = (await auditRows(t)).length;

    const shown = await t.mutation(internal.edgeAgentTokens.agentCommand, {
      edgeId,
      reveal: true,
    });
    expect(shown).toMatchObject({ state: 'ready', revealed: true });
    expect(JSON.stringify(shown)).toContain(TOKEN);
    const audits = await auditRows(t);
    expect(audits).toHaveLength(auditsBefore + 1);
    expect(audits.at(-1)!.action).toBe('admin.edge.agent_command_revealed');
    expect(JSON.stringify(audits)).not.toContain(TOKEN);
  });

  test('says why there is nothing to run', async () => {
    const { t, edgeId, accountId } = await seed({ tunnel: false });
    expect(
      await t.mutation(internal.edgeAgentTokens.agentCommand, { edgeId, reveal: false }),
    ).toEqual({ state: 'no_tunnel' });
    const other = await seed();
    expect(
      await other.t.mutation(internal.edgeAgentTokens.agentCommand, {
        edgeId: other.edgeId,
        reveal: false,
      }),
    ).toEqual({ state: 'no_token' });
    await t.run((ctx) => ctx.db.patch(edgeId, { provider: 'gcore' }));
    expect(
      await t.mutation(internal.edgeAgentTokens.agentCommand, { edgeId, reveal: false }),
    ).toEqual({ state: 'not_agent' });
    void accountId;
  });
});

describe('what a describe of an agent-served edge records', () => {
  test('the port the provider picked becomes the edge port, once the edge is active', async () => {
    const { t, edgeId } = await seed();
    await t.mutation(internal.edges.recordDescribe, {
      edgeId,
      state: 'pending',
      addresses: {},
      health: 'offline',
      edgePort: 30443,
      waiting: { step: 'agent', code: 'agent_not_connected' },
    });
    let row = (await t.query(internal.edges.get, { id: edgeId }))!;
    expect(row.listeners[0]!.edgePort).toBe(443);
    expect(row.waiting).toMatchObject({ step: 'agent', code: 'agent_not_connected' });
    await t.mutation(internal.edges.recordDescribe, {
      edgeId,
      state: 'active',
      addresses: { v4: '203.0.113.70' },
      health: 'unknown',
      edgePort: 30443,
      waiting: null,
    });
    row = (await t.query(internal.edges.get, { id: edgeId }))!;
    expect(row.listeners[0]!.edgePort).toBe(30443);
    expect(row.waiting).toBeUndefined();
  });

  test('an edge waiting for its agent raises agent_waiting, not a certificate item', async () => {
    const { t, edgeId } = await seed();
    const { items } = await t.query(internal.edgeOperator.attention, {});
    const mine = items.filter((i: { edgeId?: string | null }) => i.edgeId === edgeId);
    expect(mine.map((i: { kind: string }) => i.kind)).toContain('agent_waiting');
    expect(mine.map((i: { kind: string }) => i.kind)).not.toContain('certificate_waiting');
  });
});
