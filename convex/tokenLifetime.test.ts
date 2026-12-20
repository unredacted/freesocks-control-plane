/// <reference types="vite/client" />
/**
 * API token lifetimes: the expiring-soon and stopped-with-its-maker warnings
 * (src/shared/tokenLifetime.ts) on the Tokens list, the admins list and the
 * operator alerts (alerts.systemSignals).
 */
import { convexTest } from 'convex-test';
import { describe, expect, test } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import { describeAlert, type AlertSource } from './lib/alertMessages';
import { tokenLifetime } from '../src/shared/tokenLifetime';

const modules = import.meta.glob('./**/*.*s');
const DAY = 86_400_000;

type T = ReturnType<typeof convexTest>;

async function admin(t: T, username: string, isActive = true): Promise<Id<'adminUsers'>> {
  return t.run((ctx) =>
    ctx.db.insert('adminUsers', { username, displayName: username, isActive, updatedAt: 0 }),
  );
}

async function token(
  t: T,
  by: Id<'adminUsers'>,
  name: string,
  fields: { scopes?: string[]; expiresAt?: number; lastUsedAt?: number; revokedAt?: number },
): Promise<Id<'apiTokens'>> {
  return t.run((ctx) =>
    ctx.db.insert('apiTokens', {
      name,
      tokenHash: `hash-${name}`,
      tokenPrefix: 'fsv1_abcdefg',
      createdByAdminId: by,
      scopes: fields.scopes ?? ['admin:servers:write'],
      subjectType: 'service',
      ...(fields.expiresAt !== undefined ? { expiresAt: fields.expiresAt } : {}),
      ...(fields.lastUsedAt !== undefined ? { lastUsedAt: fields.lastUsedAt } : {}),
      ...(fields.revokedAt !== undefined ? { revokedAt: fields.revokedAt } : {}),
      updatedAt: 0,
    }),
  );
}

describe('tokenLifetime', () => {
  const now = Date.UTC(2026, 11, 20);
  const base = {
    scopes: ['admin:servers:write'],
    expiresAt: null,
    lastUsedAt: now - DAY,
    revokedAt: null,
    minterActive: true,
  };

  test('a token in use that ends within 30 days is flagged; critical in its last 7', () => {
    expect(tokenLifetime({ ...base, expiresAt: now + 40 * DAY }, now).warning).toBeNull();
    const soon = tokenLifetime({ ...base, expiresAt: now + 20 * DAY }, now);
    expect(soon).toMatchObject({ status: 'active', warning: 'expiring', daysLeft: 20 });
    expect(soon.critical).toBe(false);
    expect(tokenLifetime({ ...base, expiresAt: now + 3 * DAY }, now).critical).toBe(true);
  });

  test('a token nobody used for 30 days ends quietly', () => {
    const idle = { ...base, expiresAt: now + 3 * DAY, lastUsedAt: now - 31 * DAY };
    expect(tokenLifetime(idle, now)).toMatchObject({ inUse: false, warning: null });
    expect(tokenLifetime({ ...idle, lastUsedAt: null }, now).warning).toBeNull();
  });

  test('a wide token stops with its maker; a node token does not', () => {
    expect(tokenLifetime({ ...base, minterActive: false }, now)).toMatchObject({
      status: 'minter_inactive',
      warning: 'minter_inactive',
      critical: true,
    });
    const node = { ...base, scopes: ['admin:edges:register'], minterActive: false };
    expect(tokenLifetime(node, now)).toMatchObject({ status: 'active', warning: null });
  });

  test('revoked, expired and replaced tokens never warn', () => {
    expect(tokenLifetime({ ...base, revokedAt: now - DAY }, now).status).toBe('revoked');
    expect(tokenLifetime({ ...base, expiresAt: now - 1 }, now)).toMatchObject({
      status: 'expired',
      warning: null,
    });
    const replaced = { ...base, expiresAt: now + DAY, replaced: true };
    expect(tokenLifetime(replaced, now)).toMatchObject({ status: 'replaced', warning: null });
  });
});

describe('token warnings in FCP', () => {
  test('systemSignals raises a token in use that ends soon or stopped with its maker', async () => {
    const t = convexTest(schema, modules);
    const now = Date.now();
    const alice = await admin(t, 'alice');
    const gone = await admin(t, 'gone', false);
    const soon = await token(t, alice, 'Deploy bot', {
      expiresAt: now + 5 * DAY,
      lastUsedAt: now - DAY,
    });
    await token(t, alice, 'Far off', { expiresAt: now + 200 * DAY, lastUsedAt: now });
    await token(t, alice, 'Idle', { expiresAt: now + 5 * DAY });
    await token(t, alice, 'Revoked', {
      expiresAt: now + 5 * DAY,
      lastUsedAt: now,
      revokedAt: now,
    });
    const stopped = await token(t, gone, 'Old bot', {
      expiresAt: now + 200 * DAY,
      lastUsedAt: now - 2 * DAY,
    });
    // A node's own token outlives its maker.
    await token(t, gone, 'Node role', { scopes: ['admin:edges:register'], lastUsedAt: now });

    const signals = (await t.query(internal.alerts.systemSignals, {})).filter((s) =>
      s.kind.startsWith('token_'),
    );
    expect(signals.map((s) => s.id).sort()).toEqual(
      [`token_expiring:${soon}`, `token_minter_inactive:${stopped}`].sort(),
    );
    const expiring = signals.find((s) => s.kind === 'token_expiring')!;
    expect(expiring).toMatchObject({
      severity: 'critical',
      facts: { name: 'Deploy bot', daysLeft: 4 },
      path: '/admin/tokens',
    });
    // The secret never leaves: only the name.
    expect(JSON.stringify(signals)).not.toContain('fsv1_');
    expect(JSON.stringify(signals)).not.toContain('hash-');

    const words = describeAlert(expiring as AlertSource);
    expect(words.headline ?? JSON.stringify(words)).toContain('expiring');
    expect(
      JSON.stringify(describeAlert(signals.find((s) => s.kind !== 'token_expiring')!)),
    ).toContain('deactivated');
  });

  test('a node token that ends soon says to run the role; a replaced one is quiet', async () => {
    const t = convexTest(schema, modules);
    const now = Date.now();
    const alice = await admin(t, 'alice');
    const node = await token(t, alice, 'Node role: a on b (installer)', {
      scopes: ['admin:edges:register'],
      expiresAt: now + 20 * DAY,
      lastUsedAt: now,
    });
    const old = await token(t, alice, 'Node role: c on b (installer)', {
      scopes: ['admin:edges:register'],
      expiresAt: now + 3_600_000,
      lastUsedAt: now,
    });
    await t.run((ctx) => ctx.db.patch(old, { replacedAt: now }));
    const signals = (await t.query(internal.alerts.systemSignals, {})).filter((s) =>
      s.kind.startsWith('token_'),
    );
    expect(signals.map((s) => s.id)).toEqual([`token_expiring:${node}`]);
    expect(signals[0]).toMatchObject({ severity: 'warning', facts: { nodeToken: true } });
    expect(describeAlert(signals[0] as AlertSource).next).toContain('Run the node role');
  });

  test('the Tokens list says whose maker is gone; the admins list names what deactivation ends', async () => {
    const t = convexTest(schema, modules);
    const now = Date.now();
    const alice = await admin(t, 'alice');
    const gone = await admin(t, 'gone', false);
    await token(t, alice, 'CI', { expiresAt: now + 100 * DAY });
    await token(t, alice, 'Expired', { expiresAt: now - DAY });
    await token(t, alice, 'Node role', { scopes: ['admin:edges:register'] });
    await token(t, gone, 'Old', {});

    const { tokens } = await t.query(internal.adminApi.tokensList, {});
    expect(Object.fromEntries(tokens.map((x) => [x.name, x.minterActive]))).toEqual({
      CI: true,
      Expired: true,
      'Node role': true,
      Old: false,
    });

    const admins = await t.query(internal.admins.listAdminsWithCounts, {});
    const a = admins.find((x) => x.username === 'alice')!;
    // The expired token and the node token do not end with her.
    expect(a).toMatchObject({ liveTokenCount: 1, liveTokenNames: ['CI'] });
  });
});
