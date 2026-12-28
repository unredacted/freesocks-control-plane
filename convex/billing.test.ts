/// <reference types="vite/client" />
/**
 * Billing domain tests: checkout creation (stubbed processor fetch), the
 * NOWPayments IPN ingest → single grant, dedupe, the no-grant paths, and the
 * userId-scoped order poll. Mirrors webhooks.test.ts (action/mutation level).
 */
import { convexTest } from 'convex-test';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Doc, Id } from './_generated/dataModel';
import { hmacSha256Hex, hmacSha512Hex } from './lib/crypto';
import { pendingBankOrderKindOf } from './billing';
import { readDonationState } from './lib/donationBonus';
import { ConvexError } from 'convex/values';

const modules = import.meta.glob('./**/*.*s');
const IPN_SECRET = 'test-ipn-secret';

async function seedTiersAndUser(t: ReturnType<typeof convexTest>): Promise<{
  userId: Id<'users'>;
  freeTierId: Id<'tiers'>;
  memberTierId: Id<'tiers'>;
}> {
  return t.run(async (ctx) => {
    const freeTierId = await ctx.db.insert('tiers', {
      slug: 'free',
      name: 'Free',
      backend: 'remnawave',
      monthlyTrafficGb: 50,
      deviceLimit: 1,
      hwidLimit: 1,
      hwidEnabled: true,
      trafficStrategy: 'MONTH',
      isDefaultFree: true,
      isActive: true,
      priority: 0,
      expirationDaysAfterMembershipLapse: 0,
      updatedAt: Date.now(),
    });
    const memberTierId = await ctx.db.insert('tiers', {
      slug: 'member',
      name: 'FreeSocks Membership',
      backend: 'remnawave',
      monthlyTrafficGb: 0,
      deviceLimit: 0,
      hwidLimit: 0,
      hwidEnabled: false,
      trafficStrategy: 'NO_RESET',
      isDefaultFree: false,
      isActive: true,
      priority: 10,
      expirationDaysAfterMembershipLapse: 7,
      updatedAt: Date.now(),
    });
    const userId = await ctx.db.insert('users', {
      tierId: freeTierId,
      status: 'active',
      updatedAt: Date.now(),
    });
    return { userId, freeTierId, memberTierId };
  });
}

async function enableBilling(
  t: ReturnType<typeof convexTest>,
  durations: { months: number; amountCents: number }[] = [{ months: 3, amountCents: 1400 }],
) {
  await t.run(async (ctx) => {
    const put = (key: string, value: unknown) =>
      ctx.db.insert('appSettings', { key, value: JSON.stringify(value), updatedAt: Date.now() });
    await put('billing.enabled', true);
    await put('billing.nowpayments.enabled', true);
    await put('billing.membership.durations', durations);
  });
}

async function insertPendingOrder(
  t: ReturnType<typeof convexTest>,
  userId: Id<'users'>,
  tierId: Id<'tiers'>,
  opaqueRef: string,
  durationDays = 91,
): Promise<Id<'billingOrders'>> {
  return t.run((ctx) =>
    ctx.db.insert('billingOrders', {
      processor: 'nowpayments',
      opaqueRef,
      userId,
      tierId,
      durationDays,
      amountCents: 1400,
      currency: 'USD',
      status: 'pending',
      updatedAt: Date.now(),
    }),
  );
}

async function insertPayPalOrder(
  t: ReturnType<typeof convexTest>,
  userId: Id<'users'>,
  tierId: Id<'tiers'>,
  opaqueRef: string,
) {
  const id = await insertPendingOrder(t, userId, tierId, opaqueRef);
  await t.run((ctx) => ctx.db.patch(id, { processor: 'paypal', processorRef: 'PP-ORDER-1' }));
  return id;
}

/** Sign an IPN body the way nowpayments.verifyAndParse expects (sorted-key JSON, HMAC-SHA512). */
async function signIpn(payload: Record<string, unknown>): Promise<string> {
  // Flat payloads: JSON.stringify with a sorted key array == sortKeysDeep + stringify.
  const sorted = JSON.stringify(payload, Object.keys(payload).sort());
  return hmacSha512Hex(IPN_SECRET, sorted);
}

/**
 * Real `finished` IPNs carry the received-vs-expected crypto amounts; the
 * settle-tolerance guard downgrades a `finished` that lacks them (fail-safe),
 * so paid-grant fixtures must include a fully-paid pair.
 */
const FULL_AMOUNTS = { actually_paid: 1, pay_amount: 1 };

describe('hmacSha512Hex', () => {
  test('matches the canonical HMAC-SHA512 test vector', async () => {
    // key="key", msg="The quick brown fox jumps over the lazy dog"
    const out = await hmacSha512Hex('key', 'The quick brown fox jumps over the lazy dog');
    expect(out).toBe(
      'b42af09057bac1e2d41708e48a902e09b5ff7f12ab428a4fe86653c73dd248fb82f948a549f7b791a5b41915ee4d1ec3935357e4e2317250d0372afa2ebeeb3a',
    );
  });
});

describe('billing.createCheckout', () => {
  beforeEach(() => {
    vi.stubEnv('NOWPAYMENTS_API_KEY', 'np-key');
    vi.stubEnv('NOWPAYMENTS_API_URL', 'https://api-sandbox.nowpayments.io');
    vi.stubEnv('PUBLIC_BASE_URL', 'https://beta.freesocks.example');
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  test('inserts a pending order bound to the user and returns the redirect URL', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await enableBilling(t);
    const fetchMock = vi.fn(
      async () =>
        new Response(JSON.stringify({ id: 'inv_1', invoice_url: 'https://pay.example/i/inv_1' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    );
    vi.stubGlobal('fetch', fetchMock);

    const res = await t.action(internal.billing.createCheckout, {
      userId,
      processor: 'nowpayments',
      months: 3,
    });
    expect(res.redirectUrl).toBe('https://pay.example/i/inv_1');
    expect(res.orderRef).toMatch(/^[0-9a-f]{32}$/);
    expect(fetchMock).toHaveBeenCalledOnce();

    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', res.orderRef))
        .unique();
      expect(order?.userId).toBe(userId);
      expect(order?.tierId).toBe(memberTierId);
      expect(order?.status).toBe('pending');
      expect(order?.amountCents).toBe(1400);
      expect(order?.durationDays).toBe(Math.round(3 * 30.44));
      expect(order?.processorRef).toBe('inv_1');
    });
  });

  test('leaves no order behind when the processor rejects the invoice', async () => {
    const t = convexTest(schema, modules);
    const { userId } = await seedTiersAndUser(t);
    await enableBilling(t);
    // NOWPayments rejects (e.g. an invalid sandbox key) — the adapter throws and
    // checkout must NOT persist a dangling pending order.
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              statusCode: 403,
              code: 'INVALID_API_KEY',
              message: 'Invalid api key.',
            }),
            { status: 403, headers: { 'content-type': 'application/json' } },
          ),
      ),
    );
    await expect(
      t.action(internal.billing.createCheckout, { userId, processor: 'nowpayments', months: 3 }),
    ).rejects.toThrow();
    const orders = await t.run((ctx) => ctx.db.query('billingOrders').collect());
    expect(orders).toHaveLength(0);
  });

  test('refuses a crypto term below the crypto minimum (default 3 months), no order left', async () => {
    const t = convexTest(schema, modules);
    const { userId } = await seedTiersAndUser(t);
    // Catalog includes a 1-month term, but cryptoMinMonths defaults to 3, so a
    // 1-month NOWPayments checkout is refused before any processor call.
    await enableBilling(t, [
      { months: 1, amountCents: 500 },
      { months: 3, amountCents: 1400 },
    ]);
    await expect(
      t.action(internal.billing.createCheckout, { userId, processor: 'nowpayments', months: 1 }),
    ).rejects.toThrow();
    const orders = await t.run((ctx) => ctx.db.query('billingOrders').collect());
    expect(orders).toHaveLength(0);
  });

  test("creates a BTCPay invoice on the operator's own server and persists the order", async () => {
    vi.stubEnv('BTCPAY_API_KEY', 'bp-key');
    vi.stubEnv('BTCPAY_API_URL', 'https://pay.freesocks.example');
    vi.stubEnv('BTCPAY_STORE_ID', 'store-1');
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await enableBilling(t);
    await t.run((ctx) =>
      ctx.db.insert('appSettings', {
        key: 'billing.btcpay.enabled',
        value: 'true',
        updatedAt: Date.now(),
      }),
    );
    const fetchMock = vi.fn(
      async () =>
        new Response(
          JSON.stringify({ id: 'inv_bp', checkoutLink: 'https://pay.freesocks.example/i/inv_bp' }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        ),
    );
    vi.stubGlobal('fetch', fetchMock);

    const res = await t.action(internal.billing.createCheckout, {
      userId,
      processor: 'btcpay',
      months: 3,
    });
    expect(res.redirectUrl).toBe('https://pay.freesocks.example/i/inv_bp');
    expect(fetchMock).toHaveBeenCalledOnce();
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', res.orderRef))
        .unique();
      expect(order?.processor).toBe('btcpay');
      expect(order?.tierId).toBe(memberTierId);
      expect(order?.status).toBe('pending');
      expect(order?.processorRef).toBe('inv_bp');
    });
  });

  test('refuses a BTCPay checkout when the rail is enabled but unconfigured', async () => {
    // No BTCPAY_* env and no DB credentials: the dispatch must throw before any
    // fetch, leaving no dangling order.
    const t = convexTest(schema, modules);
    const { userId } = await seedTiersAndUser(t);
    await enableBilling(t);
    await t.run((ctx) =>
      ctx.db.insert('appSettings', {
        key: 'billing.btcpay.enabled',
        value: 'true',
        updatedAt: Date.now(),
      }),
    );
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    await expect(
      t.action(internal.billing.createCheckout, { userId, processor: 'btcpay', months: 3 }),
    ).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
    const orders = await t.run((ctx) => ctx.db.query('billingOrders').collect());
    expect(orders).toHaveLength(0);
  });

  test('refuses when billing is disabled', async () => {
    const t = convexTest(schema, modules);
    const { userId } = await seedTiersAndUser(t);
    // billing.enabled defaults to false (no enableBilling call).
    await expect(
      t.action(internal.billing.createCheckout, { userId, processor: 'nowpayments', months: 3 }),
    ).rejects.toThrow();
  });

  test('refuses an unknown duration', async () => {
    const t = convexTest(schema, modules);
    const { userId } = await seedTiersAndUser(t);
    await enableBilling(t, [{ months: 1, amountCents: 500 }]);
    await expect(
      t.action(internal.billing.createCheckout, { userId, processor: 'nowpayments', months: 99 }),
    ).rejects.toThrow();
  });
});

describe('billing.ingestEvent (NOWPayments)', () => {
  beforeEach(() => {
    vi.stubEnv('NOWPAYMENTS_IPN_SECRET', IPN_SECRET);
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  test('a finished IPN marks the order paid and extends membership', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-finish', 91);
    const payload = {
      payment_status: 'finished',
      payment_id: 12345,
      order_id: 'ref-finish',
      price_amount: 14,
      price_currency: 'usd',
      ...FULL_AMOUNTS,
    };
    const signature = await signIpn(payload);
    const res = await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature,
    });
    expect(res).toEqual({ ok: true, applied: true });

    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-finish'))
        .unique();
      expect(order?.status).toBe('paid');
      expect(order?.paidAt).toBeTypeOf('number');
      const user = await ctx.db.get(userId);
      expect(user?.tierId).toBe(memberTierId);
      expect(user?.membershipExpiresAt).toBeGreaterThan(Date.now());
    });
  });

  test('a confirming IPN advances status but does NOT grant', async () => {
    const t = convexTest(schema, modules);
    const { userId, freeTierId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-confirm');
    const payload = { payment_status: 'confirming', payment_id: 9, order_id: 'ref-confirm' };
    const res = await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature: await signIpn(payload),
    });
    expect(res.applied).toBe(true);
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-confirm'))
        .unique();
      expect(order?.status).toBe('confirming');
      const user = await ctx.db.get(userId);
      expect(user?.tierId).toBe(freeTierId); // not granted
      expect(user?.membershipExpiresAt).toBeUndefined();
    });
  });

  // A scan, not the by_opaque_ref index: the helper's `t` type drops the
  // schema's index names. Test tables hold a handful of rows.
  const readOrder = (t: ReturnType<typeof convexTest>, ref: string) =>
    t.run(async (ctx) =>
      (await ctx.db.query('billingOrders').collect()).find((o) => o.opaqueRef === ref),
    ) as Promise<Doc<'billingOrders'> | undefined>;
  const ingestNp = async (t: ReturnType<typeof convexTest>, payload: Record<string, unknown>) =>
    t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature: await signIpn(payload),
    });

  test('partially_paid within the tolerance grants (an exchange fee short) and is audited', async () => {
    // The real report: 2 TRX of a 42.404061 TRX invoice taken by the sender's
    // exchange (4.7% short) — inside the default 5% tolerance.
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-trx');
    const res = await ingestNp(t, {
      payment_status: 'partially_paid',
      payment_id: 6282632811,
      order_id: 'ref-trx',
      price_amount: 14,
      price_currency: 'usd',
      pay_amount: 42.404061,
      actually_paid: 40.404061,
    });
    expect(res).toEqual({ ok: true, applied: true });
    const order = await readOrder(t, 'ref-trx');
    expect(order?.status).toBe('paid');
    expect(order?.paidRatio).toBeCloseTo(0.9528, 4);
    await t.run(async (ctx) => {
      expect((await ctx.db.get(userId))?.tierId).toBe(memberTierId);
      const audits = await ctx.db.query('auditLog').collect();
      const accepted = audits.find((x) => x.action === 'billing.underpayment_accepted');
      expect(accepted?.payload).toMatchObject({ paidPermille: 953, tolerancePct: 5 });
      expect(audits.some((x) => x.action === 'billing.underpayment_seen')).toBe(false);
    });
  });

  test('a payment short beyond the tolerance is held as underpaid, audited, never granted', async () => {
    const t = convexTest(schema, modules);
    const { userId, freeTierId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-under');
    // `finished` under NOWPayments' Payment covering, or marked finished by
    // hand: still 10% short of the coin amount asked.
    const res = await ingestNp(t, {
      payment_status: 'finished',
      payment_id: 201,
      order_id: 'ref-under',
      actually_paid: 0.9,
      pay_amount: 1,
    });
    expect(res.applied).toBe(true);
    const order = await readOrder(t, 'ref-under');
    expect(order?.status).toBe('underpaid');
    expect(order?.paidRatio).toBeCloseTo(0.9, 9);
    await t.run(async (ctx) => {
      expect((await ctx.db.get(userId))?.tierId).toBe(freeTierId);
      const audits = await ctx.db.query('auditLog').collect();
      const seen = audits.find((x) => x.action === 'billing.underpayment_seen');
      expect(seen?.targetId).toBe(order!._id);
      expect(seen?.payload).toMatchObject({ paidPermille: 900, tolerancePct: 5 });
    });
  });

  test('the tolerance is admin-editable: at 0% the same fee-short payment is held', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await t.run((ctx) =>
      ctx.db.insert('appSettings', {
        key: 'billing.underpaymentTolerancePct',
        value: JSON.stringify(0),
        updatedAt: Date.now(),
      }),
    );
    await insertPendingOrder(t, userId, memberTierId, 'ref-strict');
    await ingestNp(t, {
      payment_status: 'partially_paid',
      payment_id: 301,
      order_id: 'ref-strict',
      pay_amount: 46.73810961,
      actually_paid: 46.538109,
    });
    expect((await readOrder(t, 'ref-strict'))?.status).toBe('underpaid');
  });

  test('a top-up payment on a held underpaid order grants it', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-topup');
    await ingestNp(t, {
      payment_status: 'partially_paid',
      payment_id: 401,
      order_id: 'ref-topup',
      pay_amount: 1,
      actually_paid: 0.5,
    });
    expect((await readOrder(t, 'ref-topup'))?.status).toBe('underpaid');
    // The payer sends the rest; NOWPayments reports it as its own payment.
    await ingestNp(t, {
      payment_status: 'finished',
      payment_id: 402,
      order_id: 'ref-topup',
      ...FULL_AMOUNTS,
    });
    expect((await readOrder(t, 'ref-topup'))?.status).toBe('paid');
    await t.run(async (ctx) => {
      expect((await ctx.db.get(userId))?.tierId).toBe(memberTierId);
    });
  });

  test('a finished IPN with MISSING amounts fails safe (held underpaid + audit, no grant)', async () => {
    const t = convexTest(schema, modules);
    const { userId, freeTierId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-noamount');
    const res = await ingestNp(t, {
      payment_status: 'finished',
      payment_id: 202,
      order_id: 'ref-noamount',
    });
    expect(res.applied).toBe(true);
    const order = await readOrder(t, 'ref-noamount');
    expect(order?.status).toBe('underpaid');
    expect(order?.paidRatio).toBeUndefined();
    await t.run(async (ctx) => {
      expect((await ctx.db.get(userId))?.tierId).toBe(freeTierId);
      const audits = await ctx.db.query('auditLog').collect();
      const seen = audits.find((x) => x.action === 'billing.underpayment_seen');
      expect(seen?.payload).toMatchObject({ paidPermille: null });
    });
  });

  test('a finished IPN with string-typed amounts still grants when fully paid', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-stramt');
    const payload = {
      payment_status: 'finished',
      payment_id: 203,
      order_id: 'ref-stramt',
      actually_paid: '1.0', // some account configs serialize amounts as strings
      pay_amount: '1',
    };
    const res = await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature: await signIpn(payload),
    });
    expect(res.applied).toBe(true);
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-stramt'))
        .unique();
      expect(order?.status).toBe('paid');
    });
  });

  // Review #8: webhooks can arrive out of order (NOWPayments dedupe is
  // per-(payment,status), so a late DISTINCT status is not a duplicate). A non-paid
  // update must advance the order forward only — never regress.
  test('an out-of-order webhook cannot walk the order status backward', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-oo');
    const apply = (status: 'pending' | 'confirming' | 'failed' | 'expired', ref: string) =>
      t.mutation(internal.billing.applyEvent, {
        processor: 'nowpayments',
        orderRef: 'ref-oo',
        status,
        processorRef: ref,
      });
    const readStatus = async () =>
      (
        await t.run((ctx) =>
          ctx.db
            .query('billingOrders')
            .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-oo'))
            .unique(),
        )
      )?.status;

    await apply('confirming', 'p1');
    expect(await readStatus()).toBe('confirming');
    await apply('pending', 'p2'); // late 'pending' — must be ignored
    expect(await readStatus()).toBe('confirming');
    await apply('failed', 'p3'); // advance to a terminal state
    expect(await readStatus()).toBe('failed');
    await apply('confirming', 'p4'); // late 'confirming' after 'failed' — ignored
    expect(await readStatus()).toBe('failed');
  });

  test('a replayed IPN (same payment×status) is a deduped no-op', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-dup');
    const payload = {
      payment_status: 'finished',
      payment_id: 7,
      order_id: 'ref-dup',
      ...FULL_AMOUNTS,
    };
    const signature = await signIpn(payload);
    const first = await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature,
    });
    expect(first.applied).toBe(true);
    const expiryAfterFirst = await t.run(
      async (ctx) => (await ctx.db.get(userId))?.membershipExpiresAt,
    );
    const second = await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature,
    });
    expect(second).toEqual({ ok: true, duplicate: true, applied: false });
    const expiryAfterSecond = await t.run(
      async (ctx) => (await ctx.db.get(userId))?.membershipExpiresAt,
    );
    expect(expiryAfterSecond).toBe(expiryAfterFirst); // granted exactly once
    await t.run(async (ctx) => {
      const ev = await ctx.db
        .query('webhookEvents')
        .withIndex('by_source', (q) => q.eq('source', 'billing.nowpayments'))
        .unique();
      expect(ev?.status).toBe('processed');
    });
  });

  // H-1: a grant that throws AFTER the dedupe claim must stay retryable — the
  // old code committed the dedupe row first, so the processor's IPN retry was
  // swallowed as duplicate and the paid membership silently lost.
  test('an applyEvent throw leaves the IPN retryable; the retry grants exactly once', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertPendingOrder(t, userId, memberTierId, 'ref-retry', 91);
    // Force the grant to throw mid-mutation: applyMembership rejects a missing tier.
    await t.run((ctx) => ctx.db.delete(memberTierId));

    const payload = {
      payment_status: 'finished',
      payment_id: 77,
      order_id: 'ref-retry',
      ...FULL_AMOUNTS,
    };
    const signature = await signIpn(payload);
    await expect(
      t.action(internal.billing.ingestEvent, {
        processor: 'nowpayments',
        rawBody: JSON.stringify(payload),
        signature,
      }),
    ).rejects.toThrow(/tier not found/);

    await t.run(async (ctx) => {
      const ev = await ctx.db
        .query('webhookEvents')
        .withIndex('by_source', (q) => q.eq('source', 'billing.nowpayments'))
        .unique();
      expect(ev?.status).toBe('failed');
      const order = await ctx.db.get(orderId);
      expect(order?.status).toBe('pending'); // the paid flip rolled back with the throw
    });

    // Operator fixes the tier; the processor's automatic retry then lands.
    const newTierId = await t.run(async (ctx) => {
      const id = await ctx.db.insert('tiers', {
        slug: 'member',
        name: 'FreeSocks Membership',
        backend: 'remnawave',
        monthlyTrafficGb: 0,
        deviceLimit: 0,
        hwidLimit: 0,
        hwidEnabled: false,
        trafficStrategy: 'NO_RESET',
        isDefaultFree: false,
        isActive: true,
        priority: 10,
        expirationDaysAfterMembershipLapse: 7,
        updatedAt: Date.now(),
      });
      await ctx.db.patch(orderId, { tierId: id });
      return id;
    });

    const retry = await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature,
    });
    expect(retry).toEqual({ ok: true, applied: true });

    const expiryAfterRetry = await t.run(async (ctx) => {
      const ev = await ctx.db
        .query('webhookEvents')
        .withIndex('by_source', (q) => q.eq('source', 'billing.nowpayments'))
        .unique();
      expect(ev?.status).toBe('processed');
      const order = await ctx.db.get(orderId);
      expect(order?.status).toBe('paid');
      const user = await ctx.db.get(userId);
      expect(user?.tierId).toBe(newTierId);
      return user?.membershipExpiresAt;
    });

    // A further replay is a terminal duplicate.
    const third = await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature,
    });
    expect(third).toEqual({ ok: true, duplicate: true, applied: false });
    const expiryAfterThird = await t.run(
      async (ctx) => (await ctx.db.get(userId))?.membershipExpiresAt,
    );
    expect(expiryAfterThird).toBe(expiryAfterRetry);
  });

  test('a bad signature is rejected', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-bad');
    const payload = { payment_status: 'finished', payment_id: 1, order_id: 'ref-bad' };
    await expect(
      t.action(internal.billing.ingestEvent, {
        processor: 'nowpayments',
        rawBody: JSON.stringify(payload),
        signature: 'deadbeef',
      }),
    ).rejects.toThrow();
  });

  test('an unknown order ref is ACKed without granting', async () => {
    const t = convexTest(schema, modules);
    await seedTiersAndUser(t);
    const payload = { payment_status: 'finished', payment_id: 2, order_id: 'no-such-ref' };
    const res = await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature: await signIpn(payload),
    });
    expect(res).toEqual({ ok: true, applied: false });
  });

  test('the stored webhook payload carries no payer PII beyond allowlisted fields', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-redact');
    const payload = {
      payment_status: 'finished',
      payment_id: 3,
      order_id: 'ref-redact',
      customer_email: 'secret@example.com',
      ...FULL_AMOUNTS,
    };
    await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature: await signIpn(payload),
    });
    await t.run(async (ctx) => {
      const ev = await ctx.db
        .query('webhookEvents')
        .withIndex('by_source', (q) => q.eq('source', 'billing.nowpayments'))
        .first();
      expect(ev).not.toBeNull();
      expect(ev!.payload).not.toContain('secret@example.com');
    });
  });

  test('unset IPN secret throws the typed billing.not_configured ConvexError', async () => {
    vi.stubEnv('NOWPAYMENTS_IPN_SECRET', '');
    const t = convexTest(schema, modules);
    let thrown: unknown;
    try {
      await t.action(internal.billing.ingestEvent, {
        processor: 'nowpayments',
        rawBody: '{}',
        signature: 'x',
      });
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(ConvexError);
    expect((thrown as ConvexError<{ code: string }>).data.code).toBe('billing.not_configured');
  });
});

describe('billing.ingestEvent (Stripe)', () => {
  const SECRET = 'stripe-whsec';
  const signStripe = async (rawBody: string): Promise<string> => {
    const t = Math.floor(Date.now() / 1000);
    return `t=${t},v1=${await hmacSha256Hex(SECRET, `${t}.${rawBody}`)}`;
  };
  beforeEach(() => vi.stubEnv('STRIPE_WEBHOOK_SECRET', SECRET));
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  test('a completed checkout session extends membership', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-stripe');
    const rawBody = JSON.stringify({
      id: 'evt_1',
      type: 'checkout.session.completed',
      data: { object: { id: 'cs_1', client_reference_id: 'ref-stripe', payment_status: 'paid' } },
    });
    const res = await t.action(internal.billing.ingestEvent, {
      processor: 'stripe',
      rawBody,
      signature: await signStripe(rawBody),
    });
    expect(res).toEqual({ ok: true, applied: true });
    await t.run(async (ctx) => {
      const user = await ctx.db.get(userId);
      expect(user?.tierId).toBe(memberTierId);
      expect(user?.membershipExpiresAt).toBeGreaterThan(Date.now());
    });
  });

  test('a bad Stripe signature is rejected', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-stripe-bad');
    const rawBody = JSON.stringify({
      id: 'evt_2',
      type: 'checkout.session.completed',
      data: {
        object: { id: 'cs_2', client_reference_id: 'ref-stripe-bad', payment_status: 'paid' },
      },
    });
    await expect(
      t.action(internal.billing.ingestEvent, {
        processor: 'stripe',
        rawBody,
        signature: 't=1,v1=deadbeef',
      }),
    ).rejects.toThrow();
  });
});

describe('billing.ingestEvent (BTCPay)', () => {
  const SECRET = 'btcpay-whsec';
  const signBtcpay = async (rawBody: string): Promise<string> =>
    `sha256=${await hmacSha256Hex(SECRET, rawBody)}`;
  beforeEach(() => vi.stubEnv('BTCPAY_WEBHOOK_SECRET', SECRET));
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  test('a settled invoice marks the order paid and extends membership', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-btcpay');
    const rawBody = JSON.stringify({
      type: 'InvoiceSettled',
      invoiceId: 'inv_1',
      metadata: { orderId: 'ref-btcpay' },
    });
    const res = await t.action(internal.billing.ingestEvent, {
      processor: 'btcpay',
      rawBody,
      signature: await signBtcpay(rawBody),
    });
    expect(res).toEqual({ ok: true, applied: true });
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-btcpay'))
        .unique();
      expect(order?.status).toBe('paid');
      const user = await ctx.db.get(userId);
      expect(user?.tierId).toBe(memberTierId);
      expect(user?.membershipExpiresAt).toBeGreaterThan(Date.now());
    });
  });

  test('a processing event advances to confirming without granting', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId, freeTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-btcpay-conf');
    const rawBody = JSON.stringify({
      type: 'InvoiceProcessing',
      invoiceId: 'inv_2',
      metadata: { orderId: 'ref-btcpay-conf' },
    });
    const res = await t.action(internal.billing.ingestEvent, {
      processor: 'btcpay',
      rawBody,
      signature: await signBtcpay(rawBody),
    });
    expect(res).toEqual({ ok: true, applied: true });
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-btcpay-conf'))
        .unique();
      expect(order?.status).toBe('confirming');
      const user = await ctx.db.get(userId);
      expect(user?.tierId).toBe(freeTierId); // NOT granted
    });
  });

  const stubBtcpayApi = (methods: unknown, detail: Record<string, unknown> = {}) => {
    vi.stubEnv('BTCPAY_API_URL', 'https://btcpay.test');
    vi.stubEnv('BTCPAY_STORE_ID', 'store_1');
    vi.stubEnv('BTCPAY_API_KEY', 'k');
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async (url: string | URL) =>
          new Response(
            JSON.stringify(
              String(url).endsWith('/payment-methods')
                ? methods
                : { amount: '14.00', currency: 'USD', status: 'Settled', ...detail },
            ),
            { status: 200, headers: { 'content-type': 'application/json' } },
          ),
      ),
    );
  };

  test('a Settled invoice short beyond the tolerance is held as underpaid and audited', async () => {
    // Settled by hand in BTCPay (or under a looser store default) at 80% paid.
    stubBtcpayApi([{ amount: '0.0002', totalPaid: '0.00016', paymentMethodPaid: '0.00016' }], {
      additionalStatus: 'Marked',
    });
    const t = convexTest(schema, modules);
    const { userId, memberTierId, freeTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-btcpay-partial');
    const rawBody = JSON.stringify({
      type: 'InvoiceSettled',
      invoiceId: 'inv_p',
      manuallyMarked: true,
      metadata: { orderId: 'ref-btcpay-partial' },
    });
    const res = await t.action(internal.billing.ingestEvent, {
      processor: 'btcpay',
      rawBody,
      signature: await signBtcpay(rawBody),
    });
    expect(res).toEqual({ ok: true, applied: true });
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-btcpay-partial'))
        .unique();
      expect(order?.status).toBe('underpaid'); // NOT paid
      expect(order?.paidRatio).toBeCloseTo(0.8, 9);
      expect((await ctx.db.get(userId))?.tierId).toBe(freeTierId);
      const audits = await ctx.db.query('auditLog').collect();
      expect(audits.some((a) => a.action === 'billing.underpayment_seen')).toBe(true);
    });
  });

  test('a Settled invoice within the tolerance grants', async () => {
    stubBtcpayApi([{ amount: '0.0002', totalPaid: '0.000196', paymentMethodPaid: '0.000196' }]);
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-btcpay-tol');
    const rawBody = JSON.stringify({
      type: 'InvoiceSettled',
      invoiceId: 'inv_t',
      metadata: { orderId: 'ref-btcpay-tol' },
    });
    await t.action(internal.billing.ingestEvent, {
      processor: 'btcpay',
      rawBody,
      signature: await signBtcpay(rawBody),
    });
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-btcpay-tol'))
        .unique();
      expect(order?.status).toBe('paid');
      expect((await ctx.db.get(userId))?.tierId).toBe(memberTierId);
    });
  });

  test('an invoice that expired holding a partial payment is held, not expired', async () => {
    stubBtcpayApi([{ amount: '0.0002', totalPaid: '0.0001', paymentMethodPaid: '0.0001' }]);
    const t = convexTest(schema, modules);
    const { userId, memberTierId, freeTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-btcpay-exp');
    const rawBody = JSON.stringify({
      type: 'InvoiceExpired',
      invoiceId: 'inv_e',
      partiallyPaid: true,
      metadata: { orderId: 'ref-btcpay-exp' },
    });
    await t.action(internal.billing.ingestEvent, {
      processor: 'btcpay',
      rawBody,
      signature: await signBtcpay(rawBody),
    });
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-btcpay-exp'))
        .unique();
      expect(order?.status).toBe('underpaid');
      expect(order?.paidRatio).toBeCloseTo(0.5, 9);
      expect((await ctx.db.get(userId))?.tierId).toBe(freeTierId);
    });
  });

  test('an unreadable settle detail still grants but audits the weakened guard', async () => {
    // The store API is configured but the invoice read fails — the real-world
    // cause is an API key without btcpay.store.canviewinvoices, which the setup
    // runbook wrongly advised until 2026-08. The invoice-id binding still holds
    // so this DOES grant, but the amount + PaidPartial guards ran on nothing,
    // so the misconfiguration must not be silent.
    vi.stubEnv('BTCPAY_API_URL', 'https://btcpay.test');
    vi.stubEnv('BTCPAY_STORE_ID', 'store_1');
    vi.stubEnv('BTCPAY_API_KEY', 'k');
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('forbidden', { status: 403 })),
    );
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-btcpay-nodetail');
    const rawBody = JSON.stringify({
      type: 'InvoiceSettled',
      invoiceId: 'inv_nd',
      metadata: { orderId: 'ref-btcpay-nodetail' },
    });
    const res = await t.action(internal.billing.ingestEvent, {
      processor: 'btcpay',
      rawBody,
      signature: await signBtcpay(rawBody),
    });
    expect(res).toEqual({ ok: true, applied: true });
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-btcpay-nodetail'))
        .unique();
      expect(order?.status).toBe('paid'); // the checkoutRef binding is still a valid guard
      expect(order?.tierId).toBe(memberTierId);
      const audits = await ctx.db.query('auditLog').collect();
      expect(audits.some((a) => a.action === 'billing.settle_detail_unavailable')).toBe(true);
      // Not an underpayment — we simply couldn't tell either way.
      expect(audits.some((a) => a.action === 'billing.underpayment_seen')).toBe(false);
    });
  });

  test('a redelivered settled event dedupes (no double grant)', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-btcpay-dup');
    const rawBody = JSON.stringify({
      type: 'InvoiceSettled',
      invoiceId: 'inv_3',
      metadata: { orderId: 'ref-btcpay-dup' },
    });
    const signature = await signBtcpay(rawBody);
    const first = await t.action(internal.billing.ingestEvent, {
      processor: 'btcpay',
      rawBody,
      signature,
    });
    expect(first).toEqual({ ok: true, applied: true });
    const expiryAfterFirst = await t.run(
      async (ctx) => (await ctx.db.get(userId))!.membershipExpiresAt,
    );
    const second = await t.action(internal.billing.ingestEvent, {
      processor: 'btcpay',
      rawBody,
      signature,
    });
    expect(second).toEqual({ ok: true, applied: false, duplicate: true });
    await t.run(async (ctx) => {
      expect((await ctx.db.get(userId))!.membershipExpiresAt).toBe(expiryAfterFirst);
    });
  });

  test('a bad signature is rejected', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-btcpay-bad');
    const rawBody = JSON.stringify({
      type: 'InvoiceSettled',
      invoiceId: 'inv_4',
      metadata: { orderId: 'ref-btcpay-bad' },
    });
    await expect(
      t.action(internal.billing.ingestEvent, {
        processor: 'btcpay',
        rawBody,
        signature: 'sha256=deadbeef',
      }),
    ).rejects.toThrow();
  });

  test('a non-invoice store event is acked without touching any order', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-btcpay-noop');
    const rawBody = JSON.stringify({ type: 'PayoutCreated', payoutId: 'p1' });
    const res = await t.action(internal.billing.ingestEvent, {
      processor: 'btcpay',
      rawBody,
      signature: await signBtcpay(rawBody),
    });
    expect(res).toEqual({ ok: true, applied: false });
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-btcpay-noop'))
        .unique();
      expect(order?.status).toBe('pending'); // untouched
    });
  });

  test('unset webhook secret throws the typed billing.not_configured ConvexError', async () => {
    vi.stubEnv('BTCPAY_WEBHOOK_SECRET', '');
    const t = convexTest(schema, modules);
    let thrown: unknown;
    try {
      await t.action(internal.billing.ingestEvent, {
        processor: 'btcpay',
        rawBody: '{}',
        signature: 'sha256=x',
      });
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(ConvexError);
    expect((thrown as ConvexError<{ code: string }>).data.code).toBe('billing.not_configured');
  });
});

describe('billing.ingestEvent (PayPal)', () => {
  beforeEach(() => {
    vi.stubEnv('PAYPAL_CLIENT_ID', 'pp-client');
    vi.stubEnv('PAYPAL_SECRET', 'pp-secret');
    vi.stubEnv('PAYPAL_WEBHOOK_ID', 'wh-id');
    vi.stubEnv('PAYPAL_API_BASE', 'https://api-m.sandbox.paypal.com');
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  function stubPayPal(verification = 'SUCCESS', captureReply?: () => Response) {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const u = String(url);
        const ok = (body: unknown) =>
          new Response(JSON.stringify(body), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          });
        if (u.includes('/v1/oauth2/token')) return ok({ access_token: 'tok' });
        if (u.includes('/verify-webhook-signature'))
          return ok({ verification_status: verification });
        if (u.endsWith('/capture') && captureReply) return captureReply();
        return new Response('{}', { status: 404 });
      }),
    );
  }

  const ppHeaders = {
    'paypal-auth-algo': 'SHA256withRSA',
    'paypal-cert-url': 'https://api.paypal.com/cert',
    'paypal-transmission-id': 'tx-1',
    'paypal-transmission-sig': 'sig',
    'paypal-transmission-time': '2026-06-11T00:00:00Z',
  };

  test('a verified PAYMENT.CAPTURE.COMPLETED extends membership', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPayPalOrder(t, userId, memberTierId, 'ref-paypal');
    stubPayPal('SUCCESS');
    const rawBody = JSON.stringify({
      id: 'WH-1',
      event_type: 'PAYMENT.CAPTURE.COMPLETED',
      resource: {
        id: 'CAP-1',
        custom_id: 'ref-paypal',
        status: 'COMPLETED',
        amount: { value: '14.00', currency_code: 'USD' },
        supplementary_data: { related_ids: { order_id: 'PP-ORDER-1' } },
      },
    });
    const res = await t.action(internal.billing.ingestEvent, {
      processor: 'paypal',
      rawBody,
      headers: ppHeaders,
    });
    expect(res).toEqual({ ok: true, applied: true });
    await t.run(async (ctx) => {
      const user = await ctx.db.get(userId);
      expect(user?.tierId).toBe(memberTierId);
      expect(user?.membershipExpiresAt).toBeGreaterThan(Date.now());
    });
  });

  test.each(['DECLINED', 'COMPLETED'] as const)(
    'pending gift followed by %s',
    async (finalStatus) => {
      const t = convexTest(schema, modules);
      const { userId, memberTierId, freeTierId } = await seedTiersAndUser(t);
      const ref = 'ref-gift-paypal';
      const orderId = await insertPayPalOrder(t, userId, memberTierId, ref);
      await t.run((ctx) => ctx.db.patch(orderId, { kind: 'gift', quantity: 2 }));
      const capture = {
        id: 'CAP-1',
        status: 'PENDING',
        amount: { value: '14.00', currency_code: 'USD' },
      };
      stubPayPal('SUCCESS', () =>
        Response.json({
          id: 'PP-ORDER-1',
          purchase_units: [{ custom_id: ref, payments: { captures: [capture] } }],
        }),
      );
      const deliver = (id: string, event_type: string, resource: object) =>
        t.action(internal.billing.ingestEvent, {
          processor: 'paypal',
          headers: ppHeaders,
          rawBody: JSON.stringify({ id, event_type, resource }),
        });
      const approve = () =>
        deliver('WH-APPROVE', 'CHECKOUT.ORDER.APPROVED', {
          id: 'PP-ORDER-1',
          purchase_units: [{ custom_id: ref }],
        });
      const state = () =>
        t.run(async (ctx) => ({
          order: await ctx.db.get(orderId),
          codes: await ctx.db.query('redemptionCodes').collect(),
          user: await ctx.db.get(userId),
        }));
      await approve();
      expect((await approve()).duplicate).toBe(true);
      let snapshot = await state();
      expect(snapshot.order?.status).toBe('confirming');
      expect(snapshot.codes).toHaveLength(0);
      expect(snapshot.order?.giftReveal).toBeUndefined();
      expect(snapshot.user?.tierId).toBe(freeTierId);

      capture.status = finalStatus;
      if (finalStatus === 'COMPLETED') await approve(); // same approval ID sees settlement
      const type =
        finalStatus === 'COMPLETED' ? 'PAYMENT.CAPTURE.COMPLETED' : 'PAYMENT.CAPTURE.DENIED';
      const terminal = () =>
        deliver('WH-FINAL', type, {
          ...capture,
          custom_id: ref,
          supplementary_data: { related_ids: { order_id: 'PP-ORDER-1' } },
        });
      await terminal();
      expect((await terminal()).duplicate).toBe(true);
      snapshot = await state();
      expect(snapshot.order?.status).toBe(finalStatus === 'COMPLETED' ? 'paid' : 'failed');
      expect(snapshot.codes).toHaveLength(finalStatus === 'COMPLETED' ? 2 : 0);
      expect(snapshot.order?.giftReveal ?? []).toHaveLength(snapshot.codes.length);
      expect(snapshot.user?.tierId).toBe(freeTierId);
    },
  );

  test.each([
    ['PP-OTHER', '14.00', 'USD'],
    ['PP-ORDER-1', '13.99', 'USD'],
    ['PP-ORDER-1', '14.00', 'EUR'],
  ])(
    'checks captured order and money before granting (%s %s %s)',
    async (orderId, value, currency_code) => {
      const t = convexTest(schema, modules);
      const { userId, freeTierId, memberTierId } = await seedTiersAndUser(t);
      const id = await insertPayPalOrder(t, userId, memberTierId, 'ref-check');
      stubPayPal();
      const result = await t.action(internal.billing.ingestEvent, {
        processor: 'paypal',
        headers: ppHeaders,
        rawBody: JSON.stringify({
          id: 'WH-check',
          event_type: 'PAYMENT.CAPTURE.COMPLETED',
          resource: {
            id: 'CAP-check',
            custom_id: 'ref-check',
            status: 'COMPLETED',
            amount: { value, currency_code },
            supplementary_data: { related_ids: { order_id: orderId } },
          },
        }),
      });
      expect(result.applied).toBe(false);
      expect((await t.run((ctx) => ctx.db.get(id)))?.status).toBe('pending');
      expect((await t.run((ctx) => ctx.db.get(userId)))?.tierId).toBe(freeTierId);
    },
  );

  test('a FAILURE verification is rejected', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPayPalOrder(t, userId, memberTierId, 'ref-paypal-fail');
    stubPayPal('FAILURE');
    const rawBody = JSON.stringify({
      id: 'WH-2',
      event_type: 'PAYMENT.CAPTURE.COMPLETED',
      resource: { id: 'CAP-2', custom_id: 'ref-paypal-fail' },
    });
    await expect(
      t.action(internal.billing.ingestEvent, { processor: 'paypal', rawBody, headers: ppHeaders }),
    ).rejects.toThrow();
  });
});

describe('processor secrets resolve from the DB (env fallback)', () => {
  afterEach(() => vi.unstubAllEnvs());

  test('a NOWPayments IPN verifies against the DB-stored secret with no env set', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-dbsecret');
    const DB_SECRET = 'db-stored-ipn-secret';
    await t.run((ctx) =>
      ctx.db.insert('appSettings', {
        key: 'billing.secret.nowpayments.ipnSecret',
        value: JSON.stringify(DB_SECRET),
        updatedAt: Date.now(),
      }),
    );
    const payload = {
      payment_status: 'finished',
      payment_id: 55,
      order_id: 'ref-dbsecret',
      ...FULL_AMOUNTS,
    };
    const sorted = JSON.stringify(payload, Object.keys(payload).sort());
    const signature = await hmacSha512Hex(DB_SECRET, sorted); // signed with the DB secret
    const res = await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature,
    });
    expect(res).toEqual({ ok: true, applied: true });
    await t.run(async (ctx) => {
      const user = await ctx.db.get(userId);
      expect(user?.membershipExpiresAt).toBeGreaterThan(Date.now());
    });
  });
});

describe('billing.applyEvent single-grant guard', () => {
  afterEach(() => vi.unstubAllEnvs());

  test('two paid events grant membership exactly once', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-once', 91);
    const first = await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-once',
      status: 'paid',
      processorRef: 'p1',
    });
    expect(first).toEqual({ applied: true, granted: true });
    const expiry1 = await t.run(async (ctx) => (await ctx.db.get(userId))?.membershipExpiresAt);
    const second = await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-once',
      status: 'paid',
      processorRef: 'p1',
    });
    expect(second).toEqual({ applied: false, granted: false });
    const expiry2 = await t.run(async (ctx) => (await ctx.db.get(userId))?.membershipExpiresAt);
    expect(expiry2).toBe(expiry1);
  });
});

describe('billing.applyEvent grant cross-checks', () => {
  afterEach(() => vi.unstubAllEnvs());

  test('an underpaid amount refuses the grant and audits it', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertPendingOrder(t, userId, memberTierId, 'ref-under');
    const res = await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-under',
      status: 'paid',
      processorRef: 'p1',
      amountMinor: 1, // 1 cent against a $14.00 order
      amountCurrency: 'USD',
    });
    expect(res).toEqual({ applied: false, granted: false });
    await t.run(async (ctx) => {
      expect((await ctx.db.get(orderId))!.status).toBe('pending'); // untouched
      expect((await ctx.db.get(userId))!.membershipExpiresAt).toBeUndefined();
      const audits = await ctx.db.query('auditLog').collect();
      const refused = audits.find((a) => a.action === 'billing.grant_refused');
      expect(refused).toBeTruthy();
      expect(refused!.payload).toMatchObject({ reason: 'amount_mismatch', reportedMinor: 1 });
    });
  });

  test('a wrong currency refuses; the exact amount (±1 cent) grants', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-cur');
    const wrongCurrency = await t.mutation(internal.billing.applyEvent, {
      processor: 'stripe',
      orderRef: 'ref-cur',
      status: 'paid',
      processorRef: 'cs_1',
      amountMinor: 1400,
      amountCurrency: 'EUR',
    });
    expect(wrongCurrency).toEqual({ applied: false, granted: false });
    const ok = await t.mutation(internal.billing.applyEvent, {
      processor: 'stripe',
      orderRef: 'ref-cur',
      status: 'paid',
      processorRef: 'cs_1',
      amountMinor: 1399, // within the 1-cent decimal-round-trip tolerance
      amountCurrency: 'USD',
    });
    expect(ok).toEqual({ applied: true, granted: true });
  });

  test('a checkoutRef that does not match the stored processorRef refuses (forged-invoice guard)', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertPendingOrder(t, userId, memberTierId, 'ref-forged');
    // The checkout stored the invoice FCP minted; the settle event names another.
    await t.run((ctx) => ctx.db.patch(orderId, { processorRef: 'invoice-legit' }));
    const forged = await t.mutation(internal.billing.applyEvent, {
      processor: 'btcpay',
      orderRef: 'ref-forged',
      status: 'paid',
      processorRef: 'invoice-attacker',
      checkoutRef: 'invoice-attacker',
    });
    expect(forged).toEqual({ applied: false, granted: false });
    await t.run(async (ctx) => {
      expect((await ctx.db.get(orderId))!.status).toBe('pending');
      const audits = await ctx.db.query('auditLog').collect();
      expect(audits.some((a) => a.action === 'billing.grant_refused')).toBe(true);
    });
    // The REAL invoice's settle event still grants.
    const legit = await t.mutation(internal.billing.applyEvent, {
      processor: 'btcpay',
      orderRef: 'ref-forged',
      status: 'paid',
      processorRef: 'invoice-legit',
      checkoutRef: 'invoice-legit',
    });
    expect(legit).toEqual({ applied: true, granted: true });
  });

  test('a refund-class event for an already-paid order audits billing.refund_seen', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPayPalOrder(t, userId, memberTierId, 'ref-refund');
    await t.mutation(internal.billing.applyEvent, {
      processor: 'paypal',
      orderRef: 'ref-refund',
      status: 'paid',
      processorRef: 'cap_1',
      checkoutRef: 'PP-ORDER-1',
      amountMinor: 1400,
      amountCurrency: 'USD',
    });
    const res = await t.mutation(internal.billing.applyEvent, {
      processor: 'paypal',
      orderRef: 'ref-refund',
      status: 'failed', // PAYMENT.CAPTURE.REFUNDED maps here
      processorRef: 'refund_1',
    });
    expect(res).toEqual({ applied: false, granted: false });
    await t.run(async (ctx) => {
      const audits = await ctx.db.query('auditLog').collect();
      expect(audits.some((a) => a.action === 'billing.refund_seen')).toBe(true);
      // Membership stays live (operator decides) — refund is a signal, not a revoke.
      expect((await ctx.db.get(userId))!.membershipExpiresAt).toBeTruthy();
    });
  });

  test('a refund unwinds the donation pool + voids pending/converted referrals (membership kept)', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    // Donation config + a referral row for the buyer (converted = mid-vest).
    await t.run((ctx) =>
      ctx.db.insert('appSettings', {
        key: 'billing.donation.enabled',
        value: 'true',
        updatedAt: 0,
      }),
    );
    const referrerId = await t.run((ctx) =>
      ctx.db.insert('users', { tierId: memberTierId, status: 'active', updatedAt: Date.now() }),
    );
    const referralId = await t.run((ctx) =>
      ctx.db.insert('referrals', {
        referrerUserId: referrerId,
        refereeUserId: userId,
        status: 'converted',
        updatedAt: Date.now(),
      }),
    );
    // A paid membership order that carried a $5 donation.
    await t.run((ctx) =>
      ctx.db.insert('billingOrders', {
        processor: 'nowpayments',
        opaqueRef: 'ref-refund2',
        userId,
        tierId: memberTierId,
        durationDays: 91,
        amountCents: 1400,
        donationCents: 500,
        currency: 'USD',
        status: 'pending',
        updatedAt: Date.now(),
      }),
    );
    await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-refund2',
      status: 'paid',
      processorRef: 'pay-r2',
    });
    // The pool got the $5 and the user aggregates bumped.
    await t.run(async (ctx) => {
      const pool = await ctx.db
        .query('appState')
        .withIndex('by_key', (q) => q.eq('key', 'donation:freeBonus'))
        .unique();
      const poolState = JSON.parse(pool!.value);
      expect(poolState.donatedCents).toBe(500);
      // The gift lands in today's (UTC) bucket, stamped with its funding window.
      const today = new Date().toISOString().slice(0, 10);
      expect(poolState.buckets).toEqual([
        { d: today, c: 500, x: expect.any(Number) as unknown as number },
      ]);
      expect(poolState.buckets[0].x).toBeGreaterThan(Date.now());
      const u = await ctx.db.get(userId);
      expect(u!.donatedCentsTotal).toBe(500);
      expect(u!.donationCount).toBe(1);
      expect(u!.firstDonatedAt).toBeTypeOf('number');
    });

    // Refund lands: the pool drains back, the referral voids, membership stays.
    await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-refund2',
      status: 'failed',
      processorRef: 'refund_r2',
    });
    await t.run(async (ctx) => {
      const pool = await ctx.db
        .query('appState')
        .withIndex('by_key', (q) => q.eq('key', 'donation:freeBonus'))
        .unique();
      const drained = JSON.parse(pool!.value);
      expect(drained.donatedCents).toBe(0);
      // The refunded cents came back out of the live bucket, which is now empty
      // and dropped entirely.
      expect(drained.buckets).toEqual([]);
      const ref = await ctx.db.get(referralId);
      expect(ref!.status).toBe('void');
      expect(ref!.voidReason).toBe('refund');
      expect((await ctx.db.get(userId))!.membershipExpiresAt).toBeTruthy();
      const audits = await ctx.db.query('auditLog').collect();
      expect(audits.some((a) => a.action === 'referral.void' && a.targetId === referralId)).toBe(
        true,
      );
      // The refund schedules an IMMEDIATE fleet re-cap (symmetric with the
      // grant-side fundDonation) — the refunded bonus must not linger on the
      // fleet until the next hourly reconcile.
      const scheduled = await ctx.db.system.query('_scheduled_functions').collect();
      expect(scheduled.some((f) => f.name.includes('applyFreeBonus'))).toBe(true);
    });
  });

  test('a second paid event with a DIFFERENT payment id audits billing.overpayment_seen (no double grant)', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPendingOrder(t, userId, memberTierId, 'ref-overpay');
    // First payment settles the invoice and grants.
    await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-overpay',
      status: 'paid',
      processorRef: 'pay-1',
    });
    const expiryAfterFirst = (await t.run((ctx) => ctx.db.get(userId)))!.membershipExpiresAt;
    // A second transaction finishes on the SAME invoice (a top-up after an
    // underpayment) — never grants again, and it's audited for refund review.
    const res = await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-overpay',
      status: 'paid',
      processorRef: 'pay-2',
    });
    expect(res).toEqual({ applied: false, granted: false });
    await t.run(async (ctx) => {
      const audits = await ctx.db.query('auditLog').collect();
      expect(audits.some((a) => a.action === 'billing.overpayment_seen')).toBe(true);
      expect((await ctx.db.get(userId))!.membershipExpiresAt).toBe(expiryAfterFirst);
    });
    // A re-delivery of the SAME payment id does NOT audit (plain idempotency).
    await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-overpay',
      status: 'paid',
      processorRef: 'pay-1',
    });
    await t.run(async (ctx) => {
      const audits = await ctx.db.query('auditLog').collect();
      expect(audits.filter((a) => a.action === 'billing.overpayment_seen')).toHaveLength(1);
    });
  });

  test('a SECOND refund event does NOT re-unwind the donation; the donor badge unwinds once (Review C-F2/F5)', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await t.run((ctx) =>
      ctx.db.insert('appSettings', {
        key: 'billing.donation.enabled',
        value: 'true',
        updatedAt: 0,
      }),
    );
    await t.run((ctx) =>
      ctx.db.insert('billingOrders', {
        processor: 'stripe',
        opaqueRef: 'ref-refund3',
        userId,
        tierId: memberTierId,
        durationDays: 91,
        amountCents: 1400,
        donationCents: 500,
        currency: 'USD',
        status: 'pending',
        updatedAt: Date.now(),
      }),
    );
    await t.mutation(internal.billing.applyEvent, {
      processor: 'stripe',
      orderRef: 'ref-refund3',
      status: 'paid',
      processorRef: 'ch_1',
    });
    // Simulate a LATER $10 donation landing in the same pool, so a double
    // unwind is observable (500 → 500 vs the buggy 500 → 0).
    await t.run(async (ctx) => {
      const pool = await ctx.db
        .query('appState')
        .withIndex('by_key', (q) => q.eq('key', 'donation:freeBonus'))
        .unique();
      const state = JSON.parse(pool!.value) as Record<string, unknown>;
      await ctx.db.patch(pool!._id, {
        value: JSON.stringify({ ...state, donatedCents: 1500 }),
      });
    });
    // Stripe emits one charge.refunded per (partial) refund — distinct ids.
    await t.mutation(internal.billing.applyEvent, {
      processor: 'stripe',
      orderRef: 'ref-refund3',
      status: 'failed',
      processorRef: 're_1',
    });
    await t.mutation(internal.billing.applyEvent, {
      processor: 'stripe',
      orderRef: 'ref-refund3',
      status: 'failed',
      processorRef: 're_2',
    });
    await t.run(async (ctx) => {
      const pool = await ctx.db
        .query('appState')
        .withIndex('by_key', (q) => q.eq('key', 'donation:freeBonus'))
        .unique();
      // 1500 − 500 ONCE (not twice): the second refund event is an audit-only no-op.
      expect(JSON.parse(pool!.value).donatedCents).toBe(1000);
      const u = await ctx.db.get(userId);
      // Donor aggregates + badge unwound (and clamped — never negative).
      expect(u!.donatedCentsTotal).toBe(0);
      expect(u!.donationCount).toBe(0);
      expect(u!.firstDonatedAt).toBeUndefined();
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-refund3'))
        .unique();
      expect(order!.donationUnwoundAt).toBeTypeOf('number');
      // Both refund events still audited (the operator's queue keeps both).
      const refunds = (await ctx.db.query('auditLog').collect()).filter(
        (a) => a.action === 'billing.refund_seen',
      );
      expect(refunds).toHaveLength(2);
    });
  });

  test("PayPal's normal two-event flow does NOT false-positive overpayment (Review C-F1)", async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertPayPalOrder(t, userId, memberTierId, 'ref-pp');
    // Event 1: CHECKOUT.ORDER.APPROVED → captured server-side → paid, storing
    // the ORDER id as the order's processorRef.
    await t.mutation(internal.billing.applyEvent, {
      processor: 'paypal',
      orderRef: 'ref-pp',
      status: 'paid',
      processorRef: 'PP-ORDER-1',
      checkoutRef: 'PP-ORDER-1',
      amountMinor: 1400,
      amountCurrency: 'USD',
    });
    // Event 2: PAYMENT.CAPTURE.COMPLETED — distinct resource (capture id) but
    // the SAME payment (checkoutRef = the linked order id). Not an overpayment.
    await t.mutation(internal.billing.applyEvent, {
      processor: 'paypal',
      orderRef: 'ref-pp',
      status: 'paid',
      processorRef: 'CAPTURE-9',
      checkoutRef: 'PP-ORDER-1',
    });
    await t.run(async (ctx) => {
      const audits = await ctx.db.query('auditLog').collect();
      expect(audits.some((a) => a.action === 'billing.overpayment_seen')).toBe(false);
    });
    // Control: a genuinely DIFFERENT payment (checkoutRef matches neither id)
    // still audits.
    await t.mutation(internal.billing.applyEvent, {
      processor: 'paypal',
      orderRef: 'ref-pp',
      status: 'paid',
      processorRef: 'CAPTURE-X',
      checkoutRef: 'PP-ORDER-OTHER',
    });
    await t.run(async (ctx) => {
      const audits = await ctx.db.query('auditLog').collect();
      expect(audits.filter((a) => a.action === 'billing.overpayment_seen')).toHaveLength(1);
    });
  });

  test('a paid grant lifts an idle-deactivated (inactive) account back to active', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await t.run((ctx) => ctx.db.patch(userId, { status: 'inactive' }));
    await insertPendingOrder(t, userId, memberTierId, 'ref-inactive');
    const res = await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-inactive',
      status: 'paid',
      processorRef: 'p1',
    });
    expect(res).toEqual({ applied: true, granted: true });
    await t.run(async (ctx) => {
      const user = await ctx.db.get(userId);
      expect(user!.status).toBe('active');
      expect(user!.tierId).toBe(memberTierId);
    });
  });
});

describe('billing pending sweep ↔ late payment', () => {
  afterEach(() => vi.unstubAllEnvs());

  test('the sweep expires stale pending/confirming orders and NEVER grants', async () => {
    // Sub-millisecond TTL (a literal 0 falls back to the 48h default) + a short
    // sleep so the just-inserted rows age past the cutoff.
    vi.stubEnv('BILLING_PENDING_TTL_HOURS', '0.000001');
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const pendingId = await insertPendingOrder(t, userId, memberTierId, 'ref-stale');
    const confirmingId = await insertPendingOrder(t, userId, memberTierId, 'ref-stale-2');
    await t.run((ctx) => ctx.db.patch(confirmingId, { status: 'confirming' }));
    await new Promise((r) => setTimeout(r, 15));

    const { expired } = await t.mutation(internal.retention.expireStalePendingOrders, {});
    expect(expired).toBe(2);
    await t.run(async (ctx) => {
      expect((await ctx.db.get(pendingId))!.status).toBe('expired');
      expect((await ctx.db.get(confirmingId))!.status).toBe('expired');
      expect((await ctx.db.get(userId))!.membershipExpiresAt).toBeUndefined();
    });
  });

  test('the sweep never expires an underpaid order (the money arrived)', async () => {
    vi.stubEnv('BILLING_PENDING_TTL_HOURS', '0.000001');
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertPendingOrder(t, userId, memberTierId, 'ref-held');
    await t.run((ctx) => ctx.db.patch(orderId, { status: 'underpaid', paidRatio: 0.5 }));
    await new Promise((r) => setTimeout(r, 15));
    const { expired } = await t.mutation(internal.retention.expireStalePendingOrders, {});
    expect(expired).toBe(0);
    // Nor does a late expiry webhook bury it.
    await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-held',
      status: 'expired',
      processorRef: 'p-held',
    });
    await t.run(async (ctx) => {
      expect((await ctx.db.get(orderId))!.status).toBe('underpaid');
    });
  });

  test('a short payment arriving after the sweep expired the order is still held', async () => {
    vi.stubEnv('BILLING_PENDING_TTL_HOURS', '0.000001');
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertPendingOrder(t, userId, memberTierId, 'ref-late-short');
    await new Promise((r) => setTimeout(r, 15));
    await t.mutation(internal.retention.expireStalePendingOrders, {});
    await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-late-short',
      status: 'paid',
      processorRef: 'p-ls',
      underpaid: true,
      paidRatio: 0.6,
    });
    await t.run(async (ctx) => {
      expect((await ctx.db.get(orderId))!.status).toBe('underpaid');
    });
  });

  test('a LATE paid webhook still grants after the sweep expired the order', async () => {
    vi.stubEnv('BILLING_PENDING_TTL_HOURS', '0.000001');
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertPendingOrder(t, userId, memberTierId, 'ref-late');
    await new Promise((r) => setTimeout(r, 15));
    await t.mutation(internal.retention.expireStalePendingOrders, {});
    await t.run(async (ctx) => {
      expect((await ctx.db.get(orderId))!.status).toBe('expired');
    });

    // A slow crypto confirmation lands after expiry: money must not be lost.
    const res = await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-late',
      status: 'paid',
      processorRef: 'p1',
    });
    expect(res).toEqual({ applied: true, granted: true });
    await t.run(async (ctx) => {
      expect((await ctx.db.get(orderId))!.status).toBe('paid');
      expect((await ctx.db.get(userId))!.membershipExpiresAt).toBeTruthy();
    });
  });
});

describe('bank payments (ACH) take days to clear', () => {
  const HOUR = 3_600_000;
  const DAY = 24 * HOUR;
  const SECRET = 'whsec_test';
  const T0 = Date.UTC(2026, 0, 1);

  beforeEach(() => {
    vi.stubEnv('STRIPE_API_KEY', 'sk_test');
    vi.stubEnv('STRIPE_WEBHOOK_SECRET', SECRET);
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(T0);
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllEnvs();
  });

  type T = ReturnType<typeof convexTest>;
  const sweep = (t: T) => t.mutation(internal.retention.expireStalePendingOrders, {});
  const statusOf = (t: T, id: Id<'billingOrders'>) =>
    t.run(async (ctx) => (await ctx.db.get(id))!.status);

  async function insertStripeOrder(
    t: T,
    userId: Id<'users'>,
    tierId: Id<'tiers'>,
    extra: Record<string, unknown> = {},
  ) {
    const id = await insertPendingOrder(t, userId, tierId, 'ref-ach');
    await t.run((ctx) =>
      ctx.db.patch(id, { processor: 'stripe', processorRef: 'cs_ach', ...extra }),
    );
    return id;
  }

  /** Deliver a signed Checkout Session event the way Stripe does. */
  async function stripeEvent(t: T, id: string, type: string, paymentStatus: string) {
    const rawBody = JSON.stringify({
      id,
      type,
      data: {
        object: {
          id: 'cs_ach',
          client_reference_id: 'ref-ach',
          payment_status: paymentStatus,
          amount_total: 1400,
          currency: 'usd',
        },
      },
    });
    const ts = Math.floor(Date.now() / 1000);
    const signature = `t=${ts},v1=${await hmacSha256Hex(SECRET, `${ts}.${rawBody}`)}`;
    return t.action(internal.billing.ingestEvent, {
      processor: 'stripe',
      rawBody,
      signature,
    });
  }

  test('an ACH order outlives the 48 h sweep, then grants exactly once', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertStripeOrder(t, userId, memberTierId);
    await stripeEvent(t, 'evt_1', 'checkout.session.completed', 'unpaid');
    expect(await statusOf(t, orderId)).toBe('confirming');

    // The slowest documented path (micro-deposits, then clearing) is about 20 days.
    for (const days of [3, 8, 21]) {
      vi.setSystemTime(T0 + days * DAY);
      expect((await sweep(t)).expired).toBe(0);
    }
    expect(
      await t.query(internal.billing.getOrderStatus, { opaqueRef: 'ref-ach', userId }),
    ).toMatchObject({ status: 'confirming', bankPayment: true });

    await stripeEvent(t, 'evt_2', 'checkout.session.async_payment_succeeded', 'paid');
    const granted = await t.run(async (ctx) => (await ctx.db.get(userId))!.membershipExpiresAt);
    // Fake Date may read a few ms late (the test library keeps insert times unique).
    expect(Math.abs(granted! - (T0 + (21 + 91) * DAY))).toBeLessThan(1000);

    // Neither a redelivery nor a second event extends it again.
    vi.setSystemTime(T0 + 22 * DAY);
    await stripeEvent(t, 'evt_2', 'checkout.session.async_payment_succeeded', 'paid');
    await stripeEvent(t, 'evt_3', 'checkout.session.async_payment_succeeded', 'paid');
    expect(await statusOf(t, orderId)).toBe('paid');
    expect(await t.run(async (ctx) => (await ctx.db.get(userId))!.membershipExpiresAt)).toBe(
      granted,
    );
    expect(
      await t.query(internal.billing.getOrderStatus, { opaqueRef: 'ref-ach', userId }),
    ).toMatchObject({ status: 'paid', bankPayment: false });
  });

  test('an ACH payment that fails after days closes the order and grants nothing', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertStripeOrder(t, userId, memberTierId);
    await stripeEvent(t, 'evt_1', 'checkout.session.completed', 'unpaid');
    vi.setSystemTime(T0 + 6 * DAY);
    await sweep(t);
    await stripeEvent(t, 'evt_2', 'checkout.session.async_payment_failed', 'unpaid');
    expect(await statusOf(t, orderId)).toBe('failed');
    expect(
      await t.run(async (ctx) => (await ctx.db.get(userId))!.membershipExpiresAt ?? null),
    ).toBeNull();
  });

  test('a checkout nobody submitted, and stuck crypto, still expire after 48 h', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const abandoned = await insertStripeOrder(t, userId, memberTierId);
    const crypto = await insertPendingOrder(t, userId, memberTierId, 'ref-crypto');
    const paypal = await insertPayPalOrder(t, userId, memberTierId, 'ref-paypal');
    await t.run(async (ctx) => {
      await ctx.db.patch(crypto, { status: 'confirming' });
      await ctx.db.patch(paypal, { status: 'confirming' });
    });
    vi.setSystemTime(T0 + 47 * HOUR);
    expect((await sweep(t)).expired).toBe(0);
    vi.setSystemTime(T0 + 49 * HOUR);
    expect((await sweep(t)).expired).toBe(2);
    expect(await statusOf(t, abandoned)).toBe('expired');
    expect(await statusOf(t, crypto)).toBe('expired');
    // A bank-funded PayPal payment gets the same time as ACH.
    expect(await statusOf(t, paypal)).toBe('confirming');
  });

  test('a bank payment nobody ever settles expires in the end', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertStripeOrder(t, userId, memberTierId, { status: 'confirming' });
    vi.setSystemTime(T0 + 31 * DAY);
    expect((await sweep(t)).expired).toBe(1);
    expect(await statusOf(t, orderId)).toBe('expired');
  });

  test('the account view says what the clearing payment will buy', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const kind = () => t.run((ctx) => pendingBankOrderKindOf(ctx.db, userId));
    const crypto = await insertPendingOrder(t, userId, memberTierId, 'ref-crypto');
    await t.run((ctx) => ctx.db.patch(crypto, { status: 'confirming' }));
    const orderId = await insertStripeOrder(t, userId, memberTierId, { kind: 'gift' });
    expect(await kind()).toBeNull();
    await t.run((ctx) => ctx.db.patch(orderId, { status: 'confirming' }));
    expect(await kind()).toBe('gift');
    await t.run((ctx) => ctx.db.patch(orderId, { status: 'paid' }));
    expect(await kind()).toBeNull();
  });

  test('gift codes bought from a bank stay readable for two weeks after it clears', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertStripeOrder(t, userId, memberTierId, { kind: 'gift', quantity: 1 });
    await stripeEvent(t, 'evt_1', 'checkout.session.completed', 'unpaid');
    vi.setSystemTime(T0 + 5 * DAY);
    await stripeEvent(t, 'evt_2', 'checkout.session.async_payment_succeeded', 'paid');
    const clear = () => t.mutation(internal.retention.clearStaleGiftReveals, {});
    const codes = () => t.run(async (ctx) => (await ctx.db.get(orderId))!.giftReveal ?? null);
    vi.setSystemTime(T0 + 18 * DAY);
    expect((await clear()).cleared).toBe(0);
    expect(await codes()).toHaveLength(1);
    vi.setSystemTime(T0 + 20 * DAY);
    expect((await clear()).cleared).toBe(1);
    expect(await codes()).toBeNull();
  });

  test('bank gifts waiting to be read never hold up clearing the gifts behind them', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const gift = async (ref: string, processor: 'stripe' | 'nowpayments', paidAt: number) => {
      const id = await insertPendingOrder(t, userId, memberTierId, ref);
      await t.run((ctx) =>
        ctx.db.patch(id, {
          processor,
          kind: 'gift',
          status: 'paid',
          paidAt,
          giftReveal: [ref],
          giftRevealPending: true,
        }),
      );
      return id;
    };
    const bank = [
      await gift('bank-1', 'stripe', T0 + 5 * DAY),
      await gift('bank-2', 'stripe', T0 + 5 * DAY + HOUR),
    ];
    const crypto = await gift('crypto', 'nowpayments', T0 + 6 * DAY);
    const reveal = (id: Id<'billingOrders'>) =>
      t.run(async (ctx) => (await ctx.db.get(id))!.giftReveal ?? null);
    vi.useRealTimers();
    vi.useFakeTimers();
    vi.setSystemTime(T0 + 8 * DAY);
    // A page of one: the first two pages hold only bank gifts.
    await t.mutation(internal.retention.clearStaleGiftReveals, { limit: 1 });
    await t.finishAllScheduledFunctions(vi.runAllTimers);
    expect(await reveal(crypto)).toBeNull();
    for (const id of bank) expect(await reveal(id)).toHaveLength(1);
  });
});

describe('billing.getOrderStatus scoping', () => {
  afterEach(() => vi.unstubAllEnvs());

  test('a member sees their own order but not another user’s', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const otherUserId = await t.run((ctx) =>
      ctx.db.insert('users', { tierId: memberTierId, status: 'active', updatedAt: Date.now() }),
    );
    await insertPendingOrder(t, userId, memberTierId, 'ref-mine');

    const mine = await t.query(internal.billing.getOrderStatus, {
      opaqueRef: 'ref-mine',
      userId,
    });
    expect(mine?.status).toBe('pending');

    const theirs = await t.query(internal.billing.getOrderStatus, {
      opaqueRef: 'ref-mine',
      userId: otherUserId,
    });
    expect(theirs).toBeNull();
  });
});

describe('billing gift codes', () => {
  beforeEach(() => {
    vi.stubEnv('NOWPAYMENTS_API_KEY', 'np-key');
    vi.stubEnv('NOWPAYMENTS_API_URL', 'https://api-sandbox.nowpayments.io');
    vi.stubEnv('PUBLIC_BASE_URL', 'https://beta.freesocks.example');
    vi.stubEnv('NOWPAYMENTS_IPN_SECRET', IPN_SECRET);
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  const insertGiftOrder = (
    t: ReturnType<typeof convexTest>,
    userId: Id<'users'>,
    tierId: Id<'tiers'>,
    opaqueRef: string,
    quantity: number,
  ): Promise<Id<'billingOrders'>> =>
    t.run((ctx) =>
      ctx.db.insert('billingOrders', {
        processor: 'nowpayments',
        opaqueRef,
        userId,
        tierId,
        durationDays: 91,
        amountCents: 1400 * quantity,
        currency: 'USD',
        status: 'pending',
        kind: 'gift',
        quantity,
        updatedAt: Date.now(),
      }),
    );

  test('a gift checkout inserts a gift order priced by quantity', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await enableBilling(t);
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({ id: 'inv_g', invoice_url: 'https://pay.example/i/inv_g' }),
            { status: 200, headers: { 'content-type': 'application/json' } },
          ),
      ),
    );
    const res = await t.action(internal.billing.createCheckout, {
      userId,
      processor: 'nowpayments',
      months: 3,
      kind: 'gift',
      quantity: 2,
    });
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', res.orderRef))
        .unique();
      expect(order?.kind).toBe('gift');
      expect(order?.quantity).toBe(2);
      expect(order?.amountCents).toBe(2800);
      expect(order?.tierId).toBe(memberTierId);
    });
  });

  test('a refund revokes the codes the gift order bought that nobody redeemed yet', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertGiftOrder(t, userId, memberTierId, 'ref-gift-refund', 3);
    const payload = {
      payment_status: 'finished',
      payment_id: 101,
      order_id: 'ref-gift-refund',
      ...FULL_AMOUNTS,
    };
    await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature: await signIpn(payload),
    });
    const order = await t.run(async (ctx) =>
      ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-gift-refund'))
        .unique(),
    );
    const codesOf = () =>
      t.run((ctx) =>
        ctx.db
          .query('redemptionCodes')
          .withIndex('by_order', (q) => q.eq('purchasedByOrderId', order!._id))
          .collect(),
      );
    const minted = await codesOf();
    expect(minted).toHaveLength(3);
    // One code was already redeemed before the dispute arrived.
    await t.run((ctx) => ctx.db.patch(minted[0]!._id, { status: 'redeemed' }));
    const refund = () =>
      t.mutation(internal.billing.applyEvent, {
        processor: 'nowpayments',
        orderRef: 'ref-gift-refund',
        status: 'failed',
        processorRef: '101',
      });
    await refund();
    const after = await codesOf();
    expect(after.map((c) => c.status).sort()).toEqual(['redeemed', 'revoked', 'revoked']);
    const revokedAudits = async () =>
      t.run(async (ctx) =>
        (await ctx.db.query('auditLog').collect()).filter(
          (a) => a.action === 'billing.gift_codes_revoked',
        ),
      );
    const audits = await revokedAudits();
    expect(audits).toHaveLength(1);
    expect(audits[0]!.payload).toMatchObject({ revoked: 2, alreadyRedeemed: 1 });
    const cleared = await t.run((ctx) => ctx.db.get(order!._id));
    expect(cleared?.giftReveal).toBeUndefined();
    expect(cleared?.giftRevealPending).toBeUndefined();
    // A second refund event finds nothing left to revoke.
    await refund();
    expect(await revokedAudits()).toHaveLength(1);
  });

  test("refunding a crypto invoice's EXTRA payment leaves the gift codes alone", async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertGiftOrder(t, userId, memberTierId, 'ref-gift-extra', 2);
    const payload = {
      payment_status: 'finished',
      payment_id: 201,
      order_id: 'ref-gift-extra',
      ...FULL_AMOUNTS,
    };
    await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature: await signIpn(payload),
    });
    // The buyer paid the invoice a second time (payment 202); that one is refunded.
    await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-gift-extra',
      status: 'failed',
      processorRef: '202',
    });
    const codes = await t.run((ctx) =>
      ctx.db
        .query('redemptionCodes')
        .withIndex('by_purchaser', (q) => q.eq('purchasedByUserId', userId))
        .collect(),
    );
    expect(codes.map((c) => c.status)).toEqual(['active', 'active']);
    const audits = await t.run((ctx) => ctx.db.query('auditLog').collect());
    expect(audits.some((a) => a.action === 'billing.gift_codes_revoked')).toBe(false);
    // Still seen by the operator.
    expect(audits.some((a) => a.action === 'billing.refund_seen')).toBe(true);
  });

  test('a finished IPN mints codes for the buyer WITHOUT extending their own membership', async () => {
    const t = convexTest(schema, modules);
    const { userId, freeTierId, memberTierId } = await seedTiersAndUser(t);
    await insertGiftOrder(t, userId, memberTierId, 'ref-gift', 2);
    const payload = {
      payment_status: 'finished',
      payment_id: 100,
      order_id: 'ref-gift',
      ...FULL_AMOUNTS,
    };
    const res = await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature: await signIpn(payload),
    });
    expect(res).toEqual({ ok: true, applied: true });
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-gift'))
        .unique();
      expect(order?.status).toBe('paid');
      expect(order?.giftReveal?.length).toBe(2);
      const codes = await ctx.db
        .query('redemptionCodes')
        .withIndex('by_purchaser', (q) => q.eq('purchasedByUserId', userId))
        .collect();
      expect(codes).toHaveLength(2);
      expect(codes.every((c) => c.status === 'active' && c.mintedByAdminId === undefined)).toBe(
        true,
      );
      const user = await ctx.db.get(userId);
      expect(user?.tierId).toBe(freeTierId); // membership NOT extended
      expect(user?.membershipExpiresAt).toBeUndefined();
    });
  });

  test('getOrderStatus reveals the codes once; ack clears the buffer', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertGiftOrder(t, userId, memberTierId, 'ref-gift2', 1);
    const payload = {
      payment_status: 'finished',
      payment_id: 101,
      order_id: 'ref-gift2',
      ...FULL_AMOUNTS,
    };
    await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature: await signIpn(payload),
    });
    const status1 = await t.query(internal.billing.getOrderStatus, {
      opaqueRef: 'ref-gift2',
      userId,
    });
    expect(status1?.kind).toBe('gift');
    expect(status1?.giftCodes).toHaveLength(1);
    await t.mutation(internal.billing.ackGiftReveal, { opaqueRef: 'ref-gift2', userId });
    const status2 = await t.query(internal.billing.getOrderStatus, {
      opaqueRef: 'ref-gift2',
      userId,
    });
    expect(status2?.giftCodes).toHaveLength(0);
  });

  test('a replayed gift IPN does not mint extra codes', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertGiftOrder(t, userId, memberTierId, 'ref-gift3', 3);
    const payload = {
      payment_status: 'finished',
      payment_id: 102,
      order_id: 'ref-gift3',
      ...FULL_AMOUNTS,
    };
    const sig = await signIpn(payload);
    await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature: sig,
    });
    await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature: sig,
    });
    const count = await t.run(
      async (ctx) =>
        (
          await ctx.db
            .query('redemptionCodes')
            .withIndex('by_purchaser', (q) => q.eq('purchasedByUserId', userId))
            .collect()
        ).length,
    );
    expect(count).toBe(3);
  });

  test('listPurchasedCodes returns the buyer’s codes, masked, and reflects redemption', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertGiftOrder(t, userId, memberTierId, 'ref-gift4', 1);
    const payload = {
      payment_status: 'finished',
      payment_id: 103,
      order_id: 'ref-gift4',
      ...FULL_AMOUNTS,
    };
    await t.action(internal.billing.ingestEvent, {
      processor: 'nowpayments',
      rawBody: JSON.stringify(payload),
      signature: await signIpn(payload),
    });
    let list = await t.query(internal.membershipCodes.listPurchasedCodes, { userId });
    expect(list).toHaveLength(1);
    expect(list[0].status).toBe('active');
    expect(list[0].codePrefix).toMatch(/^FSM-/);

    // The recipient (a different account) redeems the gift code.
    const recipientId = await t.run((ctx) =>
      ctx.db.insert('users', { tierId: memberTierId, status: 'active', updatedAt: Date.now() }),
    );
    const codeHash = await t.run(
      async (ctx) =>
        (await ctx.db
          .query('redemptionCodes')
          .withIndex('by_purchaser', (q) => q.eq('purchasedByUserId', userId))
          .first())!.codeHash,
    );
    await t.mutation(internal.membershipCodes.consumeAndGrant, { userId: recipientId, codeHash });

    list = await t.query(internal.membershipCodes.listPurchasedCodes, { userId });
    expect(list[0].status).toBe('redeemed');
    expect(list[0].redeemedAt).not.toBeNull();
  });
});

describe('billing donations', () => {
  beforeEach(() => {
    vi.stubEnv('NOWPAYMENTS_API_KEY', 'np-key');
    vi.stubEnv('NOWPAYMENTS_API_URL', 'https://api-sandbox.nowpayments.io');
    vi.stubEnv('PUBLIC_BASE_URL', 'https://beta.freesocks.example');
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  const invoiceMock = () =>
    vi.fn(
      async () =>
        new Response(JSON.stringify({ id: 'inv_d', invoice_url: 'https://pay.example/d' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    );

  test('membership checkout carries an optional donation on the same charge', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await enableBilling(t);
    vi.stubGlobal('fetch', invoiceMock());

    const res = await t.action(internal.billing.createCheckout, {
      userId,
      processor: 'nowpayments',
      months: 3,
      donationCents: 500,
    });
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', res.orderRef))
        .unique();
      expect(order?.amountCents).toBe(1400 + 500); // membership + donation, one charge
      expect(order?.donationCents).toBe(500);
      expect(order?.tierId).toBe(memberTierId);
      expect(order?.kind ?? 'self').toBe('self');
    });
  });

  test('standalone donation checkout creates a tier-less donation order', async () => {
    const t = convexTest(schema, modules);
    const { userId } = await seedTiersAndUser(t);
    await enableBilling(t);
    vi.stubGlobal('fetch', invoiceMock());

    const res = await t.action(internal.billing.createCheckout, {
      userId,
      processor: 'nowpayments',
      kind: 'donation',
      donationCents: 1000,
    });
    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', res.orderRef))
        .unique();
      expect(order?.kind).toBe('donation');
      expect(order?.tierId).toBeUndefined();
      expect(order?.amountCents).toBe(1000);
      expect(order?.donationCents).toBe(1000);
      expect(order?.durationDays).toBe(0);
    });
  });

  test('rejects a donation below the configured minimum', async () => {
    const t = convexTest(schema, modules);
    const { userId } = await seedTiersAndUser(t);
    await enableBilling(t); // donation.minAmountCents defaults to 200
    await expect(
      t.action(internal.billing.createCheckout, {
        userId,
        processor: 'nowpayments',
        kind: 'donation',
        donationCents: 50,
      }),
    ).rejects.toThrow();
  });

  test('a settled membership+donation grants membership, funds the pool, stamps the donor badge', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await t.run((ctx) =>
      ctx.db.insert('billingOrders', {
        processor: 'nowpayments',
        opaqueRef: 'ref-don-self',
        userId,
        tierId: memberTierId,
        durationDays: 91,
        amountCents: 1900,
        donationCents: 500,
        currency: 'USD',
        status: 'pending',
        kind: 'self',
        updatedAt: Date.now(),
      }),
    );
    const r = await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-don-self',
      status: 'paid',
      processorRef: 'inv',
    });
    expect(r).toEqual({ applied: true, granted: true });
    await t.run(async (ctx) => {
      const u = await ctx.db.get(userId);
      expect(u?.tierId).toBe(memberTierId); // membership granted
      expect(u?.firstDonatedAt != null && u.firstDonatedAt > 0).toBe(true); // donor badge marker
      const st = await ctx.db
        .query('appState')
        .withIndex('by_key', (q) => q.eq('key', 'donation:freeBonus'))
        .unique();
      expect(JSON.parse(st!.value).donatedCents).toBe(500); // pool funded
      const audit = (await ctx.db.query('auditLog').collect()).find(
        (a) => a.action === 'billing.order.paid',
      );
      expect(JSON.stringify(audit!.payload ?? {})).toContain('500'); // donationCents audited
    });
  });

  test('a settled donation-only order funds the pool without granting membership', async () => {
    const t = convexTest(schema, modules);
    const { userId, freeTierId } = await seedTiersAndUser(t);
    await t.run((ctx) =>
      ctx.db.insert('billingOrders', {
        processor: 'nowpayments',
        opaqueRef: 'ref-don-only',
        userId,
        durationDays: 0,
        amountCents: 1000,
        donationCents: 1000,
        currency: 'USD',
        status: 'pending',
        kind: 'donation',
        updatedAt: Date.now(),
      }),
    );
    await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-don-only',
      status: 'paid',
      processorRef: 'inv',
    });
    await t.run(async (ctx) => {
      const u = await ctx.db.get(userId);
      expect(u?.tierId).toBe(freeTierId); // NO membership change
      expect(u?.membershipExpiresAt ?? null).toBeNull();
      expect(u?.firstDonatedAt != null && u.firstDonatedAt > 0).toBe(true);
      const st = await ctx.db
        .query('appState')
        .withIndex('by_key', (q) => q.eq('key', 'donation:freeBonus'))
        .unique();
      expect(JSON.parse(st!.value).donatedCents).toBe(1000);
      // The grant schedules BOTH the instant fleet re-cap and the targeted
      // freeActive recount — the donor must see a current "free accounts
      // reached" figure right away, not the last daily reconcile's.
      const scheduled = await ctx.db.system.query('_scheduled_functions').collect();
      expect(scheduled.some((f) => f.name.includes('applyFreeBonus'))).toBe(true);
      expect(scheduled.some((f) => f.name.includes('refreshFreeActive'))).toBe(true);
    });
  });

  test('a settled donation lands a per-month history ledger entry', async () => {
    const t = convexTest(schema, modules);
    const { userId } = await seedTiersAndUser(t);
    await t.run((ctx) =>
      ctx.db.insert('billingOrders', {
        processor: 'nowpayments',
        opaqueRef: 'ref-don-hist',
        userId,
        durationDays: 0,
        amountCents: 1000,
        donationCents: 1000,
        currency: 'USD',
        status: 'pending',
        kind: 'donation',
        updatedAt: Date.now(),
      }),
    );
    await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-don-hist',
      status: 'paid',
      processorRef: 'inv',
    });
    await t.run(async (ctx) => {
      const row = await ctx.db
        .query('appState')
        .withIndex('by_key', (q) => q.eq('key', 'donation:history'))
        .unique();
      const entries = JSON.parse(row!.value) as {
        monthKey: string;
        donatedCents: number;
        bonusGb: number;
      }[];
      expect(entries).toHaveLength(1);
      const mk = new Date().toISOString().slice(0, 7);
      expect(entries[0]).toMatchObject({ monthKey: mk, donatedCents: 1000, bonusGb: 10 }); // $10 × 1 GB/USD
    });
  });
});

describe('processor credential destinations', () => {
  const live = 'https://api.nowpayments.io';
  const sandbox = 'https://api-sandbox.nowpayments.io';
  const store = 'https://payments.example:8443/btcpay';
  const other = 'https://payments.example:9443/btcpay';

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  const save = async (t: ReturnType<typeof convexTest>, secrets: Record<string, unknown>) => {
    const actorAdminId = await t.run((ctx) =>
      ctx.db.insert('adminUsers', {
        username: 'billing-operator',
        displayName: 'Billing operator',
        isActive: true,
        updatedAt: Date.now(),
      }),
    );
    return t.mutation(internal.adminApi.setBillingConfig, { patch: { secrets }, actorAdminId });
  };

  test('processor credential writes require an admin actor', async () => {
    const t = convexTest(schema, modules);
    const secrets = { stripe: { webhookSecret: 'example-test-verifier' } };
    await expect(
      t.mutation(internal.adminApi.setBillingConfig, { patch: { secrets } }),
    ).rejects.toThrow(/requires an admin session/i);
    expect(await t.run((ctx) => ctx.db.query('appSettings').collect())).toHaveLength(0);
    expect((await save(t, secrets)).secretStatus.stripe.webhookSecret).toBe(true);
  });
  const resolve = (t: ReturnType<typeof convexTest>) =>
    t.query(internal.billing.resolveSecrets, {});
  const seed = (t: ReturnType<typeof convexTest>, rows: Record<string, string>) =>
    t.run(async (ctx) => {
      for (const [key, value] of Object.entries(rows)) {
        await ctx.db.insert('appSettings', {
          key,
          value: JSON.stringify(value),
          updatedAt: Date.now(),
        });
      }
    });

  test.each([
    ['nowpayments', 'apiUrl', 'https://api.nowpayments.io.example', { apiKey: 'sample-key' }],
    ['nowpayments', 'apiUrl', 'https://api.nowpayments.io:8443', { apiKey: 'sample-key' }],
    [
      'paypal',
      'apiBase',
      'https://api-m.paypal.com/custom',
      { clientId: 'sample-id', secret: 'sample-secret' },
    ],
    [
      'paypal',
      'apiBase',
      'https://user@api-m.paypal.com',
      { clientId: 'sample-id', secret: 'sample-secret' },
    ],
    ['btcpay', 'apiUrl', 'http://payments.example', { apiKey: 'sample-key' }],
  ] as const)(
    'rejects invalid %s endpoints during configuration (%s %s)',
    async (rail, field, base, credentials) => {
      const t = convexTest(schema, modules);
      await expect(save(t, { [rail]: { ...credentials, [field]: base } })).rejects.toThrow(
        /invalid.*endpoint/i,
      );
      expect(await t.run((ctx) => ctx.db.query('appSettings').collect())).toHaveLength(0);
    },
  );

  test('invalid hosted legacy settings disable outbound probes without exposing environment credentials', async () => {
    const t = convexTest(schema, modules);
    vi.stubEnv('NOWPAYMENTS_API_KEY', 'example-env-key');
    vi.stubEnv('PAYPAL_CLIENT_ID', 'example-env-id');
    vi.stubEnv('PAYPAL_SECRET', 'example-env-secret');
    await seed(t, {
      'billing.nowpayments.apiUrl': 'https://invalid.example',
      'billing.paypal.apiBase': 'https://invalid.example',
      'billing.secret.paypal.secret': 'legacy-example-secret',
    });
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    for (const processor of ['nowpayments', 'paypal'] as const) {
      expect((await t.action(internal.billing.testProcessorConnection, { processor })).ok).toBe(
        false,
      );
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test('hosted settings require fresh credentials on a switch and preserve a blank same-base save', async () => {
    const t = convexTest(schema, modules);
    vi.stubEnv('NOWPAYMENTS_API_KEY', 'example-live-env');
    vi.stubEnv('NOWPAYMENTS_API_URL', live);
    expect((await resolve(t)).nowpayments.apiKey).toBe('example-live-env');
    await expect(save(t, { nowpayments: { apiUrl: sandbox } })).rejects.toThrow(/credentials/);
    const status = await save(t, { nowpayments: { apiUrl: sandbox, apiKey: 'example-sandbox' } });
    expect(status.secretStatus.nowpayments.apiKey).toBe(true);
    expect(JSON.stringify(status)).not.toContain('example-sandbox');
    await save(t, { nowpayments: { apiUrl: sandbox + '/', apiKey: ' ' } });
    expect((await resolve(t)).nowpayments).toMatchObject({
      apiUrl: sandbox,
      apiKey: 'example-sandbox',
    });
    await expect(
      save(t, { paypal: { apiBase: 'https://api-m.sandbox.paypal.com', secret: 'partial' } }),
    ).rejects.toThrow(/credentials/);
    await save(t, {
      paypal: {
        apiBase: 'https://api-m.sandbox.paypal.com',
        clientId: 'sandbox-id',
        secret: 'sandbox-secret',
      },
    });
    expect((await resolve(t)).paypal).toMatchObject({
      clientId: 'sandbox-id',
      secret: 'sandbox-secret',
    });
  });

  test('a saved sandbox URL cannot use a live environment credential', async () => {
    const t = convexTest(schema, modules);
    vi.stubEnv('NOWPAYMENTS_API_URL', live);
    vi.stubEnv('NOWPAYMENTS_API_KEY', 'live-key');
    await seed(t, { 'billing.nowpayments.apiUrl': sandbox });
    expect((await resolve(t)).nowpayments.apiKey).toBe('');
  });

  test('legacy hosted credentials need an independent endpoint match, including the PayPal webhook ID', async () => {
    const t = convexTest(schema, modules);
    const ppLive = 'https://api-m.paypal.com',
      ppSandbox = 'https://api-m.sandbox.paypal.com';
    vi.stubEnv('PAYPAL_API_BASE', ppLive);
    vi.stubEnv('NOWPAYMENTS_API_URL', live);
    await seed(t, {
      'billing.nowpayments.apiUrl': sandbox,
      'billing.secret.nowpayments.apiKey': 'legacy-np',
      'billing.paypal.apiBase': ppSandbox,
      'billing.secret.paypal.clientId': 'legacy-id',
      'billing.secret.paypal.secret': 'legacy-secret',
      'billing.secret.paypal.webhookId': 'legacy-webhook',
    });
    let cfg = await resolve(t);
    expect(cfg.nowpayments.apiKey).toBe('');
    expect(cfg.paypal).toMatchObject({ clientId: '', secret: '', webhookId: '' });
    vi.stubEnv('PAYPAL_API_BASE', ppSandbox);
    vi.stubEnv('NOWPAYMENTS_API_URL', sandbox);
    cfg = await resolve(t);
    expect(cfg.nowpayments.apiKey).toBe('legacy-np');
    expect(cfg.paypal).toMatchObject({
      clientId: 'legacy-id',
      secret: 'legacy-secret',
      webhookId: 'legacy-webhook',
    });
    vi.stubEnv('PAYPAL_WEBHOOK_ID', 'prior-env-id');
    await save(t, { paypal: { apiBase: ppLive, clientId: 'live-id', secret: 'live-secret' } });
    expect((await resolve(t)).paypal.webhookId).toBe('');
    await save(t, { paypal: { apiBase: ppLive, webhookId: 'live-webhook' } });
    expect((await resolve(t)).paypal).toMatchObject({
      clientId: 'live-id',
      secret: 'live-secret',
      webhookId: 'live-webhook',
    });
  });

  test('a BTCPay environment key stays at its exact HTTPS base; fresh DB credentials move atomically', async () => {
    const t = convexTest(schema, modules);
    vi.stubEnv('BTCPAY_API_URL', store + '/');
    vi.stubEnv('BTCPAY_API_KEY', 'example-original');
    expect((await resolve(t)).btcpay).toMatchObject({ apiUrl: store, apiKey: 'example-original' });
    for (const apiUrl of [other, store + '/second']) {
      await expect(save(t, { btcpay: { apiUrl, apiKey: '  ' } })).rejects.toThrow(/credentials/);
    }
    expect((await resolve(t)).btcpay.apiKey).toBe('example-original');
    const out = await save(t, {
      btcpay: { apiUrl: other, apiKey: 'example-replacement', storeId: 'example-store' },
    });
    expect(out.secretStatus.btcpay.apiKey).toBe(true);
    expect(JSON.stringify(out)).not.toContain('example-replacement');
    await expect(save(t, { btcpay: { apiKey: 'example-rotation' } })).rejects.toThrow(
      /intended btcpay/i,
    );
    await save(t, { btcpay: { apiUrl: other + '/', apiKey: '' } });
    expect((await resolve(t)).btcpay).toMatchObject({
      apiUrl: other,
      apiKey: 'example-replacement',
    });
  });

  test('legacy BTCPay credentials require an independent matching destination or explicit re-entry', async () => {
    const t = convexTest(schema, modules);
    vi.stubEnv('BTCPAY_API_URL', other);
    vi.stubEnv('BTCPAY_API_KEY', 'example-env');
    await seed(t, {
      'billing.btcpay.apiUrl': store,
      'billing.secret.btcpay.apiKey': 'example-legacy',
      'billing.secret.btcpay.webhookSecret': 'example-webhook',
    });
    expect((await resolve(t)).btcpay).toMatchObject({ apiKey: '', webhookSecret: '' });
    vi.stubEnv('BTCPAY_API_URL', store);
    expect((await resolve(t)).btcpay.apiKey).toBe('example-legacy');
    vi.stubEnv('BTCPAY_API_URL', other);
    await save(t, { btcpay: { apiUrl: store, apiKey: 'example-confirmed' } });
    expect((await resolve(t)).btcpay).toMatchObject({
      apiKey: 'example-confirmed',
      webhookSecret: 'example-webhook',
    });
    // An old writer or restored URL row cannot redirect the newly bound key.
    await t.run(async (ctx) => {
      const row = await ctx.db
        .query('appSettings')
        .withIndex('by_key', (q) => q.eq('key', 'billing.btcpay.apiUrl'))
        .unique();
      await ctx.db.patch(row!._id, { value: JSON.stringify(other) });
    });
    expect((await resolve(t)).btcpay.apiKey).toBe('');
  });
});

describe('billing.testProcessorConnection (live credential probe)', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  test('ok on a 200 from the processor; status-only error on failure; never the key', async () => {
    vi.stubEnv('NOWPAYMENTS_API_KEY', 'np-live-key');
    vi.stubEnv('NOWPAYMENTS_API_URL', 'https://api-sandbox.nowpayments.io');
    const fetchMock = vi.fn(async (input: string | URL, init?: RequestInit) => {
      const headers = (init?.headers ?? {}) as Record<string, string>;
      expect(init?.redirect).toBe('error');
      expect(headers['x-api-key']).toBe('np-live-key'); // stored secret is used…
      return new Response('{}', { status: 200 });
    });
    vi.stubGlobal('fetch', fetchMock);
    const t = convexTest(schema, modules);
    const res = await t.action(internal.billing.testProcessorConnection, {
      processor: 'nowpayments',
    });
    expect(res).toEqual({ ok: true, error: null });
    expect(JSON.stringify(res)).not.toContain('np-live-key'); // …but never echoed
  });

  test('a 401 surfaces as a status-only error', async () => {
    vi.stubEnv('NOWPAYMENTS_API_KEY', 'np-bad-key');
    vi.stubEnv('NOWPAYMENTS_API_URL', 'https://api-sandbox.nowpayments.io');
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('nope', { status: 401 })),
    );
    const t = convexTest(schema, modules);
    const res = await t.action(internal.billing.testProcessorConnection, {
      processor: 'nowpayments',
    });
    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/401/);
    expect(JSON.stringify(res)).not.toContain('np-bad-key');
  });

  test('an unconfigured rail fails without any network call', async () => {
    vi.stubEnv('NOWPAYMENTS_API_KEY', '');
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const t = convexTest(schema, modules);
    const res = await t.action(internal.billing.testProcessorConnection, {
      processor: 'nowpayments',
    });
    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/not configured/i);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test('paypal probe validates via the OAuth token fetch', async () => {
    vi.stubEnv('PAYPAL_CLIENT_ID', 'cid');
    vi.stubEnv('PAYPAL_SECRET', 'sec');
    vi.stubEnv('PAYPAL_API_BASE', 'https://api-m.sandbox.paypal.com');
    const fetchMock = vi.fn(async (input: string | URL) => {
      expect(String(input)).toContain('/v1/oauth2/token');
      return new Response(JSON.stringify({ access_token: 'tok' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    });
    vi.stubGlobal('fetch', fetchMock);
    const t = convexTest(schema, modules);
    const res = await t.action(internal.billing.testProcessorConnection, { processor: 'paypal' });
    expect(res).toEqual({ ok: true, error: null });
    expect(JSON.stringify(res)).not.toContain('sec');
  });
});

describe('anonymous donations', () => {
  beforeEach(() => {
    vi.stubEnv('NOWPAYMENTS_API_KEY', 'np-key');
    vi.stubEnv('NOWPAYMENTS_API_URL', 'https://api-sandbox.nowpayments.io');
    vi.stubEnv('PUBLIC_BASE_URL', 'https://beta.freesocks.example');
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  /** A pending ANONYMOUS donation order (no userId — the /donate flow's shape). */
  const insertAnonDonation = (t: ReturnType<typeof convexTest>, opaqueRef: string, cents = 500) =>
    t.run((ctx) =>
      ctx.db.insert('billingOrders', {
        processor: 'nowpayments',
        opaqueRef,
        userId: undefined,
        durationDays: 0,
        amountCents: cents,
        donationCents: cents,
        currency: 'USD',
        status: 'pending',
        kind: 'donation',
        updatedAt: Date.now(),
      }),
    );

  test('checkout without a user mints an anonymous donation order returning to /donate', async () => {
    const t = convexTest(schema, modules);
    await seedTiersAndUser(t);
    await enableBilling(t);
    const fetchMock = vi.fn(
      async () =>
        new Response(JSON.stringify({ id: 'inv_a', invoice_url: 'https://pay.example/i/inv_a' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        }),
    );
    vi.stubGlobal('fetch', fetchMock);

    const res = await t.action(internal.billing.createCheckout, {
      processor: 'nowpayments',
      kind: 'donation',
      donationCents: 500,
    });
    expect(res.redirectUrl).toBe('https://pay.example/i/inv_a');

    // The invoice's return URLs point at the public /donate page (no /account
    // to land a session-less payer on).
    const invoiceInit = (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1];
    const invoiceBody = JSON.parse(invoiceInit.body as string) as {
      success_url: string;
      cancel_url: string;
    };
    expect(invoiceBody.success_url).toBe(
      `https://beta.freesocks.example/donate?order=${res.orderRef}`,
    );
    expect(invoiceBody.cancel_url).toContain('/donate?order=');

    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', res.orderRef))
        .unique();
      expect(order?.userId).toBeUndefined();
      expect(order?.kind).toBe('donation');
      expect(order?.amountCents).toBe(500);
    });
  });

  test('an anonymous MEMBERSHIP checkout is refused (donation-only)', async () => {
    const t = convexTest(schema, modules);
    await seedTiersAndUser(t);
    await enableBilling(t);
    await expect(
      t.action(internal.billing.createCheckout, { processor: 'nowpayments', months: 3 }),
    ).rejects.toThrow(ConvexError);
  });

  test('a paid anonymous donation funds the shared pool with no user to stamp', async () => {
    const t = convexTest(schema, modules);
    await enableBilling(t);
    await insertAnonDonation(t, 'ref-anon-1');

    const res = await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-anon-1',
      status: 'paid',
      processorRef: 'pay-anon-1',
      amountMinor: 500,
      amountCurrency: 'USD',
    });
    expect(res).toEqual({ applied: true, granted: true });

    await t.run(async (ctx) => {
      const order = await ctx.db
        .query('billingOrders')
        .withIndex('by_opaque_ref', (q) => q.eq('opaqueRef', 'ref-anon-1'))
        .unique();
      expect(order?.status).toBe('paid');
      // $5 at the default 1 GB/USD rate reaches the live pool.
      const state = await readDonationState(ctx.db);
      expect(state.buckets?.reduce((s, b) => s + b.c, 0)).toBe(500);
    });
  });

  test('a refund on a paid anonymous donation unwinds the pool without a donor row', async () => {
    const t = convexTest(schema, modules);
    await enableBilling(t);
    await insertAnonDonation(t, 'ref-anon-2');
    await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-anon-2',
      status: 'paid',
      processorRef: 'pay-anon-2',
    });
    const res = await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-anon-2',
      status: 'failed',
      processorRef: 'refund-anon-2',
    });
    expect(res).toEqual({ applied: false, granted: false });
    await t.run(async (ctx) => {
      const state = await readDonationState(ctx.db);
      expect(state.buckets?.reduce((s, b) => s + b.c, 0) ?? 0).toBe(0);
    });
  });

  test('getAnonOrderStatus answers ONLY for anonymous donation orders', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    await insertAnonDonation(t, 'ref-anon-3');
    await insertPendingOrder(t, userId, memberTierId, 'ref-bound');

    const anon = await t.query(internal.billing.getAnonOrderStatus, { opaqueRef: 'ref-anon-3' });
    expect(anon).toEqual({
      status: 'pending',
      membershipExpiresAt: null,
      kind: 'donation',
      giftCodes: [],
      payment: null,
      bankPayment: false,
    });

    // A user-bound ref through the anonymous path stays invisible (sign in).
    expect(
      await t.query(internal.billing.getAnonOrderStatus, { opaqueRef: 'ref-bound' }),
    ).toBeNull();
    // And the member-scoped poll can't claim an anonymous order either.
    expect(
      await t.query(internal.billing.getOrderStatus, { opaqueRef: 'ref-anon-3', userId }),
    ).toBeNull();
  });
});

describe('adminApi.billingRevenueSeries', () => {
  test('buckets paid income by settle time, split into membership / gift / donation', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const DAY = 86_400_000;
    const t0 = Date.UTC(2026, 7, 1);
    await t.run(async (ctx) => {
      const base = {
        processor: 'nowpayments' as const,
        userId,
        currency: 'USD',
        updatedAt: t0,
      };
      // Membership, day 1 of the range.
      await ctx.db.insert('billingOrders', {
        ...base,
        opaqueRef: 'rev-self',
        tierId: memberTierId,
        durationDays: 91,
        amountCents: 1400,
        status: 'paid',
        paidAt: t0 + 1 * DAY + 3_600_000,
      });
      // Gift with a donation add-on, day 2.
      await ctx.db.insert('billingOrders', {
        ...base,
        opaqueRef: 'rev-gift',
        tierId: memberTierId,
        durationDays: 91,
        amountCents: 2800,
        donationCents: 300,
        kind: 'gift',
        status: 'paid',
        paidAt: t0 + 2 * DAY,
      });
      // Standalone donation, day 2.
      await ctx.db.insert('billingOrders', {
        ...base,
        opaqueRef: 'rev-donation',
        durationDays: 0,
        amountCents: 500,
        donationCents: 500,
        kind: 'donation',
        status: 'paid',
        paidAt: t0 + 2 * DAY + 7_200_000,
      });
      // Previous range (feeds the compare, not the buckets).
      await ctx.db.insert('billingOrders', {
        ...base,
        opaqueRef: 'rev-prev',
        tierId: memberTierId,
        durationDays: 91,
        amountCents: 1000,
        status: 'paid',
        paidAt: t0 - 2 * DAY,
      });
      // Unpaid: never counted.
      await ctx.db.insert('billingOrders', {
        ...base,
        opaqueRef: 'rev-pending',
        tierId: memberTierId,
        durationDays: 91,
        amountCents: 9999,
        status: 'pending',
      });
      // Paid in a DIFFERENT currency (an older billing config): excluded from
      // every sum - EUR cents in a USD total would be financially wrong - and
      // surfaced as a count instead.
      await ctx.db.insert('billingOrders', {
        ...base,
        currency: 'EUR',
        opaqueRef: 'rev-eur',
        tierId: memberTierId,
        durationDays: 91,
        amountCents: 7777,
        status: 'paid',
        paidAt: t0 + 3 * DAY,
      });
    });

    const r = await t.action(internal.adminApi.billingRevenueSeries, {
      sinceMs: t0,
      untilMs: t0 + 7 * DAY,
    });
    expect(r.totals).toEqual({
      membershipCents: 1400,
      giftCents: 2500,
      donationCents: 800,
      totalCents: 4700,
      orders: 3,
      previousTotalCents: 1000,
    });
    expect(r.bucketMs).toBe(DAY);
    expect(r.buckets).toHaveLength(7);
    expect(r.buckets[1]).toMatchObject({ membershipCents: 1400, giftCents: 0, donationCents: 0 });
    expect(r.buckets[2]).toMatchObject({ membershipCents: 0, giftCents: 2500, donationCents: 800 });
    expect(r.buckets[3]).toMatchObject({ membershipCents: 0, giftCents: 0, donationCents: 0 });
    expect(r.otherCurrencyOrders).toBe(1);
    expect(r.truncated).toBe(false);

    // Paged one order at a time (each page its own query, never near the read
    // limit), the pages add up to exactly the same series.
    const paged = await t.action(internal.adminApi.billingRevenueSeries, {
      sinceMs: t0,
      untilMs: t0 + 7 * DAY,
      pageSize: 1,
    });
    expect(paged).toEqual(r);
  });

  test('past the page budget the series says it is truncated', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const t0 = Date.UTC(2026, 7, 1);
    await t.run(async (ctx) => {
      for (let i = 0; i < 101; i++)
        await ctx.db.insert('billingOrders', {
          processor: 'nowpayments',
          opaqueRef: `rev-many-${i}`,
          userId,
          tierId: memberTierId,
          durationDays: 30,
          amountCents: 100,
          currency: 'USD',
          status: 'paid',
          paidAt: t0 + i * 60_000,
          updatedAt: t0,
        });
    });
    const range = { sinceMs: t0, untilMs: t0 + 86_400_000 };
    const capped = await t.action(internal.adminApi.billingRevenueSeries, {
      ...range,
      pageSize: 1,
    });
    expect(capped.truncated).toBe(true);
    expect(capped.totals.orders).toBe(100);
    const whole = await t.action(internal.adminApi.billingRevenueSeries, range);
    expect(whole.truncated).toBe(false);
    expect(whole.totals.orders).toBe(101);
  });
});

describe('admin: resolving an order by hand', () => {
  const codeOf = async (p: Promise<unknown>): Promise<string | undefined> => {
    try {
      await p;
      return undefined;
    } catch (e) {
      expect(e).toBeInstanceOf(ConvexError);
      return (e as ConvexError<{ code: string }>).data.code;
    }
  };

  test('granting a held underpaid order delivers the membership and is audited', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertPendingOrder(t, userId, memberTierId, 'ref-admin-grant');
    await t.run((ctx) => ctx.db.patch(orderId, { status: 'underpaid', paidRatio: 0.8 }));
    const res = await t.action(internal.billing.adminGrantOrder, { orderId });
    expect(res).toEqual({ granted: true, kind: 'self' });
    await t.run(async (ctx) => {
      const order = await ctx.db.get(orderId);
      expect(order?.status).toBe('paid');
      expect(order?.paidRatio).toBe(0.8);
      expect((await ctx.db.get(userId))?.tierId).toBe(memberTierId);
      const audits = await ctx.db.query('auditLog').collect();
      const granted = audits.find((a) => a.action === 'admin.billing.order_granted');
      expect(granted?.payload).toMatchObject({
        fromStatus: 'underpaid',
        kind: 'self',
        paidPermille: 800,
      });
      // The grant itself is attributed to the admin, not a webhook.
      const paid = audits.find((a) => a.action === 'billing.order.paid');
      expect(paid?.actorType).toBe('admin');
    });
  });

  test('a stuck confirming or expired order can be granted; paid and failed cannot', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const stuck = await insertPendingOrder(t, userId, memberTierId, 'ref-stuck');
    await t.run((ctx) => ctx.db.patch(stuck, { status: 'expired' }));
    expect((await t.action(internal.billing.adminGrantOrder, { orderId: stuck })).granted).toBe(
      true,
    );
    // Already paid now: a second click can't grant twice.
    expect(await codeOf(t.action(internal.billing.adminGrantOrder, { orderId: stuck }))).toBe(
      'conflict',
    );
    const failed = await insertPendingOrder(t, userId, memberTierId, 'ref-failed');
    await t.run((ctx) => ctx.db.patch(failed, { status: 'failed' }));
    expect(await codeOf(t.action(internal.billing.adminGrantOrder, { orderId: failed }))).toBe(
      'conflict',
    );
    expect(await codeOf(t.action(internal.billing.adminGrantOrder, { orderId: 'nope' }))).toBe(
      'not_found',
    );
  });

  test("granting a gift order sends the codes to the buyer's account, never the operator", async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertPendingOrder(t, userId, memberTierId, 'ref-admin-gift');
    await t.run((ctx) => ctx.db.patch(orderId, { status: 'underpaid', kind: 'gift', quantity: 2 }));
    const res = await t.action(internal.billing.adminGrantOrder, { orderId });
    expect(res).toEqual({ granted: true, kind: 'gift' });
    const order = await t.run((ctx) => ctx.db.get(orderId));
    expect(order?.giftReveal).toHaveLength(2);
    expect(order?.giftRevealPending).toBe(true);
    // The buyer's /account surfaces it on their next visit...
    expect(await t.query(internal.billing.pendingGiftReveal, { userId })).toBe('ref-admin-gift');
    await t.run(async (ctx) => {
      expect(await ctx.db.query('redemptionCodes').collect()).toHaveLength(2);
      // The buyer's own membership is untouched by a gift.
      expect((await ctx.db.get(userId))?.membershipExpiresAt).toBeUndefined();
      // Never the plaintext in the audit trail.
      const audits = JSON.stringify(await ctx.db.query('auditLog').collect());
      for (const c of order!.giftReveal!) expect(audits).not.toContain(c);
    });
    // ...until they acknowledge the reveal.
    await t.mutation(internal.billing.ackGiftReveal, { opaqueRef: 'ref-admin-gift', userId });
    expect(await t.query(internal.billing.pendingGiftReveal, { userId })).toBeNull();
  });

  test('pendingGiftReveal ignores self orders, acked gifts, and other members', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const self = await insertPendingOrder(t, userId, memberTierId, 'ref-self-paid');
    await t.run((ctx) => ctx.db.patch(self, { status: 'paid', paidAt: Date.now() }));
    const acked = await insertPendingOrder(t, userId, memberTierId, 'ref-gift-acked');
    await t.run((ctx) =>
      ctx.db.patch(acked, {
        status: 'paid',
        kind: 'gift',
        paidAt: Date.now(),
        giftRevealAck: true,
      }),
    );
    expect(await t.query(internal.billing.pendingGiftReveal, { userId })).toBeNull();
    const otherUser = await t.run((ctx) =>
      ctx.db.insert('users', { tierId: memberTierId, status: 'active', updatedAt: Date.now() }),
    );
    expect(await t.query(internal.billing.pendingGiftReveal, { userId: otherUser })).toBeNull();
  });

  test('dismissing closes an underpaid order as failed; other statuses refuse', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId, freeTierId } = await seedTiersAndUser(t);
    const orderId = await insertPendingOrder(t, userId, memberTierId, 'ref-dismiss');
    await t.run((ctx) => ctx.db.patch(orderId, { status: 'underpaid' }));
    expect(await t.mutation(internal.billing.dismissUnderpaidOrder, { orderId })).toEqual({
      ok: true,
    });
    await t.run(async (ctx) => {
      expect((await ctx.db.get(orderId))?.status).toBe('failed');
      expect((await ctx.db.get(userId))?.tierId).toBe(freeTierId);
      const audits = await ctx.db.query('auditLog').collect();
      expect(audits.some((a) => a.action === 'admin.billing.underpaid_dismissed')).toBe(true);
    });
    const confirming = await insertPendingOrder(t, userId, memberTierId, 'ref-dismiss-2');
    await t.run((ctx) => ctx.db.patch(confirming, { status: 'confirming' }));
    expect(
      await codeOf(t.mutation(internal.billing.dismissUnderpaidOrder, { orderId: confirming })),
    ).toBe('conflict');
  });
});

describe('underpayment review fixes', () => {
  const applyPaid = (t: ReturnType<typeof convexTest>, ref: string, extra = {}) =>
    t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: ref,
      status: 'paid',
      processorRef: `p-${ref}-${Math.random()}`,
      ...extra,
    });

  test('a dismissed order is never granted by a later payment event', async () => {
    const t = convexTest(schema, modules);
    const { userId, freeTierId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertPendingOrder(t, userId, memberTierId, 'ref-dismissed');
    await t.run((ctx) => ctx.db.patch(orderId, { status: 'underpaid', paidRatio: 0.5 }));
    await t.mutation(internal.billing.dismissUnderpaidOrder, { orderId });
    // e.g. the payer tops up after the operator already refunded them.
    expect(await applyPaid(t, 'ref-dismissed')).toEqual({ applied: false, granted: false });
    await t.run(async (ctx) => {
      const order = await ctx.db.get(orderId);
      expect(order?.status).toBe('failed');
      expect(order?.dismissedAt).toBeTypeOf('number');
      expect((await ctx.db.get(userId))?.tierId).toBe(freeTierId);
      const refused = (await ctx.db.query('auditLog').collect()).find(
        (a) => a.action === 'billing.grant_refused',
      );
      expect(refused?.payload).toMatchObject({ reason: 'dismissed' });
    });
  });

  test('a short donation credits only what arrived, and a refund unwinds exactly that', async () => {
    const t = convexTest(schema, modules);
    const { userId } = await seedTiersAndUser(t);
    const orderId = await t.run((ctx) =>
      ctx.db.insert('billingOrders', {
        processor: 'nowpayments',
        opaqueRef: 'ref-short-don',
        userId,
        durationDays: 0,
        amountCents: 10000,
        donationCents: 10000,
        kind: 'donation',
        currency: 'USD',
        status: 'pending',
        updatedAt: Date.now(),
      }),
    );
    await applyPaid(t, 'ref-short-don', { underpaid: true, paidRatio: 0.9537 });
    await t.run(async (ctx) => {
      const order = await ctx.db.get(orderId);
      expect(order?.status).toBe('paid');
      expect(order?.donationCents).toBe(9537); // floor(10000 x 0.9537)
      expect((await ctx.db.get(userId))?.donatedCentsTotal).toBe(9537);
      expect((await readDonationState(ctx.db)).donatedCents).toBe(9537);
    });
    // Refund: the unwind takes back the credited amount, not the requested one.
    await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-short-don',
      status: 'failed',
      processorRef: 'p-refund',
    });
    await t.run(async (ctx) => {
      expect((await ctx.db.get(userId))?.donatedCentsTotal).toBe(0);
      expect((await readDonationState(ctx.db)).donatedCents).toBe(0);
    });
  });

  test('a membership+donation paid short grants the membership and credits the donation pro rata', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertPendingOrder(t, userId, memberTierId, 'ref-short-mix');
    await t.run((ctx) => ctx.db.patch(orderId, { amountCents: 2400, donationCents: 1000 }));
    await applyPaid(t, 'ref-short-mix', { underpaid: true, paidRatio: 0.96 });
    await t.run(async (ctx) => {
      expect((await ctx.db.get(orderId))?.donationCents).toBe(960);
      const user = await ctx.db.get(userId);
      expect(user?.tierId).toBe(memberTierId);
      expect(user?.donatedCentsTotal).toBe(960);
    });
  });

  test('a refund closes a held underpaid order; a late partial event cannot reopen it', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertPendingOrder(t, userId, memberTierId, 'ref-refund-held');
    await t.run((ctx) => ctx.db.patch(orderId, { status: 'underpaid', paidRatio: 0.5 }));
    // NOWPayments `refunded` normalizes to failed.
    await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-refund-held',
      status: 'failed',
      processorRef: 'p-r1',
    });
    expect((await t.run((ctx) => ctx.db.get(orderId)))?.status).toBe('failed');
    // An out-of-order BTCPay-style held event (never final) after the refund.
    await t.mutation(internal.billing.applyEvent, {
      processor: 'nowpayments',
      orderRef: 'ref-refund-held',
      status: 'underpaid',
      processorRef: 'p-r2',
      underpaid: true,
      paidRatio: 0.5,
    });
    expect((await t.run((ctx) => ctx.db.get(orderId)))?.status).toBe('failed');
    // And the admin queue no longer offers Grant on it.
    let code: string | undefined;
    try {
      await t.action(internal.billing.adminGrantOrder, { orderId });
    } catch (e) {
      code = (e as ConvexError<{ code: string }>).data.code;
    }
    expect(code).toBe('conflict');
  });
});

describe('held underpaid order keeps the best measured ratio', () => {
  test('a further short payment raises paidRatio; a lower reading never lowers it', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId } = await seedTiersAndUser(t);
    const orderId = await insertPendingOrder(t, userId, memberTierId, 'ref-ratio');
    const short = (ratio: number, ref: string) =>
      t.mutation(internal.billing.applyEvent, {
        processor: 'nowpayments',
        orderRef: 'ref-ratio',
        status: 'paid',
        processorRef: ref,
        underpaid: true,
        paidRatio: ratio,
      });
    await short(0.5, 'p1');
    expect((await t.run((ctx) => ctx.db.get(orderId)))?.paidRatio).toBe(0.5);
    await short(0.8, 'p2'); // topped up, still beyond the 5% tolerance
    let order = await t.run((ctx) => ctx.db.get(orderId));
    expect(order?.status).toBe('underpaid');
    expect(order?.paidRatio).toBe(0.8);
    await short(0.6, 'p3'); // an out-of-order / partial reading
    order = await t.run((ctx) => ctx.db.get(orderId));
    expect(order?.paidRatio).toBe(0.8);
  });
});
