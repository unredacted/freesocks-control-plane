/**
 * A paid event for an order the processor already reported failed: refused
 * when a refund-class event returned that payment, held `underpaid` for the
 * operator after a plain provider failure. Plus the settings a token may not
 * change (prices, tier, currency, the Telegram shop).
 */
import { convexTest } from 'convex-test';
import { describe, expect, test } from 'vitest';
import schema from './schema';
import { internal } from './_generated/api';
import type { Id } from './_generated/dataModel';
import type { OrderProcessorId } from './lib/processors/types';
import * as stripe from './lib/processors/stripe';
import * as nowpayments from './lib/processors/nowpayments';
import { hmacSha256Hex, hmacSha512Hex } from './lib/crypto';

const modules = import.meta.glob('./**/*.*s');

type T = ReturnType<typeof convexTest>;

async function seed(t: T, processor: OrderProcessorId, opaqueRef: string, processorRef?: string) {
  return t.run(async (ctx) => {
    const tier = (slug: string, isDefaultFree: boolean) =>
      ctx.db.insert('tiers', {
        slug,
        name: slug,
        backend: 'remnawave',
        monthlyTrafficGb: 0,
        deviceLimit: 0,
        hwidLimit: 0,
        hwidEnabled: false,
        trafficStrategy: 'NO_RESET',
        isDefaultFree,
        isActive: true,
        priority: isDefaultFree ? 0 : 10,
        expirationDaysAfterMembershipLapse: 0,
        updatedAt: Date.now(),
      });
    const freeTierId = await tier('free', true);
    const memberTierId = await tier('member', false);
    const userId = await ctx.db.insert('users', {
      tierId: freeTierId,
      status: 'active',
      updatedAt: Date.now(),
    });
    const orderId = await ctx.db.insert('billingOrders', {
      processor,
      opaqueRef,
      ...(processorRef ? { processorRef } : {}),
      userId,
      tierId: memberTierId,
      durationDays: 91,
      amountCents: 1400,
      currency: 'USD',
      status: 'pending',
      updatedAt: Date.now(),
    });
    return { userId, freeTierId, memberTierId, orderId };
  });
}

const event = (
  t: T,
  a: {
    processor: OrderProcessorId;
    orderRef: string;
    status: 'paid' | 'failed' | 'confirming';
    processorRef: string;
    refund?: boolean;
    checkoutRef?: string | null;
  },
) => t.mutation(internal.billing.applyEvent, a);

const audits = (t: T, action: string) =>
  t.run(async (ctx) =>
    (await ctx.db.query('auditLog').collect()).filter((r) => r.action === action),
  );

const membership = (t: T, userId: Id<'users'>) =>
  t.run(async (ctx) => (await ctx.db.get(userId))?.membershipExpiresAt ?? null);

describe('a refund seen before the payment', () => {
  test('Stripe: a refund or dispute delivered first means the paid session never grants', async () => {
    for (const type of ['charge.refunded', 'charge.dispute.created']) {
      const t = convexTest(schema, modules);
      const { userId, orderId } = await seed(t, 'stripe', 'ref-s', 'cs_1');
      await event(t, {
        processor: 'stripe',
        orderRef: 'ref-s',
        status: 'failed',
        processorRef: type === 'charge.refunded' ? 'ch_1' : 'dp_1',
        refund: true,
      });
      const res = await event(t, {
        processor: 'stripe',
        orderRef: 'ref-s',
        status: 'paid',
        processorRef: 'cs_1',
        checkoutRef: 'cs_1',
      });
      expect(res).toEqual({ applied: false, granted: false });
      expect(await membership(t, userId)).toBeNull();
      const order = await t.run((ctx) => ctx.db.get(orderId));
      expect(order?.status).toBe('failed');
      expect(order?.refundSeenAt).toBeTypeOf('number');
      const refused = await audits(t, 'billing.grant_refused');
      expect(refused.map((r) => r.payload)).toEqual([
        expect.objectContaining({ reason: 'refunded' }),
      ]);
    }
  });

  test('PayPal: a reversed capture before the completion refuses the grant', async () => {
    const t = convexTest(schema, modules);
    const { userId } = await seed(t, 'paypal', 'ref-pp', 'PP-ORDER-1');
    await event(t, {
      processor: 'paypal',
      orderRef: 'ref-pp',
      status: 'failed',
      processorRef: 'CAPTURE-1',
      refund: true,
    });
    const res = await t.mutation(internal.billing.applyEvent, {
      processor: 'paypal',
      orderRef: 'ref-pp',
      status: 'paid',
      processorRef: 'CAPTURE-1',
      checkoutRef: 'PP-ORDER-1',
      amountMinor: 1400,
      amountCurrency: 'USD',
    });
    expect(res).toEqual({ applied: false, granted: false });
    expect(await membership(t, userId)).toBeNull();
  });

  test('NOWPayments: the refunded payment never grants; another payment is held', async () => {
    const t = convexTest(schema, modules);
    const { userId, orderId } = await seed(t, 'nowpayments', 'ref-np');
    await event(t, {
      processor: 'nowpayments',
      orderRef: 'ref-np',
      status: 'failed',
      processorRef: 'pay-1',
      refund: true,
    });
    // The same payment reported finished afterwards (out of order): refused.
    expect(
      await event(t, {
        processor: 'nowpayments',
        orderRef: 'ref-np',
        status: 'paid',
        processorRef: 'pay-1',
      }),
    ).toEqual({ applied: false, granted: false });
    // A second payment on the same invoice may be real money: held, not granted.
    expect(
      await event(t, {
        processor: 'nowpayments',
        orderRef: 'ref-np',
        status: 'paid',
        processorRef: 'pay-2',
      }),
    ).toEqual({ applied: true, granted: false });
    expect(await membership(t, userId)).toBeNull();
    const order = await t.run((ctx) => ctx.db.get(orderId));
    expect(order).toMatchObject({
      status: 'underpaid',
      heldAfterFailure: true,
      refundedRefs: ['pay-1'],
    });
    const held = await audits(t, 'billing.paid_after_failure');
    expect(held.map((r) => r.payload)).toEqual([expect.objectContaining({ refundSeen: true })]);
  });

  test('Telegram Stars: a refunded charge delivered before its payment refuses it', async () => {
    const t = convexTest(schema, modules);
    const { userId } = await seed(t, 'telegram_stars', 'ref-xtr');
    await event(t, {
      processor: 'telegram_stars',
      orderRef: 'ref-xtr',
      status: 'failed',
      processorRef: 'charge-1',
      refund: true,
    });
    expect(
      await event(t, {
        processor: 'telegram_stars',
        orderRef: 'ref-xtr',
        status: 'paid',
        processorRef: 'charge-1',
      }),
    ).toEqual({ applied: false, granted: false });
    expect(await membership(t, userId)).toBeNull();
  });

  test('a refund on a paid order still only audits (the grant stands)', async () => {
    const t = convexTest(schema, modules);
    const { userId, orderId } = await seed(t, 'stripe', 'ref-paid', 'cs_9');
    await event(t, {
      processor: 'stripe',
      orderRef: 'ref-paid',
      status: 'paid',
      processorRef: 'cs_9',
    });
    await event(t, {
      processor: 'stripe',
      orderRef: 'ref-paid',
      status: 'failed',
      processorRef: 'ch_9',
      refund: true,
    });
    expect(await membership(t, userId)).toBeTypeOf('number');
    const order = await t.run((ctx) => ctx.db.get(orderId));
    expect(order?.status).toBe('paid');
    expect(order?.refundSeenAt).toBeUndefined();
    expect(await audits(t, 'billing.refund_seen')).toHaveLength(1);
  });
});

describe('a payment after a provider failure', () => {
  test('BTCPay: settled after invalid is held for the operator, who can grant it', async () => {
    const t = convexTest(schema, modules);
    const { userId, memberTierId, orderId } = await seed(t, 'btcpay', 'ref-b', 'inv-1');
    await event(t, {
      processor: 'btcpay',
      orderRef: 'ref-b',
      status: 'failed',
      processorRef: 'inv-1',
    });
    const res = await event(t, {
      processor: 'btcpay',
      orderRef: 'ref-b',
      status: 'paid',
      processorRef: 'inv-1',
      checkoutRef: 'inv-1',
    });
    expect(res).toEqual({ applied: true, granted: false });
    expect(await membership(t, userId)).toBeNull();
    let order = await t.run((ctx) => ctx.db.get(orderId));
    expect(order).toMatchObject({ status: 'underpaid', heldAfterFailure: true });
    expect(order?.refundSeenAt).toBeUndefined();
    // A later paid-class event keeps holding it (no grant by redelivery).
    expect(
      await event(t, {
        processor: 'btcpay',
        orderRef: 'ref-b',
        status: 'paid',
        processorRef: 'inv-1',
        checkoutRef: 'inv-1',
      }),
    ).toEqual({ applied: true, granted: false });
    expect(await audits(t, 'billing.paid_after_failure')).toHaveLength(2);
    // The admin list says why it is held.
    const overview = await t.query(internal.adminApi.billingOverview, {});
    expect(overview.orders.find((o) => o.id === orderId)?.heldAfterFailure).toBe(true);
    expect(overview.underpaidOrders.count).toBe(1);
    // The operator checked the processor and grants it.
    await t.mutation(internal.billing.grantOrderByAdmin, { orderId });
    order = await t.run((ctx) => ctx.db.get(orderId));
    expect(order?.status).toBe('paid');
    const user = await t.run((ctx) => ctx.db.get(userId));
    expect(user?.tierId).toBe(memberTierId);
  });

  test('a failed card payment followed by a paid event is held, not granted', async () => {
    const t = convexTest(schema, modules);
    const { userId, orderId } = await seed(t, 'stripe', 'ref-af', 'cs_2');
    // checkout.session.async_payment_failed: a failure, not a refund.
    await event(t, {
      processor: 'stripe',
      orderRef: 'ref-af',
      status: 'failed',
      processorRef: 'cs_2',
    });
    expect(
      await event(t, {
        processor: 'stripe',
        orderRef: 'ref-af',
        status: 'paid',
        processorRef: 'cs_2',
        checkoutRef: 'cs_2',
      }),
    ).toEqual({ applied: true, granted: false });
    expect(await membership(t, userId)).toBeNull();
    expect((await t.run((ctx) => ctx.db.get(orderId)))?.status).toBe('underpaid');
  });

  test('a refund after the hold makes the order failed and later payments refused', async () => {
    const t = convexTest(schema, modules);
    const { userId, orderId } = await seed(t, 'stripe', 'ref-hr', 'cs_3');
    await event(t, {
      processor: 'stripe',
      orderRef: 'ref-hr',
      status: 'failed',
      processorRef: 'cs_3',
    });
    await event(t, {
      processor: 'stripe',
      orderRef: 'ref-hr',
      status: 'paid',
      processorRef: 'cs_3',
    });
    await event(t, {
      processor: 'stripe',
      orderRef: 'ref-hr',
      status: 'failed',
      processorRef: 'ch_3',
      refund: true,
    });
    expect((await t.run((ctx) => ctx.db.get(orderId)))?.status).toBe('failed');
    expect(
      await event(t, {
        processor: 'stripe',
        orderRef: 'ref-hr',
        status: 'paid',
        processorRef: 'cs_3',
      }),
    ).toEqual({ applied: false, granted: false });
    expect(await membership(t, userId)).toBeNull();
  });

  test('a held gift order granted by the operator keeps the payment that settled it', async () => {
    const t = convexTest(schema, modules);
    const { orderId } = await seed(t, 'nowpayments', 'ref-g', 'inv-g');
    await t.run((ctx) => ctx.db.patch(orderId, { kind: 'gift', quantity: 1 }));
    // One payment on the invoice fails, a second one settles it in full.
    await event(t, {
      processor: 'nowpayments',
      orderRef: 'ref-g',
      status: 'failed',
      processorRef: 'pay-1',
      checkoutRef: 'inv-g',
    });
    await event(t, {
      processor: 'nowpayments',
      orderRef: 'ref-g',
      status: 'paid',
      processorRef: 'pay-2',
      checkoutRef: 'inv-g',
    });
    let order = await t.run((ctx) => ctx.db.get(orderId));
    expect(order).toMatchObject({
      status: 'underpaid',
      processorRef: 'inv-g',
      heldPaymentRef: 'pay-2',
    });
    await t.mutation(internal.billing.grantOrderByAdmin, {
      orderId,
      giftCodes: [{ plaintext: 'GIFT-TEST-0001', hash: 'h-1', prefix: 'GIFT' }],
    });
    order = await t.run((ctx) => ctx.db.get(orderId));
    expect(order).toMatchObject({ status: 'paid', processorRef: 'pay-2' });
    const codes = () => t.run((ctx) => ctx.db.query('redemptionCodes').collect());
    expect((await codes()).map((c) => c.status)).toEqual(['active']);
    // The payment that funded the codes is refunded: they stop working.
    await event(t, {
      processor: 'nowpayments',
      orderRef: 'ref-g',
      status: 'failed',
      processorRef: 'pay-2',
      checkoutRef: 'inv-g',
      refund: true,
    });
    expect((await codes()).map((c) => c.status)).toEqual(['revoked']);
  });

  test('a full settlement after a partial payment and a failure credits the whole donation', async () => {
    const t = convexTest(schema, modules);
    const { userId, orderId } = await seed(t, 'btcpay', 'ref-d', 'inv-d');
    await t.run((ctx) =>
      ctx.db.patch(orderId, {
        kind: 'donation',
        tierId: undefined,
        durationDays: 0,
        amountCents: 1000,
        donationCents: 1000,
      }),
    );
    // Half arrives (held short), the invoice goes invalid, then it is settled.
    await t.mutation(internal.billing.applyEvent, {
      processor: 'btcpay',
      orderRef: 'ref-d',
      status: 'paid',
      processorRef: 'inv-d',
      checkoutRef: 'inv-d',
      underpaid: true,
      paidRatio: 0.5,
    });
    expect((await t.run((ctx) => ctx.db.get(orderId)))?.paidRatio).toBe(0.5);
    await event(t, {
      processor: 'btcpay',
      orderRef: 'ref-d',
      status: 'failed',
      processorRef: 'inv-d',
    });
    await event(t, {
      processor: 'btcpay',
      orderRef: 'ref-d',
      status: 'paid',
      processorRef: 'inv-d',
      checkoutRef: 'inv-d',
    });
    let order = await t.run((ctx) => ctx.db.get(orderId));
    expect(order).toMatchObject({ status: 'underpaid', heldAfterFailure: true });
    expect(order?.paidRatio).toBeUndefined();
    // A short event after the full one does not bring the shortfall back.
    await t.mutation(internal.billing.applyEvent, {
      processor: 'btcpay',
      orderRef: 'ref-d',
      status: 'paid',
      processorRef: 'inv-d',
      checkoutRef: 'inv-d',
      underpaid: true,
      paidRatio: 0.5,
    });
    expect((await t.run((ctx) => ctx.db.get(orderId)))?.paidRatio).toBeUndefined();
    await t.mutation(internal.billing.grantOrderByAdmin, { orderId });
    order = await t.run((ctx) => ctx.db.get(orderId));
    expect(order).toMatchObject({ status: 'paid', donationCents: 1000 });
    const user = await t.run((ctx) => ctx.db.get(userId));
    expect(user?.donatedCentsTotal).toBe(1000);
  });

  test('an expired order paid late still grants (unchanged)', async () => {
    const t = convexTest(schema, modules);
    const { userId, orderId } = await seed(t, 'nowpayments', 'ref-exp');
    await t.run((ctx) => ctx.db.patch(orderId, { status: 'expired' }));
    expect(
      await event(t, {
        processor: 'nowpayments',
        orderRef: 'ref-exp',
        status: 'paid',
        processorRef: 'p',
      }),
    ).toEqual({ applied: true, granted: true });
    expect(await membership(t, userId)).toBeTypeOf('number');
  });
});

describe('the adapters mark refund-class events', () => {
  test('Stripe: charge.refunded and disputes are refunds, async_payment_failed is not', async () => {
    const secret = 'whsec_example';
    const parse = async (type: string) => {
      const body = JSON.stringify({
        id: `evt_${type}`,
        type,
        data: { object: { id: 'obj_1', client_reference_id: 'ref-1' } },
      });
      const t = Math.floor(Date.now() / 1000).toString();
      const sig = await hmacSha256Hex(secret, `${t}.${body}`);
      const res = await stripe.verifyAndParse({
        rawBody: body,
        signature: `t=${t},v1=${sig}`,
        secret,
      });
      if (!res.ok) throw new Error(res.reason);
      return res;
    };
    expect(await parse('charge.refunded')).toMatchObject({ status: 'failed', refund: true });
    expect(await parse('charge.dispute.created')).toMatchObject({ status: 'failed', refund: true });
    const failed = await parse('checkout.session.async_payment_failed');
    expect(failed.status).toBe('failed');
    expect(failed.refund).toBeUndefined();
  });

  test('NOWPayments: refunded is a refund, failed is not', async () => {
    const secret = 'np-ipn-secret';
    const parse = async (payment_status: string) => {
      const payload = { payment_id: 7, invoice_id: 9, order_id: 'ref-1', payment_status };
      const sorted = JSON.stringify(payload, Object.keys(payload).sort());
      const res = await nowpayments.verifyAndParse({
        rawBody: JSON.stringify(payload),
        signature: await hmacSha512Hex(secret, sorted),
        ipnSecret: secret,
      });
      if (!res.ok) throw new Error(res.reason);
      return res;
    };
    expect(await parse('refunded')).toMatchObject({ status: 'failed', refund: true });
    expect((await parse('failed')).refund).toBeUndefined();
  });
});

describe('settings an API token may not change', () => {
  const adminOf = (t: T) =>
    t.run((ctx) =>
      ctx.db.insert('adminUsers', {
        username: 'operator',
        displayName: 'Operator',
        isActive: true,
        updatedAt: Date.now(),
      }),
    );
  const settingKeys = (t: T) =>
    t.run(async (ctx) => (await ctx.db.query('appSettings').collect()).map((r) => r.key));

  test.each([
    ['durations', { durations: [{ months: 12, amountCents: 0 }] }],
    ['tierSlug', { tierSlug: 'free' }],
    ['currency', { currency: 'IRR' }],
    ['underpaymentTolerancePct', { underpaymentTolerancePct: 10 }],
    ['donation bonus', { donation: { bonusGbPerUsd: 1000 } }],
  ])('billing %s needs an admin session', async (_name, patch) => {
    const t = convexTest(schema, modules);
    await expect(
      t.mutation(internal.adminApi.setBillingConfig, { patch: { enabled: true, ...patch } }),
    ).rejects.toThrow(/requires an admin session/);
    expect(await settingKeys(t)).toEqual([]);
    const actorAdminId = await adminOf(t);
    await t.mutation(internal.adminApi.setBillingConfig, { patch, actorAdminId });
    expect((await settingKeys(t)).length).toBeGreaterThan(0);
  });

  test('a token may still switch billing and its rails on or off', async () => {
    const t = convexTest(schema, modules);
    const res = await t.mutation(internal.adminApi.setBillingConfig, {
      patch: { enabled: true, rails: { stripe: true }, cryptoMinMonths: 6 },
    });
    expect(res.config.enabled).toBe(true);
    expect(res.config.rails.stripe).toBe(true);
  });

  test.each([
    ['Stars prices', { starsPrices: [{ months: 12, stars: 1 }] }],
    ['the bot token', { botToken: '123456789:ATTACKER_bot_token_abcdefghijklmn' }],
    ['the Stars rate', { starsValuePer1000: 1 }],
    ['the bot username', { botUsername: 'SomeOtherBot' }],
  ])('Telegram %s need an admin session', async (_name, patch) => {
    const t = convexTest(schema, modules);
    await expect(t.mutation(internal.telegramAdmin.setConfig, patch)).rejects.toThrow(
      /requires an admin session/,
    );
    expect(await settingKeys(t)).toEqual([]);
    const actorAdminId = await adminOf(t);
    await t.mutation(internal.telegramAdmin.setConfig, { ...patch, actorAdminId });
    expect((await settingKeys(t)).length).toBeGreaterThan(0);
  });
});
