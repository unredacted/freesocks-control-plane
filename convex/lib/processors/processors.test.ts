import { afterEach, describe, expect, test, vi } from 'vitest';
import * as stripe from './stripe';
import * as paypal from './paypal';
import * as btcpay from './btcpay';
import * as nowpayments from './nowpayments';
import { hmacSha256Hex, hmacSha512Hex } from '../crypto';

/**
 * Adapter-level coverage for the Stripe + PayPal + BTCPay payment rails
 * (NOWPayments is exercised at the billing-domain level). These exercise the
 * risky surfaces directly: webhook authenticity (signature / verify-API),
 * event→status mapping, order-ref extraction, dedupe ids, and hosted-checkout
 * request shaping. Stripe's + BTCPay's verify are pure HMAC (no network);
 * everything else runs against a stubbed `fetch`.
 */

/** Minimal stand-in for a fetch Response (only the fields the adapters read). */
function res(body: unknown, init: { ok?: boolean; status?: number } = {}): Response {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  return {
    ok: init.ok ?? true,
    status: init.status ?? 200,
    json: async () => (typeof body === 'string' ? JSON.parse(text) : body),
    text: async () => text,
  } as unknown as Response;
}

afterEach(() => vi.unstubAllGlobals());

// ===========================================================================
// Stripe
// ===========================================================================

describe('stripe.verifyAndParse', () => {
  const SECRET = 'whsec_test';
  const T = 1_700_000_000; // fixed; pass nowSec so the tolerance check is deterministic

  /** Sign a body the way Stripe does: v1 = HMAC-SHA256(secret, `${t}.${body}`). */
  async function signed(bodyObj: unknown, t = T, secret = SECRET) {
    const body = JSON.stringify(bodyObj);
    const sig = await hmacSha256Hex(secret, `${t}.${body}`);
    return { body, signature: `t=${t},v1=${sig}` };
  }

  test('rejects a missing signature header', async () => {
    const r = await stripe.verifyAndParse({
      rawBody: '{}',
      signature: null,
      secret: SECRET,
      nowSec: T,
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/missing/i);
  });

  test('rejects a malformed signature header', async () => {
    const r = await stripe.verifyAndParse({
      rawBody: '{}',
      signature: 'garbage-no-scheme',
      secret: SECRET,
      nowSec: T,
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/malformed/i);
  });

  test('rejects a stale timestamp (replay window)', async () => {
    const { body, signature } = await signed({ id: 'evt_1', type: 'checkout.session.completed' });
    const r = await stripe.verifyAndParse({
      rawBody: body,
      signature,
      secret: SECRET,
      nowSec: T + 10 * 60, // 10 min later — outside the 5 min tolerance
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/tolerance/i);
  });

  test('rejects a signature computed with the wrong secret', async () => {
    const { body, signature } = await signed(
      { id: 'evt_1', type: 'checkout.session.completed' },
      T,
      'wrong-secret',
    );
    const r = await stripe.verifyAndParse({ rawBody: body, signature, secret: SECRET, nowSec: T });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/mismatch/i);
  });

  test('accepts a valid signature and maps a paid checkout', async () => {
    const { body, signature } = await signed({
      id: 'evt_42',
      type: 'checkout.session.completed',
      data: { object: { id: 'cs_1', client_reference_id: 'order-abc', payment_status: 'paid' } },
    });
    const r = await stripe.verifyAndParse({ rawBody: body, signature, secret: SECRET, nowSec: T });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('paid');
      expect(r.orderRef).toBe('order-abc');
      expect(r.processorRef).toBe('cs_1');
      expect(r.dedupeId).toBe('stripe:evt_42');
    }
  });

  test('a completed session not yet paid maps to confirming', async () => {
    const { body, signature } = await signed({
      id: 'evt_43',
      type: 'checkout.session.completed',
      data: { object: { id: 'cs_2', client_reference_id: 'o2', payment_status: 'unpaid' } },
    });
    const r = await stripe.verifyAndParse({ rawBody: body, signature, secret: SECRET, nowSec: T });
    expect(r.ok && r.status).toBe('confirming');
  });

  test('expired / failed / unhandled event types map correctly', async () => {
    const cases: [string, string][] = [
      ['checkout.session.expired', 'expired'],
      ['checkout.session.async_payment_failed', 'failed'],
      ['invoice.whatever.unhandled', 'pending'],
    ];
    for (const [type, expected] of cases) {
      const { body, signature } = await signed({
        id: `e_${type}`,
        type,
        data: { object: { id: 'x' } },
      });
      const r = await stripe.verifyAndParse({
        rawBody: body,
        signature,
        secret: SECRET,
        nowSec: T,
      });
      expect(r.ok && r.status).toBe(expected);
    }
  });

  test('a valid signature over unparseable JSON fails closed', async () => {
    const body = 'not-json{';
    const sig = await hmacSha256Hex(SECRET, `${T}.${body}`);
    const r = await stripe.verifyAndParse({
      rawBody: body,
      signature: `t=${T},v1=${sig}`,
      secret: SECRET,
      nowSec: T,
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/json/i);
  });

  test('charge.refunded maps to failed; the ref is recovered from the PaymentIntent metadata', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        expect(String(url)).toMatch(/\/v1\/payment_intents\/pi_9$/);
        return res({ id: 'pi_9', metadata: { fcp_ref: 'order-refunded' } });
      }),
    );
    const { body, signature } = await signed({
      id: 'evt_rf',
      type: 'charge.refunded',
      data: {
        object: { id: 'ch_1', payment_intent: 'pi_9', amount: 1500, currency: 'usd' },
      },
    });
    const r = await stripe.verifyAndParse({
      rawBody: body,
      signature,
      secret: SECRET,
      apiKey: 'sk_test',
      nowSec: T,
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('failed');
      expect(r.orderRef).toBe('order-refunded');
      expect(r.amountMinor).toBe(1500);
      expect(r.amountCurrency).toBe('USD');
      expect(r.dedupeId).toBe('stripe:evt_rf');
    }
  });

  test('charge.dispute.created maps to failed; no apiKey → acks unmapped (null ref)', async () => {
    const { body, signature } = await signed({
      id: 'evt_dp',
      type: 'charge.dispute.created',
      data: { object: { id: 'dp_1', payment_intent: 'pi_9', amount: 1500, currency: 'usd' } },
    });
    const r = await stripe.verifyAndParse({ rawBody: body, signature, secret: SECRET, nowSec: T });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('failed');
      expect(r.orderRef).toBeNull(); // no API read without a key — as before
    }
  });

  test('a charge-embedded fcp_ref metadata wins without any API call', async () => {
    const fetchMock = vi.fn(async () => res({}));
    vi.stubGlobal('fetch', fetchMock);
    const { body, signature } = await signed({
      id: 'evt_md',
      type: 'charge.refunded',
      data: { object: { id: 'ch_2', metadata: { fcp_ref: 'order-direct' } } },
    });
    const r = await stripe.verifyAndParse({
      rawBody: body,
      signature,
      secret: SECRET,
      apiKey: 'sk_test',
      nowSec: T,
    });
    expect(r.ok && r.orderRef).toBe('order-direct');
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('stripe.createCheckout', () => {
  const cfg = { apiKey: 'sk_test' };
  const params = {
    orderRef: 'order-1',
    amountCents: 1500,
    currency: 'USD',
    description: 'FreeSocks Membership — 3 months',
    ipnUrl: 'https://x/ipn',
    successUrl: 'https://x/ok',
    cancelUrl: 'https://x/no',
  };

  test('posts a form-encoded session and returns the redirect url + id', async () => {
    let captured: { url: string; init?: RequestInit } | null = null;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        captured = { url: String(url), init };
        return res({ id: 'cs_123', url: 'https://checkout.stripe/cs_123' });
      }),
    );
    const out = await stripe.createCheckout(cfg, params);
    expect(out).toEqual({ redirectUrl: 'https://checkout.stripe/cs_123', processorRef: 'cs_123' });
    expect(captured!.url).toMatch(/\/v1\/checkout\/sessions$/);
    // Parse the form back (URLSearchParams decodes the bracketed keys).
    const form = new URLSearchParams(String(captured!.init!.body));
    expect(form.get('mode')).toBe('payment');
    expect(form.get('client_reference_id')).toBe('order-1');
    expect(form.get('success_url')).toBe(params.successUrl);
    expect(form.get('line_items[0][price_data][currency]')).toBe('usd'); // lowercased
    expect(form.get('line_items[0][price_data][unit_amount]')).toBe('1500'); // minor units
    // Our ref rides the PaymentIntent too (refund/dispute events carry the charge).
    expect(form.get('payment_intent_data[metadata][fcp_ref]')).toBe('order-1');
    // The hosted page steers payers to a card (Stripe caps this text at 1200 characters)
    // and which methods it offers stays the Stripe account's choice.
    const note = form.get('custom_text[submit][message]') ?? '';
    expect(note).toMatch(/card is fastest.*bank account/i);
    expect(note.length).toBeLessThanOrEqual(1200);
    expect([...form.keys()].some((k) => k.startsWith('payment_method_types'))).toBe(false);
  });

  test('throws when Stripe returns a non-OK status', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => res({ error: 'bad' }, { ok: false, status: 402 })),
    );
    await expect(stripe.createCheckout(cfg, params)).rejects.toThrow(/402|stripe/i);
  });

  test('throws when the session response is missing id/url', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => res({ id: 'cs_x' })),
    ); // no url
    await expect(stripe.createCheckout(cfg, params)).rejects.toThrow(/missing id\/url/i);
  });
});

// ===========================================================================
// PayPal
// ===========================================================================

const PP_CFG = {
  clientId: 'id',
  secret: 'sec',
  apiBase: 'https://api-m.sandbox.paypal.com',
  webhookId: 'wh_1',
};
const PP_HEADERS = {
  'paypal-auth-algo': 'SHA256withRSA',
  'paypal-cert-url': 'https://paypal/cert',
  'paypal-transmission-id': 'tx-1',
  'paypal-transmission-sig': 'sig-1',
  'paypal-transmission-time': '2026-01-01T00:00:00Z',
};

function ppOrder(status = 'COMPLETED') {
  return {
    id: 'PP-1',
    purchase_units: [
      {
        custom_id: 'order-nested',
        payments: {
          captures: [
            {
              id: 'CAP-1',
              status,
              amount: { value: '14.00', currency_code: 'USD' },
            },
          ],
        },
      },
    ],
  };
}

function ppFetch(
  opts: {
    verification?: string;
    capture?: 'ok' | 'already' | 'fail' | 'unrelated-error';
    response?: unknown;
    lookup?: unknown;
  } = {},
) {
  return vi.fn(async (url: string | URL) => {
    const u = String(url);
    if (u.endsWith('/v1/oauth2/token')) return res({ access_token: 'tok' });
    if (u.endsWith('/verify-webhook-signature'))
      return res({ verification_status: opts.verification ?? 'SUCCESS' });
    if (u.endsWith('/capture')) {
      if (opts.capture === 'fail') return res({}, { ok: false, status: 500 });
      if (opts.capture === 'already')
        return res({ details: [{ issue: 'ORDER_ALREADY_CAPTURED' }] }, { ok: false, status: 422 });
      if (opts.capture === 'unrelated-error')
        return res({ message: 'ORDER_ALREADY_CAPTURED' }, { ok: false, status: 422 });
      return res(opts.response ?? ppOrder());
    }
    if (u.endsWith('/v2/checkout/orders/PP-1')) return res(opts.lookup ?? ppOrder());
    if (u.endsWith('/v2/payments/captures/CAP-1'))
      return res({ id: 'CAP-1', supplementary_data: { related_ids: { order_id: 'PP-1' } } });
    return res({}, { ok: false, status: 404 });
  });
}

describe('paypal.verifyAndParse', () => {
  test('rejects when the verify API does not return SUCCESS', async () => {
    vi.stubGlobal('fetch', ppFetch({ verification: 'FAILURE' }));
    const r = await paypal.verifyAndParse({
      rawBody: JSON.stringify({ id: 'evt', event_type: 'PAYMENT.CAPTURE.COMPLETED' }),
      headers: PP_HEADERS,
      cfg: PP_CFG,
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/not SUCCESS/i);
  });

  test('rejects an unparseable body before any network call', async () => {
    const fetchMock = ppFetch();
    vi.stubGlobal('fetch', fetchMock);
    const r = await paypal.verifyAndParse({
      rawBody: 'not-json{',
      headers: PP_HEADERS,
      cfg: PP_CFG,
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/json/i);
    expect(fetchMock).not.toHaveBeenCalled(); // failed closed before the token fetch
  });

  test('a completed capture maps to paid (order-ref from custom_id)', async () => {
    vi.stubGlobal('fetch', ppFetch());
    const r = await paypal.verifyAndParse({
      rawBody: JSON.stringify({
        id: 'evt_pc',
        event_type: 'PAYMENT.CAPTURE.COMPLETED',
        resource: {
          id: 'CAP-1',
          custom_id: 'order-xyz',
          status: 'COMPLETED',
          amount: { value: '14.00', currency_code: 'USD' },
          supplementary_data: { related_ids: { order_id: 'PP-1' } },
        },
      }),
      headers: PP_HEADERS,
      cfg: PP_CFG,
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('paid');
      expect(r.orderRef).toBe('order-xyz');
      expect(r.dedupeId).toBe('paypal:evt_pc');
    }
  });

  test('an APPROVED order is captured server-side → paid; custom_id read from purchase_units', async () => {
    vi.stubGlobal('fetch', ppFetch({ capture: 'ok' }));
    const r = await paypal.verifyAndParse({
      rawBody: JSON.stringify({
        id: 'evt_ap',
        event_type: 'CHECKOUT.ORDER.APPROVED',
        resource: { id: 'PP-1', purchase_units: [{ custom_id: 'order-nested' }] },
      }),
      headers: PP_HEADERS,
      cfg: PP_CFG,
    });
    expect(r.ok && r.status).toBe('paid');
    if (r.ok) expect(r.orderRef).toBe('order-nested'); // nested extraction
  });

  test('an APPROVED order whose capture fails is REJECTED (retryable), not silently confirming', async () => {
    vi.stubGlobal('fetch', ppFetch({ capture: 'fail' }));
    const r = await paypal.verifyAndParse({
      rawBody: JSON.stringify({
        id: 'evt_af',
        event_type: 'CHECKOUT.ORDER.APPROVED',
        resource: { id: 'PP-2', purchase_units: [{ custom_id: 'o' }] },
      }),
      headers: PP_HEADERS,
      cfg: PP_CFG,
    });
    // Must NOT 200-ack as 'confirming' (that marks the webhook processed → PayPal
    // never retries → the buyer is never charged). Fail so ingest 400s and PayPal
    // redelivers; the retry is idempotent via the 422 guard. (Review #1.)
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/capture failed/i);
  });

  test('an already-captured APPROVED redelivery still maps to paid (idempotent)', async () => {
    vi.stubGlobal('fetch', ppFetch({ capture: 'already' }));
    const r = await paypal.verifyAndParse({
      rawBody: JSON.stringify({
        id: 'evt_dup',
        event_type: 'CHECKOUT.ORDER.APPROVED',
        resource: { id: 'PP-1', purchase_units: [{ custom_id: 'order-nested' }] },
      }),
      headers: PP_HEADERS,
      cfg: PP_CFG,
    });
    expect(r.ok && r.status).toBe('paid');
  });

  test.each([
    ['pending capture', { response: ppOrder('PENDING') }, 'confirming'],
    ['duplicate pending capture', { capture: 'already', lookup: ppOrder('PENDING') }, 'confirming'],
    ['duplicate declined capture', { capture: 'already', lookup: ppOrder('DECLINED') }, 'failed'],
    ['minimal success followed by completed readback', { response: { id: 'PP-1' } }, 'paid'],
    [
      'no capture in readback',
      { response: {}, lookup: { id: 'PP-1', status: 'COMPLETED' } },
      false,
    ],
    [
      'another order in readback',
      { capture: 'already', lookup: { ...ppOrder(), id: 'PP-other' } },
      false,
    ],
    ['unstructured 422', { capture: 'unrelated-error' }, false],
  ] as const)('%s', async (_label, opts, expected) => {
    vi.stubGlobal('fetch', ppFetch(opts));
    const result = await paypal.verifyAndParse({
      rawBody: JSON.stringify({
        id: 'evt',
        event_type: 'CHECKOUT.ORDER.APPROVED',
        resource: { id: 'PP-1', purchase_units: [{ custom_id: 'order-nested' }] },
      }),
      headers: PP_HEADERS,
      cfg: PP_CFG,
    });
    expect(result.ok && result.status).toBe(expected);
    if (result.ok)
      expect(result).toMatchObject({
        processorRef: 'CAP-1',
        checkoutRef: 'PP-1',
        amountMinor: 1400,
        amountCurrency: 'USD',
      });
  });

  test.each([
    ['CAP-1', 'paid'],
    ['CAP-OTHER', false],
  ] as const)(
    'reconciles an incomplete completed webhook only for its own capture (%s)',
    async (id, expected) => {
      vi.stubGlobal('fetch', ppFetch());
      const result = await paypal.verifyAndParse({
        rawBody: JSON.stringify({
          id: 'evt',
          event_type: 'PAYMENT.CAPTURE.COMPLETED',
          resource: { id },
        }),
        headers: PP_HEADERS,
        cfg: PP_CFG,
      });
      expect(result.ok && result.status).toBe(expected);
    },
  );

  test('an incomplete completion stays retryable until the linked capture settles', async () => {
    const args = {
      rawBody: JSON.stringify({
        id: 'evt-late',
        event_type: 'PAYMENT.CAPTURE.COMPLETED',
        resource: { id: 'CAP-1', supplementary_data: { related_ids: { order_id: 'PP-1' } } },
      }),
      headers: PP_HEADERS,
      cfg: PP_CFG,
    };
    vi.stubGlobal('fetch', ppFetch({ lookup: ppOrder('PENDING') }));
    expect((await paypal.verifyAndParse(args)).ok).toBe(false);
    vi.stubGlobal('fetch', ppFetch({ lookup: ppOrder('COMPLETED') }));
    expect(await paypal.verifyAndParse(args)).toMatchObject({
      ok: true,
      status: 'paid',
      processorRef: 'CAP-1',
    });
  });

  test('a pending webhook recovers its missing custom_id from its order', async () => {
    const args = {
      rawBody: JSON.stringify({
        id: 'evt-pend',
        event_type: 'PAYMENT.CAPTURE.PENDING',
        resource: { id: 'CAP-1', supplementary_data: { related_ids: { order_id: 'PP-1' } } },
      }),
      headers: PP_HEADERS,
      cfg: PP_CFG,
    };
    vi.stubGlobal('fetch', ppFetch({ lookup: {} }));
    expect((await paypal.verifyAndParse(args)).ok).toBe(false);
    vi.stubGlobal('fetch', ppFetch({ lookup: ppOrder('PENDING') }));
    expect(await paypal.verifyAndParse(args)).toMatchObject({
      ok: true,
      status: 'confirming',
      orderRef: 'order-nested',
    });
  });

  test('a denied capture maps to failed', async () => {
    vi.stubGlobal('fetch', ppFetch());
    const r = await paypal.verifyAndParse({
      rawBody: JSON.stringify({
        id: 'evt_dn',
        event_type: 'PAYMENT.CAPTURE.DENIED',
        resource: { id: 'CAP-9', custom_id: 'o' },
      }),
      headers: PP_HEADERS,
      cfg: PP_CFG,
    });
    expect(r.ok && r.status).toBe('failed');
  });

  test('a refund (no custom_id on the resource) recovers the ref from the linked order', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const u = String(url);
        if (u.includes('/v1/oauth2/token')) return res({ access_token: 'tok' });
        if (u.includes('/verify-webhook-signature')) return res({ verification_status: 'SUCCESS' });
        if (u.includes('/v2/checkout/orders/PP-9'))
          return res({ id: 'PP-9', purchase_units: [{ custom_id: 'order-refunded' }] });
        return res({});
      }),
    );
    const r = await paypal.verifyAndParse({
      rawBody: JSON.stringify({
        id: 'evt_rf',
        event_type: 'PAYMENT.CAPTURE.REFUNDED',
        resource: {
          id: 'REF-1',
          supplementary_data: { related_ids: { order_id: 'PP-9' } },
          amount: { value: '15.00', currency_code: 'USD' },
        },
      }),
      headers: PP_HEADERS,
      cfg: PP_CFG,
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('failed');
      expect(r.orderRef).toBe('order-refunded'); // via the order fetch, not the resource
      expect(r.amountMinor).toBe(1500);
    }
  });

  test('a refund whose order lookup fails acks unmapped (null ref, no throw)', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        const u = String(url);
        if (u.includes('/v1/oauth2/token')) return res({ access_token: 'tok' });
        if (u.includes('/verify-webhook-signature')) return res({ verification_status: 'SUCCESS' });
        if (u.includes('/v2/checkout/orders/')) return res({}, { ok: false, status: 404 });
        return res({});
      }),
    );
    const r = await paypal.verifyAndParse({
      rawBody: JSON.stringify({
        id: 'evt_rf2',
        event_type: 'PAYMENT.CAPTURE.REVERSED',
        resource: { id: 'REV-1', supplementary_data: { related_ids: { order_id: 'PP-X' } } },
      }),
      headers: PP_HEADERS,
      cfg: PP_CFG,
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('failed');
      expect(r.orderRef).toBeNull();
    }
  });
});

describe('paypal.createCheckout', () => {
  test('creates a CAPTURE order and returns the approval link + order id', async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        calls.push({ url: String(url), init });
        if (String(url).includes('/v1/oauth2/token')) return res({ access_token: 'tok' });
        return res({ id: 'PP-ORDER', links: [{ rel: 'approve', href: 'https://pp/approve' }] });
      }),
    );
    const out = await paypal.createCheckout(PP_CFG, {
      orderRef: 'order-1',
      amountCents: 1500,
      currency: 'usd',
      description: 'Membership',
      ipnUrl: 'https://x/ipn',
      successUrl: 'https://x/ok',
      cancelUrl: 'https://x/no',
    });
    expect(out).toEqual({ redirectUrl: 'https://pp/approve', processorRef: 'PP-ORDER' });
    const create = calls.find((c) => c.url.includes('/v2/checkout/orders'));
    const body = JSON.parse(String(create!.init!.body));
    expect(body.intent).toBe('CAPTURE');
    expect(body.purchase_units[0].custom_id).toBe('order-1');
    expect(body.purchase_units[0].amount.value).toBe('15.00'); // cents → decimal
    expect(body.purchase_units[0].amount.currency_code).toBe('USD'); // uppercased
  });

  test('falls back to the payer-action link when there is no approve rel', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        if (String(url).includes('/v1/oauth2/token')) return res({ access_token: 'tok' });
        return res({ id: 'PP-2', links: [{ rel: 'payer-action', href: 'https://pp/payer' }] });
      }),
    );
    const out = await paypal.createCheckout(PP_CFG, {
      orderRef: 'o',
      amountCents: 500,
      currency: 'USD',
      description: 'm',
      ipnUrl: 'https://x/i',
      successUrl: 'https://x/ok',
      cancelUrl: 'https://x/no',
    });
    expect(out.redirectUrl).toBe('https://pp/payer');
  });
});

// ===========================================================================
// BTCPay Server
// ===========================================================================

describe('btcpay.verifyAndParse', () => {
  const SECRET = 'btcpay-webhook-secret';

  /** Sign a body the way BTCPay does: BTCPay-Sig = sha256=<HMAC-SHA256(secret, body)>. */
  async function signed(bodyObj: unknown, secret = SECRET) {
    const body = JSON.stringify(bodyObj);
    const sig = await hmacSha256Hex(secret, body);
    return { body, signature: `sha256=${sig}` };
  }

  test('rejects a missing signature header', async () => {
    const r = await btcpay.verifyAndParse({
      rawBody: '{}',
      signature: null,
      webhookSecret: SECRET,
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/missing/i);
  });

  test('rejects a signature without the sha256= scheme', async () => {
    const r = await btcpay.verifyAndParse({
      rawBody: '{}',
      signature: 'deadbeef',
      webhookSecret: SECRET,
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/malformed/i);
  });

  test('rejects a signature computed with the wrong secret', async () => {
    const { body, signature } = await signed({ type: 'InvoiceSettled' }, 'wrong-secret');
    const r = await btcpay.verifyAndParse({ rawBody: body, signature, webhookSecret: SECRET });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/mismatch/i);
  });

  test('accepts a valid signature and maps a settled invoice (order-ref from metadata)', async () => {
    const { body, signature } = await signed({
      type: 'InvoiceSettled',
      invoiceId: 'inv_42',
      storeId: 'store_1',
      metadata: { orderId: 'order-abc' },
    });
    const r = await btcpay.verifyAndParse({ rawBody: body, signature, webhookSecret: SECRET });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('paid');
      expect(r.orderRef).toBe('order-abc');
      expect(r.processorRef).toBe('inv_42');
      expect(r.dedupeId).toBe('btcpay:inv_42:InvoiceSettled');
    }
  });

  test('a redelivery of the same transition produces the same dedupe id', async () => {
    const event = {
      type: 'InvoiceProcessing',
      invoiceId: 'inv_7',
      metadata: { orderId: 'o7' },
    };
    const a = await signed({ ...event, isRedelivery: false });
    const b = await signed({ ...event, isRedelivery: true });
    const ra = await btcpay.verifyAndParse({ ...a, rawBody: a.body, webhookSecret: SECRET });
    const rb = await btcpay.verifyAndParse({ ...b, rawBody: b.body, webhookSecret: SECRET });
    expect(ra.ok && rb.ok && ra.dedupeId === rb.dedupeId).toBe(true);
  });

  test('a settled invoice carries its billed amount for the grant cross-check', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) => {
        if (String(url).endsWith('/payment-methods')) {
          return res([{ amount: '0.00025', totalPaid: '0.00025', paymentMethodPaid: '0.00025' }]);
        }
        expect(String(url)).toMatch(/\/api\/v1\/stores\/store_1\/invoices\/inv_amt$/);
        return res({ id: 'inv_amt', amount: '15.00', currency: 'usd' });
      }),
    );
    const { body, signature } = await signed({
      type: 'InvoiceSettled',
      invoiceId: 'inv_amt',
      metadata: { orderId: 'o-amt' },
    });
    const r = await btcpay.verifyAndParse({
      rawBody: body,
      signature,
      webhookSecret: SECRET,
      cfg: { apiUrl: 'https://btcpay.test', storeId: 'store_1', apiKey: 'k' },
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('paid');
      expect(r.amountMinor).toBe(1500);
      expect(r.amountCurrency).toBe('USD');
    }
  });

  // Settle-path stub: the invoice detail and its payment methods.
  const stubInvoice = (detail: unknown, methods: unknown, methodsOk = true) =>
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL) =>
        String(url).endsWith('/payment-methods')
          ? res(methods, methodsOk ? {} : { ok: false, status: 500 })
          : res(detail),
      ),
    );
  const settleCfg = { apiUrl: 'https://btcpay.test', storeId: 'store_1', apiKey: 'k' };
  const DETAIL = { id: 'inv_pp', amount: '15.00', currency: 'USD', status: 'Settled' };

  test('a Settled invoice short of the price is flagged with the measured fraction', async () => {
    // Settled within its paymentTolerance: BTCPay reports plain Settled (no
    // PaidPartial), so only the payment-methods read sees the shortfall.
    stubInvoice({ ...DETAIL, additionalStatus: 'None' }, [
      { amount: '0.00030000', totalPaid: '0.00028500', paymentMethodPaid: '0.00028500' },
      { amount: '30000', totalPaid: '28500', paymentMethodPaid: '0' },
    ]);
    const { body, signature } = await signed({
      type: 'InvoiceSettled',
      invoiceId: 'inv_pp',
      metadata: { orderId: 'o-pp' },
    });
    const r = await btcpay.verifyAndParse({
      rawBody: body,
      signature,
      webhookSecret: SECRET,
      cfg: settleCfg,
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('paid'); // applyEvent decides against the tolerance
      expect(r.underpaid).toBe(true);
      expect(r.paidRatio).toBeCloseTo(0.95, 9);
      expect(r.amountMinor).toBe(1500); // billed amount still reported for audit
    }
  });

  test('a Settled invoice paid in full is not flagged', async () => {
    stubInvoice({ ...DETAIL, additionalStatus: 'PaidOver' }, [
      { amount: '0.0003', totalPaid: '0.00031', paymentMethodPaid: '0.00031' },
    ]);
    const { body, signature } = await signed({
      type: 'InvoiceSettled',
      invoiceId: 'inv_full',
      metadata: { orderId: 'o-full' },
    });
    const r = await btcpay.verifyAndParse({
      rawBody: body,
      signature,
      webhookSecret: SECRET,
      cfg: settleCfg,
    });
    expect(r.ok && r.status).toBe('paid');
    expect(r.ok && r.underpaid).toBeUndefined();
  });

  test('PaidPartial with unreadable payment methods is flagged with no ratio (never grants)', async () => {
    stubInvoice({ ...DETAIL, additionalStatus: 'PaidPartial' }, {}, false);
    const { body, signature } = await signed({
      type: 'InvoiceSettled',
      invoiceId: 'inv_pp2',
      metadata: { orderId: 'o-pp2' },
    });
    const r = await btcpay.verifyAndParse({
      rawBody: body,
      signature,
      webhookSecret: SECRET,
      cfg: settleCfg,
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('paid');
      expect(r.underpaid).toBe(true);
      expect(r.paidRatio).toBeNull();
    }
  });

  test('an invoice that expired holding a partial payment is held as underpaid', async () => {
    stubInvoice(DETAIL, [{ amount: '0.0003', totalPaid: '0.00015', paymentMethodPaid: '0.00015' }]);
    const { body, signature } = await signed({
      type: 'InvoiceExpired',
      invoiceId: 'inv_exp',
      partiallyPaid: true,
      metadata: { orderId: 'o-exp' },
    });
    const r = await btcpay.verifyAndParse({
      rawBody: body,
      signature,
      webhookSecret: SECRET,
      cfg: settleCfg,
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      // Never final on BTCPay (possibly unconfirmed): always held, never granted.
      expect(r.status).toBe('underpaid');
      expect(r.underpaid).toBe(true);
      expect(r.paidRatio).toBeCloseTo(0.5, 9);
    }
  });

  test('an invoice that expired with no payment stays expired (no API read)', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const { body, signature } = await signed({
      type: 'InvoiceExpired',
      invoiceId: 'inv_none',
      partiallyPaid: false,
      metadata: { orderId: 'o-none' },
    });
    const r = await btcpay.verifyAndParse({
      rawBody: body,
      signature,
      webhookSecret: SECRET,
      cfg: settleCfg,
    });
    expect(r.ok && r.status).toBe('expired');
    expect(r.ok && r.underpaid).toBeUndefined();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test('settle still grants when the amount fetch is unavailable (invoice-id binding is the guard)', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => res({}, { ok: false, status: 500 })),
    );
    const { body, signature } = await signed({
      type: 'InvoiceSettled',
      invoiceId: 'inv_x',
      metadata: { orderId: 'o-x' },
    });
    const withCfg = await btcpay.verifyAndParse({
      rawBody: body,
      signature,
      webhookSecret: SECRET,
      cfg: { apiUrl: 'https://btcpay.test', storeId: 'store_1', apiKey: 'k' },
    });
    expect(withCfg.ok).toBe(true);
    if (withCfg.ok) {
      expect(withCfg.status).toBe('paid');
      expect(withCfg.amountMinor).toBeNull();
      // We asked for the detail and didn't get it, so the amount + PaidPartial
      // guards ran on nothing. Flagged so applyEvent can audit the weakened
      // grant (usually an API key missing btcpay.store.canviewinvoices).
      expect(withCfg.detailUnavailable).toBe(true);
    }
    // And without cfg no fetch happens at all (legacy behavior) — that is a
    // deliberate not-configured state, NOT a degraded one, so no flag.
    const noCfg = await btcpay.verifyAndParse({ rawBody: body, signature, webhookSecret: SECRET });
    expect(noCfg.ok && noCfg.status).toBe('paid');
    expect(noCfg.ok && noCfg.detailUnavailable).toBeUndefined();
  });

  test('a successful detail fetch does not flag detailUnavailable', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => res({ amount: '15.00', currency: 'USD' })),
    );
    const { body, signature } = await signed({
      type: 'InvoiceSettled',
      invoiceId: 'inv_ok',
      metadata: { orderId: 'o-ok' },
    });
    const r = await btcpay.verifyAndParse({
      rawBody: body,
      signature,
      webhookSecret: SECRET,
      cfg: { apiUrl: 'https://btcpay.test', storeId: 'store_1', apiKey: 'k' },
    });
    expect(r.ok && r.status).toBe('paid');
    expect(r.ok && r.amountMinor).toBe(1500);
    expect(r.ok && r.detailUnavailable).toBeUndefined();
  });

  test('invoice event types map correctly', async () => {
    const cases: [string, string][] = [
      ['InvoiceSettled', 'paid'],
      ['InvoiceProcessing', 'confirming'],
      ['InvoiceReceivedPayment', 'confirming'],
      ['InvoicePaymentSettled', 'confirming'],
      ['InvoiceCreated', 'pending'],
      ['InvoiceExpired', 'expired'],
      ['InvoiceInvalid', 'failed'],
    ];
    for (const [type, expected] of cases) {
      const { body, signature } = await signed({ type, invoiceId: 'i', metadata: {} });
      const r = await btcpay.verifyAndParse({ rawBody: body, signature, webhookSecret: SECRET });
      expect(r.ok && r.status).toBe(expected);
    }
  });

  test('a non-invoice store event parses with no orderRef (acked, no grant)', async () => {
    const { body, signature } = await signed({ type: 'PayoutCreated', payoutId: 'p1' });
    const r = await btcpay.verifyAndParse({ rawBody: body, signature, webhookSecret: SECRET });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.orderRef).toBeNull();
      expect(r.status).toBe('pending');
    }
  });

  test('a valid signature over unparseable JSON fails closed', async () => {
    const body = 'not-json{';
    const sig = await hmacSha256Hex(SECRET, body);
    const r = await btcpay.verifyAndParse({
      rawBody: body,
      signature: `sha256=${sig}`,
      webhookSecret: SECRET,
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/json/i);
  });

  test('the persisted summary allowlists only non-PII fields', async () => {
    const { body, signature } = await signed({
      type: 'InvoiceSettled',
      invoiceId: 'inv_9',
      storeId: 'store_1',
      metadata: { orderId: 'o9', buyerEmail: 'leak@example.org' },
      deliveryId: 'd1',
    });
    const r = await btcpay.verifyAndParse({ rawBody: body, signature, webhookSecret: SECRET });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(Object.keys(r.summary).sort()).toEqual(['invoice_id', 'order_id', 'store_id', 'type']);
      expect(JSON.stringify(r.summary)).not.toContain('leak@example.org');
    }
  });
});

describe('btcpay.createCheckout', () => {
  const cfg = { apiUrl: 'https://pay.example.org', storeId: 'store_1', apiKey: 'token-abc' };
  const params = {
    orderRef: 'order-1',
    amountCents: 1500,
    currency: 'usd',
    description: 'FreeSocks Membership — 3 months',
    ipnUrl: 'https://x/ipn',
    successUrl: 'https://x/ok',
    cancelUrl: 'https://x/no',
  };

  test('posts a Greenfield invoice and returns the checkout link + id', async () => {
    let captured: { url: string; init?: RequestInit } | null = null;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        captured = { url: String(url), init };
        return res({ id: 'inv_123', checkoutLink: 'https://pay.example.org/i/inv_123' });
      }),
    );
    const out = await btcpay.createCheckout(cfg, params);
    expect(out).toEqual({
      redirectUrl: 'https://pay.example.org/i/inv_123',
      processorRef: 'inv_123',
    });
    expect(captured!.url).toBe('https://pay.example.org/api/v1/stores/store_1/invoices');
    const headers = captured!.init!.headers as Record<string, string>;
    expect(headers.authorization).toBe('token token-abc');
    const body = JSON.parse(String(captured!.init!.body));
    expect(body.amount).toBe('15.00'); // cents → decimal string
    expect(body.currency).toBe('USD'); // uppercased
    expect(body.metadata.orderId).toBe('order-1'); // echoed back on webhooks
    expect(body.checkout.redirectURL).toBe(params.successUrl);
  });

  test('omits every checkout override when unset, so BTCPay defaults stand', async () => {
    let captured: { url: string; init?: RequestInit } | null = null;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        captured = { url: String(url), init };
        return res({ id: 'inv_d', checkoutLink: 'https://pay.example.org/i/inv_d' });
      }),
    );
    await btcpay.createCheckout(cfg, params);
    const checkout = JSON.parse(String(captured!.init!.body)).checkout;
    expect(Object.keys(checkout)).toEqual(['redirectURL']);
  });

  test('sends the checkout overrides under `checkout`, not top level', async () => {
    let captured: { url: string; init?: RequestInit } | null = null;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        captured = { url: String(url), init };
        return res({ id: 'inv_o', checkoutLink: 'https://pay.example.org/i/inv_o' });
      }),
    );
    await btcpay.createCheckout(
      {
        ...cfg,
        expirationMinutes: 90,
        monitoringMinutes: 1440,
        defaultPaymentMethod: 'BTC-LN',
        paymentTolerancePct: 5,
      },
      params,
    );
    const body = JSON.parse(String(captured!.init!.body));
    expect(body.checkout).toEqual({
      redirectURL: params.successUrl,
      expirationMinutes: 90,
      monitoringMinutes: 1440,
      defaultPaymentMethod: 'BTC-LN',
      // The underpayment tolerance: BTCPay settles what FCP would grant.
      paymentTolerance: 5,
    });
    // Greenfield rejects these at top level — regression guard on the nesting.
    expect(body.expirationMinutes).toBeUndefined();
    expect(body.defaultPaymentMethod).toBeUndefined();
    // metadata stays top level.
    expect(body.metadata.orderId).toBe('order-1');
  });

  test('throws when BTCPay returns a non-OK status', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => res({ message: 'nope' }, { ok: false, status: 403 })),
    );
    await expect(btcpay.createCheckout(cfg, params)).rejects.toThrow(/403|btcpay/i);
  });

  test('throws when the invoice response is missing id/checkoutLink', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => res({ id: 'inv_x' })),
    ); // no checkoutLink
    await expect(btcpay.createCheckout(cfg, params)).rejects.toThrow(/schema mismatch/i);
  });
});

describe('nowpayments.mapStatus', () => {
  test('partially_paid is paid-class (the short funds have arrived); the tolerance decides', () => {
    // verifyAndParse flags it underpaid; applyEvent grants only within the
    // underpayment tolerance, else holds the order as `underpaid`.
    expect(nowpayments.mapStatus('partially_paid')).toBe('paid');
  });

  test('the full status map: finished/partially_paid pay; unknowns stay pending', () => {
    expect(nowpayments.mapStatus('finished')).toBe('paid');
    expect(nowpayments.mapStatus('waiting')).toBe('pending');
    expect(nowpayments.mapStatus('confirming')).toBe('confirming');
    expect(nowpayments.mapStatus('refunded')).toBe('failed');
    expect(nowpayments.mapStatus('expired')).toBe('expired');
    expect(nowpayments.mapStatus('some-new-status')).toBe('pending');
  });
});

describe('parsed-event grant cross-check fields', () => {
  afterEach(() => vi.unstubAllEnvs());

  test('stripe: session events carry the session id + amount_total + currency', async () => {
    const secret = 'whsec_test';
    const body = JSON.stringify({
      id: 'evt_1',
      type: 'checkout.session.completed',
      data: {
        object: {
          id: 'cs_test_1',
          client_reference_id: 'order-1',
          payment_status: 'paid',
          amount_total: 1400,
          currency: 'usd',
        },
      },
    });
    const t = Math.floor(Date.now() / 1000);
    const sig = `t=${t},v1=${await hmacSha256Hex(secret, `${t}.${body}`)}`;
    const out = await stripe.verifyAndParse({ rawBody: body, signature: sig, secret });
    expect(out).toMatchObject({
      ok: true,
      status: 'paid',
      checkoutRef: 'cs_test_1',
      amountMinor: 1400,
      amountCurrency: 'USD',
    });
  });

  test('paypal: a capture-completed event maps amount + the related order id', async () => {
    const event = {
      id: 'WH-1',
      event_type: 'PAYMENT.CAPTURE.COMPLETED',
      resource: {
        id: 'cap_1',
        custom_id: 'order-1',
        amount: { currency_code: 'USD', value: '14.00' },
        supplementary_data: { related_ids: { order_id: 'pp_order_1' } },
      },
    };
    const fetchMock = vi.fn(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/v1/oauth2/token')) return res({ access_token: 'tok' });
      if (url.includes('/verify-webhook-signature')) return res({ verification_status: 'SUCCESS' });
      throw new Error(`unexpected fetch ${url}`);
    });
    vi.stubGlobal('fetch', fetchMock);
    const out = await paypal.verifyAndParse({
      rawBody: JSON.stringify(event),
      headers: {},
      cfg: {
        clientId: 'id',
        secret: 's',
        apiBase: 'https://api.test',
        webhookId: 'wh',
      },
    });
    expect(out).toMatchObject({
      ok: true,
      status: 'paid',
      orderRef: 'order-1',
      checkoutRef: 'pp_order_1',
      amountMinor: 1400,
      amountCurrency: 'USD',
    });
  });

  test('paypal: refund/reversal events map to failed (the refund_seen signal)', async () => {
    const fetchMock = vi.fn(async (input: string | URL) => {
      const url = String(input);
      if (url.includes('/v1/oauth2/token')) return res({ access_token: 'tok' });
      if (url.includes('/verify-webhook-signature')) return res({ verification_status: 'SUCCESS' });
      throw new Error(`unexpected fetch ${url}`);
    });
    vi.stubGlobal('fetch', fetchMock);
    for (const event_type of ['PAYMENT.CAPTURE.REFUNDED', 'PAYMENT.CAPTURE.REVERSED']) {
      const out = await paypal.verifyAndParse({
        rawBody: JSON.stringify({
          id: 'WH-2',
          event_type,
          resource: { id: 'refund_1', custom_id: 'order-1' },
        }),
        headers: {},
        cfg: { clientId: 'id', secret: 's', apiBase: 'https://api.test', webhookId: 'wh' },
      });
      expect(out).toMatchObject({ ok: true, status: 'failed', orderRef: 'order-1' });
    }
  });

  test('btcpay: the settle event binds its own invoice id as checkoutRef', async () => {
    const secret = 'btcpay-secret';
    const body = JSON.stringify({
      type: 'InvoiceSettled',
      invoiceId: 'inv_1',
      storeId: 'store_1',
      metadata: { orderId: 'order-1' },
    });
    const sig = `sha256=${await hmacSha256Hex(secret, body)}`;
    const out = await btcpay.verifyAndParse({
      rawBody: body,
      signature: sig,
      webhookSecret: secret,
    });
    expect(out).toMatchObject({
      ok: true,
      status: 'paid',
      orderRef: 'order-1',
      checkoutRef: 'inv_1',
    });
  });
});

// ===========================================================================
// NOWPayments IPN canonicalization
// ===========================================================================

describe('nowpayments.verifyAndParse signature canonicalization', () => {
  const SECRET = 'ipn-secret';
  // An IPN carrying non-ASCII + a slash (our own invoice descriptions contain
  // '—' and '×'). Keys are already in sorted order, so JSON.stringify of the
  // parsed body reproduces both candidate canonical forms exactly.
  const bodyObj = {
    actually_paid: 0.01,
    note: 'FreeSocks — 1×',
    order_id: 'o1',
    path: 'a/b',
    pay_amount: 0.01,
    payment_status: 'finished',
  };
  const rawBody = JSON.stringify(bodyObj);
  const plainCanonical = rawBody; // JSON.stringify(sortKeysDeep(body))
  const phpCanonical =
    '{"actually_paid":0.01,"note":"FreeSocks \\u2014 1\\u00d7","order_id":"o1","path":"a\\/b","pay_amount":0.01,"payment_status":"finished"}';

  test('accepts a signature over the plain JSON.stringify canonical form', async () => {
    const sig = await hmacSha512Hex(SECRET, plainCanonical);
    const r = await nowpayments.verifyAndParse({
      rawBody,
      signature: sig,
      ipnSecret: SECRET,
    });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.status).toBe('paid');
  });

  test('accepts a signature over the PHP json_encode canonical form (non-ASCII + slashes)', async () => {
    // NOWPayments signs from PHP, whose json_encode escapes non-ASCII → \uXXXX
    // and '/' → '\/'; a plain-JSON-stringify verifier would reject this IPN.
    const sig = await hmacSha512Hex(SECRET, phpCanonical);
    const r = await nowpayments.verifyAndParse({
      rawBody,
      signature: sig,
      ipnSecret: SECRET,
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('paid');
      expect(r.orderRef).toBe('o1');
    }
  });

  test('still rejects a signature over neither canonical form', async () => {
    const sig = await hmacSha512Hex(SECRET, '{"note":"tampered"}');
    const r = await nowpayments.verifyAndParse({
      rawBody,
      signature: sig,
      ipnSecret: SECRET,
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/mismatch/i);
  });

  // Review C-F4: PHP json_encode renders float-typed WHOLE numbers as `N.0`
  // where JSON.stringify renders `N` — a whole-number float in the signed body
  // (account-config dependent) HMACs correctly over the PHP form and used to be
  // rejected by both candidates (fail-closed, but the grant was lost).
  test('accepts a signature over the PHP whole-number-float form (12.0 vs 12)', async () => {
    const ipn = {
      actually_paid: 0.15,
      order_id: 'o1',
      pay_amount: 0.15,
      payment_id: 98765,
      payment_status: 'finished',
      price_amount: 15,
      price_currency: 'usd',
    };
    const raw = JSON.stringify(ipn); // JS canonical: price_amount → 15
    // The PHP form NOWPayments actually signed: floats keep their .0.
    const phpFloatCanonical =
      '{"actually_paid":0.15,"order_id":"o1","pay_amount":0.15,"payment_id":98765,"payment_status":"finished","price_amount":15.0,"price_currency":"usd"}';
    const sig = await hmacSha512Hex(SECRET, phpFloatCanonical);
    const r = await nowpayments.verifyAndParse({ rawBody: raw, signature: sig, ipnSecret: SECRET });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.status).toBe('paid');
  });

  test('preserves mixed whole-number decimals, nested fields and literal strings without postback', async () => {
    const wire =
      '{"price_amount":15.0,"payment_status":"waiting","other":[2.0,2,"2.0"],"actually_paid":0}';
    const canonical =
      '{"actually_paid":0,"other":[2.0,2,"2.0"],"payment_status":"waiting","price_amount":15.0}';
    const signature = await hmacSha512Hex(SECRET, canonical);
    const result = await nowpayments.verifyAndParse({
      rawBody: wire,
      signature,
      ipnSecret: SECRET,
    });
    expect(result).toMatchObject({ ok: true, status: 'pending' });
  });

  test('the monetary float form stays fail-closed for a wrong signature', async () => {
    const ipn = { order_id: 'o1', payment_status: 'finished', price_amount: 15 };
    const raw = JSON.stringify(ipn);
    const sig = await hmacSha512Hex(SECRET, '{"order_id":"o2"}');
    const r = await nowpayments.verifyAndParse({ rawBody: raw, signature: sig, ipnSecret: SECRET });
    expect(r.ok).toBe(false);
  });
});

describe('nowpayments IPN authentication budget', () => {
  afterEach(() => vi.restoreAllMocks());

  const ipn = {
    order_id: 'shop/receipt',
    payment_id: 123,
    payment_status: 'waiting',
    price_amount: 15,
    invoice_id: 42,
    items: [1, 2, 3, 4, 5, 6],
  };
  const rawBody = JSON.stringify(ipn);
  const ipnSecret = 'budget-test';
  const signature = '0'.repeat(128);

  test('a rejected payment uses one key and at most three bounded messages', async () => {
    const imported = vi.spyOn(crypto.subtle, 'importKey');
    const checked = vi.spyOn(crypto.subtle, 'verify');
    expect((await nowpayments.verifyAndParse({ rawBody, ipnSecret, signature })).ok).toBe(false);
    expect(imported).toHaveBeenCalledTimes(1);
    expect(checked).toHaveBeenCalledTimes(3);
    const sizes = checked.mock.calls.map(([, , , data]) => data.byteLength);
    expect(Math.max(...sizes)).toBeLessThanOrEqual(64 * 1024);
    expect(sizes.reduce((total, size) => total + size, 0)).toBeLessThanOrEqual(3 * 64 * 1024);
  });

  test('a plain signature stops after its first verification', async () => {
    const sig = await hmacSha512Hex(ipnSecret, JSON.stringify(ipn, Object.keys(ipn).sort()));
    const checked = vi.spyOn(crypto.subtle, 'verify');
    expect((await nowpayments.verifyAndParse({ rawBody, ipnSecret, signature: sig })).ok).toBe(
      true,
    );
    expect(checked).toHaveBeenCalledTimes(1);
  });

  test('skips escaping when its serialized form would exceed the byte budget', async () => {
    const checked = vi.spyOn(crypto.subtle, 'verify');
    const body = JSON.stringify({ note: 'é'.repeat(12_000), price_amount: 15 });
    expect((await nowpayments.verifyAndParse({ rawBody: body, ipnSecret, signature })).ok).toBe(
      false,
    );
    expect(checked).toHaveBeenCalledTimes(1);
  });

  test('malformed signatures, invalid JSON shapes and oversized input use no crypto or postback', async () => {
    const imported = vi.spyOn(crypto.subtle, 'importKey');
    const reserve = vi.fn(async () => {});
    const postback = { cfg: { apiKey: 'test', apiUrl: 'https://example.invalid' }, reserve };
    for (const [sig, body] of [
      ['z'.repeat(128), rawBody],
      ['abcd', rawBody],
      [signature, '[]'],
      [signature, JSON.stringify({ note: 'é'.repeat(33_000), payment_id: 123 })],
    ]) {
      const result = await nowpayments.verifyAndParse({
        rawBody: body!,
        signature: sig!,
        ipnSecret,
        postback,
      });
      expect(result.ok).toBe(false);
    }
    expect(imported).not.toHaveBeenCalled();
    expect(reserve).not.toHaveBeenCalled();
  });
});

describe('nowpayments IPN API-postback fallback (HMAC mismatch)', () => {
  const SECRET = 'ipn-secret';
  const cfg = { apiUrl: 'https://api.nowpayments.test', apiKey: 'np-key' };
  const postback = { cfg, reserve: async () => {} };
  // An IPN whose signature we can't reproduce (a canonicalization corner or a
  // wrong IPN secret) — carries a payment_id pointer.
  const ipnBody = JSON.stringify({ payment_id: 4567, payment_status: 'finished', order_id: 'oX' });
  const badSig = 'f'.repeat(128);
  const apiPayment = (over: Record<string, unknown> = {}) => ({
    payment_id: 4567,
    invoice_id: 999,
    payment_status: 'finished',
    order_id: 'order-real',
    price_amount: 2,
    price_currency: 'usd',
    pay_amount: 0.001,
    actually_paid: 0.001,
    pay_currency: 'btc',
    ...over,
  });

  afterEach(() => vi.unstubAllGlobals());

  test('re-verifies via GET /v1/payment/{id} and builds the result from the API record', async () => {
    const fetchMock = vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      expect(url).toBe('https://api.nowpayments.test/v1/payment/4567');
      expect((init?.headers as Record<string, string>)['x-api-key']).toBe('np-key');
      return Response.json(apiPayment());
    });
    vi.stubGlobal('fetch', fetchMock);
    const r = await nowpayments.verifyAndParse({
      rawBody: ipnBody,
      signature: badSig,
      ipnSecret: SECRET,
      postback,
    });
    expect(r).toMatchObject({
      ok: true,
      status: 'paid',
      // Everything comes from the AUTHORITATIVE API record, not the IPN body.
      orderRef: 'order-real',
      checkoutRef: '999',
      amountMinor: 200,
      amountCurrency: 'USD',
    });
  });

  test('the underpayment check applies to the API record too', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => Response.json(apiPayment({ actually_paid: 0.0004 }))),
    );
    const r = await nowpayments.verifyAndParse({
      rawBody: ipnBody,
      signature: badSig,
      ipnSecret: SECRET,
      postback,
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('paid');
      expect(r.underpaid).toBe(true);
      expect(r.paidRatio).toBeLessThan(1);
    }
  });

  test('rejects when the API lookup fails (postback is a fallback, not a bypass)', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('not found', { status: 404 })),
    );
    const r = await nowpayments.verifyAndParse({
      rawBody: ipnBody,
      signature: badSig,
      ipnSecret: SECRET,
      postback,
    });
    expect(r.ok).toBe(false);
  });

  test('rejects when the API returns a DIFFERENT payment than asked for', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => Response.json(apiPayment({ payment_id: 1111 }))),
    );
    const r = await nowpayments.verifyAndParse({
      rawBody: ipnBody,
      signature: badSig,
      ipnSecret: SECRET,
      postback,
    });
    expect(r.ok).toBe(false);
  });

  test('an oversized provider response cannot authorize an event', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          new Response(JSON.stringify(apiPayment()), { headers: { 'content-length': '65537' } }),
      ),
    );
    expect(
      (
        await nowpayments.verifyAndParse({
          rawBody: ipnBody,
          signature: badSig,
          ipnSecret: SECRET,
          postback,
        })
      ).ok,
    ).toBe(false);
  });

  test('no postback → the old fail-closed behavior (no network call)', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const r = await nowpayments.verifyAndParse({
      rawBody: ipnBody,
      signature: badSig,
      ipnSecret: SECRET,
    });
    expect(r.ok).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test('a non-numeric payment_id never triggers a postback (no URL injection)', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    const r = await nowpayments.verifyAndParse({
      rawBody: JSON.stringify({ payment_id: '../v1/payout', payment_status: 'finished' }),
      signature: badSig,
      ipnSecret: SECRET,
      postback,
    });
    expect(r.ok).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('nowpayments underpayment flag', () => {
  const SECRET = 'ipn-secret';

  // Mirror of the adapter's canonicalization so the test signs the same bytes.
  const sortKeysDeep = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(sortKeysDeep);
    if (v && typeof v === 'object') {
      const src = v as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(src).sort()) out[k] = sortKeysDeep(src[k]);
      return out;
    }
    return v;
  };

  async function signedIpn(extra: Record<string, unknown>) {
    const bodyObj = {
      order_id: 'o1',
      payment_id: 12345,
      payment_status: 'finished',
      price_amount: 15,
      price_currency: 'usd',
      ...extra,
    };
    const body = JSON.stringify(sortKeysDeep(bodyObj));
    return { body, signature: await hmacSha512Hex(SECRET, body) };
  }

  test('a `finished` IPN short on actually_paid is flagged with the fraction delivered', async () => {
    const { body, signature } = await signedIpn({ actually_paid: 0.008, pay_amount: 0.01 });
    const r = await nowpayments.verifyAndParse({ rawBody: body, signature, ipnSecret: SECRET });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('paid');
      expect(r.underpaid).toBe(true);
      expect(r.paidRatio).toBeCloseTo(0.8, 9);
    }
  });

  test('partially_paid short by an exchange withdrawal fee (the real TRX report)', async () => {
    // 2 TRX taken out of a 42.404061 TRX invoice by the sending exchange.
    const { body, signature } = await signedIpn({
      payment_status: 'partially_paid',
      pay_currency: 'trx',
      pay_amount: 42.404061,
      actually_paid: 40.404061,
    });
    const r = await nowpayments.verifyAndParse({ rawBody: body, signature, ipnSecret: SECRET });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('paid');
      expect(r.underpaid).toBe(true);
      expect(r.paidRatio).toBeCloseTo(0.9528, 4);
      expect(r.dedupeId).toBe('nowpayments:12345:partially_paid');
      expect(r.summary).toMatchObject({ pay_amount: 42.404061, actually_paid: 40.404061 });
    }
  });

  test('a fully-paid `finished` IPN stays paid', async () => {
    const { body, signature } = await signedIpn({ actually_paid: 0.01, pay_amount: 0.01 });
    const r = await nowpayments.verifyAndParse({ rawBody: body, signature, ipnSecret: SECRET });
    expect(r.ok && r.status).toBe('paid');
  });

  test('a `finished` IPN without the amount fields fails safe (underpaid, no ratio)', async () => {
    // A `finished` whose received-vs-expected amounts can't be verified is
    // flagged with a null ratio, which never grants (applyEvent holds it).
    const { body, signature } = await signedIpn({});
    const r = await nowpayments.verifyAndParse({ rawBody: body, signature, ipnSecret: SECRET });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.status).toBe('paid');
      expect(r.underpaid).toBe(true);
      expect(r.paidRatio).toBeNull();
    }
  });

  test('string-typed amounts are coerced (a fully-paid `finished` still pays)', async () => {
    const { body, signature } = await signedIpn({ actually_paid: '0.01', pay_amount: '0.01' });
    const r = await nowpayments.verifyAndParse({ rawBody: body, signature, ipnSecret: SECRET });
    expect(r.ok && r.status).toBe('paid');
  });

  test('a STRING price_amount still feeds the grant cross-check (Review C-F3)', async () => {
    // On account configs that serialize amounts as JSON strings, the strict
    // typeof check nulled amountMinor — silently disabling the amount_mismatch
    // grant refusal. It must coerce like the crypto amounts.
    const { body, signature } = await signedIpn({
      actually_paid: 0.01,
      pay_amount: 0.01,
      price_amount: '15',
    });
    const r = await nowpayments.verifyAndParse({ rawBody: body, signature, ipnSecret: SECRET });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.amountMinor).toBe(1500);
  });

  test('a short `finished` also flags underpaid for the audit trail', async () => {
    const { body, signature } = await signedIpn({ actually_paid: 0.008, pay_amount: 0.01 });
    const r = await nowpayments.verifyAndParse({ rawBody: body, signature, ipnSecret: SECRET });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.underpaid).toBe(true);
  });
});

describe('btcpay.testConnection', () => {
  const cfg = { apiUrl: 'https://pay.example.org', storeId: 'store_1', apiKey: 'token-abc' };
  const INVOICES = 'https://pay.example.org/api/v1/stores/store_1/invoices';

  /** Capture (method, url, body) per call so ordering + shape are assertable. */
  function spy(handler: (url: string, init?: RequestInit) => Response) {
    const calls: { method: string; url: string; body?: unknown }[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string | URL, init?: RequestInit) => {
        calls.push({
          method: (init?.method ?? 'GET').toUpperCase(),
          url: String(url),
          body: init?.body ? JSON.parse(String(init.body)) : undefined,
        });
        return handler(String(url), init);
      }),
    );
    return calls;
  }

  test('checks both permissions and creates nothing', async () => {
    // Read proves canviewinvoices; the POST proves cancreateinvoice via a body
    // that cannot bind, so BTCPay authorizes first and then rejects it as 400.
    const calls = spy((_u, init) =>
      (init?.method ?? 'GET') === 'POST' ? res({}, { ok: false, status: 400 }) : res({}),
    );
    expect(await btcpay.testConnection(cfg)).toEqual({ ok: true });
    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
      `GET ${INVOICES}?take=1`,
      `POST ${INVOICES}`,
    ]);
    // The amount MUST be non-numeric: an amount-less body is a valid top-up
    // invoice and would really be created.
    expect(calls[1].body).toEqual({ amount: 'not-a-number', currency: 'USD' });
  });

  test('403 on create names cancreateinvoice, not the read permission', async () => {
    spy((_u, init) =>
      (init?.method ?? 'GET') === 'POST' ? res({}, { ok: false, status: 403 }) : res({}),
    );
    const out = await btcpay.testConnection(cfg);
    expect(out.ok).toBe(false);
    if (!out.ok) {
      expect(out.error).toMatch(/cancreateinvoice/);
      expect(out.error).not.toMatch(/canviewinvoices/);
    }
  });

  test('fails open on an unexpected create status rather than blocking go-live', async () => {
    // Only 403 proves the permission is absent. A missing create permission fails
    // loudly and harmlessly at checkout, so a false red is the worse error.
    for (const status of [400, 422, 500]) {
      spy((_u, init) =>
        (init?.method ?? 'GET') === 'POST' ? res({}, { ok: false, status }) : res({}),
      );
      expect(await btcpay.testConnection(cfg)).toEqual({ ok: true });
    }
  });

  test('a failing read short-circuits before the create probe', async () => {
    const calls = spy(() => res({}, { ok: false, status: 403 }));
    const out = await btcpay.testConnection(cfg);
    expect(out.ok).toBe(false);
    if (!out.ok) expect(out.error).toMatch(/canviewinvoices/);
    expect(calls).toHaveLength(1); // never POSTs when the read already failed
  });

  test('401 and 404 on the read are distinguished from a permission problem', async () => {
    for (const [status, pattern] of [
      [401, /api key/i],
      [404, /store id/i],
    ] as const) {
      spy(() => res({}, { ok: false, status }));
      const out = await btcpay.testConnection(cfg);
      expect(out.ok).toBe(false);
      if (!out.ok) expect(out.error).toMatch(pattern);
    }
  });

  test('never leaks the API key in an error', async () => {
    spy(() => res({}, { ok: false, status: 500 }));
    const out = await btcpay.testConnection(cfg);
    expect(out.ok).toBe(false);
    if (!out.ok) expect(out.error).not.toContain('token-abc');
  });
});
