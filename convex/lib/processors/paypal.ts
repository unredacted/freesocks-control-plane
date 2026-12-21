/**
 * PayPal rail (Orders v2, hosted approval redirect). The heaviest adapter:
 *  - createCheckout: OAuth2 client-credentials token → create a CAPTURE order →
 *    return the buyer-approval link.
 *  - verifyAndParse: PayPal has no HMAC header; authenticity is an async API call
 *    (`/v1/notifications/verify-webhook-signature`) over the `paypal-*` request
 *    headers + the webhook id. PayPal also does NOT auto-capture a redirect order,
 *    so on `CHECKOUT.ORDER.APPROVED` we capture server-side. Both approval and
 *    capture webhooks require a completed, order-linked capture before granting.
 *
 * Pure HTTP via `fetch` (no PayPal SDK → stays in the V8 isolate). Errors never
 * capture the secret. Operationally PayPal is the freeze-prone rail — enable last
 * and sweep the balance often (see docs/billing.md).
 */
import { z } from 'zod';
import { fetchProcessorApi } from './apiFetch';
import type { CheckoutParams, CheckoutResult, OrderStatus, VerifyResult } from './types';

export interface PayPalConfig {
  clientId: string;
  secret: string;
  apiBase: string; // https://api-m.paypal.com (live) or the sandbox host
  webhookId: string;
  timeoutMs?: number;
}

class PayPalApiError extends Error {
  status?: number;
  constructor(message: string, status?: number) {
    super(message);
    this.name = 'PayPalApiError';
    this.status = status;
  }
}

function timed(timeoutMs = 10000): { signal: AbortSignal; done: () => void } {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  return { signal: controller.signal, done: () => clearTimeout(timer) };
}

async function accessToken(cfg: PayPalConfig): Promise<string> {
  const { signal, done } = timed(cfg.timeoutMs);
  try {
    const res = await fetchProcessorApi(`${cfg.apiBase}/v1/oauth2/token`, {
      method: 'POST',
      headers: {
        authorization: `Basic ${btoa(`${cfg.clientId}:${cfg.secret}`)}`,
        'content-type': 'application/x-www-form-urlencoded',
      },
      body: 'grant_type=client_credentials',
      signal,
    });
    if (!res.ok) throw new PayPalApiError(`PayPal ${res.status} on /v1/oauth2/token`, res.status);
    const json = (await res.json()) as { access_token?: string };
    if (!json.access_token) throw new PayPalApiError('PayPal token response missing access_token');
    return json.access_token;
  } finally {
    done();
  }
}

/** Create a CAPTURE order and return the buyer-approval link + the PayPal order id. */
export async function createCheckout(
  cfg: PayPalConfig,
  params: CheckoutParams,
): Promise<CheckoutResult> {
  const token = await accessToken(cfg);
  const { signal, done } = timed(cfg.timeoutMs);
  try {
    const res = await fetchProcessorApi(`${cfg.apiBase}/v2/checkout/orders`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        intent: 'CAPTURE',
        purchase_units: [
          {
            custom_id: params.orderRef,
            description: params.description,
            amount: {
              currency_code: params.currency.toUpperCase(),
              value: (params.amountCents / 100).toFixed(2),
            },
          },
        ],
        application_context: {
          return_url: params.successUrl,
          cancel_url: params.cancelUrl,
          shipping_preference: 'NO_SHIPPING',
          user_action: 'PAY_NOW',
        },
      }),
      signal,
    });
    if (!res.ok)
      throw new PayPalApiError(`PayPal ${res.status} on /v2/checkout/orders`, res.status);
    const json = (await res.json()) as { id?: string; links?: { rel: string; href: string }[] };
    const approve = json.links?.find((l) => l.rel === 'approve' || l.rel === 'payer-action');
    if (!json.id || !approve?.href)
      throw new PayPalApiError('PayPal order missing id/approve link');
    return { redirectUrl: approve.href, processorRef: json.id };
  } finally {
    done();
  }
}

// Checkout creates one CAPTURE purchase unit. Use the captured money, since the
// order status and purchase-unit amount describe the checkout, not its settlement.
const providerId = z.string().regex(/^[A-Za-z0-9_-]+$/);
const captureSchema = z.object({
  id: providerId,
  status: z.string(),
  custom_id: z.string().optional(),
  amount: z
    .object({
      value: z.string().regex(/^\d+(?:\.\d{1,2})?$/),
      currency_code: z.string().regex(/^[A-Z]{3}$/),
    })
    .optional(),
});
const orderSchema = z.object({
  id: providerId,
  purchase_units: z.tuple([
    z.object({
      custom_id: z.string().min(1),
      payments: z.object({ captures: z.tuple([captureSchema]) }),
    }),
  ]),
});

function captureResult(capture: z.infer<typeof captureSchema>, orderRef: string) {
  if (capture.custom_id !== undefined && capture.custom_id !== orderRef) return null;
  let status: OrderStatus;
  switch (capture.status) {
    case 'COMPLETED':
      status = 'paid';
      break;
    case 'PENDING':
      status = 'confirming';
      break;
    case 'DENIED':
    case 'DECLINED':
    case 'FAILED':
      status = 'failed';
      break;
    default:
      return null;
  }
  const amountMinor = capture.amount ? Math.round(Number(capture.amount.value) * 100) : null;
  if (amountMinor !== null && !Number.isSafeInteger(amountMinor)) return null;
  if (status === 'paid' && !amountMinor) return null;
  return {
    orderRef,
    processorRef: capture.id,
    status,
    amountMinor,
    amountCurrency: capture.amount?.currency_code ?? null,
  } as const;
}

function orderCapture(body: unknown, orderId: string, captureId?: string) {
  const order = orderSchema.safeParse(body);
  if (!order.success || order.data.id !== orderId) return null;
  const [unit] = order.data.purchase_units;
  const [capture] = unit.payments.captures;
  if (captureId && capture.id !== captureId) return null;
  return captureResult(capture, unit.custom_id);
}

async function readPayPalResource(cfg: PayPalConfig, token: string, path: string) {
  const { signal, done } = timed(cfg.timeoutMs);
  try {
    const res = await fetchProcessorApi(`${cfg.apiBase}/v2/${path}`, {
      headers: { authorization: `Bearer ${token}` },
      signal,
    });
    if (!res.ok) throw new PayPalApiError(`PayPal lookup returned HTTP ${res.status}`, res.status);
    return (await res.json()) as Record<string, unknown>;
  } finally {
    done();
  }
}

async function captureOrder(cfg: PayPalConfig, token: string, orderId: string) {
  const path = `checkout/orders/${encodeURIComponent(orderId)}`;
  const { signal, done } = timed(cfg.timeoutMs);
  try {
    const res = await fetchProcessorApi(`${cfg.apiBase}/v2/${path}/capture`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        prefer: 'return=representation',
        'paypal-request-id': orderId,
      },
      signal,
    });
    const body = await res.json().catch(() => null);
    if (res.ok) {
      const result = orderCapture(body, orderId);
      if (result) return result;
    } else if (
      res.status !== 422 ||
      !Array.isArray(body?.details) ||
      !body.details.some(
        (detail: { issue?: unknown } | null) => detail?.issue === 'ORDER_ALREADY_CAPTURED',
      )
    ) {
      throw new PayPalApiError(`PayPal capture returned HTTP ${res.status}`, res.status);
    }
  } finally {
    done();
  }
  return orderCapture(await readPayPalResource(cfg, token, path), orderId);
}

function customIdFromResource(resource: Record<string, unknown> | undefined): string | null {
  if (!resource) return null;
  if (typeof resource.custom_id === 'string' && resource.custom_id) return resource.custom_id;
  // CHECKOUT.ORDER.* events nest custom_id under purchase_units[0].
  const pu = resource.purchase_units;
  if (Array.isArray(pu) && pu[0] && typeof pu[0] === 'object') {
    const cid = (pu[0] as Record<string, unknown>).custom_id;
    if (typeof cid === 'string' && cid) return cid;
  }
  return null;
}

/** The `{ currency_code, value }` money object off an order's purchase unit or a
 *  capture resource, parsed to minor units. Null when absent/malformed. */
function moneyFromResource(
  resource: Record<string, unknown> | undefined,
): { amountMinor: number; currency: string } | null {
  if (!resource) return null;
  let money: unknown = resource.amount;
  const pu = resource.purchase_units;
  if (!money && Array.isArray(pu) && pu[0] && typeof pu[0] === 'object') {
    money = (pu[0] as Record<string, unknown>).amount;
  }
  if (!money || typeof money !== 'object') return null;
  const m = money as Record<string, unknown>;
  const value = typeof m.value === 'string' ? Number.parseFloat(m.value) : NaN;
  if (!Number.isFinite(value) || typeof m.currency_code !== 'string') return null;
  return { amountMinor: Math.round(value * 100), currency: m.currency_code.toUpperCase() };
}

/** The PayPal ORDER id (what checkout stored as processorRef) when the event
 *  carries it: the resource itself on CHECKOUT.ORDER.*, else the capture's
 *  supplementary related_ids. Null when unavailable. */
function orderIdFromResource(
  eventType: string,
  resource: Record<string, unknown> | undefined,
): string | null {
  if (!resource) return null;
  if (eventType.startsWith('CHECKOUT.ORDER.') && typeof resource.id === 'string') {
    return resource.id;
  }
  const supp = resource.supplementary_data;
  if (supp && typeof supp === 'object') {
    const related = (supp as Record<string, unknown>).related_ids;
    if (related && typeof related === 'object') {
      const oid = (related as Record<string, unknown>).order_id;
      if (typeof oid === 'string' && oid) return oid;
    }
  }
  return null;
}

/** Recover our order ref (custom_id) from the ORDER resource — refund/reversal
 *  events carry only the refund resource (no custom_id), so the ref is read off
 *  the linked order (one API read, only for those event types). Best-effort. */
async function customIdFromOrder(
  cfg: PayPalConfig,
  token: string,
  orderId: string,
): Promise<string | null> {
  try {
    const order = await readPayPalResource(
      cfg,
      token,
      `checkout/orders/${encodeURIComponent(orderId)}`,
    );
    return order.id === orderId ? customIdFromResource(order) : null;
  } catch {
    return null;
  }
}

/**
 * Verify a PayPal webhook via the verify-signature API, then parse + (for an
 * approved order) capture. `headers` carries the transport `paypal-*` headers.
 */
export async function verifyAndParse(args: {
  rawBody: string;
  headers: Record<string, string>;
  cfg: PayPalConfig;
}): Promise<VerifyResult> {
  let event: { id?: string; event_type?: string; resource?: Record<string, unknown> };
  try {
    event = JSON.parse(args.rawBody);
  } catch {
    return { ok: false, reason: 'invalid JSON body' };
  }
  const h = (k: string) => args.headers[k] ?? args.headers[k.toLowerCase()] ?? '';
  const token = await accessToken(args.cfg);

  const { signal, done } = timed(args.cfg.timeoutMs);
  let verification: string;
  try {
    const res = await fetchProcessorApi(
      `${args.cfg.apiBase}/v1/notifications/verify-webhook-signature`,
      {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify({
          auth_algo: h('paypal-auth-algo'),
          cert_url: h('paypal-cert-url'),
          transmission_id: h('paypal-transmission-id'),
          transmission_sig: h('paypal-transmission-sig'),
          transmission_time: h('paypal-transmission-time'),
          webhook_id: args.cfg.webhookId,
          webhook_event: event,
        }),
        signal,
      },
    );
    if (!res.ok) return { ok: false, reason: `verify API ${res.status}` };
    verification =
      ((await res.json()) as { verification_status?: string }).verification_status ?? '';
  } finally {
    done();
  }
  if (verification !== 'SUCCESS') return { ok: false, reason: 'verification_status not SUCCESS' };

  const eventType = typeof event.event_type === 'string' ? event.event_type : '';
  const resource = event.resource;
  let orderRef = customIdFromResource(resource);
  const processorRef = typeof resource?.id === 'string' ? resource.id : (event.id ?? '');

  let status: OrderStatus = 'pending';
  const approved = eventType === 'CHECKOUT.ORDER.APPROVED';
  const completed = eventType === 'PAYMENT.CAPTURE.COMPLETED';
  const pending = eventType === 'PAYMENT.CAPTURE.PENDING';
  if (approved || completed || pending) {
    try {
      const id = providerId.parse(resource?.id);
      let checkoutRef = orderIdFromResource(eventType, resource);
      let result: ReturnType<typeof captureResult> = null;
      if (approved) {
        result = await captureOrder(args.cfg, token, id);
      } else {
        // Signed capture events may omit the order link, custom_id or money.
        // Read back missing evidence and bind both provider IDs to the same capture.
        const expectedStatus = completed ? 'COMPLETED' : 'PENDING';
        // The verified event type supplies the state when PayPal omits its
        // duplicate status field. An explicit disagreement requires a readback.
        const capture = captureSchema.safeParse({ status: expectedStatus, ...resource });
        if (checkoutRef && orderRef && capture.success && capture.data.status === expectedStatus) {
          result = captureResult(capture.data, orderRef);
        }
        if (!result) {
          if (!checkoutRef) {
            const details = await readPayPalResource(args.cfg, token, `payments/captures/${id}`);
            if (details.id === id) checkoutRef = orderIdFromResource(eventType, details);
          }
          const orderId = providerId.parse(checkoutRef);
          const order = await readPayPalResource(args.cfg, token, `checkout/orders/${orderId}`);
          result = orderCapture(order, orderId, id);
          // A stale read must not acknowledge the only completion notification.
          if (completed && result?.status !== 'paid')
            return { ok: false, reason: 'PayPal completion is awaiting confirmation' };
          if (pending && result) result = { ...result, status: 'confirming' };
        }
      }
      if (!checkoutRef || !result || (orderRef && orderRef !== result.orderRef))
        return { ok: false, reason: 'PayPal capture could not be reconciled with checkout' };
      // A redelivery of the same approval can observe a later settlement.
      const eventKey = `paypal:${event.id ?? id}`;
      return {
        ok: true,
        ...result,
        checkoutRef,
        dedupeId: result.status === 'paid' ? eventKey : `${eventKey}:${result.status}`,
        summary: { event_type: eventType, event_id: event.id ?? null, resource_id: id },
      };
    } catch {
      return { ok: false, reason: 'PayPal capture failed or could not be reconciled' };
    }
  } else if (
    eventType === 'PAYMENT.CAPTURE.DENIED' ||
    eventType === 'PAYMENT.CAPTURE.DECLINED' ||
    eventType === 'CHECKOUT.ORDER.DECLINED' ||
    // Refund/reversal class: never grants; when the order is ALREADY paid the
    // grant path audits it (billing.refund_seen) so the operator has a queue
    // to act on instead of a silently-live chargeback membership.
    eventType === 'PAYMENT.CAPTURE.REFUNDED' ||
    eventType === 'PAYMENT.CAPTURE.REVERSED'
  ) {
    status = 'failed';
  }

  // Refund/reversal-class resources don't carry custom_id — recover our ref
  // from the linked order (one API read) so the grant path can audit the refund
  // against the PAID order instead of no-op'ing on a null ref.
  if (!orderRef && status === 'failed') {
    const oid = orderIdFromResource(eventType, resource);
    if (oid) orderRef = await customIdFromOrder(args.cfg, token, oid);
  }

  const money = moneyFromResource(resource);
  return {
    ok: true,
    orderRef,
    processorRef,
    status,
    ...(eventType === 'PAYMENT.CAPTURE.REFUNDED' || eventType === 'PAYMENT.CAPTURE.REVERSED'
      ? { refund: true }
      : {}),
    checkoutRef: orderIdFromResource(eventType, resource),
    amountMinor: money?.amountMinor ?? null,
    amountCurrency: money?.currency ?? null,
    dedupeId: `paypal:${event.id ?? processorRef}`,
    summary: { event_type: eventType, event_id: event.id ?? null, resource_id: processorRef },
  };
}

/**
 * Live credential probe (Admin → Billing): an OAuth client-credentials token
 * fetch — validates clientId + secret in one call. Never captures the secret.
 */
export async function testConnection(
  cfg: PayPalConfig,
): Promise<{ ok: true } | { ok: false; error: string }> {
  try {
    await accessToken(cfg);
    return { ok: true };
  } catch (err) {
    const status = err instanceof PayPalApiError ? err.status : undefined;
    return { ok: false, error: status ? `PayPal returned HTTP ${status}` : 'Connection failed' };
  }
}
