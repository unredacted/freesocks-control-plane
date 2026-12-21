/**
 * Shared types for the self-service payment processors. Each processor is a pure
 * HTTP module (mirroring convex/lib/backends/*): it builds a hosted-checkout
 * redirect and verifies + parses transport webhooks. The billing domain module
 * (convex/billing.ts) constructs the per-processor config from env, dispatches,
 * and maps the parsed event onto applyMembership. Keeping these pure (config
 * injected, no Convex/env access here) makes them unit-testable with stubbed
 * fetch + signing.
 */

export type ProcessorId = 'nowpayments' | 'btcpay' | 'stripe' | 'paypal';

/**
 * Every processor an order row can carry: the hosted rails above plus
 * Telegram Stars, which the Telegram gift shop takes through Telegram's own
 * invoice. Stars has no hosted checkout and no IPN, so it is never a
 * `ProcessorId` (the dispatch switches stay exhaustive over the hosted rails).
 */
export type OrderProcessorId = ProcessorId | 'telegram_stars';

/**
 * Order lifecycle — kept in sync with the billingOrderStatus union in schema.ts.
 * `underpaid`: money arrived but short of the invoice by more than the
 * underpayment tolerance (or by an amount we can't measure). Never expired by
 * the stale-order sweep; held for the operator to grant or dismiss.
 */
export type OrderStatus = 'pending' | 'confirming' | 'paid' | 'failed' | 'expired' | 'underpaid';

/** Inputs to create a hosted checkout. Amount is in minor units (cents). */
export interface CheckoutParams {
  /** Our opaque order ref; passed to the processor as its order id and echoed back. */
  orderRef: string;
  amountCents: number;
  /** ISO 4217, e.g. 'USD'. */
  currency: string;
  /** Human description shown on the hosted page, e.g. "FreeSocks Membership — 3 months". */
  description: string;
  /** Absolute URL the processor POSTs webhooks/IPNs to. */
  ipnUrl: string;
  /** Absolute URL the payer returns to on success (the SPA /account?order=<ref>). */
  successUrl: string;
  /** Absolute URL the payer returns to on cancel. */
  cancelUrl: string;
}

export interface CheckoutResult {
  /** The processor-hosted page to full-page redirect the payer to. */
  redirectUrl: string;
  /** The processor's invoice/session/order id (stored for reconciliation). */
  processorRef: string;
  /** BTCPay only: the invoice's expirationTime (unix seconds), for the direct checkout timer. */
  expiresAt?: number;
}

/** A verified + parsed webhook event. */
export interface ParsedEvent {
  ok: true;
  /** Our opaque order ref echoed by the processor (order_id / client_reference_id / custom_id). */
  orderRef: string | null;
  /** The processor's payment/session id (for reconciliation + dedupe). */
  processorRef: string;
  /**
   * Normalized lifecycle status. Only `paid` can grant membership, and a
   * `paid` that is `underpaid` grants only within the configured tolerance.
   * `underpaid` here means money arrived short and the rail did NOT treat it
   * as final (BTCPay expired with a partial payment): always held, never granted.
   */
  status: OrderStatus;
  /** Stable id for webhookEvents dedupe — distinct per (payment, status) transition. */
  dedupeId: string;
  /** REDACTED summary safe to persist (no payer PII — no email/name/address). */
  summary: Record<string, unknown>;
  /**
   * Defense-in-depth grant cross-checks (applyEvent refuses + audits on
   * mismatch, so a processor-side anomaly — e.g. an attacker-minted 1-cent
   * invoice carrying a victim's orderRef on a shared store/account — fails
   * safe instead of granting):
   *  - `checkoutRef`: the processor id MINTED AT CHECKOUT (invoice / session /
   *    order id) when this event carries one; compared against the order's
   *    stored `processorRef`. Null/absent when the event only carries a
   *    different id kind (e.g. a PayPal capture id).
   *  - `amountMinor` + `amountCurrency`: the amount the event reports for a
   *    PAID transition, in minor units + ISO currency. Null/absent when the
   *    rail's settle event has no amount (BTCPay — its checkoutRef binding is
   *    the guard there).
   */
  checkoutRef?: string | null;
  amountMinor?: number | null;
  amountCurrency?: string | null;
  /**
   * The payer delivered LESS than the invoice (e.g. an exchange took its
   * withdrawal fee out of the amount sent): NOWPayments `partially_paid` or a
   * short `finished`, BTCPay settled within its tolerance or expired with a
   * partial payment. The adapter only reports it; applyEvent decides, against
   * the admin-editable `underpaymentTolerancePct`, whether a `paid` status
   * still grants (audited `billing.underpayment_accepted`) or the order is held
   * as `underpaid` (audited `billing.underpayment_seen`).
   */
  underpaid?: boolean;
  /**
   * With `underpaid`: the fraction of the invoice actually delivered, measured
   * in the PAID asset (so exchange-rate drift doesn't count), e.g. 0.953. Null
   * when the shortfall can't be measured, which never grants.
   */
  paidRatio?: number | null;
  /**
   * The rail could NOT read back the settle detail that powers the amount +
   * settle-tolerance cross-checks, on the one transition that grants. Today
   * only BTCPay sets it: its settle event carries neither amount nor settle
   * state, so `verifyAndParse` re-reads the invoice — and that read needs
   * `btcpay.store.canviewinvoices` on the API key. An under-scoped key (the
   * setup runbook wrongly advised invoice-create only until 2026-08) makes the
   * read fail, `invoiceDetail` returns null, and the settle grants with the
   * PaidPartial guard silently disabled. This flag turns that degradation into
   * an audited operator signal rather than an invisible one.
   */
  detailUnavailable?: boolean;
  /**
   * A `failed` event that is refund-class: the money went back to the payer
   * (a refund, a reversal, a chargeback). A plain provider failure (declined,
   * invalid, async payment failed) leaves it unset. applyEvent refuses a later
   * paid event for a refunded payment instead of granting it.
   */
  refund?: boolean;
}

export interface VerifyFailure {
  ok: false;
  /** Internal reason (logged, never echoed to the unauthenticated webhook caller). */
  reason: string;
}

export type VerifyResult = ParsedEvent | VerifyFailure;
