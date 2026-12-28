/**
 * Payments that settle over days instead of minutes: a US bank account (ACH) or
 * another bank debit on Stripe's hosted page, or a PayPal payment funded from a
 * bank (an eCheck).
 *
 * No stored field marks them. On Stripe and PayPal a card is settled by the
 * time the payer returns, so an order of theirs only waits in `confirming` when
 * the payer has submitted a payment and the money is still on its way. Crypto
 * rails use `confirming` for a few minutes of network confirmations.
 */
import type { Doc } from '../_generated/dataModel';
import type { OrderProcessorId, OrderStatus } from './processors/types';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

/** The rails that can take a payment from a bank account. */
export const BANK_PAYMENT_RAILS = ['stripe', 'paypal'] as const satisfies OrderProcessorId[];

/**
 * How long a submitted bank payment may stay `confirming` before the sweep
 * gives up on it, counted from checkout. The slowest documented path is Stripe
 * ACH with micro-deposits: up to a day on the checkout page, 1-2 business days
 * for the deposits to arrive, 10 days for the payer to confirm them, then up to
 * 4 business days to clear, so about 20 days with weekends and holidays. PayPal
 * documents up to 7 business days for an eCheck.
 */
export const BANK_PAYMENT_TTL_MS = 30 * DAY;

/**
 * How long the codes of a gift paid from a bank stay readable after it clears.
 * The buyer isn't told the day it clears (FCP holds no contact details), so the
 * usual 24 hours would often pass before they look.
 */
export const BANK_GIFT_REVEAL_TTL_MS = 14 * DAY;

const isBankRail = (processor: OrderProcessorId): boolean =>
  (BANK_PAYMENT_RAILS as readonly OrderProcessorId[]).includes(processor);

/** A submitted payment that is still clearing at the payer's bank. */
export function bankPaymentPending(order: {
  processor: OrderProcessorId;
  status: OrderStatus;
}): boolean {
  return order.status === 'confirming' && isBankRail(order.processor);
}

/**
 * A paid order whose money took over a day to arrive on a card rail. A Stripe
 * checkout page closes after 24 hours, so this was a bank payment (or an
 * operator's late grant, whose buyer is just as unlikely to be watching).
 */
export function paidFromBank(
  order: Pick<Doc<'billingOrders'>, 'processor' | 'paidAt' | '_creationTime'>,
): boolean {
  return (
    isBankRail(order.processor) &&
    order.paidAt !== undefined &&
    order.paidAt - order._creationTime > DAY
  );
}
