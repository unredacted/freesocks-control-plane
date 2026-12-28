import { z } from 'zod';

/**
 * Self-service membership purchase contracts (the declared shape of the
 * `/api/v1/billing/*` surface the SPA consumes). The server validates with
 * Convex `v.*`; these zod schemas are what `apiClient` parses responses against.
 *
 * Flow: POST /billing/checkout → { redirectUrl, orderRef, direct }; the SPA full-page
 * navigates to the processor-hosted page, then returns to /account?order=<ref>
 * and polls GET /billing/order/<ref> until a terminal status. A `direct` order
 * skips the redirect: the poll's `payment` carries the address, amount, network
 * and memo, shown on our own return page.
 */

export const BillingProcessor = z.enum(['nowpayments', 'btcpay', 'stripe', 'paypal']);
export type BillingProcessor = z.infer<typeof BillingProcessor>;

/** Every processor an order can carry: the hosted rails plus Telegram Stars
 *  (the Telegram gift shop only; never offered on the website). */
export const OrderProcessor = z.enum([
  'nowpayments',
  'btcpay',
  'stripe',
  'paypal',
  'telegram_stars',
]);
export type OrderProcessor = z.infer<typeof OrderProcessor>;

export const CheckoutRequest = z.object({
  processor: BillingProcessor,
  /** A duration offered in PublicConfig.billing.durations (validated server-side against
   *  the catalog). Optional — omitted for a standalone donation (kind 'donation'). */
  months: z.number().int().positive().optional(),
  /** 'gift' buys `quantity` shareable codes; 'donation' is a standalone donation (no
   *  membership); default 'self' extends your own membership. */
  kind: z.enum(['self', 'gift', 'donation']).optional(),
  /** Number of codes for a gift order (1..50). Ignored for 'self'/'donation'. */
  quantity: z.number().int().positive().max(50).optional(),
  /** Optional donation in cents — added on top of a membership (self/gift), or the
   *  entire charge for a standalone donation (kind 'donation'). */
  donationCents: z.number().int().nonnegative().optional(),
  /** Direct NOWPayments checkout: the picked coin's ticker, from
   *  PublicConfig.billing.direct.nowpayments.coins. Omit for hosted. */
  payCurrency: z.string().optional(),
});
export type CheckoutRequest = z.infer<typeof CheckoutRequest>;

export const CheckoutResponse = z.object({
  /** The processor-hosted invoice/checkout page to full-page redirect to.
   *  https-only: it's built from admin-editable processor config, so the scheme
   *  is pinned here rather than trusted (an http:/javascript: value fails parse). */
  redirectUrl: z
    .string()
    .url()
    .refine((u) => u.startsWith('https://'), { message: 'redirect URL must be https' }),
  /** Our opaque order ref; echoed back as ?order=<ref> on return for polling. */
  orderRef: z.string().min(1),
  /** Direct checkout: the payment details are on the order (OrderStatusResponse
   *  .payment), so go to our own return page instead of `redirectUrl`, which is
   *  then only the fallback to the processor's page for the same invoice. */
  direct: z.boolean().default(false),
});
export type CheckoutResponse = z.infer<typeof CheckoutResponse>;

/** `underpaid`: the payment arrived short beyond the tolerance and is held for
 *  the operator (never expired); the member is told to contact support. */
export const BillingOrderStatus = z.enum([
  'pending',
  'confirming',
  'paid',
  'failed',
  'expired',
  'underpaid',
]);
export type BillingOrderStatus = z.infer<typeof BillingOrderStatus>;

/** One way to pay a direct-checkout order (NOWPayments: the picked coin;
 *  BTCPay: on-chain and/or Lightning). Strings exactly as the processor gave them. */
export const DirectPaymentMethod = z.object({
  /** NOWPayments ticker (`usdttrc20`) or BTCPay payment method id (`BTC-LN`). */
  id: z.string(),
  /** Unit next to the amount, e.g. `USDT`. */
  unit: z.string(),
  /** Network label (NOWPayments, operator text); empty for BTCPay (the id says it). */
  network: z.string(),
  /** Deposit address, or a BOLT11 invoice for Lightning. */
  address: z.string(),
  /** Exact amount, as a decimal string; copy it verbatim. */
  amount: z.string(),
  /** Memo / destination tag: the payment can't be matched without it. */
  memo: z.string().optional(),
  /** What the QR encodes (the address, or a bitcoin: / lightning: link). */
  qr: z.string(),
});
export type DirectPaymentMethod = z.infer<typeof DirectPaymentMethod>;

export const OrderPayment = z.object({
  processor: BillingProcessor,
  methods: z.array(DirectPaymentMethod).min(1),
  /** When the processor stops accepting payment to these details; null = no timer. */
  expiresAt: z.string().datetime().nullable(),
  /** The processor's own page for the same invoice (fallback). https only. */
  hostedUrl: z
    .string()
    .url()
    .refine((u) => u.startsWith('https://'), { message: 'hosted URL must be https' }),
});
export type OrderPayment = z.infer<typeof OrderPayment>;

export const OrderStatusResponse = z.object({
  status: BillingOrderStatus,
  /** The member's membership expiry once `paid` (ISO); null while pending/failed. */
  membershipExpiresAt: z.string().datetime().nullable(),
  /** 'self' extends the buyer's membership; 'gift' mints shareable codes; 'donation' grants nothing. */
  kind: z.enum(['self', 'gift', 'donation']).default('self'),
  /** Gift orders only: the freshly-minted codes, revealed ONCE on return (empty
   *  once acknowledged / for self orders). Plaintext — show, let the buyer save, ack. */
  giftCodes: z.array(z.string()).default([]),
  /** Direct checkout: what to pay, while the order is pending/confirming; else null. */
  payment: OrderPayment.nullable().default(null),
  /** The payment was submitted and is clearing at the payer's bank, which takes
   *  days (a US bank account on Stripe, a bank-funded PayPal payment). */
  bankPayment: z.boolean().default(false),
});
export type OrderStatusResponse = z.infer<typeof OrderStatusResponse>;

// --- admin surface (the AdminBilling CMS page) ------------------------------

export const BillingDuration = z.object({
  months: z.number().int(),
  amountCents: z.number().int(),
});
export type BillingDuration = z.infer<typeof BillingDuration>;

/** Optional-donation config (add-on + standalone → free-user bandwidth pool). */
export const DonationConfigView = z.object({
  enabled: z.boolean(),
  suggestedAmountsCents: z.array(z.number().int()),
  minAmountCents: z.number().int(),
  bonusGbPerUsd: z.number(),
  monthlyBonusCapGb: z.number(),
  /** Days one donation keeps funding the shared pool. Defaulted so an SPA newer
   *  than the backend still parses (the backend gained this field later). */
  bonusWindowDays: z.number().int().default(30),
});
export type DonationConfigView = z.infer<typeof DonationConfigView>;

const DONATION_VIEW_DEFAULT: DonationConfigView = {
  enabled: false,
  suggestedAmountsCents: [],
  minAmountCents: 0,
  bonusGbPerUsd: 0,
  monthlyBonusCapGb: 0,
  bonusWindowDays: 30,
};

/**
 * Per-invoice BTCPay checkout overrides. Operational and payer-invisible, so
 * these are admin-only and deliberately absent from PublicConfig.
 */
export const BtcpayCheckoutView = z.object({
  /** Minutes the payer has to pay. BTCPay's own default is 15, which is too short. */
  expirationMinutes: z.number().int(),
  /** Minutes past expiry BTCPay keeps watching for a late payment. */
  monitoringMinutes: z.number().int(),
  /** Preselected method on checkout (e.g. `BTC-LN`). Empty = let BTCPay choose. */
  defaultPaymentMethod: z.string(),
});
export type BtcpayCheckoutView = z.infer<typeof BtcpayCheckoutView>;

/** One coin on the direct NOWPayments allowlist (see DirectCoin server-side). */
export const DirectCoinView = z.object({
  ticker: z.string(),
  label: z.string(),
  network: z.string(),
  /** The operator accepts coins that need a memo / destination tag. */
  allowMemo: z.boolean(),
});
export type DirectCoinView = z.infer<typeof DirectCoinView>;

/** `GET /api/v1/billing/coins`: the direct NOWPayments coin picker, in display order. */
export const DirectCoinsResponse = z.object({
  coins: z.array(
    z.object({
      ticker: z.string(),
      /** Unit shown next to the amount, e.g. `USDT`. */
      label: z.string(),
      /** Network shown everywhere the coin appears, e.g. `Tron (TRC-20)`. */
      network: z.string(),
      /** NOWPayments uses a memo / tag for this coin (a hint for the picker). */
      memo: z.boolean().default(false),
      /** A quick-pick button (the operator's pinned coins); the rest are in the drop-down. */
      pinned: z.boolean().default(true),
    }),
  ),
});
export type DirectCoinsResponse = z.infer<typeof DirectCoinsResponse>;

export const CoinSource = z.enum(['account', 'list']);
export type CoinSource = z.infer<typeof CoinSource>;

export const CheckoutStyle = z.enum(['hosted', 'direct']);
export type CheckoutStyle = z.infer<typeof CheckoutStyle>;

export const DirectCheckoutView = z.object({
  nowpayments: z.object({
    style: CheckoutStyle,
    /** `account`: every coin switched on in the NOWPayments dashboard; `list`: `coins` only. */
    source: CoinSource.default('list'),
    coins: z.array(DirectCoinView),
    /** Source `account`: tickers never offered. */
    exclude: z.array(z.string()).default([]),
    /** Source `account`: tickers shown first, in order. */
    pinned: z.array(z.string()).default([]),
  }),
  btcpay: z.object({ style: CheckoutStyle, methods: z.array(z.string()) }),
});
export type DirectCheckoutView = z.infer<typeof DirectCheckoutView>;

const DIRECT_CHECKOUT_VIEW_DEFAULT: DirectCheckoutView = {
  nowpayments: { style: 'hosted', source: 'account', coins: [], exclude: [], pinned: [] },
  btcpay: { style: 'hosted', methods: [] },
};

/** Admin -> Billing "Check coins" (POST /api/v1/admin/billing/check-coins). */
export const CoinCheckResponse = z.object({
  ok: z.boolean(),
  error: z.string().nullable(),
  /** Price of the cheapest term the crypto rail sells (cents); null if none. */
  cheapestCryptoCents: z.number().int().nullable(),
  /** Source `account`: coins now offered from the account (null = list not read). */
  accountCoinCount: z.number().int().nullable().default(null),
  /** Source `account`: network codes with no member-facing name (shown as the bare code). */
  unnamedNetworks: z.array(z.string()).default([]),
  coins: z.array(
    z.object({
      ticker: z.string(),
      enabledOnAccount: z.boolean().nullable(),
      /** NOWPayments' network code for the ticker, e.g. `trx`. */
      network: z.string().nullable(),
      /** Our chain name for that code (e.g. `Tron`); null = a code we don't name. */
      networkName: z.string().nullable().default(null),
      needsMemo: z.boolean().nullable(),
      /** Indicative minimum in the billing currency (no conversion leg). */
      minFiat: z.number().nullable(),
    }),
  ),
});
export type CoinCheckResponse = z.infer<typeof CoinCheckResponse>;

const BTCPAY_CHECKOUT_VIEW_DEFAULT: BtcpayCheckoutView = {
  expirationMinutes: 90,
  monitoringMinutes: 1440,
  defaultPaymentMethod: '',
};

/** The full (admin-editable) billing config — superset of PublicConfig.billing. */
export const BillingConfigView = z.object({
  enabled: z.boolean(),
  rails: z.object({
    nowpayments: z.boolean(),
    btcpay: z.boolean().default(false),
    stripe: z.boolean(),
    paypal: z.boolean(),
  }),
  currency: z.string(),
  tierSlug: z.string(),
  durations: z.array(BillingDuration),
  /** Minimum term (months) purchasable with the crypto rail (per-coin minimums). */
  cryptoMinMonths: z.number().int(),
  /** Minimum term (months) purchasable with the BTCPay rail (default 1). */
  btcpayMinMonths: z.number().int().default(1),
  /** Defaulted so a transient SPA-newer-than-backend deploy skew still parses. */
  btcpayCheckout: BtcpayCheckoutView.default(BTCPAY_CHECKOUT_VIEW_DEFAULT),
  /** Percent short a crypto payment may arrive and still grant (0-10).
   *  Defaulted so a transient SPA-newer-than-backend deploy skew still parses. */
  underpaymentTolerancePct: z.number().default(5),
  /** Defaulted so a transient SPA-newer-than-backend deploy skew still parses. */
  donation: DonationConfigView.default(DONATION_VIEW_DEFAULT),
  /** Direct checkout for the crypto rails. Defaulted for deploy skew. */
  direct: DirectCheckoutView.default(DIRECT_CHECKOUT_VIEW_DEFAULT),
});
export type BillingConfigView = z.infer<typeof BillingConfigView>;

/**
 * Processor credential status: which secrets are set (booleans, never values) +
 * the non-secret URLs. Returned to the admin UI so it can show "set / not set".
 */
export const ProcessorSecretStatus = z.object({
  publicBaseUrl: z.string(),
  nowpayments: z.object({ apiKey: z.boolean(), ipnSecret: z.boolean(), apiUrl: z.string() }),
  btcpay: z
    .object({
      apiKey: z.boolean(),
      webhookSecret: z.boolean(),
      apiUrl: z.string(),
      storeId: z.string(),
    })
    .default({ apiKey: false, webhookSecret: false, apiUrl: '', storeId: '' }),
  stripe: z.object({ apiKey: z.boolean(), webhookSecret: z.boolean() }),
  paypal: z.object({
    clientId: z.boolean(),
    secret: z.boolean(),
    webhookId: z.boolean(),
    apiBase: z.string(),
  }),
});
export type ProcessorSecretStatus = z.infer<typeof ProcessorSecretStatus>;

/**
 * The admin billing-config PATCH body: a partial of the config view, plus the
 * non-secret `publicBaseUrl` and write-only `secrets` (blank fields are left
 * unchanged server-side). Not wire-validated; this is the client-side shape.
 */
export interface BillingConfigPatch extends Partial<BillingConfigView> {
  publicBaseUrl?: string;
  secrets?: {
    nowpayments?: { apiKey?: string; ipnSecret?: string; apiUrl?: string };
    btcpay?: { apiKey?: string; webhookSecret?: string; apiUrl?: string; storeId?: string };
    stripe?: { apiKey?: string; webhookSecret?: string };
    paypal?: { clientId?: string; secret?: string; webhookId?: string; apiBase?: string };
  };
}

export const AdminBillingOrder = z.object({
  id: z.string(),
  processor: OrderProcessor,
  /** Where it was bought: the website, or the Telegram gift shop (no account). */
  channel: z.enum(['web', 'telegram']).default('web'),
  /** Only a prefix of the opaque ref (the full ref is the member's poll token). */
  refPrefix: z.string(),
  /** Null = an anonymous order (a donation, or a Telegram gift-shop order). */
  userId: z.string().nullable(),
  /** The buyer's non-secret support id (FS-XXXX-XXXX), for the "who donated" column. */
  userHandle: z.string().nullable().default(null),
  status: BillingOrderStatus,
  amountCents: z.number().int(),
  /** Fraction of the invoice delivered (in the paid asset) when the payment
   *  arrived short, e.g. 0.953; null when paid in full or not paid. */
  paidRatio: z.number().nullable().default(null),
  /** Held `underpaid` because money arrived after the processor reported the
   *  order failed: check the processor before granting. */
  heldAfterFailure: z.boolean().default(false),
  /** What the order buys: 'self' membership, 'gift' codes (quantity), or 'donation'. */
  kind: z.enum(['self', 'gift', 'donation']).default('self'),
  quantity: z.number().int().default(1),
  /** The donation portion of amountCents (0 for a pure membership order). */
  donationCents: z.number().int().nonnegative().default(0),
  currency: z.string(),
  /** An order paid in another unit (Telegram Stars): its value in the billing
   *  currency when it was paid, in minor units of valueCurrency. */
  valueMinor: z.number().int().nullable().default(null),
  valueCurrency: z.string().nullable().default(null),
  durationDays: z.number().int(),
  processorRef: z.string().nullable(),
  createdAt: z.string().datetime(),
  paidAt: z.string().datetime().nullable(),
});
export type AdminBillingOrder = z.infer<typeof AdminBillingOrder>;

/** GET /api/v1/admin/billing/revenue: paid income over time, split by kind. */
export const AdminBillingRevenue = z.object({
  sinceMs: z.number(),
  untilMs: z.number(),
  bucketMs: z.number(),
  currency: z.string(),
  buckets: z.array(
    z.object({
      start: z.number(),
      membershipCents: z.number().int(),
      giftCents: z.number().int(),
      donationCents: z.number().int(),
    }),
  ),
  totals: z.object({
    membershipCents: z.number().int(),
    giftCents: z.number().int(),
    donationCents: z.number().int(),
    totalCents: z.number().int(),
    orders: z.number().int(),
    previousTotalCents: z.number().int(),
  }),
  /** Paid orders in the range whose stored currency differs from the current
   *  billing currency: excluded from every sum (minor units of different
   *  currencies must never share a total) and surfaced as a count instead.
   *  Optional/defaulted for rolling-deploy compat. */
  otherCurrencyOrders: z.number().int().optional().default(0),
  /** Paid orders in the current range paid in another unit (Telegram Stars)
   *  and counted in the sums at the value they recorded in the billing
   *  currency when paid. */
  convertedOrders: z.number().int().optional().default(0),
  truncated: z.boolean(),
});
export type AdminBillingRevenue = z.infer<typeof AdminBillingRevenue>;

/** GET /api/v1/admin/billing and PATCH /api/v1/admin/billing/config responses. */
export const AdminBillingOverview = z.object({
  config: BillingConfigView,
  secretStatus: ProcessorSecretStatus,
  orders: z.array(AdminBillingOrder),
  /** Webhook claims stuck 'failed' (grant threw; sender's retries exhausted =
   *  a paid-but-ungranted order). Optional/defaulted for rolling-deploy compat. */
  failedWebhooks: z
    .object({
      count: z.number().int(),
      recent: z.array(z.object({ eventId: z.string(), source: z.string(), at: z.string() })),
    })
    .optional()
    .default({ count: 0, recent: [] }),
  /** Orders held `underpaid` (money arrived short, nothing granted yet); capped
   *  at 51 = "50+". Optional/defaulted for rolling-deploy compat. */
  underpaidOrders: z.object({ count: z.number().int() }).optional().default({ count: 0 }),
  nextCursor: z.string().nullable(),
});
export type AdminBillingOverview = z.infer<typeof AdminBillingOverview>;

/** `POST /api/v1/admin/billing/orders/{id}/grant`: a held underpaid order granted anyway. */
/** A gift order's codes go to the buyer's own account reveal, never to the operator. */
export const AdminBillingOrderGrantResponse = z.object({
  granted: z.boolean(),
  kind: z.enum(['self', 'gift', 'donation']),
});
/** `POST /api/v1/admin/billing/orders/{id}/dismiss`: a held underpaid order closed as failed. */
export const AdminBillingOrderDismissResponse = z.object({ ok: z.literal(true) });

export const AdminBillingConfigResponse = z.object({
  config: BillingConfigView,
  secretStatus: ProcessorSecretStatus,
});
export type AdminBillingConfigResponse = z.infer<typeof AdminBillingConfigResponse>;

/** `POST /api/v1/admin/billing/test-connection`: a LIVE credential probe —
 *  proves the stored key actually authenticates (status-only error text,
 *  never secret material). */
export const BillingTestConnectionResponse = z.object({
  ok: z.boolean(),
  error: z.string().nullable(),
});
export type BillingTestConnectionResponse = z.infer<typeof BillingTestConnectionResponse>;
