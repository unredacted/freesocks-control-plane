/**
 * Billing catalog + rail toggles (the self-service membership purchase config).
 * Stored in `appSettings` under the `billing.*` namespace as JSON, exactly like
 * the W2 `ratelimit.*` policies: every consumer resolves a typed config and
 * FALLS BACK to the compiled defaults here when a row is missing or invalid
 * (fail-safe). This lets an operator edit prices / durations / which rails are
 * live WITHOUT a deploy, via the dedicated admin billing endpoint — never the
 * generic settings PATCH (these keys are intentionally NOT in SETTINGS_DEFAULTS,
 * so they don't leak through that allowlist and get structured validation here).
 *
 * Pure helpers (no Convex wrappers) so the resolver, the public config query,
 * the checkout action, and the admin write path share one source of truth.
 */
import type { DatabaseReader } from '../_generated/server';
import { coinUnit, networkLabel } from './cryptoNetworks';

export type BillingProcessor = 'nowpayments' | 'btcpay' | 'stripe' | 'paypal';

export interface BillingDuration {
  months: number;
  amountCents: number;
}

/**
 * Optional donations. A supporter can add a donation on top of a membership
 * checkout or give standalone. Donations in a calendar month accumulate into a
 * shared pool that raises every free user's monthly bandwidth cap by
 * `min(monthlyBonusCapGb, monthDonatedUSD * bonusGbPerUsd)` (see
 * lib/donationBonus.ts). All fields are non-secret and shipped in publicConfig so
 * the picker + the "adds N GB" copy can render.
 */
export interface DonationConfig {
  /** Master switch for the donation UI (also gated by the billing `enabled` flag). */
  enabled: boolean;
  /** Preset amount chips shown in the picker (minor units / cents), ascending. */
  suggestedAmountsCents: number[];
  /** Floor for a standalone donation-only checkout (cents). */
  minAmountCents: number;
  /** GB added to the shared monthly pool per 1 unit of currency donated. */
  bonusGbPerUsd: number;
  /** Ceiling on the shared monthly bonus (GB) regardless of how much is donated. */
  monthlyBonusCapGb: number;
  /**
   * How long ONE donation keeps funding the shared pool, in days from the moment
   * it settles. Replaced the old "until the calendar month rolls" rule, which paid
   * a gift on the 29th only two days of bonus. Applies to donations recorded from
   * here on; already-recorded ones keep the expiry they were stamped with.
   */
  bonusWindowDays: number;
}

export interface BillingConfig {
  /** Master switch. When false the checkout route refuses and the SPA hides the upgrade UI. */
  enabled: boolean;
  /** Per-rail toggles. A rail also needs its processor secrets set (else its webhook 503s). */
  rails: Record<BillingProcessor, boolean>;
  /** Tier slug the membership maps to (resolved to a tierId at checkout). */
  tierSlug: string;
  /** ISO 4217 currency the prices are denominated in (display + processor invoice). */
  currency: string;
  /** Purchasable fixed terms, ascending by months. */
  durations: BillingDuration[];
  /**
   * Minimum term (months) purchasable with the crypto rail (NOWPayments). Each
   * coin has a per-payment minimum that floats with fees — XMR's is high — and
   * the payer picks the coin on the hosted page, so we can't pre-check it. This
   * floor keeps the cheapest offered crypto term above that minimum; shorter
   * terms stay card/PayPal-only. Card/PayPal have no such floor (min 1).
   */
  cryptoMinMonths: number;
  /**
   * Minimum term (months) purchasable with the BTCPay rail. Defaults to 1:
   * Lightning has no meaningful per-payment minimum, and the operator's own
   * BTCPay policy (not a third party's coin list) governs on-chain floors.
   */
  btcpayMinMonths: number;
  /** Per-invoice BTCPay checkout overrides (see BtcpayCheckoutConfig). */
  btcpayCheckout: BtcpayCheckoutConfig;
  /**
   * How short a crypto payment may arrive and still grant, as a percent of the
   * invoice (0 = exact only). Exchanges commonly take a flat withdrawal fee out
   * of the amount the payer sends (observed: exactly 2 TRX on a $14 invoice,
   * 4.7%), so an exact-match rule strands real payers. Measured in the PAID
   * coin, so exchange-rate drift doesn't count against the payer. Applies to
   * NOWPayments (`finished`/`partially_paid`) and BTCPay (also passed as the
   * invoice's `paymentTolerance`). Anything shorter is held as `underpaid` for
   * the operator, never expired. Operational, so NOT in publicConfig.
   */
  underpaymentTolerancePct: number;
  /** Optional-donation config (add-on + standalone → free-user bandwidth pool). */
  donation: DonationConfig;
  /** Direct (on-our-page) checkout for the crypto rails (see DirectCheckoutConfig). */
  direct: DirectCheckoutConfig;
}

/**
 * How a crypto rail takes the payment. `hosted` (the default) redirects to the
 * processor's own page, as every rail always has. `direct` shows the deposit
 * address, amount, network, memo, QR and expiry on FreeSocks' own page, so a
 * payer who can't reach the processor's domain can still pay. The processor
 * API is called server-side; the IPN / webhook and grant path are unchanged.
 */
export type CheckoutStyle = 'hosted' | 'direct';

/**
 * One coin a member may pick for a direct NOWPayments payment. Operator text
 * (`label`, `network`) is shown verbatim, like tier feature lines.
 */
export interface DirectCoin {
  /** NOWPayments ticker, which names the network too, e.g. `usdttrc20`. */
  ticker: string;
  /** Unit shown next to the amount, e.g. `USDT`. */
  label: string;
  /** Network shown everywhere the coin appears, e.g. `Tron (TRC-20)`. */
  network: string;
  /**
   * Whether a payment that needs a memo / destination tag may be shown. A
   * payment whose processor response carries a memo for a coin without this
   * flag is refused before the order is stored: a payer who skips the memo
   * loses the money, so the operator has to opt each memo coin in.
   */
  allowMemo: boolean;
}

/**
 * Where the direct NOWPayments coin list comes from. `account` (default): every
 * coin switched on in the NOWPayments dashboard's coin settings, read from its
 * API and cached (see ACCOUNT_COINS_KEY), minus `exclude`, with `pinned` first.
 * `list`: the hand-written `coins` list only.
 */
export type CoinSource = 'account' | 'list';

export interface DirectCheckoutConfig {
  nowpayments: {
    style: CheckoutStyle;
    source: CoinSource;
    /** The hand-written list (source `list`). */
    coins: DirectCoin[];
    /** Tickers never offered (source `account`). */
    exclude: string[];
    /** Tickers shown first, in this order (source `account`). */
    pinned: string[];
  };
  /** `methods`: BTCPay payment method ids shown on the direct page, e.g. `BTC-CHAIN`. */
  btcpay: { style: CheckoutStyle; methods: string[] };
}

/**
 * BTCPay per-invoice checkout knobs. Operational, payer-invisible, and NOT in
 * publicConfig — the SPA never renders these, so they stay off the public
 * projection. Each maps to a field under the Greenfield request's `checkout`
 * object; see BtcpayConfig in lib/processors/btcpay.ts for what each one does
 * and why BTCPay's own defaults are wrong for censored-region payers.
 */
export interface BtcpayCheckoutConfig {
  /** Minutes the payer has to pay. BTCPay's default is 15 — too short. */
  expirationMinutes: number;
  /** Minutes past expiry BTCPay keeps watching for a late payment. */
  monitoringMinutes: number;
  /** Preselected method on checkout, e.g. `BTC-LN`. Empty = let BTCPay choose. */
  defaultPaymentMethod: string;
}

/** Compiled defaults. PLACEHOLDER prices — set real ones in Admin → Billing pre-launch. */
export const BILLING_DEFAULTS: BillingConfig = {
  enabled: false,
  rails: { nowpayments: false, btcpay: false, stripe: false, paypal: false },
  tierSlug: 'member',
  currency: 'USD',
  durations: [
    { months: 1, amountCents: 500 },
    { months: 3, amountCents: 1400 },
    { months: 6, amountCents: 2700 },
    { months: 12, amountCents: 5000 },
  ],
  cryptoMinMonths: 3,
  btcpayMinMonths: 1,
  btcpayCheckout: {
    // 90 min, not BTCPay's 15: a payer in a censored region often has to go buy
    // crypto mid-checkout, and 15 minutes guarantees the invoice dies first.
    expirationMinutes: 90,
    // BTCPay's own default. Explicit so it's visible and tunable.
    monitoringMinutes: 1440,
    // Empty until the store offers more than Bitcoin (Checkout v2 shows one
    // unified BIP21 QR for on-chain + Lightning, so there's nothing to preselect).
    defaultPaymentMethod: '',
  },
  underpaymentTolerancePct: 5,
  donation: {
    enabled: true,
    suggestedAmountsCents: [300, 500, 1000, 2500],
    minAmountCents: 200,
    bonusGbPerUsd: 1,
    monthlyBonusCapGb: 100,
    bonusWindowDays: 30,
  },
  direct: {
    nowpayments: {
      style: 'hosted',
      source: 'account',
      exclude: [],
      pinned: ['btc', 'xmr', 'usdttrc20', 'ltc'],
      // The hand-written list for source "list". A starting list only (direct is off by default). Run Admin -> Billing ->
      // Check coins against the account before switching direct on.
      coins: [
        { ticker: 'btc', label: 'BTC', network: 'Bitcoin', allowMemo: false },
        { ticker: 'xmr', label: 'XMR', network: 'Monero', allowMemo: false },
        { ticker: 'ltc', label: 'LTC', network: 'Litecoin', allowMemo: false },
        { ticker: 'usdttrc20', label: 'USDT', network: 'Tron (TRC-20)', allowMemo: false },
        {
          ticker: 'usdtbsc',
          label: 'USDT',
          network: 'BNB Smart Chain (BEP-20)',
          allowMemo: false,
        },
      ],
    },
    btcpay: { style: 'hosted', methods: ['BTC-CHAIN', 'BTC-LN'] },
  },
};

/** The `appSettings` keys this config is persisted across (the `billing.` namespace). */
export const BILLING_KEYS = {
  enabled: 'billing.enabled',
  rail_nowpayments: 'billing.nowpayments.enabled',
  rail_btcpay: 'billing.btcpay.enabled',
  rail_stripe: 'billing.stripe.enabled',
  rail_paypal: 'billing.paypal.enabled',
  tierSlug: 'billing.membership.tierSlug',
  currency: 'billing.membership.currency',
  durations: 'billing.membership.durations',
  cryptoMinMonths: 'billing.nowpayments.minMonths',
  btcpayMinMonths: 'billing.btcpay.minMonths',
  btcpay_expirationMinutes: 'billing.btcpay.expirationMinutes',
  btcpay_monitoringMinutes: 'billing.btcpay.monitoringMinutes',
  btcpay_defaultPaymentMethod: 'billing.btcpay.defaultPaymentMethod',
  underpaymentTolerancePct: 'billing.underpaymentTolerancePct',
  donation_enabled: 'billing.donation.enabled',
  donation_suggestedAmounts: 'billing.donation.suggestedAmounts',
  donation_minAmountCents: 'billing.donation.minAmountCents',
  donation_bonusGbPerUsd: 'billing.donation.bonusGbPerUsd',
  donation_monthlyBonusCapGb: 'billing.donation.monthlyBonusCapGb',
  donation_bonusWindowDays: 'billing.donation.bonusWindowDays',
  nowpayments_checkoutStyle: 'billing.nowpayments.checkoutStyle',
  nowpayments_directCoins: 'billing.nowpayments.directCoins',
  nowpayments_coinSource: 'billing.nowpayments.coinSource',
  nowpayments_coinExclude: 'billing.nowpayments.coinExclude',
  nowpayments_coinPinned: 'billing.nowpayments.coinPinned',
  btcpay_checkoutStyle: 'billing.btcpay.checkoutStyle',
  btcpay_directMethods: 'billing.btcpay.directMethods',
} as const;

/**
 * The billing settings that decide what a membership costs and what a
 * payment buys: the tier sold, its currency, the price list, how short a
 * payment may arrive and still grant, and the donation amounts and bonus.
 * Only a signed-in admin may change them (setBillingConfig refuses an API
 * token), so a token can never turn a checkout into a cheap or free code.
 */
export const BILLING_SESSION_ONLY_KEYS: ReadonlySet<string> = new Set([
  BILLING_KEYS.tierSlug,
  BILLING_KEYS.currency,
  BILLING_KEYS.durations,
  BILLING_KEYS.underpaymentTolerancePct,
  BILLING_KEYS.donation_suggestedAmounts,
  BILLING_KEYS.donation_minAmountCents,
  BILLING_KEYS.donation_bonusGbPerUsd,
  BILLING_KEYS.donation_monthlyBonusCapGb,
  BILLING_KEYS.donation_bonusWindowDays,
]);

/** 10 years: a sane upper bound on a single fixed term (the Telegram shop shares it). */
export const MAX_DURATION_MONTHS = 120;
const MAX_MONTHS = MAX_DURATION_MONTHS;
const MAX_AMOUNT_CENTS = 10_000_00; // $10,000 — guards a fat-fingered admin edit.
const MAX_SUGGESTED_AMOUNTS = 8; // cap the preset-chip list length.
const MAX_BONUS_GB_PER_USD = 1000; // sanity ceiling on the donation→bandwidth rate.
const MAX_MONTHLY_CAP_GB = 100_000; // sanity ceiling on the shared monthly bonus.
const MAX_BONUS_WINDOW_DAYS = 365; // a donation can fund the pool for at most a year.
const MAX_CHECKOUT_MINUTES = 60 * 24 * 30; // 30 days — an upper bound on invoice expiry/monitoring.
// NOWPayments' own "Payment covering" tops out at 10%; past that it's a discount.
export const MAX_UNDERPAYMENT_TOLERANCE_PCT = 10;

/** Coerce a single duration entry; returns null if unusable (dropped by the caller). */
function sanitizeDuration(raw: unknown): BillingDuration | null {
  if (!raw || typeof raw !== 'object') return null;
  const o = raw as Record<string, unknown>;
  const months = o.months;
  const amountCents = o.amountCents;
  const okMonths =
    typeof months === 'number' && Number.isInteger(months) && months >= 1 && months <= MAX_MONTHS;
  const okAmount =
    typeof amountCents === 'number' &&
    Number.isInteger(amountCents) &&
    amountCents >= 0 &&
    amountCents <= MAX_AMOUNT_CENTS;
  if (!okMonths || !okAmount) return null;
  return { months: months as number, amountCents: amountCents as number };
}

/**
 * Coerce a durations list: drop malformed entries, dedupe by `months` (last
 * wins), sort ascending. An empty/all-invalid result falls back to the defaults
 * so the catalog is never empty when billing is on.
 */
export function sanitizeDurations(raw: unknown): BillingDuration[] {
  if (!Array.isArray(raw)) return [...BILLING_DEFAULTS.durations];
  const byMonths = new Map<number, BillingDuration>();
  for (const entry of raw) {
    const d = sanitizeDuration(entry);
    if (d) byMonths.set(d.months, d);
  }
  const list = [...byMonths.values()].sort((a, b) => a.months - b.months);
  return list.length > 0 ? list : [...BILLING_DEFAULTS.durations];
}

function asBool(raw: unknown, fallback: boolean): boolean {
  return typeof raw === 'boolean' ? raw : fallback;
}

function asNonEmptyString(raw: unknown, fallback: string): string {
  return typeof raw === 'string' && raw.trim().length > 0 ? raw : fallback;
}

/** Clamp a minimum-term value to an integer in [1, MAX_MONTHS]; else the fallback. */
function asMinMonths(raw: unknown, fallback: number): number {
  return typeof raw === 'number' && Number.isInteger(raw) && raw >= 1 && raw <= MAX_MONTHS
    ? raw
    : fallback;
}

/** A positive integer amount of cents in [1, MAX_AMOUNT_CENTS]; else the fallback. */
function asAmountCents(raw: unknown, fallback: number): number {
  return typeof raw === 'number' && Number.isInteger(raw) && raw >= 1 && raw <= MAX_AMOUNT_CENTS
    ? raw
    : fallback;
}

/** A whole number of minutes in [1, MAX_CHECKOUT_MINUTES]; else the fallback. */
function asMinutes(raw: unknown, fallback: number): number {
  return typeof raw === 'number' && Number.isInteger(raw) && raw >= 1 && raw <= MAX_CHECKOUT_MINUTES
    ? raw
    : fallback;
}

/**
 * A BTCPay payment-method id, e.g. `BTC`, `BTC-LN`, `BTC_LightningLike`,
 * `XMR-CHAIN`. Validated for shape only, NEVER case-folded: real ids are
 * mixed-case (`BTC_LightningLike`) and upper-casing one produces a method
 * BTCPay does not recognize, which silently drops the preselection. The charset
 * is permissive rather than an enum because the set grows with whatever plugins
 * the operator installs, so FCP must not gate it. Empty string is valid and
 * means "let BTCPay choose".
 */
function asPaymentMethodId(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const s = raw.trim();
  if (s === '') return '';
  return /^[A-Za-z0-9_-]{1,32}$/.test(s) ? s : fallback;
}

function asCheckoutStyle(raw: unknown, fallback: CheckoutStyle): CheckoutStyle {
  return raw === 'hosted' || raw === 'direct' ? raw : fallback;
}

export const MAX_DIRECT_COINS = 24;
const MAX_DIRECT_METHODS = 8;
/** Operator text shown to members: printable, no control characters, trimmed. */
function asLabel(raw: unknown, max: number): string | null {
  if (typeof raw !== 'string') return null;
  const s = raw.trim();
  // eslint-disable-next-line no-control-regex
  if (s.length < 1 || s.length > max || /[\u0000-\u001f\u007f]/.test(s)) return null;
  return s;
}

/**
 * Coerce the direct-coin allowlist: drop malformed entries, dedupe by ticker
 * (first wins, so the operator's order is kept), cap the count. Unlike the
 * durations an EMPTY list is a real state (direct then falls back to hosted),
 * so only a missing / non-array value takes the defaults.
 */
export function sanitizeDirectCoins(raw: unknown): DirectCoin[] {
  if (!Array.isArray(raw)) return BILLING_DEFAULTS.direct.nowpayments.coins.map((c) => ({ ...c }));
  const out: DirectCoin[] = [];
  const seen = new Set<string>();
  for (const entry of raw) {
    if (!entry || typeof entry !== 'object') continue;
    const o = entry as Record<string, unknown>;
    const ticker = typeof o.ticker === 'string' ? o.ticker.trim().toLowerCase() : '';
    if (!/^[a-z0-9]{2,20}$/.test(ticker) || seen.has(ticker)) continue;
    const label = asLabel(o.label, 16);
    const network = asLabel(o.network, 40);
    if (!label || !network) continue;
    seen.add(ticker);
    out.push({ ticker, label, network, allowMemo: o.allowMemo === true });
    if (out.length >= MAX_DIRECT_COINS) break;
  }
  return out;
}

const MAX_TICKER_LIST = 64;
/** A ticker list (exclude / pinned): lowercased, shape-checked, deduped, capped. */
export function sanitizeTickerList(raw: unknown, fallback: string[]): string[] {
  if (!Array.isArray(raw)) return [...fallback];
  const out: string[] = [];
  for (const v of raw) {
    const t = typeof v === 'string' ? v.trim().toLowerCase() : '';
    if (/^[a-z0-9]{2,20}$/.test(t) && !out.includes(t)) out.push(t);
    if (out.length >= MAX_TICKER_LIST) break;
  }
  return out;
}

function asCoinSource(raw: unknown, fallback: CoinSource): CoinSource {
  return raw === 'account' || raw === 'list' ? raw : fallback;
}

/** BTCPay method ids for the direct page: shape-checked, deduped, capped. */
export function sanitizeDirectMethods(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [...BILLING_DEFAULTS.direct.btcpay.methods];
  const out: string[] = [];
  for (const v of raw) {
    const id = asPaymentMethodId(v, '');
    if (id && !out.includes(id)) out.push(id);
    if (out.length >= MAX_DIRECT_METHODS) break;
  }
  return out;
}

/**
 * Whether a checkout on this rail should be direct. NOWPayments needs a coin
 * list (and, at checkout, a picked coin); BTCPay needs a method list. Otherwise
 * the rail stays hosted, so a half-configured direct setting never strands a payer.
 */
export function directEnabled(cfg: BillingConfig, processor: BillingProcessor): boolean {
  if (processor === 'nowpayments') {
    const np = cfg.direct.nowpayments;
    // Source "account" depends on the cached account list, so the real answer
    // is resolveDirectCoins(...).length > 0; this is the config half of it.
    return np.style === 'direct' && (np.source === 'account' || np.coins.length > 0);
  }
  if (processor === 'btcpay') {
    return cfg.direct.btcpay.style === 'direct' && cfg.direct.btcpay.methods.length > 0;
  }
  return false;
}

/** appState row caching the NOWPayments account's enabled coins (source "account"). */
export const ACCOUNT_COINS_KEY = 'billing:nowpayments:accountCoins';

/** One cached account coin: what `/v1/merchant/coins` + `/v1/full-currencies` said. */
export interface AccountCoin {
  ticker: string;
  /** NOWPayments network code, e.g. `trx`. */
  network: string;
  /** NOWPayments uses a memo / destination tag for this coin. */
  memo: boolean;
}

export interface AccountCoinsCache {
  fetchedAt: number;
  coins: AccountCoin[];
}

/** A coin as the member picker shows it (the checkout re-resolves it server-side). */
export interface ResolvedCoin extends DirectCoin {
  /** NOWPayments marks the coin as using a memo (a hint; the payment itself decides). */
  memo: boolean;
  /** Shown as a quick-pick button (pinned, or every coin of a hand-written list). */
  pinned: boolean;
}

export async function readAccountCoins(db: DatabaseReader): Promise<AccountCoinsCache | null> {
  const row = await db
    .query('appState')
    .withIndex('by_key', (q) => q.eq('key', ACCOUNT_COINS_KEY))
    .unique();
  if (!row) return null;
  try {
    const v = JSON.parse(row.value) as AccountCoinsCache;
    return Array.isArray(v?.coins) ? v : null;
  } catch {
    return null;
  }
}

/**
 * The coins a member may pick for a direct NOWPayments payment, in display
 * order. Empty = direct is effectively off (the rail stays hosted). Source
 * "account": the cached account list minus `exclude`, `pinned` first, the rest
 * by unit then network, labels from lib/cryptoNetworks (memo coins included:
 * switching a coin on in the NOWPayments dashboard is the operator's opt-in).
 */
export function directCoinsFrom(
  cfg: BillingConfig,
  cache: AccountCoinsCache | null,
): ResolvedCoin[] {
  const np = cfg.direct.nowpayments;
  if (np.style !== 'direct') return [];
  if (np.source === 'list') {
    return np.coins.map((c) => ({ ...c, memo: c.allowMemo, pinned: true }));
  }
  const exclude = new Set(np.exclude);
  const coins: ResolvedCoin[] = (cache?.coins ?? [])
    .filter((c) => !exclude.has(c.ticker))
    .map((c) => {
      const label = coinUnit(c.ticker, c.network);
      return {
        ticker: c.ticker,
        label,
        network: networkLabel(c.network, label),
        allowMemo: true,
        memo: c.memo,
        pinned: np.pinned.includes(c.ticker),
      };
    });
  const rank = (t: string) => {
    const i = np.pinned.indexOf(t);
    return i === -1 ? np.pinned.length : i;
  };
  return coins.sort(
    (a, b) =>
      rank(a.ticker) - rank(b.ticker) ||
      a.label.localeCompare(b.label) ||
      a.network.localeCompare(b.network),
  );
}

export async function resolveDirectCoins(
  db: DatabaseReader,
  cfg: BillingConfig,
): Promise<ResolvedCoin[]> {
  const np = cfg.direct.nowpayments;
  if (np.style !== 'direct') return [];
  return directCoinsFrom(cfg, np.source === 'account' ? await readAccountCoins(db) : null);
}

/** A whole number of days in [1, MAX_BONUS_WINDOW_DAYS]; else the fallback. */
function asWindowDays(raw: unknown, fallback: number): number {
  return typeof raw === 'number' &&
    Number.isInteger(raw) &&
    raw >= 1 &&
    raw <= MAX_BONUS_WINDOW_DAYS
    ? raw
    : fallback;
}

/** A finite non-negative number clamped to [0, max]; else the fallback. */
function asNonNegNumber(raw: unknown, fallback: number, max: number): number {
  return typeof raw === 'number' && Number.isFinite(raw) && raw >= 0 && raw <= max ? raw : fallback;
}

/**
 * Coerce the suggested-donation-amounts list: keep positive integer cents, dedupe,
 * sort ascending, cap the count. Empty/all-invalid falls back to the defaults.
 */
export function sanitizeAmountsList(raw: unknown): number[] {
  if (!Array.isArray(raw)) return [...BILLING_DEFAULTS.donation.suggestedAmountsCents];
  const set = new Set<number>();
  for (const v of raw) {
    if (typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= MAX_AMOUNT_CENTS) set.add(v);
  }
  const list = [...set].sort((a, b) => a - b).slice(0, MAX_SUGGESTED_AMOUNTS);
  return list.length > 0 ? list : [...BILLING_DEFAULTS.donation.suggestedAmountsCents];
}

async function readSetting(db: DatabaseReader, key: string): Promise<unknown> {
  const row = await db
    .query('appSettings')
    .withIndex('by_key', (q) => q.eq('key', key))
    .unique();
  if (!row) return undefined;
  try {
    return JSON.parse(row.value);
  } catch {
    return undefined;
  }
}

/** Resolve the full billing config from stored `billing.*` rows, fail-safe to defaults. */
export async function resolveBillingConfig(db: DatabaseReader): Promise<BillingConfig> {
  const [
    enabled,
    np,
    bp,
    st,
    pp,
    tierSlug,
    currency,
    durations,
    cryptoMin,
    btcpayMin,
    bpExpiry,
    bpMonitor,
    bpDefaultMethod,
    underpayTol,
    dEnabled,
    dAmounts,
    dMin,
    dRate,
    dCap,
    dWindow,
    npStyle,
    npCoins,
    npSource,
    npExclude,
    npPinned,
    bpStyle,
    bpMethods,
  ] = await Promise.all([
    readSetting(db, BILLING_KEYS.enabled),
    readSetting(db, BILLING_KEYS.rail_nowpayments),
    readSetting(db, BILLING_KEYS.rail_btcpay),
    readSetting(db, BILLING_KEYS.rail_stripe),
    readSetting(db, BILLING_KEYS.rail_paypal),
    readSetting(db, BILLING_KEYS.tierSlug),
    readSetting(db, BILLING_KEYS.currency),
    readSetting(db, BILLING_KEYS.durations),
    readSetting(db, BILLING_KEYS.cryptoMinMonths),
    readSetting(db, BILLING_KEYS.btcpayMinMonths),
    readSetting(db, BILLING_KEYS.btcpay_expirationMinutes),
    readSetting(db, BILLING_KEYS.btcpay_monitoringMinutes),
    readSetting(db, BILLING_KEYS.btcpay_defaultPaymentMethod),
    readSetting(db, BILLING_KEYS.underpaymentTolerancePct),
    readSetting(db, BILLING_KEYS.donation_enabled),
    readSetting(db, BILLING_KEYS.donation_suggestedAmounts),
    readSetting(db, BILLING_KEYS.donation_minAmountCents),
    readSetting(db, BILLING_KEYS.donation_bonusGbPerUsd),
    readSetting(db, BILLING_KEYS.donation_monthlyBonusCapGb),
    readSetting(db, BILLING_KEYS.donation_bonusWindowDays),
    readSetting(db, BILLING_KEYS.nowpayments_checkoutStyle),
    readSetting(db, BILLING_KEYS.nowpayments_directCoins),
    readSetting(db, BILLING_KEYS.nowpayments_coinSource),
    readSetting(db, BILLING_KEYS.nowpayments_coinExclude),
    readSetting(db, BILLING_KEYS.nowpayments_coinPinned),
    readSetting(db, BILLING_KEYS.btcpay_checkoutStyle),
    readSetting(db, BILLING_KEYS.btcpay_directMethods),
  ]);
  const d = BILLING_DEFAULTS.donation;
  const bpc = BILLING_DEFAULTS.btcpayCheckout;
  return {
    enabled: asBool(enabled, BILLING_DEFAULTS.enabled),
    rails: {
      nowpayments: asBool(np, BILLING_DEFAULTS.rails.nowpayments),
      btcpay: asBool(bp, BILLING_DEFAULTS.rails.btcpay),
      stripe: asBool(st, BILLING_DEFAULTS.rails.stripe),
      paypal: asBool(pp, BILLING_DEFAULTS.rails.paypal),
    },
    tierSlug: asNonEmptyString(tierSlug, BILLING_DEFAULTS.tierSlug),
    currency: asNonEmptyString(currency, BILLING_DEFAULTS.currency).toUpperCase(),
    durations: sanitizeDurations(durations),
    cryptoMinMonths: asMinMonths(cryptoMin, BILLING_DEFAULTS.cryptoMinMonths),
    btcpayMinMonths: asMinMonths(btcpayMin, BILLING_DEFAULTS.btcpayMinMonths),
    btcpayCheckout: {
      expirationMinutes: asMinutes(bpExpiry, bpc.expirationMinutes),
      monitoringMinutes: asMinutes(bpMonitor, bpc.monitoringMinutes),
      defaultPaymentMethod: asPaymentMethodId(bpDefaultMethod, bpc.defaultPaymentMethod),
    },
    underpaymentTolerancePct: asNonNegNumber(
      underpayTol,
      BILLING_DEFAULTS.underpaymentTolerancePct,
      MAX_UNDERPAYMENT_TOLERANCE_PCT,
    ),
    donation: {
      enabled: asBool(dEnabled, d.enabled),
      suggestedAmountsCents: sanitizeAmountsList(dAmounts),
      minAmountCents: asAmountCents(dMin, d.minAmountCents),
      bonusGbPerUsd: asNonNegNumber(dRate, d.bonusGbPerUsd, MAX_BONUS_GB_PER_USD),
      monthlyBonusCapGb: asNonNegNumber(dCap, d.monthlyBonusCapGb, MAX_MONTHLY_CAP_GB),
      bonusWindowDays: asWindowDays(dWindow, d.bonusWindowDays),
    },
    direct: {
      nowpayments: {
        style: asCheckoutStyle(npStyle, BILLING_DEFAULTS.direct.nowpayments.style),
        source: asCoinSource(npSource, BILLING_DEFAULTS.direct.nowpayments.source),
        coins: sanitizeDirectCoins(npCoins),
        exclude: sanitizeTickerList(npExclude, BILLING_DEFAULTS.direct.nowpayments.exclude),
        pinned: sanitizeTickerList(npPinned, BILLING_DEFAULTS.direct.nowpayments.pinned),
      },
      btcpay: {
        style: asCheckoutStyle(bpStyle, BILLING_DEFAULTS.direct.btcpay.style),
        methods: sanitizeDirectMethods(bpMethods),
      },
    },
  };
}

/**
 * Whether a short payment still grants: the fraction delivered (in the paid
 * asset) is at least `1 - tolerancePct/100`. An unmeasured shortfall (null)
 * never grants. The epsilon keeps a ratio that lands exactly on the boundary
 * (5% short at a 5% tolerance) from failing on float rounding.
 */
export function withinUnderpaymentTolerance(
  paidRatio: number | null,
  tolerancePct: number,
): boolean {
  if (paidRatio == null || !Number.isFinite(paidRatio)) return false;
  return paidRatio >= 1 - tolerancePct / 100 - 1e-9;
}

/** Look up a duration by months in a resolved config. */
export function findDuration(cfg: BillingConfig, months: number): BillingDuration | undefined {
  return cfg.durations.find((d) => d.months === months);
}

/**
 * Minimum purchasable term (months) for a rail. Crypto (NOWPayments) carries the
 * per-coin-minimum floor; card/PayPal have none. The SPA mirrors this to gate the
 * duration picker; the checkout action enforces it server-side.
 */
export function minMonthsForProcessor(cfg: BillingConfig, processor: BillingProcessor): number {
  if (processor === 'nowpayments') return cfg.cryptoMinMonths;
  if (processor === 'btcpay') return cfg.btcpayMinMonths;
  return 1;
}

/**
 * Validate + normalize an admin billing-config PATCH into the exact
 * `appSettings` rows to write (key → JSON-encoded value). Only fields present in
 * `patch` are written (partial update); each is sanitized so an invalid edit
 * can't persist a value the resolver would just discard. Throws on a structurally
 * bad patch shape.
 */
export function billingConfigWrites(patch: unknown): Array<{ key: string; value: string }> {
  if (!patch || typeof patch !== 'object') {
    throw new Error('billing config patch must be an object');
  }
  const p = patch as Record<string, unknown>;
  const writes: Array<{ key: string; value: string }> = [];
  const put = (key: string, value: unknown) => writes.push({ key, value: JSON.stringify(value) });

  if ('enabled' in p) put(BILLING_KEYS.enabled, asBool(p.enabled, BILLING_DEFAULTS.enabled));
  if (p.rails && typeof p.rails === 'object') {
    const r = p.rails as Record<string, unknown>;
    if ('nowpayments' in r) put(BILLING_KEYS.rail_nowpayments, asBool(r.nowpayments, false));
    if ('btcpay' in r) put(BILLING_KEYS.rail_btcpay, asBool(r.btcpay, false));
    if ('stripe' in r) put(BILLING_KEYS.rail_stripe, asBool(r.stripe, false));
    if ('paypal' in r) put(BILLING_KEYS.rail_paypal, asBool(r.paypal, false));
  }
  if ('tierSlug' in p) {
    put(BILLING_KEYS.tierSlug, asNonEmptyString(p.tierSlug, BILLING_DEFAULTS.tierSlug));
  }
  if ('currency' in p) {
    put(
      BILLING_KEYS.currency,
      asNonEmptyString(p.currency, BILLING_DEFAULTS.currency).toUpperCase(),
    );
  }
  if ('durations' in p) put(BILLING_KEYS.durations, sanitizeDurations(p.durations));
  if ('cryptoMinMonths' in p) {
    put(
      BILLING_KEYS.cryptoMinMonths,
      asMinMonths(p.cryptoMinMonths, BILLING_DEFAULTS.cryptoMinMonths),
    );
  }
  if ('btcpayMinMonths' in p) {
    put(
      BILLING_KEYS.btcpayMinMonths,
      asMinMonths(p.btcpayMinMonths, BILLING_DEFAULTS.btcpayMinMonths),
    );
  }
  if (p.btcpayCheckout && typeof p.btcpayCheckout === 'object') {
    const bc = p.btcpayCheckout as Record<string, unknown>;
    const def = BILLING_DEFAULTS.btcpayCheckout;
    if ('expirationMinutes' in bc) {
      put(
        BILLING_KEYS.btcpay_expirationMinutes,
        asMinutes(bc.expirationMinutes, def.expirationMinutes),
      );
    }
    if ('monitoringMinutes' in bc) {
      put(
        BILLING_KEYS.btcpay_monitoringMinutes,
        asMinutes(bc.monitoringMinutes, def.monitoringMinutes),
      );
    }
    if ('defaultPaymentMethod' in bc) {
      put(
        BILLING_KEYS.btcpay_defaultPaymentMethod,
        asPaymentMethodId(bc.defaultPaymentMethod, def.defaultPaymentMethod),
      );
    }
  }
  if ('underpaymentTolerancePct' in p) {
    put(
      BILLING_KEYS.underpaymentTolerancePct,
      asNonNegNumber(
        p.underpaymentTolerancePct,
        BILLING_DEFAULTS.underpaymentTolerancePct,
        MAX_UNDERPAYMENT_TOLERANCE_PCT,
      ),
    );
  }
  if (p.donation && typeof p.donation === 'object') {
    const dd = p.donation as Record<string, unknown>;
    const def = BILLING_DEFAULTS.donation;
    if ('enabled' in dd) put(BILLING_KEYS.donation_enabled, asBool(dd.enabled, def.enabled));
    if ('suggestedAmountsCents' in dd) {
      put(BILLING_KEYS.donation_suggestedAmounts, sanitizeAmountsList(dd.suggestedAmountsCents));
    }
    if ('minAmountCents' in dd) {
      put(
        BILLING_KEYS.donation_minAmountCents,
        asAmountCents(dd.minAmountCents, def.minAmountCents),
      );
    }
    if ('bonusGbPerUsd' in dd) {
      put(
        BILLING_KEYS.donation_bonusGbPerUsd,
        asNonNegNumber(dd.bonusGbPerUsd, def.bonusGbPerUsd, MAX_BONUS_GB_PER_USD),
      );
    }
    if ('monthlyBonusCapGb' in dd) {
      put(
        BILLING_KEYS.donation_monthlyBonusCapGb,
        asNonNegNumber(dd.monthlyBonusCapGb, def.monthlyBonusCapGb, MAX_MONTHLY_CAP_GB),
      );
    }
    if ('bonusWindowDays' in dd) {
      put(
        BILLING_KEYS.donation_bonusWindowDays,
        asWindowDays(dd.bonusWindowDays, def.bonusWindowDays),
      );
    }
  }

  if (p.direct && typeof p.direct === 'object') {
    const dc = p.direct as Record<string, unknown>;
    const def = BILLING_DEFAULTS.direct;
    if (dc.nowpayments && typeof dc.nowpayments === 'object') {
      const np = dc.nowpayments as Record<string, unknown>;
      if ('style' in np) {
        put(
          BILLING_KEYS.nowpayments_checkoutStyle,
          asCheckoutStyle(np.style, def.nowpayments.style),
        );
      }
      if ('coins' in np) {
        if (!Array.isArray(np.coins)) throw new Error('direct.nowpayments.coins must be a list');
        put(BILLING_KEYS.nowpayments_directCoins, sanitizeDirectCoins(np.coins));
      }
      if ('source' in np) {
        put(BILLING_KEYS.nowpayments_coinSource, asCoinSource(np.source, def.nowpayments.source));
      }
      for (const [field, key] of [
        ['exclude', BILLING_KEYS.nowpayments_coinExclude],
        ['pinned', BILLING_KEYS.nowpayments_coinPinned],
      ] as const) {
        if (field in np) {
          if (!Array.isArray(np[field]))
            throw new Error(`direct.nowpayments.${field} must be a list`);
          put(key, sanitizeTickerList(np[field], []));
        }
      }
    }
    if (dc.btcpay && typeof dc.btcpay === 'object') {
      const bp = dc.btcpay as Record<string, unknown>;
      if ('style' in bp) {
        put(BILLING_KEYS.btcpay_checkoutStyle, asCheckoutStyle(bp.style, def.btcpay.style));
      }
      if ('methods' in bp) {
        if (!Array.isArray(bp.methods)) throw new Error('direct.btcpay.methods must be a list');
        put(BILLING_KEYS.btcpay_directMethods, sanitizeDirectMethods(bp.methods));
      }
    }
  }

  return writes;
}

// --- processor secrets (DB-stored, env-fallback) ----------------------------
//
// Secrets live in the same `appSettings` table as the proxy-backend secrets
// (backendServers.config), NOT in SETTINGS_DEFAULTS — so they're never returned
// by appSettings.resolved or publicConfig. They are resolved ONLY by the billing
// actions (internal) and surfaced to the admin UI as set/not-set booleans, never
// as values. DB takes precedence; an env var is the fallback (so an existing
// env-configured deploy keeps working until secrets are moved into the DB).

export interface ProcessorSecrets {
  publicBaseUrl: string;
  nowpayments: { apiKey: string; ipnSecret: string; apiUrl: string };
  btcpay: { apiKey: string; webhookSecret: string; apiUrl: string; storeId: string };
  stripe: { apiKey: string; webhookSecret: string };
  paypal: { clientId: string; secret: string; webhookId: string; apiBase: string };
}

const hostedBases = {
  nowpayments: ['https://api.nowpayments.io', 'https://api-sandbox.nowpayments.io'],
  paypal: ['https://api-m.paypal.com', 'https://api-m.sandbox.paypal.com'],
} as const;

type ApiRail = keyof typeof hostedBases | 'btcpay';
const baseEnv: Record<ApiRail, string> = {
  nowpayments: 'NOWPAYMENTS_API_URL',
  paypal: 'PAYPAL_API_BASE',
  btcpay: 'BTCPAY_API_URL',
};

// Return exactly the base the HTTP adapter will use. Self-hosted installations
// may have a port or mount path, both of which are part of the key's binding.
function apiBase(rail: ApiRail, raw: string): string {
  if (!raw) return '';
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return '';
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash)
    return '';
  if (rail === 'btcpay') return url.origin + url.pathname.replace(/\/+$/, '');
  return url.pathname === '/' && hostedBases[rail].some((base) => base === url.origin)
    ? url.origin
    : '';
}

function apiEndpoints(rail: ApiRail, saved: unknown) {
  const env = apiBase(
    rail,
    dbOrEnv(undefined, baseEnv[rail], rail === 'btcpay' ? '' : hostedBases[rail][0]),
  );
  const configured = asStr(saved).trim();
  return { base: configured ? apiBase(rail, configured) : env, env };
}

function apiCredential(
  saved: unknown,
  endpoint: ReturnType<typeof apiEndpoints>,
  envName: string,
): string {
  if (!endpoint.base) return '';
  if (saved && typeof saved === 'object') {
    const bound = saved as { base?: unknown; value?: unknown };
    return bound.base === endpoint.base ? asStr(bound.value).trim() : '';
  }
  // Legacy strings have no binding. Use them (and environment fallbacks)
  // only when the independently configured deployment endpoint agrees.
  return endpoint.base === endpoint.env ? dbOrEnv(saved, envName) : '';
}

/** Keys that hold credentials (`secret`) or non-secret processor config. */
export const BILLING_SECRET_KEYS = {
  publicBaseUrl: 'billing.publicBaseUrl',
  np_apiKey: 'billing.secret.nowpayments.apiKey',
  np_ipnSecret: 'billing.secret.nowpayments.ipnSecret',
  np_apiUrl: 'billing.nowpayments.apiUrl',
  bp_apiKey: 'billing.secret.btcpay.apiKey',
  bp_webhookSecret: 'billing.secret.btcpay.webhookSecret',
  bp_apiUrl: 'billing.btcpay.apiUrl',
  bp_storeId: 'billing.btcpay.storeId',
  stripe_apiKey: 'billing.secret.stripe.apiKey',
  stripe_webhookSecret: 'billing.secret.stripe.webhookSecret',
  pp_clientId: 'billing.secret.paypal.clientId',
  pp_secret: 'billing.secret.paypal.secret',
  pp_webhookId: 'billing.secret.paypal.webhookId',
  pp_apiBase: 'billing.paypal.apiBase',
} as const;

const asStr = (raw: unknown): string => (typeof raw === 'string' ? raw : '');

/** DB value (a non-blank string) else the env fallback else `fallback`. */
function dbOrEnv(dbVal: unknown, envName: string, fallback = ''): string {
  const s = asStr(dbVal).trim();
  if (s.length > 0) return s;
  const e = process.env[envName];
  return e && e.trim().length > 0 ? e : fallback;
}

/** Resolve all processor credentials (DB rows, env fallback). Internal use only. */
export async function resolveProcessorSecrets(db: DatabaseReader): Promise<ProcessorSecrets> {
  const [
    pub,
    npKey,
    npIpn,
    npUrl,
    bpKey,
    bpWh,
    bpUrl,
    bpStore,
    stKey,
    stWh,
    ppCid,
    ppSec,
    ppWh,
    ppBase,
  ] = await Promise.all([
    readSetting(db, BILLING_SECRET_KEYS.publicBaseUrl),
    readSetting(db, BILLING_SECRET_KEYS.np_apiKey),
    readSetting(db, BILLING_SECRET_KEYS.np_ipnSecret),
    readSetting(db, BILLING_SECRET_KEYS.np_apiUrl),
    readSetting(db, BILLING_SECRET_KEYS.bp_apiKey),
    readSetting(db, BILLING_SECRET_KEYS.bp_webhookSecret),
    readSetting(db, BILLING_SECRET_KEYS.bp_apiUrl),
    readSetting(db, BILLING_SECRET_KEYS.bp_storeId),
    readSetting(db, BILLING_SECRET_KEYS.stripe_apiKey),
    readSetting(db, BILLING_SECRET_KEYS.stripe_webhookSecret),
    readSetting(db, BILLING_SECRET_KEYS.pp_clientId),
    readSetting(db, BILLING_SECRET_KEYS.pp_secret),
    readSetting(db, BILLING_SECRET_KEYS.pp_webhookId),
    readSetting(db, BILLING_SECRET_KEYS.pp_apiBase),
  ]);
  const np = apiEndpoints('nowpayments', npUrl);
  const bp = apiEndpoints('btcpay', bpUrl);
  const pp = apiEndpoints('paypal', ppBase);
  const btcpayKey = apiCredential(bpKey, bp, 'BTCPAY_API_KEY');
  // A blocked key must not turn a configured settlement cross-check into a
  // webhook-only grant. Leave genuinely webhook-only deployments as configured.
  const btcpayKeyBlocked = !btcpayKey && Boolean(bpKey || process.env.BTCPAY_API_KEY?.trim());
  return {
    publicBaseUrl: dbOrEnv(pub, 'PUBLIC_BASE_URL'),
    nowpayments: {
      apiKey: apiCredential(npKey, np, 'NOWPAYMENTS_API_KEY'),
      ipnSecret: dbOrEnv(npIpn, 'NOWPAYMENTS_IPN_SECRET'),
      apiUrl: np.base,
    },
    // BTCPay is self-hosted: the API URL is the operator's own server, so there
    // is deliberately NO default (unset = rail not configured).
    btcpay: {
      apiKey: btcpayKey,
      webhookSecret: btcpayKeyBlocked ? '' : dbOrEnv(bpWh, 'BTCPAY_WEBHOOK_SECRET'),
      apiUrl: bp.base,
      storeId: dbOrEnv(bpStore, 'BTCPAY_STORE_ID'),
    },
    stripe: {
      apiKey: dbOrEnv(stKey, 'STRIPE_API_KEY'),
      webhookSecret: dbOrEnv(stWh, 'STRIPE_WEBHOOK_SECRET'),
    },
    paypal: {
      clientId: apiCredential(ppCid, pp, 'PAYPAL_CLIENT_ID'),
      secret: apiCredential(ppSec, pp, 'PAYPAL_SECRET'),
      webhookId: apiCredential(ppWh, pp, 'PAYPAL_WEBHOOK_ID'),
      apiBase: pp.base,
    },
  };
}

/** Admin-safe view: which credentials are set (booleans), plus the non-secret URLs. */
export interface ProcessorSecretStatus {
  publicBaseUrl: string;
  nowpayments: { apiKey: boolean; ipnSecret: boolean; apiUrl: string };
  btcpay: { apiKey: boolean; webhookSecret: boolean; apiUrl: string; storeId: string };
  stripe: { apiKey: boolean; webhookSecret: boolean };
  paypal: { clientId: boolean; secret: boolean; webhookId: boolean; apiBase: string };
}
export function processorSecretStatus(s: ProcessorSecrets): ProcessorSecretStatus {
  const set = (v: string) => v.trim().length > 0;
  return {
    publicBaseUrl: s.publicBaseUrl,
    nowpayments: {
      apiKey: set(s.nowpayments.apiKey),
      ipnSecret: set(s.nowpayments.ipnSecret),
      apiUrl: s.nowpayments.apiUrl,
    },
    btcpay: {
      apiKey: set(s.btcpay.apiKey),
      webhookSecret: set(s.btcpay.webhookSecret),
      apiUrl: s.btcpay.apiUrl,
      storeId: s.btcpay.storeId,
    },
    stripe: { apiKey: set(s.stripe.apiKey), webhookSecret: set(s.stripe.webhookSecret) },
    paypal: {
      clientId: set(s.paypal.clientId),
      secret: set(s.paypal.secret),
      webhookId: set(s.paypal.webhookId),
      apiBase: s.paypal.apiBase,
    },
  };
}

/**
 * Admin secret-patch → `appSettings` writes. WRITE-ONLY: a blank field is left
 * unchanged (the UI never round-trips secret values, so a submit with empty
 * boxes must not wipe set credentials). Accepts `{ publicBaseUrl?, secrets?: {
 * nowpayments?, stripe?, paypal? } }`.
 */
export async function billingSecretWrites(
  db: DatabaseReader,
  patch: unknown,
): Promise<Array<{ key: string; value: string }>> {
  if (!patch || typeof patch !== 'object') return [];
  const p = patch as Record<string, unknown>;
  const writes: Array<{ key: string; value: string }> = [];
  const putStr = (key: string, raw: unknown) => {
    const s = asStr(raw).trim();
    if (s.length > 0) writes.push({ key, value: JSON.stringify(s) });
  };
  // The read and paired writes occur in the same Convex mutation. A concurrent
  // key rotation or destination change therefore retries against the current base.
  const putApi = async (
    rail: ApiRail,
    urlKey: string,
    rawUrl: unknown,
    required: Array<[string, unknown]>,
    optional: Array<[string, unknown]> = [],
  ) => {
    const requested = asStr(rawUrl).trim();
    const supplied = [...required, ...optional].map(([key, raw]) => ({
      key,
      value: asStr(raw).trim(),
    }));
    if (!requested && supplied.every(({ value }) => !value)) return;
    const { base: current, env } = apiEndpoints(rail, await readSetting(db, urlKey));
    if (!requested && current !== env) {
      throw new Error('Supply the intended ' + rail + ' API endpoint with its credentials');
    }
    const base = requested ? apiBase(rail, requested) : current;
    if (!base) throw new Error('Invalid ' + rail + ' API endpoint');
    const changed = base !== current;
    if (changed && required.some(([, raw]) => !asStr(raw).trim())) {
      throw new Error('Enter all ' + rail + ' API credentials when changing its endpoint');
    }
    if (requested) putStr(urlKey, base);
    for (const { key, value } of supplied) {
      // An omitted optional credential at a new destination stays unavailable
      // until supplied, even if a previous database or environment value exists.
      if (value || changed) writes.push({ key, value: JSON.stringify({ base, value }) });
    }
  };
  if ('publicBaseUrl' in p) putStr(BILLING_SECRET_KEYS.publicBaseUrl, p.publicBaseUrl);
  if (p.secrets && typeof p.secrets === 'object') {
    const s = p.secrets as Record<string, unknown>;
    const np = (s.nowpayments ?? {}) as Record<string, unknown>;
    await putApi('nowpayments', BILLING_SECRET_KEYS.np_apiUrl, np.apiUrl, [
      [BILLING_SECRET_KEYS.np_apiKey, np.apiKey],
    ]);
    putStr(BILLING_SECRET_KEYS.np_ipnSecret, np.ipnSecret);
    const bp = (s.btcpay ?? {}) as Record<string, unknown>;
    await putApi('btcpay', BILLING_SECRET_KEYS.bp_apiUrl, bp.apiUrl, [
      [BILLING_SECRET_KEYS.bp_apiKey, bp.apiKey],
    ]);
    putStr(BILLING_SECRET_KEYS.bp_webhookSecret, bp.webhookSecret);
    putStr(BILLING_SECRET_KEYS.bp_storeId, bp.storeId);
    const st = (s.stripe ?? {}) as Record<string, unknown>;
    putStr(BILLING_SECRET_KEYS.stripe_apiKey, st.apiKey);
    putStr(BILLING_SECRET_KEYS.stripe_webhookSecret, st.webhookSecret);
    const pp = (s.paypal ?? {}) as Record<string, unknown>;
    await putApi(
      'paypal',
      BILLING_SECRET_KEYS.pp_apiBase,
      pp.apiBase,
      [
        [BILLING_SECRET_KEYS.pp_clientId, pp.clientId],
        [BILLING_SECRET_KEYS.pp_secret, pp.secret],
      ],
      [[BILLING_SECRET_KEYS.pp_webhookId, pp.webhookId]],
    );
  }
  return writes;
}
