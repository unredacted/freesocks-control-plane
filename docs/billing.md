# Billing — self-service membership purchases

FreeSocks members can buy a fixed-term **FreeSocks membership** (the single paid
tier: unlimited bandwidth + devices) by paying with **Bitcoin** (on-chain or
Lightning, settled to the org's own **BTCPay Server** — no intermediary), crypto
(Bitcoin, Monero, Zcash + many coins, via **NOWPayments**), card (**Stripe**), or
**PayPal**. By default every rail is a full-page **redirect to a processor-hosted
page**: the strict CSP forbids an embedded payment SDK, and a redirect is also
the lower-PCI-scope option. The two crypto rails can instead run **direct**: the
deposit address, amount, network, memo and QR show on FreeSocks' own page, for
payers who can't reach the processor's domain (see "Direct checkout" below).

This is additive to the two pre-existing entitlement paths: the generic
`/api/webhooks/billing` HMAC seam (`convex/webhooks.ts`) and admin-minted
redemption codes (`convex/membershipCodes.ts`). All three converge on the same
core: `lifecycle.applyMembership`.

The optional generic billing callback at `/api/webhooks/billing` accepts
`eventId`, the member's non-secret `supportId`, `tierSlug`, `issuedAtMs` (Unix
milliseconds), and optional `expiresAtMs`. The sender signs the raw body with
`WEBHOOK_SIGNING_SECRET`. The origin accepts events issued within the past 24
hours, with one minute of future clock skew, and applies newer grants only.
An event dated further ahead is refused (400) so the sender retries once the
clocks agree. An older one is acknowledged unapplied and audited once as
`billing.webhook.stale_event` for a manual grant (its eventId is claimed, so a
replay is a silent duplicate). Events with the same issuance time all apply. Keep the original issuance
time when retrying a delivery.
Migrate older senders to the support ID before enabling the callback on an
updated deployment. Keep the member's account number out of billing payloads.

## Architecture

```
SPA UpgradeMembership ──POST /api/v1/billing/checkout──▶ billing.createCheckout
        │                                                      │ (binds order→userId, opaque ref)
        │ window.location = redirectUrl                        ▼
        ▼                                            processor.createCheckout (hosted invoice)
  processor-hosted page ──pay──▶ processor ──webhook──▶ /api/webhooks/<processor>
        │                                                      │
        │ redirect back: /account?order=<ref>                  ▼ billing.ingestEvent
        ▼                                              verify sig → dedupe → applyEvent
  SPA polls GET /api/v1/billing/order/<ref>                    │ (single grant on 'paid')
        └────────────── until paid/failed/expired ◀────── applyMembership(max(now,expiry)+days)
```

- **Adapters** — `convex/lib/processors/{types,nowpayments,btcpay,stripe,paypal}.ts`:
  pure HTTP modules (config injected, no env/Convex access) mirroring the proxy
  backends. Each exposes `createCheckout()` and `verifyAndParse()`; errors never
  capture the API key or full URL.
- **Domain** — `convex/billing.ts`: `createCheckout` (action), `ingestEvent`
  (action), the serializable `applyEvent` (single-grant), `getOrderStatus`
  (userId-scoped). Plain V8 actions — `fetch` + `crypto.subtle`, no `"use node"`.
- **Catalog + toggles** — the `billing.*` keys in `appSettings`, resolved by
  `convex/lib/billingConfig.ts` (compiled defaults, fail-safe, structured
  validation), edited via the admin **Billing** page (`PATCH
/api/v1/admin/billing/config`) — not the generic settings PATCH. Exposed
  publicly (prices only) through `publicConfig.get`.
  The settings that decide what a payment buys (`tierSlug`, `currency`,
  `durations`, `underpaymentTolerancePct`, the donation amounts and bonus;
  `BILLING_SESSION_ONLY_KEYS`) and every Telegram shop setting (Stars prices
  and rate, bot token, bot username) need a signed-in admin session: an API
  token with `admin:settings:write` is refused (403). A token may still switch
  billing, its rails and the checkout options.
- **Credentials** — processor API keys/secrets + the public base URL live in the
  same `appSettings` table under `billing.secret.*` (the same trust model as the
  proxy-backend secrets in `backendServers.config`): **set them in Admin →
  Billing → Processor credentials** with a signed-in admin session (write-only — the API never returns a secret,
  only set/not-set booleans). Each field falls back to its env var
  (`NOWPAYMENTS_API_KEY`, …) when the DB row is unset, so an env-configured deploy
  keeps working; `resolveProcessorSecrets` (internal-only) reads DB-then-env.
- **Plan-card lines** — each tier carries `features` (Admin → Tiers → edit →
  Card features; `src/shared/contracts/tierFeatures.ts`): ordered lines shown
  under its bandwidth/device limits on every plan card (Home, /get-account's
  membership block, the account page, the payment form). A line is a built-in
  preset (`fasterSpeeds`, `alternateLocations`, `mirrors`, `supportsFree`,
  translated as `tiers.feature.*`) or the operator's own text (verbatim in every
  language), with an icon from a fixed list. Unset = the defaults (the free tier:
  mirrors; any other tier: the four presets); `features: null` on a tier PATCH
  goes back to them; at most 8 lines of 80 characters, validated server-side.
- **Orders** — the `billingOrders` table: one row per checkout, bound to the
  member's `userId`. Swept by `retention.expireStalePendingOrders` (pending >48h
  → expired; a bank payment still clearing >30d) and `retention.sweepBillingOrders` (terminal > 365d → deleted).

## The PII invariant

**FreeSocks stores zero payer PII.** The member's identity is bound to the order
**server-side** via an unguessable `opaqueRef` (`randomHex(16)`); only that ref is
sent to the processor (as its `order_id` / `client_reference_id` / `custom_id`).
The processor-hosted page may collect a payer email **on its side** for its own
receipts — FreeSocks never receives or persists it. The deduped
`webhookEvents.payload` is the adapter's **redacted summary** (status + amount +
ids), enforced by an allowlist, and is covered by a test that asserts a
`customer_email` in the raw IPN never lands in storage.

## Order lifecycle

`pending` → (`confirming`) → `paid` | `failed` | `expired` | `underpaid`

- `pending`: checkout created, no terminal webhook yet.
- `confirming`: a payment was submitted and hasn't settled. On the crypto rails it
  is a confirmation wait of minutes; on Stripe and PayPal it is a bank payment, which
  takes days (see "Bank payments (ACH)"). The SPA keeps polling. Non-terminal.
- `paid`: a confirmed-payment webhook flipped it. The grant happens **exactly
  once** — `applyEvent` re-reads `status==='paid'` and no-ops, so duplicate/raced
  webhooks can't double-extend membership. Membership is extended to
  `max(now, currentExpiry) + durationDays` (where `durationDays = round(months ×
30.44)` → 1/3/6/12 mo = 30/91/183/365 d).
- `failed`/`expired`: terminal, no grant. Abandoned `pending` orders, and
  `confirming` ones on the crypto rails, are swept to `expired` after
  `BILLING_PENDING_TTL_HOURS` (default 48); a `confirming` Stripe or PayPal order
  after 30 days. A LATE
  paid webhook (a slow crypto confirmation landing after the sweep) still grants —
  `expired → paid` is deliberately allowed so money is never silently lost (tested).
- `underpaid`: the money arrived but short of the price by more than the
  underpayment tolerance (see below). Nothing is granted, and the sweep never
  expires it: it waits on Admin → Billing for the operator to grant or dismiss.
  It outranks `expired`, so a short payment landing on an already-swept order
  is still held. A refund/reversal (`failed`) closes it, and a late
  out-of-order partial event can't reopen a `failed` order. A top-up payment (a
  later full `paid` event on the same invoice) grants it.

### Bank payments (ACH)

Stripe's hosted page can offer a US bank account (ACH Direct Debit) next to cards,
depending on the Stripe account's payment method settings. The payer finishes the
page at once and the money follows days later: `checkout.session.completed` arrives
with `payment_status: unpaid` (the order goes `confirming`), then
`checkout.session.async_payment_succeeded` grants it or `async_payment_failed`
closes it as `failed`. Other bank debits the
account offers, such as SEPA, behave the same way. A PayPal payment funded from a bank (an eCheck) is the same
shape: its capture stays `PENDING`.

- **Telling them apart** (`convex/lib/bankPayment.ts`): a card is settled by the time
  the payer returns, so a `confirming` order on Stripe or PayPal is one of these.
  Nothing extra is stored, and no bank detail reaches FCP.
- **Expiry.** They get 30 days instead of 48 hours. The slowest path Stripe documents
  is a payer without instant verification: 1-2 business days for micro-deposits to
  arrive, 10 days to confirm them, then up to 4 business days to clear, about 20 days
  with weekends and holidays. PayPal documents up to 7 business days for an eCheck.
  A checkout nobody submits stays `pending` and expires after 48 hours as before.
- **While it clears**, the return page (`/account?order=`, `/donate?order=`) says the
  payment is on its way, that it takes about a week or longer and that there is no
  need to pay again, and polls once a minute. `/account` says the same on every later
  visit (`pendingBankOrderKind` on the account view), without the return link. An
  anonymous donor sees it only on their return link.
- **Gift codes** from a payment that took over a day to arrive on these rails stay
  readable for 14 days after it clears instead of 24 hours: nobody can tell the buyer
  which day that was.
- **Discouraged, not disabled.** Each checkout form asks for a card when the card
  method is picked, and Stripe's page repeats it next to the pay button
  (`custom_text[submit][message]`, English only).

### Underpayments (exchange withdrawal fees)

The common short payment is not price movement: the payer sends from an
exchange that takes its flat withdrawal fee **out of** the amount it sends (the
two reports that prompted this were short by exactly 2 TRX and exactly 0.2 XTZ).
Price movement can't cause it, because the processors judge the coins received
against the coins quoted. So:

- **Tolerance.** `underpaymentTolerancePct` (Admin → Billing, 0 to 10, default
  **5**) is how far short a crypto payment may arrive and still grant. It is
  measured in the **paid coin** (`actually_paid / pay_amount` on NOWPayments,
  `totalPaid / amount` from the invoice's payment methods on BTCPay), so rate
  drift doesn't count against the payer. 5% covers a flat fee on the cheapest
  crypto term ($14, 3 months); the worst a deliberate underpayer gains is 5%.
- **Within the tolerance** the order grants as usual and is audited
  `billing.underpayment_accepted` (with `paidPermille` and `tolerancePct`); the
  order records `paidRatio`. The membership or gift is delivered in full, but a
  donation (standalone or riding along) is credited only for the share that
  arrived (`floor(donationCents x paidRatio)`), written back as the order's
  `donationCents` so a later refund unwinds exactly that.
- **Beyond it**, or when the shortfall can't be measured (amounts missing), the
  order is held as `underpaid` and audited `billing.underpayment_seen`. The
  member's return page tells them the payment arrived short and to contact
  support with their Support ID (the donate page says it will be reviewed).
- **Resolving by hand.** Admin → Billing shows a banner and an `underpaid`
  filter. The orders list shows the newest 50; **Load more** reaches older ones. Each held order offers **Grant** (deliver what it bought, exactly the
  grant a full payment gets) and **Dismiss** (close it as `failed` once you have
  refunded or settled it another way). Dismissal is terminal: it stamps
  `dismissedAt`, and any later payment event for that order is refused and
  audited `billing.grant_refused` (`reason: dismissed`). **Grant** is also offered on a
  `pending` / `confirming` / `expired` order, for a payment the processor shows
  but FCP never saw settle (a webhook that never arrived, or a short payment
  from before the tolerance existed); never on `paid` or `failed`. A gift
  order's codes go to the **buyer's own account**, exactly as for a normal
  purchase: the grant stores them in the order's one-time reveal, and the
  buyer's `/account` opens it on their next visit (see "Gift purchases"). The
  operator never sees them, so the grant response carries order facts only.
  Route: `POST /api/v1/admin/billing/orders/{id}/grant|dismiss`
- **Money after a failure.** A paid event for an order the processor already
  reported `failed` never grants on its own. When a refund-class event
  (Stripe `charge.refunded` / `charge.dispute.created`, NOWPayments
  `refunded`, PayPal `PAYMENT.CAPTURE.REFUNDED` / `REVERSED`, a Telegram Stars
  refund) arrived first, the order records `refundSeenAt` + `refundedRefs`
  and the paid event is refused (`billing.grant_refused`, `reason: refunded`):
  on card rails any refund counts, on crypto and Stars only a refund of the
  same payment. Any other failure (declined, BTCPay invalid, an async card
  payment failed, a refund of another payment on the invoice) is held as
  `underpaid` with `heldAfterFailure` and audited `billing.paid_after_failure`
  (a BTCPay invoice marked settled by hand after going invalid is real money):
  check the processor, then Grant or Dismiss. Later paid events keep it held.
  (`admin:users:write`, and a passkey admin session only, like code minting: a
  gift grant mints transferable codes, so an `fsv1_` token gets 403); audited
  `admin.billing.order_granted` / `admin.billing.underpaid_dismissed`. A held
  order keeps the best `paidRatio` measured so far (a further short payment
  raises it).
- **Prevention.** Checkout shows a note on the crypto rails: an exchange may take
  its withdrawal fee out of the amount it sends, so add the fee.

### Grant cross-checks (defense-in-depth, 2026-07-16)

Beyond the signature layer, a `paid` webhook must match the order it grants —
`applyEvent` refuses and audits (`billing.grant_refused`) when:

- the event's **checkout id** (invoice / session / order id, per rail) differs
  from the `processorRef` FCP itself stored at checkout. This closes the
  shared-store forged-invoice path: an invoice someone else minted on the same
  BTCPay store / Stripe account with a victim's `orderRef` in its metadata can
  never grant, because its id isn't the one FCP created.
- the event's **reported amount** undershoots the order (1-cent tolerance) or
  its currency differs. NOWPayments reports the fiat `price_amount`; Stripe the
  session `amount_total`; PayPal the capture/order money object. BTCPay's settle
  event carries no amount, so the adapter **re-reads the invoice** on settle to
  recover one (needs `btcpay.store.canviewinvoices` — see the BTCPay setup
  section); when that read is unavailable the checkout-id binding is the only
  guard left, and the grant is audited as `billing.settle_detail_unavailable`.

A refusal never advances the order (the REAL invoice's webhook can still grant).

### Failure visibility

- A webhook claim whose grant **threw** stays retryable via the sender's
  redelivery — but senders give up (Stripe ~3 days). `markEventFailed` audits
  (`billing.webhook.grant_failed`) and **Admin → Billing** shows a money-at-risk
  warning (count + recent failed events): a claim stuck `failed` past the retry
  window is a paid-but-ungranted order to grant manually.
- A **refund/reversal-class** event for an already-paid order is audited
  (`billing.refund_seen`; PayPal `PAYMENT.CAPTURE.REFUNDED`/`REVERSED`,
  NOWPayments `refunded`). Membership is NOT auto-revoked — the operator decides
  (see "Refunds").

## Gift purchases

A signed-in member can buy membership for **other people** instead of extending
their own. The checkout takes an `orderKind` (`'self'` — the default — or `'gift'`)
and, for a gift, a `quantity` of **1–50** codes (`MAX_GIFT_QUANTITY`,
`convex/billing.ts`). The charged amount scales by quantity
(`duration.amountCents * quantity`); the payer-PII invariant is unchanged (the
order still stores no payer identity).

Flow (gift):

1. The checkout is the same as a self purchase apart from `kind` and `quantity`;
   the processor redirect/IPN is identical.
2. On the **paid** webhook, the ingest action generates `quantity` CSPRNG codes
   and the grant mints them as single-use
   redemption codes (`redemptionCodes`, **hash-only**, bound to the buyer) — the
   same table admin-minted membership codes use — and stashes the **plaintexts**
   in a **transient `giftReveal` buffer** on the order row.
3. The buyer polls the order, sees each plaintext code **once** (the
   `GiftRevealModal`), and acknowledges saving them, which clears the buffer. If
   the codes were minted after the buyer left the return page (a slow crypto
   confirmation, a top-up, an operator's grant), the account view carries the
   order as `pendingGiftOrderRef` (`billing.pendingGiftReveal`) and `/account`
   opens the same reveal on their next visit. The
   **`billing-gift-reveal-sweep`** cron (hourly) clears any un-acknowledged buffer
   `BILLING_GIFT_REVEAL_TTL_HOURS` (default 24) after **payment** (`paidAt`, not
   order creation), so plaintext gift codes never linger at rest and a late
   payment still gets its full window. A gift paid from a bank account gets 14
   days (see "Bank payments (ACH)").
4. Recipients redeem a code exactly like an admin-minted membership code (Account
   → redeem), extending their own membership by the purchased duration.

Gift codes are bearer credentials (anyone holding one can redeem it), so the
reveal-once + sweep design keeps the plaintext out of long-term storage. The buyer
manages their codes from the `GiftCodes` backend.

**Refunds and chargebacks.** A web gift's codes carry their order
(`redemptionCodes.purchasedByOrderId`, index `by_order`). A refund-class event for the paid
order (the same events that audit `billing.refund_seen`) revokes every code of it that is still
active (on a crypto rail only a refund of the payment that funded the order: a refunded extra
payment on an overpaid invoice leaves the codes alone), clears an unseen reveal, and audits `billing.gift_codes_revoked` with the counts
(`revoked`, `alreadyRedeemed`); a redeemed code's membership is left alone, like the buyer's own
membership on a refund. A partial refund revokes them all too: an operator can mint replacements
on Admin → Membership codes. A bot gift's codes are bound to no order (see "Telegram gift
shop") and are not revoked.

## Telegram gift shop

An optional Telegram bot (`convex/telegramBot.ts`) that sells **gift codes and
nothing else**. Buyers redeem a code in the app like any other gift code. The bot
never asks for, sees or stores an account number, so a Telegram identity never
meets a FreeSocks account. It ships **off**.

**Orders.** A bot order is a `billingOrders` row with `channel: 'telegram'`, `kind:
'gift'` and **no `userId`**. Its codes are minted with **no `purchasedByUserId`**
(and, like every gift, no order id), so nothing links them to a buyer or an order.
The 128-bit opaque ref is the buyer's only handle: the bot reads the order back
through `billing.botOrderStatus` and clears the reveal through
`billing.ackBotGiftReveal`, both of which answer only for telegram-channel orders.
The web checkout route still refuses an anonymous gift, and `grantOrder` still
refuses a userless gift that isn't from the bot.

**Terms first.** After the buyer picks a length and a number of codes, the bot
shows its terms of sale (the `bot.terms` text, plus a link to
`telegram.termsUrl` when set) with the order's price, and sends the Stars
invoice only after **I accept, pay**. The button carries the price per code it
showed; if the price changed since, the bot shows the terms again at the new
price instead of charging it. `/terms` shows them at any time. `/paysupport` (and
`/support`) points to `site.supportEmail`, or the site, and says Telegram's own
support can't help with bot purchases. Telegram requires all three for payments.

**Payment: Telegram Stars only.** Telegram's rules say a bot selling digital
goods takes Stars and nothing else (they name crypto and outside payment pages,
and Telegram can remove a bot that breaks this), so the bot has no other method.
The web checkout's crypto rails stay on the website. Stars orders are
`processor: 'telegram_stars'`, currency `XTR`, whole Stars in `amountCents`.
Prices per code are set per duration in the card (`telegram.stars.prices`); a
duration with no Stars price isn't sold, and the bot only offers catalog
durations while billing is on. The bot sends a Telegram invoice whose payload is
the order ref, with a `start_parameter`, which makes it single-chat: a forwarded
copy carries a link to the bot instead of a Pay button. Telegram's
`pre_checkout_query` is answered yes only for a pending Stars order of exactly
that amount (`billing.starsPreCheckout`). `successful_payment` goes through
`billing.ingestStarsPayment`: the same claim (`telegram_stars:<charge id>`), mint
and `applyEvent` path as a processor webhook, so it grants exactly once. A fresh
payment that doesn't grant (a second payment on a paid order) is refunded at once
with `refundStarPayment` (Telegram's rule for an order that can't be fulfilled);
the payer's id comes from that update and is not stored, so a refund Telegram
refuses for a moment answers 500 and runs again when Telegram redelivers the
payment. Telegram's later
`refunded_payment` for it changes nothing, since it isn't the payment that paid
the order. A `refunded_payment` for the paying payment audits
`billing.refund_seen`; the codes stay valid (nothing links them to the order).
When a Stars order is paid it records its value in the billing currency
(`billingOrders.valueMinor` + `valueCurrency`) at the card's Stars rate,
`telegram.stars.valuePer1000` (minor units per 1,000 Stars). Unsaved, it is 1300
(Telegram's developer reward rate of $0.013 per Star) only when the billing currency
is USD; in any other currency there is no rate until an admin saves one, and Stars
orders get no value meanwhile (never a USD number labelled as another currency). A
later rate edit never moves a recorded value. The revenue chart sums Stars orders at
that value (and says how many it counted that way), and the orders list shows it
beside the Stars amount. Paid Stars orders with no value (from before values existed,
or paid while there was no rate) get one at the current rate on each deploy and
whenever the rate is saved (`billing.backfillStarsOrderValues`, which pages through
every Stars order). Stars are paid out
through Telegram, outside FCP.

**Delivery.** The bot keeps no chat, so it can't message a buyer later: the
codes go out in the same update as the payment. What a payment is owed is read
from the order (`billing.starsPaymentFate`): its codes when that charge paid the
order, else the refund. That job is claimed once per charge
(`telegram_stars:<charge id>:delivery` or `:refund` in `webhookEvents`); any
failure from the claim on leaves it retryable and the webhook answers 500, so
Telegram redelivers the payment and the job runs again. Admin -> Billing has no
Grant for a bot order: its codes can only reach the buyer in that update. The codes
message has a **Saved, delete this message** button that deletes the message
and only then clears the reveal (a delete Telegram refuses for a moment keeps the
codes so the button can be tapped again). The `billing-gift-reveal-sweep` 24 h window
applies; a buyer who missed it gives support the 8-character order ref the bot
showed, which matches the ref prefix in Admin -> Billing -> Orders.

**Setup.**

1. Create the bot with BotFather. `PUBLIC_BASE_URL` must be set.
2. In the card, enter the bot username and paste the bot token, set Stars prices
   if you sell for Stars, and save. The token is write-only, like the processor
   credentials: it is stored as `telegram.secret.botToken`, the card only says
   whether one is saved, and a blank field keeps it.
3. Press **Register webhook**. With no webhook secret saved, it makes one (32
   random bytes, `telegram.secret.webhookSecret`) and saves it first. It then
   points Telegram at `/api/webhooks/telegram` with that secret and sets the
   command menu in every language. Registering again reuses the secret. Register
   first asks Telegram whose token it is (`getMe`) and refuses unless that is the
   username typed on the card; it records the bot's id and that verified name
   (`telegram.webhook.botId` / `.botUsername`). Neither register nor remove drops
   pending updates: they may hold Stars payments not yet granted, so **Remove
   waits** while Telegram still holds any. A token for a **different** bot is
   refused while a webhook is registered (its queued payments would be answered
   with the wrong token): Remove, save the new token, Register. A new token for
   the same bot (a rotation) saves as usual. The card shows whether Telegram
   reaches the webhook.

   `TELEGRAM_BOT_TOKEN` and `TELEGRAM_WEBHOOK_SECRET` in the deployment env still
   work as fallbacks; a saved value wins.

4. Turn on the methods, then **Shop open**. While the bot would answer as open
   (switched on, billing on, something to sell, and the webhook registered for
   the bot whose token is saved; Remove or a new token hides it), and only under
   the name Telegram verified at Register (a changed username hides it until the
   next Register), the site shows it (`publicConfig.telegram`): a footer link, a card in the Home page's support
   section, and a short version in the member's gift codes card
   (`TelegramShopCard.svelte`). The card names the exact @username (the one set
   on the admin card) as the only official bot, so buyers can tell it from a
   copy, and links it twice: `tg://resolve?domain=<bot>` opens the Telegram app
   (it works where t.me is blocked) and `https://t.me/<bot>` is the web fallback.
   It shows no Stars prices; the bot is the one place prices appear.

**Webhook.** `POST /api/webhooks/telegram` checks the
`x-telegram-bot-api-secret-token` header against the webhook secret
(constant time; 503 while none is set, 401 on a mismatch), caps the body at 64 KiB, and
dedupes on `update_id` (`telegramUpdates`, ids only, swept after two days in
pages that keep going until the backlog is gone). There is no per-IP limit:
after the secret check every request is Telegram's, from a few shared
addresses, so the bot limits per chat instead (never payments). Once a
payment's update id is claimed, any failure releases it and answers 500. It
answers 200 to everything else, except a Stars payment whose grant failed, which
gets a 500 so Telegram redelivers it. Group chats are ignored (codes would be
shown to the whole group).

**Text.** The bot's words are the `bot` group of `messages/<locale>.json`, copied
to `convex/lib/telegram/botMessages.generated.ts` by `bun run i18n:keys`. They go
through the human translation packets like every other string; until a language
is reviewed, the bot shows English in it.

## Referral rewards

The referral program (`convex/referrals.ts`) is billing-adjacent, not a rail: it
never touches a processor. Every member has a shareable `FSR-XXXX-XXXX` code; a
new account that signs up with it (`POST /api/v1/account` takes an optional
`referralCode`, surfaced as `referralApplied`) binds to the referrer (one
referrer per referee, stored in the `referrals` table).

Rewards vest ONLY on the referee's **first paid-tier grant** — and the trigger is
deliberately rail-agnostic: a settled order on ANY processor, a gift/redemption
code redemption, or an admin grant all count, because they all flow through the
single `applyMembership` entitlement seam (which schedules
`referrals.maybeConvert`; grants made BY referral rewards — `reason
'referral.*'` — deliberately do NOT cascade, so no multi-level reward chains
appear without real money). On conversion:

- the **referee** gets `referral.refereeBonusDays` added to the just-granted
  membership, immediately;
- the **referrer's** `referral.referrerBonusDays` **vests** after
  `referral.vestingDays` — checked at vest time, the referee must still be a
  live member (kills buy-and-vanish self-referrals) — bounded per calendar
  month by `referral.maxRewardsPerMonth`. The reward tier is the deployment's
  membership tier (`billing.membership.tierSlug`); if it can't be resolved the
  reward voids with an audit, never a crash.

Config lives in the `referral.*` appSettings namespace (Admin → Billing →
"Referral program" card, `/api/v1/admin/referrals/config`; default ON — unlike
the rails it needs no external keys/prices to function). The public knobs
(`enabled` + the bonus-days numbers for honest copy) ride `publicConfig.referrals`;
the member's share link + stats are on the Account page
(`GET /api/v1/account/referrals`, rate-limited `account.referrals`). All
transitions audit (`referral.bound/converted/rewarded/void`, with `voidReason`).
The card counts at most `REFERRAL_STATS_CAP` (1000) links per state (a figure
at the cap reads "N+", `stats.capped`), plus the totals of links the retention
sweep already deleted (`users.referralTotalsArchived`); see
[privacy.md](privacy.md) for the windows (settled 90 days, never-paid 365).

## Donations

A supporter can add a donation on top of a membership checkout, or give standalone
(`kind: 'donation'`, no membership) — both on `/account` and `/get-account`, and a
member can donate again anytime. The donation rides the SAME processor charge as a
membership (one `amountCents = price + donation`), so no adapter changes are needed;
a donation-only order carries no tier (`billingOrders.tierId` is optional) and grants
nothing. The donated amount is stored on the order (`donationCents`), shown in the
admin billing log, and included in the `billing.order.paid` audit payload. A member's
first settled donation stamps `users.firstDonatedAt`, which drives a persistent donor
badge on the account.

**Donations fund a monthly free-user bandwidth bonus.** All donations in a calendar
month accumulate into a shared pool (`appState` key `donation:freeBonus`); every free
user's monthly cap becomes `base + min(monthlyBonusCapGb, monthDonatedUSD ×
bonusGbPerUsd)` for that month, then resets to base next month. On a settled donation
the grant path records it (`lib/donationBonus.recordDonation`) and schedules
`donations.applyFreeBonus`, which re-caps the active free fleet via Remnawave
`POST /api/users/bulk/update` (≤500 uuids/chunk); the hourly `donation-bonus-reconcile`
cron is the backstop and performs the month-roll reset. The apply is idempotent (it
only pushes when the effective bonus differs from what was last pushed). New/refreshed
free keys pick up the current bonus at issuance via `resolveTrafficLimitBytes`.

**Config** (`billing.donation.*`, admin-editable under Admin → Billing → Donations,
shipped in `publicConfig`): `enabled`, `suggestedAmountsCents` (preset chips),
`minAmountCents` (standalone floor), `bonusGbPerUsd` (rate), `monthlyBonusCapGb` (cap).
All are placeholders until an operator sets real values — like the membership prices.

**Impact surfaces.** `recordDonation` also upserts a bounded per-month ledger
(`appState` key `donation:history`, capped at 24 months: cumulative `donatedCents` +
the month's `bonusGb` frozen at write time), so a month roll no longer discards the
prior month. The daily user-counts reconcile additionally tallies `freeActive`
(active users on default-free tiers) into `stats:userCounts`. `publicConfig`
`billing.donation` projects `freeUsersHelped` (that figure rounded down to 10, read from its own
`appState` row `stats:publicImpact`, written only when the rounded value changes, so a sign-up
bumping `stats:userCounts` does not evict the cached `/config`) + a last-12-months `history` of
`{month, bonusGb}` — **GB and user counts only; dollar amounts are never public**
(the current month is synthesized live from the accumulator). `getAccountView`
returns the member's own `donatedCentsTotal`/`donationCount` (summed from their paid
orders). The SPA renders these as dithered charts (`DitherChart.svelte`, a
dependency-free Bayer-ordered-dither canvas — no chart library, CSP-safe): the
account Membership tab's impact backend (`MemberImpact.svelte`, every membership
state, with a personal-contribution block for donors) and a home-page impact
section, both gated on donations being enabled and non-empty history.

## Direct checkout (crypto rails)

Members in censored countries often can't load `nowpayments.io` (or a BTCPay
host), or the processor geo-blocks them. A crypto payment needs no script on the
payer's side, only an address and an amount, so both crypto rails can show those
on our own origin instead. Admin → Billing → **Direct checkout**:

- `billing.nowpayments.checkoutStyle` / `billing.btcpay.checkoutStyle`:
  `hosted` (default) or `direct`. Shipped dormant: both default hosted.
- `billing.nowpayments.coinSource`: where the member's coin list comes from.
  - `account` (default): **every coin switched on in the NOWPayments dashboard's
    coin settings**, so the dashboard is the one place coins are managed. The
    list is read from `/v1/merchant/coins` (enabled tickers) joined with
    `/v1/full-currencies` (each coin's `network` code and `extra_id_exists`),
    cached in `appState` (`billing:nowpayments:accountCoins`) and re-read by the
    hourly `billing-nowpayments-coins` cron, right after an Admin → Billing save,
    and by **Check coins**. A failed read keeps the last good list; with no list
    yet the rail stays hosted. A coin without a readable network is left out.
    Memo coins are included (switching one on in the dashboard is the opt-in) and
    flagged "needs memo" in the picker. `billing.nowpayments.coinPinned` (default
    `btc, xmr, usdttrc20, ltc`) is shown first, in order; the rest sort by unit
    then network. `billing.nowpayments.coinExclude` leaves tickers out.
  - `list`: only `billing.nowpayments.directCoins`, at most 24 entries of
    `{ ticker, label, network, allowMemo }`, with `label` (the unit) and `network`
    shown verbatim and memo coins refused unless `allowMemo`.
- **Network names** (`convex/lib/cryptoNetworks.ts`): for `account`, the network a
  member sees is OUR text for known NOWPayments codes (Tron (TRC-20), Ethereum
  (ERC-20), BNB Smart Chain (BEP-20), Solana, TON, Polygon, ...), never the
  processor's free-text coin name; an unknown code shows as the bare code in
  capitals, and Check coins lists those codes so the operator can exclude them.
  The unit is the ticker minus that network's suffix (`usdttrc20` → `USDT`).
- The member picker reads `GET /api/v1/billing/coins` (public, one cached read,
  `max-age=60`), not the public config: the list can run to hundreds. The first
  pinned coins are buttons; every coin is in a searchable list (coin, ticker or
  network, punctuation ignored: "usdt", "trc20" and "tron" all find USDT on Tron). Submit waits for the
  list, so a quick click never falls back to hosted by accident.
- `billing.btcpay.directMethods`: BTCPay payment method ids shown, in order
  (default `BTC-CHAIN`, `BTC-LN`).
- **Check coins** (`POST /api/v1/admin/billing/check-coins`, read-only at
  NOWPayments): for `account` it re-reads the list and reports how many coins are
  on and which networks have no name; then, for the first 16 coins members see
  (`account`) or the whole list (`list`), whether each is switched on, its network
  and memo use, and an indicative minimum (`/v1/min-amount` with
  `fiat_equivalent`) against the cheapest crypto term. Run it before switching
  direct on.

Card rails stay hosted: Stripe.js and PayPal's scripts can't be proxied (their
terms and PCI forbid it), and a separate `pay.` subdomain would isolate scripts
without fixing reachability. When Card or PayPal is selected the form says to
connect with the member's free FreeSocks key first if the payment page doesn't load.

### Flow

```
form (rail + term + coin) ──POST /billing/checkout {payCurrency}──▶ billing.createCheckout
   NOWPayments: POST /v1/invoice (unchanged) → POST /v1/invoice-payment {iid, pay_currency}
   BTCPay:      POST …/invoices (unchanged)  → GET …/invoices/{id}/payment-methods
   → validate → store billingOrders.directPayment → { orderRef, redirectUrl, direct: true }
SPA: direct → /account?order=<ref> (/donate for anonymous donations), no redirect
return page poll (GET /billing/order/<ref>, unchanged route) also returns `payment`
   pending → the payment panel; confirming → "payment seen" + details on demand;
   paid / underpaid / failed / expired → the existing cards, unchanged
```

- **NOWPayments uses `/v1/invoice-payment`, not `/v1/payment`.** It creates the
  payment on the invoice we already minted, so every IPN still carries
  `invoice_id` = the order's stored `processorRef`. The IPN verifier, dedupe,
  `checkoutRef` / `price_amount` cross-checks, `paidRatio` and the underpayment
  tolerance are the hosted ones, untouched. (A bare `/v1/payment` IPN carries
  `invoice_id: null`, which would have needed a special case in the ref check.)
  The payment is the standard (not fixed-rate) flow: a fixed rate expires in 10
  minutes, too short for someone who has to go buy crypto first.
- **BTCPay** reads the invoice's payment methods with the `canviewinvoices`
  permission the settle path already needs, keeping each allowlisted, activated
  method's `destination`, `due` (falls back to `amount`) and `paymentLink`. A store
  with lazy payment methods leaves them unactivated, so the page falls back to hosted.
- `redirectUrl` is still the hosted page for the same invoice. The panel offers
  it as a fallback link, and an older SPA that ignores `direct` just redirects.
- **Failures.** A coin not on the list → `billing.invalid_coin` before any invoice
  exists. Below the coin's minimum (NOWPayments' "less than minimal") →
  `billing.coin_minimum` ("pick another coin or a longer term"), nothing stored.
  A coin that needs a memo without `allowMemo` → `billing.invalid_coin`, logged.
  Anything else (API error, unexpected coin, a payment whose `order_id` is
  missing or not ours (its IPNs find the order by `order_id`, so without it the
  payment could never grant),
  malformed address/amount/expiry, no usable BTCPay method) → the order is stored
  as a normal hosted order and the member is redirected, logged
  `[billing] <rail> direct checkout (unavailable)`.

### Safety

- Processor output is validated before it is stored (`convex/lib/directPayment.ts`):
  address / memo / BOLT11 printable ASCII without spaces and bounded; amount a
  positive plain decimal string kept **exactly as the API spelled it** (NOWPayments
  JSON is parsed with a source-text reviver, so `0.00012000` is never re-spelled);
  the coin must be the one asked for; the expiry must be in the future (and within
  30 days); a BTCPay link must be `bitcoin:` or `lightning:` AND pay exactly what
  the page shows (`btcpay.ts:linkMatches`: same destination, and a BIP21 `amount`
  equal to the shown amount), else the checkout falls back to hosted.
- The network is named in the picker, next to the amount and in a warning line.
  A memo gets its own boxed warning and copy button.
- The QR is drawn same-origin by the bundled `qrcode` package (CSP stays
  `'self'`). NOWPayments: the address only (wallet URI schemes differ per coin);
  BTCPay: its BIP21 / Lightning link.
- The timer counts to NOWPayments' `expiration_estimate_date` (else `valid_until`)
  or BTCPay's `expirationTime`; at zero the panel says not to send and offers a
  fresh start. The poll runs every 10 s while a direct order is pending, through
  our own API only; nothing calls the processor per poll.
- **Privacy.** The deposit address is unique to the payer, so `directPayment` is
  wiped the moment the order leaves pending/confirming: paid, underpaid,
  failed/dismissed, expired (webhook or the stale sweep). The checkout audit
  records only `direct: true`. No payer data is added.
- `billing.checkout` (10/hr per member) still bounds the processor calls: a
  direct checkout makes two (invoice + payment / payment methods).

**Confirm on the NOWPayments sandbox before going live** (not provable from the
docs alone): `/v1/invoice-payment` is enabled on the account, its IPN carries the
parent `invoice_id` and `order_id`, and which coins return a `payin_extra_id`.
The code fails safe on each (hosted fallback, or a refusal for an unallowed memo).

## NOWPayments setup (crypto rail — ship first)

1. Create a NOWPayments account; generate an **API key** and an **IPN secret**.
2. Set the Convex env (`bunx convex env set`):
   - `NOWPAYMENTS_API_KEY` — invoice creation.
   - `NOWPAYMENTS_IPN_SECRET` — IPN HMAC-SHA512 verification. While unset,
     `/api/webhooks/nowpayments` answers a distinct `503 billing.not_configured`.
   - `NOWPAYMENTS_API_URL` — optional; defaults to `https://api.nowpayments.io`.
     Point at `https://api-sandbox.nowpayments.io` for sandbox testing.
   - `PUBLIC_BASE_URL` — the deployment's public origin (e.g.
     `https://beta.freesocks.org`); the backend builds the absolute IPN +
     success/cancel URLs from it.
3. In Admin → **Billing**: set real prices for the durations, enable the
   **Crypto (NOWPayments)** rail, then flip **Billing enabled** on.
4. **IPN auth:** the callback signature is `HMAC-SHA512` of the **key-sorted**
   JSON body, compared against the `x-nowpayments-sig` header
   (`convex/lib/processors/nowpayments.ts:verifyAndParse`). Status mapping:
   `finished`/`partially_paid`→paid, `confirming`/`confirmed`/`sending`→confirming,
   `waiting`→pending, `failed`/`refunded`→failed, `expired`→expired. A paid
   event whose `actually_paid` is below `pay_amount` (or lacks either) is
   flagged as an underpayment and decided against the tolerance (see
   "Underpayments" above). Set NOWPayments' own **Payment covering** (dashboard,
   0 to 10%) to the same value as `underpaymentTolerancePct` so its dashboard
   agrees with FCP; FCP decides from the amounts either way, so marking a short
   payment `finished` in their dashboard does not by itself grant it.
   **HMAC-mismatch postback fallback:** the verifier's canonicalization is a
   reconstruction of NOWPayments' serializer. It checks up to three encodings
   of at most 64 KiB each. It tries sorted JSON, then PHP escaping, then the PHP
   form that preserves whole-number decimals. If the body omits those decimal
   spellings, the third form uses whole monetary amounts. A well-formed mismatched
   signature and a numeric `payment_id` allow the verifier to fetch the payment from
   `GET /v1/payment/{id}` (API key) and build the event from the
   AUTHORITATIVE response — the IPN body is discarded. A postback logs a
   `[billing] nowpayments IPN HMAC mismatch … verified via API postback`
   warning; if you see it recur, check the IPN secret first. When the wire
   omits which of several amounts had a decimal, some signatures can only be
   resolved by postback. Without an API key, those callbacks are rejected.
5. **Sandbox:** `api-sandbox.nowpayments.io` + the IPN simulator lets you drive a
   payment to `finished` without real funds.
6. **Per-coin minimums (a PRICING constraint).** NOWPayments enforces a minimum
   payment amount per coin that floats with network fees, and **XMR's is among
   the highest.** We send a **USD-priced** invoice and the payer picks the coin on
   the hosted page, so we cannot pre-check the floor — a too-low amount fails
   there with "Crypto amount … is less than minimal". Therefore the **cheapest
   duration must be priced high enough to clear XMR's minimum** (test it; leave
   headroom), or XMR payers can't buy that option. This is the real lower bound on
   membership pricing, not an app limit.

### USD off-ramp (operational, not code)

No hosted processor cleanly does "accept Monero **and** auto-deposit USD to a US
bank." The supported pattern for the nonprofit is **two-step**:

1. Configure NOWPayments to **auto-convert** incoming crypto to **USDC**,
   delivered to a wallet the org controls (non-custodial). In the NOWPayments
   dashboard (Store Settings → Outcome Wallet) make the USDC wallet the **only**
   outcome wallet: a coin that has its own wallet is paid out in that coin, and
   a coin with none goes to the first wallet entered. NOWPayments charges 1%
   without an exchange and 1.5% when one is needed, plus network fees on both
   the deposit and the payout leg.
2. Move USDC to a **business account at a US-regulated exchange** (Coinbase
   Business or Kraken) → sell USDC for USD → **ACH** to the org's US bank
   account (the bank account name must match the exchange account name).
   Neither exchange has a separate nonprofit account type. Conversion cost
   differs: Coinbase Business says USDC to USD conversion is subject to a fee.
   Kraken's Convert feature (Buy Crypto widget, app, or the Convert button in
   Kraken Pro) converts USDC to USD at 1:1 with no spread or fee, up to
   $100,000 per direction per day, so use it instead of the Pro order book,
   which charges 0.20% on stablecoin pairs at the lowest volume tier. Kraken ACH
   withdrawal is free; Coinbase's Business ACH page states no fee. Read the live
   fee screen before relying on a number.

Pre-launch checklist (see also the launch plan):

- Get **written permission** from NOWPayments before relying on it. Its Terms of
  Service (section 15.1) say the services are not rendered to residents or
  citizens of the United States and carve out neither nonprofits nor the
  non-custodial flow, and it can end an account at any time without reasons.
  Until NOWPayments confirms in writing that a US-organized 501(c)(3) may use
  it, treat the rail as not permitted, and give accurate entity and business
  details in every registration or question.
- Open the exchange business account and confirm USDC deposit, the USDC to USD
  sell fee and the USD ACH withdrawal on the live account:
  - **Coinbase Business** is listed for C corporations and LLCs, so ask whether a
    nonprofit corporation qualifies, and get Coinbase's written consent for
    accepting donations for a nonprofit (its Prohibited & Conditional Use
    Policy). It asks for ID for the applicant, the control person and each 25%
    owner, filed formation documents, a business bank statement under 90 days
    old, the EIN and W-9, and a description of the business.
  - **Kraken** offers a business account with an NGO business type. It asks for
    formation documents, proof of operating address under 3 months old, IDs for
    beneficial owners, controllers and every account accessor, two AML
    questionnaires and source of funds. ACH needs a US-registered account and
    is not offered to New York residents; ask whether that applies to a
    business.
  - Neither application lists the IRS determination letter. Keep it ready.
- Re-check XMR support quarterly (MiCA/AMLR pressure on privacy coins is moving).

## BTCPay Server setup (self-hosted Bitcoin rail — on-chain + Lightning)

Unlike the hosted rails, BTCPay runs on the **operator's own server**: payments
settle directly to the org's node/wallet with no intermediary and no third-party
ToS. It is also the only rail whose checkout page loads **zero third-party
subresources** — the payer reaches exactly one host, ours — which is why it is
the primary rail for censored regions. Converting what it receives into USD is a
separate job with no BTCPay-native support; see "USD off-ramp" above (it covers
only the NOWPayments leg) and `docs/btcpay-server-runbook.md` section 8.

**Minimum server version: BTCPay 2.4.2** (with NBXplorer ≥ 2.6.10). Everything
below 2.4.2, release candidates included, has an actively-exploited LND macaroon
disclosure bug with confirmed fund theft. Provisioning, upgrades and the key
inventory live in **`docs/btcpay-server-runbook.md`**. Invoices are created via
the Greenfield API; the payer gets BTCPay's hosted checkout page (on-chain
address + Lightning invoice side by side).

1. On your BTCPay Server: create (or reuse) a **store**, connect the wallet
   and/or Lightning node, and note the **store ID** (Store Settings → General).
2. Create a **restricted API key** (Account → Manage API keys) for that store
   with **both** of these permissions:
   - `btcpay.store.cancreateinvoice` — creating the invoice.
   - `btcpay.store.canviewinvoices` — reading it back. **Not optional.** On every
     `InvoiceSettled` the adapter re-reads the invoice to recover the amount and
     the settle state, and its payment methods to measure what was actually
     paid, because the webhook carries neither
     (`convex/lib/processors/btcpay.ts:invoiceDetail` / `invoicePaidRatio`).
     Without this permission those reads 403 and **the settle grants with the
     amount + underpayment checks disabled**: an invoice settled short (by a
     looser store default, or marked settled by hand) could then grant. The same permission
     backs the Admin → Billing credential probe. When the read fails, the grant
     is audited as `billing.settle_detail_unavailable`; if you see that action,
     this is why.

   Do **not** reuse this key for the off-ramp agent — that one needs payout and
   Lightning permissions the control plane must never hold. See
   `docs/btcpay-server-runbook.md` for the full key inventory.

3. Register a **store webhook** (Store Settings → Webhooks): URL
   `https://<PUBLIC_BASE_URL host>/api/webhooks/btcpay`, a strong random
   secret, and the invoice events (settled/processing/expired/invalid — "send
   all events" also works; non-invoice events are acked and ignored).
4. Set the Convex env (`bunx convex env set`) or paste the values into Admin →
   Billing → Processor credentials:
   - `BTCPAY_API_URL` — your BTCPay origin, e.g. `https://pay.example.org`.
   - `BTCPAY_STORE_ID` — the store id from step 1.
   - `BTCPAY_API_KEY` — the restricted key from step 2.
   - `BTCPAY_WEBHOOK_SECRET` — the webhook secret from step 3. While unset,
     `/api/webhooks/btcpay` answers a distinct `503 billing.not_configured`.
   - `PUBLIC_BASE_URL` — required for any rail (return URL construction).
5. In Admin → **Billing**: enable the **Bitcoin (BTCPay)** rail.
6. **Webhook auth:** the `BTCPay-Sig` header is `sha256=<hex>` = HMAC-SHA256 of
   the raw body with the webhook secret
   (`convex/lib/processors/btcpay.ts:verifyAndParse`). Our opaque order ref
   rides in the invoice's `metadata.orderId` and is echoed on every event.
   Status mapping: `InvoiceSettled`→paid;
   `InvoiceProcessing`/`InvoiceReceivedPayment`/`InvoicePaymentSettled`→confirming;
   `InvoiceCreated`→pending; `InvoiceExpired`→expired; `InvoiceInvalid`→failed.

   Underpayments: on `InvoiceSettled` the adapter measures the paid fraction from
   the invoice's payment methods (`totalPaid / amount`); a short settle is
   decided against the tolerance like NOWPayments (see "Underpayments" above).
   When the payment methods can't be read, `additionalStatus: PaidPartial` is
   the fallback signal and holds the order (no ratio, never grants). An
   `InvoiceExpired` with `partiallyPaid: true` (money arrived, BTCPay never
   accepted it, possibly unconfirmed) is always held as `underpaid`, never
   granted. This is what step 2's `canviewinvoices` permission makes possible.

7. **Minimum term:** `btcpayMinMonths` (Admin → Billing) defaults to **1** —
   Lightning has no meaningful floor. If you run on-chain-only, consider raising
   it (or your store's BTCPay policy) so fees don't dwarf small payments.
8. **Checkout behavior** (Admin → Billing, all three admin-editable without a
   deploy). BTCPay's own defaults are tuned for a payer who already holds
   bitcoin; ours are not, so these override them per invoice:
   - **Invoice expiry** — default **90 min** (BTCPay's own default is 15, which
     expires before someone in a censored region can acquire crypto and send it).
   - **Late-payment monitoring** — default **1440 min**. How long past expiry
     BTCPay keeps watching, so a late payment isn't money the payer already sent
     into a dead invoice.
   - **Default payment method** — blank unless the store offers more than
     Bitcoin. Checkout v2 shows one unified BIP21 QR for on-chain + Lightning,
     but any non-Bitcoin chain reintroduces a payer-facing coin selector, and
     this decides where it lands (e.g. `BTC-LN`).

   - **Payment tolerance** — not a separate BTCPay knob: every invoice is created
     with `checkout.paymentTolerance` = the billing `underpaymentTolerancePct`,
     so BTCPay settles (after its confirmations) exactly the payments FCP would
     grant. FCP still re-measures the shortfall on settle and checks it against
     the CURRENT tolerance, so a looser store default or a since-lowered
     setting can't grant more than FCP allows.

9. **Verify before going live:** Admin → Billing → **Test connection** on the
   BTCPay rail (`POST /api/v1/admin/billing/test-connection`) checks **both**
   permissions from step 2, and creates nothing:
   - `GET /stores/{storeId}/invoices?take=1` — the API URL, key, store id and
     `canviewinvoices` in one call. A key scoped per an older runbook fails here
     instead of passing and then 403-ing at settle time.
   - `POST /stores/{storeId}/invoices` with a deliberately **unbindable** body —
     `cancreateinvoice`, without minting an invoice. BTCPay authorizes before it
     binds the body, so a key without the permission answers 403 while a key with
     it answers 400 and nothing is created.

   Run it after any credential change. Two deliberate non-goals: it does not read
   `GET /stores/{storeId}` (that needs `canviewstoresettings`, a third permission
   the control plane never uses) and it does not read the key's own permission
   list (`GET /api/v1/api-keys/current` needs the **server-level**
   `btcpay.server.canmanageusers`). Either would mean over-granting the key that
   lives on the public host. The two permissions in step 2 are all this rail
   needs — and all it should have.

   On an unexpected status from the create probe the check **passes**: only a 403
   proves the permission is absent, and a missing `cancreateinvoice` fails loudly
   and harmlessly at checkout (the member sees an error, nothing is granted),
   whereas a false failure would block a correctly-configured operator.

10. **Redelivery:** BTCPay retries failed webhook deliveries and offers manual
    redelivery per event in the store's webhook UI — combined with the
    per-(invoice, event-type) dedupe id, replays are safe.

## Stripe setup (Phase 2)

Hosted **Checkout Session** via redirect (never Stripe.js/Elements — CSP). Env:
`STRIPE_API_KEY`, `STRIPE_WEBHOOK_SECRET`. Webhook verifies the `Stripe-Signature`
header (timestamp + `v1` HMAC-SHA256 over `${t}.${body}`). One-time payments only
(no auto-renew subscriptions in v1). No Stripe SDK — plain `fetch` keeps the code in the V8
isolate.

The webhook endpoint in the Stripe dashboard (Developers → Webhooks) must send:

- `checkout.session.completed`: a card payment is paid; a bank payment is submitted.
- `checkout.session.async_payment_succeeded` and
  `checkout.session.async_payment_failed`: a bank payment cleared or failed, days
  later. **Without the first one an ACH payer is charged and never gets what they
  bought.**
- `checkout.session.expired`: the page was left without paying.
- `charge.refunded` and `charge.dispute.created`: see "Refunds".

## Changing a processor API endpoint

In Admin → Billing, supply the API key when changing the NOWPayments or BTCPay endpoint. For PayPal, supply both the client ID and secret. Enter the webhook ID for the new environment to enable PayPal checkout and webhook processing. A save with blank credential fields preserves the keys at the same endpoint. NOWPayments and PayPal accept their documented HTTPS production and sandbox API origins. BTCPay accepts a self-hosted HTTPS base, including its port and mount path. Configure the final API address directly, since credential-bearing requests reject redirects.

Environment credentials are available only at their configured endpoint. On upgrade, older database credentials work when the selected endpoint matches the deployment's independently configured API base. The hosted services default to production. For an existing sandbox or self-hosted configuration, set the corresponding deployment API URL to the known correct base, or re-enter the credentials alongside that base in Admin → Billing. Until then, operations that require those credentials are unavailable.

## PayPal setup (Phase 3)

Orders API v2 via redirect. Env: `PAYPAL_CLIENT_ID`, `PAYPAL_SECRET`,
`PAYPAL_WEBHOOK_ID`, `PAYPAL_API_BASE` (sandbox vs live). Webhook authenticity is
verified via PayPal's `POST /v1/notifications/verify-webhook-signature`.
Approval starts capture. Membership and gift codes are released only after a completed capture matches the stored PayPal order, amount, and currency. Pending captures keep the checkout in `confirming`. An ambiguous or already-captured response triggers an order lookup. If the lookup cannot establish the capture state, the webhook remains retryable.

**Operational risk:** PayPal has a documented history of freezing
VPN/circumvention-adjacent merchants with 180-day holds — enable it last, sweep
the balance frequently, and treat the account as expendable.

## Refunds

- **Unredeemed / not-yet-paid:** nothing to do; the order expires.
- **NOWPayments (non-custodial):** there is no processor-side refund button —
  refunds are sent manually from the org wallet. Build it into ops.
- **Gift codes** a refunded web order bought are revoked automatically if still
  unredeemed (see "Gift purchases").
- **Already-granted membership:** downgrade via the lifecycle seam (admin tier
  change / `setMembership`); the audit log records it. In-app refund issuance is
  out of scope for v1.

## Rate limits

- `billing.checkout` — 10/hr per member (each call creates a hosted invoice; a
  direct checkout also creates the payment on it).
- `webhook.nowpayments.ip` — 120/min per IP (one payment fires several IPNs).
- `webhook.btcpay.ip` — 120/min per IP (several invoice events per payment).
- `bot.telegram.chat` — 30/min per Telegram chat; `bot.telegram.checkout` — 6/hr
  per chat (new orders). The subject is a salted HMAC of the chat id.

These policies are admin-tunable in Admin → Rate limits. NOWPayments fallback lookups also have a fixed, deployment-wide limit of 30 per minute. An exhausted lookup budget returns HTTP 429 so the provider can retry. Directly authenticated IPNs can still settle.

## Tests

`convex/billingTelegram.test.ts` (bot orders in the billing core: userless gift
orders, Stars orders, pre-checkout, exactly-once Stars grant, refunds, codes bound
to nobody), `convex/telegramBot.test.ts` (the bot end to end: webhook secret, size
cap, dedupe, switches, Stars and crypto flows, and that no table keeps the chat),
`convex/lib/telegram/*.test.ts` (button protocol, text, token-free API errors),
`convex/directCheckout.test.ts` (direct checkout: stored details, exact amounts,
memo refusal, minimum error, hosted fallbacks, single grant + wipe, BTCPay methods),
`convex/billing.test.ts` (domain) + the billing blocks in `convex/http.test.ts`
(routes): HMAC-SHA512 vector, checkout order binding, finished→single grant,
dedupe, confirming-no-grant, bad-signature rejection, unknown-ref ACK, payload
redaction, userId-scoped polling, and the route 401/429/503/400/200/413 matrix.
