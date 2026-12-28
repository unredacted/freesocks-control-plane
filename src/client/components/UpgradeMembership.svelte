<script lang="ts">
  /**
   * Self-service membership purchase backend. Renders ONLY when billing is enabled
   * and at least one rail is live (it reads PublicConfig.billing). The member
   * picks a payment method + duration; "Continue to payment" creates a
   * processor-hosted invoice server-side and full-page redirects to it (the
   * strict CSP forbids an embedded payment SDK - redirect is the only option).
   * No payer identity is sent to the processor; the order is bound to the member
   * server-side via an opaque ref.
   *
   * Method is chosen FIRST because it gates the durations: the crypto rail
   * (NOWPayments) has a per-coin minimum payment (XMR's is high) and the payer
   * picks the coin on the hosted page, so terms below `cryptoMinMonths` would be
   * rejected there - we disable them here and the checkout action enforces it too.
   */
  import { Button } from '@client/components/ui/button';
  import * as Collapsible from '@client/components/ui/collapsible';
  import { configQuery, directCoinsQuery } from '../lib/queries';
  import { apiClient } from '../lib/api';
  import { apiErrorMessage } from '../lib/errors';
  import { t } from '../lib/i18n/index.svelte';
  import { formatMoney } from '../lib/i18n/format';
  import { perMonthCents, savingsPct, baselinePerMonth } from '../lib/billing';
  import { deviceLimitsShown } from '../lib/tiers';
  import { CheckoutResponse, type BillingProcessor } from '../../shared/contracts/billing';
  import { createMutation } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Sparkles from '@lucide/svelte/icons/sparkles';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import DonationAmountPicker from './DonationAmountPicker.svelte';
  import CoinPicker from './CoinPicker.svelte';
  import { followCheckout } from '../lib/checkoutReturn';
  import { resolveTierFeatureIcon } from '../lib/tierFeatureIcons';
  import { tierFeatureText } from '../lib/tierFeatureCopy';

  interface Props {
    /** 'upgrade' for free users, 'extend' for expiring/expired members (heading copy). */
    mode?: 'upgrade' | 'extend';
    /** Render as a collapsed accordion for a secondary placement: the trigger
     *  shows the per-month price + a prompt to upgrade, and expanding reveals
     *  the full payment form. Default (false) is the prominent, always-expanded
     *  card used on /account. Behavior is identical either way. */
    collapsible?: boolean;
    /** The member's current tier slug. In 'upgrade' mode this drives a compact
     *  "current → membership" limits comparison at the top of the form, replacing
     *  the old standalone tier-comparison cards. */
    currentTierSlug?: string;
    /** A shimmering green border (the account page's membership surfaces). */
    shimmer?: boolean;
    /** The section's id (default `upgrade`); a second copy on a page needs its own. */
    sectionId?: string;
  }
  let {
    mode = 'upgrade',
    collapsible = false,
    currentTierSlug,
    shimmer = false,
    sectionId = 'upgrade',
  }: Props = $props();
  let frame = $derived(shimmer ? 'shimmer-border' : 'border border-primary/30 bg-card');

  const config = configQuery();
  let billing = $derived(config.data?.billing);
  let durations = $derived(billing?.durations ?? []);
  let currency = $derived(billing?.currency ?? 'USD');
  let cryptoMin = $derived(billing?.cryptoMinMonths ?? 3);
  let btcpayMin = $derived(billing?.btcpayMinMonths ?? 1);
  // Device limits are an opt-in Remnawave feature; when the admin enforcement
  // toggle is off (the default) devices are unlimited for everyone, so drop the
  // "and devices" from the membership benefit copy.
  let showDevices = $derived(deviceLimitsShown(config.data));

  // The "price per month" shown on the collapsed accordion trigger: the standard
  // monthly rate (shortest term's per-month), falling back to the cheapest
  // per-month if no recurring term exists. null → the trigger omits the price.
  let perMonthPrice = $derived.by(() => {
    const base = baselinePerMonth(durations);
    if (base != null) return base;
    const perMonths = durations.map(perMonthCents);
    return perMonths.length ? Math.min(...perMonths) : null;
  });

  // Accordion open state - collapsed by default so the upsell stays condensed.
  let open = $state(false);

  // Render rails in a stable, sensible order, filtered to the ones turned on.
  const RAIL_ORDER: BillingProcessor[] = ['nowpayments', 'btcpay', 'stripe', 'paypal'];
  let rails = $derived(RAIL_ORDER.filter((r) => billing?.rails?.[r]));

  // The compact "current → membership" limits comparison (upgrade mode only):
  // the concrete what-changes, DB-driven so Admin → Tiers edits propagate.
  // 0 is the "unlimited" sentinel for both limits.
  let currentTier = $derived(config.data?.tiers.find((tier) => tier.slug === currentTierSlug));
  let memberTier = $derived(
    config.data?.tiers.find((tier) => tier.slug === (billing?.tierSlug ?? 'member')),
  );
  let showComparison = $derived(
    mode === 'upgrade' && !!currentTier && !!memberTier && currentTier.slug !== memberTier.slug,
  );
  // The collapsed bar's one-line summary: the membership's bandwidth, then its
  // first two plan-card lines (Admin → Tiers), e.g. "Unlimited bandwidth ·
  // Faster speeds · Alternate locations". Falls back to the old fixed phrase.
  let benefitsLine = $derived.by(() => {
    if (!memberTier) {
      return showDevices ? t('upgrade.benefitsShort') : t('upgrade.benefitsShortNoDevices');
    }
    const head =
      memberTier.monthlyTrafficGb === 0
        ? t('get.spotlight.unlimited')
        : t('tiers.gbPerMonth', { gb: memberTier.monthlyTrafficGb });
    return [head, ...memberFeatures.slice(0, 2).map((f) => f.text)].join(' · ');
  });
  let memberFeatures = $derived(
    (memberTier?.features ?? [])
      .map((f) => ({ iconId: f.iconId, text: tierFeatureText(f) }))
      .filter((f) => f.text),
  );
  const bandwidthLabel = (gb: number): string =>
    gb === 0 ? t('hero.unlimited') : t('tiers.gbPerMonth', { gb });
  const deviceLabel = (n: number): string =>
    n === 0 ? t('hero.unlimited') : t('common.deviceCount', { count: n });

  // Selection: raw state overrides a derived default, so nothing needs an effect
  // and it stays reactive to config loading.
  let selectedMonthsRaw = $state<number | null>(null);
  let selectedProcessorRaw = $state<BillingProcessor | null>(null);
  let selectedProcessor = $derived(selectedProcessorRaw ?? rails[0] ?? null);

  // Direct crypto checkout (Admin -> Billing): the member picks the coin and
  // network here and pays on our own page. Hosted otherwise (no picker).
  const coinList = directCoinsQuery(() => !!billing?.direct?.nowpayments.enabled);
  let directCoins = $derived(
    billing?.direct?.nowpayments.enabled ? (coinList.data?.coins ?? []) : [],
  );
  let coinRaw = $state<string | null>(null);
  let coin = $derived(
    directCoins.some((c) => c.ticker === coinRaw) ? coinRaw : (directCoins[0]?.ticker ?? null),
  );
  let payCurrency = $derived(
    selectedProcessor === 'nowpayments' && directCoins.length > 0 ? coin : null,
  );
  // Direct checkout is on but the list hasn't arrived: hold the submit, or a
  // quick click would silently fall back to the hosted page.
  let coinsPending = $derived(
    selectedProcessor === 'nowpayments' &&
      !!billing?.direct?.nowpayments.enabled &&
      coinList.isPending,
  );

  // Optional donation added on top of the membership (0 = none).
  let donationCents = $state(0);

  // Crypto (NOWPayments) only offers terms >= cryptoMin; BTCPay has its own
  // (default 1 - Lightning has no floor); card/PayPal offer all.
  let minMonths = $derived(
    selectedProcessor === 'nowpayments'
      ? cryptoMin
      : selectedProcessor === 'btcpay'
        ? btcpayMin
        : 1,
  );

  // Honor an explicit duration pick while it's valid for the chosen method,
  // otherwise fall to the cheapest allowed term - so switching to crypto with a
  // 1-month pick auto-moves to the first eligible term (never a dead-end selection).
  let selectedMonths = $derived.by(() => {
    if (
      selectedMonthsRaw != null &&
      selectedMonthsRaw >= minMonths &&
      durations.some((d) => d.months === selectedMonthsRaw)
    ) {
      return selectedMonthsRaw;
    }
    return durations.find((d) => d.months >= minMonths)?.months ?? null;
  });
  let selectedDuration = $derived(durations.find((d) => d.months === selectedMonths) ?? null);

  // Show the explainer only when the chosen method actually hides a term that's
  // otherwise offered.
  let cryptoLimited = $derived(
    (selectedProcessor === 'nowpayments' || selectedProcessor === 'btcpay') &&
      durations.some((d) => d.months < minMonths),
  );

  // Per-term value (per-month rate + "save X%") comes from the shared billing
  // helper, derived from the DB prices - edit prices in Admin → Billing and the
  // savings recompute. There is no separate stored discount field.

  function railLabel(r: BillingProcessor): string {
    return r === 'nowpayments'
      ? t('upgrade.payNowpayments')
      : r === 'btcpay'
        ? t('upgrade.payBtcpay')
        : r === 'stripe'
          ? t('upgrade.payStripe')
          : t('upgrade.payPaypal');
  }
  function railHint(r: BillingProcessor): string {
    return r === 'nowpayments'
      ? t('upgrade.payNowpaymentsHint')
      : r === 'btcpay'
        ? t('upgrade.payBtcpayHint')
        : r === 'stripe'
          ? t('upgrade.payStripeHint')
          : t('upgrade.payPaypalHint');
  }

  const checkout = createMutation(() => ({
    mutationFn: (vars: {
      processor: BillingProcessor;
      months: number;
      donationCents?: number;
      payCurrency?: string;
    }) => apiClient.post('/api/v1/billing/checkout', vars, CheckoutResponse),
    onSuccess: (res) => {
      // Hosted: full-page redirect to the processor's page (matches logout
      // idiom). Direct: our own return page shows the payment details.
      followCheckout(res, '/account');
    },
    onError: (err) => {
      toast.error(t('upgrade.startFailed'), { description: apiErrorMessage(err) });
    },
  }));

  function submit() {
    if (selectedProcessor && selectedMonths) {
      checkout.mutate({
        processor: selectedProcessor,
        months: selectedMonths,
        donationCents: donationCents > 0 ? donationCents : undefined,
        payCurrency: payCurrency ?? undefined,
      });
    }
  }
</script>

<!-- The payment form body, shared by the prominent card (/account) and the
     collapsed accordion so the two placements never drift. -->
{#snippet formBody()}
  <!-- Extend mode: reassure that a top-up stacks (extends from the current end
       date, never restarts the clock) — the grant computes
       max(now, current expiry) + term server-side. -->
  {#if mode === 'extend'}
    <p class="text-xs text-muted-foreground">{t('upgrade.extendStacks')}</p>
  {/if}

  <!-- What changes with a membership: current tier's limits → membership's,
       compact and DB-driven (replaces the old stacked comparison cards). -->
  {#if showComparison && currentTier && memberTier}
    <div class="rounded-lg border border-border/60 divide-y divide-border/60 text-sm">
      <div class="flex items-center justify-between gap-3 px-3 py-2">
        <span class="text-muted-foreground">{t('upgrade.compareBandwidth')}</span>
        <span class="tabular-nums text-right">
          {bandwidthLabel(currentTier.monthlyTrafficGb)}
          <span class="inline-block text-muted-foreground rtl:-scale-x-100" aria-hidden="true">
            →
          </span>
          <strong class="font-semibold text-foreground">
            {bandwidthLabel(memberTier.monthlyTrafficGb)}
          </strong>
        </span>
      </div>
      {#if showDevices}
        <div class="flex items-center justify-between gap-3 px-3 py-2">
          <span class="text-muted-foreground">{t('upgrade.compareDevices')}</span>
          <span class="tabular-nums text-right">
            {deviceLabel(currentTier.deviceLimit)}
            <span class="inline-block text-muted-foreground rtl:-scale-x-100" aria-hidden="true">
              →
            </span>
            <strong class="font-semibold text-foreground">
              {deviceLabel(memberTier.deviceLimit)}
            </strong>
          </span>
        </div>
      {/if}
      {#if memberFeatures.length > 0}
        <!-- The membership's plan-card lines (Admin → Tiers), at the moment of paying. -->
        <ul class="space-y-1.5 px-3 py-2.5">
          {#each memberFeatures as f, i (i)}
            {@const Icon = resolveTierFeatureIcon(f.iconId)}
            <li class="flex items-start gap-2">
              <Icon class="mt-0.5 size-4 shrink-0 text-primary" aria-hidden="true" />
              <span class="text-foreground">{f.text}</span>
            </li>
          {/each}
        </ul>
      {/if}
    </div>
  {/if}

  <!-- Method first: it gates which durations are available (crypto minimum). -->
  <fieldset>
    <legend class="mb-2 text-xs font-medium text-muted-foreground">
      {t('upgrade.methodLabel')}
    </legend>
    <div class="grid gap-2 sm:grid-cols-3">
      {#each rails as r (r)}
        <button
          type="button"
          onclick={() => (selectedProcessorRaw = r)}
          aria-pressed={selectedProcessor === r}
          class="rounded-lg border p-3 text-start transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background {selectedProcessor ===
          r
            ? 'border-primary bg-primary/5 ring-1 ring-primary/30'
            : 'border-border hover:border-primary/40'}"
        >
          <div class="flex items-center gap-1.5 text-sm font-semibold">
            {railLabel(r)}
            {#if r === 'nowpayments' || r === 'btcpay'}
              <span
                class="rounded-full bg-primary/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-primary"
              >
                {r === 'nowpayments'
                  ? t('upgrade.payNowpaymentsBadge')
                  : t('upgrade.payBtcpayBadge')}
              </span>
            {/if}
          </div>
          <div class="text-xs text-muted-foreground">{railHint(r)}</div>
        </button>
      {/each}
    </div>
    {#if selectedProcessor === 'nowpayments'}
      <p class="mt-2 text-xs text-primary/90">{t('upgrade.cryptoPrivacyNote')}</p>
    {/if}
    {#if selectedProcessor === 'nowpayments' || selectedProcessor === 'btcpay'}
      <p class="mt-2 text-xs text-muted-foreground">{t('upgrade.exchangeFeeNote')}</p>
    {/if}
    {#if selectedProcessor === 'nowpayments' && directCoins.length > 0}
      <div class="mt-3">
        <CoinPicker coins={directCoins} selected={coin} onSelect={(c) => (coinRaw = c)} />
      </div>
    {:else if coinsPending}
      <p class="mt-3 text-xs text-muted-foreground">{t('direct.coinsLoading')}</p>
    {/if}
    {#if selectedProcessor === 'stripe'}
      <p class="mt-2 text-xs text-foreground">{t('upgrade.bankSlowNote')}</p>
    {/if}
    {#if selectedProcessor === 'stripe' || selectedProcessor === 'paypal'}
      <p class="mt-2 text-xs text-muted-foreground">{t('upgrade.cardReachHint')}</p>
    {/if}
  </fieldset>

  <fieldset>
    <legend class="mb-2 text-xs font-medium text-muted-foreground">
      {t('upgrade.durationLabel')}
    </legend>
    <div class="grid grid-cols-2 gap-2 sm:grid-cols-4">
      {#each durations as d (d.months)}
        {@const locked = d.months < minMonths}
        {@const pct = savingsPct(d, durations)}
        <button
          type="button"
          disabled={locked}
          onclick={() => (selectedMonthsRaw = d.months)}
          aria-pressed={selectedMonths === d.months}
          class="rounded-lg border p-3 text-start transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:cursor-not-allowed disabled:opacity-40 {selectedMonths ===
          d.months
            ? 'border-primary bg-primary/5 ring-1 ring-primary/30'
            : 'border-border hover:border-primary/40'}"
        >
          <div class="text-sm font-semibold">{t('upgrade.months', { count: d.months })}</div>
          <div class="text-xs tabular-nums text-muted-foreground">
            {formatMoney(d.amountCents, currency)}
          </div>
          {#if d.months > 1}
            <div class="text-[0.7rem] tabular-nums text-muted-foreground">
              {t('upgrade.perMonth', {
                price: formatMoney(Math.round(perMonthCents(d)), currency),
              })}
              {#if pct > 0}
                <span class="font-medium text-primary">· {t('upgrade.save', { pct })}</span>
              {/if}
            </div>
          {/if}
        </button>
      {/each}
    </div>
    {#if cryptoLimited}
      <p class="mt-2 text-xs text-muted-foreground">
        {t('upgrade.cryptoMinNote', { months: minMonths })}
      </p>
    {/if}
  </fieldset>

  {#if billing?.donation?.enabled}
    <fieldset>
      <legend class="mb-1 text-xs font-medium text-muted-foreground">{t('donate.addTitle')}</legend>
      <p class="mb-2 text-xs text-muted-foreground">{t('donate.addSubtitle')}</p>
      <DonationAmountPicker bind:cents={donationCents} allowNone />
    </fieldset>
  {/if}

  <div class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
    <div>
      {#if selectedDuration}
        <span class="text-sm font-semibold tabular-nums">
          {t('upgrade.total', {
            price: formatMoney(selectedDuration.amountCents + donationCents, currency),
          })}
        </span>
      {/if}
      <p class="text-xs text-muted-foreground">{t('upgrade.noStoreNote')}</p>
    </div>
    <Button
      onclick={submit}
      disabled={!selectedProcessor || !selectedMonths || checkout.isPending || coinsPending}
      class="w-full sm:w-auto min-h-11"
    >
      {checkout.isPending ? t('upgrade.starting') : t('upgrade.continue')}
    </Button>
  </div>
{/snippet}

{#if billing?.enabled && rails.length > 0 && durations.length > 0}
  {#if collapsible}
    <!-- Condensed accordion: the trigger shows the price/month + a prompt to
         upgrade; expanding reveals the full payment form (roomy, full-width). -->
    <section id={sectionId} class="relative overflow-hidden rounded-xl {frame}">
      <Collapsible.Root bind:open>
        <Collapsible.Trigger
          class="group flex w-full items-center gap-3 p-4 text-start transition hover:bg-primary/5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring sm:p-5"
        >
          <Sparkles class="size-5 shrink-0 text-primary" aria-hidden="true" />
          <div class="min-w-0 flex-1">
            <div class="font-display text-base font-semibold">
              {mode === 'extend' ? t('upgrade.extendTitle') : t('upgrade.title')}
            </div>
            <div class="text-sm text-muted-foreground">
              {#if perMonthPrice != null}
                <span class="font-medium text-foreground tabular-nums">
                  {t('upgrade.fromPerMonth', {
                    price: formatMoney(Math.round(perMonthPrice), currency),
                  })}
                </span>
                ·
              {/if}
              {benefitsLine}
            </div>
          </div>
          <ChevronDown
            class="size-5 shrink-0 text-muted-foreground transition-transform {open
              ? 'rotate-180'
              : ''}"
            aria-hidden="true"
          />
        </Collapsible.Trigger>
        <Collapsible.Content>
          <div class="space-y-4 border-t border-border p-4 sm:p-5">
            {@render formBody()}
          </div>
        </Collapsible.Content>
      </Collapsible.Root>
    </section>
  {:else}
    <section
      id={sectionId}
      class="relative space-y-4 overflow-hidden rounded-xl p-4 sm:p-5 {frame}"
    >
      <div>
        <h2 class="flex items-center gap-2 font-display text-base font-semibold">
          <Sparkles class="size-4 shrink-0 text-primary" aria-hidden="true" />
          {mode === 'extend' ? t('upgrade.extendTitle') : t('upgrade.title')}
        </h2>
        <p class="text-sm text-muted-foreground">
          {showDevices ? t('upgrade.subtitle') : t('upgrade.subtitleNoDevices')}
        </p>
      </div>
      {@render formBody()}
    </section>
  {/if}
{/if}
