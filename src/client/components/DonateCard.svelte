<script lang="ts">
  /**
   * Standalone donation card: give any amount WITHOUT buying a membership (works
   * for members and free users alike). Mirrors the UpgradeMembership method picker
   * (redirect-to-processor; the CSP forbids an embedded SDK); the amount + live
   * impact come from the shared DonationAmountPicker. Submits a kind:'donation'
   * checkout. Renders only when billing + donations are enabled and a rail is live.
   *
   * `anonymous` (the /donate page's signed-out mode): the checkout runs with no
   * session, so the server demands a Cap proof-of-work token — the widget
   * renders in the form and the token rides the checkout body. A failed
   * checkout remounts the widget (the server verify CONSUMES the token; the
   * GetAccount pattern).
   */
  import { Button } from '@client/components/ui/button';
  import * as Collapsible from '@client/components/ui/collapsible';
  import CapWidget from './CapWidget.svelte';
  import { configQuery, directCoinsQuery } from '../lib/queries';
  import { apiClient } from '../lib/api';
  import { apiErrorMessage } from '../lib/errors';
  import { t } from '../lib/i18n/index.svelte';
  import { formatMoney } from '../lib/i18n/format';
  import { CheckoutResponse, type BillingProcessor } from '../../shared/contracts/billing';
  import { createMutation } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Heart from '@lucide/svelte/icons/heart';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import DonationAmountPicker from './DonationAmountPicker.svelte';
  import CoinPicker from './CoinPicker.svelte';
  import { followCheckout } from '../lib/checkoutReturn';

  interface Props {
    /** Render as a collapsed accordion for a secondary placement (e.g. between
     *  the upsell and the create-key step on /get-account); the trigger shows
     *  the title + subtitle, expanding reveals the method/amount form. Default
     *  (false) is the prominent, always-expanded card used on /account. */
    collapsible?: boolean;
    /** No-session checkout (donations only, server-enforced): render the Cap
     *  captcha and send its token with the checkout. */
    anonymous?: boolean;
  }
  let { collapsible = false, anonymous = false }: Props = $props();

  const config = configQuery();
  let billing = $derived(config.data?.billing);
  let donation = $derived(billing?.donation);
  let currency = $derived(billing?.currency ?? 'USD');

  const RAIL_ORDER: BillingProcessor[] = ['nowpayments', 'btcpay', 'stripe', 'paypal'];
  let rails = $derived(RAIL_ORDER.filter((r) => billing?.rails?.[r]));

  let selectedProcessorRaw = $state<BillingProcessor | null>(null);
  let selectedProcessor = $derived(selectedProcessorRaw ?? rails[0] ?? null);
  let cents = $state(0);

  // Direct crypto checkout (Admin -> Billing): the donor picks the coin and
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

  let minCents = $derived(donation?.minAmountCents ?? 0);
  let belowMin = $derived(cents < minCents);
  // How long one gift funds the shared free-user pool (operator-tunable), so
  // the ask states exactly what a donation buys and for how long.
  let windowDays = $derived(donation?.bonusWindowDays ?? 30);

  // Anonymous checkout: the Cap token + a widget instance ref so a failed
  // checkout can remount the (consumed) challenge.
  let captchaToken = $state<string | null>(null);
  let capWidget = $state<ReturnType<typeof CapWidget>>();
  let captchaEndpoint = $derived(config.data?.captcha.apiEndpoint ?? '/cap');
  let captchaSiteKey = $derived(config.data?.captcha.siteKey ?? '');

  // Accordion open state - collapsed by default so the ask stays condensed.
  let open = $state(false);

  function railLabel(r: BillingProcessor): string {
    return r === 'nowpayments'
      ? t('upgrade.payNowpayments')
      : r === 'btcpay'
        ? t('upgrade.payBtcpay')
        : r === 'stripe'
          ? t('upgrade.payStripe')
          : t('upgrade.payPaypal');
  }

  const checkout = createMutation(() => ({
    mutationFn: (vars: {
      processor: BillingProcessor;
      donationCents: number;
      payCurrency?: string;
    }) =>
      apiClient.post(
        '/api/v1/billing/checkout',
        {
          ...vars,
          kind: 'donation',
          ...(anonymous && captchaToken ? { captchaToken } : {}),
        },
        CheckoutResponse,
      ),
    onSuccess: (res) => {
      // Anonymous donors return to /donate (no /account), as the server's return URL does.
      followCheckout(res, anonymous ? '/donate' : '/account');
    },
    onError: (err) => {
      toast.error(t('donate.startFailed'), { description: apiErrorMessage(err) });
      // The server verify consumed the token: remount the challenge or every
      // retry fails with a stale-captcha error (the GetAccount pattern).
      if (anonymous) {
        captchaToken = null;
        capWidget?.reset();
      }
    },
  }));

  function submit() {
    if (anonymous && !captchaToken) return;
    if (selectedProcessor && cents > 0 && !belowMin) {
      checkout.mutate({
        processor: selectedProcessor,
        donationCents: cents,
        payCurrency: payCurrency ?? undefined,
      });
    }
  }
</script>

{#snippet formBody()}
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
          class="rounded-lg border p-3 text-start text-sm font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background {selectedProcessor ===
          r
            ? 'border-primary bg-primary/5 ring-1 ring-primary/30'
            : 'border-border hover:border-primary/40'}"
        >
          {railLabel(r)}
        </button>
      {/each}
    </div>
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
      {t('donate.amountLabel')}
    </legend>
    <DonationAmountPicker bind:cents />
    {#if minCents > 0}
      <p class="mt-2 text-xs text-muted-foreground">
        {t('donate.minNote', { amount: formatMoney(minCents, currency) })}
      </p>
    {/if}
  </fieldset>

  {#if anonymous}
    <!-- No session to rate-limit against, so the server demands a Cap
         proof-of-work token with the checkout. Same-origin, no third parties. -->
    <div class="space-y-1.5">
      <CapWidget
        bind:this={capWidget}
        apiEndpoint={captchaEndpoint}
        siteKey={captchaSiteKey}
        onVerify={(token) => (captchaToken = token || null)}
      />
      <p class="text-xs text-muted-foreground">{t('donate.anonNote')}</p>
    </div>
  {/if}

  <div class="flex justify-end">
    <Button
      onclick={submit}
      disabled={coinsPending ||
        !selectedProcessor ||
        cents <= 0 ||
        belowMin ||
        checkout.isPending ||
        (anonymous && !captchaToken)}
      class="min-h-11 w-full sm:w-auto"
    >
      {checkout.isPending
        ? t('donate.giving')
        : t('donate.give', { amount: formatMoney(cents > 0 ? cents : 0, currency) })}
    </Button>
  </div>
{/snippet}

{#if billing?.enabled && donation?.enabled && rails.length > 0}
  {#if collapsible}
    <!-- Condensed accordion: the trigger keeps the amber donate framing; expanding
         reveals the method/amount form. Same pattern as UpgradeMembership. -->
    <section class="relative overflow-hidden rounded-lg border border-border/70 bg-card">
      <Collapsible.Root bind:open>
        <Collapsible.Trigger
          class="group flex w-full items-center gap-3 p-4 text-start transition hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring sm:p-5"
        >
          <Heart class="size-5 shrink-0 text-primary" aria-hidden="true" />
          <div class="min-w-0 flex-1">
            <div class="font-display text-base font-semibold">
              {t('donate.standaloneTitle')}
            </div>
            <div class="text-sm text-muted-foreground">
              {t('donate.standaloneSubtitle', { days: windowDays })}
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
    <section class="panel relative space-y-4 overflow-hidden">
      <div>
        <h2 class="flex items-center gap-2 font-display text-base font-semibold">
          <Heart class="size-4 shrink-0 text-primary" aria-hidden="true" />
          {t('donate.standaloneTitle')}
        </h2>
        <p class="text-sm text-muted-foreground">
          {t('donate.standaloneSubtitle', { days: windowDays })}
        </p>
      </div>
      {@render formBody()}
    </section>
  {/if}
{/if}
