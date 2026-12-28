<script lang="ts">
  import { z } from 'zod';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import CapWidget from '../components/CapWidget.svelte';
  import AccountNumberReveal from '../components/AccountNumberReveal.svelte';
  import PasskeyManager from '../components/PasskeyManager.svelte';
  import { passkeysSupported } from '../lib/memberPasskey';
  import SubscriptionHero from '../components/SubscriptionHero.svelte';
  import UsagePanel from '../components/UsagePanel.svelte';
  import MirrorHelp from '../components/MirrorHelp.svelte';
  import RawModeHelp from '../components/RawModeHelp.svelte';
  import MirrorSuggestion from '../components/MirrorSuggestion.svelte';
  import {
    chosenLink,
    memberCountry,
    mirrorLinks,
    mirrorSuggested,
    suggestionCountry,
  } from '../lib/mirrorSuggestion';
  import { privacyWarningCountry } from '../lib/privacyWarning';
  import RawConfig from '../components/RawConfig.svelte';
  import InlineError from '../components/InlineError.svelte';
  import ConnectionModeSwitcher from '../components/ConnectionModeSwitcher.svelte';
  import { connectionModePref } from '../lib/connectionModePref.svelte';
  import { FALLBACK_CONNECTION_MODE, resolveEffectiveModeId } from '../lib/connectionMode';
  import { availableOn } from '../lib/connectionModeGroups';
  import { backendEntry, enabledBackends } from '../lib/backends';
  import ConnectClient from '../components/ConnectClient.svelte';
  import RedeemCode from '../components/RedeemCode.svelte';
  import UpgradeMembership from '../components/UpgradeMembership.svelte';
  import TierComparison from '../components/TierComparison.svelte';
  import MembershipSpotlight from '../components/MembershipSpotlight.svelte';
  import NoServersNote from '../components/NoServersNote.svelte';
  import MembershipNudge from '../components/MembershipNudge.svelte';
  import { tick } from 'svelte';
  import Link from '../components/Link.svelte';
  import { getLocale, t } from '../lib/i18n/index.svelte';
  import LocationPicker from '../components/LocationPicker.svelte';
  import { readStoredReferralCode, clearStoredReferralCode } from '../lib/referral';
  import {
    meQuery,
    configQuery,
    accountQuery,
    accountUsageQuery,
    nodeStatusQuery,
    queryKeys,
    connectionRegionQuery,
    signupRegionQuery,
  } from '../lib/queries';
  import CountryQuestion from '../components/CountryQuestion.svelte';
  import { asksCountry, isAnswer, prefillAnswer } from '../lib/countryQuestion';
  import { sealingEnabled } from '../lib/hpke';
  import { freeTier, deviceLimitsShown, membershipTier } from '../lib/tiers';
  import { apiClient, ApiCallError } from '../lib/api';
  import { apiErrorMessage } from '../lib/errors';
  import { subscriptionDisplayUrl } from '../lib/utils';
  import {
    ConnectionModeResponse,
    CreateAccountRequest,
    CreateAccountResponse,
    RegenerateResponse,
  } from '../../shared/contracts/account';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import Check from '@lucide/svelte/icons/check';
  import KeyRound from '@lucide/svelte/icons/key-round';

  type CreateAccountPayload = z.infer<typeof CreateAccountResponse>;

  const me = meQuery();
  const config = configQuery();
  const qc = useQueryClient();

  let token = $state<string | null>(null);
  // Instance ref so a failed create remounts the captcha - the server consumes
  // (spends) the Cap token on verify, so a stale token makes every retry fail.
  // (Third-pass audit; see CapWidget.reset().)
  let capWidget = $state<ReturnType<typeof CapWidget>>();
  // Tracked separately from `config.data?.backends.defaultBackend` because the
  // user can pick a non-default; seeded in $effect once config loads.
  let chosenBackend = $state<string | null>(null);

  // Set once account creation succeeds. The reveal-once number stays visible in
  // its modal while the user saves it.
  let revealedAccountId = $state<string | null>(null);
  let revealOpen = $state(false);
  // Optional post-signup passkey step (shown after the account-number reveal).
  const passkeySupported = passkeysSupported();
  let showPasskeyPrompt = $state(false);
  let accountTier = $state<CreateAccountPayload['tier'] | null>(null);
  let created = $state(false);

  // Referral code: prefilled from the captured ?ref= link (localStorage),
  // editable for a manually-quoted code. Hidden unless the program is enabled.
  let referralsEnabled = $derived(config.data?.referrals?.enabled ?? false);
  let referralInput = $state(readStoredReferralCode());

  // The visitor has an account either because they just made one (created) or
  // they arrived already signed in. Step 3 + the account view key off this.
  let isAuthed = $derived(created || !!me.data?.authenticated);

  // The guided flow position: 1 create account → 2 save your number → 3 get
  // connected. Step 2 covers BOTH the blocking reveal modal and the skippable
  // passkey offer that follows it; a signed-in arrival skips straight to 3.
  let securing = $derived(created && (revealOpen || (showPasskeyPrompt && passkeySupported)));
  let currentStep = $derived<1 | 2 | 3>(!isAuthed ? 1 : securing ? 2 : 3);

  // Subscription source of truth once signed in. Gated on auth so it does not
  // 401 while the visitor is still anonymous on this page.
  const account = accountQuery(() => isAuthed);
  let subscription = $derived(account.data?.subscription ?? null);
  // Usage trend for the step-3 pass (same wiring as /account: 60s stale +
  // refetch, enabled once a key exists; Outline degrades to null → no trend).
  const usage = accountUsageQuery(() => isAuthed && !!subscription);
  // Live node status for the step-3 pass badge (same wiring as /account).
  const nodeStatus = nodeStatusQuery(() => isAuthed && !!subscription);
  // Node-location catalog + the visitor's pick for the first key ('auto' = the
  // server picks the least-loaded node anywhere). Picker renders only with ≥2.
  let locations = $derived(config.data?.locations ?? []);
  let pickedLocation = $state('auto');
  // Connection-mode catalog + emphasis (client choice → country suggestion →
  // catalog default); orders the backends. `rawConfigFirst` is data-driven off the
  // selected mode's deliveryStyle (replaces the hardcoded `=== 'privacy'`).
  let connectionModes = $derived(config.data?.connectionModes ?? []);
  let connectionModeFamilies = $derived(config.data?.connectionModeFamilies ?? []);
  // The backend availability is judged against: the issued key's backend once
  // one exists, else the chooser pick — so flipping the sign-up backend radio
  // re-filters transport availability live, without a round-trip.
  let effectiveBackend = $derived(
    subscription?.backend ?? chosenBackend ?? config.data?.backends.defaultBackend ?? null,
  );
  let memberModes = $derived(
    connectionModes.map((m) => ({ ...m, available: availableOn(m, effectiveBackend) })),
  );
  let defaultModeId = $derived(
    connectionModes.find((m) => m.isDefault)?.id ??
      connectionModes[0]?.id ??
      FALLBACK_CONNECTION_MODE,
  );
  // Server-backed once a key exists AND a placement pool is bound - then the
  // mode switcher re-issues (like /account) instead of only setting a local pref.
  let profileServerBacked = $derived(!!subscription && memberModes.some((m) => m.available));
  // Server-backed → the persisted mode is authoritative (local pref is just an
  // optimistic bridge); otherwise the local choice wins, then the suggestion, else default.
  // The mode before the sign-up answer's suggestion: it decides whether the
  // country question is asked (keying the region view off the final mode would
  // let a suggestion hide the very question it came from).
  let baseModeId = $derived(
    resolveEffectiveModeId({
      serverBacked: profileServerBacked,
      connectionModeId: account.data?.user.connectionModeId,
      pref: connectionModePref(),
      suggested: account.data?.suggestedModeId,
      fallback: defaultModeId,
      knownIds: connectionModes.map((m) => m.id),
    }),
  );
  // "Where are you connecting from?" before the first key (lib/countryQuestion.ts):
  // asked when the deployment asks, this build can seal, and the picked mode
  // holds a country. Required, with "Somewhere else, or I'd rather not say" as
  // an answer; prefilled from the guess or this request's listed country. Sent
  // (sealed) with the first key, which is born with it: its first fetch and its
  // first mirror are shaped for it. Page state until then.
  const canSeal = sealingEnabled();
  // Signed in only: the view is a member route (before the account exists it
  // would answer 401 and stay errored).
  // Keyed by the mode's family: another mode of the same family must not reload
  // the view, or the question (and the answer in it) leaves the page meanwhile.
  const signupRegion = signupRegionQuery(
    () => baseModeId ?? null,
    () => connectionModes.find((m) => m.id === baseModeId)?.family ?? null,
    () => isAuthed && canSeal && config.data?.countryQuestion === true && !subscription,
  );
  // Until the view answers, whether to ask is unknown: the key waits. A view
  // that fails stays out of the way (the key is issued with no answer, as
  // before the question existed; the account card can still take one).
  let countryViewLoading = $derived(signupRegion.isLoading);
  let askCountryNow = $derived(
    !subscription &&
      asksCountry({
        countryQuestion: config.data?.countryQuestion,
        canSeal,
        view: signupRegion.data,
      }),
  );
  let countryOptions = $derived(signupRegion.data?.options ?? []);
  let countryAnswer = $state('');
  let countryPrefill = $state('');
  let countryInvalid = $state(false);
  $effect(() => {
    if (!askCountryNow || countryAnswer || countryPrefill) return;
    const pre = prefillAnswer(
      countryOptions,
      signupRegion.data?.guess?.country,
      account.data?.geoCountryCensored ? account.data?.geoCountry : null,
    );
    if (pre) {
      countryPrefill = pre;
      countryAnswer = pre;
    }
  });
  $effect(() => {
    if (countryAnswer) countryInvalid = false;
  });
  // What the sign-up answer suggests (mode + locations Automatic tries first),
  // from the sealed region view: a pick re-runs it on the page, the country
  // never leaves except sealed with the first key.
  let answerSuggestion = $derived(
    !subscription && askCountryNow && countryAnswer
      ? (signupRegion.data?.suggestions[countryAnswer] ?? null)
      : null,
  );
  let suggestedModeId = $derived(answerSuggestion?.modeId ?? account.data?.suggestedModeId ?? null);
  // The picker's order (most recommended first) for the country answer. The
  // answers' suggestions are kept from the last view that had them, so a pick
  // never reorders the picker: picking a mode re-keys the region view (a
  // refetch) and, for a mode that holds no country, hides the question.
  let answerRankings = $state<Record<string, string[]>>({});
  $effect(() => {
    const s = signupRegion.data?.suggestions;
    if (!s || Object.keys(s).length === 0) return;
    answerRankings = Object.fromEntries(
      Object.entries(s).map(([code, v]) => [code, v.modeIds.length ? v.modeIds : [v.modeId]]),
    );
  });
  let modeRanking = $derived(
    (!subscription && countryAnswer ? answerRankings[countryAnswer] : undefined) ??
      account.data?.suggestedModeIds ??
      [],
  );
  let effectiveModeId = $derived(
    resolveEffectiveModeId({
      serverBacked: profileServerBacked,
      connectionModeId: account.data?.user.connectionModeId,
      pref: connectionModePref(),
      suggested: suggestedModeId,
      fallback: defaultModeId,
      knownIds: connectionModes.map((m) => m.id),
    }),
  );
  // Exit locations place only freedom-family keys: a pick of another family
  // drops the location recommendation.
  let effectiveFamily = $derived(connectionModes.find((m) => m.id === effectiveModeId)?.family);
  let actionsDisabled = $derived(account.data?.user.status === 'disabled');
  let rawConfigFirst = $derived(
    (account.data?.user.currentMode && account.data.user.currentMode.id === effectiveModeId
      ? account.data.user.currentMode.deliveryStyle
      : connectionModes.find((m) => m.id === effectiveModeId)?.deliveryStyle) === 'rawConfig',
  );
  // The key's own answer once it exists (the suggestion below defers to it).
  const keyRegion = connectionRegionQuery(() => canSeal && !!subscription);

  async function createFirstKey() {
    if (countryViewLoading) return;
    if (askCountryNow && !isAnswer(countryAnswer, countryOptions)) {
      countryInvalid = true;
      await tick();
      document.getElementById('get-account-country')?.focus();
      return;
    }
    createSubscription.mutate();
  }

  // Hide the gift-code redeem once they're a member.
  let isCurrentMember = $derived(account.data?.user.membership?.isCurrent ?? false);

  // The membership purchase form stays hidden until the comparison's Upgrade
  // CTA asks for it, so the checkout UI can never read as a required step.
  let showPurchase = $state(false);
  let billingEnabled = $derived(config.data?.billing?.enabled ?? false);
  async function revealPurchase() {
    showPurchase = true;
    await tick();
    document.getElementById('get-upgrade')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // Self-hosted Cap captcha config from /api/v1/config (same-origin endpoint).
  let captchaEndpoint = $derived(config.data?.captcha.apiEndpoint ?? '/cap');
  let captchaSiteKey = $derived(config.data?.captcha.siteKey ?? '');

  // Free-tier note: validity + device limit straight from the DB (the
  // `freetier.expiryDays` setting + the free tier's deviceLimit), so the copy
  // never drifts from what the server actually enforces.
  let freeDays = $derived(config.data?.freeTierDays ?? 90);
  let freeDevicesLabel = $derived.by(() => {
    const ft = freeTier(config.data);
    if (!ft) return t('common.deviceCount', { count: 1 });
    return ft.deviceLimit === 0
      ? t('hero.unlimited')
      : t('common.deviceCount', { count: ft.deviceLimit });
  });

  // Chooser is visible only when BOTH backends are enabled AND the admin has
  // turned on user-choice. It selects which default-free tier (backend) the new
  // account lands on; it never depends on a proxy server being available.
  let chooserBackends = $derived(enabledBackends(config.data?.backends));
  let showChooser = $derived(
    !!config.data && config.data.backends.userChoiceEnabled && chooserBackends.length > 1,
  );

  $effect(() => {
    if (chosenBackend === null && config.data) {
      chosenBackend = config.data.backends.defaultBackend;
    }
  });

  // Reduced-motion-aware scroll helper (same pattern as Home).
  function scrollToId(id: string) {
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    document.getElementById(id)?.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth' });
  }

  // Step transitions: bring the active backend into view. The 1→2 transition is
  // the blocking reveal modal (no scroll needed); 2→3 reveals the key backend.
  let lastStep = 0;
  $effect(() => {
    const s = currentStep;
    if (lastStep === 2 && s === 3 && !subscription) scrollToId('step-3');
    lastStep = s;
  });

  // After issuance, scroll the freshly-rendered pass into view once the account
  // query lands and it mounts (the flag is set in the mutation's onSuccess).
  let scrollToKeyPending = false;
  $effect(() => {
    if (scrollToKeyPending && subscription) {
      scrollToKeyPending = false;
      scrollToId('get-key');
    }
  });

  // WAI-ARIA radiogroup roving focus: arrows move + select between the two
  // options, then focus the newly-checked radio. Lives on the focusable radios.
  function chooserKeydown(e: KeyboardEvent) {
    if (!['ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp'].includes(e.key)) return;
    e.preventDefault();
    const ids = chooserBackends.map((b) => b.id);
    if (ids.length < 2) return;
    const at = Math.max(0, ids.indexOf(chosenBackend ?? ''));
    const delta = e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 1;
    chosenBackend = ids[(at + delta + ids.length) % ids.length]!;
    (e.currentTarget as HTMLElement).parentElement
      ?.querySelector<HTMLElement>('[aria-checked="true"]')
      ?.focus();
  }

  // Step 1: create the account. No proxy backend is touched, so this succeeds
  // even when every backend is down/empty. On success the server sets the
  // session cookie (auto sign-in) and reveals the one-time account number.
  const createAccount = createMutation(() => ({
    mutationFn: async () => {
      const referralCode = referralInput.trim();
      const body =
        showChooser && chosenBackend
          ? CreateAccountRequest.parse({
              captchaToken: token!,
              backend: chosenBackend,
              ...(referralCode ? { referralCode } : {}),
            })
          : CreateAccountRequest.parse({
              captchaToken: token!,
              ...(referralCode ? { referralCode } : {}),
            });
      return apiClient.post('/api/v1/account', body, CreateAccountResponse);
    },
    onSuccess: (data) => {
      revealedAccountId = data.accountId;
      revealOpen = true; // A2: blocking, verification-gated reveal modal
      accountTier = data.tier;
      created = true;
      showPasskeyPrompt = true; // offer a passkey once they've saved the number
      if (data.referralApplied) {
        clearStoredReferralCode();
        toast.success(t('referral.applied'), { duration: 4000 });
      }
      // Cookie is set; reflect the new authenticated identity everywhere.
      void qc.invalidateQueries({ queryKey: queryKeys.me });
    },
    // Failures render inline next to the CTA (see the destructive box below); no
    // duplicate toast - one error surface per failure. onError only remounts the
    // captcha: the verify consumed the token, so without a fresh challenge every
    // retry would fail with a stale-captcha error.
    onError: () => {
      token = null;
      capWidget?.reset();
    },
  }));

  // Step 3: provision the proxy key. Separate request from step 1, so a backend
  // outage here leaves the account intact and is shown as a retryable notice.
  // Reuses the member regenerate endpoint (create-or-replace).
  const createSubscription = createMutation(() => ({
    mutationFn: async () => {
      // Persist the chosen mode to the account (best-effort) BEFORE issuing the
      // first key, so it lands in that mode's placement. No key exists yet, so this
      // is a plain set (no re-issue); a keyed member switches via /switch-mode.
      try {
        await apiClient.post(
          '/api/v1/account/connection-mode',
          { modeId: effectiveModeId },
          ConnectionModeResponse,
        );
      } catch {
        // Non-fatal: the first key just issues into the default mode.
      }
      return apiClient.post(
        '/api/v1/account/regenerate',
        {
          confirm: true,
          ...(locations.length >= 2
            ? { location: pickedLocation === 'auto' ? null : pickedLocation }
            : {}),
          // Sealed by the route policy; the server refuses it in plaintext.
          ...(askCountryNow && isAnswer(countryAnswer, countryOptions)
            ? { region: countryAnswer }
            : {}),
        },
        RegenerateResponse,
      );
    },
    onSuccess: () => {
      // `account` is the prefix of the region views too: they refetch with it.
      void qc.invalidateQueries({ queryKey: queryKeys.account });
      void qc.invalidateQueries({ queryKey: queryKeys.accountUsage });
      void qc.invalidateQueries({ queryKey: queryKeys.nodeStatus });
      scrollToKeyPending = true;
      toast.success(t('get.createSubToastTitle'), {
        description: t('get.createSubToastBody'),
      });
    },
    // Failures render inline next to the CTA; no duplicate toast.
  }));

  // A 503 "no proxy server available" is retryable and not the user's fault, so
  // we soften the copy and point them at /account for later.
  let subErrorIsUnavailable = $derived(
    createSubscription.error instanceof ApiCallError &&
      createSubscription.error.payload.error.code === 'backend.unavailable',
  );

  // The pass's display URL (empty until a key exists).
  let subUrl = $derived(
    subscription ? subscriptionDisplayUrl(subscription.subToken, subscription.url) : '',
  );

  // Censored-country onboarding: the server says this request's country is on
  // the list, so the main link may be blocked there. The suggestion offers a
  // mirror link (opt-in) and, once there is one, the member picks which link
  // their app gets: the pass and the app list follow the pick (each app in its
  // own format). Page state only; nothing about the country or the pick is
  // stored.
  // The member's own stored answer wins over this request's country: one who
  // said "Somewhere else" is not told their country blocks the main link.
  let keyChoice = $derived(keyRegion.data?.applies ? keyRegion.data.choice : null);
  let suggestCountry = $derived(
    suggestionCountry({
      geoCountry: account.data?.geoCountry,
      geoCountryCensored: account.data?.geoCountryCensored,
      storedChoice: keyChoice,
    }),
  );
  // Where picking a Privacy mode warns. The answer picked above counts at once;
  // a Privacy pick hides the question but keeps the answer.
  let warnCountry = $derived(
    privacyWarningCountry({
      answer: subscription ? '' : countryAnswer,
      view: subscription ? keyRegion.data : signupRegion.data,
      geoCountry: account.data?.geoCountry,
      geoCountryCensored: account.data?.geoCountryCensored,
    }),
  );
  // Which App Store an iPhone here uses (ConnectClient).
  let appCountry = $derived(
    memberCountry({ geoCountry: account.data?.geoCountry, storedChoice: keyChoice }),
  );
  // The confirm dialog behind "Trouble connecting?"'s other mode.
  let modeSwitcher = $state<ReturnType<typeof ConnectionModeSwitcher>>();
  let suggestMirror = $derived(
    !!subscription &&
      mirrorSuggested({
        geoCountry: account.data?.geoCountry,
        geoCountryCensored: account.data?.geoCountryCensored,
        storedChoice: keyChoice,
        mirrorsEnabled: config.data?.mirrorsEnabled,
        rawConfig: rawConfigFirst,
      }),
  );
  let keyMirrors = $derived(subscription ? mirrorLinks(subscription.mirrors, subUrl) : []);
  let pickedLink = $state<string | null>(null);
  let keyLink = $derived(suggestMirror ? chosenLink(subUrl, keyMirrors, pickedLink) : subUrl);
  // The picked mirror's entry (its formats): each app imports it in its own.
  let keyMirror = $derived(
    keyLink !== subUrl
      ? (subscription?.mirrors.find((m) => m.publicUrl === keyLink) ?? null)
      : null,
  );

  // Step numbers in the visitor's own digits (Persian and Arabic included).
  const stepNumber = $derived(new Intl.NumberFormat(getLocale()));
  const STEP_LABELS = $derived([
    t('get.progress.step1'),
    t('get.progress.step2'),
    t('get.progress.step3'),
  ]);
</script>

<div class="mx-auto max-w-3xl space-y-8">
  <header>
    <h1
      class="text-[clamp(34px,4vw,46px)] font-bold leading-[1.05] tracking-[-0.03em] rtl:tracking-normal"
    >
      {t('get.title')}
    </h1>
  </header>

  <!-- Guided-flow progress: ① Create account → ② Save your number → ③ Get
       connected. Always visible - it IS the page's map. -->
  <nav aria-label={t('get.progressAria')}>
    <!-- Three ruled steps: the rule turns green once a step is reached. -->
    <ol class="grid grid-cols-3 gap-3 sm:gap-6">
      {#each STEP_LABELS as label, i (label)}
        {@const n = i + 1}
        {@const done = currentStep > n}
        {@const current = currentStep === n}
        <li
          class="border-t-2 pt-3 {done || current ? 'border-primary' : 'border-border'}"
          aria-current={current ? 'step' : undefined}
        >
          <span class="flex items-center gap-1.5 font-display font-bold text-primary tabular-nums">
            {stepNumber.format(n)}
            {#if done}<Check class="size-4" aria-hidden="true" />{/if}
          </span>
          <span
            class="mt-0.5 block text-sm leading-snug sm:text-[15px] {current
              ? 'font-bold text-foreground'
              : 'text-muted-foreground'}"
          >
            {label}
          </span>
        </li>
      {/each}
    </ol>
  </nav>

  {#if me.isPending && !created}
    <!-- Mirrors the step-1 panel so a signed-in visitor never sees the
         create-account form flash before their key/setup view. -->
    <div class="panel space-y-5">
      <Skeleton class="h-6 w-40" />
      <Skeleton class="h-16 w-full rounded-lg" />
      <Skeleton class="h-11 w-full rounded-md" />
      <Skeleton class="mx-auto h-3 w-3/4" />
    </div>
  {:else if currentStep === 1}
    <!-- STEP 1: create account (no proxy server required). As wide as the
         progress row, the skeleton and step 3, so nothing moves between them. -->
    <div class="panel space-y-5">
      <h2 class="text-xl font-bold leading-tight">{t('get.step1Title')}</h2>

      {#if showChooser && config.data}
        <div class="space-y-2">
          <p class="text-sm text-muted-foreground">{t('get.chooseBackend')}</p>
          <!-- One radio per ENABLED backend (N-backend, no hardcoded pair). The
               built-in blurbs cover the shipped ids; an unknown id simply has
               no sub-caption. -->
          <div
            role="radiogroup"
            aria-label={t('get.backendAria')}
            class="grid grid-cols-1 gap-2.5 {chooserBackends.length > 1 ? 'sm:grid-cols-2' : ''}"
          >
            {#each chooserBackends as b (b.id)}
              {@const active = chosenBackend === b.id}
              {@const blurb =
                b.id === 'remnawave'
                  ? t('get.backendMultiProtocol')
                  : b.id === 'outline'
                    ? t('get.backendShadowsocks')
                    : ''}
              <button
                type="button"
                role="radio"
                aria-checked={active}
                tabindex={active ? 0 : -1}
                onclick={() => (chosenBackend = b.id)}
                onkeydown={chooserKeydown}
                class="rounded-sm border-2 p-4 text-start transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background {active
                  ? 'border-primary bg-background'
                  : 'border-border/70 hover:border-primary/50'}"
              >
                <div class="font-bold text-foreground">{b.label}</div>
                {#if blurb}
                  <div class="mt-0.5 text-sm text-muted-foreground">{blurb}</div>
                {/if}
              </button>
            {/each}
          </div>
        </div>
      {/if}

      <!-- The captcha config comes from /api/v1/config; without it the widget
           would render with an empty site key and fail opaquely. Surface the
           load failure with a retry instead of a silent dead-end. -->
      {#if config.isError}
        <div class="space-y-2">
          <InlineError message={apiErrorMessage(config.error)} />
          <Button variant="outline" size="sm" onclick={() => config.refetch()}>
            {t('common.retry')}
          </Button>
        </div>
      {:else if !config.data}
        <div
          class="flex min-h-11 items-center rounded-sm border border-border px-3 text-sm text-muted-foreground"
          role="status"
        >
          {t('common.loading')}
        </div>
      {:else}
        <CapWidget
          bind:this={capWidget}
          apiEndpoint={captchaEndpoint}
          siteKey={captchaSiteKey}
          onVerify={(t) => (token = t || null)}
        />
      {/if}

      {#if createAccount.error}
        <InlineError message={apiErrorMessage(createAccount.error)} />
      {/if}

      {#if referralsEnabled}
        <div class="space-y-1.5">
          <label
            for="referral-code"
            class="flex items-center justify-between text-sm text-muted-foreground"
          >
            <span>{t('referral.fieldLabel')}</span>
          </label>
          <input
            id="referral-code"
            type="text"
            bind:value={referralInput}
            placeholder={t('referral.fieldPlaceholder')}
            autocomplete="off"
            spellcheck="false"
            class="w-full min-h-11 rounded-sm border border-border bg-well px-3 py-2 font-mono text-sm uppercase focus:outline-none focus:ring-2 focus:ring-primary"
          />
          <p class="text-sm text-muted-foreground">{t('referral.fieldHint')}</p>
        </div>
      {/if}

      <Button
        onclick={() => createAccount.mutate()}
        disabled={createAccount.isPending || !token}
        size="lg"
        class="w-full"
      >
        {createAccount.isPending ? t('common.working') : t('get.createAccount')}
      </Button>

      <p class="text-sm text-muted-foreground">
        {#if deviceLimitsShown(config.data)}
          {t('get.freeAccountNote', { days: freeDays, devices: freeDevicesLabel })}
        {:else}
          {t('get.freeAccountNoteNoDevices', { days: freeDays })}
        {/if}
      </p>

      <p class="text-sm text-muted-foreground">
        {t('get.haveAccountPrefix')}
        <Link href="/login" class="link-brand text-foreground">{t('nav.signIn')}</Link>.
      </p>
    </div>
  {:else if currentStep === 2}
    <!-- STEP 2: save the account number. The blocking reveal modal does the
         work; once it closes, the (skippable) passkey offer completes the
         "secure your account" step. -->
    {#if showPasskeyPrompt && !revealOpen && passkeySupported}
      <!-- One centered column: the offer and "Not now" share a width. -->
      <div class="mx-auto w-full max-w-md space-y-3">
        <PasskeyManager showList={false} centered onEnrolled={() => (showPasskeyPrompt = false)} />
        <Button
          variant="outline"
          size="lg"
          class="w-full"
          onclick={() => (showPasskeyPrompt = false)}
        >
          {t('passkey.notNow')}
        </Button>
      </div>
    {/if}
  {:else if account.isPending && !subscription}
    <!-- STEP 3 loading: mirror the panel so the create-key UI doesn't flash
         for a signed-in member whose key is still loading. -->
    <div class="panel space-y-5">
      <Skeleton class="h-6 w-40" />
      <Skeleton class="h-24 w-full rounded-lg" />
      <Skeleton class="h-11 w-full rounded-md" />
    </div>
  {:else if !subscription}
    <!-- STEP 3 (pre-key): the key panel holds ONLY the free action; the
         optional membership section is a separate block below it. -->
    <div class="space-y-6">
      <div id="step-3" class="panel scroll-mt-24 space-y-5">
        <div class="space-y-1.5">
          <h2 class="text-xl font-bold leading-tight">{t('get.step3Title')}</h2>
          <p class="text-[15px] text-muted-foreground">{t('get.step3Intro')}</p>
          {#if created}
            <!-- Recovery pointer for fresh sign-ups: the reveal-once number is
               volatile, so if it wasn't saved the only recourse is rotating to
               a fresh (re-revealed) number on /account. -->
            <p class="text-sm text-muted-foreground">
              {t('get.lostNumberHint')}
              <Link href="/account" class="link-brand text-foreground">
                {t('get.lostNumberLinkLabel')}
              </Link>.
            </p>
          {/if}
        </div>

        <!-- Where they connect from comes first: the answer re-runs the mode
             and location suggestion below it (Admin → Connection modes →
             Country preferences). -->
        {#if askCountryNow}
          <CountryQuestion
            id="get-account-country"
            options={countryOptions}
            bind:value={countryAnswer}
            help={t('region.signupHelp')}
            prefilled={!!countryPrefill && countryAnswer === countryPrefill}
            invalid={countryInvalid}
            disabled={createSubscription.isPending}
          />
        {/if}

        <!-- Delivery focus - flat (the step panel is the surface). Before the
           first key it's a local pref that shapes issuance; once a key exists
           it re-issues via the confirm modal, exactly like /account. -->
        <ConnectionModeSwitcher
          modes={memberModes}
          families={connectionModeFamilies}
          currentMode={account.data?.user.currentMode ?? null}
          selected={effectiveModeId}
          suggested={suggestedModeId}
          ranking={modeRanking}
          serverBacked={profileServerBacked}
          deviceCount={0}
          disabled={actionsDisabled}
          {warnCountry}
          signup
          flat
        />

        {#if locations.length >= 2}
          <LocationPicker
            {locations}
            bind:value={pickedLocation}
            disabled={createSubscription.isPending}
            id="get-account-location"
            recommended={effectiveFamily === 'freedom' ? (answerSuggestion?.locations ?? []) : []}
            tierSlug={account.data?.user.tier.slug ?? null}
            onSeeMembership={billingEnabled && membershipTier(config.data)
              ? revealPurchase
              : undefined}
          />
        {/if}

        {#if createSubscription.error}
          <div
            class="space-y-1 rounded-sm border border-destructive/40 bg-destructive/10 px-3 py-2 text-[15px] text-destructive"
          >
            <p>{apiErrorMessage(createSubscription.error)}</p>
            {#if subErrorIsUnavailable}
              <p class="text-sm text-muted-foreground">
                {t('get.subErrorSafePrefix')}
                <Link href="/account" class="link-brand text-foreground">
                  {t('get.manageLinkLabel')}
                </Link>
                {t('get.subErrorSafeSuffix')}
              </p>
            {/if}
          </div>
        {/if}

        <Button
          onclick={() => void createFirstKey()}
          disabled={createSubscription.isPending || countryViewLoading}
          size="lg"
          class="w-full"
        >
          <KeyRound class="size-4" />
          {createSubscription.isPending
            ? t('account.creating')
            : t(isCurrentMember ? 'account.createSub' : 'get.createFreeSub')}
        </Button>
      </div>

      {#if !isCurrentMember}
        <!-- Membership, SEPARATE from key creation (inside the panel it read
             as a required checkout step). The comparison states what both
             plans include; the purchase form renders only after the Upgrade
             CTA. Grants land pre-key (both paths are userId-bound and patch
             user.tierId immediately), so a redeem or checkout before "Get my
             free key" issues the first key straight on the member tier; a
             successful redeem flips isCurrentMember and hides this whole
             section. Paid checkout returns to /account?order=…, which also
             offers first-key create. -->
        {#if billingEnabled && membershipTier(config.data)}
          <!-- Billing on: the membership block, its payment form opening below
               it in place, the gift-code redeem inside it. -->
          <MembershipSpotlight onUpgrade={revealPurchase}>
            <RedeemCode titleKey="get.redeemTitle" descriptionKey="get.redeemBody" flat />
          </MembershipSpotlight>
          {#if showPurchase}
            <div id="get-upgrade" class="panel scroll-mt-24">
              <UpgradeMembership mode="upgrade" currentTierSlug={account.data?.user.tier.slug} />
            </div>
          {/if}
        {:else}
          <div class="panel space-y-5">
            <TierComparison
              currentTierSlug={account.data?.user.tier.slug ?? 'free'}
              titleKey="get.plansTitle"
              subtitleKey="get.plansSubtitle"
            />
            <div class="border-t border-border/70 pt-4">
              <RedeemCode titleKey="get.redeemTitle" descriptionKey="get.redeemBody" flat />
            </div>
          </div>
        {/if}
      {/if}
    </div>
  {:else}
    <!-- STEP 3 (key issued): the setup, then the pass. This is the flow's destination. -->
    <div id="get-key" class="scroll-mt-24 space-y-6">
      {#if suggestMirror && suggestCountry}
        <!-- Before the steps: it says the main link may be blocked here, and the
             link it lets the member pick is the one the app buttons add. -->
        <MirrorSuggestion
          mirrors={keyMirrors}
          geoCountry={suggestCountry}
          askCountry={config.data?.countryQuestion === true}
          subscriptionUrl={subUrl}
          link={keyLink}
          onPick={(url) => (pickedLink = url)}
        />
      {/if}
      {#if subscription.noServers}
        <!-- Nothing below can connect until the member picks another mode. -->
        <NoServersNote href="/account" />
      {/if}
      <!-- The one thing left to do comes first: install an app, add the key,
           connect. The link itself, the help and the usage follow for whoever
           needs them. -->
      {#if rawConfigFirst}
        <!-- rawConfig mode: the steps say to enter the configuration below, so
             it comes right after them; CDN link hidden; no mirrors. -->
        <ConnectClient
          backend={subscription.backend}
          rawConfigFirst
          deviceLimited={account.data?.user.tier.deviceLimited ?? false}
          modeId={effectiveModeId}
          country={appCountry}
        />
        <RawConfig prominent />
      {:else}
        <!-- The pick reaches every app, each in its own format (Clash and
             sing-box apps get the mirror's YAML and JSON objects). -->
        <ConnectClient
          backend={subscription.backend}
          subscriptionUrl={subUrl}
          mirror={keyMirror}
          deviceLimited={account.data?.user.tier.deviceLimited ?? false}
          modeId={effectiveModeId}
          country={appCountry}
        />
      {/if}
      <SubscriptionHero
        backendLabel={backendEntry(config.data?.backends, subscription.backend)?.label}
        accessKeyOnly={backendEntry(config.data?.backends, subscription.backend)?.capabilities
          .accessKeyOnly}
        subscriptionUrl={keyLink}
        linkLabel={keyLink !== subUrl ? t('hero.urlLabelMirror') : undefined}
        status={subscription.status}
        tierName={account.data?.user.tier.name ?? accountTier?.name ?? ''}
        backend={subscription.backend}
        hideUrl={rawConfigFirst}
        nodeOnline={nodeStatus.data && !subscription.noServers
          ? (nodeStatus.data.node?.online ?? null)
          : undefined}
        nodeLocationLabel={nodeStatus.data?.node?.location?.label ??
          subscription.location?.label ??
          null}
        nodeLocationCode={nodeStatus.data?.node?.location?.code ??
          subscription.location?.code ??
          null}
        nodeLabel={nodeStatus.data?.node?.label ?? null}
        nodeLoad={nodeStatus.data ? (nodeStatus.data.node?.load ?? null) : undefined}
        nodeRelay={nodeStatus.data?.node?.relay ?? null}
      />
      {#if !rawConfigFirst}
        <!-- Right under the pass it fixes (rawConfig modes get no public mirrors). -->
        <MirrorHelp
          mirrors={subscription.mirrors}
          geoCountry={account.data?.geoCountry}
          subscriptionUrl={subUrl}
          available={config.data?.mirrorsEnabled ?? false}
          askCountry={config.data?.countryQuestion === true}
          modes={memberModes}
          families={connectionModeFamilies}
          modeId={effectiveModeId}
          ranking={account.data?.suggestedModeIds}
          onTryMode={actionsDisabled || !profileServerBacked
            ? undefined
            : (id) => modeSwitcher?.switchTo(id)}
        />
      {:else}
        <RawModeHelp
          modes={memberModes}
          families={connectionModeFamilies}
          modeId={effectiveModeId}
          ranking={account.data?.suggestedModeIds}
          onTryMode={actionsDisabled || !profileServerBacked
            ? undefined
            : (id) => modeSwitcher?.switchTo(id)}
        />
      {/if}
      <!-- Only the confirm dialog behind the "try another way" button above. -->
      <ConnectionModeSwitcher
        bind:this={modeSwitcher}
        picker={false}
        modes={memberModes}
        families={connectionModeFamilies}
        currentMode={account.data?.user.currentMode ?? null}
        selected={effectiveModeId}
        serverBacked={profileServerBacked}
        deviceCount={subscription.devices.length}
        disabled={actionsDisabled}
      />
      <!-- Usage & validity beside the pass (extracted from it): what the key
           includes and how long it stays active. -->
      <UsagePanel
        trafficLimitBytes={subscription.trafficLimitBytes}
        trafficUsedBytes={subscription.trafficUsedBytes}
        expiresAt={subscription.expiresAt}
        freeTier={!isCurrentMember}
        idleDays={freeDays}
        resetStrategy={subscription.resetStrategy}
        lastResetAt={subscription.lastResetAt}
        usagePoints={usage.data?.usage?.points}
        usageTotal={usage.data?.usage?.total}
      />
      {#if !isCurrentMember}
        <!-- What the free key includes, and what a membership adds: after the
             setup, so it never stands between a new member and connecting. -->
        <MembershipNudge />
      {/if}
      {#if !rawConfigFirst}
        <RawConfig />
      {/if}
      <p class="text-sm text-muted-foreground">
        {t('get.manageHintPrefix')}
        <Link href="/account" class="link-brand text-foreground">{t('get.manageLinkLabel')}</Link>.
      </p>
    </div>
  {/if}

  <!-- A2: one-time reveal of the freshly minted account number, in a blocking
       modal (save it, tick the box) with a beforeunload guard. Rendered outside the step panels (it overlays). -->
  {#if revealedAccountId}
    <AccountNumberReveal
      bind:open={revealOpen}
      accountId={revealedAccountId}
      onClose={() => {
        // Once acknowledged, drop the plaintext from component state so it does
        // not linger in memory after the moment has passed — and from the
        // mutation cache (its data holds the accountId for up to gcTime).
        revealedAccountId = null;
        createAccount.reset();
      }}
    />
  {/if}

  {#if config.data?.site?.supportEmail}
    <p class="text-center text-sm text-muted-foreground">
      {t('support.getAccountLine')}
      <a class="link-brand text-foreground" href="mailto:{config.data.site.supportEmail}">
        {config.data.site.supportEmail}
      </a>
    </p>
  {/if}
</div>
