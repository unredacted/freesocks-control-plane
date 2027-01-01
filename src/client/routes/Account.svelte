<script lang="ts">
  import { untrack } from 'svelte';
  import { MediaQuery } from 'svelte/reactivity';
  import { z } from 'zod';
  import { Card, CardHeader, CardTitle, CardContent } from '@client/components/ui/card';
  import * as Tabs from '@client/components/ui/tabs';
  import { Button } from '@client/components/ui/button';
  import { Skeleton } from '@client/components/ui/skeleton';
  import SubscriptionHero from '../components/SubscriptionHero.svelte';
  import NoServersNote from '../components/NoServersNote.svelte';
  import UdpUnavailableNote from '../components/UdpUnavailableNote.svelte';
  import BundleUnavailableNote from '../components/BundleUnavailableNote.svelte';
  import AppNoticeHint from '../components/AppNoticeHint.svelte';
  import UsagePanel from '../components/UsagePanel.svelte';
  import KeyLocationGlobe from '../components/KeyLocationGlobe.svelte';
  import SectionHead from '../components/SectionHead.svelte';
  import MirrorHelp from '../components/MirrorHelp.svelte';
  import ReturnQuestion from '../components/ReturnQuestion.svelte';
  import { readLastAsked, shouldAskReturning } from '../lib/returnQuestion';
  import RawModeHelp from '../components/RawModeHelp.svelte';
  import AdvancedSettings from '../components/AdvancedSettings.svelte';
  import RawConfig from '../components/RawConfig.svelte';
  import InlineError from '../components/InlineError.svelte';
  import GiftCodes from '../components/GiftCodes.svelte';
  import GiftRevealModal from '../components/GiftRevealModal.svelte';
  import PasskeyManager from '../components/PasskeyManager.svelte';
  import ConnectionModeSwitcher from '../components/ConnectionModeSwitcher.svelte';
  import ConnectionRegion from '../components/ConnectionRegion.svelte';
  import { connectionModePref } from '../lib/connectionModePref.svelte';
  import { FALLBACK_CONNECTION_MODE, resolveEffectiveModeId } from '../lib/connectionMode';
  import { availableOn } from '../lib/connectionModeGroups';
  import { modeNames } from '../lib/connectionModeCopy';
  import { backendEntry, enabledBackends } from '../lib/backends';
  import MembershipCallout from '../components/MembershipCallout.svelte';
  import RegenerateModal from '../components/RegenerateModal.svelte';
  import RevokeDeviceModal from '../components/RevokeDeviceModal.svelte';
  import SwitchBackendModal from '../components/SwitchBackendModal.svelte';
  import SwitchServerModal from '../components/SwitchServerModal.svelte';
  import ReportIssueModal from '../components/ReportIssueModal.svelte';
  import UpgradeMembership from '../components/UpgradeMembership.svelte';
  import MemberImpact from '../components/MemberImpact.svelte';
  import DonateCard from '../components/DonateCard.svelte';
  import Heart from '@lucide/svelte/icons/heart';
  import AccountNumberReveal from '../components/AccountNumberReveal.svelte';
  import RotateAccountIdModal from '../components/RotateAccountIdModal.svelte';
  import DeleteAccountModal from '../components/DeleteAccountModal.svelte';
  import Trash2 from '@lucide/svelte/icons/trash-2';
  import { clearMemberStateAfterDeletion } from '../lib/accountDeletion';
  import ConnectClient from '../components/ConnectClient.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import { getLocale, t } from '../lib/i18n/index.svelte';
  import { formatDate } from '../lib/i18n/format';
  import RedeemCode from '../components/RedeemCode.svelte';
  import ReferralsCard from '../components/ReferralsCard.svelte';
  import RotateCcw from '@lucide/svelte/icons/rotate-ccw';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import LogOut from '@lucide/svelte/icons/log-out';
  import Smartphone from '@lucide/svelte/icons/smartphone';
  import ArrowLeftRight from '@lucide/svelte/icons/arrow-left-right';
  import Loader2 from '@lucide/svelte/icons/loader-2';
  import KeyRound from '@lucide/svelte/icons/key-round';
  import Hash from '@lucide/svelte/icons/hash';
  import Copy from '@lucide/svelte/icons/copy';
  import Check from '@lucide/svelte/icons/check';
  import { copyText, subscriptionDisplayUrl } from '../lib/utils';
  import { apiClient, ApiCallError } from '../lib/api';
  import { apiErrorMessage } from '../lib/errors';
  import { tierText } from '../lib/tierCopy';
  import { clearSessionKey, popUnavailable } from '../lib/pop';
  import { deviceLimitsShown } from '../lib/tiers';
  import { memberCountry } from '../lib/mirrorSuggestion';
  import LocationPicker from '../components/LocationPicker.svelte';
  import SwitchLocationModal from '../components/SwitchLocationModal.svelte';
  import { locationOpenTo, shortPlace } from '../lib/locations';
  import MapPin from '@lucide/svelte/icons/map-pin';
  import {
    accountQuery,
    accountUsageQuery,
    billingOrderQuery,
    configQuery,
    connectionRegionQuery,
    nodeStatusQuery,
    telemetryContextQuery,
    queryKeys,
  } from '../lib/queries';
  import { ownCountryOf } from '../lib/countries';
  import { privacyWarningCountry } from '../lib/privacyWarning';
  import { sealingEnabled } from '../lib/hpke';
  import { router } from '../stores/router.svelte';
  import BankPaymentNotice from '../components/BankPaymentNotice.svelte';
  import DirectPaymentPanel from '../components/DirectPaymentPanel.svelte';
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { AccountIdRevealResponse } from '../../shared/contracts/subscription';
  import {
    ConnectionModeResponse,
    RefreshMembershipResponse,
    RegenerateResponse,
    SwitchLocationResponse,
    SwitchServerResponse,
    ACCOUNT_DELETE_CONFIRM,
    AccountDeleteResponse,
    type AccountDeleteRequest,
  } from '../../shared/contracts/account';
  import type { SwitchServerReason } from '../../shared/contracts/switchServerReasons';
  import type { ReportIssueReason } from '../../shared/contracts/issueReasons';
  import { ReportIssueResponse, type TelemetryPayload } from '../../shared/contracts/telemetry';

  const account = accountQuery();
  const config = configQuery();
  // The connection tab's two-column breakpoint (Tailwind lg).
  const wideLayout = new MediaQuery('min-width: 64rem');
  const qc = useQueryClient();

  // Usage trend: eager (fetched whenever there's a subscription) so it renders by
  // default under the traffic stats in the hero. Degrades to null (Outline/outage).
  const usage = accountUsageQuery(() => !!account.data?.subscription);

  // The one optional question for a member back on a key unused for two weeks.
  // Judged here, from the usage graph the page loads anyway (lib/returnQuestion.ts).
  const askReturning = $derived(
    shouldAskReturning({
      enabled: config.data?.returnQuestion,
      canSeal: sealingEnabled(),
      locale: getLocale(),
      status: account.data?.subscription?.noServers
        ? undefined
        : account.data?.subscription?.status,
      issuedAt: account.data?.subscription?.issuedAt,
      points: usage.data?.usage?.points,
      lastAsked: readLastAsked(),
      now: Date.now(),
    }),
  );
  let connectionHelp = $state<ReturnType<typeof MirrorHelp>>();

  // Live node status: polled (30s) while a subscription exists so the badge in
  // the hero stays current. Degrades silently to "unknown" on error.
  const nodeStatus = nodeStatusQuery(() => !!account.data?.subscription);

  // Node-location catalog + the member's pick for the NEXT issued key. Seeded
  // from the stored server-side preference once the account view loads; 'auto'
  // = let the server pick the least-loaded node anywhere.
  let locations = $derived(config.data?.locations ?? []);
  let pickedLocation = $state('auto');
  let locationSeeded = false;
  $effect(() => {
    if (!locationSeeded && account.data && config.data) {
      locationSeeded = true;
      const stored = account.data.preferredLocation;
      const entry = stored ? locations.find((l) => l.code === stored) : undefined;
      // A stored pick the tier can no longer use (a lapsed membership) reads as
      // Automatic: the server would refuse it, and never places a key there.
      pickedLocation =
        entry && locationOpenTo(entry, account.data.user.tier.slug) ? entry.code : 'auto';
    }
  });
  // The member's tier: which locations it may use, and whether it may move the
  // key between them ("Switch location"; paid tiers by default).
  let tierSlug = $derived(account.data?.user.tier.slug ?? null);
  let canSwitchLocation = $derived(account.data?.user.tier.canSwitchLocation ?? false);
  // "See membership" from the location controls: the Membership tab, or
  // nothing when billing is off (the controls then show no button).
  function openMembership() {
    switchLocationOpen = false;
    regenerateOpen = false;
    activeTab = 'membership';
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  // Convenience accessor: Svelte's narrowing reads better than account.data
  // sprinkled across the template.
  let data = $derived(account.data);

  // Connection-mode (transport) catalog from public config. `available` means
  // the mode's placement pool is bound; until at least one is bound (and the
  // member has a key to re-issue) the picker is a local presentation preference
  // only - choosing wouldn't change the issued node, so we skip the server round-trip.
  let connectionModes = $derived(config.data?.connectionModes ?? []);
  let connectionModeFamilies = $derived(config.data?.connectionModeFamilies ?? []);
  // The member's OWN backend decides availability: each mode's `available`
  // resolves through availableBackends before anything downstream consumes it,
  // so the picker/gates never show Remnawave-derived availability to an
  // Outline member (or vice versa).
  let memberModes = $derived(
    connectionModes.map((m) => ({
      ...m,
      available: availableOn(m, data?.subscription?.backend ?? null),
    })),
  );
  let defaultModeId = $derived(
    connectionModes.find((m) => m.isDefault)?.id ??
      connectionModes[0]?.id ??
      FALLBACK_CONNECTION_MODE,
  );
  let profileServerBacked = $derived(!!data?.subscription && memberModes.some((m) => m.available));

  // Delivery emphasis. Server-backed → the member's server-side mode is
  // authoritative (localStorage is just an optimistic bridge); otherwise the
  // local device-only choice wins, then the server's country suggestion, else default.
  // Also opened from "Trouble connecting?", which suggests one other mode.
  let modeSwitcher = $state<ReturnType<typeof ConnectionModeSwitcher>>();
  let effectiveModeId = $derived(
    resolveEffectiveModeId({
      serverBacked: profileServerBacked,
      connectionModeId: data?.user.connectionModeId,
      pref: connectionModePref(),
      suggested: data?.suggestedModeId,
      fallback: defaultModeId,
      knownIds: connectionModes.map((m) => m.id),
    }),
  );

  // The selected mode's delivery behavior (data-driven; replaces `=== 'privacy'`).
  // The account view's resolved currentMode wins when it IS the effective mode:
  // publicConfig omits admin-disabled modes, and the old catalog-only join
  // flipped a member on a disabled rawConfig mode to URL-first delivery UI.
  let rawConfigFirst = $derived(
    (data?.user.currentMode && data.user.currentMode.id === effectiveModeId
      ? data.user.currentMode.deliveryStyle
      : connectionModes.find((m) => m.id === effectiveModeId)?.deliveryStyle) === 'rawConfig',
  );

  // a11y: sonner toasts aren't reliably announced; this feeds a visually
  // hidden role="status" region so async outcomes are spoken once. Keep the
  // messages short and NEVER include the account number.
  let liveMessage = $state('');

  let regenerateOpen = $state(false);
  let switchBackendOpen = $state(false);
  let switchServerOpen = $state(false);
  let switchLocationOpen = $state(false);
  // The member's stated reason for moving servers - required before confirming,
  // and reset per open so a previous answer is never resubmitted silently.
  let switchServerReason = $state<SwitchServerReason | null>(null);
  // Report-issue dialog (records the problem, changes nothing about the key).
  let reportIssueOpen = $state(false);
  let reportIssueReason = $state<ReportIssueReason | null>(null);
  let reportIssueConnection = $state<'primary' | 'backup' | 'unsure' | null>(null);
  // Which of an address's two entries, where the app holds an encrypted and a plain one.
  let reportIssueConnectionEntry = $state<'encrypted' | 'plain' | null>(null);

  // Consent-block context (which fields + the CDN's editable prefill): fetched
  // only while one of the two dialogs that render it is open.
  const collectDiagnostics = () => sealingEnabled() && (switchServerOpen || reportIssueOpen);
  const telemetryContext = telemetryContextQuery(collectDiagnostics);
  const consentContext = $derived(sealingEnabled() ? telemetryContext.data : undefined);
  // The member's own answer to "Where are you connecting from?": both consent
  // blocks prefill it, shown and editable like every value there (never the
  // guess, never "Somewhere else"; docs/privacy.md §7). The same query as the
  // ConnectionRegion card, so no second read while that card holds it.
  const connectionRegion = connectionRegionQuery(collectDiagnostics);
  const ownCountry = $derived(ownCountryOf(connectionRegion.data));
  // Which App Store an iPhone here uses (ConnectClient): their answer (read by
  // the ConnectionRegion card, never fetched for this), else this request's.
  const appCountry = $derived(
    memberCountry({
      geoCountry: account.data?.geoCountry,
      storedChoice: connectionRegion.data?.applies ? connectionRegion.data.choice : null,
    }),
  );
  // Where picking a Privacy mode warns. The region view is the ConnectionRegion
  // card's read, like above.
  const warnCountry = $derived(
    privacyWarningCountry({
      view: connectionRegion.data,
      geoCountry: data?.geoCountry,
      geoCountryCensored: data?.geoCountryCensored,
    }),
  );
  // Which backend is the user about to switch TO when they confirm. Computed
  // at button-click time from `switchTargets` so the modal can render the
  // right "from X to Y" copy even after the mutation lands and the account
  // query updates `data.subscription.backend` to the new value.
  let pendingSwitchTarget = $state<string | null>(null);

  // 401 from /api/v1/account means the cookie session is missing or expired;
  // bounce to the account-number sign-in form (no OIDC anymore). The once-flag
  // keeps refetch-error churn from re-firing the navigation. EXCEPTION: a
  // PoP-broken browser (Workers blocked) fails every signed request under
  // POP_REQUIRED — bouncing to login would loop (login also fails there), so
  // render the distinct browser-support error instead.
  let popBroken = $state(false);
  let redirectedToLogin = false;
  $effect(() => {
    const err = account.error;
    if (!redirectedToLogin && err instanceof ApiCallError && err.status === 401) {
      if (popUnavailable()) {
        popBroken = true;
        return;
      }
      redirectedToLogin = true;
      // Signal WHY they landed on the sign-in form (session gone/expired) so it
      // isn't a silent, anxiety-inducing bounce for a surveillance-wary user.
      router.navigate('/login?expired=1');
    }
  });

  // Post-payment return: the processor sends the member back to
  // /account?order=<ref>. Poll the order until a terminal status; on 'paid',
  // refresh entitlement (account + me) and clear the param. The only polling
  // query in the SPA - crypto 'confirming' can take minutes (refetchInterval).
  let orderRef = $derived(router.searchParams.get('order'));
  // Gift codes minted after the buyer left the return page (a slow crypto
  // confirmation, a top-up, an operator's grant) arrive via the account view
  // instead: poll that order the same way so the one-time reveal opens on this
  // visit. The URL's ?order= wins when present.
  let pendingGiftRef = $derived(account.data?.pendingGiftOrderRef ?? null);
  let pollRef = $derived(orderRef ?? pendingGiftRef);
  const order = billingOrderQuery(() => pollRef);
  // The order last handled, so a refetch never re-fires the same reveal/toast.
  let handledRef = '';

  // --- Tabbed sections (in-page strip, ?tab= synced) ----------------------
  // The page groups into 4 tabs; the active one is reflected into the URL
  // (?tab=) via replaceState - deep-linkable + reload-safe, WITHOUT a router
  // navigation (mirrors AdminUsers' filter URL-sync), so it never disturbs the
  // billing `?order=` param or the router's scroll-restoration state. The old
  // `codes` tab (folded into Membership, now Gifts & referrals) redirects.
  type AccountTab = 'connection' | 'membership' | 'gifts' | 'security';
  const ACCOUNT_TABS: readonly string[] = ['connection', 'membership', 'gifts', 'security'];
  const initialTab = router.searchParams.get('tab');
  let activeTab = $state<AccountTab>(
    initialTab === 'codes'
      ? 'gifts'
      : initialTab && ACCOUNT_TABS.includes(initialTab)
        ? (initialTab as AccountTab)
        : 'connection',
  );
  $effect(() => {
    const url = new URL(window.location.href);
    if (activeTab === 'connection') url.searchParams.delete('tab');
    else url.searchParams.set('tab', activeTab);
    window.history.replaceState(history.state, '', url);
  });
  // Adopt a ?tab= arriving through the ROUTER while this page is already
  // mounted (e.g. the footer Donate link navigating to /account?tab=membership
  // from /account): the initial read above runs once, and the replaceState
  // write-back deliberately bypasses the router store, so this only fires on
  // a real navigation. untrack keeps activeTab out of the dependency set -
  // otherwise a manual tab switch would re-run this with the stale router
  // query and yank the user back.
  $effect(() => {
    const raw = new URLSearchParams(router.search).get('tab');
    const wanted = raw === 'codes' ? 'gifts' : raw;
    untrack(() => {
      if (wanted && ACCOUNT_TABS.includes(wanted) && wanted !== activeTab) {
        activeTab = wanted as AccountTab;
      }
    });
  });
  // Gift purchase: the buyer's OWN membership is untouched - instead the freshly
  // minted shareable codes are revealed ONCE here on return, then acknowledged.
  let giftRevealCodes = $state<string[]>([]);
  let giftRevealOpen = $state(false);
  let giftAckRef = '';
  $effect(() => {
    if (pollRef && order.data?.status === 'paid' && handledRef !== pollRef) {
      handledRef = pollRef;
      if (order.data.kind === 'gift') {
        giftAckRef = pollRef;
        giftRevealCodes = order.data.giftCodes ?? [];
        giftRevealOpen = giftRevealCodes.length > 0;
        void qc.invalidateQueries({ queryKey: queryKeys.accountCodes });
      } else {
        void qc.invalidateQueries({ queryKey: queryKeys.account });
        void qc.invalidateQueries({ queryKey: queryKeys.me });
        liveMessage = t('upgrade.paidTitle');
        toast.success(t('upgrade.paidTitle'), { description: t('upgrade.paidBody') });
      }
      // Only a checkout return carries ?order= to clear; a pending gift surfaced
      // by the account view leaves the URL (and its ?tab=) alone.
      if (orderRef) router.navigate('/account', { replace: true });
    }
  });
  async function ackGiftReveal() {
    giftRevealOpen = false;
    const ref = giftAckRef;
    giftAckRef = '';
    giftRevealCodes = [];
    if (ref) {
      // Best-effort: clear the server's transient reveal buffer now (the
      // gift-reveal sweep is the backstop if this fails).
      try {
        await apiClient.post(
          '/api/v1/account/gift-codes/ack',
          { orderRef: ref },
          z.object({ ok: z.boolean() }),
        );
      } catch {
        /* ignore */
      }
    }
    void qc.invalidateQueries({ queryKey: queryKeys.accountCodes });
    // Refresh pendingGiftOrderRef so a second unseen gift (if any) surfaces next.
    void qc.invalidateQueries({ queryKey: queryKeys.account });
  }

  // First-key create from the no-subscription empty state: persist the picked
  // connection mode BEFORE issuing, so the first key lands in that mode's
  // placement. Without a subscription the switcher above only sets a local
  // pref (serverBacked=false) the server never sees — this closes that gap,
  // mirroring GetAccount's createSubscription. Best-effort: a failure just
  // means the first key issues into the default mode.
  let persistingMode = $state(false);
  async function createFirstSub() {
    persistingMode = true;
    try {
      await apiClient.post(
        '/api/v1/account/connection-mode',
        { modeId: effectiveModeId },
        ConnectionModeResponse,
      );
    } catch {
      // Non-fatal: the first key just issues into the default mode.
    } finally {
      persistingMode = false;
    }
    regenerate.mutate();
  }

  // Mutation: regenerate the subscription. Invalidates ['account'] on success
  // so the SubscriptionHero re-fetches with the new URL automatically. The
  // location pick rides along when the deployment has a choice to make (≥2
  // locations); 'auto' clears the stored preference server-side.
  // `keepLocation` (the replace-key step of an account-number change) sends no
  // location pick, so the key is re-issued where the stored preference says.
  const regenerate = createMutation(() => ({
    mutationFn: (opts?: { keepLocation?: boolean }) =>
      apiClient.post(
        '/api/v1/account/regenerate',
        {
          confirm: true,
          // A tier that keeps its first location sends no pick once it has a
          // key (the server would refuse a change); the stored one applies.
          ...(!opts?.keepLocation &&
          locations.length >= 2 &&
          (canSwitchLocation || !account.data?.subscription)
            ? { location: pickedLocation === 'auto' ? null : pickedLocation }
            : {}),
        },
        RegenerateResponse,
      ),
    onSuccess: () => {
      regenerateOpen = false;
      void qc.invalidateQueries({ queryKey: queryKeys.account });
      // Keep the usage graph in step with the traffic counter (same cadence).
      void qc.invalidateQueries({ queryKey: queryKeys.accountUsage });
      // The raw-config viewer reads a SEPARATE query key; invalidate it too so it
      // re-fetches the newly-issued config instead of showing the previous one.
      void qc.invalidateQueries({ queryKey: queryKeys.subscriptionContent });
      // The new key may live on a different node/location.
      void qc.invalidateQueries({ queryKey: queryKeys.nodeStatus });
      liveMessage = t('account.regenSuccessTitle');
      toast.success(t('account.regenSuccessTitle'), {
        description: t('account.regenSuccessBody'),
      });
    },
    onError: (err) => {
      liveMessage = t('account.regenFailedTitle');
      toast.error(t('account.regenFailedTitle'), { description: apiErrorMessage(err) });
    },
  }));

  // Mutation: move this key to a different server, same connection mode. The
  // server prefers an in-place move (URL, traffic counter and devices all
  // survive) and only re-issues when it has to cross backends — either way the
  // saved subscription URL is unchanged, so there is nothing to re-import.
  const switchServer = createMutation(() => ({
    mutationFn: (telemetry: TelemetryPayload | null) => {
      if (!switchServerReason) throw new Error('No reason selected');
      return apiClient.post(
        '/api/v1/account/switch-server',
        {
          reason: switchServerReason,
          confirm: true,
          ...(telemetry ? { telemetry } : {}),
        },
        SwitchServerResponse,
      );
    },
    onSuccess: () => {
      switchServerOpen = false;
      switchServerReason = null;
      void qc.invalidateQueries({ queryKey: queryKeys.account });
      void qc.invalidateQueries({ queryKey: queryKeys.accountUsage });
      // The raw-config viewer reads a separate key; the config now names a
      // different server.
      void qc.invalidateQueries({ queryKey: queryKeys.subscriptionContent });
      void qc.invalidateQueries({ queryKey: queryKeys.nodeStatus });
      liveMessage = t('switchServer.done');
      toast.success(t('switchServer.done'), { description: t('switchServer.point1') });
    },
    onError: (err) => {
      liveMessage = t('switchServer.failed');
      toast.error(t('switchServer.failed'), { description: apiErrorMessage(err) });
    },
  }));

  // Mutation: move this key to another location (members by default), keeping
  // the subscription URL. The location becomes the stored pick.
  const switchLocation = createMutation(() => ({
    mutationFn: (code: string) =>
      apiClient.post(
        '/api/v1/account/switch-location',
        { location: code, confirm: true },
        SwitchLocationResponse,
      ),
    onSuccess: (_res, code) => {
      switchLocationOpen = false;
      pickedLocation = code;
      void qc.invalidateQueries({ queryKey: queryKeys.account });
      void qc.invalidateQueries({ queryKey: queryKeys.accountUsage });
      void qc.invalidateQueries({ queryKey: queryKeys.subscriptionContent });
      void qc.invalidateQueries({ queryKey: queryKeys.nodeStatus });
      const label = locations.find((l) => l.code === code)?.label ?? code;
      liveMessage = t('switchLocation.done', { location: label });
      toast.success(t('switchLocation.done', { location: label }), {
        description: t('switchServer.point1'),
      });
    },
    onError: (err) => {
      liveMessage = t('switchLocation.failed');
      toast.error(t('switchLocation.failed'), { description: apiErrorMessage(err) });
    },
  }));

  // Mutation: report a connection problem. Records the reason (+ optional
  // consented network context) and changes nothing about the key.
  const reportIssue = createMutation(() => ({
    mutationFn: (telemetry: TelemetryPayload | null) => {
      if (!reportIssueReason) throw new Error('No reason selected');
      return apiClient.post(
        '/api/v1/account/report-issue',
        {
          reason: reportIssueReason,
          ...(reportIssueConnection ? { connection: reportIssueConnection } : {}),
          ...(reportIssueConnection && reportIssueConnectionEntry
            ? { connectionEntry: reportIssueConnectionEntry }
            : {}),
          ...(telemetry ? { telemetry } : {}),
        },
        ReportIssueResponse,
      );
    },
    onSuccess: () => {
      reportIssueOpen = false;
      reportIssueReason = null;
      reportIssueConnection = null;
      reportIssueConnectionEntry = null;
      liveMessage = t('report.done');
      toast.success(t('report.done'), { description: t('report.doneBody') });
    },
    onError: (err) => {
      liveMessage = t('report.failed');
      toast.error(t('report.failed'), { description: apiErrorMessage(err) });
    },
  }));

  // Mutation: switch the subscription to the peer backend. The server picks
  // the matching tier (same membership type, opposite backend) and tombstones
  // the old subscription with a 24h grace window. We invalidate account so
  // the SubscriptionHero re-renders with the new URL + backend badge.
  const switchBackend = createMutation(() => ({
    mutationFn: () => {
      if (!pendingSwitchTarget) throw new Error('No target backend selected');
      return apiClient.post(
        '/api/v1/account/switch-backend',
        { backend: pendingSwitchTarget, confirm: true },
        z.object({
          subscriptionUrl: z.string(),
          shortUuid: z.string(),
          backend: z.enum(['remnawave', 'outline']),
          tier: z.object({
            slug: z.string(),
            name: z.string(),
            monthlyTrafficGb: z.number(),
            deviceLimit: z.number(),
          }),
          // Nullable: null when there was no live previous subscription
          // to tombstone (e.g. a rapid double-switch). Suppress the
          // "24h grace" toast detail in that case rather than telling
          // the user about a window that may not apply.
          oldSubscriptionDeletedAt: z.string().nullable(),
        }),
      );
    },
    onSuccess: (result) => {
      switchBackendOpen = false;
      pendingSwitchTarget = null;
      void qc.invalidateQueries({ queryKey: queryKeys.account });
      // Keep the usage graph in step with the traffic counter (same cadence).
      void qc.invalidateQueries({ queryKey: queryKeys.accountUsage });
      // P2: the switch moves the user to the peer tier, so the header's `me`
      // tier label is now stale - refresh it too.
      void qc.invalidateQueries({ queryKey: queryKeys.me });
      // Re-fetch the raw-config viewer (separate key) so it shows the new backend's config.
      void qc.invalidateQueries({ queryKey: queryKeys.subscriptionContent });
      // The new key may live on a different node/location.
      void qc.invalidateQueries({ queryKey: queryKeys.nodeStatus });
      liveMessage = t('account.switchSuccessTitle', { tier: tierText(result.tier.name) });
      // The backend switch carries the subToken forward — same fronted URL,
      // now serving the new backend's config; nothing to re-import.
      toast.success(t('account.switchSuccessTitle', { tier: tierText(result.tier.name) }), {
        description: t('account.switchSuccessBody'),
      });
    },
    onError: (err) => {
      liveMessage = t('account.switchFailedTitle');
      toast.error(t('account.switchFailedTitle'), { description: apiErrorMessage(err) });
    },
  }));

  // Mutation: revoke one HWID device (frees a slot under the tier's device cap
  // without a full regenerate). Confirmation-gated; the server verifies the
  // hwid belongs to this member's key.
  let revokeTargetHwid = $state<string | null>(null);
  let revokeDeviceOpen = $state(false);
  const revokeDevice = createMutation(() => ({
    mutationFn: () => {
      if (!revokeTargetHwid) throw new Error('No device selected');
      return apiClient.post(
        '/api/v1/account/devices/revoke',
        { hwid: revokeTargetHwid },
        z.object({ ok: z.literal(true) }),
      );
    },
    onSuccess: () => {
      revokeDeviceOpen = false;
      revokeTargetHwid = null;
      void qc.invalidateQueries({ queryKey: queryKeys.account });
      void qc.invalidateQueries({ queryKey: queryKeys.accountUsage });
      liveMessage = t('account.deviceRevokedTitle');
      toast.success(t('account.deviceRevokedTitle'), {
        description: t('account.deviceRevokedBody'),
      });
    },
    onError: (err) => {
      liveMessage = t('account.deviceRevokeFailedTitle');
      toast.error(t('account.deviceRevokeFailedTitle'), { description: apiErrorMessage(err) });
    },
  }));

  const refreshMembership = createMutation(() => ({
    mutationFn: () =>
      apiClient.post('/api/v1/account/refresh-membership', {}, RefreshMembershipResponse),
    onSuccess: (result) => {
      void qc.invalidateQueries({ queryKey: queryKeys.account });
      void qc.invalidateQueries({ queryKey: queryKeys.accountUsage });
      void qc.invalidateQueries({ queryKey: queryKeys.me });
      if (result.isCurrent) {
        toast.success(t('account.refreshWelcome', { tier: tierText(result.tierName) }));
      } else {
        toast.info(t('account.refreshNoneTitle'), {
          description: t('account.refreshNoneBody'),
        });
      }
    },
    onError: (err) => {
      toast.error(t('account.refreshFailedTitle'), { description: apiErrorMessage(err) });
    },
  }));

  async function logout() {
    // P1-11: the local clear + redirect must run even if the network POST fails
    // (offline / backend down), otherwise the user is stuck on a dead session.
    try {
      await apiClient.post('/api/v1/auth/logout', {}, z.object({ ok: z.boolean() }));
    } catch {
      /* best-effort server-side revoke; the cookie clears on redirect regardless */
    } finally {
      await clearSessionKey('member').catch(() => {});
      window.location.href = '/';
    }
  }

  // One-time reveal of a freshly rotated account number. Held in volatile state
  // only, never re-fetchable (the server stores just a hash). The old number
  // stops working immediately.
  let revealedAccountId = $state<string | null>(null);
  let revealOpen = $state(false);
  let rotateConfirmOpen = $state(false);
  // "Also replace my key" in the rotate dialog: ticked by default, and ticked
  // again each time the dialog opens.
  let rotateReplaceKey = $state(true);
  // Support ID one-click copy (mirrors the Access Pass copy affordance).
  let supportIdCopied = $state(false);
  async function copySupportId(id: string) {
    if (await copyText(id)) {
      supportIdCopied = true;
      toast.success(t('common.copied'), { duration: 1500 });
      setTimeout(() => {
        supportIdCopied = false;
      }, 1500);
    } else {
      toast.error(t('common.copyFailed'));
    }
  }
  // a11y: the rotate→reveal two-modal chain leaves bits-ui's FocusScope unable to
  // restore focus (the rotate confirm button it captured has unmounted by the time
  // the reveal closes), so focus falls to <body>. Hold the trigger to refocus it.
  let rotateTriggerEl = $state<HTMLElement | null>(null);
  const rotateAccountId = createMutation(() => ({
    mutationFn: () =>
      apiClient.post('/api/v1/account/account-id/rotate', {}, AccountIdRevealResponse),
    onSuccess: (result) => {
      rotateConfirmOpen = false;
      revealedAccountId = result.accountId;
      revealOpen = true; // A2: same blocking, gated reveal as initial issuance
      // The number changed; now the key, when the member kept the box ticked.
      // Runs on the same session (rotation keeps it). A failure here shows the
      // usual regenerate error; the new number is already in place.
      if (rotateReplaceKey && account.data?.subscription) {
        regenerate.mutate({ keepLocation: true });
      }
    },
    onError: (err) => {
      liveMessage = t('account.rotateFailedTitle');
      toast.error(t('account.rotateFailedTitle'), { description: apiErrorMessage(err) });
    },
  }));

  // Account deletion (POST /api/v1/account/delete). The server locks the
  // account, signs it out everywhere and clears the cookie in that request; the
  // keys and mirrors go in the background. Here: forget what this browser kept
  // for the account and leave (the home page says it is done).
  let deleteOpen = $state(false);
  const deleteAccount = createMutation(() => ({
    mutationFn: () =>
      apiClient.post(
        '/api/v1/account/delete',
        {
          confirm: ACCOUNT_DELETE_CONFIRM,
          acknowledgePaidMembership: paidUntil !== null,
        } satisfies AccountDeleteRequest,
        AccountDeleteResponse,
      ),
    onSuccess: async () => {
      deleteOpen = false;
      qc.clear();
      await clearMemberStateAfterDeletion();
      window.location.href = '/';
    },
    onError: (err) => {
      liveMessage = t('account.deleteAccount.failedTitle');
      toast.error(t('account.deleteAccount.failedTitle'), { description: apiErrorMessage(err) });
    },
  }));

  // Compute membership state explicitly so the UI can render the right CTA.
  // States:
  //   - 'no-membership':  signed in, on the free tier (no paid entitlement).
  //   - 'active':         membership current.
  //   - 'expiring-soon':  membership ends within 14 days.
  //   - 'expired':        membership end date in the past.
  let membership = $derived(data?.user.membership ?? null);
  let expiresAt = $derived(membership?.expiresAt ? new Date(membership.expiresAt) : null);
  // A paid membership still running: the delete dialog warns that it ends now
  // (and the request acknowledges it, or the server refuses).
  let paidUntil = $derived(
    membership?.isCurrent && expiresAt && expiresAt.getTime() > Date.now()
      ? formatDate(expiresAt)
      : null,
  );
  let daysUntilExpiry = $derived(
    expiresAt ? Math.ceil((expiresAt.getTime() - Date.now()) / 86_400_000) : null,
  );
  let membershipState = $derived<'no-membership' | 'active' | 'expiring-soon' | 'expired'>(
    !membership
      ? 'no-membership'
      : !membership.isCurrent
        ? 'expired'
        : daysUntilExpiry !== null && daysUntilExpiry <= 14
          ? 'expiring-soon'
          : 'active',
  );

  // Operational account status - a DIFFERENT axis from the membership
  // (entitlement) state above. `grace`/`disabled` come from the lifecycle sweep
  // and mean the account itself is winding down; without surfacing it the user
  // would see a normal-looking dashboard while their keys are about to stop.
  let userStatus = $derived(data?.user.status ?? 'active');
  let actionsDisabled = $derived(userStatus === 'disabled');

  // Backend-switch eligibility. The button is visible only when:
  //   - both backends are enabled in app settings (the chooser-enabled
  //     condition; we don't require user-choice-enabled here because backend
  //     switching is a member-side feature distinct from free-tier picking),
  //   - the user has an active subscription,
  //   - both Remnawave and Outline are configured to serve this user's
  //     membership type (server-side: we render the button optimistically and
  //     surface a 409 toast if no peer tier exists).
  let switchTargets = $derived(
    data?.subscription
      ? enabledBackends(config.data?.backends).filter((b) => b.id !== data.subscription!.backend)
      : [],
  );
  let currentBackendEnabled = $derived(
    !!backendEntry(config.data?.backends, data?.subscription?.backend)?.enabled,
  );
  // Only when the admin lets members choose a backend (the server refuses otherwise).
  let canSwitchBackend = $derived(
    !!data?.subscription &&
      !!config.data?.backends.userChoiceEnabled &&
      currentBackendEnabled &&
      switchTargets.length > 0,
  );
  // Only offer "switch server" when it can move THIS key: the backend has to
  // support it (Outline has neither placement nor node pinning), and the server
  // says whether there is anywhere to go (a mode with one server never has, and
  // a key no app has fetched since it last moved has no server to leave yet).
  // Server-authoritative too: switchServer refuses instead of faking a move.
  let canSwitchServer = $derived(
    !!data?.subscription &&
      !!backendEntry(config.data?.backends, data?.subscription?.backend)?.capabilities
        .switchServer &&
      data.subscription.canSwitchServer !== false,
  );
  // Where the key is served from now (live node status first, else the view).
  let keyLocation = $derived(
    nodeStatus.data?.node?.location ?? data?.subscription?.location ?? null,
  );
  // "Switch location" shows for every member once there is somewhere else to
  // go and the key's backend can move keys at all; a tier that may not switch
  // gets the membership note (and "Switch server instead") from the same button.
  let showSwitchLocation = $derived(
    !!data?.subscription &&
      locations.length >= 2 &&
      !!backendEntry(config.data?.backends, data?.subscription?.backend)?.capabilities.switchServer,
  );

  // In-app renew CTA target: point the expiry/lifecycle callouts at the Membership
  // tab when self-service purchase is available, instead of the external donate
  // URL. (Review #4.)
  let billingEnabled = $derived(!!config.data?.billing?.enabled);
  // The renewal checkout offers an optional donation on top (UpgradeMembership's
  // "Add a donation"), so the callouts can say so when it is on.
  let renewWithDonation = $derived(billingEnabled && !!config.data?.billing?.donation?.enabled);
  // What the expiry/lifecycle callouts say. With self-service billing a member
  // renews in the Membership tab; without it, a donation or a membership code
  // is the only way back, and the older copy says exactly that.
  let expiringBody = $derived(
    !billingEnabled
      ? t('renew.body')
      : renewWithDonation
        ? t('renew.renewBodyDonation')
        : t('renew.renewBody'),
  );
  let expiredBody = $derived(
    !billingEnabled
      ? t('renew.body')
      : renewWithDonation
        ? t('renew.expiredRenewBodyDonation')
        : t('renew.expiredRenewBody'),
  );

  // One-time "your membership expired" banner: Login stashes a flag when the server
  // auto-downgraded a lapsed member; read + clear it once so it shows only on the
  // first /account load after that login. (Review #4.)
  let justLapsed = $state(false);
  $effect(() => {
    try {
      if (sessionStorage.getItem('fs_lapsed_downgrade') === '1') {
        sessionStorage.removeItem('fs_lapsed_downgrade');
        justLapsed = true;
      }
    } catch {
      /* storage disabled - the banner just won't show */
    }
  });

  // Pinned status band: a payment-return callout plus any lifecycle/expiry
  // callouts, grouped into one container. `hasCallout` gates that container so an
  // empty wrapper never adds phantom spacing between sections.
  let showOrderCallout = $derived(!!orderRef && order.data?.status !== 'paid');
  let pendingBankKind = $derived(account.data?.pendingBankOrderKind ?? null);
  let hasCallout = $derived(
    justLapsed ||
      showOrderCallout ||
      !!pendingBankKind ||
      userStatus === 'grace' ||
      userStatus === 'disabled' ||
      membershipState === 'expiring-soon' ||
      membershipState === 'expired',
  );
</script>

{#if account.isError && (!(account.error instanceof ApiCallError && account.error.status === 401) || popBroken)}
  <div class="max-w-4xl mx-auto py-8">
    <Card>
      <CardHeader>
        <CardTitle>{t('account.title')}</CardTitle>
      </CardHeader>
      <CardContent>
        <div class="space-y-2">
          {#if popBroken}
            <InlineError message={t('login.popBroken')} />
          {:else}
            <InlineError message={apiErrorMessage(account.error)} />
          {/if}
          <Button variant="outline" size="sm" onclick={() => account.refetch()}>
            {t('common.retry')}
          </Button>
        </div>
      </CardContent>
    </Card>
  </div>
{:else if !data}
  <!-- Skeleton placeholder while the initial fetch is in flight. Mirrors the
       three-card layout the loaded state will show, so the page doesn't
       re-flow when data arrives. -->
  <div class="max-w-4xl mx-auto py-8 space-y-6">
    <Card>
      <CardHeader class="space-y-2">
        <Skeleton class="h-6 w-48" />
        <Skeleton class="h-4 w-64" />
      </CardHeader>
      <CardContent class="space-y-2">
        <Skeleton class="h-9 w-44" />
      </CardContent>
    </Card>
    <Card>
      <CardHeader class="space-y-2">
        <Skeleton class="h-5 w-40" />
        <Skeleton class="h-3 w-56" />
      </CardHeader>
      <CardContent class="space-y-3">
        <Skeleton class="h-9 w-full" />
        <Skeleton class="h-2 w-full" />
      </CardContent>
    </Card>
  </div>
{:else}
  <div class="space-y-8">
    <div class="sr-only" role="status" aria-live="polite">{liveMessage}</div>

    <!-- Always-available overlays (portal out when closed - order-independent). -->
    <!-- One-time reveal of freshly-purchased gift codes (on return from checkout). -->
    <GiftRevealModal bind:open={giftRevealOpen} codes={giftRevealCodes} onAck={ackGiftReveal} />
    <!-- A2: one-time reveal of a freshly rotated account number. Same blocking,
         checkbox-gated modal as the initial issuance - losing the NEW number is
         equally fatal (the old one already stopped working). -->
    {#if revealedAccountId}
      <AccountNumberReveal
        bind:open={revealOpen}
        accountId={revealedAccountId}
        rotated
        onClose={() => {
          revealedAccountId = null;
          // Drop the plaintext from the mutation cache too (its data holds the
          // accountId for up to gcTime after the modal closes).
          rotateAccountId.reset();
          rotateTriggerEl?.focus();
        }}
      />
    {/if}
    <!-- Rotate confirmation: a proper Dialog, consistent with Regenerate/Switch
         (rotating invalidates the only credential - it deserves no less). -->
    <RotateAccountIdModal
      bind:open={rotateConfirmOpen}
      onCancel={() => (rotateConfirmOpen = false)}
      onConfirm={() => rotateAccountId.mutate()}
      busy={rotateAccountId.isPending}
      hasKey={!!data.subscription}
      bind:replaceKey={rotateReplaceKey}
    />
    <!-- Account deletion: typed confirm word, paid-membership warning. -->
    <DeleteAccountModal
      bind:open={deleteOpen}
      {paidUntil}
      onCancel={() => (deleteOpen = false)}
      onConfirm={() => deleteAccount.mutate()}
      busy={deleteAccount.isPending}
    />

    <!-- Page head: the title, then plan, support ID and lifecycle status on
         one quiet line; the membership upsell and sign-out sit opposite. -->
    <header class="flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1
          class="text-[clamp(34px,4vw,46px)] font-bold leading-[1.05] tracking-[-0.03em] rtl:tracking-normal"
        >
          {t('account.title')}
        </h1>
        <p
          class="mt-2.5 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[15px] text-muted-foreground"
        >
          <span>
            {t('account.tierLabel')}:
            <strong class="font-bold text-foreground">{tierText(data.user.tier.name)}</strong>
          </span>
          {#if data.user.supportId}
            <span aria-hidden="true">·</span>
            <span>
              {t('support.label')}:
              <code dir="ltr" class="font-mono text-foreground">{data.user.supportId}</code>
            </span>
          {/if}
          {#if userStatus === 'grace'}
            <span aria-hidden="true">·</span>
            <span class="font-bold text-amber-700 dark:text-amber-400">
              {t('account.statusGrace')}
            </span>
          {:else if userStatus === 'disabled'}
            <span aria-hidden="true">·</span>
            <span class="font-bold text-destructive">{t('account.statusDisabled')}</span>
          {/if}
          {#if data.user.donorSince}
            <span aria-hidden="true">·</span>
            <span
              class="inline-flex items-center gap-1.5 text-foreground"
              title={t('donate.badgeTooltip')}
            >
              <Heart class="size-3.5 text-primary" aria-hidden="true" />
              {t('donate.badge')}
            </span>
          {/if}
        </p>
      </div>
      <div class="flex flex-wrap items-center gap-3">
        {#if membershipState === 'no-membership'}
          <Button size="lg" class="text-[15px]" onclick={() => (activeTab = 'membership')}>
            {t('home.cta.getMembership')}
          </Button>
        {/if}
        <Button onclick={logout} variant="outline" size="lg" class="text-[15px]">
          <LogOut class="size-4" />
          {t('account.signOut')}
        </Button>
      </div>
    </header>

    <!-- PINNED STATUS BAND: payment-return + lifecycle + membership-expiry
         callouts, grouped tightly so they read as one band instead of piling up
         down the page. Rendered above the key because they're time-sensitive. -->
    {#if hasCallout}
      <div class="space-y-3">
        <!-- One-time "your membership expired → you're on the free tier now" banner
             after an auto-downgrade at login (Review #4). The renew CTA opens the
             Membership tab in-app. -->
        {#if justLapsed}
          <MembershipCallout
            tone="info"
            title={t('renew.expiredTitle')}
            body={t('renew.lapsedBody')}
            onCta={() => {
              justLapsed = false;
              activeTab = 'membership';
            }}
            ctaLabel={t('renew.renewCta')}
          />
        {/if}
        <!-- Post-payment confirmation (return from the processor's hosted page).
             The webhook - not this redirect - is the source of truth; we just poll. -->
        {#if showOrderCallout}
          {#if order.data?.status === 'underpaid'}
            <!-- The money arrived but short beyond the tolerance: held for the
                 operator, so point the member at support rather than "failed". -->
            <MembershipCallout
              tone="warn"
              title={t('upgrade.underpaidTitle')}
              body={t('upgrade.underpaidBody')}
            >
              {#snippet secondaryAction()}
                <button
                  type="button"
                  class="rounded-sm text-xs text-muted-foreground underline hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  onclick={() => router.navigate('/account', { replace: true })}
                >
                  {t('common.close')}
                </button>
              {/snippet}
            </MembershipCallout>
          {:else if order.isError || order.data?.status === 'failed' || order.data?.status === 'expired'}
            <MembershipCallout
              tone="error"
              title={t('upgrade.failedTitle')}
              body={t('upgrade.failedBody')}
            >
              {#snippet secondaryAction()}
                <button
                  type="button"
                  class="rounded-sm text-xs text-muted-foreground underline hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  onclick={() => router.navigate('/account', { replace: true })}
                >
                  {t('common.close')}
                </button>
              {/snippet}
            </MembershipCallout>
          {:else if order.data?.payment && (order.data.status === 'pending' || order.data.status === 'confirming')}
            <!-- Direct checkout: the payment details on our own page. -->
            <DirectPaymentPanel
              payment={order.data.payment}
              status={order.data.status}
              onRestart={() => {
                // Back to the form the buyer used: a gift was bought on the
                // gifts tab, a membership or donation on the membership tab.
                const tab = order.data?.kind === 'gift' ? 'gifts' : 'membership';
                activeTab = tab;
                router.navigate(`/account?tab=${tab}`, { replace: true });
              }}
            />
          {:else if order.data?.bankPayment}
            <BankPaymentNotice kind={order.data.kind} />
          {:else}
            <div class="rounded-xl border border-primary/30 bg-primary/5 p-4 sm:p-5">
              <p class="flex items-center gap-2 text-sm font-semibold">
                <Loader2 class="size-4 animate-spin text-primary" aria-hidden="true" />
                {t('upgrade.confirmingTitle')}
              </p>
              <p class="mt-1 text-sm text-muted-foreground">{t('upgrade.confirmingBody')}</p>
            </div>
          {/if}
        {:else if pendingBankKind}
          <!-- Back on a later visit, without the return link: a bank payment
               takes days, so keep saying it is on its way. -->
          <BankPaymentNotice kind={pendingBankKind} />
        {/if}

        <!-- Operational lifecycle (grace/disabled) - a different axis from the
             membership-entitlement callouts; both can apply. -->
        {#if userStatus === 'grace'}
          <MembershipCallout
            tone="warn"
            title={t('account.graceTitle')}
            body={billingEnabled ? t('account.graceRenewBody') : t('account.graceBody')}
            ctaUrl={config.data?.donateUrl}
            onCta={billingEnabled ? () => (activeTab = 'membership') : undefined}
            ctaLabel={billingEnabled ? t('renew.renewCta') : t('renew.donate')}
          />
        {:else if userStatus === 'disabled'}
          <MembershipCallout
            tone="error"
            title={t('account.disabledTitle')}
            body={t('account.disabledBody')}
            ctaUrl={config.data?.donateUrl}
            onCta={billingEnabled ? () => (activeTab = 'membership') : undefined}
            ctaLabel={billingEnabled ? t('renew.renewCta') : t('renew.donate')}
          />
        {/if}

        <!-- Membership-entitlement expiry. No-membership free users get no callout
             here - they lead with the Membership section below (upsell-first). -->
        {#if membershipState === 'expiring-soon' && expiresAt && daysUntilExpiry !== null}
          <MembershipCallout
            tone="warn"
            title={t('renew.expiringTitle')}
            body={expiringBody}
            ctaUrl={config.data?.donateUrl}
            onCta={billingEnabled ? () => (activeTab = 'membership') : undefined}
            ctaLabel={billingEnabled ? t('renew.renewCta') : t('renew.donate')}
          >
            {#snippet secondaryAction()}
              <!-- "Contact us" is the way to a membership code, so only where
                   there is no self-service renewal. -->
              {#if config.data?.contactUrl && !billingEnabled}
                <a
                  class="text-xs text-muted-foreground underline hover:text-foreground"
                  href={config.data.contactUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {t('renew.contact')}
                </a>
              {/if}
            {/snippet}
          </MembershipCallout>
        {/if}
        {#if membershipState === 'expired'}
          <MembershipCallout
            tone="error"
            title={t('renew.expiredTitle')}
            body={expiredBody}
            ctaUrl={config.data?.donateUrl}
            onCta={billingEnabled ? () => (activeTab = 'membership') : undefined}
            ctaLabel={billingEnabled ? t('renew.renewCta') : t('renew.donate')}
          >
            {#snippet secondaryAction()}
              {#if config.data?.contactUrl && !billingEnabled}
                <a
                  class="text-xs text-muted-foreground underline hover:text-foreground"
                  href={config.data.contactUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {t('renew.contact')}
                </a>
              {/if}
            {/snippet}
          </MembershipCallout>
        {/if}
      </div>
    {/if}

    <!-- Tabbed sections (in-page strip, ?tab= synced). Page-global chrome - the
         header, pinned status band, and confirm modals - stays OUTSIDE the tabs. -->
    <Tabs.Root bind:value={activeTab} class="gap-8">
      <div class="overflow-x-auto">
        <Tabs.List variant="line" class="min-w-max flex-nowrap">
          <Tabs.Trigger variant="line" value="connection">
            {t('account.tab.connection')}
          </Tabs.Trigger>
          <Tabs.Trigger variant="line" value="membership">
            {t('account.tab.membership')}
          </Tabs.Trigger>
          <Tabs.Trigger variant="line" value="gifts">{t('account.tab.gifts')}</Tabs.Trigger>
          <Tabs.Trigger variant="line" value="security">{t('account.tab.security')}</Tabs.Trigger>
        </Tabs.List>
      </div>

      <!-- TAB: Your connection. Two columns from lg up: the key itself (the pass
           with its actions, usage, app setup, the trouble-connecting
           disclosures and devices) on the left; how it connects (mode, region)
           and where (the location globe) on the right. Below lg, one column with
           the mode and region first, since the mode shapes what the pass shows. -->
      <Tabs.Content value="connection">
        {#if membershipState === 'no-membership'}
          <!-- A collapsed upgrade bar above the key (renders only while billing
               is on); expanding it opens the payment form in place. -->
          <div class="mb-7">
            <UpgradeMembership
              mode="upgrade"
              collapsible
              shimmer
              sectionId="upgrade-bar"
              currentTierSlug={data.user.tier.slug}
            />
          </div>
        {/if}
        <section>
          {#if data.subscription}
            {@const subUrl = subscriptionDisplayUrl(
              data.subscription.subToken,
              data.subscription.url,
              {
                dynamicAccessKey:
                  data.subscription.edgeRequired &&
                  backendEntry(config.data?.backends, data.subscription.backend)?.capabilities
                    .accessKeyOnly === true,
              },
            )}
            {@const keyLocCode =
              nodeStatus.data?.node?.location?.code ?? data.subscription.location?.code ?? null}
            {@const keyLocLabel =
              nodeStatus.data?.node?.location?.label ?? data.subscription.location?.label ?? null}
            {@const mapLocations = config.data?.locations ?? []}
            {@const showGlobe = mapLocations.some((l) => l.coords != null)}
            <div class="grid items-start gap-7 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
              <div class="min-w-0 space-y-7">
                <SubscriptionHero
                  accessKeyOnly={backendEntry(config.data?.backends, data.subscription.backend)
                    ?.capabilities.accessKeyOnly}
                  subscriptionUrl={subUrl}
                  status={data.subscription.status}
                  backend={data.subscription.backend}
                  hideUrl={rawConfigFirst}
                  nodeOnline={nodeStatus.data && !data.subscription.noServers
                    ? (nodeStatus.data.node?.online ?? null)
                    : undefined}
                  nodeLocationLabel={keyLocLabel}
                  nodeLocationCode={keyLocCode}
                  nodeLoad={nodeStatus.data ? (nodeStatus.data.node?.load ?? null) : undefined}
                  nodeRelay={nodeStatus.data?.node?.relay ?? null}
                  manualRefreshApp={data.subscription.manualRefreshApp}
                >
                  {#snippet actions()}
                    <!-- Key actions live on the pass: switch server (gentlest first -
                       the URL survives), regenerate, and switch backend when
                       eligible. No explainer text here: each action's modal
                       carries its own when-to-use-this description. -->
                    <div class="flex flex-wrap items-center gap-2">
                      {#if canSwitchServer}
                        <Button
                          onclick={() => {
                            switchServerReason = null;
                            switchServerOpen = true;
                          }}
                          disabled={regenerate.isPending ||
                            switchServer.isPending ||
                            switchBackend.isPending ||
                            actionsDisabled}
                          variant="outline"
                          size="sm"
                          class="min-h-11"
                        >
                          <RefreshCw class="size-4" />
                          {switchServer.isPending
                            ? t('switchServer.working')
                            : keyLocLabel
                              ? t('switchServer.actionIn', { location: shortPlace(keyLocLabel) })
                              : t('switchServer.action')}
                        </Button>
                      {/if}
                      {#if showSwitchLocation}
                        <!-- Shown to every member: a tier that may not switch
                             gets the membership note from the same dialog. -->
                        <Button
                          onclick={() => (switchLocationOpen = true)}
                          disabled={regenerate.isPending ||
                            switchServer.isPending ||
                            switchLocation.isPending ||
                            switchBackend.isPending ||
                            actionsDisabled}
                          variant="outline"
                          size="sm"
                          class="min-h-11"
                        >
                          <MapPin class="size-4" />
                          {switchLocation.isPending
                            ? t('switchLocation.working')
                            : t('switchLocation.action')}
                        </Button>
                      {/if}
                      <Button
                        onclick={() => (regenerateOpen = true)}
                        disabled={regenerate.isPending ||
                          switchBackend.isPending ||
                          actionsDisabled}
                        variant="outline"
                        size="sm"
                        class="min-h-11"
                      >
                        <RotateCcw class="size-4" />
                        {regenerate.isPending ? t('common.working') : t('account.regenerate')}
                      </Button>
                      <!-- No report button on the pass: reporting lives under
                           "Trouble connecting?" right below it. -->
                      {#if canSwitchBackend}
                        {#each switchTargets as target (target.id)}
                          <Button
                            onclick={() => {
                              pendingSwitchTarget = target.id;
                              switchBackendOpen = true;
                            }}
                            disabled={regenerate.isPending ||
                              switchBackend.isPending ||
                              actionsDisabled}
                            variant="outline"
                            size="sm"
                            class="min-h-11"
                          >
                            <ArrowLeftRight class="size-4" />
                            {switchBackend.isPending
                              ? t('switch.working')
                              : t('account.switchTo', { label: target.label })}
                          </Button>
                        {/each}
                      {/if}
                    </div>
                  {/snippet}
                </SubscriptionHero>
                {#if data.subscription.noServers}
                  <!-- Nothing to connect to: said instead of the node's state,
                       which can read "online" while the key names no server. -->
                  <NoServersNote />
                {:else if data.subscription.udpUnavailable}
                  <!-- A Hysteria key whose node does not serve UDP right now:
                       nothing answers it until a node serves it again. -->
                  <UdpUnavailableNote />
                {/if}
                {#if data.subscription.bundleUnavailable.length > 0}
                  <!-- An Automatic key with ways to connect no server offers
                       right now: its app uses the others meanwhile. -->
                  <BundleUnavailableNote
                    modes={modeNames(data.subscription.bundleUnavailable, connectionModes)}
                  />
                {/if}
                {#if data.subscription.appNotice}
                  <!-- An app on this key got the app notice lately (too old, or
                       its format can't carry this mode): say so right under
                       the pass, and point at the supported apps. -->
                  <AppNoticeHint notice={data.subscription.appNotice} />
                {/if}
                {#if rawConfigFirst}
                  <!-- rawConfig mode: the raw config IS the deliverable (the
                       CDN-fetched link is hidden on the pass), so it sits right
                       under the pass, before the help row, usage and the app
                       list. No public mirrors - they'd expose the config to
                       third parties. -->
                  <RawConfig prominent />
                {/if}
                <!-- Under the key, above the help it may point at. Only MirrorHelp
                     needs opening: RawModeHelp is always open, right below. -->
                <ReturnQuestion
                  ask={askReturning}
                  onHelp={rawConfigFirst ? undefined : () => connectionHelp?.show()}
                />
                {#if !rawConfigFirst}
                  <!-- Right under the pass it fixes. Always rendered outside
                       rawConfig modes: mirror AVAILABILITY is member-visible state
                       (the component shows a "not available here" note when the
                       deployment has no mirror provider). rawConfig modes get no
                       public mirrors: they'd expose the config to third parties. -->
                  <MirrorHelp
                    bind:this={connectionHelp}
                    node={data.subscription.noServers ? null : nodeStatus.data?.node}
                    mirrors={data.subscription.mirrors}
                    geoCountry={data.geoCountry}
                    subscriptionUrl={subUrl}
                    available={config.data?.mirrorsEnabled ?? false}
                    askCountry={config.data?.countryQuestion === true}
                    onSwitchServer={actionsDisabled || !canSwitchServer
                      ? undefined
                      : () => {
                          switchServerReason = null;
                          switchServerOpen = true;
                        }}
                    onPickLocation={actionsDisabled || !showSwitchLocation
                      ? undefined
                      : () => (switchLocationOpen = true)}
                    onReportIssue={actionsDisabled
                      ? undefined
                      : () => {
                          reportIssueReason = null;
                          reportIssueConnection = null;
                          reportIssueConnectionEntry = null;
                          reportIssueOpen = true;
                        }}
                    modes={memberModes}
                    families={connectionModeFamilies}
                    modeId={effectiveModeId}
                    ranking={data.suggestedModeIds}
                    onTryMode={actionsDisabled || !profileServerBacked
                      ? undefined
                      : (id) => modeSwitcher?.switchTo(id)}
                  />
                {:else if !actionsDisabled}
                  <!-- rawConfig modes get no MirrorHelp (no public mirrors), so
                       their help has its own row, in the same place and under
                       the same words: another mode to try, and the report. -->
                  <RawModeHelp
                    node={data.subscription.noServers ? null : nodeStatus.data?.node}
                    modes={memberModes}
                    families={connectionModeFamilies}
                    modeId={effectiveModeId}
                    ranking={data.suggestedModeIds}
                    onTryMode={profileServerBacked ? (id) => modeSwitcher?.switchTo(id) : undefined}
                    onReportIssue={() => {
                      reportIssueReason = null;
                      reportIssueConnection = null;
                      reportIssueConnectionEntry = null;
                      reportIssueOpen = true;
                    }}
                    reporting={reportIssue.isPending}
                  />
                {/if}
                <!-- Below lg the globe follows the pass and its help (one instance
                     at a time: it runs its own animation loop). -->
                {#if showGlobe && !wideLayout.current}
                  <KeyLocationGlobe
                    locations={mapLocations}
                    currentCode={keyLocCode}
                    currentLabel={keyLocLabel}
                  />
                {/if}
                <!-- Usage & validity: its own card (extracted from the pass so the
                     pass carries only the key itself). -->
                <UsagePanel
                  trafficLimitBytes={data.subscription.trafficLimitBytes}
                  trafficUsedBytes={data.subscription.trafficUsedBytes}
                  expiresAt={data.subscription.expiresAt}
                  freeTier={!(data.user.membership?.isCurrent ?? false)}
                  idleDays={config.data?.freeTierDays ?? 90}
                  resetStrategy={data.subscription.resetStrategy}
                  lastResetAt={data.subscription.lastResetAt}
                  usagePoints={usage.data?.usage?.points}
                  usageTotal={usage.data?.usage?.total}
                />
                {#if rawConfigFirst}
                  <!-- The raw config itself already sits under the pass. -->
                  <ConnectClient
                    backend={data.subscription.backend}
                    rawConfigFirst
                    deviceLimited={data.user.tier.deviceLimited ?? false}
                    modeId={effectiveModeId}
                    country={appCountry}
                  />
                {:else}
                  <ConnectClient
                    backend={data.subscription.backend}
                    subscriptionUrl={subUrl}
                    deviceLimited={data.user.tier.deviceLimited ?? false}
                    modeId={effectiveModeId}
                    country={appCountry}
                  />
                  <!-- Options FCP applies to what the member's apps download
                       (opt-in, behind a warning), right above the raw config
                       they change. Link-delivery modes only: a rawConfig mode
                       hands out no subscription link to apply them to. And
                       only for a key fronted by FCP (a subToken): a key
                       without one shows the backend's own link, whose
                       bodies never pass through them. -->
                  {#if data.subscription.subToken}
                    <AdvancedSettings settings={data.profileSettings} />
                  {/if}
                  <RawConfig />
                {/if}
                {#if deviceLimitsShown(config.data) && data.subscription.devices.length > 0}
                  <div class="space-y-3 border-t border-border pt-6">
                    <div class="flex items-baseline justify-between">
                      <h3 class="text-sm font-semibold flex items-center gap-2">
                        <Smartphone class="size-4 text-muted-foreground" />
                        {t('account.devicesTitle')}
                      </h3>
                      <span class="text-xs text-muted-foreground tabular-nums">
                        {t('common.deviceCount', { count: data.subscription.devices.length })}
                      </span>
                    </div>
                    <ul class="rounded-lg border border-border divide-y divide-border">
                      {#each data.subscription.devices as d (d.hwid)}
                        {@const label = [d.platform, d.deviceModel].filter(Boolean).join(' · ')}
                        {@const hwidText = d.hwid.length > 24 ? `${d.hwid.slice(0, 24)}…` : d.hwid}
                        <li class="flex items-center justify-between gap-3 px-4 py-3">
                          <div class="flex items-center gap-3 min-w-0">
                            <Smartphone class="size-4 text-muted-foreground shrink-0" />
                            <div class="min-w-0">
                              {#if label}
                                <p class="text-sm font-medium truncate">{label}</p>
                                <code
                                  class="font-mono text-xs text-muted-foreground truncate block"
                                >
                                  {hwidText}
                                </code>
                              {:else}
                                <code class="font-mono text-xs truncate block">{hwidText}</code>
                              {/if}
                            </div>
                          </div>
                          <div class="flex items-center gap-3 shrink-0">
                            <span class="text-muted-foreground text-xs tabular-nums">
                              {d.lastSeenAt
                                ? t('account.lastSeen', { date: formatDate(d.lastSeenAt) })
                                : '-'}
                            </span>
                            <Button
                              variant="ghost"
                              size="sm"
                              class="min-h-9 text-destructive hover:text-destructive"
                              disabled={revokeDevice.isPending || actionsDisabled}
                              onclick={() => {
                                revokeTargetHwid = d.hwid;
                                revokeDeviceOpen = true;
                              }}
                            >
                              {t('account.deviceRevoke')}
                            </Button>
                          </div>
                        </li>
                      {/each}
                    </ul>
                  </div>
                {/if}
              </div>

              <div class="order-first min-w-0 space-y-7 lg:order-none">
                <!-- Connection mode first in this column (it shapes what the
                     pass shows); compact cards - the longer copy sits behind
                     each card's "More details" disclosure. -->
                <ConnectionModeSwitcher
                  bind:this={modeSwitcher}
                  modes={memberModes}
                  families={connectionModeFamilies}
                  currentMode={data.user.currentMode ?? null}
                  selected={effectiveModeId}
                  suggested={data.suggestedModeId ?? null}
                  ranking={data.suggestedModeIds}
                  serverBacked={profileServerBacked}
                  deviceCount={data.subscription.devices.length}
                  disabled={actionsDisabled}
                  {warnCountry}
                />
                <!-- Where the member is, for server names known to work there. Renders
                     nothing unless the deployment curates any country. -->
                <ConnectionRegion
                  disabled={actionsDisabled}
                  hasMirrors={(data.subscription?.mirrors.length ?? 0) > 0}
                />
                {#if showGlobe && wideLayout.current}
                  <KeyLocationGlobe
                    locations={mapLocations}
                    currentCode={keyLocCode}
                    currentLabel={keyLocLabel}
                  />
                {/if}
              </div>
            </div>
          {:else}
            <!-- No key yet: the mode pick shapes the FIRST key, so the picker
                 stays above the create button here. -->
            <ConnectionModeSwitcher
              modes={memberModes}
              families={connectionModeFamilies}
              currentMode={data.user.currentMode ?? null}
              selected={effectiveModeId}
              suggested={data.suggestedModeId ?? null}
              ranking={data.suggestedModeIds}
              serverBacked={profileServerBacked}
              deviceCount={0}
              disabled={actionsDisabled}
              {warnCountry}
            />
            <!-- Empty state when the user has no key yet (the dither disc is
                 the brand-art variant of the empty state). -->
            <EmptyState dither title={t('account.noSubTitle')} body={t('account.noSubBody')}>
              {#if locations.length >= 2}
                <div class="mx-auto max-w-sm text-start">
                  <LocationPicker
                    {locations}
                    bind:value={pickedLocation}
                    disabled={regenerate.isPending || persistingMode || actionsDisabled}
                    id="first-sub-location"
                    tierSlug={data.user.tier.slug}
                    onSeeMembership={billingEnabled ? openMembership : undefined}
                  />
                </div>
              {/if}
              <Button
                onclick={createFirstSub}
                disabled={regenerate.isPending || persistingMode || actionsDisabled}
                size="lg"
                class="min-h-11"
              >
                <KeyRound class="size-4" />
                {regenerate.isPending || persistingMode
                  ? t('account.creating')
                  : t('account.createSub')}
              </Button>
              {#if regenerate.error}
                <InlineError
                  message={apiErrorMessage(regenerate.error)}
                  class="mx-auto max-w-sm text-start"
                />
              {/if}
            </EmptyState>
          {/if}
        </section>
      </Tabs.Content>

      <!-- TAB: Membership - plan + upgrade/extend + donations. An active
           member sees a compact status + refresh instead of the upsell. Codes,
           gifts, and referrals live on their own tab now. -->
      <Tabs.Content value="membership">
        <section class="max-w-4xl space-y-6">
          <SectionHead
            title={t('account.section.membership.title')}
            description={t('account.section.membership.desc')}
          />

          {#if membershipState === 'active'}
            <!-- Active member: confirm the state + a refresh, with a collapsed
                 top-up panel below (added time stacks on the current end date,
                 so buying early never wastes days). -->
            <div class="space-y-1">
              <p class="text-sm font-medium">{t('account.memberActiveTitle')}</p>
              {#if data.user.membership?.expiresAt}
                <p class="text-sm text-muted-foreground">
                  {t('account.memberActiveExpiry', {
                    date: formatDate(data.user.membership.expiresAt),
                  })}
                </p>
              {/if}
              <p class="text-xs text-muted-foreground">
                <button
                  type="button"
                  class="rounded-sm underline hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  onclick={() => refreshMembership.mutate()}
                  disabled={refreshMembership.isPending}
                >
                  {refreshMembership.isPending
                    ? t('account.refreshing')
                    : t('account.refreshMembership')}
                </button>
              </p>
            </div>

            <UpgradeMembership
              mode="extend"
              collapsible
              shimmer
              currentTierSlug={data.user.tier.slug}
            />
          {:else}
            <!-- Self-service purchase panel (self-gates on billing being enabled).
             'upgrade' for free users, 'extend' for expiring/expired members. The
             panel carries the compact current-vs-membership limits comparison. -->
            <UpgradeMembership
              mode={membershipState === 'no-membership' ? 'upgrade' : 'extend'}
              shimmer
              currentTierSlug={data.user.tier.slug}
            />

            {#if membershipState === 'no-membership'}
              <!-- Already-paid recovery: re-read entitlement (e.g. a payment that
               hasn't propagated yet). Slim link rather than a verbose callout. -->
              <p class="text-xs text-muted-foreground">
                <button
                  type="button"
                  class="rounded-sm underline hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  onclick={() => refreshMembership.mutate()}
                  disabled={refreshMembership.isPending}
                >
                  {refreshMembership.isPending
                    ? t('account.refreshing')
                    : t('account.refreshMembership')}
                </button>
              </p>
            {/if}
          {/if}

          <!-- "Have a membership code?" — the day-1 upgrade path, always
               available in every membership state. -->
          <div class="border-t border-border pt-6">
            <RedeemCode flat />
          </div>

          <!-- Donation impact + nonprofit framing (every membership state; shows
               the collective bonus stats/graph + the member's own contribution). -->
          <div class="border-t border-border pt-6">
            <MemberImpact />
          </div>

          <!-- Standalone donation (available in every membership state; self-gates
               on billing + donations being enabled). -->
          <div class="border-t border-border pt-6">
            <DonateCard />
          </div>
        </section>
      </Tabs.Content>

      <!-- TAB: Gifts & referrals - buy codes to share, invite. -->
      <Tabs.Content value="gifts">
        <section class="max-w-4xl space-y-6">
          <SectionHead
            title={t('account.section.gifts.title')}
            description={t('account.section.gifts.desc')}
          />

          <!-- GiftCodes self-gates on billing. (Redeem lives on the Membership
               tab — that's where a member looks for their upgrade path.) -->
          <GiftCodes />

          <!-- Referrals (self-gates on the program being enabled): the member's
               share link + invite stats. -->
          <div class="border-t border-border pt-6 space-y-4">
            <SectionHead title={t('referral.cardTitle')} />
            <ReferralsCard />
          </div>
        </section>
      </Tabs.Content>

      <!-- TAB: Account & security - support ID + account-number rotation + passkeys. -->
      <Tabs.Content value="security">
        <section class="max-w-4xl space-y-6">
          <SectionHead
            title={t('account.section.security.title')}
            description={t('account.section.security.desc')}
          />
          <div class="space-y-6">
            {#if data.user.supportId}
              <div>
                <p class="text-sm font-medium">{t('support.label')}</p>
                <div class="mt-1 flex items-center gap-1.5">
                  <code dir="ltr" class="select-all font-mono text-sm text-foreground">
                    {data.user.supportId}
                  </code>
                  <Button
                    variant="ghost"
                    size="sm"
                    class="min-h-11 sm:min-h-8 px-2 text-muted-foreground"
                    aria-label={t('support.copyAria')}
                    onclick={() => copySupportId(data.user.supportId!)}
                  >
                    {#if supportIdCopied}
                      <Check class="size-3.5 text-primary" />
                    {:else}
                      <Copy class="size-3.5" />
                    {/if}
                  </Button>
                </div>
                <p class="mt-1 text-xs text-muted-foreground">{t('support.hint')}</p>
                {#if config.data?.site?.supportEmail}
                  <!-- Subject prefills the (non-secret) support ID - never the account number. -->
                  <p class="mt-1 text-xs text-muted-foreground">
                    {t('support.emailUs')}
                    <a
                      class="text-primary underline"
                      href="mailto:{config.data.site.supportEmail}?subject={encodeURIComponent(
                        `FreeSocks support - ID ${data.user.supportId}`,
                      )}"
                    >
                      {config.data.site.supportEmail}
                    </a>
                  </p>
                {/if}
              </div>
            {/if}
            <div
              class="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between {data.user
                .supportId
                ? 'border-t border-border pt-6'
                : ''}"
            >
              <p class="text-xs text-muted-foreground sm:max-w-md">{t('account.rotateHint')}</p>
              <Button
                bind:ref={rotateTriggerEl}
                onclick={() => {
                  rotateReplaceKey = true;
                  rotateConfirmOpen = true;
                }}
                variant="outline"
                size="sm"
                class="min-h-11 shrink-0"
              >
                <Hash class="size-4" />
                {t('account.rotate')}
              </Button>
            </div>
          </div>
          <div class="border-t border-border pt-6">
            <PasskeyManager />
          </div>
          <div
            class="flex flex-col gap-3 border-t border-border pt-6 sm:flex-row sm:items-center sm:justify-between"
          >
            <div class="sm:max-w-md">
              <p class="text-sm font-medium">{t('account.deleteAccount.title')}</p>
              <p class="mt-1 text-xs text-muted-foreground">{t('account.deleteAccount.hint')}</p>
            </div>
            <Button
              onclick={() => (deleteOpen = true)}
              variant="outline"
              size="sm"
              class="min-h-11 shrink-0 border-destructive/50 text-destructive hover:bg-destructive/10"
            >
              <Trash2 class="size-4" />
              {t('account.deleteAccount.button')}
            </Button>
          </div>
        </section>
      </Tabs.Content>
    </Tabs.Root>

    <!-- Subscription confirm modals (only when there IS a subscription). -->
    {#if data.subscription}
      <RegenerateModal
        bind:open={regenerateOpen}
        subToken={data.subscription.subToken ?? null}
        shortUuid={data.subscription.shortUuid}
        deviceCount={data.subscription.devices.length}
        {locations}
        bind:location={pickedLocation}
        {tierSlug}
        canChangeLocation={canSwitchLocation}
        onSeeMembership={billingEnabled ? openMembership : undefined}
        onCancel={() => (regenerateOpen = false)}
        onConfirm={() => regenerate.mutate()}
        busy={regenerate.isPending}
      />
      <SwitchLocationModal
        bind:open={switchLocationOpen}
        {locations}
        tierSlug={data.user.tier.slug}
        canSwitch={canSwitchLocation}
        currentCode={keyLocation?.code ?? null}
        currentLabel={keyLocation?.label ?? null}
        deviceCount={data.subscription.devices.length}
        busy={switchLocation.isPending}
        onCancel={() => (switchLocationOpen = false)}
        onConfirm={(code) => switchLocation.mutate(code)}
        onSeeMembership={billingEnabled ? openMembership : undefined}
        onSwitchServer={canSwitchServer && !actionsDisabled
          ? () => {
              switchLocationOpen = false;
              switchServerReason = null;
              switchServerOpen = true;
            }
          : undefined}
      />
      <SwitchServerModal
        bind:open={switchServerOpen}
        currentServer={nodeStatus.data?.node?.location?.label ??
          data.subscription.location?.label ??
          nodeStatus.data?.node?.label ??
          null}
        locationLabel={keyLocation?.label ?? null}
        locationHint={showSwitchLocation && canSwitchLocation}
        deviceCount={data.subscription.devices.length}
        bind:reason={switchServerReason}
        telemetryContext={consentContext}
        {ownCountry}
        onCancel={() => {
          switchServerOpen = false;
          switchServerReason = null;
        }}
        onConfirm={(telemetry) => switchServer.mutate(telemetry)}
        busy={switchServer.isPending}
      />
      <ReportIssueModal
        bind:open={reportIssueOpen}
        bind:reason={reportIssueReason}
        bind:connection={reportIssueConnection}
        bind:connectionEntry={reportIssueConnectionEntry}
        connections={nodeStatus.data?.node?.relay?.connections ?? []}
        telemetryContext={consentContext}
        {ownCountry}
        supportEmail={config.data?.site?.supportEmail}
        supportId={data.user.supportId}
        onCancel={() => {
          reportIssueOpen = false;
          reportIssueReason = null;
          reportIssueConnection = null;
          reportIssueConnectionEntry = null;
        }}
        onConfirm={(telemetry) => reportIssue.mutate(telemetry)}
        busy={reportIssue.isPending}
      />
      {#if pendingSwitchTarget && config.data}
        <SwitchBackendModal
          bind:open={switchBackendOpen}
          targetBackend={pendingSwitchTarget}
          currentBackend={data.subscription.backend}
          labels={config.data.backends.labels}
          onCancel={() => {
            switchBackendOpen = false;
            pendingSwitchTarget = null;
          }}
          onConfirm={() => switchBackend.mutate()}
          busy={switchBackend.isPending}
        />
      {/if}
      {#if revokeTargetHwid}
        <RevokeDeviceModal
          bind:open={revokeDeviceOpen}
          hwid={revokeTargetHwid}
          onCancel={() => {
            revokeDeviceOpen = false;
            revokeTargetHwid = null;
          }}
          onConfirm={() => revokeDevice.mutate()}
          busy={revokeDevice.isPending}
        />
      {/if}
    {/if}
  </div>
{/if}
