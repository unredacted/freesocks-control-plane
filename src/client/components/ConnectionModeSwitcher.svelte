<script lang="ts">
  import { createMutation, useQueryClient } from '@tanstack/svelte-query';
  import { toast } from 'svelte-sonner';
  import { Button } from '@client/components/ui/button';
  import DeliveryPreference from './DeliveryPreference.svelte';
  import PrivacyWarning from './PrivacyWarning.svelte';
  import SwitchModeModal from './SwitchModeModal.svelte';
  import { apiClient } from '../lib/api';
  import { apiErrorMessage } from '../lib/errors';
  import { t } from '../lib/i18n/index.svelte';
  import { queryKeys } from '../lib/queries';
  import { setConnectionModePref } from '../lib/connectionModePref.svelte';
  import { shouldConfirmSwitch } from '../lib/connectionMode';
  import { familyTitle, humanizeSlug, qualifiedModeLabel } from '../lib/connectionModeCopy';
  import { modeToTry } from '../lib/modeToTry';
  import { isPrivacyMode } from '../lib/privacyWarning';
  import type { PickerFamily, PickerMode } from '../lib/connectionModeGroups';
  import {
    SwitchModeResponse,
    requiresPrivateDelivery,
    type MemberCurrentMode,
  } from '../../shared/contracts/connectionModes';

  /**
   * The connection-mode (transport) switcher, shared by BOTH /account and
   * /get-account so they behave identically (this file is the single source of the
   * switch behavior - previously /account had it and /get-account silently didn't).
   *
   * Wraps the presentational DeliveryPreference and owns the switch machinery:
   *  - `serverBacked` (a key exists AND a placement pool is bound) → a pick opens a
   *    confirm modal, then `POST /switch-mode` re-issues the key into the chosen
   *    mode's least-loaded node and tombstones the old one (24h grace). The inline
   *    hero/raw-config refresh via the `account` + `subscriptionContent` invalidation.
   *  - otherwise (pre-first-key onboarding, or no bound pool) → a pick is a local
   *    presentation preference only (localStorage), no server round-trip.
   * `pendingModeId` drives the optimistic picker highlight while the re-issue is in flight.
   */
  // The mode/family shapes are the SHARED CONTRACTS (this file used to carry a
  // third hand-copied variant of the shape).
  interface Props {
    /** The public LEAF catalog (config.connectionModes). */
    modes: PickerMode[];
    /** The public FAMILY catalog (config.connectionModeFamilies). */
    families?: PickerFamily[];
    /** The account view's resolved current-mode projection: lets the picker
     *  synthesize an admin-disabled current mode with its REAL deliveryStyle/
     *  label/family, and names it properly in the confirm dialog. */
    currentMode?: MemberCurrentMode | null;
    /** The parent's effectiveModeId - the base highlight (server-authoritative or local). */
    selected: string;
    /** Server's country-based recommendation id, badged. */
    suggested?: string | null;
    /** The modes recommended for the member's country, most recommended first:
     *  the picker puts them first and makes them glow (DeliveryPreference). */
    ranking?: readonly string[];
    /** True once a key exists AND a mode pool is bound → picking re-issues the key. */
    serverBacked?: boolean;
    /** Device count on the current sub, for the confirm modal's impact note. */
    deviceCount?: number;
    /** Block the re-issue path (e.g. a disabled account). */
    disabled?: boolean;
    /** Sign-up context (pre-first-key onboarding copy). Mutually exclusive with serverBacked. */
    signup?: boolean;
    /** Chromeless mode: passed through to DeliveryPreference - the caller
     *  provides the surrounding surface. */
    flat?: boolean;
    /** False: only the confirm dialog, no picker, for a page that offers one
     *  mode elsewhere ("Trouble connecting?") and calls `switchTo`. */
    picker?: boolean;
    /** The censored country the member connects from (lib/privacyWarning.ts):
     *  picking a Privacy mode then warns. Null = no warning. */
    warnCountry?: string | null;
  }
  let {
    modes,
    families = [],
    currentMode = null,
    selected,
    suggested = null,
    ranking = [],
    serverBacked = false,
    deviceCount = 0,
    disabled = false,
    signup = false,
    flat = false,
    picker = true,
    warnCountry = null,
  }: Props = $props();

  const qc = useQueryClient();

  // Optimistic highlight + confirm-modal state, live while the re-issue + account
  // refetch are in flight.
  let switchModeOpen = $state(false);
  let pendingModeId = $state<string | null>(null);

  // a11y: sonner toasts aren't reliably announced; feed a visually hidden
  // role="status" region so the switch outcome is spoken once. Never the account number.
  let liveMessage = $state('');

  // Mode title for the toast + confirm dialog. Qualified with the family
  // ("Freedom Mode - REALITY") because a bare transport name is ambiguous once
  // two families each offer REALITY. Resolution (admin label -> i18n -> id) lives
  // in lib/connectionModeCopy so this and the picker can't drift.
  function modeLabel(id: string): string {
    const m = modes.find((x) => x.id === id);
    if (m) return qualifiedModeLabel(m, families);
    // The catalog omits admin-disabled modes; the current-mode projection still
    // names the member's own. Humanize as the last resort — raw ids never render.
    if (currentMode && currentMode.id === id) {
      return qualifiedModeLabel(
        { id, family: currentMode.family?.id, label: currentMode.label },
        currentMode.family ? [...families, currentMode.family] : families,
      );
    }
    return humanizeSlug(id);
  }

  // The switch dialog and server use the same rule for protected destinations.
  let pendingDeliveryStyle = $derived(
    modes.find((m) => m.id === pendingModeId)?.deliveryStyle ?? 'url',
  );

  const privateTarget = $derived(
    requiresPrivateDelivery(
      pendingDeliveryStyle,
      modes.find((mode) => mode.id === pendingModeId)?.family,
    ),
  );

  const selectedMode = $derived(
    modes.find((m) => m.id === selected) ??
      (currentMode?.id === selected
        ? { family: currentMode.family?.id, deliveryStyle: currentMode.deliveryStyle }
        : undefined),
  );
  function familyName(id: string | null | undefined): string {
    return familyTitle(families.find((f) => f.id === id) ?? { id: id ?? 'freedom' });
  }
  // A Privacy mode picked from a censored country (lib/privacyWarning.ts).
  // With a key: said in the dialog, on the way in only (one Privacy mode to
  // another is no news). Before the first key there is no dialog: said under
  // the picker, while there is a Freedom mode to use instead.
  const dialogWarning = $derived.by(() => {
    const target = modes.find((m) => m.id === pendingModeId);
    if (!warnCountry || !isPrivacyMode(target) || isPrivacyMode(selectedMode)) return null;
    return {
      mode: familyName(target?.family),
      freedom: familyName(selectedMode?.family),
      country: warnCountry,
    };
  });
  const insteadOfPrivacy = $derived(
    !serverBacked && warnCountry && isPrivacyMode(selectedMode)
      ? modeToTry({
          modes,
          current: selected,
          ranking: ranking.length ? ranking : suggested ? [suggested] : [],
        })
      : null,
  );
  // Out of a raw configuration into a mode that hands out a link: what the
  // member copied into their app stops working.
  const leavingRaw = $derived(selectedMode?.deliveryStyle === 'rawConfig' && !privateTarget);

  const switchMode = createMutation(() => ({
    mutationFn: (keepUnsealedUrls: boolean) => {
      if (!pendingModeId) throw new Error('No mode selected');
      return apiClient.post(
        '/api/v1/account/switch-mode',
        { modeId: pendingModeId, confirm: true, keepUnsealedUrls },
        SwitchModeResponse,
      );
    },
    onSuccess: (result) => {
      // Read before the refetch moves `selected` to the new mode.
      const leftRaw = leavingRaw;
      switchModeOpen = false;
      // Keep the local presentation hint in sync so the delivery backends don't
      // flash the old focus before the account query returns the new mode.
      setConnectionModePref(result.mode.id);
      pendingModeId = null;
      void qc.invalidateQueries({ queryKey: queryKeys.account });
      // A mode switch re-issues the key onto a new node — refresh the usage
      // sparkline too (matches regenerate/switchBackend).
      void qc.invalidateQueries({ queryKey: queryKeys.accountUsage });
      // Re-fetch the raw-config viewer (separate key). In rawConfig mode this
      // prominent block is the ONLY thing shown, so it must not stay stale.
      void qc.invalidateQueries({ queryKey: queryKeys.subscriptionContent });
      liveMessage = t('delivery.switchSuccessTitle', { label: modeLabel(result.mode.id) });
      toast.success(t('delivery.switchSuccessTitle', { label: modeLabel(result.mode.id) }), {
        description: result.previousUrlRetired
          ? t('delivery.privateSwitchSuccess')
          : t(leftRaw ? 'delivery.leaveRawSuccess' : 'delivery.switchSuccessBody'),
      });
    },
    onError: (err) => {
      pendingModeId = null;
      liveMessage = t('delivery.switchFailedTitle');
      toast.error(t('delivery.switchFailedTitle'), { description: apiErrorMessage(err) });
    },
  }));

  /** Ask to switch to a mode suggested elsewhere on the page (via `bind:this`). */
  export function switchTo(modeId: string) {
    chooseMode(modeId);
  }

  // Server-backed → open the confirm dialog (a real key re-issue); otherwise it's a
  // local device-only presentation toggle.
  function chooseMode(modeId: string) {
    if (!serverBacked) {
      setConnectionModePref(modeId);
      return;
    }
    if (
      !shouldConfirmSwitch({
        serverBacked,
        disabled,
        busy: switchMode.isPending,
        selected,
        target: modeId,
      })
    )
      return;
    pendingModeId = modeId;
    switchModeOpen = true;
  }
</script>

{#if picker}
  <DeliveryPreference
    {modes}
    {families}
    {currentMode}
    selected={pendingModeId ?? selected}
    {suggested}
    {ranking}
    {serverBacked}
    busy={switchMode.isPending}
    onChoose={chooseMode}
    signup={signup && !serverBacked}
    {flat}
  />
  {#if insteadOfPrivacy && warnCountry}
    {@const instead = insteadOfPrivacy}
    <PrivacyWarning
      mode={familyName(selectedMode?.family)}
      freedom={familyName(instead.family)}
      country={warnCountry}
    >
      {#snippet action()}
        <Button size="sm" class="min-h-11" onclick={() => chooseMode(instead.id)}>
          {t('delivery.privacyWarnUse', { freedom: familyName(instead.family) })}
        </Button>
      {/snippet}
    </PrivacyWarning>
  {/if}
{/if}
{#if pendingModeId}
  <SwitchModeModal
    bind:open={switchModeOpen}
    targetLabel={modeLabel(pendingModeId)}
    {privateTarget}
    {leavingRaw}
    warning={dialogWarning}
    {deviceCount}
    onCancel={() => {
      switchModeOpen = false;
      pendingModeId = null;
    }}
    onConfirm={(keepUnsealedUrls) => switchMode.mutate(keepUnsealedUrls)}
    busy={switchMode.isPending}
  />
{/if}
<div class="sr-only" role="status" aria-live="polite">{liveMessage}</div>
