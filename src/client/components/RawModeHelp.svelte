<script lang="ts">
  import Flag from '@lucide/svelte/icons/flag';
  import LifeBuoy from '@lucide/svelte/icons/life-buoy';
  import Shuffle from '@lucide/svelte/icons/shuffle';
  import { Button } from '@client/components/ui/button';
  import { t } from '../lib/i18n/index.svelte';
  import { isXhttpMode } from '../lib/connectionMode';
  import { modeBody, qualifiedModeLabel } from '../lib/connectionModeCopy';
  import { modeToTry } from '../lib/modeToTry';
  import { entryPair } from '../lib/entryPair';
  import type { NodeStatusResponse } from '../../shared/contracts/account';
  import type { PickerFamily, PickerMode } from '../lib/connectionModeGroups';

  /**
   * "Trouble connecting?" for a mode that hands out a raw configuration (the
   * Privacy modes). MirrorHelp is not for them: they get no public mirrors. So
   * this holds the two things that still help: one other mode to try (the same
   * rule as MirrorHelp, lib/modeToTry.ts, which never picks a Privacy mode), and
   * the report button; and, for a key with a backup, the two names the app lists.
   * Renders nothing when it has none of them.
   */
  interface Props {
    /** The mode catalog, with `available` judged on the member's backend. */
    modes: PickerMode[];
    families?: PickerFamily[];
    /** The key's connection mode. */
    modeId: string;
    /** The modes recommended for the member's country, most recommended first. */
    ranking?: readonly string[];
    /** Ask to switch to a mode. Omitted = not offered. */
    onTryMode?: (modeId: string) => void;
    /** Open the report dialog. Omitted = this page has none. */
    onReportIssue?: () => void;
    reporting?: boolean;
    /** The server behind the key (GET account/node-status). */
    node?: NodeStatusResponse['node'];
  }
  let {
    modes,
    families = [],
    modeId,
    ranking = [],
    onTryMode = undefined,
    onReportIssue = undefined,
    reporting = false,
    node = null,
  }: Props = $props();

  const otherMode = $derived(onTryMode ? modeToTry({ modes, current: modeId, ranking }) : null);
  const pair = $derived(entryPair(node?.relay?.connections));
</script>

{#if otherMode || onReportIssue || pair}
  <div class="space-y-3 rounded-lg border border-border/70 bg-card px-5 py-3">
    <div class="flex min-h-11 flex-wrap items-center justify-between gap-x-3 gap-y-2">
      <span class="flex items-center gap-2 font-bold text-muted-foreground">
        <LifeBuoy class="size-4 shrink-0" />
        {t('mirror.disclosure')}
      </span>
      {#if onReportIssue}
        <Button
          onclick={onReportIssue}
          disabled={reporting}
          variant="outline"
          size="sm"
          class="min-h-11 border-destructive/40 text-destructive hover:bg-destructive/10 hover:text-destructive"
        >
          <Flag class="size-4" />
          {reporting ? t('report.working') : t('report.action')}
        </Button>
      {/if}
    </div>
    {#if pair}
      <p class="pb-1 text-[15px]">{t('hero.relayEntries', pair)}</p>
    {/if}
    {#if otherMode && onTryMode}
      {@const target = otherMode.id}
      <div class="space-y-2 pb-1 text-[15px]" data-testid="try-mode">
        <p class="text-sm font-bold text-foreground">{t('mirror.modeLabel')}</p>
        <p class="text-muted-foreground">
          {t('mirror.modeHintRaw')}
          <!-- XHTTP's own line names the apps that can't use it. -->
          {#if isXhttpMode(otherMode.id)}{modeBody(otherMode)}{/if}
        </p>
        <Button size="sm" class="min-h-11" onclick={() => onTryMode(target)}>
          <Shuffle class="size-4" />
          {t('mirror.modeAction', { mode: qualifiedModeLabel(otherMode, families) })}
        </Button>
      </div>
    {/if}
  </div>
{/if}
