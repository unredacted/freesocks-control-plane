<script lang="ts">
  /**
   * One censored country on the Countries tab, as a card that opens its page:
   * its flag, name and pill; "N of M ways in reachable · K networks checked";
   * its 24-hour bars (hidden when nothing was checked from there today); the
   * ways in that fail there; and a warning line when the outside checks from
   * there fall short. Numbers: countriesWords.ts (one count with the matrix).
   *
   * Props:
   *   code: string
   *   pill: { kind; label }
   *   ways: string | null           waysLine(...)
   *   bars: CheckState[] | null
   *   failing: string | null        failingLine(...)
   *   blocked: boolean              the failing line names a block (full colour)
   *   note?: string | null          coverageNote(...)
   */
  import Link from '@client/components/Link.svelte';
  import { countryName } from '@client/lib/countries';
  import CheckBars from '../../servers/ui/CheckBars.svelte';
  import Flag from '../../servers/ui/Flag.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import type { CheckState, PillKind } from '../../servers/ui/parts';
  import { edgesPaths } from '../lib/routes';

  interface Props {
    code: string;
    pill: { kind: PillKind; label: string };
    ways: string | null;
    bars: readonly CheckState[] | null;
    failing: string | null;
    blocked: boolean;
    note?: string | null;
  }
  let { code, pill, ways, bars, failing, blocked, note = null }: Props = $props();
  const name = $derived(countryName(code, 'en') || code);
</script>

<Link
  href={edgesPaths.country(code)}
  class="bg-card hover:border-foreground/25 focus-visible:ring-ring/50 @container flex h-full min-w-0 flex-col gap-2.5 rounded-xl border px-4 py-3.5 outline-none focus-visible:ring-3"
>
  <!-- The name is never cut: in a narrow card the pill goes under it. -->
  <span
    class="flex flex-col items-start gap-1.5 @[19rem]:flex-row @[19rem]:items-center @[19rem]:gap-2"
  >
    <span class="flex min-w-0 items-center gap-2">
      <Flag {code} size="md" decorative />
      <span class="min-w-0 text-[15px] font-semibold break-words">{name}</span>
    </span>
    <StatusPill kind={pill.kind} label={pill.label} class="shrink-0 @[19rem]:ms-auto" />
  </span>
  {#if ways}<span class="text-muted-foreground text-[13px] tabular-nums">{ways}</span>{/if}
  {#if bars}
    <CheckBars states={bars} height={28} label={`${name}, last 24 hours`} />
  {/if}
  {#if failing}
    <span class={blocked ? 'text-[13px]' : 'text-muted-foreground text-[13px]'}>
      {#if blocked && failing.startsWith('Blocked: ')}
        Blocked: <span class="font-mono text-[12.5px]">{failing.slice(9)}</span>
      {:else}
        {failing}
      {/if}
    </span>
  {/if}
  {#if note}<span class="text-warning text-[12.5px]">{note}</span>{/if}
</Link>
