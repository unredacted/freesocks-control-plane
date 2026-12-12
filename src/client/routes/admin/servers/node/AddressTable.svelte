<script lang="ts" module>
  import type { WayEntry } from '../lib/waysWords';

  /** One row of Every address. */
  export interface AddressTableRow {
    entry: WayEntry;
    /** "6 d", "in 3 h". */
    since: string;
  }
</script>

<script lang="ts">
  /**
   * Every address of the node, one row each: the address, where it is, ONE
   * state pill (In use, Spare, Replacing, Retiring), a dot per checked country
   * and how long it has been what it is. A row opens the address in the panel
   * beside the list. On a phone Where and Since drop out.
   *
   * Props:
   *   rows: AddressTableRow[]
   *   countries: string[]
   *   selected: string | null
   *   onSelect: (id) => void
   *   right?: Snippet      the card head's right side
   *   children?: Snippet   rows under the table (the settings)
   */
  import type { Snippet } from 'svelte';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { countryName } from '@client/lib/countries';
  import { cn } from '@client/lib/utils';
  import Card from '../ui/Card.svelte';
  import Flag from '../ui/Flag.svelte';
  import StatusPill from '../ui/StatusPill.svelte';
  import { WAY_STATES, WAYS_WORDS, type WayTone } from '../lib/waysWords';

  interface Props {
    rows: readonly AddressTableRow[];
    countries: readonly string[];
    selected: string | null;
    onSelect: (id: string) => void;
    right?: Snippet;
    children?: Snippet;
  }
  let { rows, countries, selected, onSelect, right, children }: Props = $props();

  const DOT: Record<WayTone, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    idle: 'bg-muted-status',
  };
  const WORD: Record<WayTone, string> = {
    ok: 'reachable',
    warn: 'some networks',
    bad: 'blocked',
    idle: 'not checked yet',
  };
  const TH =
    'text-muted-foreground px-1 sm:px-2 py-2 text-start text-xs font-medium first:ps-4 sm:first:ps-[18px]';
  const TD = 'px-1 py-1.5 align-middle first:ps-3 sm:px-2 sm:first:ps-[18px]';
</script>

<Card label={WAYS_WORDS.every} count={rows.length} {right}>
  {#if rows.length === 0}
    <p class="text-muted-foreground border-border/70 m-0 border-t px-4 py-3 text-sm sm:px-[18px]">
      {WAYS_WORDS.noAddress}
    </p>
  {:else}
    <div class="border-border/70 overflow-x-auto border-t">
      <table class="w-full table-fixed text-[13px]" data-testid="every-address">
        <thead>
          <tr>
            <th class={TH} scope="col">Address</th>
            <th class={cn(TH, 'hidden 2xl:table-cell')} scope="col">Where</th>
            <th class={cn(TH, 'w-[94px]')} scope="col">State</th>
            <th class={cn(TH, 'hidden sm:table-cell')} scope="col">{WAYS_WORDS.seenFrom}</th>
            <th class={cn(TH, 'hidden w-[72px] text-end md:table-cell')} scope="col">Since</th>
            <th class="w-7"><span class="sr-only">Open</span></th>
          </tr>
        </thead>
        <tbody class="divide-border/70 divide-y border-border/70 border-t">
          {#each rows as r (r.entry.id)}
            {@const e = r.entry}
            {@const open = e.id === selected}
            <tr
              class={cn(
                'hover:bg-accent/40 cursor-pointer',
                open && 'bg-primary/5 shadow-[inset_3px_0_var(--primary)]',
              )}
              aria-selected={open}
              onclick={() => onSelect(e.id)}
            >
              <td class={cn(TD, 'max-w-[220px]')}>
                <button
                  type="button"
                  class="block w-full truncate text-start font-mono text-[12.5px] hover:underline"
                  title={e.address}
                  aria-current={open ? 'true' : undefined}
                  onclick={(ev) => {
                    ev.stopPropagation();
                    onSelect(e.id);
                  }}
                >
                  {e.address}
                </button>
                <span class="text-muted-foreground block truncate text-xs 2xl:hidden">
                  {e.title}
                </span>
              </td>
              <td class={cn(TD, 'hidden 2xl:table-cell')}>{e.title}</td>
              <td class={TD}>
                {#if e.state}
                  <StatusPill kind={WAY_STATES[e.state].kind} label={WAY_STATES[e.state].label} />
                {/if}
              </td>
              <td class={cn(TD, 'hidden sm:table-cell')}>
                <span class="flex flex-wrap items-center gap-x-1.5 gap-y-1">
                  {#each countries as c (c)}
                    {@const s = e.seen.find((x) => x.country === c)}
                    {@const tone = s?.tone ?? 'idle'}
                    <span
                      class="inline-flex items-center gap-1"
                      title={`${countryName(c, 'en')}: ${s?.label ?? 'Not checked yet'}`}
                    >
                      <Flag code={c} decorative />
                      <span class={cn('size-2 rounded-full', DOT[tone])} aria-hidden="true"></span>
                      <span class="sr-only">{countryName(c, 'en')} {WORD[tone]}</span>
                    </span>
                  {/each}
                </span>
              </td>
              <td
                class={cn(TD, 'text-muted-foreground hidden text-end tabular-nums md:table-cell')}
              >
                {r.since}
              </td>
              <td class={cn(TD, 'w-7 pe-2')}>
                <ChevronRight class="text-muted-foreground size-4" aria-hidden="true" />
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  {@render children?.()}
</Card>
