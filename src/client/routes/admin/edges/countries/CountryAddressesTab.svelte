<script lang="ts">
  /**
   * The country page's Addresses tab: every address of every node as seen from
   * here, ways in (addresses in use) first and worst first, one state pill
   * each. A row opens into why it counts as it does and the evidence behind
   * that (countryWords.ts `addressRows`). Under it: the provider locations set
   * for this country and how each fares here.
   *
   * Props:
   *   code: string
   *   view: CountryViewResponse
   *   now: number
   */
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import MapPin from '@lucide/svelte/icons/map-pin';
  import Waypoints from '@lucide/svelte/icons/waypoints';
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';
  import type { CountryViewResponse } from '@shared/contracts/edges';
  import Card from '../../servers/ui/Card.svelte';
  import KvRow from '../../servers/ui/KvRow.svelte';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { edgesPaths } from '../lib/routes';
  import { relativeTime } from '../lib/time';
  import { countryRuns } from './countryLinks';
  import { addressRows } from './countryWords';
  import { HANDED_SCOPE, meantForWords } from './words';

  interface Props {
    code: string;
    view: CountryViewResponse;
    now: number;
  }
  let { code, view, now }: Props = $props();

  const rows = $derived(addressRows(view, now));
  const inUse = $derived(rows.filter((r) => r.inUse).length);
  let open = $state<string | null>(null);
</script>

<Card label="Addresses from here" icon={Waypoints} count={rows.length || null}>
  {#snippet right()}<span>{inUse} in use · worst first</span>{/snippet}
  {#if rows.length === 0}
    <p class="text-muted-foreground border-border/70 border-t px-4 py-3 text-sm sm:px-[18px]">
      No node has an address yet.
    </p>
  {:else}
    <ul class="border-border/70 border-t" aria-label={`Addresses from ${code}`}>
      {#each rows as r (r.id)}
        {@const isOpen = open === r.id}
        <li class="border-border/70 border-b last:border-b-0">
          <button
            type="button"
            class={cn(
              'focus-visible:ring-ring/50 grid w-full grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-x-3 gap-y-1 px-4 py-2.5 text-start outline-none focus-visible:ring-3 sm:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)_7rem_auto_auto] sm:px-[18px]',
              isOpen ? 'bg-accent/40' : 'hover:bg-accent/30',
              !r.inUse && 'opacity-80',
            )}
            aria-expanded={isOpen}
            onclick={() => (open = isOpen ? null : r.id)}
          >
            <span class="min-w-0">
              <span class="block break-all font-mono text-[12.5px]">{r.address}</span>
              <span class="text-muted-foreground block truncate text-[12px]">
                {r.transport} · {r.use}{r.v6 ? ` · ${r.v6}` : ''}
              </span>
            </span>
            <span class="text-muted-foreground hidden truncate font-mono text-[12.5px] sm:block">
              {r.node}
            </span>
            <span class="text-muted-foreground hidden text-[12.5px] tabular-nums sm:block">
              {r.handed ?? ''}
            </span>
            <StatusPill kind={r.pill.kind} label={r.pill.label} />
            <ChevronDown
              class={cn(
                'text-muted-foreground size-4 transition-transform',
                isOpen && 'rotate-180',
              )}
              aria-hidden="true"
            />
          </button>
          {#if isOpen}
            <div class="bg-accent/20 space-y-1.5 px-4 pt-1 pb-3 text-[13px] sm:px-[18px]">
              <p class="text-muted-foreground m-0 sm:hidden">
                {r.node}{r.handed ? ` · members here: ${r.handed}` : ''}
              </p>
              {#each r.why as line (line)}<p class="m-0">{line}</p>{/each}
              <p class="text-muted-foreground m-0">
                {r.lastAt
                  ? `Last checked from here ${relativeTime(r.lastAt, now)}.`
                  : 'Not checked from here yet.'}
              </p>
              <div class="flex flex-wrap items-center gap-x-4">
                {#if r.target}
                  <Link
                    href={countryRuns(code, r.target)}
                    class="text-primary inline-flex min-h-11 items-center font-medium hover:underline"
                  >
                    Run history
                  </Link>
                {/if}
                <Link
                  href={edgesPaths.node(r.nodeSlug)}
                  class="text-primary inline-flex min-h-11 items-center font-medium hover:underline"
                >
                  Open its node
                </Link>
              </div>
            </div>
          {/if}
        </li>
      {/each}
    </ul>
  {/if}
  {#snippet foot()}{HANDED_SCOPE}{/snippet}
</Card>

<div class="mt-4">
  <Card label="Locations set for it" icon={MapPin} count={view.meantFor.length || null}>
    {#if view.meantFor.length === 0}
      <p class="text-muted-foreground border-border/70 border-t px-4 py-3 text-sm sm:px-[18px]">
        No provider location is set for this country. Every location's addresses serve it.
      </p>
    {:else}
      {#each view.meantFor as l (l.locationId)}
        {@const w = meantForWords(l)}
        <KvRow label={l.label} hint={w.detail} keyWidth="160px">
          <StatusPill
            kind={l.blocked ? 'bad' : l.grade === 'proven' || l.mark === 'proven' ? 'ok' : 'muted'}
            label={l.blocked
              ? 'Blocked'
              : l.grade === 'proven' || l.mark === 'proven'
                ? 'Works'
                : 'Not known'}
            title={w.state}
          />
        </KvRow>
      {/each}
    {/if}
  </Card>
</div>
