<script lang="ts">
  import { cn } from '@client/lib/utils';
  import { Button, buttonVariants } from '@client/components/ui/button';
  import Link from '@client/components/Link.svelte';
  import type { EdgeProviderAccountAdmin } from '@shared/contracts/edges';
  import FakeBadge from '../components/FakeBadge.svelte';
  import { edgesPaths } from '../lib/routes';
  import { providerLabel } from '../lib/format';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { holdsAddresses } from './accountWords';
  import {
    accountReadiness,
    capShare,
    inUseWords,
    monthWords,
    monthNote,
    taskHref,
    type Counts,
    type NextAction,
  } from './providerWords';

  interface Props {
    account: EdgeProviderAccountAdmin;
    counts?: Counts | null;
    busy?: boolean;
    onNext?: (action: NextAction) => void;
  }
  let { account: a, counts = null, busy = false, onNext }: Props = $props();
  const { pill, line, next } = $derived(accountReadiness(a));
  const used = $derived(inUseWords(counts));
  const month = $derived(monthWords(a.cost));
  const bar = $derived(capShare(a.cost));
  const note = $derived(monthNote(a.cost));
</script>

<div
  data-testid="account-card"
  class="hover:bg-accent/40 relative grid min-w-0 items-center gap-x-4 gap-y-2.5 px-4 py-3.5 text-sm lg:grid-cols-[minmax(0,1fr)_minmax(0,1.25fr)_minmax(0,1fr)_9.5rem]"
>
  <div class="min-w-0">
    <div class="flex flex-wrap items-center gap-2">
      <Link
        href={edgesPaths.provider(a.id)}
        class="font-display hover:text-primary focus-visible:ring-ring/50 rounded font-bold [overflow-wrap:anywhere] after:absolute after:inset-0 focus-visible:ring-3"
      >
        {a.name}
      </Link>
      <StatusPill kind={pill.kind} label={pill.label} class="ms-auto lg:hidden" />
    </div>
    <div class="text-muted-foreground mt-1 flex flex-wrap items-center gap-2 text-[13px]">
      {providerLabel(a.provider)}<FakeBadge fake={a.fake} />
    </div>
  </div>
  <div class="min-w-0">
    <StatusPill kind={pill.kind} label={pill.label} class="mb-1 hidden lg:inline-flex" />
    <p class="m-0 text-[13px] [overflow-wrap:anywhere]">{line}</p>
  </div>
  <dl class="m-0 grid grid-cols-[minmax(0,0.8fr)_minmax(0,1.2fr)] gap-3 tabular-nums">
    <div>
      <dt class="text-muted-foreground text-xs">In use</dt>
      <dd class="m-0 font-semibold">
        {holdsAddresses(a) ? used.value : 'DNS only'}
        {#if holdsAddresses(a) && used.unit}<small class="text-muted-foreground block font-normal">
            {used.unit}
          </small>{/if}
      </dd>
    </div>
    <div>
      <dt class="text-muted-foreground text-xs">This month</dt>
      <dd class="m-0 text-[13px] font-semibold [overflow-wrap:anywhere]">
        {#if month}{month.value} {month.unit ?? ''}{:else}–{/if}
        {#if bar}
          <div
            class="bg-muted mt-1.5 h-1.5 overflow-hidden rounded-full"
            role="img"
            aria-label={bar.label}
          >
            <span
              class={cn(
                'block h-full rounded-full',
                bar.tone === 'bad'
                  ? 'bg-destructive'
                  : bar.tone === 'warn'
                    ? 'bg-warning'
                    : 'bg-primary',
              )}
              style:width={`${bar.share * 100}%`}
            ></span>
          </div>
        {/if}
        {#if note}<small class="text-muted-foreground block text-xs font-normal">{note}</small>{/if}
      </dd>
    </div>
  </dl>
  {#if next}
    <div class="relative z-10 justify-self-start lg:justify-self-end">
      {#if next.action === 'locations' || next.action === 'settings'}
        <Link
          href={taskHref(a.id, next)!}
          class={buttonVariants({ size: 'sm', variant: 'outline', class: 'max-sm:min-h-11' })}
        >
          {next.button}
        </Link>
      {:else}
        {@const action = next.action}
        <Button
          size="sm"
          variant="outline"
          class="max-sm:min-h-11"
          disabled={busy}
          onclick={() => onNext?.(action)}
        >
          {busy ? 'Working' : next.button}
        </Button>
      {/if}
    </div>
  {:else}
    <span class="text-primary text-[13px] font-medium lg:justify-self-end" aria-hidden="true">
      View account →
    </span>
  {/if}
</div>
