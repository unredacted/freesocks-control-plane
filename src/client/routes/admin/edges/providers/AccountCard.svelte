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
    monthlyCost,
    credentialStatus,
    locationStatus,
    taskHref,
    type Counts,
    type NextAction,
  } from './providerWords';

  interface Props {
    account: EdgeProviderAccountAdmin;
    counts?: Counts | null;
    busy?: boolean;
    interrupted?: boolean;
    onNext?: (action: NextAction) => void;
  }
  let { account: a, counts = null, busy = false, interrupted = false, onNext }: Props = $props();
  const { pill, line, next } = $derived(accountReadiness(a));
  const used = $derived(inUseWords(counts));
  const month = $derived(monthlyCost(a.cost));
  const bar = $derived(capShare(a.cost));
</script>

<div
  data-testid="account-card"
  class="hover:bg-accent/40 relative grid min-w-0 items-center gap-x-4 gap-y-2.5 px-4 py-3.5 text-sm lg:grid-cols-[minmax(0,1fr)_minmax(0,1.35fr)_minmax(0,1.4fr)_9.5rem] [overflow-wrap:anywhere]"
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
    <div class="text-[13px]">
      <span class="text-muted-foreground">Credentials</span>
      {credentialStatus(a)}
      {#if interrupted}<p role="alert" class="text-destructive">
          Credential check interrupted. Retry the test.
        </p>{/if}
      <span class="block">
        <span class="text-muted-foreground">
          {a.locations.length === 1 && holdsAddresses(a) ? a.locations[0]!.label : 'Locations'}
        </span>
        {locationStatus(a)}
      </span>
    </div>
    {#if next}<p class="mt-1 text-[13px]">{line}</p>{/if}
  </div>
  <dl class="m-0 grid grid-cols-[minmax(0,0.65fr)_minmax(0,1.35fr)] gap-3 tabular-nums">
    <div>
      <dt class="text-muted-foreground text-xs">In use</dt>
      <dd class="m-0 font-semibold">
        {holdsAddresses(a) ? used.value : 'DNS only'}
        {#if holdsAddresses(a) && used.unit}<small class="text-muted-foreground block font-normal">
            {used.unit}
          </small>{/if}
      </dd>
    </div>
    {#if holdsAddresses(a)}
      <div>
        <dt class="text-muted-foreground text-xs">Monthly cost</dt>
        <dd class="m-0 text-[13px]">
          <strong>{month.value}</strong>
          {#if month.warning || a.cost?.spend.plusTraffic || a.cost?.spend.edges === 0}<span
              class="block"
            >
              {month.detail}
            </span>{/if}
          <span class="text-muted-foreground block text-xs">{month.limit}</span>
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
        </dd>
      </div>
    {/if}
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
