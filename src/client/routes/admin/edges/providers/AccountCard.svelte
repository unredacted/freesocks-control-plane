<script lang="ts">
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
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
  const fronts = $derived(holdsAddresses(a));
  const location = $derived(a.locations.length === 1 && fronts ? a.locations[0]!.label : null);
  const uid = $props.id();
  let expanded = $state(false);
</script>

<div data-testid="account-card" class="text-sm [overflow-wrap:anywhere]">
  <div
    class="hover:bg-accent/40 relative grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-2 px-4 py-2.5 md:grid-cols-[var(--account-cols)]"
  >
    <div class="min-w-0">
      <Link
        href={edgesPaths.provider(a.id)}
        class="font-display text-primary hover:underline focus-visible:ring-ring/50 rounded font-semibold after:absolute after:inset-0 focus-visible:ring-3"
      >
        {a.name}
      </Link>
      <div
        class="text-muted-foreground mt-0.5 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-[13px]"
      >
        <span>{providerLabel(a.provider)}{location ? ' · ' + location : ''}</span>
        <FakeBadge fake={a.fake} />
      </div>
    </div>
    <div
      class="min-w-0 max-w-36 justify-self-end text-end md:max-w-full md:justify-self-start md:text-start"
    >
      <StatusPill kind={pill.kind} label={pill.label} />
      {#if fronts && a.locations.length > 1}
        <span class="text-muted-foreground mt-0.5 block text-xs">{locationStatus(a)}</span>
      {/if}
    </div>
    <dl
      class={cn(
        'col-span-full m-0 grid grid-cols-[minmax(0,.8fr)_minmax(0,1.2fr)] gap-3 tabular-nums md:contents',
        !next && 'max-md:row-start-2 max-md:pe-20',
      )}
    >
      <div>
        <dt class="text-muted-foreground text-xs md:sr-only">In use</dt>
        <dd class="m-0 font-semibold">
          {fronts ? used.value : 'DNS only'}
          {#if fronts && used.unit}<small class="text-muted-foreground block font-normal">
              {used.unit}
            </small>{/if}
        </dd>
      </div>
      <div>
        {#if fronts}
          <dt class="text-muted-foreground text-xs md:sr-only">Monthly cost</dt>
          <dd class="m-0 text-[13px]">
            <strong>{month.value}</strong>
            {#if a.cost?.spend.plusTraffic}<span class="text-muted-foreground block text-xs">
                Traffic may cost extra
              </span>{/if}
            {#if a.cost?.monthlyCap != null}
              <span class="text-muted-foreground block text-xs">{month.limit}</span>
            {/if}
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
        {/if}
      </div>
    </dl>
    <div
      class={cn(
        'relative z-10 flex flex-wrap items-center gap-1 md:justify-end',
        next
          ? 'max-md:col-span-full max-md:justify-between'
          : 'max-md:row-start-2 max-md:col-start-2 max-md:justify-self-end',
      )}
    >
      {#if next}
        <div>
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
            {#if action === 'address'}<span class="text-muted-foreground mt-0.5 block text-xs">
                Charges may apply
              </span>{/if}
          {/if}
        </div>
      {/if}
      <Button
        size="sm"
        variant="ghost"
        aria-label={`Details for ${a.name}`}
        aria-expanded={expanded}
        aria-controls={uid}
        class="text-muted-foreground min-w-11 max-sm:min-h-11 md:min-w-8 md:px-1"
        onclick={() => (expanded = !expanded)}
      >
        <span class="md:hidden">Details</span>
        <ChevronDown class={cn('size-4', expanded && 'rotate-180')} aria-hidden="true" />
      </Button>
    </div>
    {#if interrupted}<p role="alert" class="text-destructive col-span-full">
        Credential check interrupted. Retry the test.
      </p>{/if}
  </div>
  <div id={uid} hidden={!expanded} class="bg-accent/20 px-4 py-3 text-[13px]">
    <div class="flex flex-wrap gap-x-5 gap-y-1">
      <span><span class="text-muted-foreground">Credentials</span> {credentialStatus(a)}</span>
      {#if fronts}
        {#if a.locations.length <= 1}
          <span>
            <span class="text-muted-foreground">{location ?? 'Locations'}</span>
            {locationStatus(a)}
          </span>
        {/if}
        <span>{month.detail}</span>
        {#if a.cost?.monthlyCap == null}<span>{month.limit}</span>{/if}
      {/if}
    </div>
    {#if next}<p class="mt-1">{line}</p>{/if}
    <Link
      href={edgesPaths.provider(a.id)}
      class="text-primary mt-1 inline-flex items-center font-medium hover:underline"
    >
      View account →
    </Link>
  </div>
</div>
