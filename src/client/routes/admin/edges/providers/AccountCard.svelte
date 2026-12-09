<script lang="ts">
  /**
   * One provider account on the Providers tab: its name and ONE state pill,
   * what it makes and where ("Load balancers · 4 locations"), then either
   * what it holds and costs (In use with its spares; this month against its
   * limit, with a bar when it has one) or, while it is not ready, one line and
   * one button ("Make one test address to trust it." · Test it). The whole
   * card opens the account page; the button sits above that link.
   * Words: ./providerWords.ts.
   *
   * Props:
   *   account: EdgeProviderAccountAdmin
   *   counts?: { published; standby; draining } | null     from providers/usage
   *   busy?: boolean                 its button's work is running
   *   onNext?: (action) => void      the button (enable | credentials | address)
   */
  import { cn } from '@client/lib/utils';
  import { Button } from '@client/components/ui/button';
  import Link from '@client/components/Link.svelte';
  import type { EdgeProviderAccountAdmin } from '@shared/contracts/edges';
  import FakeBadge from '../components/FakeBadge.svelte';
  import { edgesPaths } from '../lib/routes';
  import StatusPill from '../../servers/ui/StatusPill.svelte';
  import { holdsAddresses } from './accountWords';
  import {
    accountNext,
    accountPill,
    capShare,
    inUseWords,
    kindLine,
    monthWords,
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

  const pill = $derived(accountPill(a));
  const next = $derived(accountNext(a));
  const used = $derived(inUseWords(counts));
  const month = $derived(monthWords(a.cost));
  const bar = $derived(capShare(a.cost));
  const BAR: Record<string, string> = {
    ok: 'bg-primary',
    warn: 'bg-warning',
    bad: 'bg-destructive',
    info: 'bg-info',
    muted: 'bg-muted-status',
  };
</script>

<div
  data-testid="account-card"
  class="bg-card hover:bg-accent/40 focus-within:ring-ring/50 relative flex h-full flex-col gap-1.5 rounded-xl border px-3.5 py-3 transition-colors focus-within:ring-3"
>
  <div class="flex min-w-0 items-center gap-2">
    <Link
      href={edgesPaths.provider(a.id)}
      class="min-w-0 font-bold break-words outline-none after:absolute after:inset-0 after:rounded-xl"
    >
      {a.name}
    </Link>
    <StatusPill kind={pill.kind} label={pill.label} class="ms-auto shrink-0" />
  </div>
  <p class="text-muted-foreground m-0 flex flex-wrap items-center gap-2 text-[12.5px]">
    {kindLine(a)}
    <FakeBadge fake={a.fake} />
  </p>

  {#if next}
    <p class="m-0 text-[12.5px]">{next.line}</p>
    <Button
      size="sm"
      variant="outline"
      class="relative z-10 mt-auto self-start"
      disabled={busy}
      onclick={() => onNext?.(next.action)}
    >
      {busy ? 'Working' : next.button}
    </Button>
  {:else if !holdsAddresses(a)}
    <p class="m-0 text-[12.5px]">It writes the address names in its DNS zones.</p>
  {:else}
    <dl class="mt-auto grid grid-cols-2 gap-x-3 pt-1">
      <div>
        <dt class="text-muted-foreground text-xs">In use</dt>
        <dd class="font-display m-0 text-xl leading-tight font-bold tabular-nums">
          {used.value}
          {#if used.unit}<small
              class="text-muted-foreground ms-1 font-sans text-[13px] font-medium"
            >
              {used.unit}
            </small>{/if}
        </dd>
      </div>
      <div>
        <dt class="text-muted-foreground text-xs">This month</dt>
        <dd class="font-display m-0 text-xl leading-tight font-bold tabular-nums">
          {#if month}
            {month.value}
            {#if month.unit}<small
                class="text-muted-foreground ms-1 font-sans text-[13px] font-medium"
              >
                {month.unit}
              </small>{/if}
          {:else}
            <span class="text-muted-foreground font-sans text-[13px] font-medium">
              No price set
            </span>
          {/if}
        </dd>
      </div>
    </dl>
    {#if bar}
      <div
        class="bg-muted mt-1 h-1 overflow-hidden rounded-full"
        role="img"
        aria-label={bar.label}
        title={bar.label}
      >
        <i class={cn('block h-full', BAR[bar.tone])} style:width={`${Math.round(bar.share * 100)}%`}
        ></i>
      </div>
    {/if}
  {/if}
</div>
