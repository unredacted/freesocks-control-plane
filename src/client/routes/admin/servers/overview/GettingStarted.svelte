<script lang="ts">
  import type { SetupStatusResponse } from '@shared/contracts/edges';
  import ArrowRight from '@lucide/svelte/icons/arrow-right';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Server from '@lucide/svelte/icons/server';
  import Link from '@client/components/Link.svelte';
  import { Button, buttonVariants } from '@client/components/ui/button';
  import ReadinessChecklist from '../../edges/components/ReadinessChecklist.svelte';
  import type { StartStep } from './fleetModel';
  import { serversPaths } from '../lib/routes';

  interface Props {
    current: StartStep;
    readiness?: SetupStatusResponse | null;
    onFront: () => void;
    onAccount: () => void;
  }
  let { current, readiness, onFront, onAccount }: Props = $props();
</script>

{#if !current.optional && current.action.kind === 'link'}
  <section class="bg-popover rounded-2xl border px-5 py-8 text-center sm:py-12">
    <div class="bg-primary/10 text-primary mx-auto mb-4 grid size-12 place-items-center rounded-xl">
      <Server class="size-6" aria-hidden="true" />
    </div>
    <h2 class="font-display text-2xl font-bold">{current.title}</h2>
    <p class="text-muted-foreground mx-auto mt-2 mb-5 max-w-sm text-sm">{current.line}</p>
    <Link href={current.action.href} class={buttonVariants()}>
      {current.action.label}<ArrowRight aria-hidden="true" />
    </Link>
  </section>
{:else}
  <details class="bg-popover group rounded-2xl border">
    <summary
      class="hover:bg-accent/50 flex cursor-pointer list-none items-center gap-3 rounded-xl px-4 py-3.5 text-sm sm:px-[18px]"
    >
      <ChevronRight class="size-4 shrink-0 group-open:rotate-90" aria-hidden="true" />
      <span class="font-semibold">Use a provider address</span>
      <span class="text-muted-foreground text-xs">Optional</span>
    </summary>
    <div class="border-t p-4">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="max-w-lg">
          <h2 class="text-sm font-semibold">{current.title}</h2>
          <p class="text-muted-foreground mt-1 text-sm">{current.line}</p>
        </div>
        {#if current.action.kind === 'front'}
          <Button size="sm" onclick={onFront}>{current.action.label}</Button>
        {:else if current.action.kind === 'account'}
          <Button size="sm" onclick={onAccount}>{current.action.label}</Button>
        {:else}
          <Link href={current.action.href} class={buttonVariants({ size: 'sm' })}>
            {current.action.label}
          </Link>
        {/if}
      </div>
      {#if readiness && readiness.steps.length > 0}
        <details class="mt-3">
          <summary class="text-primary cursor-pointer text-sm">View requirements</summary>
          <ReadinessChecklist status={readiness} compact class="mt-4" />
        </details>
      {/if}
      <Link
        href={serversPaths.setup()}
        class="text-primary mt-3 inline-flex items-center text-sm underline-offset-4 hover:underline"
      >
        Set up FCP
      </Link>
    </div>
  </details>
{/if}
