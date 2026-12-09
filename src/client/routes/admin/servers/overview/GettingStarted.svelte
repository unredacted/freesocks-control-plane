<script lang="ts">
  /**
   * The first-run card (fleetModel.ts `gettingStarted`): five steps from what
   * is already there, the first one not done carries the button. Adding a
   * backend and a first node go through Set up FCP (`/admin/setup`), which the
   * head links to again once a backend exists. It shows only
   * until the first node is fronted. The fleet readiness checklist (what
   * fronting needs: account, template, trust, ...) nests under "Front a node".
   *
   * Props:
   *   steps: StartStep[]
   *   done: number
   *   readiness?: SetupStatusResponse | null   the fleet's setup status
   *   onFront: () => void                      opens the Front a node dialog
   *   onAccount: () => void                    opens the Add a provider account dialog
   */
  import type { SetupStatusResponse } from '@shared/contracts/edges';
  import Check from '@lucide/svelte/icons/check';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Rocket from '@lucide/svelte/icons/rocket';
  import Link from '@client/components/Link.svelte';
  import { Button, buttonVariants } from '@client/components/ui/button';
  import { cn } from '@client/lib/utils';
  import ReadinessChecklist from '../../edges/components/ReadinessChecklist.svelte';
  import Card from '../ui/Card.svelte';
  import type { StartStep } from './fleetModel';
  import { serversPaths } from '../lib/routes';

  interface Props {
    steps: readonly StartStep[];
    done: number;
    readiness?: SetupStatusResponse | null;
    onFront: () => void;
    onAccount: () => void;
  }
  let { steps, done, readiness = null, onFront, onAccount }: Props = $props();

  const readyDone = $derived(
    readiness
      ? readiness.steps.filter((s) => s.status === 'done' || s.status === 'skipped').length
      : 0,
  );
</script>

{#snippet right()}
  <span>
    {done} of {steps.length} done
    {#if steps[0]?.state === 'done'}
      <!-- Set up FCP again: it opens on the first step not done. -->
      ·
      <Link href={serversPaths.setup()} class="text-primary underline-offset-4 hover:underline">
        Set up FCP
      </Link>
    {/if}
  </span>
{/snippet}

<Card label="Getting started" icon={Rocket} {right}>
  <ol class="m-0 list-none p-0">
    {#each steps as s, i (s.id)}
      <li
        class={cn(
          'border-border/70 grid grid-cols-[28px_minmax(0,1fr)] items-start gap-3 border-t px-4 py-3 sm:grid-cols-[28px_minmax(0,1fr)_auto] sm:items-center sm:px-[18px]',
          s.state === 'current' && 'bg-accent/40',
        )}
        aria-current={s.state === 'current' ? 'step' : undefined}
      >
        <span
          class={cn(
            'grid size-7 place-items-center rounded-full text-xs font-bold',
            s.state === 'done' && 'bg-primary text-primary-foreground',
            s.state === 'current' && 'border-primary text-primary border-2',
            s.state === 'upcoming' && 'text-muted-foreground border',
          )}
          aria-hidden="true"
        >
          {#if s.state === 'done'}<Check class="size-3.5" />{:else}{i + 1}{/if}
        </span>
        <div class="min-w-0">
          <p
            class={cn(
              'm-0 text-sm font-semibold',
              s.state === 'done' && 'text-muted-foreground font-medium',
            )}
          >
            {s.title}
            {#if s.state === 'done'}<span class="sr-only">(done)</span>{/if}
          </p>
          {#if s.state !== 'done'}
            <p class="text-muted-foreground m-0 text-[12.5px]">{s.line}</p>
          {/if}
          {#if s.id === 'front' && readiness && readiness.steps.length > 0}
            <details class="mt-2" open={s.state === 'current'}>
              <summary
                class="text-muted-foreground hover:text-foreground cursor-pointer text-[12.5px]"
              >
                What fronting needs: {readyDone} of {readiness.steps.length} done
              </summary>
              <ReadinessChecklist status={readiness} compact class="mt-2" />
            </details>
          {/if}
        </div>
        {#if s.state === 'current'}
          <div class="col-start-2 sm:col-start-auto">
            {#if s.action.kind === 'front'}
              <Button size="sm" onclick={onFront}>{s.action.label}</Button>
            {:else if s.action.kind === 'account'}
              <Button size="sm" onclick={onAccount}>{s.action.label}</Button>
            {:else}
              <Link href={s.action.href} class={buttonVariants({ size: 'sm' })}>
                {s.action.label}
                <ChevronRight class="rtl:rotate-180" aria-hidden="true" />
              </Link>
            {/if}
          </div>
        {/if}
      </li>
    {/each}
  </ol>
</Card>
