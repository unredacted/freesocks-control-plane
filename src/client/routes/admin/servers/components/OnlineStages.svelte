<script lang="ts">
  /**
   * A new node's five stages to members, in plain words (lib/addNodeFlow.ts
   * `onlineStages`): the node called in, fetched its setup, checked the
   * machine, FCP's app check (or, fronted, its fronting), members can get it.
   * A bar above, each stage with a short fact at its end. The same list on Add
   * a node's Online step and on the node page, so closing the dialog loses
   * nothing.
   *
   * Props: intent (null before the node calls in), fronted, bar? (default true)
   */
  import Check from '@lucide/svelte/icons/check';
  import CircleAlert from '@lucide/svelte/icons/circle-alert';
  import { cn } from '@client/lib/utils';
  import { onlineStages, stageProgress, type StageIntent } from '../lib/addNodeFlow';

  let {
    intent,
    fronted,
    bar = true,
  }: { intent: StageIntent | null; fronted: boolean; bar?: boolean } = $props();

  const stages = $derived(onlineStages(intent, { fronted }));
  const progress = $derived(stageProgress(stages));
</script>

<div data-slot="online-stages" class="space-y-2">
  {#if bar}
    <div
      class="bg-muted h-1.5 overflow-hidden rounded-full"
      role="progressbar"
      aria-label="Progress"
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={progress.percent}
    >
      <div
        class={cn(
          'h-full rounded-full transition-[width]',
          stages.some((s) => s.state === 'failed') ? 'bg-destructive' : 'bg-primary',
        )}
        style:width={`${progress.percent}%`}
      ></div>
    </div>
  {/if}
  <ol class="flex flex-col">
    {#each stages as s (s.key)}
      <li
        class={cn(
          'grid grid-cols-[1.125rem_minmax(0,1fr)_auto] items-center gap-2 rounded-md px-2 py-1.5 text-[13px]',
          s.state === 'todo' && 'text-muted-foreground',
          s.state === 'current' && 'bg-primary/10 font-semibold',
          s.state === 'failed' && 'bg-destructive/10 text-destructive font-semibold',
        )}
        aria-current={s.state === 'current' ? 'step' : undefined}
      >
        {#if s.state === 'done'}
          <Check class="text-primary size-4" aria-hidden="true" />
        {:else if s.state === 'failed'}
          <CircleAlert class="size-4" aria-hidden="true" />
        {:else}
          <span
            class={cn(
              'mx-auto size-3 rounded-full border',
              s.state === 'current' && 'border-primary border-[4px]',
            )}
            aria-hidden="true"
          ></span>
        {/if}
        <span>
          {s.label}<span class="sr-only">
            {s.state === 'done'
              ? ', done'
              : s.state === 'current'
                ? ', under way'
                : s.state === 'failed'
                  ? ', stopped'
                  : ', next'}
          </span>
        </span>
        <span
          class={cn(
            'text-xs tabular-nums',
            s.state === 'failed' ? 'text-destructive' : 'text-muted-foreground',
          )}
        >
          {s.detail ?? (s.state === 'current' ? 'waiting' : '')}
        </span>
      </li>
    {/each}
  </ol>
</div>
