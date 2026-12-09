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

<div data-slot="online-stages">
  {#if bar}
    <div
      class="bg-muted mb-3 h-1.5 overflow-hidden rounded-full"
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
          'grid grid-cols-[22px_minmax(0,1fr)_auto] items-center gap-2 py-1.5 text-[13.5px]',
          s.state === 'todo' && 'text-muted-foreground/70',
        )}
        aria-current={s.state === 'current' ? 'step' : undefined}
      >
        {#if s.state === 'done'}
          <span class="text-primary font-bold" aria-hidden="true">✓</span>
        {:else if s.state === 'current'}
          <span
            class="border-border border-t-foreground size-3.5 animate-spin rounded-full border-2"
            aria-hidden="true"
          ></span>
        {:else if s.state === 'failed'}
          <span class="text-destructive font-bold" aria-hidden="true">✕</span>
        {:else}
          <span aria-hidden="true">·</span>
        {/if}
        <span
          class={cn('min-w-0', (s.state === 'current' || s.state === 'failed') && 'font-semibold')}
        >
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
            'font-mono text-xs',
            s.state === 'failed' ? 'text-destructive' : 'text-muted-foreground',
          )}
        >
          {s.detail ?? ''}
        </span>
      </li>
    {/each}
  </ol>
</div>
