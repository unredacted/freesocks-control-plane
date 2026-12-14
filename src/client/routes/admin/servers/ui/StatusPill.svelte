<script lang="ts">
  /**
   * A status as a dot and a word on a soft fill of its colour: "Healthy",
   * "1 warning", "Blocked in 1 country", "Setting up". The word carries the
   * meaning; the colour repeats it. `busy` is work in progress: the info
   * colour, with a dot that turns (still under reduced motion: it stops).
   *
   * Props:
   *   kind: PillKind         'ok' | 'warn' | 'bad' | 'info' | 'muted' | 'busy'
   *   label: string          the word
   *   size?: 'sm' | 'lg'     lg sits beside a node's name in its header
   *   title?: string         a longer reason on hover
   *   class?: string
   */
  import { cn } from '@client/lib/utils';
  import type { PillKind } from './parts';

  interface Props {
    kind: PillKind;
    label: string;
    size?: 'sm' | 'lg';
    title?: string;
    class?: string;
  }
  let { kind, label, size = 'sm', title, class: className }: Props = $props();

  const LOOK: Record<PillKind, string> = {
    ok: 'bg-success-soft text-success',
    warn: 'bg-warning-soft text-warning',
    bad: 'bg-destructive/15 text-destructive',
    info: 'bg-info-soft text-info',
    busy: 'bg-info-soft text-info',
    muted: 'bg-muted text-muted-foreground',
  };
</script>

<span
  data-slot="status-pill"
  data-kind={kind}
  class={cn(
    'inline-flex min-w-0 max-w-full items-center rounded-xl font-semibold whitespace-normal [overflow-wrap:anywhere]',
    size === 'lg'
      ? 'min-h-7 gap-1.5 ps-2.5 pe-3 text-[13px]'
      : 'min-h-6 gap-1.5 ps-2 pe-2.5 text-[12.5px]',
    LOOK[kind],
    className,
  )}
  {title}
>
  {#if kind === 'busy'}
    <span
      class="size-[9px] shrink-0 animate-spin rounded-full bg-[conic-gradient(currentColor_0_70%,transparent_0)] motion-reduce:animate-none"
      aria-hidden="true"
    ></span>
  {:else}
    <span class="size-[7px] shrink-0 rounded-full bg-current" aria-hidden="true"></span>
  {/if}
  <span class="min-w-0">{label}</span>
</span>
