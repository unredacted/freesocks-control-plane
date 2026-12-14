<script lang="ts">
  /**
   * A small rounded label: what a node is ("Fronted", "WARP", "Direct · 3"),
   * or, with `onclick` / `pressed`, a filter ("Action needed 1"). The colour is
   * the kind of thing, not its health (health is a StatusPill).
   *
   * Props:
   *   label: string
   *   tone?: 'muted' | 'accent' | 'info' | 'warn'
   *   count?: number | null     after the label, in mono
   *   pressed?: boolean         a filter chip that is on (accent); makes it a toggle button
   *   onclick?: () => void      a filter chip
   *   class?: string
   */
  import { cn } from '@client/lib/utils';

  interface Props {
    label: string;
    tone?: 'muted' | 'accent' | 'info' | 'warn';
    count?: number | null;
    pressed?: boolean;
    onclick?: () => void;
    class?: string;
  }
  let { label, tone = 'muted', count = null, pressed, onclick, class: className }: Props = $props();

  const LOOK = {
    muted: 'bg-muted text-muted-foreground',
    accent: 'bg-primary/15 text-primary',
    info: 'bg-info-soft text-info',
    warn: 'bg-warning-soft text-warning',
  } as const;
  const look = $derived(
    cn(
      'inline-flex min-h-5 max-w-full items-center gap-1 rounded-full px-[7px] text-[11.5px] font-semibold whitespace-normal [overflow-wrap:anywhere]',
      LOOK[pressed ? 'accent' : tone],
      onclick &&
        'focus-visible:ring-ring/50 min-h-7 px-2.5 text-xs outline-none hover:brightness-110 focus-visible:ring-3',
      className,
    ),
  );
</script>

{#snippet inner()}
  {label}
  {#if count !== null && count !== undefined}<span class="font-mono tabular-nums">
      {count}
    </span>{/if}
{/snippet}

{#if onclick}
  <button type="button" data-slot="chip" class={look} aria-pressed={pressed} {onclick}>
    {@render inner()}
  </button>
{:else}
  <span data-slot="chip" class={look}>{@render inner()}</span>
{/if}
