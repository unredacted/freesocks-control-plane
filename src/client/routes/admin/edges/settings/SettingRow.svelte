<script lang="ts">
  /**
   * One line of Settings -> Everyday: the setting's name in bold, one sentence
   * under it, and its control at the right (a switch, a short number, a value
   * with a link). A message under the line (a number out of range) spans it.
   *
   * Props:
   *   id: string              element id (`?field=` scrolls to it)
   *   label: string
   *   hint: string            one sentence (element id `<id>-hint`, for the control's aria-describedby)
   *   labelFor?: string       the control's id, so the name is its label
   *   flash?: boolean         ring it for a moment (a deep link landed here)
   *   stack?: boolean         on a phone the control goes under the words (a number, a value)
   *   control: Snippet
   *   message?: Snippet       under the line (an error, a note); hidden while it draws nothing
   */
  import type { Snippet } from 'svelte';
  import { cn } from '@client/lib/utils';

  interface Props {
    id: string;
    label: string;
    hint: string;
    labelFor?: string;
    flash?: boolean;
    stack?: boolean;
    control: Snippet;
    message?: Snippet;
  }
  let {
    id,
    label,
    hint,
    labelFor,
    flash = false,
    stack = false,
    control,
    message,
  }: Props = $props();
</script>

<div
  {id}
  class={cn(
    'border-border/70 grid scroll-mt-24 grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1.5 border-t px-4 py-3 transition-shadow duration-300 motion-reduce:transition-none sm:grid-cols-[minmax(0,1fr)_minmax(0,220px)] sm:px-[18px]',
    flash && 'ring-ring/60 ring-2 ring-inset',
  )}
  data-slot="setting-row"
>
  <div class="min-w-0">
    {#if labelFor}
      <label for={labelFor} class="block text-sm font-semibold">{label}</label>
    {:else}
      <span class="block text-sm font-semibold">{label}</span>
    {/if}
    <span id={`${id}-hint`} class="text-muted-foreground block text-[12.5px]">{hint}</span>
  </div>
  <div
    class={cn(
      'flex min-w-0 items-center justify-end gap-2',
      stack && 'max-sm:col-span-full max-sm:justify-start',
    )}
  >
    {@render control()}
  </div>
  {#if message}
    <!-- Hidden while the snippet draws nothing (a line without a note). -->
    <div class="col-span-full text-xs empty:hidden">{@render message()}</div>
  {/if}
</div>
