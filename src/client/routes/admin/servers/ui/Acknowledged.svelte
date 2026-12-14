<script lang="ts">
  import { tick } from 'svelte';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import { useAcknowledgments, type Alert } from '../lib/acknowledgments.svelte';
  import { cn } from '@client/lib/utils';

  let { items }: { items: Alert[] } = $props();
  const prefs = useAcknowledgments();
  const uid = $props.id();
  let open = $state(false);
  let toggle = $state<HTMLButtonElement>();
  const undo = $derived(items.filter((item) => prefs().last.includes(item.id)));
  const button =
    'text-primary focus-visible:ring-ring min-h-9 rounded px-1 text-[13px] font-semibold hover:underline focus-visible:ring-2';

  async function restore(alerts: Alert[]) {
    const section = toggle?.closest('section');
    prefs().change(alerts, false);
    if (items.length === 0) open = false;
    await tick();
    const target = toggle ?? section;
    if (target === section) section?.setAttribute('tabindex', '-1');
    target?.focus();
  }
</script>

{#if items.length}
  <div class="text-muted-foreground border-t px-4 py-1 text-[13px]">
    <div class="flex items-center gap-2">
      <button
        type="button"
        data-ack-summary
        bind:this={toggle}
        aria-expanded={open}
        aria-controls={open ? uid : undefined}
        class="hover:text-foreground focus-visible:ring-ring flex min-h-10 flex-1 items-center gap-1.5 rounded text-start font-semibold focus-visible:ring-2"
        onclick={() => (open = !open)}
      >
        <ChevronRight class={cn('size-4', open && 'rotate-90')} aria-hidden="true" />
        Acknowledged · {items.length}
      </button>
      {#if undo.length}
        <button type="button" class={button} onclick={() => restore(undo)}>Undo</button>
      {/if}
    </div>
    {#if prefs().temporary}
      <p class="pb-2" role="status">
        Browser storage unavailable. Changes last only until you leave Servers.
      </p>
    {/if}
    {#if open}
      <div id={uid}>
        <p class="pb-2">
          {prefs().temporary ? 'Only for this visit.' : 'Only for you in this browser.'} Service and checks
          are unchanged. New or changed alerts return automatically.
        </p>
        <ul aria-label="Acknowledged alerts" class="divide-y">
          {#each items as item (item.id)}
            <li class="flex items-center gap-3 border-t py-2">
              <span class="min-w-0 flex-1 wrap-anywhere">
                <strong class="text-foreground block font-semibold">{item.title}</strong>
                {item.detail}
              </span>
              <button
                type="button"
                class={button}
                aria-label={`Restore ${item.title} · ${item.detail}`}
                onclick={() => restore([item])}
              >
                Restore
              </button>
            </li>
          {/each}
        </ul>
      </div>
    {/if}
  </div>
{/if}
