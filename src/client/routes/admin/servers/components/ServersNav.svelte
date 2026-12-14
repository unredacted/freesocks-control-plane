<script lang="ts">
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import Check from '@lucide/svelte/icons/check';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { resultsBack } from '../lib/nodeFilter.svelte';
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';
  import { edgesPaths } from '../../edges/lib/routes';
  import { serversPaths, type ServersTab } from '../lib/routes';

  interface Props {
    current: ServersTab;
    compact?: boolean;
    backend?: string;
  }
  let { current, backend, compact = false }: Props = $props();

  // The Nodes destination also returns to a local list when a row opened this page.
  const back = resultsBack();
  const links = $derived<Array<{ id: ServersTab; label: string; href: string }>>([
    { id: 'overview', label: 'Overview', href: serversPaths.overview() },
    { id: 'nodes', label: 'Nodes', href: back?.href ?? serversPaths.nodes({ backend }) },
    { id: 'countries', label: 'Countries', href: edgesPaths.countries() },
    { id: 'snis', label: 'SNIs', href: edgesPaths.names() },
    { id: 'providers', label: 'Providers', href: edgesPaths.providers() },
    { id: 'settings', label: 'Settings', href: edgesPaths.settings() },
  ]);
  const label = $derived(links.find((l) => l.id === current)?.label);
</script>

{#if compact}
  <DropdownMenu.Root>
    <DropdownMenu.Trigger
      class="border-border bg-popover hover:bg-accent focus-visible:ring-ring inline-flex min-h-11 items-center gap-1 rounded-md border px-2 max-[360px]:px-1 text-[13px] font-medium focus-visible:ring-2 sm:hidden"
      aria-label={`Servers section, ${label}`}
    >
      {label}
      <ChevronDown class="size-3.5" aria-hidden="true" />
    </DropdownMenu.Trigger>
    <DropdownMenu.Content align="end" class="w-52 max-h-[75dvh] overflow-y-auto">
      {#each links as l (l.id)}
        <DropdownMenu.Item class="min-h-11">
          {#snippet child({ props })}
            <Link
              {...props}
              href={l.href}
              aria-current={current === l.id ? 'page' : undefined}
              onclick={(event) => {
                if (typeof props.onclick === 'function') props.onclick(event);
                if (l.id === 'nodes') back?.onclick(event);
              }}
            >
              {l.label}
              {#if current === l.id}<Check class="ms-auto size-4" aria-hidden="true" />{/if}
            </Link>
          {/snippet}
        </DropdownMenu.Item>
      {/each}
    </DropdownMenu.Content>
  </DropdownMenu.Root>
{:else}
  <nav
    aria-label="Servers"
    class="border-border mb-4 hidden flex-wrap items-center gap-x-6 border-b sm:flex"
  >
    {#each links as l (l.id)}
      <Link
        href={l.href}
        onclick={l.id === 'nodes' ? back?.onclick : undefined}
        aria-current={current === l.id ? 'page' : undefined}
        class={cn(
          'focus-visible:ring-ring/50 -mb-px inline-flex min-h-11 items-center border-b-2 text-sm outline-none focus-visible:ring-3',
          current === l.id
            ? 'border-primary text-primary font-semibold'
            : 'text-muted-foreground hover:text-foreground border-transparent',
        )}
      >
        {l.label}
      </Link>
    {/each}
  </nav>
{/if}
