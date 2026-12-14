<script lang="ts">
  /**
   * One backend on Settings -> Backends, as compact as its card on Nodes
   * (./BackendCard.svelte): the name with the health check's pill at the
   * right, one muted line (its type, place, keys, priority, round trip), then Edit, Nodes & setup and, for a Remnawave backend, its mode
   * groups opening under the card. Remove is under More.
   *
   * Words: ../lib/backendSettingsWords.ts.
   *
   * Props:
   *   server: the backend's settings row (BackendServerAdmin)
   *   typeLabel: string            "Remnawave", "Outline" (nodesPageWords.ts backendTypeLabel)
   *   now: number                  for the health check's age
   *   marked?: boolean             `?backend=` named it (ringed)
   *   onEdit, onRemove: () => void
   */
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import { Button } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';
  import StatusPill from '../ui/StatusPill.svelte';
  import { serversPaths } from '../lib/routes';
  import { BACKENDS_PAGE, backendFacts, backendHealth } from '../lib/backendSettingsWords';
  import BackendModeGroups from './BackendModeGroups.svelte';

  interface Props {
    server: {
      slug: string;
      name: string;
      isActive: boolean;
      lastHealthOkAt: string | null;
      location?: string | null;
      locationLabel?: string | null;
      priority: number;
      keyCount: number;
      maxKeys?: number | null;
      lastHealthRttMs?: number | null;
      config: { type: string };
    };
    typeLabel: string;
    now: number;
    marked?: boolean;
    resume?: boolean;
    onEdit: () => void;
    onRemove: () => void;
  }
  let {
    server,
    typeLabel,
    now,
    marked = false,
    resume = false,
    onEdit,
    onRemove,
  }: Props = $props();

  const uid = $props.id();
  const health = $derived(backendHealth(server.lastHealthOkAt, server.isActive, now));
  const remnawave = $derived(server.config.type === 'remnawave');
  let groupsOpen = $state(false);
</script>

<article
  id={`backend-${server.slug}`}
  class={cn(
    'grid min-w-0 scroll-mt-20 gap-x-3 gap-y-1 px-4 py-2.5 md:grid-cols-[minmax(0,1fr)_auto] md:items-center',
    marked && 'bg-primary/5 ring-primary/40 ring-2 ring-inset',
  )}
  aria-labelledby={`${uid}-name`}
  data-slot="backend-settings-card"
>
  <div class="min-w-0 space-y-1">
    <div class="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0">
      <h3
        id={`${uid}-name`}
        class="m-0 min-w-0 [overflow-wrap:anywhere] text-[14px] font-semibold"
        title={server.name}
      >
        {server.name}
      </h3>
      <span class="shrink-0">
        <StatusPill kind={health.tone} label={health.word} />
      </span>
      {#if resume}
        <Link
          href={serversPaths.resumeSetup(server.slug)}
          class="text-primary ms-auto inline-flex min-h-11 items-center text-[13px] font-semibold hover:underline sm:min-h-7 md:ms-1"
        >
          Continue setup <ChevronRight aria-hidden="true" class="ms-1 size-3.5" />
        </Link>
      {/if}
    </div>
    <p class="text-muted-foreground m-0 text-[12.5px]">{typeLabel} · {backendFacts(server)}</p>
    {#if !server.isActive || (server.maxKeys != null && server.keyCount >= server.maxKeys)}
      <p class="m-0 text-xs text-muted-foreground">Skipped for new keys.</p>
    {/if}
  </div>
  <div class="flex flex-wrap items-center gap-1 max-sm:gap-0">
    <Button size="sm" variant="outline" class="h-11 sm:h-8 px-2 text-xs" onclick={onEdit}>
      {BACKENDS_PAGE.edit}
    </Button>
    {#if remnawave}
      <Button
        size="sm"
        variant="ghost"
        class="text-muted-foreground hover:text-foreground h-11 sm:h-8 px-2 text-xs"
        aria-expanded={groupsOpen}
        aria-controls={`${uid}-groups`}
        onclick={() => (groupsOpen = !groupsOpen)}
      >
        {BACKENDS_PAGE.modeGroups}
        <ChevronDown
          class={cn('size-3.5 transition-transform', groupsOpen && 'rotate-180')}
          aria-hidden="true"
        />
      </Button>
      <Link
        href={serversPaths.nodes({ backend: server.slug })}
        class="text-primary inline-flex h-11 sm:h-8 items-center px-2 text-xs underline underline-offset-4"
      >
        {#if resume}
          Nodes
        {:else}
          <span class="max-[360px]:hidden">{BACKENDS_PAGE.nodes}</span>
          <span class="min-[360px]:hidden">Nodes</span>
        {/if}
      </Link>
    {/if}
    <DropdownMenu.Root>
      <DropdownMenu.Trigger>
        {#snippet child({ props })}
          <Button
            {...props}
            size="sm"
            variant="ghost"
            class="text-muted-foreground ms-auto size-11 sm:size-8 px-2"
            aria-label={`More for ${server.name}`}
          >
            <Ellipsis class="size-4" aria-hidden="true" />
          </Button>
        {/snippet}
      </DropdownMenu.Trigger>
      <DropdownMenu.Content align="end">
        <DropdownMenu.Item variant="destructive" class="max-sm:min-h-11" onSelect={onRemove}>
          {BACKENDS_PAGE.remove}
        </DropdownMenu.Item>
      </DropdownMenu.Content>
    </DropdownMenu.Root>
  </div>
  {#if remnawave && groupsOpen}
    <div id={`${uid}-groups`} class="col-span-full mt-2 min-w-0 border-t pt-3">
      <BackendModeGroups slug={server.slug} />
    </div>
  {/if}
</article>
