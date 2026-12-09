<script lang="ts">
  /**
   * One backend on Settings -> Backends, as compact as its card on Nodes
   * (./BackendCard.svelte): the name with the health check's pill at the
   * right, one muted line (its type, place, keys, priority, round trip), then Edit, Its nodes and, for a Remnawave backend, its mode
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
    onEdit: () => void;
    onRemove: () => void;
  }
  let { server, typeLabel, now, marked = false, onEdit, onRemove }: Props = $props();

  const uid = $props.id();
  const health = $derived(backendHealth(server.lastHealthOkAt, server.isActive, now));
  const remnawave = $derived(server.config.type === 'remnawave');
  let groupsOpen = $state(false);
</script>

<article
  id={`backend-${server.slug}`}
  class={cn(
    'bg-card flex min-w-0 scroll-mt-20 flex-col gap-1.5 rounded-xl border px-3.5 py-3',
    marked && 'border-primary/60 ring-primary/20 ring-2',
    groupsOpen && 'sm:col-span-full',
  )}
  aria-labelledby={`${uid}-name`}
  data-slot="backend-settings-card"
>
  <div class="flex min-w-0 items-center gap-2">
    <h3
      id={`${uid}-name`}
      class="m-0 min-w-0 truncate text-[14px] font-semibold"
      title={server.name}
    >
      {server.name}
    </h3>
    <span class="ms-auto shrink-0">
      <StatusPill kind={health.tone} label={health.word} />
    </span>
  </div>
  <p class="text-muted-foreground m-0 text-[12.5px]">{typeLabel} · {backendFacts(server)}</p>
  <div class="mt-0.5 flex flex-wrap items-center gap-1.5">
    <Button size="sm" variant="outline" class="h-7 px-2.5 text-xs" onclick={onEdit}>
      {BACKENDS_PAGE.edit}
    </Button>
    {#if remnawave}
      <Button
        size="sm"
        variant="ghost"
        class="text-muted-foreground hover:text-foreground h-7 px-2 text-xs"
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
        class="text-primary inline-flex h-7 items-center px-2 text-xs underline underline-offset-4"
      >
        {BACKENDS_PAGE.nodes}
      </Link>
    {/if}
    <DropdownMenu.Root>
      <DropdownMenu.Trigger>
        {#snippet child({ props })}
          <Button
            {...props}
            size="sm"
            variant="ghost"
            class="text-muted-foreground ms-auto h-7 px-2"
            aria-label={`More for ${server.name}`}
          >
            <Ellipsis class="size-4" aria-hidden="true" />
          </Button>
        {/snippet}
      </DropdownMenu.Trigger>
      <DropdownMenu.Content align="end">
        <DropdownMenu.Item variant="destructive" onSelect={onRemove}>
          {BACKENDS_PAGE.remove}
        </DropdownMenu.Item>
      </DropdownMenu.Content>
    </DropdownMenu.Root>
  </div>
  {#if remnawave && groupsOpen}
    <div id={`${uid}-groups`} class="mt-2 border-t pt-3">
      <BackendModeGroups slug={server.slug} />
    </div>
  {/if}
</article>
