<script lang="ts">
  /**
   * The SNIs tab's header: its title, "Find more" and "Add SNIs" as buttons,
   * and its three views as a row of links (SNIs, Ports, Settings), the same
   * shape as the Settings and Countries tabs' own sub-views.
   *
   * Props:
   *   current: 'snis' | 'ports' | 'settings'
   */
  import Plus from '@lucide/svelte/icons/plus';
  import Search from '@lucide/svelte/icons/search';
  import { Button } from '@client/components/ui/button';
  import Link from '@client/components/Link.svelte';
  import { familiesQuery } from '@client/lib/sniApi';
  import { cn } from '@client/lib/utils';
  import { router } from '@client/stores/router.svelte';
  import SectionHeader from '../components/SectionHeader.svelte';
  import { edgesPaths } from '../lib/routes';
  import AddSnisDialog from './AddSnisDialog.svelte';

  let { current }: { current: 'snis' | 'ports' | 'settings' } = $props();

  const families = familiesQuery();
  let lists = $derived(
    (families.data?.families ?? []).map((f) => ({
      slug: f.slug,
      label: f.label,
      cover: `${f.target.address}:${f.target.port}`,
    })),
  );
  let addOpen = $state(false);

  const links = [
    { id: 'snis', label: 'SNIs', href: edgesPaths.names() },
    { id: 'ports', label: 'Ports', href: edgesPaths.sniPorts() },
    { id: 'settings', label: 'Settings', href: edgesPaths.sniSettings() },
  ] as const;
</script>

<SectionHeader
  title="SNIs"
  description="The names a REALITY port answers to, and the order members get them in."
  class="mb-3"
>
  {#snippet actions()}
    <Button variant="outline" size="sm" onclick={() => router.navigate(edgesPaths.findNames())}>
      <Search class="size-4" aria-hidden="true" />
      Find more
    </Button>
    <Button size="sm" onclick={() => (addOpen = true)}>
      <Plus class="size-4" aria-hidden="true" />
      Add SNIs
    </Button>
  {/snippet}
</SectionHeader>

<nav aria-label="SNIs" class="mb-6 flex flex-wrap gap-2">
  {#each links as l (l.id)}
    <Link
      href={l.href}
      aria-current={current === l.id ? 'page' : undefined}
      class={cn(
        'focus-visible:ring-ring/50 inline-flex min-h-9 items-center rounded-md px-3 text-sm outline-none focus-visible:ring-3',
        current === l.id
          ? 'bg-accent text-accent-foreground font-medium'
          : 'text-muted-foreground hover:bg-accent/50 hover:text-foreground',
      )}
    >
      {l.label}
    </Link>
  {/each}
</nav>

<AddSnisDialog bind:open={addOpen} {lists} portsHref={edgesPaths.sniPorts()} />
