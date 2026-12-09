<script lang="ts">
  /**
   * The Settings tab's sub-views as a row of chips under the tab bar, the same
   * shape as the Countries tab's:
   *
   *   Everyday | Advanced | Backends | Mode pools
   *
   * Everyday is about fifteen switches, one line each; Advanced every other
   * knob in folded groups; Backends the backend servers; Mode pools which mode
   * groups each connection mode issues into.
   *
   * Props:
   *   current: 'everyday' | 'advanced' | 'backends' | 'pools'
   */
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';
  import { edgesPaths } from '../../edges/lib/routes';
  import { serversPaths } from '../lib/routes';

  interface Props {
    current: 'everyday' | 'advanced' | 'backends' | 'pools';
  }
  let { current }: Props = $props();

  const links = [
    { id: 'everyday', label: 'Everyday', href: edgesPaths.settings() },
    { id: 'advanced', label: 'Advanced', href: edgesPaths.advancedSettings() },
    { id: 'backends', label: 'Backends', href: serversPaths.backends() },
    { id: 'pools', label: 'Mode pools', href: serversPaths.pools() },
  ] as const;
</script>

<nav aria-label="Settings" class="-mt-2 mb-5 flex flex-wrap gap-2">
  {#each links as l (l.id)}
    <Link
      href={l.href}
      aria-current={current === l.id ? 'page' : undefined}
      class={cn(
        'focus-visible:ring-ring/50 inline-flex h-8 items-center rounded-full px-3 text-[13px] font-semibold whitespace-nowrap outline-none focus-visible:ring-3',
        current === l.id
          ? 'bg-primary/15 text-primary'
          : 'bg-muted text-muted-foreground hover:text-foreground',
      )}
    >
      {l.label}
    </Link>
  {/each}
</nav>
