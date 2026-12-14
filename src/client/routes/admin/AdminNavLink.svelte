<script lang="ts">
  import type { LucideIcon } from '@lucide/svelte';
  import Link from '@client/components/Link.svelte';
  import { cn } from '@client/lib/utils';

  interface Props {
    href: string;
    label: string;
    icon: LucideIcon;
    active?: boolean;
    onclick?: (event: MouseEvent) => void;
  }
  let { href, label, icon: Icon, active, onclick }: Props = $props();
</script>

<Link
  {href}
  {onclick}
  aria-current={active ? 'page' : undefined}
  class={cn(
    'flex min-h-11 items-center gap-2 rounded-md px-2 py-1.5 text-sm transition-colors focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring lg:min-h-9',
    active
      ? 'bg-primary/10 text-primary font-semibold'
      : 'text-muted-foreground hover:bg-accent hover:text-foreground',
  )}
>
  <Icon class="size-4 shrink-0" aria-hidden="true" />
  {label}
</Link>
