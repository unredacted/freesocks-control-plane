<script lang="ts">
  /**
   * The top of a Servers page. A section page has a title, a muted line
   * ("9 online · 1,284 people") and its buttons. A thing's own page (a node)
   * adds a back link, a large flag, the name in mono, its StatusPill, chips
   * ("Fronted", "WARP") and one line of facts; its verdict is one sentence
   * under all that. One primary button at most; everything else goes in More.
   *
   * Props:
   *   title: string
   *   mono?: boolean                      the title is a name (a node, an address): mono, larger
   *   flag?: string | null                a country code for the large flag before the title
   *   status?: { kind: PillKind; label: string } | null   the pill beside the title
   *   chips?: Snippet                     Chips after the pill
   *   meta?: Snippet                      one line of facts under the title (spans, gap-separated)
   *   verdict?: string | null             one sentence on how it is right now
   *   updatedAt?: number                  when the data shown was read (ms; 0 hides it)
   *   onRefresh?: () => Promise<unknown>  read again now (UpdatedAgo's button)
   *   back?: { href: string; label: string }   "‹ Nodes" above the title
   *   primary?: Snippet                   the ONE primary button (or a plain button, on a node page)
   *   menu?: Snippet                      DropdownMenu items for "More"
   *   menuLabel?: string                  default "More"
   *   class?: string
   */
  import type { Snippet } from 'svelte';
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import ChevronLeft from '@lucide/svelte/icons/chevron-left';
  import Link from '@client/components/Link.svelte';
  import { Button } from '@client/components/ui/button';
  import * as DropdownMenu from '@client/components/ui/dropdown-menu';
  import { cn } from '@client/lib/utils';
  import UpdatedAgo from '../../UpdatedAgo.svelte';
  import Flag from './Flag.svelte';
  import { realCountry } from './flags';
  import type { PillKind } from './parts';
  import StatusPill from './StatusPill.svelte';

  interface Props {
    title: string;
    compact?: boolean;
    mono?: boolean;
    flag?: string | null;
    status?: { kind: PillKind; label: string } | null;
    chips?: Snippet;
    meta?: Snippet;
    verdict?: string | null;
    updatedAt?: number;
    onRefresh?: () => Promise<unknown>;
    back?: { href: string; label: string; onclick?: (event: MouseEvent) => void };
    primary?: Snippet;
    menu?: Snippet;
    menuLabel?: string;
    class?: string;
  }
  let {
    title,
    compact = false,
    mono = false,
    flag = null,
    status = null,
    chips,
    meta,
    verdict = null,
    updatedAt = 0,
    onRefresh,
    back,
    primary,
    menu,
    menuLabel = 'More',
    class: className,
  }: Props = $props();
</script>

<header data-slot="page-header" class={cn('mb-5 [overflow-wrap:anywhere]', className)}>
  {#if back}
    <Link
      href={back.href}
      onclick={back.onclick}
      class="text-muted-foreground hover:text-foreground focus-visible:ring-ring/50 mb-2 inline-flex items-center gap-1 rounded-sm text-[13px] outline-none focus-visible:ring-3"
    >
      <ChevronLeft class="size-3.5 rtl:rotate-180" aria-hidden="true" />
      {back.label}
    </Link>
  {/if}
  <div
    class={cn(
      'flex flex-wrap items-center gap-x-4 gap-y-3 max-sm:items-start',
      compact && 'max-sm:gap-1',
    )}
  >
    {#if realCountry(flag)}
      <Flag code={flag} size="lg" class="max-sm:h-[26px] max-sm:w-[38px] max-sm:rounded-md" />
    {/if}
    <div class={cn('min-w-0 flex-1 basis-48', compact && 'max-sm:basis-16')}>
      <div class="flex flex-wrap items-center gap-2.5">
        <h1
          class={cn(
            'm-0 min-w-0 break-words',
            mono
              ? 'font-mono text-[21px] leading-tight font-medium tracking-[-0.02em] sm:text-[28px]'
              : 'font-display text-xl leading-tight font-bold',
            compact && 'text-2xl tracking-tight',
          )}
        >
          {title}
        </h1>
        {#if status}<StatusPill kind={status.kind} label={status.label} size="lg" />{/if}
        {#if chips}{@render chips()}{/if}
      </div>
      {#if meta}
        <div
          class={cn(
            'text-muted-foreground mt-1.5 flex flex-wrap items-center gap-x-3.5 gap-y-1 text-[13px]',
            compact && 'max-sm:mt-0.5 max-sm:gap-x-2 max-sm:text-xs',
          )}
          data-slot="page-meta"
        >
          {@render meta()}
        </div>
      {/if}
    </div>
    {#if primary || menu}
      <div
        class={cn(
          'flex max-w-full flex-wrap items-center gap-2 sm:ms-auto',
          compact &&
            'max-sm:gap-1 [&>button]:rounded-md sm:[&>button]:h-9 max-sm:[&>button]:px-2 max-sm:[&>button]:text-[13px]',
        )}
      >
        {#if primary}{@render primary()}{/if}
        {#if menu}
          <DropdownMenu.Root>
            <DropdownMenu.Trigger>
              {#snippet child({ props })}
                <Button {...props} variant="outline" class={compact ? 'max-sm:w-11' : undefined}>
                  {#if compact}<Ellipsis class="sm:hidden" aria-hidden="true" />{/if}
                  <span class={compact ? 'max-sm:sr-only' : undefined}>{menuLabel}</span>
                  <ChevronDown class={compact ? 'max-sm:hidden' : undefined} aria-hidden="true" />
                </Button>
              {/snippet}
            </DropdownMenu.Trigger>
            <DropdownMenu.Content align="end">{@render menu()}</DropdownMenu.Content>
          </DropdownMenu.Root>
        {/if}
      </div>
    {/if}
  </div>
  {#if verdict || updatedAt > 0}
    <div class="mt-3 flex flex-wrap items-center gap-x-2.5 gap-y-1">
      {#if verdict}<p class="m-0 text-[15px] font-semibold">{verdict}</p>{/if}
      {#if updatedAt > 0}<UpdatedAgo at={updatedAt} {onRefresh} />{/if}
    </div>
  {/if}
</header>
