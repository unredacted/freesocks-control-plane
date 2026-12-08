<script lang="ts" module>
  import type { NodeTab } from '../lib/nodeSections';

  export interface ShellTab {
    id: NodeTab;
    label: string;
    count?: number | null;
    countTone?: 'muted' | 'warn' | 'bad';
  }
</script>

<script lang="ts">
  /**
   * The shell of a node's page (servers/NodePage.svelte, and the origin added
   * by hand's edges/simple/NodePage.svelte): the header (PageHeader: back
   * link, large flag, the name in mono, its StatusPill, chips, one line of
   * facts, the verdict and the actions) and the tab bar under it. The tab
   * bodies are the page's own (`children`), so a tab can be swapped without
   * touching the shell.
   *
   * Tabs are links (`?tab=`, servers/lib/nodeSections.ts): a click changes the
   * address in place, a middle-click opens the tab in a new window. On a phone
   * the bar scrolls sideways.
   *
   * Props:
   *   title, flag?, status?, verdict?, back        PageHeader's
   *   chips?, meta?, actions?: Snippet               PageHeader's chips, meta and primary slot
   *   tabs: { id, label, count?, countTone? }[]      in order
   *   current: NodeTab
   *   hrefOf: (tab) => string                        the tab's address
   *   onPick: (tab) => void                          a plain click on a tab
   *   children: Snippet                              the current tab's body
   */
  import type { Snippet } from 'svelte';
  import { cn } from '@client/lib/utils';
  import PageHeader from '../ui/PageHeader.svelte';
  import CountBadge from '../ui/CountBadge.svelte';
  import type { PillKind } from '../ui/parts';

  interface Props {
    title: string;
    flag?: string | null;
    status?: { kind: PillKind; label: string } | null;
    verdict?: string | null;
    back: { href: string; label: string };
    chips?: Snippet;
    meta?: Snippet;
    actions?: Snippet;
    tabs: readonly ShellTab[];
    current: NodeTab;
    hrefOf: (tab: NodeTab) => string;
    onPick: (tab: NodeTab) => void;
    children: Snippet;
  }
  let {
    title,
    flag = null,
    status = null,
    verdict = null,
    back,
    chips,
    meta,
    actions,
    tabs,
    current,
    hrefOf,
    onPick,
    children,
  }: Props = $props();

  function click(e: MouseEvent, tab: NodeTab) {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey)
      return;
    e.preventDefault();
    onPick(tab);
  }
</script>

<PageHeader {title} mono {flag} {status} {chips} {meta} {verdict} {back} primary={actions} />

<nav
  aria-label="Node"
  class="border-border -mx-4 mb-5 overflow-x-auto border-b px-4 sm:mx-0 sm:px-0"
  data-testid="node-tabs"
>
  <ul class="flex min-w-max gap-x-[22px] text-[13.5px]">
    {#each tabs as t (t.id)}
      <li>
        <a
          href={hrefOf(t.id)}
          aria-current={t.id === current ? 'page' : undefined}
          onclick={(e) => click(e, t.id)}
          class={cn(
            'focus-visible:ring-ring/50 -mb-px flex items-center gap-1.5 rounded-t-sm border-b-2 py-[9px] whitespace-nowrap outline-none focus-visible:ring-3',
            t.id === current
              ? 'border-primary text-foreground font-semibold'
              : 'text-muted-foreground hover:text-foreground border-transparent',
          )}
        >
          {t.label}
          {#if t.count !== null && t.count !== undefined}
            <CountBadge count={t.count} tone={t.countTone ?? 'muted'} />
          {/if}
        </a>
      </li>
    {/each}
  </ul>
</nav>

<div id="node-tab-body" data-testid="node-tab-body">
  {@render children()}
</div>
