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
   * the links wrap so every tab stays in reach.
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
  import Link from '@client/components/Link.svelte';
  import PageHeader from '../ui/PageHeader.svelte';
  import TabBar from '../ui/TabBar.svelte';
  import type { PillKind } from '../ui/parts';

  interface Props {
    title: string;
    flag?: string | null;
    status?: { kind: PillKind; label: string } | null;
    next?: { href: string; label: string } | null;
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
    next,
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
</script>

<PageHeader
  class="mb-2 [overflow-wrap:anywhere] max-sm:[&>a]:min-h-11 max-sm:[&>a]:mb-0"
  {title}
  mono
  {flag}
  {status}
  {chips}
  {meta}
  {back}
  primary={actions}
/>
{#if verdict}
  <div class="mb-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
    <p class="m-0 font-medium [overflow-wrap:anywhere]" role="status">{verdict}</p>
    {#if next}
      <Link
        href={next.href}
        class="text-primary inline-flex items-center font-semibold hover:underline max-sm:min-h-11"
      >
        {next.label} →
      </Link>
    {/if}
  </div>
{/if}
<div
  class="max-sm:[&_ul]:min-w-0 max-sm:[&_ul]:flex-wrap max-sm:[&_ul]:gap-x-4 max-sm:[&_a]:min-h-11"
>
  <TabBar {tabs} {current} {hrefOf} {onPick} label="Node" testid="node-tabs" />
</div>

<div id="node-tab-body" data-testid="node-tab-body">
  {@render children()}
</div>
