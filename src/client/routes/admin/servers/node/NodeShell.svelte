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
  import PageHeader from '../ui/PageHeader.svelte';
  import TabBar from '../ui/TabBar.svelte';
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
</script>

<PageHeader {title} mono {flag} {status} {chips} {meta} {verdict} {back} primary={actions} />

<TabBar {tabs} {current} {hrefOf} {onPick} label="Node" testid="node-tabs" />

<div id="node-tab-body" data-testid="node-tab-body">
  {@render children()}
</div>
