<script lang="ts" module>
  export interface TabBarTab<T extends string = string> {
    id: T;
    label: string;
    count?: number | null;
    countTone?: 'muted' | 'warn' | 'bad';
  }
</script>

<script lang="ts" generics="T extends string">
  /**
   * The tab bar of a thing's own page (a node, a provider account): links
   * under the header with an accent underline on the current one and an
   * optional count. A plain click calls `onPick` (the page changes `?tab=` in
   * place); a middle-click or a modified click opens the tab in a new window.
   * On a phone the bar scrolls sideways, with no scrollbar drawn (the
   * underline's -1px overlap would otherwise turn on a vertical one too).
   *
   * Props:
   *   tabs: { id, label, count?, countTone? }[]    in order
   *   current: the id shown
   *   hrefOf: (id) => string                       the tab's address
   *   onPick: (id) => void                         a plain click
   *   label: string                                the nav's name ("Node", "Account")
   *   testid?: string                              data-testid of the nav
   */
  import { cn } from '@client/lib/utils';
  import CountBadge from './CountBadge.svelte';

  interface Props {
    tabs: readonly TabBarTab<T>[];
    current: T;
    hrefOf: (tab: T) => string;
    onPick: (tab: T) => void;
    label: string;
    testid?: string;
  }
  let { tabs, current, hrefOf, onPick, label, testid }: Props = $props();

  function click(e: MouseEvent, tab: T) {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey)
      return;
    e.preventDefault();
    onPick(tab);
  }
</script>

<nav
  aria-label={label}
  class="border-border -mx-4 mb-5 overflow-x-auto overflow-y-hidden border-b px-4 [scrollbar-width:none] sm:mx-0 sm:px-0 [&::-webkit-scrollbar]:hidden"
  data-testid={testid}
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
