<script lang="ts" module>
  export type IssueSeverity = 'critical' | 'warning' | 'info';
</script>

<script lang="ts">
  /**
   * One Action needed line, in the older prop names the attention lists use:
   * it draws a ProblemRow (servers/ui), so every list has the same tile,
   * title, one fact, age and chevron. New code uses ProblemRow directly.
   * Meant to sit in a `<ul class="divide-y">` (the row adds no hairline of its own).
   *
   * Props:
   *   severity: IssueSeverity | null   null: not a problem (a setting or an option): no tile
   *   title: string
   *   subject?: string | null       who or what it is about (muted, one line, truncated)
   *   count?: number                items behind a grouped row (shown from 2)
   *   line?: string | null          one short sentence or fact line
   *   since?: string | null         ISO time it started
   *   details?: Snippet             what opens; no chevron without it
   *   action?: Snippet              the row's button
   *   open?: boolean                (bindable) the details are shown
   *   nested?: boolean              a row inside a group's details: no tile
   */
  import type { Snippet } from 'svelte';
  import ProblemRow from '../../servers/ui/ProblemRow.svelte';

  interface Props {
    severity: IssueSeverity | null;
    title: string;
    subject?: string | null;
    count?: number;
    line?: string | null;
    since?: string | null;
    details?: Snippet;
    action?: Snippet;
    open?: boolean;
    nested?: boolean;
  }
  let {
    severity,
    title,
    subject = null,
    count,
    line = null,
    since = null,
    details,
    action,
    open = $bindable(false),
    nested = false,
  }: Props = $props();
</script>

<ProblemRow
  {severity}
  {title}
  {subject}
  {count}
  fact={line}
  {since}
  body={details}
  {action}
  {nested}
  flush
  bind:open
/>
