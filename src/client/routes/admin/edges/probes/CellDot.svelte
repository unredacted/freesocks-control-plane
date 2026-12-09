<script lang="ts">
  /**
   * One matrix cell as a dot: green works, amber some networks, red blocked,
   * grey not known. The word is said to a screen reader and shown on hover.
   *
   * Props:
   *   state: CheckState     'ok' | 'warn' | 'bad' | 'none'
   *   label: string         the word ("Works", "Blocked")
   *   title?: string        a longer hover line (default: the label)
   */
  import { cn } from '@client/lib/utils';
  import type { CheckState } from '../../servers/ui/parts';

  interface Props {
    state: CheckState;
    label: string;
    title?: string;
  }
  let { state, label, title }: Props = $props();

  const LOOK: Record<CheckState, string> = {
    ok: 'bg-success',
    warn: 'bg-warning',
    bad: 'bg-destructive ring-destructive/25 ring-3',
    none: 'bg-muted-status opacity-70',
  };
</script>

<!-- `relative`: the sr-only word stays inside a sideways-scrolling table. -->
<span class="relative inline-flex items-center" title={title ?? label}>
  <span class={cn('inline-block size-2.5 rounded-full', LOOK[state])} aria-hidden="true"></span>
  <span class="sr-only">{label}</span>
</span>
