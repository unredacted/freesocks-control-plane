<script lang="ts">
  /**
   * A short number for one Settings -> Everyday line: the input (its range in
   * min / max, never in words beside it) and its unit. Saved on Enter or when
   * the field is left, once the text is an in-range number that differs from
   * the stored value; a bad text says why under the line (`error`, bindable).
   *
   * Props:
   *   id: string                     the input's id (the line's label points at it)
   *   describedBy?: string           the line's hint id
   *   value: number                  what is stored now
   *   bounds?: { min: number; max: number }
   *   unit: string
   *   disabled?: boolean
   *   error?: string | null (bindable, out)
   *   onSave: (next: number) => Promise<unknown>
   */
  import { untrack } from 'svelte';
  import { Input } from '@client/components/ui/input';
  import { parseBounded } from '../lib/number';

  interface Props {
    id: string;
    describedBy?: string;
    value: number;
    bounds?: { min: number; max: number };
    unit: string;
    disabled?: boolean;
    error?: string | null;
    onSave: (next: number) => Promise<unknown>;
  }
  let {
    id,
    describedBy,
    value,
    bounds,
    unit,
    disabled = false,
    error = $bindable(null),
    onSave,
  }: Props = $props();

  const show = (v: number) => (Number.isFinite(v) ? String(v) : '');
  let text = $state(untrack(() => show(value)));
  let saving = $state(false);
  // Follow the stored value when it changes elsewhere (a save, another tab).
  $effect(() => {
    const v = value;
    untrack(() => {
      if (!saving) text = show(v);
    });
  });

  const parsed = $derived(parseBounded(text, { min: bounds?.min, max: bounds?.max }));
  $effect(() => {
    error = parsed.ok ? null : parsed.message;
  });

  async function commit() {
    if (!parsed.ok || parsed.value === value || saving) return;
    saving = true;
    try {
      await onSave(parsed.value);
    } catch {
      text = show(value);
    } finally {
      saving = false;
    }
  }
</script>

<Input
  {id}
  type="number"
  inputmode="numeric"
  class="h-8 w-20 text-end tabular-nums"
  min={bounds?.min}
  max={bounds?.max}
  step="1"
  value={text}
  disabled={disabled || saving}
  aria-invalid={parsed.ok ? undefined : 'true'}
  aria-describedby={describedBy}
  oninput={(e) => (text = e.currentTarget.value)}
  onblur={() => void commit()}
  onkeydown={(e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      void commit();
    }
    if (e.key === 'Escape') text = show(value);
  }}
/>
<span class="text-muted-foreground shrink-0 text-[12.5px] whitespace-nowrap">{unit}</span>
