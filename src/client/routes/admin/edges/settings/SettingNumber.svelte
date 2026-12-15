<script lang="ts">
  /**
   * A short number for one Common line of Settings: the input (its range in
   * min / max, never in words beside it) and its unit. Saved on Enter or when
   * the field is left, once the text is an in-range number that differs from
   * the stored value; a bad text says why under the line (`error`, bindable).
   * A value in minutes (`unit` min) of 120 or more is shown and typed in hours
   * (./minutes.ts); `value`, `bounds` and `onSave` stay in minutes.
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
  import { edgeErrorMessage } from '../lib/edgeErrors';
  import { Input } from '@client/components/ui/input';
  import { parseBounded } from '../lib/number';
  import { fromHours, hoursBounds, inHours, minutesWords, toHours } from './minutes';

  interface Props {
    id: string;
    describedBy?: string;
    value: number;
    bounds?: { min: number; max: number };
    unit: string;
    disabled?: boolean;
    dirty?: boolean;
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
    dirty = $bindable(false),
    error = $bindable(null),
    onSave,
  }: Props = $props();

  // Hours for a long stored minute value; the unit follows what is stored, not the draft.
  const hours = $derived(unit === 'min' && inHours(value));
  const shownUnit = $derived(hours ? 'h' : unit);
  const shownBounds = $derived(hours && bounds ? hoursBounds(bounds) : bounds);
  const toShown = (v: number) => (hours ? toHours(v) : v);
  const toStored = (v: number) => (hours ? fromHours(v) : v);
  const show = (v: number) => (Number.isFinite(v) ? String(toShown(v)) : '');
  const words = (v: number) => (unit === 'min' ? minutesWords(v) : `${show(v)} ${unit}`);
  // Keep a failed edit independent of refetches until it is retried or discarded.
  let draft = $state<string | null>(null);
  let failure = $state<string | null>(null);
  let saving = $state(false);
  const text = $derived(draft ?? show(value));

  function discard() {
    draft = null;
    failure = null;
  }

  const parsed = $derived(
    parseBounded(text, { min: shownBounds?.min, max: shownBounds?.max, integer: !hours }),
  );
  $effect(() => {
    dirty = draft !== null && (!parsed.ok || toStored(parsed.value) !== value || failure !== null);
    error = parsed.ok
      ? failure
        ? `Save failed. ${failure} Last read value · ${words(value)}.`
        : null
      : parsed.message;
  });

  async function commit() {
    if (!parsed.ok || saving || disabled) return;
    const next = toStored(parsed.value);
    if (next === value) return discard();
    saving = true;
    try {
      await onSave(next);
      discard();
    } catch (err) {
      failure = edgeErrorMessage(err);
    } finally {
      saving = false;
    }
  }
</script>

<Input
  {id}
  type="number"
  inputmode={hours ? 'decimal' : 'numeric'}
  class="h-11 sm:h-8 w-20 text-end tabular-nums"
  min={shownBounds?.min}
  max={shownBounds?.max}
  step={hours ? '0.01' : '1'}
  value={text}
  disabled={disabled || saving}
  aria-invalid={parsed.ok ? undefined : 'true'}
  aria-describedby={error ? `${describedBy} ${id}-error` : describedBy}
  oninput={(e) => {
    draft = e.currentTarget.value;
    failure = null;
  }}
  onblur={() => {
    if (!failure) void commit();
  }}
  onkeydown={(e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      void commit();
    }
    if (e.key === 'Escape') discard();
  }}
/>
<span class="text-muted-foreground shrink-0 text-[12.5px] whitespace-nowrap">{shownUnit}</span>

{#if failure}
  <div class="flex gap-2 text-xs max-sm:gap-0 max-sm:flex-col">
    <button
      type="button"
      class="text-primary min-h-11 min-w-11 underline"
      disabled={saving}
      onclick={commit}
    >
      Retry
    </button>
    <button type="button" class="min-h-11 underline" disabled={saving} onclick={discard}>
      Discard
    </button>
  </div>
{/if}
