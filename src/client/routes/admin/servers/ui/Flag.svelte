<script lang="ts">
  /**
   * A country's flag, drawn as SVG (flags.ts), never an emoji: emoji flags are
   * not drawn on every OS. A code with no drawn flag gets a small box with its
   * two letters, so a row never shows a wrong flag. No country (empty, null or
   * the backend's unknown `XX`, flags.ts `realCountry`) draws nothing: an empty
   * space of the same size, so names in a list stay in line.
   *
   * The flag says its country to a screen reader ("Iran") unless `decorative`:
   * set that when the country's name is written right beside it.
   *
   * Props:
   *   code: string | null    ISO 3166-1 alpha-2 ("IR"; "uk" reads as GB)
   *   size?: 'sm' | 'md' | 'lg'   sm 18 x 12 (tables, inline), md 22 x 15 (node rows), lg 52 x 36 (a node's header)
   *   label?: string         the accessible name (default: the country's English name)
   *   decorative?: boolean   hidden from screen readers
   *   class?: string
   */
  import { countryName } from '@client/lib/countries';
  import { cn } from '@client/lib/utils';
  import { flagSvg, realCountry } from './flags';

  interface Props {
    code: string | null | undefined;
    size?: 'sm' | 'md' | 'lg';
    label?: string;
    decorative?: boolean;
    class?: string;
  }
  let { code, size = 'sm', label, decorative = false, class: className }: Props = $props();

  const iso = $derived(realCountry(code));
  const svg = $derived(flagSvg(iso));
  const name = $derived(label ?? (iso ? countryName(iso, 'en') : ''));
  const BOX = {
    sm: 'h-3 w-[18px] rounded-[2px]',
    md: 'h-[15px] w-[22px] rounded-[3px]',
    lg: 'h-9 w-[52px] rounded-lg',
  } as const;
  const TEXT = { sm: 'text-[8px]', md: 'text-[9px]', lg: 'text-sm' } as const;
</script>

{#if !iso}
  <!-- No country: keep the space, draw nothing. -->
  <span
    data-slot="flag"
    data-code=""
    class={cn('inline-flex shrink-0 align-[-1px]', BOX[size], className)}
    aria-hidden="true"
  ></span>
{:else}
  <span
    data-slot="flag"
    data-code={iso}
    class={cn(
      'inline-flex shrink-0 overflow-hidden align-[-1px] shadow-[0_0_0_1px_rgb(0_0_0/0.15)]',
      BOX[size],
      !svg &&
        'bg-muted text-muted-foreground items-center justify-center font-mono leading-none font-semibold shadow-[inset_0_0_0_1px_var(--border)]',
      !svg && TEXT[size],
      className,
    )}
    role={decorative ? undefined : 'img'}
    aria-label={decorative ? undefined : name}
    aria-hidden={decorative ? 'true' : undefined}
    title={decorative ? undefined : name}
  >
    {#if svg}
      <svg
        viewBox="0 0 30 20"
        preserveAspectRatio="none"
        class="block size-full"
        aria-hidden="true"
      >
        <!-- Only the fixed markup of flags.ts, never input. -->
        <!-- eslint-disable-next-line svelte/no-at-html-tags -->
        {@html svg}
      </svg>
    {:else}
      <span aria-hidden="true">{iso}</span>
    {/if}
  </span>
{/if}
