/**
 * A status in two parts, so the UI can lay it out instead of printing one long
 * line: a short headline that always shows, and the separate facts behind it,
 * each on its own line with a small label ("Why", "Members", "Deleted").
 * Drawn by StatusFacts.svelte (the list) and StatusLine.svelte (headline plus
 * its own disclosure).
 *
 * Exports:
 *   StatusFact, StatusWords   the shape
 *   statusText(s)             the whole status as plain sentences (titles, copy, tests)
 */

/** One fact: a short label and one or two sentences. */
export interface StatusFact {
  label: string;
  text: string;
}

export interface StatusWords {
  /** Always shown: a few words ("Retiring · replaced as blocked"). */
  headline: string;
  /** Behind a disclosure, one per line; empty when the headline says it all. */
  facts: StatusFact[];
}

/** The whole status as plain sentences: the headline, then each fact's text. */
export function statusText(s: StatusWords): string {
  const head = /[.;:!?]$/.test(s.headline) ? s.headline : `${s.headline}.`;
  return [head, ...s.facts.map((f) => f.text)].join(' ');
}
