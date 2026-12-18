/** The typed-word confirmation of a destructive action (pure, for tests). */

/**
 * Did the member type the confirm word? Case, surrounding spaces and
 * Unicode form do not matter; the word itself (in their language) does.
 */
export function confirmWordMatches(typed: string, word: string): boolean {
  const norm = (s: string) => s.normalize('NFKC').trim().toLocaleLowerCase();
  return norm(word).length > 0 && norm(typed) === norm(word);
}
