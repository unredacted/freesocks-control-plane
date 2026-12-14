/** Four readable country columns and the address fit in a 768px panel.
 * The URL's country determines the group so history and back links keep it in view. */
export function countryColumns(codes: readonly string[], selected?: string) {
  const size = 4;
  const index = selected ? codes.indexOf(selected) : 0;
  const start = Math.floor(Math.max(0, index) / size) * size;
  return {
    visible: codes.slice(start, start + size),
    start,
    previous: codes[start - size],
    next: codes[start + size],
  };
}
