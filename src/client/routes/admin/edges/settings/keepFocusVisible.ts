/** The browser doesn't account for the sticky review bar when tabbing to a field. */
export function keepFocusVisible(bar: HTMLElement) {
  const editor = bar.parentElement!;
  function reveal() {
    const field = document.activeElement;
    if (!(field instanceof HTMLElement) || !editor.contains(field) || bar.contains(field)) return;
    const top = bar.getBoundingClientRect().top;
    if (top > 0 && field.getBoundingClientRect().bottom > top - 8)
      field.scrollIntoView({ block: 'center' });
  }
  // Wait until the browser has scrolled to the focused element.
  let frame = requestAnimationFrame(reveal);
  function schedule() {
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(reveal);
  }
  editor.addEventListener('focusin', schedule);
  return {
    destroy() {
      cancelAnimationFrame(frame);
      editor.removeEventListener('focusin', schedule);
    },
  };
}
