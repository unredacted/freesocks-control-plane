/**
 * Tiny client-side router. Tracks `window.location.pathname` reactively so
 * the routing tree in `App.svelte` re-renders when the path changes.
 *
 * No external library: for our 9 routes a custom router is ~30 lines and
 * avoids pulling in another runtime dependency.
 *
 * Also re-exports the pure `matchRoute(pattern, pathname)` helper
 * (`lib/matchRoute.ts`) for the prefix sections (Admin -> Edges) that dispatch
 * on `:param` patterns instead of exact paths.
 */
export { matchRoute, type RouteMatch } from '../lib/matchRoute';

function createRouter() {
  let pathname = $state(typeof window !== 'undefined' ? window.location.pathname : '/');
  let search = $state(typeof window !== 'undefined' ? window.location.search : '');

  // Back/forward scroll restoration. The browser's native 'auto' restoration
  // fires BEFORE Svelte has remounted the target route (the {#key} wrapper
  // tears the old content down), so it restores against the wrong document
  // height and long pages land at the top. Track positions per history entry
  // ourselves and restore after the remount settles.
  let entrySeq = 0;
  // Per-load nonce so entry ids never collide with ids minted by a previous
  // page load that are still sitting in older history entries.
  const loadNonce = typeof window !== 'undefined' ? Date.now().toString(36) : '0';
  let entryId = 'init';
  const scrollPositions = new Map<string, number>();

  // Keep positions in memory. Entry IDs are unique, but their sequence numbers
  // are not distances after going back and pushing a new branch of history.
  const positions = new Map<string, number>();
  let position = 0;
  type Guard = (proceed: () => void) => void;
  const guards = new Set<Guard>();
  function beforeNavigate(guard: Guard) {
    guards.add(guard);
    return () => {
      guards.delete(guard);
    };
  }
  function request(proceed: () => void) {
    // A nested editor (e.g. a dialog) gets first refusal.
    const pending = [...guards];
    function next() {
      const guard = pending.pop();
      if (guard) guard(next);
      else proceed();
    }
    next();
  }

  if (typeof window !== 'undefined') {
    history.scrollRestoration = 'manual';
    const initialState = history.state as { fsEntry?: string } | null;
    if (initialState?.fsEntry) {
      entryId = initialState.fsEntry;
    } else {
      history.replaceState({ fsEntry: entryId }, '', window.location.href);
    }

    positions.set(entryId, position);
    let returning: { delta: number; id: string } | null = null;
    let approved: string | null = null;
    window.addEventListener('popstate', (e) => {
      const target = (e.state as { fsEntry?: string } | null)?.fsEntry ?? 'init';
      const destination = positions.get(target);
      // popstate cannot be canceled. Return to the editor's real entry before
      // asking, then replay exactly this traversal on Discard. Stay preserves
      // both the URL and the forward stack without pushing a dummy entry.
      if (returning !== null && target === entryId) {
        const { delta, id } = returning;
        returning = null;
        request(() => {
          approved = id;
          history.go(delta);
        });
        return;
      }
      const replay = target === approved;
      approved = null;
      if (!replay && guards.size && destination !== undefined && destination !== position) {
        returning = { delta: destination - position, id: target };
        history.go(-returning.delta);
        return;
      }
      scrollPositions.set(entryId, window.scrollY);
      entryId = target;
      position = destination ?? 0;
      pathname = window.location.pathname;
      search = window.location.search;
      const y = scrollPositions.get(entryId) ?? 0;
      // Double-rAF: the route content remounts on the next flush; restoring
      // before it exists clamps the scroll to the interim (shorter) page.
      requestAnimationFrame(() => requestAnimationFrame(() => window.scrollTo(0, y)));
    });
  }

  /**
   * `replace` swaps the current history entry instead of pushing one.
   * `scroll: false` keeps the scroll position: used for search-only changes
   * (a drawer opening via `?edge=`), which App.svelte does not remount.
   */
  function navigate(to: string, opts: { replace?: boolean; scroll?: boolean } = {}) {
    if (guards.size && new URL(to, window.location.origin).href !== window.location.href) {
      request(() => applyNavigation(to, opts));
      return;
    }
    applyNavigation(to, opts);
  }

  function applyNavigation(to: string, opts: { replace?: boolean; scroll?: boolean }) {
    if (opts.replace) {
      history.replaceState({ fsEntry: entryId }, '', to);
    } else {
      scrollPositions.set(entryId, window.scrollY);
      entryId = `${loadNonce}-${++entrySeq}`;
      positions.set(entryId, ++position);
      history.pushState({ fsEntry: entryId }, '', to);
    }
    const url = new URL(to, window.location.origin);
    pathname = url.pathname;
    search = url.search;
    // Reset scroll, like a normal navigation would.
    if (opts.scroll !== false) window.scrollTo(0, 0);
  }

  return {
    get pathname() {
      return pathname;
    },
    get search() {
      return search;
    },
    get searchParams() {
      return new URLSearchParams(search);
    },
    navigate,
    beforeNavigate,
  };
}

export const router = createRouter();
