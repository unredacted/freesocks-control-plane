/**
 * Build a value on first use instead of at module load.
 *
 * Convex evaluates a function's whole module graph on every call, so anything a
 * module builds at load time (a zod schema, a table derived from one) is paid
 * for by every function whose graph reaches it, used or not
 * (docs/convex-self-hosting.md "Module weight"). These helpers move that cost to
 * the calls that read the value. A value is built at most once per evaluation.
 */

/** A thunk that builds its value on the first call and returns the same value after. */
export function lazy<T>(make: () => T): () => T {
  let built = false;
  let value: T;
  return () => {
    if (!built) {
      value = make();
      built = true;
    }
    return value;
  };
}

/**
 * A record whose values are built on first read of each key, each key keeping
 * its own type. Keys, `in`, `Object.keys` and `Object.entries` work as on a
 * plain record (entries builds every value).
 */
export function lazyRecord<T extends Record<string, () => unknown>>(
  makers: T,
): { readonly [K in keyof T]: ReturnType<T[K]> } {
  const out = {} as { [K in keyof T]: ReturnType<T[K]> };
  for (const key of Object.keys(makers) as Array<keyof T>) {
    Object.defineProperty(out, key, {
      enumerable: true,
      configurable: false,
      get: lazy(makers[key] as () => ReturnType<T[typeof key]>),
    });
  }
  return Object.freeze(out);
}
