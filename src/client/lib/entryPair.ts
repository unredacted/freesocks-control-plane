/**
 * The names a member's app shows for a key's main and backup addresses, without
 * the form an entry takes (domain, IPv4, IPv6): one name per address. Null when
 * the key has no second address, since then there is nothing to pick between.
 *
 * An app that imports a plain link list (Anywhere, v2rayNG...) shows both side
 * by side and never switches on its own, so the "Trouble connecting?" help names
 * them and says to pick the other one.
 */
export function entryPair(
  connections: readonly { label: string; base?: string; role: string }[] | undefined,
): { primary: string; backup: string } | null {
  const nameOf = (role: string) => {
    const c = connections?.find((x) => x.role === role);
    return c ? (c.base ?? c.label) : undefined;
  };
  const primary = nameOf('primary');
  const backup = nameOf('backup');
  return primary && backup && primary !== backup ? { primary, backup } : null;
}
