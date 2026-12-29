/**
 * The node role release the one-line installer runs (docs/servers.md
 * "Installing a node with one line"). The ONE place FCP names it: the script FCP
 * serves at /install/node.sh compiles both values in (convex/lib/nodeInstaller.ts),
 * and the Add a node dialog shows "On the machine" only while a release is pinned.
 *
 * `version` is a tag of ansible-role-freesocks without its `v` ("2.0.0");
 * `sha256` is the SHA-256 of that release's `ansible-role-freesocks-<version>.tar.gz`.
 * Both empty = no release pinned: the script stops with a plain sentence and the
 * dialog hides the tab. convex/lib/nodeInstaller.test.ts checks the pair, and
 * that the pinned release sends every key of the applied report FCP reads: a
 * report key FCP gates on (the resolver, `servers.resolver_not_ready`) that the
 * pinned release predates would stop every node installed with one line.
 */
export const NODE_ROLE_RELEASE: { readonly version: string; readonly sha256: string } = {
  version: '2.1.2',
  sha256: 'fbe7a75df13d39fcc30b8d1a72634951b07947d4b7308df51e5e345ddbb24855',
};

/** Whether a release is pinned (both values set). */
export const nodeRoleReleasePinned = (r: { version: string; sha256: string }): boolean =>
  r.version !== '' && r.sha256 !== '';
