/**
 * `install/node.sh`, the one-line node installer (docs/servers.md "Installing a
 * node with one line"). Pure: FCP renders it per request (httpNodeEnroll.ts) with
 * two things compiled in, FCP's own origin and the node role release pinned in
 * src/shared/nodeRoleRelease.ts. nodeInstaller.test.ts pins the script to that
 * file and runs it.
 *
 * The script, POSIX sh under `set -eu`: one argument (the code, never printed);
 * stops while no release is pinned; Debian 12 or 13 only, as root; ansible-core
 * from Debian's archive; the pinned release from the role's GitHub release URL,
 * over HTTPS only, checked against its SHA-256 before it is extracted; the role's
 * local-run playbook with the code in a root-only vars file (never on a command
 * line); the download removed on exit, whatever happens.
 */

/** The role's GitHub repository: the only place the installer downloads from. */
export const NODE_ROLE_REPO = 'https://github.com/unredacted/ansible-role-freesocks';

const VERSION_RE = /^\d+\.\d+\.\d+$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
/**
 * A usable FCP origin for the script: https, or plain http on loopback only (a
 * local stack). A node fetching its role vars over plain http would hand its
 * token to every hop on the way.
 */
const ORIGIN_RE =
  /^(https:\/\/[A-Za-z0-9.\-[\]:]+|http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?)$/;

export function usableOrigin(s: string): boolean {
  return ORIGIN_RE.test(s);
}

export interface PinnedRelease {
  version: string;
  sha256: string;
}

/** A usable pin: a plain x.y.z version and a lowercase hex SHA-256. Anything else is no pin. */
export function validRelease(r: PinnedRelease): boolean {
  return VERSION_RE.test(r.version) && SHA256_RE.test(r.sha256);
}

/** The release tarball's URL (`v<version>` tag, `ansible-role-freesocks-<version>.tar.gz`). */
export function releaseUrl(version: string): string {
  return `${NODE_ROLE_REPO}/releases/download/v${version}/ansible-role-freesocks-${version}.tar.gz`;
}

// The script. `@@NAME@@` are filled in by renderNodeInstaller; every other `$`
// is the shell's (escaped from the template literal as `\${`).
const TEMPLATE = `#!/bin/sh
# FreeSocks node installer, made by FCP for this deployment.
#   curl -fsSL @@FCP_URL@@/install/node.sh | sudo sh -s -- FSE-XXXX-XXXX
# It installs ansible-core from Debian, downloads ONE pinned release of the node
# role from its GitHub release, checks its SHA-256, runs it on this machine with
# the install code, and removes the download. Nothing else is fetched.
set -eu

# Everything runs from main, called on the last line: a download cut short
# defines nothing and runs nothing.
main() {
FCP_URL='@@FCP_URL@@'
ROLE_VERSION='@@ROLE_VERSION@@'
ROLE_SHA256='@@ROLE_SHA256@@'
ROLE_NAME="ansible-role-freesocks-$ROLE_VERSION"
ROLE_URL='@@ROLE_URL@@'
OS_RELEASE="\${FCP_INSTALL_OS_RELEASE:-/etc/os-release}"

say() { printf '%s\\n' "$*"; }
stop() { printf 'FreeSocks node installer: %s\\n' "$*" >&2; exit 1; }

[ "$#" -eq 1 ] || stop "Give it the install code from FCP: ... | sudo sh -s -- FSE-XXXX-XXXX"
CODE=$(printf '%s' "$1" | tr 'a-z' 'A-Z' | tr -d ' ')
case "$CODE" in
  FSE-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]-[0-9A-Z][0-9A-Z][0-9A-Z][0-9A-Z]) ;;
  *) stop "That is not an install code. One looks like FSE-XXXX-XXXX." ;;
esac

if [ -z "$ROLE_VERSION" ] || [ -z "$ROLE_SHA256" ]; then
  stop "This FCP has no node role release pinned yet. Use With Ansible in FCP."
fi

[ -r "$OS_RELEASE" ] || stop "This runs on Debian 12 or 13 only."
OS_ID=$(. "$OS_RELEASE" && printf '%s' "\${ID:-}")
OS_VERSION=$(. "$OS_RELEASE" && printf '%s' "\${VERSION_ID:-}")
if [ "$OS_ID" != debian ] || { [ "$OS_VERSION" != 12 ] && [ "$OS_VERSION" != 13 ]; }; then
  stop "This runs on Debian 12 or 13 only."
fi
[ "$(id -u)" -eq 0 ] || stop "Run it as root: ... | sudo sh -s -- FSE-XXXX-XXXX"
umask 077

say "Installing ansible-core from Debian..."
# python3-requests: the role reads a Docker already on the machine through it.
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends ansible-core python3-requests ca-certificates curl tar >/dev/null

WORK=$(mktemp -d)
chmod 0700 "$WORK"
trap 'rm -rf "$WORK"' EXIT
trap 'exit 1' HUP INT TERM

say "Downloading the node role $ROLE_VERSION..."
curl -fsSL --proto '=https' --tlsv1.2 -o "$WORK/role.tar.gz" "$ROLE_URL" || stop "The node role release could not be downloaded."
GOT=$(sha256sum "$WORK/role.tar.gz" | cut -d ' ' -f 1)
[ "$GOT" = "$ROLE_SHA256" ] || stop "The download does not match the pinned checksum. Nothing was run."
tar -xzf "$WORK/role.tar.gz" -C "$WORK" --no-same-owner
[ -f "$WORK/$ROLE_NAME/local-run.yml" ] || stop "The node role release has no local-run.yml."

printf '{"fcp_enroll_code": "%s", "fcp_api_url": "%s"}\\n' "$CODE" "$FCP_URL" > "$WORK/enroll.json"

say "Running the node role. It takes a few minutes."
set +e
ANSIBLE_COLLECTIONS_PATH="$WORK/$ROLE_NAME/collections" ANSIBLE_RETRY_FILES_ENABLED=0 ansible-playbook -i localhost, -c local -e "@$WORK/enroll.json" "$WORK/$ROLE_NAME/local-run.yml"
STATUS=$?
set -e
if [ "$STATUS" -eq 0 ]; then
  say "Done. Back in FCP, watch the node come online."
else
  say "The node role stopped. FCP shows where." >&2
fi
exit "$STATUS"
}

main "$@"
`;

/**
 * The script for this deployment. A pin that is not a usable version + SHA-256
 * renders as no pin (the script then stops), so a typo never downloads anything.
 */
export function renderNodeInstaller(input: { fcpUrl: string; release: PinnedRelease }): string {
  if (!ORIGIN_RE.test(input.fcpUrl)) throw new Error('renderNodeInstaller: not an origin');
  const pinned = validRelease(input.release);
  const version = pinned ? input.release.version : '';
  const fill: Record<string, string> = {
    FCP_URL: input.fcpUrl,
    ROLE_VERSION: version,
    ROLE_SHA256: pinned ? input.release.sha256 : '',
    ROLE_URL: pinned ? releaseUrl(version) : '',
  };
  return TEMPLATE.replace(/@@([A-Z0-9_]+)@@/g, (_, k: string) => fill[k] ?? '');
}
