#!/usr/bin/env bash
# The node image's Xray is the one CI proves: every remnawave/node image a
# compose file pins must bundle exactly the Xray-core release the compat suite
# runs as the fleet's core (docker-compose.compat.yml, `compat-reality-xray-fleet`).
#
#   bash scripts/compat/node-image-xray.sh
#
# The REALITY key share, the front check, Hysteria and VLESS Encryption are all
# proved against that pinned Xray (docs/client-compatibility.md). A node image
# that bundles another release would run something none of those jobs ran: a
# Dependabot bump of remnawave/node that moves Xray fails here until the compat
# pins move with it (and their jobs pass on the new release). Reads each image's
# own `xray version`, so a release that moves Xray under an unchanged-looking
# tag is caught too. Requires Docker.
#
# History: until 2026-12 this held node images at Xray v26.7.28, because from
# v26.9.8 on a REALITY server refuses a Client Hello without the X25519MLKEM768
# key share and sing-box removed it; sing-box sends it from v1.14.5
# (docs/client-compatibility.md § "REALITY client versions").
set -euo pipefail
cd "$(dirname "$0")/../.."

proven="$(awk '
  /^  compat-reality-xray-fleet:/ { inside = 1; next }
  inside && /^  [a-z]/ { inside = 0 }
  inside && /image:/ { if (match($0, /xray-core:[0-9.]+/)) { print substr($0, RSTART + 10, RLENGTH - 10); exit } }
' docker-compose.compat.yml)"
if [ -z "$proven" ]; then
  echo 'found no Xray pin for compat-reality-xray-fleet in docker-compose.compat.yml, so the scan itself is broken' >&2
  exit 1
fi

images="$(sed -nE 's/^[[:space:]]*image:[[:space:]]*["'\'']?((docker\.io\/)?remnawave\/node:[^[:space:]"'\'']+).*/\1/p' docker-compose*.yml | sort -u)"
if [ -z "$images" ]; then
  echo 'found no remnawave/node image in docker-compose*.yml, so the scan itself is broken' >&2
  exit 1
fi

status=0
for image in $images; do
  out="$(docker run --rm --platform linux/amd64 --entrypoint xray "$image" version)"
  version="$(awk '$1 == "Xray" { print $2; exit }' <<<"$out")"
  if [ -z "$version" ]; then
    echo "::error::could not read the Xray version of $image"
    status=1
  elif [ "$version" != "$proven" ]; then
    echo "::error::$image bundles Xray-core v$version, but the compat suite proves v$proven (docker-compose.compat.yml, compat-reality-xray-fleet). Move the compat Xray pins to v$version in the same change and let their jobs pass, or keep the node image on a release that bundles v$proven."
    status=1
  else
    echo "$image bundles Xray-core v$version, the release the compat suite proves"
  fi
done
exit "$status"
