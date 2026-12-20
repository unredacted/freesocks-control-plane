#!/bin/sh
# Runs in the production Caddy image on an isolated loopback network.
set -eu
cd /tmp
cat > Caddyfile <<'CADDY'
import /etc/caddy/Caddyfile

http://:3211 {
	# What the backend received, for the token-out-of-the-path checks below.
	header X-Seen-Uri "{uri}"
	header X-Seen-Token "{header.X-FCP-Sub-Token}"
	header Content-Security-Policy "sandbox; default-src 'none'"
	header Content-Type "text/html"
	header ETag `"fixture"`
	@revalidate header If-None-Match `"fixture"`
	respond @revalidate 304
	respond "<p>Subscription fixture</p>"
}
CADDY
echo '<p>Member fixture</p>' > /srv/dist/index.html
CADDY_SCHEME=http SITE_ADDRESS=127.0.0.1:8080 caddy run --config Caddyfile &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
url=http://127.0.0.1:8080

fetch() {
	curl --fail --silent --show-error --max-time 5 -D headers -o body "$@"
}
policies() {
	sed -n 's/^Content-Security-Policy: //p' headers | tr -d '\r'
}

fetch --retry 5 --retry-connrefused "$url/"
grep -Fxq '<p>Member fixture</p>' body
policies | grep -q "'nonce-"
test "$(policies | wc -l)" -eq 1

fetch "$url/api/v1/sub/fixture"
grep -Fxq '<p>Subscription fixture</p>' body
grep -iq '^Content-Type: text/html' headers
policies | grep -Fxq "sandbox; default-src 'none'"
policies | grep -q "'nonce-"

# A cache updates the stored 200's policy fields from the 304.
fetch -H 'If-None-Match: "fixture"' "$url/api/v1/sub/fixture"
grep -Eq '^HTTP/1\.[01] 304 ' headers
policies | grep -Fxq "sandbox; default-src 'none'"

# The subscription token leaves the path: the backend sees /api/v1/sub/- and the
# token in X-FCP-Sub-Token (Convex names log lines after the raw path;
# docs/privacy.md §4). The query string survives the rewrite; a client-sent
# header is replaced, and dropped on every other route.
seen() {
	sed -n "s/^$1: //p" headers | tr -d '\r'
}
tok=0123456789abcdef0123456789abcdef
fetch -H 'X-FCP-Sub-Token: forged' "$url/api/v1/sub/$tok?flag=1"
test "$(seen X-Seen-Uri)" = '/api/v1/sub/-?flag=1'
test "$(seen X-Seen-Token)" = "$tok"
fetch "$url/api/v1/sub/$tok/"
test "$(seen X-Seen-Uri)" = '/api/v1/sub/-'
test "$(seen X-Seen-Token)" = "$tok"
fetch -H 'X-FCP-Sub-Token: forged' "$url/api/v1/account/me"
test "$(seen X-Seen-Uri)" = '/api/v1/account/me'
test -z "$(seen X-Seen-Token)"
echo 'caddy subscription checks: OK'
