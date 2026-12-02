#!/bin/sh
# A TLS 1.3 site for the cover-site router run (docs/edges.md "A list with a
# site per name"): ONE self-signed certificate for the names given, presented
# whatever name a client asks for, on PORT over IPv4 and IPv6.
#
#   tls-site.sh PORT NAME [NAME ...]
#
# What the run reads is the certificate's names: which site answered.
set -e
port=$1
shift
san=$(printf 'DNS:%s,' "$@")
san=${san%,}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout /tmp/k.pem -out /tmp/c.pem -days 2 -subj "/CN=$1" \
  -addext "subjectAltName=$san" 2>/dev/null
serve() { openssl s_server -accept "$1" "$2" -cert /tmp/c.pem -key /tmp/k.pem -tls1_3 -www -quiet; }
serve "[::]:$port" -6 &
sleep 0.5
serve "0.0.0.0:$port" -4 &
wait
