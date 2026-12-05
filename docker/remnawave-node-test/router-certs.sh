#!/bin/sh
# Certificates for the cover-site router run's sites (docs/edges.md "A list
# with a site per name"): one self-signed certificate per site, for the names
# given, written to /certs/<first name>.pem and .key. Each site (Caddy,
# router-site.Caddyfile) presents its certificate whatever name a client asks
# for, so the names on it say which site answered.
set -e
site() {
  first=$1
  san=$(printf 'DNS:%s,' "$@")
  san=${san%,}
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "/certs/$first.key" -out "/certs/$first.pem" -days 2 -subj "/CN=$first" \
    -addext "subjectAltName=$san" 2>/dev/null
}
site a.example
site b.example
site cover.example
site priv4.example priv6.example
site loop4.example loop6.example own.example
chmod 644 /certs/*
