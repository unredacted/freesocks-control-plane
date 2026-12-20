# FCP's client-check service (docs/edges.md § "FCP's own client check"): a real
# client engine connects through an edge address with FCP's check credential and
# fetches an egress-IP page through it. Build context = the repo root (the
# service shares its wire contract with FCP: convex/lib/edges/clientCheck/).
#
# The engines come from their projects' own images, digest pinned, and are
# copied into the Bun runtime the rest of the stack uses (the Bun pin must equal
# `packageManager`, convex/deployPins.test.ts). Dependabot proposes new pins daily
# (.github/dependabot.yml). sing-box is what most members' apps run; Xray is the
# other family, and the only one that speaks XHTTP; Mihomo is the Clash family's
# engine (a test of a send's server names runs it too).
FROM ghcr.io/sagernet/sing-box:v1.14.10@sha256:b9ae4fd0fc4fee5ee15d660ee6f7d9d1fa9865a18ce6012377e62e39482ce3fa AS singbox
FROM ghcr.io/xtls/xray-core:26.11.9@sha256:9812e382e229e9ed63fd179bf1a4e3fe244c12ff3ae4fd8128745d79c87575ab AS xray
FROM docker.io/metacubex/mihomo:v1.19.35@sha256:7f176a7a6d3f7b6a96aef3c3c811962c58e95e2508f30f6d5fc4a1d9f5936c40 AS mihomo

FROM oven/bun:1.5.0@sha256:01967713f1169462f5d7a800801b3371a1061262bb44b9425a9049cee5d8eed8 AS build
WORKDIR /src
COPY src/shared/contracts/edgeCodes.ts src/shared/contracts/
COPY convex/lib/edges/ip.ts convex/lib/edges/
COPY convex/lib/edges/clientCheck/protocol.ts convex/lib/edges/clientCheck/signing.ts convex/lib/edges/clientCheck/sanitize.ts convex/lib/edges/clientCheck/engine.ts convex/lib/edges/clientCheck/
COPY docker/edge-client-check/server.ts docker/edge-client-check/
RUN bun build docker/edge-client-check/server.ts --target=bun --outfile=/out/server.js

FROM oven/bun:1.5.0@sha256:01967713f1169462f5d7a800801b3371a1061262bb44b9425a9049cee5d8eed8
COPY --from=singbox /usr/local/bin/sing-box /usr/local/bin/sing-box
COPY --from=xray /usr/local/bin/xray /usr/local/bin/xray
COPY --from=mihomo /mihomo /usr/local/bin/mihomo
COPY --from=build /out/server.js /app/server.js
USER bun
EXPOSE 8080
CMD ["bun", "/app/server.js"]
