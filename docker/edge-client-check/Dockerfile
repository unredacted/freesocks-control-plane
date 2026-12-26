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
FROM ghcr.io/sagernet/sing-box:v1.14.11@sha256:bdb4ba8d3e1c1bd045600a68e9c87b2fb1e542b97685f7dfe477dabf3934cd01 AS singbox
FROM ghcr.io/xtls/xray-core:26.12.22@sha256:79bff179bca033e4ffd65b44ff194561330e1514ebf55a9da44aadd6a195afb7 AS xray
FROM docker.io/metacubex/mihomo:v1.19.36@sha256:56cc59a16cd78486be9d02b48a3d43ce2581c49e3392f16022ce8b79a6599cfd AS mihomo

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
