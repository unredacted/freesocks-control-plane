# Multi-stage image for the beta web tier: build the Svelte SPA with Bun, then
# serve it (and reverse-proxy the Convex HTTP actions) with Caddy. The whole repo
# is the build context (the SPA imports from src/shared); .dockerignore keeps
# node_modules / dist / .git / .env* and database exports out. The final stage
# copies only dist/ and the Caddyfile. See docs/beta-deploy.md.

# --- build the SPA ---------------------------------------------------------
FROM oven/bun:1.5.0@sha256:01967713f1169462f5d7a800801b3371a1061262bb44b9425a9049cee5d8eed8 AS build
WORKDIR /app

# Install against the lockfile first so deps cache independently of source.
COPY package.json bun.lock ./
# A local package bun.lock installs from (file:): FCP's querystring stand-in.
COPY shims ./shims
RUN bun install --frozen-lockfile

COPY . .

# CDN-blinding (app-layer encryption) pins. Left EMPTY for beta, so the SPA ships
# "dark" (plaintext dual-mode over TLS, no sealing). To turn it on, pass these as
# build args (the matching private halves go in the Convex deployment env). The
# SPA build needs no convex/ codegen (tsconfig excludes convex).
ARG VITE_FS_MANIFEST_PK=""
ARG VITE_FS_MANIFEST_PK_PQ=""
ARG VITE_FS_SERVER_HPKE_KID=""
ARG VITE_FS_SERVER_HPKE_PK=""
ARG VITE_CONVEX_SITE_URL=""
ENV VITE_FS_MANIFEST_PK=$VITE_FS_MANIFEST_PK \
    VITE_FS_MANIFEST_PK_PQ=$VITE_FS_MANIFEST_PK_PQ \
    VITE_FS_SERVER_HPKE_KID=$VITE_FS_SERVER_HPKE_KID \
    VITE_FS_SERVER_HPKE_PK=$VITE_FS_SERVER_HPKE_PK \
    VITE_CONVEX_SITE_URL=$VITE_CONVEX_SITE_URL

RUN bun run build

# --- serve with Caddy ------------------------------------------------------
# Pinned by digest (P1-20) for reproducible, supply-chain-safe builds — matches
# the digest-pinning of the Convex backend/dashboard images. An exact version
# and its multi-arch manifest digest. Re-pin on upgrade:
#   docker buildx imagetools inspect caddy:<version>-alpine
# CI validates the Caddyfile with this exact image (ci.yml `caddyfile` reads it
# from this line), so keep it a single `FROM caddy:<tag>@sha256:<digest>`.
FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
# CVE-2026-4738: the Alpine 3.24 base ships zlib 1.3.2-r1. The fix (1.4-r0) is
# already in the v3.24 package repo, but no rebuilt base image carries it yet
# (alpine:3.24 and this caddy pin both still scan as 1.3.2-r1), so a digest
# re-pin cannot close it. Upgrade just zlib from the repo at build time. Drop
# this line once the base image itself ships zlib >= 1.4-r0. See issue #713 and
# docs/beta-deploy.md § Image vulnerability scan.
RUN apk upgrade --no-cache zlib
COPY --from=build /app/dist /srv/dist
# A default Caddyfile so the image runs standalone; compose bind-mounts the repo
# copy over it so header tweaks reload without rebuilding the SPA image.
COPY Caddyfile /etc/caddy/Caddyfile
CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile", "--envfile", "/srv/dist/sri-csp.env"]
