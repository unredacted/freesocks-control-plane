# One-shot deployer: pushes the Convex functions, sets the deployment env, and
# seeds, all inside the compose stack (no host Bun, no manual admin-key copy).
# It uses the convex CLI from the repo lockfile and reads the admin key from the
# shared volume the `keygen` service writes. See docs/beta-deploy.md.
FROM oven/bun:1.4.5@sha256:3aa040e5445efa09d75bb428a64ba50db13e2b3ac9b6b0c7f145615f62b2ee18 AS bun-base

# Build the isolated epoch store from the same pinned runtime as the deployer.
FROM bun-base AS epoch-seed-store
WORKDIR /app
COPY docker/epoch-seed-store.mjs .
USER bun
ENTRYPOINT ["bun", "/app/epoch-seed-store.mjs"]

FROM bun-base AS deployer
WORKDIR /app

COPY package.json bun.lock ./
# A local package bun.lock installs from (file:): FCP's querystring stand-in.
COPY shims ./shims
# The deploy needs node_modules (the convex CLI bundles and typechecks), not
# Bun's download cache: dropping it keeps a second copy of every package, dev
# tooling included, out of the image and out of the image scan.
RUN bun install --frozen-lockfile && rm -rf /root/.bun/install/cache
# Everything .dockerignore lets through lands in the image, so database exports
# and env captures live outside the checkout (docs/beta-deploy.md § Exports stay
# outside the checkout) and .dockerignore drops any left behind.
COPY . .
RUN chmod +x docker/deploy-entrypoint.sh

ENTRYPOINT ["./docker/deploy-entrypoint.sh"]
