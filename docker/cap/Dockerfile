# Dependabot's /docker/cap entry watches the tag AND digest. patch.mjs fails
# the build when upstream changes anything the privacy overlay relies on (see
# its header); CI's `test:integration:cap` then checks the patched image
# against real traffic. Read the capd@<version> notes before merging a bump.
FROM tiago2/cap:4.1.3@sha256:f80dafca407658b4a5792b3ca611936c9a19f9aed611f2184bd4a35e971f0f92
COPY --chown=bun:bun patch.mjs context.mjs start.mjs ./fcp/
RUN ["bun", "./fcp/patch.mjs"]
ENTRYPOINT ["bun", "./fcp/start.mjs"]
