# Dependabot's /docker/cap entry watches the tag AND digest. patch.mjs fails
# the build when upstream changes anything the privacy overlay relies on (see
# its header); CI's `test:integration:cap` then checks the patched image
# against real traffic. Read the capd@<version> notes before merging a bump.
FROM tiago2/cap:4.0.16@sha256:d997debb413e7519553f56c74847c466687328f4f9c7ef8dc397ed318a228d6b
COPY --chown=bun:bun patch.mjs context.mjs start.mjs ./fcp/
RUN ["bun", "./fcp/patch.mjs"]
ENTRYPOINT ["bun", "./fcp/start.mjs"]
