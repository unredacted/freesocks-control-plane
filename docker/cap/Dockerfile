# Dependabot's /docker/cap entry watches the tag AND digest. patch.mjs fails
# the build when upstream changes anything the privacy overlay relies on (see
# its header); CI's `test:integration:cap` then checks the patched image
# against real traffic. Read the capd@<version> notes before merging a bump.
FROM tiago2/cap:4.1.0@sha256:26bbbcf00e4ef48dccebba9cfb8d21d3fa712aec752980af02e692c14bdf8b6d
COPY --chown=bun:bun patch.mjs context.mjs start.mjs ./fcp/
RUN ["bun", "./fcp/patch.mjs"]
ENTRYPOINT ["bun", "./fcp/start.mjs"]
