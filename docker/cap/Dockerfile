# Dependabot's /docker/cap entry watches the tag AND digest. patch.mjs fails
# the build when upstream changes anything the privacy overlay relies on (see
# its header); CI's `test:integration:cap` then checks the patched image
# against real traffic. Read the capd@<version> notes before merging a bump.
FROM tiago2/cap:4.1.5@sha256:5d805b6aefe067d12e010424e4fa2fb9642f5c6bd3821a43b246be88fe63188d
COPY --chown=bun:bun patch.mjs context.mjs start.mjs ./fcp/
RUN ["bun", "./fcp/patch.mjs"]
ENTRYPOINT ["bun", "./fcp/start.mjs"]
