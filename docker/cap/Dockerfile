# Dependabot's /docker/cap entry watches the tag AND digest. patch.mjs fails
# the build when upstream changes anything the privacy overlay relies on (see
# its header); CI's `test:integration:cap` then checks the patched image
# against real traffic. Read the capd@<version> notes before merging a bump.
FROM tiago2/cap:4.0.22@sha256:020fc789c51169e3ac54c58a432ea53b20739c01c0741a15137a834c8c2951f8
COPY --chown=bun:bun patch.mjs context.mjs start.mjs ./fcp/
RUN ["bun", "./fcp/patch.mjs"]
ENTRYPOINT ["bun", "./fcp/start.mjs"]
