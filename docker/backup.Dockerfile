# A3 backup sidecar: pg_dump (matching PG18 client) + the AWS CLI for S3-compatible
# offsite upload + age for at-rest encryption of the dumps. Based on the same
# Postgres image so the dump client version matches the server. See docker/backup.sh.

# age from source on a current Go. Debian's package is rebuilt rarely, so its
# binaries carried an old Go standard library and its CVEs (the image scan's
# critical alerts on this image). Go modules are checked against the Go checksum
# database. Dependabot moves the Go image; move AGE_VERSION by hand. The file
# format and the `age -r` / `age -d -i` flags backup.sh and restore-verify.sh use
# are unchanged since 1.0, so older dumps still decrypt.
FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS age
ARG AGE_VERSION=v1.4.0
RUN CGO_ENABLED=0 GOBIN=/out go install -trimpath -ldflags=-s \
    "filippo.io/age/cmd/age@${AGE_VERSION}" "filippo.io/age/cmd/age-keygen@${AGE_VERSION}"

FROM postgres:18.7-trixie@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328
RUN apt-get update \
  && apt-get install -y --no-install-recommends awscli ca-certificates openssl \
  && rm -rf /var/lib/apt/lists/*
COPY --from=age /out/age /out/age-keygen /usr/local/bin/
COPY docker/backup.sh /usr/local/bin/backup.sh
RUN chmod +x /usr/local/bin/backup.sh
ENTRYPOINT ["/usr/local/bin/backup.sh"]
