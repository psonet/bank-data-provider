# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e
# Slim runtime image for BDP server binaries.
#
# Expects a prebuilt, statically linked MUSL binary under dist/${BIN_NAME}.
# Binaries are produced by the build-binaries composite action
# (.github/actions/build-binaries), which cross-compiles via cargo-zigbuild
# to x86_64-unknown-linux-musl on an Ubuntu runner.
#
# Build args:
#   BIN_NAME -- the binary file name under dist/ (mock-server, yapily-server, plaid-server, teller-server)

# Stage a CA bundle. A MUSL-static binary carries its own libc, but it still
# needs the system trust store to verify TLS certificates when calling
# upstream bank APIs.
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS certs
RUN apk add --no-cache ca-certificates

# A static shell, for the entrypoint alone. `scratch` has none, and the snp
# profile needs one command run before the server starts (see entrypoint.sh).
FROM busybox:1.36-musl@sha256:3c6ae8008e2c2eedd141725c30b20d9c36b026eb796688f88205845ef17aa213 AS busybox

FROM scratch AS runtime
ARG BIN_NAME

COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# --chmod=0755: actions/upload-artifact strips Unix exec bits, so dist/${BIN}
# arrives at 0644 in CI. Force the bit back on at COPY time.
COPY --chmod=0755 dist/${BIN_NAME} /usr/local/bin/server
COPY docker/docker.conf /etc/server/docker.conf
COPY --from=busybox /bin/busybox /bin/busybox
COPY --chmod=0755 docker/entrypoint.sh /entrypoint.sh

# Unchanged: the entrypoint creates the SEV-SNP device node only where the
# driver is present and the deployment runs as uid 0 with CAP_MKNOD, and
# otherwise does nothing.
USER 65534

# The base flags stay in ENTRYPOINT so an override cannot drop them. `--config`
# is repeatable and layered, so a caller adds its own file rather than replacing
# this one: `docker run <image> -c /config/override.conf` and a Kubernetes
# `args:` both append, and the server loads the image's config first and the
# caller's on top. Putting the flag in CMD instead would let any override
# silently discard /etc/server/docker.conf and fall back to the embedded
# defaults, which bind loopback and store consents in memory.
ENTRYPOINT ["/entrypoint.sh", "-vv", "-c", "/etc/server/docker.conf"]
