# syntax=docker/dockerfile:1.7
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
FROM alpine:3.21 AS certs
RUN apk add --no-cache ca-certificates

FROM scratch AS runtime
ARG BIN_NAME

COPY --from=certs /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# --chmod=0755: actions/upload-artifact strips Unix exec bits, so dist/${BIN}
# arrives at 0644 in CI. Force the bit back on at COPY time.
COPY --chmod=0755 dist/${BIN_NAME} /usr/local/bin/server
COPY docker/docker.conf /etc/server/docker.conf

USER 65534

ENTRYPOINT ["/usr/local/bin/server", "-vv", "-c", "/etc/server/docker.conf"]
