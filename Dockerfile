# Slim runtime image for BDP server binaries.
#
# Expects a prebuilt binary under dist/${BIN_NAME} (glibc, x86_64). Binaries
# are produced by the build-binaries composite action
# (.github/actions/build-binaries), which runs `cargo build --release`
# natively on an Ubuntu runner.
#
# Build args:
#   BIN_NAME -- the binary file name under dist/ (mock-server, yapily-server, plaid-server)

# Seed /data for RocksDB. distroless has no shell/mkdir, so we stage an empty
# directory in a tiny builder and copy it over with the right ownership.
FROM alpine:3.21 AS seed
RUN mkdir -p /seed/data/store && chown -R 65532:65532 /seed/data

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime
ARG BIN_NAME

COPY dist/${BIN_NAME} /usr/local/bin/server
COPY docker/docker.conf /etc/server/docker.conf
COPY --from=seed --chown=65532:65532 /seed/data /data

ENTRYPOINT ["/usr/local/bin/server", "-vv", "-c", "/etc/server/docker.conf"]
