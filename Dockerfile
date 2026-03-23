# Multi-stage Dockerfile for BDP server binaries.
#
# Produces a statically linked MUSL binary in a FROM scratch image.
#
# Build args:
#   BIN_NAME  -- the cargo binary to build (fake-server, yapily-server, plaid-server)
#   BIN_CRATE -- the crate containing the binary (bdp-fake, bdp-yapily, bdp-plaid)
#   FEATURES  -- comma-separated cargo features to enable (e.g. "devmode")
#
# Usage:
#   docker build --build-arg BIN_NAME=fake-server --build-arg BIN_CRATE=bdp-fake \
#                -t bdp-fake-server .
#
#   # With devmode (enables configurable API base URLs):
#   docker build --build-arg BIN_NAME=yapily-server --build-arg BIN_CRATE=bdp-yapily \
#                --build-arg FEATURES=devmode -t bdp-yapily-server .

# -- Stage 1: chef --
# Alpine uses MUSL as its native libc, so cargo build on Alpine already
# produces statically linked MUSL binaries without cross-compilation.
FROM rust:1.93-alpine3.21 AS chef

RUN apk add --no-cache \
    musl-dev \
    clang19-dev \
    clang19-static \
    llvm19-dev \
    llvm19-static \
    zlib-static \
    zstd-static \
    libxml2-static \
    libffi-dev \
    ncurses-static \
    cmake \
    make \
    g++ \
    perl \
    pkgconf \
    linux-headers \
    && rustup component add rustfmt \
    && cargo install cargo-chef --locked \
    && rm -rf "$CARGO_HOME/registry" "$CARGO_HOME/git"

# GCC handles C/C++ compilation (knows the native Alpine MUSL triple).
# clang19-dev + clang19-static provide libclang for bindgen.
# llvm19-dev + llvm19-static provide LLVM component archives.
# MUSL cannot dlopen libclang.so, so bindgen must link statically.
#
# Alpine's LLVM is built with shared libs, so llvm-config --shared-mode
# returns "shared". This causes clang-sys to emit -lLLVM-19 (shared
# monolithic) and incomplete system-libs. We fix both:
#   1. Merge LLVM component archives into libLLVM-19.a (satisfies -lLLVM-19)
#   2. Wrap llvm-config to force static mode (gets correct system-libs)
RUN echo "CREATE /usr/lib/llvm19/lib/libLLVM-19.a" > /tmp/llvm.mri \
    && for f in /usr/lib/llvm19/lib/libLLVM*.a; do \
         echo "ADDLIB $f" >> /tmp/llvm.mri; \
       done \
    && echo -e "SAVE\nEND" >> /tmp/llvm.mri \
    && ar -M < /tmp/llvm.mri \
    && rm /tmp/llvm.mri \
    && printf '#!/bin/sh\nfor a in "$@"; do\n  case "$a" in --shared-mode) echo static; exit 0;; esac\ndone\nexec /usr/lib/llvm19/bin/llvm-config "$@"\n' \
       > /usr/local/bin/llvm-config-static \
    && chmod +x /usr/local/bin/llvm-config-static

ENV LIBCLANG_PATH=/usr/lib/llvm19/lib \
    LIBCLANG_STATIC_PATH=/usr/lib/llvm19/lib \
    LLVM_CONFIG_PATH=/usr/local/bin/llvm-config-static \
    RUSTFLAGS="-C link-arg=-Wl,-Bstatic,-lzstd,-Bdynamic"

WORKDIR /app

# -- Stage 2: planner --
FROM chef AS planner
COPY . .
# MUSL cannot dlopen libclang.so; switch default from bindgen-runtime to
# bindgen-static so cargo-chef captures the correct feature set.
RUN find . -name Cargo.toml -exec \
    sed -i 's/default = \["bindgen-runtime"\]/default = ["bindgen-static"]/' {} + \
    && cargo chef prepare --recipe-path recipe.json

# -- Stage 3: builder --
FROM chef AS builder

ARG BIN_NAME
ARG BIN_CRATE
ARG FEATURES=""

COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook \
    --release \
    --recipe-path recipe.json

COPY . .
# Re-apply bindgen-static switch (COPY overwrites planner's sed changes).
RUN find . -name Cargo.toml -exec \
    sed -i 's/default = \["bindgen-runtime"\]/default = ["bindgen-static"]/' {} + \
    && FEATURES_FLAG="" \
    && if [ -n "$FEATURES" ]; then FEATURES_FLAG="--features $FEATURES"; fi \
    && cargo build \
    --release \
    --package "$BIN_CRATE" \
    --bin "$BIN_NAME" \
    $FEATURES_FLAG \
    && strip target/release/"$BIN_NAME"

# Empty directory used to seed the writable /data mount in the scratch image.
RUN mkdir -p /empty-dir

# -- Stage 4: runtime --
FROM scratch AS runtime

ARG BIN_NAME

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /app/target/release/${BIN_NAME} /usr/local/bin/server
COPY docker/docker.conf /etc/server/docker.conf

# Writable data directory owned by nobody (65534) for RocksDB.
COPY --from=builder --chown=65534:65534 /empty-dir /data

USER 65534

# Default: info log level + Docker-specific config (bind [::]  , RocksDB /data).
# Override by appending args: docker run <image> -vvv -c /custom/config.conf
ENTRYPOINT ["/usr/local/bin/server", "-vv", "-c", "/etc/server/docker.conf"]
