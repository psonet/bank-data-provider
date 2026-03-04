# Multi-stage Dockerfile for BDP server binaries.
#
# Produces a statically linked MUSL binary in a FROM scratch image.
#
# Build args:
#   BIN_NAME  -- the cargo binary to build (fake-server, yapily-server, plaid-server)
#   BIN_CRATE -- the crate containing the binary (bdp-fake, bdp-yapily, bdp-plaid)
#
# Usage:
#   docker build --build-arg BIN_NAME=fake-server --build-arg BIN_CRATE=bdp-fake \
#                -t bdp-fake-server .

# -- Stage 1: chef --
FROM rust:1.93-alpine3.21 AS chef

RUN apk add --no-cache \
    musl-dev \
    clang19-dev \
    clang19-static \
    llvm19-dev \
    llvm19-static \
    cmake \
    make \
    g++ \
    perl \
    pkgconf \
    linux-headers \
    && cargo install cargo-chef --locked \
    && rm -rf "$CARGO_HOME/registry" "$CARGO_HOME/git"

ENV CC=clang-19
ENV CXX=clang++-19
ENV AR=llvm-ar-19
ENV RANLIB=llvm-ranlib-19
ENV LIBCLANG_PATH=/usr/lib/llvm19/lib

WORKDIR /app

# -- Stage 2: planner --
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# -- Stage 3: builder --
FROM chef AS builder

ARG BIN_NAME
ARG BIN_CRATE

COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook \
    --release \
    --target x86_64-unknown-linux-musl \
    --recipe-path recipe.json

COPY . .
RUN cargo build \
    --release \
    --target x86_64-unknown-linux-musl \
    --package "${BIN_CRATE}" \
    --bin "${BIN_NAME}" \
    && strip target/x86_64-unknown-linux-musl/release/"${BIN_NAME}"

# -- Stage 4: runtime --
FROM scratch AS runtime

ARG BIN_NAME

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /app/target/x86_64-unknown-linux-musl/release/${BIN_NAME} /usr/local/bin/server

USER 65534

ENTRYPOINT ["/usr/local/bin/server"]
