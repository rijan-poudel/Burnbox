# syntax=docker/dockerfile:1
#
# Burnbox — zero-trust ephemeral sandboxes.
#
# Multi-stage build: Rust toolchain in the builder, tiny runtime image with a
# single `burnbox` binary on PATH. Zero external crates, so the build is fully
# offline and reproducible.
#
#   docker build -t burnbox .
#   docker run --rm burnbox --help
#   docker run --rm -v "$PWD:/work:ro" burnbox audit /work

# ---------- builder ----------
FROM rust:1.88-slim-bookworm AS builder

WORKDIR /src

# Copy only manifests first for better layer caching.
COPY Cargo.toml Cargo.lock ./
COPY crates/burnbox-core/Cargo.toml crates/burnbox-core/
COPY crates/burnbox-safety/Cargo.toml crates/burnbox-safety/
COPY crates/burnbox-net/Cargo.toml crates/burnbox-net/
COPY crates/burnbox-backend/Cargo.toml crates/burnbox-backend/
COPY crates/burnbox-cli/Cargo.toml crates/burnbox-cli/

# Copy sources.
COPY crates ./crates

# Build the release binary (std-only: no registry access required).
RUN cargo build --release -p burnbox-cli --bin burnbox \
    && strip target/release/burnbox || true

# ---------- runtime ----------
FROM debian:bookworm-slim AS runtime

# Non-root user; Burnbox never needs root (it never runs sudo or installs packages).
RUN useradd --system --uid 65532 --create-home --home-dir /home/burnbox burnbox

COPY --from=builder /src/target/release/burnbox /usr/local/bin/burnbox

USER burnbox
WORKDIR /work

ENV BURNBOX_HOME=/home/burnbox/.burnbox \
    NO_COLOR=1

ENTRYPOINT ["burnbox"]
CMD ["--help"]
