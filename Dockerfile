# syntax=docker/dockerfile:1

# Kigi container image in three stages: the web console, the release binary,
# and a distroless runtime with no shell and no package manager.
#
#   docker build -t kigi:latest .
#
# Pass --build-arg CARGO_BUILD_JOBS=4 to limit parallel compile jobs.

# Web console. The static files are embedded into the binary at build time.
FROM oven/bun:1 AS frontend
WORKDIR /app/frontend
COPY frontend/package.json frontend/bun.lock ./
RUN bun install --frozen-lockfile
COPY frontend/ ./
RUN bun run build

# Release binary. Bookworm matches the glibc of the distroless runtime.
# aws-lc-sys and the bundled SQLite need a C toolchain and CMake.
FROM rust:1.99-slim-bookworm AS builder
ARG CARGO_BUILD_JOBS
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Cargo.toml Cargo.lock build.rs ./
COPY migrations ./migrations
COPY src ./src
COPY --from=frontend /app/frontend/dist ./frontend/dist
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    cargo build --release --locked \
    && install -D -m 0755 target/release/kigi /usr/local/bin/kigi \
    && strip --strip-unneeded /usr/local/bin/kigi
# Data directory for the nonroot user, prepared here because the runtime
# image has no shell.
RUN install -d -o 65532 -g 65532 /data

# Runtime: glibc, libgcc and CA certificates, running as uid and gid 65532.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /usr/local/bin/kigi /usr/local/bin/kigi
COPY --from=builder --chown=65532:65532 /data /data
ENV KIGI__SERVER__LISTEN=0.0.0.0:8080 \
    KIGI__DATABASE__PATH=/data/kigi.db \
    KIGI__CRYPTO__MASTER_KEY_FILE=/data/kigi.master.key
WORKDIR /data
USER 65532:65532
EXPOSE 8080
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/kigi"]
CMD ["serve"]
