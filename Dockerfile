# Build argument to select runtime base (default scratch)
ARG RUNTIME_BASE=scratch
# Optional: pass "dstack", "duckdb", or "dstack duckdb" to enable build features.
ARG CARGO_FEATURES=""

FROM rust:1.97.1-alpine AS chef
RUN apk add --no-cache musl-dev pkgconfig openssl-dev openssl-libs-static g++ perl make
RUN test "$(rustc -V | awk '{print $2}')" = "1.97.1"
RUN cargo install cargo-chef
WORKDIR /app

FROM chef AS planner
COPY ./Cargo.lock ./
COPY ./Cargo.toml ./
COPY ./rust-toolchain.toml ./
COPY ./tinycloud-node-server/ ./tinycloud-node-server/
COPY ./tinycloud-auth/ ./tinycloud-auth/
COPY ./tinycloud-core/ ./tinycloud-core/
COPY ./tinycloud-at-rest-escrow/ ./tinycloud-at-rest-escrow/
COPY ./tinycloud-threshold/ ./tinycloud-threshold/
COPY ./tinycloud-compute/ ./tinycloud-compute/
COPY ./tinycloud-sdk-rs/ ./tinycloud-sdk-rs/
COPY ./tinycloud-sdk-wasm/ ./tinycloud-sdk-wasm/
COPY ./tinycloud-verifier-wasm/ ./tinycloud-verifier-wasm/
COPY ./dependencies/siwe/ ./dependencies/siwe/
COPY ./dependencies/siwe-recap/ ./dependencies/siwe-recap/
COPY ./dependencies/cacao/ ./dependencies/cacao/
COPY ./vendor/ ./vendor/
COPY ./scripts/ ./scripts/
COPY ./test/n4-mounted-e2e/ ./test/n4-mounted-e2e/
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
ARG CARGO_FEATURES=""
RUN case "$CARGO_FEATURES" in *renewal-test-clock*) echo "renewal-test-clock is forbidden in container builds" >&2; exit 1;; esac
COPY --from=planner /app/recipe.json recipe.json
COPY --from=planner /app/rust-toolchain.toml ./
# The [patch]ed sqlx-core (TC-1054) is a path dependency outside the
# workspace, so the recipe does not carry it; cook needs the real crate.
COPY --from=planner /app/vendor/ ./vendor/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    if [ -n "$CARGO_FEATURES" ]; then \
        cargo chef cook --release --recipe-path recipe.json --features "$CARGO_FEATURES"; \
    else \
        cargo chef cook --release --recipe-path recipe.json; \
    fi
COPY --from=planner /app/ ./
RUN chmod +x ./scripts/init-tinycloud-data.sh && ./scripts/init-tinycloud-data.sh
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/target \
    if [ -n "$CARGO_FEATURES" ]; then \
        cargo build --release -p tinycloud-node --features "$CARGO_FEATURES"; \
    else \
        cargo build --release -p tinycloud-node; \
    fi && \
    mkdir -p /app/runtime-bin && \
    cp /app/target/release/tinycloud-node /app/runtime-bin/tinycloud-node && \
    ln -s /tinycloud-node /app/runtime-bin/tinycloud
RUN addgroup -g 1000 tinycloud && adduser -u 1000 -G tinycloud -s /bin/sh -D tinycloud
RUN mkdir -p /scratch-tmp && chmod 1777 /scratch-tmp
# Directory for the deletion ledger (`deletion_ledger_path`), owned by the
# runtime user so a named volume mounted here is writable by it.
RUN mkdir -p /var/lib/tinycloud/ledger && chown 1000:1000 /var/lib/tinycloud/ledger && chmod 700 /var/lib/tinycloud/ledger
# Directory for a threshold member's share volume (`threshold_share_dir`),
# owned by the runtime user and private to it so a named volume mounted here
# inherits both (TC-2224).
RUN mkdir -p /var/lib/tinycloud/threshold && chown 1000:1000 /var/lib/tinycloud/threshold && chmod 700 /var/lib/tinycloud/threshold
# Directory for SQLite working copies (`/data/sql`), owned by the runtime user
# and private to it so a named volume mounted here inherits both (TC-1491 P4.2b).
RUN chown 1000:1000 /app/data/sql && chmod 700 /app/data/sql

# Runtime stage
FROM ${RUNTIME_BASE} AS runtime
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /etc/passwd /etc/passwd
COPY --from=builder /etc/group /etc/group
# Copy the directory contents (not single files) so BuildKit preserves the
# `tinycloud -> /tinycloud-node` compatibility symlink instead of
# dereferencing it (a dangling link in the builder stage).
COPY --from=builder --chown=tinycloud:tinycloud /app/runtime-bin/ /
COPY --from=builder --chown=tinycloud:tinycloud /app/data ./data
COPY --from=builder --chown=tinycloud:tinycloud --chmod=0700 /app/data/sql /data/sql
COPY --from=builder --chown=tinycloud:tinycloud /var/lib/tinycloud/ledger /var/lib/tinycloud/ledger
COPY --from=builder --chown=tinycloud:tinycloud --chmod=0700 /var/lib/tinycloud/threshold /var/lib/tinycloud/threshold
COPY ./tinycloud.toml ./
COPY --from=builder /scratch-tmp /tmp
USER tinycloud:tinycloud
ENV ROCKET_ADDRESS=0.0.0.0
# Rocket's blocking-thread-pool cap (compiled-in default 512, from Rocket's
# own Config::debug_default). Warm (space, db) SQL/DuckDB actors each park a
# blocking thread for up to IDLE_TIMEOUT (300s); this must stay comfortably
# above the observed peak warm-actor count, or new spawn_blocking work
# (including tokio::fs) queues behind them instead of failing fast. NOTE:
# ROCKET_-prefixed, not TINYCLOUD_-prefixed — Rocket builds its tokio runtime
# from its own Figment before TinyCloud's config is loaded, so
# TINYCLOUD_MAX_BLOCKING is silently ignored for this setting. Value picked
# here is a conservative starting point pending real traffic data; flag for
# reviewer sign-off.
ENV ROCKET_MAX_BLOCKING=1024
ENV TMPDIR=/data
EXPOSE 8000
EXPOSE 8001
EXPOSE 8081
ENTRYPOINT ["/tinycloud-node"]
LABEL org.opencontainers.image.source=https://github.com/TinyCloudLabs/tinycloud-node
