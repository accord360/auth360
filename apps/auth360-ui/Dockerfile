FROM rust:1.96.1-slim-bookworm AS builder
WORKDIR /app
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add wasm32-unknown-unknown \
    && cargo install dioxus-cli@0.7.9 --locked

# Keep the copy list explicit so local environment files never enter a layer.
COPY Cargo.toml Cargo.lock ./
COPY packages/shared/Cargo.toml ./packages/shared/Cargo.toml
COPY packages/shared/src ./packages/shared/src
COPY apps/auth360-api/Cargo.toml ./apps/auth360-api/Cargo.toml
COPY apps/auth360-api/migrations ./apps/auth360-api/migrations
COPY apps/auth360-api/src ./apps/auth360-api/src
COPY apps/examples/basic-example/Cargo.toml ./apps/examples/basic-example/Cargo.toml
COPY apps/examples/basic-example/src ./apps/examples/basic-example/src
COPY apps/auth360-ui/Cargo.toml ./apps/auth360-ui/Cargo.toml
COPY apps/auth360-ui/Dioxus.toml ./apps/auth360-ui/Dioxus.toml
COPY apps/auth360-ui/assets ./apps/auth360-ui/assets
COPY apps/auth360-ui/src ./apps/auth360-ui/src

WORKDIR /app/apps/auth360-ui
RUN dx build --web --release --debug-symbols false

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/dx/auth360-ui/release/web/server /usr/local/app/server
COPY --from=builder /app/target/dx/auth360-ui/release/web/public /usr/local/app/public
WORKDIR /usr/local/app
ENV IP=0.0.0.0 PORT=3000 API_URL=http://api:3001
EXPOSE 3000
USER 65532:65532
ENTRYPOINT ["./server"]
