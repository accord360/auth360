FROM rust:1.96.1-slim-bookworm AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake pkg-config && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --locked --release -p customer-identity-api-server --bin customer-identity-api --bin customer-recover-owner

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/customer-identity-api /usr/local/bin/customer-identity-api
COPY --from=builder /app/target/release/customer-recover-owner /usr/local/bin/customer-recover-owner
ENV CUSTOMER_BIND_ADDRESS=0.0.0.0:3002
EXPOSE 3002
USER 65532:65532
ENTRYPOINT ["customer-identity-api"]
