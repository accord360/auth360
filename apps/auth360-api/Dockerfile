FROM rust:1.100.0-slim-bookworm AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake pkg-config && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --locked --release -p auth360-api
FROM docker:29.10.2-cli AS docker-cli
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/auth360-api /usr/local/bin/auth360-api
COPY --from=builder /app/target/release/rewrap-platform-secrets /usr/local/bin/rewrap-platform-secrets
FROM runtime AS worker
RUN apt-get update && apt-get install -y --no-install-recommends python3 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/auth360-worker /usr/local/bin/auth360-worker
COPY --from=docker-cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker-cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
COPY infra/platform/compose_manifest.py /opt/auth360/compose_manifest.py
HEALTHCHECK --interval=10s --timeout=3s --start-period=20s CMD python3 -c "import os,time; p='/tmp/auth360-worker-health'; assert time.time()-os.path.getmtime(p)<30 and open(p).read()=='ready'"
ENTRYPOINT ["auth360-worker"]

# Kubernetes HTTP probes do not need curl, a shell or the Compose toolchain.
# Pin the maintained Debian 13 runtime index; review updates and rescan both targets.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS kubernetes-runtime
USER 65532:65532

FROM kubernetes-runtime AS kubernetes-worker
COPY --from=builder /app/target/release/auth360-worker /usr/local/bin/auth360-worker
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/auth360-worker"]

FROM kubernetes-runtime AS kubernetes-api
COPY --from=builder /app/target/release/platform-entitlements /usr/local/bin/platform-entitlements
COPY --from=builder /app/target/release/auth360-api /usr/local/bin/auth360-api
COPY --from=builder /app/target/release/rewrap-platform-secrets /usr/local/bin/rewrap-platform-secrets
EXPOSE 3001
ENTRYPOINT ["/usr/local/bin/auth360-api"]

# Keep the default Compose target and its curl-based healthcheck compatible.
FROM runtime AS api
USER 65532:65532
EXPOSE 3001
ENTRYPOINT ["auth360-api"]
