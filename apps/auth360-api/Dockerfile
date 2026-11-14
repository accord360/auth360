FROM rust:1.96.1-slim-bookworm AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake pkg-config && rm -rf /var/lib/apt/lists/*
COPY . .
RUN cargo build --locked --release -p auth360-api
FROM docker:29.9.0-cli AS docker-cli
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

FROM runtime AS kubernetes-worker
COPY --from=builder /app/target/release/auth360-worker /usr/local/bin/auth360-worker
USER 65532:65532
ENTRYPOINT ["auth360-worker"]

FROM runtime AS api
USER 65532:65532
EXPOSE 3001
ENTRYPOINT ["auth360-api"]
