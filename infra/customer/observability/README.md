# Customer observability

This optional overlay collects API/UI traces and structured stdout logs, native
API metrics, and UI request/error/duration metrics derived from exported spans.
Jaeger stores traces, Prometheus stores metrics, Loki stores logs, and Grafana
provides a preconfigured overview and log-to-trace navigation. No Docker socket
or application secrets are mounted in the collector.

## Start

Keep the existing API/UI `.env` files and identity keys. Add an independent
`CUSTOMER_GRAFANA_ADMIN_PASSWORD` to `apps/customer-identity-api/.env` (generate
with `python3 -c 'import secrets; print(secrets.token_urlsafe(24))'`). This is the
Grafana `admin` password, not an identity administrator password. Grafana stores
its account in its volume; changing the environment does not reset an existing
account password. Use Grafana account settings for subsequent rotation.

From the repository root:

```sh
docker compose --env-file apps/customer-identity-api/.env \
  -f infra/customer/compose.yml -f infra/customer/observability.yml \
  --profile customer --profile customer-ui --profile customer-observability \
  up -d --build
```

The overlay enables telemetry and points applications at the internal collector;
there is no need to modify their existing OTLP settings. Include both Compose
files in subsequent start/stop/recreate commands. To run API-only with telemetry,
omit `--profile customer-ui`. The original base Compose deployment works without
this overlay, Grafana password or any observability service.

| Service | Local address | Use |
| --- | --- | --- |
| Grafana | http://localhost:3013 | `admin` / your configured password; Customer Identity folder → overview |
| Jaeger | http://localhost:16687 | Select customer-identity-ui or customer-identity-api |
| Prometheus | http://localhost:9091 | Native API and span-derived metrics |
| Loki | http://localhost:3101/ready | Log backend; browse through Grafana Explore |

In Grafana Explore choose Customer Loki and query
`{service_name="customer-identity-ui"}` or
`{service_name="customer-identity-api"}`. Expand a request log and select **Open
trace**. The shared trace includes the UI and API services. The overview shows
API native request rate/latency, UI span-derived rate/errors, and both services'
logs. UI metrics reflect received spans, not a separately instrumented counter;
telemetry loss can undercount. The local overlay samples every API trace.

## Verify

The verification script makes a failed login for a random nonexistent identity;
it never creates or alters identities. It queries the three storage backends and
checks Grafana provisioning, data-source health, log-to-trace links and a secret
canary. Native API metrics export every 30 seconds; allow up to two minutes.

Export the Grafana password into the shell without printing it, then run:

```sh
uv run scripts/customer-observability-check.py
# Also temporarily stop and restore the collector to verify application isolation:
uv run scripts/customer-observability-check.py --exercise-outage
# Recreate only Loki, Prometheus and Grafana to verify retained data/accounts:
uv run scripts/customer-observability-check.py --exercise-recreation
```

`CUSTOMER_GRAFANA_ADMIN_USER` defaults to `admin`.
`CUSTOMER_UI_PUBLIC_ORIGIN` and `CUSTOMER_CHECK_API_URL` select application URLs.
`CUSTOMER_CHECK_GRAFANA_URL`, `CUSTOMER_CHECK_JAEGER_URL`,
`CUSTOMER_CHECK_PROMETHEUS_URL` and `CUSTOMER_CHECK_LOKI_URL` override probe URLs.
All defaults match the table and ports 3012/3002 for UI/API.

The overlay pins Jaeger 2.20.0: Jaeger 2.21/2.22 removed the legacy query API
required by Grafana 13.2.4's bundled Jaeger data source. The base deployment's
Jaeger version is unchanged. Upgrade the pair only after the correlation probe
and Grafana data-source health check pass.

## Storage and failure behavior

- Prometheus persists in `customer-prometheus-data`, with seven-day / 1 GB retention.
- Loki persists in `customer-loki-data`, with seven-day retention. Size depends on
  traffic; monitor disk usage. Deletion is asynchronous.
- Grafana persists its administrator account and settings in `customer-grafana-data`.
- Jaeger retains at most 10,000 traces **in memory**. Restarting Jaeger loses traces.
- `down` preserves named volumes; `down -v` deletes them. Do not use `down -v` on
  a deployment whose identity database or telemetry must be preserved.
- Collector queues and memory are bounded. Docker logging is asynchronous and
  nonblocking with bounded buffers; prolonged outages may drop records. The local
  Docker log cache is bounded too. Applications have no collector health dependency.
- Docker's logging driver sends to the Docker daemon's loopback port 24224. This
  also works in the Colima VM; remote Docker daemons use their own loopback.
  `CUSTOMER_LOG_FORWARD_PORT` must change both the port mapping and logging target.
- Only JSON application logs are forwarded. The collector keeps a narrow field
  allowlist and removes container metadata. Apps normalize route names and exclude
  credentials, bodies, cookies, query strings and raw diagnostic payloads.

This is a local/single-host operational stack. Published ports bind loopback.
OTLP and Fluent Forward are internal/trusted-network receivers, without TLS or
receiver authentication. Before exposing observability remotely, configure TLS,
access control and suitable storage/backup/capacity policies. Grafana authentication
does not protect direct backend ports. These services do not implement business
audit retention; the API's transactional audit remains authoritative.
