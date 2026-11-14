# Auth360 platform API and worker

`auth360-api` owns platform OIDC transactions, opaque sessions, workspace membership,
invitations, the product catalog and durable deployment intent. `auth360-worker`
executes fixed local Customer Identity deployments in the root Compose project.
Only the worker has Docker access. Shared mechanisms live in `packages`; neither
application imports the legacy API or a product's persistence layer.

Start the containerized platform with `docker compose --profile apps up -d --build`.
See [platform infrastructure](../../infra/platform/README.md) for dependency-only
startup, configuration, persistent material and reset semantics. API port: 3001;
UI port: 3000. Root Compose supplies persistent installation identity, separate
session/encryption/BFF keys and the dedicated Customer Identity OIDC configuration.
The API refuses partial authentication configuration and foreign persistence.

For host development, provide the corresponding `AUTH360_PLATFORM_*` environment
variables (or `_FILE` inputs) from an explicitly configured local installation,
then run `cargo run -p auth360-api`. Run the worker in its trusted container.
Never use the product or legacy database credentials for the platform role.

Generate/check the independent contract with `vp run platform:contracts:generate`
and `vp run platform:contracts:check`. The [API inventory](../../docs/platform-api.md)
is checked independently of generated operations. Real database checks:

```sh
PLATFORM_TEST_DATABASE_URL=postgres://postgres:postgres@localhost:5432/postgres cargo test --locked -p auth360-platform-adapters --test postgres -- --ignored
```

Legacy API: `cargo run -p auth360-api-old`, using its original configuration.
Acceptance progress: [implementation tasks](../../openspec/changes/archive/2026-10-26-rebuild-auth360-platform/tasks.md)
and [recorded evidence](../../openspec/changes/archive/2026-10-26-rebuild-auth360-platform/verification.md).

Optional telemetry is disabled by default. Set `AUTH360_PLATFORM_TELEMETRY_ENABLED=true`
and `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT=http://collector:4318/v1/traces` for API/worker
OTLP HTTP JSON spans. The endpoint rejects credentials, queries and fragments.
Only route templates/fixed job names, generated correlation IDs, outcome and duration
are exported. The queue holds at most 64 events, each export times out after two
seconds, and full queues/collector outages drop events without blocking operations.
Shutdown may discard queued telemetry; PostgreSQL audit remains authoritative.

## Kubernetes deployment

The trusted worker also supports the approved namespaced Kubernetes backend. The API persists backend, public endpoints and retained custody-profile reservations before effects. Set `AUTH360_PROVISIONING_CONFIG_FILE` on API and worker, and `AUTH360_KUBERNETES_CONFIG_FILE` only on the worker. Use the `kubernetes-worker` image target; it has no Docker CLI/socket. Production invitations require explicit authenticated TLS SMTP. See the [k0s runbook](../../infra/kubernetes/README.md) for configuration, credentials, validation and manual activation.
