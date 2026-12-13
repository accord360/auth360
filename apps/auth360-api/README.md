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

The former Realm API is retired; archived acceptance evidence remains historical.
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

The trusted worker also supports the approved namespaced Kubernetes backend. The API persists backend, public endpoints and retained custody-profile reservations before effects. Set `AUTH360_PROVISIONING_CONFIG_FILE` on API and worker, and `AUTH360_KUBERNETES_CONFIG_FILE` only on the worker. Use the `kubernetes-api` and `kubernetes-worker` image targets. They use a digest-pinned Debian 13 Distroless runtime with no shell, package manager, curl or Docker CLI/socket; API probes run through Kubernetes HTTP checks; worker readiness invokes `auth360-worker --healthcheck` without a shell or service credentials. It requires an exact `ready` heartbeat less than 30 seconds old and rejects future timestamps, missing/corrupt files and non-regular files. Normal startup invalidates retained readiness before initialization. The default `api` and `worker` targets retain the Compose tooling and healthcheck contract. Review the upstream runtime digest regularly and rescan both Kubernetes targets before release. Production invitations require explicit authenticated TLS SMTP. See the [k0s runbook](../../infra/kubernetes/README.md) for configuration, credentials, validation and manual activation.

Platform abuse safety bounds cap retained pending login transactions at 1000 and
lifetime team creations at 20 per principal, serialized in PostgreSQL. They
return 429 when full. These bounds complement deployment, account and invitation
limits; apply measured per-source edge rate controls before public onboarding.
Platform request execution has a 15-second deadline.

New public Kubernetes installations use the approved `auth360cloud.com`
layout: platform entry/callback stay at `/auth/start` and `/auth/callback`,
independent login UI/API hosts use `login`/`login-api`, and new customer consoles
use `<deployment-uuid>.customer.<platform-host>`. Their APIs keep a distinct
configured issuer suffix. Existing persisted endpoints/RPs are not rewritten.

For the trusted worker's Relay360 workspace-invitation transport and consistent platform-login/managed-customer email configuration, see the [mail guide](../../docs/relay360-mail.md).

Login admission uses a separate transaction advisory lock from the worker's
lifetime shared maintenance guard, so a running worker cannot block sign-in.
The PostgreSQL session lifecycle regression covers this concurrency boundary.

## Account admission and safe presentation

Migration 8 adds sponsoring accounts and retained server reservations. Missing policy
or unresolved legacy sponsorship blocks new creation without changing existing
resources. Additional workspace creation remains denied with authenticated 403;
Personal enrollment, existing teams and invitation rules are preserved.

`GET /v1/workspaces/{workspace}/provisioning-context` authorizes status access and
returns only backend and presentation category. `GET .../entitlements` projects the
same account policy used by transactional create and pre-effect worker admission.
The UI must not infer deployment environment from its host. Foreign resources return
non-disclosing 404. Capacity and entitlement failures are distinct.

Use the trusted `platform-entitlements` binary for read-only inventory and audited
configuration/mapping/assignment/no-effect release, never browser claims. See the
[cutover and recovery runbook](../../docs/platform-server-entitlements.md) before
activation. No production policy, Paid allowance, upgrade destination or billing
provider is supplied by the implementation.

## Hosted login

Set `AUTH360_PLATFORM_HOSTED_ORIGIN` to the canonical HTTPS origin without a
trailing slash (production `https://auth.accord360cloud.com`). The API starts
authorization through `AUTH360_ISSUER_INTERNAL_ORIGIN` and returns only the
validated hosted interaction redirect. A missing or unexpected redirect fails
closed. Leave the setting unset for deployments using browser authorization
through the public issuer. Keep the issuer and callback registration unchanged.
