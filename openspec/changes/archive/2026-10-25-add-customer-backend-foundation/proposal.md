## Why

The shared identity core is implemented as libraries, but there is no independently runnable customer product to consume it. The customer identity product takes the existing Auth360 Realm behavior as its functional baseline. Establish a customer-owned executable and persistence boundary so subsequent authentication workflows can be added without coupling to the existing Auth360 API.

## What Changes

- Name the independent app and binary `customer-identity-api`, under `apps/customer-identity-api/`.
- Introduce customer domain, application, adapters and server crates in the root Cargo workspace.
- Add independently validated configuration, a customer-owned PostgreSQL database contract, embedded forward-only migrations and persistent installation metadata.
- Expose liveness and database-backed readiness endpoints with sanitized responses and bounded checks.
- Add OpenTelemetry traces and metrics, trace-correlated structured logs, and optional Jaeger in a Docker Compose observability profile.
- Document local startup, migration ownership, checks and dependency direction.
- Non-goals: login, enrollment, administrator bootstrap, identity/session tables, rate limiting, OAuth/OIDC, UI, customer product Docker images, platform provisioning and changes to existing API/UI behavior. Container packaging follows as a separate milestone.

## Capabilities

### New Capabilities

- `customer-backend-foundation`: Independently configured customer service startup, persistence initialization, operational health and clean architecture boundaries.

### Modified Capabilities

None. Existing service-health behavior applies to the existing API and is unchanged.

## Impact

Adds three library crates under `packages/customer-identity/` and the server crate under `apps/customer-identity-api/`, with customer-owned migrations and guides; extends workspace membership and lockfile as needed. Reuses workspace Axum, SQLx, Tokio and tracing dependencies only in outer layers. Uses a separate database and namespaced environment variables. Adds a Jaeger-only observability profile to docker-compose.yml; existing services and profiles retain their behavior. OpenTelemetry SDK/export dependencies stay in outer crates. Existing deployables, migration history and API contracts remain unchanged. No data migration or production cutover is authorized.
