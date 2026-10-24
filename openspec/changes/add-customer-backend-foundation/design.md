## Context

See [proposal](proposal.md) and the [product design](../../../docs/design/identity-products-and-control-plane.md). Core authentication libraries exist, but this milestone creates an independently runnable customer service, not an authentication product release. Existing Auth360 deployables remain intact.

## Goals / Non-Goals

Deliver a small executable with enforceable clean architecture boundaries, persistent customer installation metadata, migrations and accurate operational probes. Do not introduce customer accounts, directory cardinality, administrator permissions or authentication flows yet; those require separate product contracts. No frontend or hydration changes occur.

## Decisions

### Product baseline: existing Auth360 Realms

The customer identity product is primarily the existing Realm capability set delivered as an independent product with clean architecture. Use the accepted Realm specifications and existing behavior as the starting point, rather than inventing a competing identity model. This foundation change does not implement that full capability set or claim compatibility parity yet.

| Existing Realm responsibility | Customer product direction |
| --- | --- |
| Realm-local users, identifiers, credentials and sessions | Customer application identities and their authentication lifecycle |
| Realm issuer, signing keys, clients, resource servers and scopes | Customer authorization-server boundary and relying-application configuration |
| Realm groups, roles and client access resolution | Customer application authorization and assignments |
| Hosted login/consent, OAuth/OIDC, recovery and verification | Customer authentication and protocol workflows, delivered incrementally |
| Scoped queries, composite foreign keys, revisions and transactional audit | Security invariants to preserve when introducing customer-owned persistence |
| Realm administration by a separate management identity | Separate product administration; application login must not imply administrative authority |
| Tenant/workspace ownership and deployment management | Platform concerns; do not copy the platform shell into the customer product |

Reference [existing architecture](../../../docs/architecture.md#the-realm-is-the-complete-authorization-server-boundary), [Realm management](../../specs/realm-management/spec.md), [Realm user directory](../../specs/realm-user-directory/spec.md) and [Realm application authorization](../../specs/realm-application-authorization/spec.md). Existing modules such as realm_identity, realm_authentication, realm_groups, realm_roles, client_access and discovery are later extraction references, not dependencies for the new executable.

Preserve separation between product administrators and application identities, explicit scope on every identity operation, cross-scope non-disclosure and atomic mutation/audit semantics. Reuse approved shared-core mechanisms where available; extract additional shared behavior intentionally. Do not copy the existing mixed HTTP/SQL module layout into inner crates, import auth360-api, rewrite old migrations or reuse its live database. Existing peppered credential hashes are not automatically compatible with the new core verifier.

The executable crate lives at `apps/customer-identity-api/`, and its binary is `customer-identity-api`. Product library crates live under `packages/customer-identity/`; this grouping directory is neither a crate nor a nested workspace. Layer crate names remain customer-identity-domain, customer-identity-application, customer-identity-adapters and customer-identity-api-server. The OpenSpec change identifier stays add-customer-backend-foundation to preserve the active workflow. The future UI remains a separate app. Directory cardinality, exact route compatibility, administrator bootstrap and legacy data migration are decisions for subsequent workflow proposals; this operational foundation does not settle them.

### Four crates with inward dependencies and SOLID responsibilities

Use the root workspace, with no nested workspace:

- `packages/customer-identity/customer-identity-domain`: `customer-identity-domain`; product domain rules as they are introduced. Initially a documented boundary with no invented entities or infrastructure dependencies.
- `packages/customer-identity/customer-identity-application`: `customer-identity-application`; a focused readiness operation and narrow outbound readiness probe port, with sanitized application results. Depends on customer-identity-domain as needed, never adapters.
- `packages/customer-identity/customer-identity-adapters`: `customer-identity-adapters`; separate HTTP and PostgreSQL modules. Implements application ports, maps results to transport responses, and owns pool/query/migration code. Depends inward on application/domain.
- `apps/customer-identity-api`: `customer-identity-api-server`, binary `customer-identity-api`; validates configuration, constructs adapters, injects dependencies, binds the listener and coordinates shutdown.
- `packages/customer-identity/customer-identity-adapters/migrations`: customer-owned embedded SQL migrations, colocated with their PostgreSQL implementation. The server invokes migration initialization through the adapter API.

```text
packages/customer-identity/
  customer-identity-domain/
  customer-identity-application/
  customer-identity-adapters/
    migrations/
apps/customer-identity-api/
  Cargo.toml  # package: customer-identity-api-server
  src/main.rs
```

All four crates are members of the root Cargo workspace. Placement under packages does not make product libraries shared identity-core code: they remain customer-owned and must not become dependencies of the workforce backend or shared core.

Domain and application normal dependencies must not include Axum, SQLx, Tokio, OpenTelemetry SDK/API, transport DTOs or adapter crates. Future shared identity behavior comes from the matching identity-core layer; do not add unused crypto dependencies now. No product crate imports the existing auth360-api crate or workforce product.

Single responsibility: configuration, HTTP mapping, readiness orchestration and persistence have distinct modules. Dependency inversion: readiness uses an application-owned port. Interface segregation: the port exposes only the readiness check, not general database access. Substitutability: fake and PostgreSQL probes satisfy the same success/failure contract. Extension: alternative probes can be injected without changing the use case. Use ordinary constructors and traits; no service locator, DI framework, generic CRUD repository or speculative unit-of-work abstraction. Health reports are operational application values, not customer domain entities.

Alternative: modules in one crate are simpler but do not enforce the requested import boundaries. More technology-specific crates are unnecessary at this scale.

### Explicit independent configuration

Customer-prefixed settings configure the service; the explicitly supported OTEL settings below configure telemetry:

| Variable | Contract |
| --- | --- |
| `CUSTOMER_DATABASE_URL` | Required nonempty PostgreSQL connection URL; no fallback to DATABASE_URL |
| `CUSTOMER_BIND_ADDRESS` | Socket address; default `127.0.0.1:3003`; port zero allowed for tests |
| `CUSTOMER_DB_MAX_CONNECTIONS` | Integer 1–100, default 10 |
| `CUSTOMER_DB_TIMEOUT_SECONDS` | Integer 1–30, default 5; bounds pool acquisition and the entire readiness probe |

Validate before connecting or binding. Use SQLx connection-option parsing without exposing URL/parser payloads in errors. Configuration Debug must redact database credentials. Log error categories and setting names, never connection URLs or raw database errors. Do not load the existing API's .env implicitly. Document explicit shell environment setup and an example file with placeholders. TLS connection behavior follows explicit PostgreSQL URL options; deployment hardening is documented, not silently overridden.

### Database ownership and migration lifecycle

Require a separate customer database and credentials. Sharing a PostgreSQL server is supported; sharing an existing API database is not. Do not import, edit or run existing API migrations. Use SQLx embedded migrations with its migration locking and checksum validation; migration paths must be rebuild-aware.

Before initializing a fresh database, reject a database containing unrelated user relations in the public schema. On subsequent starts, require the customer installation marker and expected migration history; checksum mismatch, missing applied migrations or incompatible metadata fail startup. This is an accidental-misconfiguration guard, not authorization against a malicious database owner. Document the supported default public-schema layout and require a fresh dedicated database for installation.

The first forward-only migration creates `customer_installation`, a singleton constrained row recording `product = 'customer'` and `schema_version = 1`. This is persisted compatibility metadata, not an identity, workspace or customer organization. Insert once in the migration, read on startup/readiness, and never recreate missing metadata automatically during readiness. Migration metadata stays in SQLx's own table. Future schemas require forward migrations; no identity tables are anticipated in this change.

Initialization sequence: parse config, connect under a startup timeout, check database ownership, apply migrations under a bounded startup deadline (60 seconds), validate installation metadata, then bind and serve. Failure exits nonzero before listening. SQLx migration locking handles simultaneous starts; test two starters against one fresh dedicated fixture. No transaction spans external calls.

### Health contract and shutdown

- `GET /health/live`: 200 JSON `{"status":"alive"}` while serving; no database access.
- `GET /health/ready`: application use case invokes the injected PostgreSQL probe; 200 `{"status":"ready"}` only when the expected installation row is readable and compatible; otherwise 503 `{"status":"unavailable"}`.
- Both responses use `Cache-Control: no-store`; disclose no SQL, addresses, credentials, versions or driver details.
- Readiness timeout covers acquisition and query together; no unbounded wait. Pool acquisition is bounded too. A database outage after startup makes readiness fail while liveness stays healthy; recovery restores readiness without a process restart.
- Unknown routes return 404 and unsupported methods 405; there are no authentication/admin endpoints.
- SIGINT/SIGTERM stop admission and drain in-flight HTTP requests with a 10-second maximum, then close resources and allow at most three additional seconds for telemetry flush/shutdown before exit (13 seconds total maximum). Treat binding failure as a sanitized startup error.

Do not reuse the existing API's health endpoints or claim readiness means login is supported. HTTP DTOs remain adapter-owned. Generated browser contracts and UI packages are deferred because no UI consumes this service yet; probe contracts are tested directly.

### OpenTelemetry from the foundation

Keep instrumentation in HTTP/PostgreSQL adapters and application-port decorators; initialize providers, subscriber and shutdown guard in the server composition root. Domain/application contain no telemetry dependencies or exporter configuration. Use tracing with tracing-opentelemetry and compatible opentelemetry, opentelemetry_sdk and opentelemetry-otlp crates; select/pin compatible versions during implementation. No generic telemetry service is injected into every business operation. Reusable extraction into packages is deferred until a second consumer establishes a common contract.

Signals: HTTP server spans, child spans for readiness database operations and startup migrations; HTTP request count/duration and readiness outcome/duration metrics. Include probes initially so the foundation can be observed without inventing business endpoints. Use bounded attributes: route templates (fixed unmatched sentinel), normalized method (unknown sentinel), status class, operation and sanitized outcome. Resource identity is service.name=customer-identity-api and service.version from Cargo. JSON stdout logs include trace_id/span_id when available. OTLP log export is outside this initial implementation; stdout logs are always available.

Accept valid W3C traceparent context, ignore malformed context and never treat it as authentication. Do not propagate baggage or record arbitrary tracestate, headers or client identifiers. Use a local trace-ID-ratio sampling decision (default 0.1), rather than letting a remote sampled flag force collection. Record no request/response bodies, raw paths/query strings, cookies, authorization headers, passwords, tokens, user emails, database URLs, SQL statements/parameters or raw errors. Disable SQLx statement logging. Explicit attribute allowlists and canary tests enforce these restrictions. Do not let default middleware or Debug implementations bypass the policy.

Support this explicit environment subset through application-owned validation and explicit SDK builder settings, rather than claiming every SDK variable is honored:

| Setting | Contract |
| --- | --- |
| `CUSTOMER_TELEMETRY_ENABLED` | Boolean, default false; false creates no network exporters |
| `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` | Required when enabled; full HTTP(S) endpoint including /v1/traces |
| `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` | Optional full HTTP(S) endpoint including /v1/metrics; absent disables network metric export, not instrumentation |
| `CUSTOMER_TRACE_SAMPLE_RATIO` | Finite 0..1, default 0.1; use 1 for local Jaeger smoke tests |

Use OTLP HTTP/protobuf; do not silently infer gRPC. Reject malformed enabled configuration before listening with sanitized diagnostics. URLs may not contain credentials, query strings or fragments. Initial deployment targets a local/trusted collector; remote exporter authentication and arbitrary OTEL_RESOURCE_ATTRIBUTES are not supported in this change. Valid but unreachable endpoints do not block startup or readiness. Reject ambient OTLP header/compression overrides when export is enabled because this SDK otherwise reads them implicitly; do not forward those settings. Other supported values are set explicitly through builders.

Use asynchronous batched trace export with a bounded queue (2048 spans, batches at most 512) and a three-second export timeout; periodic metric export every 30 seconds with the same timeout. Keep attributes/cardinality bounded and explicitly cap metric cardinality where supported by the pinned SDK. Saturation drops telemetry rather than blocking request handling or retaining unbounded work. Rate-limit sanitized exporter failure logs and never recursively export exporter diagnostics. Telemetry is not an audit store. Collector availability is not a readiness dependency. Drain HTTP first, then flush/shutdown providers within a shared three-second budget, including when a collector is unreachable.

### Optional Jaeger development profile

Extend root docker-compose.yml with only a `jaeger` service in profile `observability`. Use a pinned supported Jaeger v2 image (exact release verified during implementation, never latest). Publish UI 127.0.0.1:16686 and OTLP HTTP 127.0.0.1:4318; no need to expose unused protocols. Use bounded in-memory trace storage for local development and explicitly document that restarting loses traces. No external production persistence, Grafana, Prometheus or Collector stack is added implicitly.

Document `docker compose --profile observability up -d jaeger`, UI http://localhost:16686 and host-run backend trace endpoint http://127.0.0.1:4318/v1/traces. Explain container networking uses http://jaeger:4318/v1/traces when a future product container joins that Compose network. Do not add dependencies from existing API/web services to Jaeger or require Jaeger to run the customer service. Jaeger is the trace destination; metrics export requires a separate metrics-capable OTLP receiver and is disabled in the Jaeger-only example. Existing Compose profiles must remain valid and retain their services.

Test in-memory exported spans/metrics and captured JSON logs for correlation, span relationships, bounded attribute values, invalid trace context and secret canaries. Test disabled export, endpoint validation, exporter outage/queue pressure and bounded shutdown. Validate Compose configuration for new and existing profiles, start Jaeger, send a real backend probe with sampling=1 and verify its trace through Jaeger's query API/UI. Record actual evidence and unavailable Docker prerequisites.

References: [OpenTelemetry Rust](https://opentelemetry.io/docs/languages/rust/), [OTLP configuration](https://opentelemetry.io/docs/languages/sdk-configuration/otlp-exporter/), [Jaeger getting started](https://www.jaegertracing.io/docs/2.22/getting-started/). The configuration subset and defaults above are this product's decisions, not claims of SDK defaults.

### Verification and documentation

Use fake probes for application success/failure tests and adapter HTTP status/body/header tests. Test config defaults, missing/malformed settings, bounds and secret redaction without process-global environment races (parse an injected key/value source). Real PostgreSQL tests use randomly named disposable databases and a CREATEDB test role; never reset a configured user database. Cover fresh migration, restart preservation, simultaneous startup, checksum/history rejection, unrelated database rejection, missing/wrong installation metadata and unavailable/timed-out probes. A process-level smoke test establishes readiness and verifies shutdown. Clearly report unavailable PostgreSQL prerequisites rather than treating skipped integration tests as passes.

Document every Rust element, including private helpers, and update app/package indexes and architecture/development guides with the implemented boundary. Include run/test commands and explicit capability limits. Load the schema and validation skills during implementation. Reuse workspace dependencies; add only necessary local features.

## Risks / Trade-offs

- Startup migrations need DDL authority → dedicated credentials/database, bounded startup and forward-only migration policy; a separate migration job can be designed later.
- Readiness traffic consumes connections → bounded pool and query timeouts; operational polling frequency is documented.
- Foundation has no customer business entities → keep domain minimal until a reviewed workflow defines its invariants.
- Separate crates add boilerplate → enforce meaningful import boundaries without adding more crates per module.
- Database ownership checks constrain installation layout → explicitly document fresh dedicated public-schema databases; no implicit adoption of legacy schemas.

## Migration Plan

Add new workspace members and files without modifying existing app runtime code. Run scoped Rust checks and real database/process tests before handoff. Deployment is local/manual only; no production cutover. The only Compose extension is the optional Jaeger observability profile; existing profiles retain their behavior. Rollback stops the new service; it does not remove data or reverse shared migrations. Later authentication and Docker/UI changes build on this foundation separately.
