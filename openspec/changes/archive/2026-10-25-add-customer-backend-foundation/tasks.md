## 1. Crate boundaries and configuration

- [x] 1.0 Document the existing Realm capability mapping and preserved trust boundaries in the new app and product-library READMEs; verify the foundation claims no unimplemented Realm feature parity and retains separate administrator/application identities.

- [x] 1.1 Create customer-identity-domain, customer-identity-application, customer-identity-adapters and customer-identity-api-server workspace members with the customer-identity-api binary; verify scoped Cargo check and inspect normal dependency trees for inward-only imports and no infrastructure dependencies in domain/application.
- [x] 1.2 Implement independently parsed customer configuration with documented defaults and bounds; unit-test missing/malformed values, boundary values, no legacy-variable fallback and credential redaction using an injected configuration source.

## 2. Persistence and readiness slice

- [x] 2.1 Add the narrow application readiness port/use case and sanitized outcomes; verify success and failure with fake probes without PostgreSQL or HTTP dependencies.
- [x] 2.2 Add customer-owned embedded forward migrations, installation metadata and pre-migration ownership checks; verify fresh installation, repeated/concurrent startup, metadata preservation and rejection of unrelated or incompatible databases against disposable real PostgreSQL fixtures. Load the evolve-database-schema skill first.
- [x] 2.3 Implement the PostgreSQL readiness adapter with a deadline covering acquisition and query; verify healthy, unavailable, timeout and missing/incompatible metadata outcomes with real database tests.
- [x] 2.4 Add HTTP liveness/readiness mapping; test status codes, JSON bodies, no-store headers, secret-safe errors, unknown routes and unsupported methods with injected probes.

## 3. Executable assembly and operational behavior

- [x] 3.1 Wire configuration, pool, ownership checks, migrations, readiness service and router in the server composition root; process-test successful startup and nonzero failure before listening for invalid configuration, database/migration failure and occupied bind address.
- [x] 3.2 Implement SIGINT/SIGTERM handling and bounded drain/resource cleanup; process-test termination and confirm the server stops accepting new requests within its shutdown contract, including the separate bounded telemetry flush budget.
- [x] 3.3 Add isolated database/process fixtures with safe randomly named database cleanup; verify outage leaves liveness healthy, readiness becomes unavailable, recovery restores readiness and no existing app/database fixture is mutated.

## 4. Documentation and validation

- [x] 4.1 Add Rustdoc for all new elements and customer READMEs/.env.example covering local startup, dedicated database requirements, probe contracts, migrations, dependency direction and capability limits; update apps index and affected architecture/development guides, verify links and compile documented examples.
- [x] 4.2 Run cargo fmt checks, locked Clippy with all targets and warnings denied, and locked tests for all four customer crates plus the three core crates; run real PostgreSQL/process tests explicitly and record actual results, including any unavailable prerequisites.
- [x] 4.3 Run strict Rustdoc with private items and missing-doc warnings denied for the new crates, strict OpenSpec validation and tracked/untracked whitespace checks; review the diff to confirm existing API/UI runtime code, migrations are unchanged and existing deployment profile behavior is preserved. Load validate-fullstack-project before reporting checks.


## 5. OpenTelemetry and local trace inspection

- [x] 5.1 Add validated opt-in signal-specific telemetry configuration and outer-layer provider/subscriber lifecycle; test disabled export, endpoint validation, sampling bounds and credential redaction, and inspect dependency trees to exclude telemetry SDK/API from inner crates.
- [x] 5.2 Instrument HTTP, readiness and migration operations with spans, bounded metrics and correlated JSON logs; verify parent/child trace context, malformed context handling, local sampling and attribute allowlists using captured exporters/logs and secret/high-cardinality canaries. Disable raw SQL logging.
- [x] 5.3 Configure bounded asynchronous export, queue limits and provider shutdown; test unreachable collectors, queue saturation and shutdown deadlines without degrading request/readiness outcomes or recursively exporting diagnostics.
- [x] 5.4 Add a pinned Jaeger v2 service under the optional observability Compose profile with loopback UI/OTLP ports and bounded ephemeral storage; validate new/existing Compose profiles and verify a real backend trace reaches Jaeger with sampling=1.
- [x] 5.5 Update example configuration and guides with trace/metric destinations, local Jaeger commands, ephemeral-storage limits and the supported telemetry variable subset; run scoped Rust checks and telemetry/Compose smoke checks after instrumentation, record actual results and validate this OpenSpec change again.

## Validation evidence

- Four customer crates compile; domain/application normal dependency trees contain no infrastructure libraries.
- Scoped seven-crate formatting and locked Clippy with all targets and warnings denied pass.
- 34 default Rust tests and four doctests pass across customer/core crates; the three explicitly ignored PostgreSQL tests also pass when invoked separately with CUSTOMER_TEST_DATABASE_URL (37 total Rust tests executed).
- Real database tests cover concurrent initialization, restart, checksum/history rejection, unrelated tables, bounded locked queries, missing/incompatible metadata and recovery. Random fixture databases were removed.
- Process smoke checks pass both with export disabled and with Jaeger enabled: startup/configuration/bind/migration failures, readiness outage/recovery, secret redaction, SIGINT/SIGTERM and unavailable collector behavior.
- A real customer HTTP trace was queried successfully from Jaeger v2.22.0. The optional local Jaeger service remains running for inspection; customer fixture processes have stopped.
- In-memory exporter tests cover span parenting, local sampling, log correlation and canary exclusion; blocked-exporter testing verifies bounded queue pressure does not block producers.
- All nine Compose profiles validate; normalized configuration comparison confirms every pre-existing service is unchanged.
- Strict private-item Rustdoc, Python Ruff lint/format, documentation links, tracked/untracked whitespace and strict OpenSpec validation pass.
- Existing Auth360 API/UI runtime code and migrations are unchanged. Full legacy application/browser suites and production image builds were not run; this change adds no customer production image or UI.
