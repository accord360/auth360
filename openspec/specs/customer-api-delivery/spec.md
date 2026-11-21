# customer-api-delivery Specification

## Purpose

Make the complete customer identity API independently deployable, contract-driven, observable and transactionally accountable.

## Requirements

### Requirement: Complete contract inventory

The API SHALL publish independent generated OpenAPI/client contracts covering every declared administration, customer, organization and protocol operation. Collections SHALL be bounded and mutable resources revision-checked. Existing platform contracts SHALL remain unchanged.

#### Scenario: Contract generation
- **WHEN** customer contracts are regenerated from owning transport DTOs
- **THEN** deterministic output includes all required operations/errors without credentials or legacy Realm terminology

#### Scenario: Missing capability
- **WHEN** a required business operation has no implementation or validated behavior
- **THEN** the change is not declared complete even if foundation probes pass

### Requirement: Atomic audit and durable operational work

Every security mutation SHALL commit its scoped audit event atomically. Delivery and cleanup SHALL use bounded resumable work, preserve live/replay/audit evidence and avoid duplicate security transitions under retries.

#### Scenario: Audit failure
- **WHEN** required audit persistence fails during a security mutation
- **THEN** the mutation rolls back

#### Scenario: Delivery retry
- **WHEN** a worker fails after a message intent commits
- **THEN** a later worker resumes without duplicating the identity or exposing raw tokens in operational output

#### Scenario: Cleanup interruption
- **WHEN** cleanup stops while live refresh descendants exist
- **THEN** retry retains required replay evidence and does not delete live authorization

### Requirement: Independent self-hosted operation

The customer API SHALL ship a runnable image and isolated Compose profile, support fresh installs and forward upgrades from the foundation schema, and authenticate without platform/workforce availability. Required production dependencies SHALL fail closed without development fallback.

#### Scenario: Fresh independent deployment
- **WHEN** the documented customer profile runs with its own database and required secret/provider settings
- **THEN** bootstrap and business API workflows function without the platform or workforce service

#### Scenario: Foundation upgrade
- **WHEN** an existing valid foundation database is upgraded
- **THEN** forward migrations preserve ownership/provenance and enable the new schema without resetting data

#### Scenario: Separate UI integration
- **WHEN** a compatible external hosted UI and relying party use the interaction API
- **THEN** login/consent completes without exposing secrets to hydrated client state or direct database access

### Requirement: Secret-safe operational evidence

Traces, metrics, logs, audit and errors SHALL exclude credentials, raw tokens, secret-bearing URLs/SQL and personal identifiers. Metrics SHALL use bounded dimensions and telemetry outages SHALL not change authentication correctness.

#### Scenario: Sensitive workflow error
- **WHEN** an authentication/provider/worker failure includes secret canaries
- **THEN** captured outputs omit them and expose only allowed diagnostics

#### Scenario: Collector unavailable
- **WHEN** telemetry export fails or saturates
- **THEN** business operations remain correct with bounded telemetry resources

### Requirement: Self-hosted interactive documentation

The API SHALL serve Scalar at `/docs` and generated OpenAPI at `/openapi.json` using the official Rust integration, bundled local assets and same-origin requests. Documentation SHALL contain only implemented operations and placeholder examples, without exposing deployment secrets or persisting authentication credentials in browser storage.

#### Scenario: Independent documentation
- **WHEN** an operator opens documentation without external network access
- **THEN** local assets render the API reference and Try It can call the same deployment

#### Scenario: Incremental operation coverage
- **WHEN** only a subset of business operations is implemented
- **THEN** the published document describes that subset accurately and the complete API change remains unfinished

#### Scenario: Credential privacy
- **WHEN** interactive documentation is configured
- **THEN** authentication persistence, external fonts, Agent and telemetry are disabled and no external request proxy receives API calls

### Requirement: Record lifecycle timestamps

Every customer-owned table SHALL contain non-null `created_at` and `updated_at` timestamp-with-time-zone columns. PostgreSQL SHALL initialize both on insertion, preserve creation time and maintain update time on mutation. Internal SQLx metadata SHALL remain SQLx-owned.

#### Scenario: New and updated records
- **WHEN** a customer-owned record is inserted and then updated
- **THEN** both timestamps exist, creation time is preserved, and update time reflects the database mutation

#### Scenario: Forward upgrade
- **WHEN** a pre-timestamp customer database is migrated
- **THEN** existing records receive non-null timestamps without rewriting earlier migrations or losing data

#### Scenario: Immutable audit
- **WHEN** an audit record is inserted or an update is attempted
- **THEN** the record has both timestamps and existing append-only protections still reject modification
