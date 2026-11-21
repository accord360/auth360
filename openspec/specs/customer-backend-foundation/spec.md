# customer-backend-foundation Specification

## Purpose

Provide an independently runnable customer backend with isolated persistence ownership, validated configuration and truthful operational health signals.

## Requirements

### Requirement: Enforced clean architecture

The customer backend SHALL separate domain, application, adapters and composition root into crates with inward-only dependencies. Domain and application SHALL remain independent of HTTP, PostgreSQL and runtime implementations. Application operations SHALL depend on narrowly scoped ports implemented by injected adapters.

#### Scenario: Build dependency inspection
- **WHEN** the foundation's normal dependency graphs are inspected
- **THEN** domain/application do not depend on outer crates or infrastructure frameworks, and customer crates do not import the existing Auth360 API

#### Scenario: Substitute readiness dependency
- **WHEN** a test probe replaces the persistence probe
- **THEN** application readiness behavior can be tested without a database or HTTP server

### Requirement: Independent validated startup

The service SHALL use customer-specific configuration without requiring Auth360 or workforce services. Missing or invalid configuration, database initialization failure or binding failure SHALL fail startup without exposing secrets or accepting requests before initialization completes.

#### Scenario: Valid startup
- **WHEN** valid customer configuration points to a reachable compatible customer database
- **THEN** the service initializes and listens independently of the platform

#### Scenario: Invalid or missing configuration
- **WHEN** required database configuration is absent or any configured setting is malformed or outside documented bounds
- **THEN** startup fails with a sanitized diagnostic identifying the setting and does not fall back to existing API configuration

#### Scenario: Initialization failure
- **WHEN** connection or migration initialization fails or exceeds its deadline
- **THEN** the process exits unsuccessfully before serving HTTP and does not disclose connection credentials or raw database errors

### Requirement: Customer-owned durable persistence

The service SHALL maintain its own forward-only migration history and persistent installation metadata in a dedicated PostgreSQL database. Startup SHALL reject unrelated database contents or incompatible migration/installation state rather than adopting or resetting them.

#### Scenario: Fresh installation and restart
- **WHEN** the service starts on an empty dedicated database and subsequently restarts
- **THEN** migrations establish customer installation metadata once and restart preserves it without destructive recreation

#### Scenario: Concurrent initialization
- **WHEN** two service processes initialize the same fresh customer database
- **THEN** migration application is serialized and both observe one compatible installation without duplicate initialization records

#### Scenario: Incompatible database
- **WHEN** the target has unrelated user relations, incompatible installation metadata or conflicting migration history
- **THEN** initialization fails without resetting the database or modifying another product's tables

### Requirement: Distinct liveness and readiness

The service SHALL expose `GET /health/live` independently of database availability and `GET /health/ready` based on a bounded live persistence check. Probe responses SHALL be non-cacheable and SHALL NOT disclose infrastructure or secret details.

#### Scenario: Healthy service
- **WHEN** a serving process can read compatible installation metadata
- **THEN** liveness returns 200 with status alive and readiness returns 200 with status ready, both as JSON with Cache-Control no-store

#### Scenario: Database unavailable or incompatible after startup
- **WHEN** the persistence check fails, times out or finds missing/incompatible metadata
- **THEN** readiness returns 503 with status unavailable within its configured deadline while liveness remains 200

#### Scenario: Database recovers
- **WHEN** a previously unavailable persistence dependency becomes healthy
- **THEN** subsequent readiness probes return ready without restarting the service

#### Scenario: Unsupported request
- **WHEN** a caller requests an unknown route or unsupported probe method
- **THEN** the service returns 404 or 405 respectively without exposing additional application endpoints

### Requirement: Bounded graceful shutdown

The service SHALL stop accepting new requests and bound draining on termination signals, releasing its owned resources without exposing secrets.

#### Scenario: Termination
- **WHEN** the process receives SIGINT or SIGTERM
- **THEN** it stops admission, drains outstanding requests for at most ten seconds, then flushes telemetry for at most three additional seconds and terminates


### Requirement: Optional secret-safe OpenTelemetry

The backend SHALL provide traces and metrics with OpenTelemetry-compatible export and trace-correlated structured logs while keeping telemetry dependencies outside domain/application. Export SHALL be opt-in and independently configured by signal. Telemetry SHALL use bounded resources and exclude credentials, personal data, raw URLs, SQL and arbitrary request fields.

#### Scenario: Configured telemetry
- **WHEN** enabled telemetry receives a sampled HTTP request with valid incoming trace context
- **THEN** exported server and dependency spans retain the trace relationship, metrics describe bounded operation outcomes, and associated structured logs carry trace identifiers

#### Scenario: Disabled export
- **WHEN** telemetry export is disabled
- **THEN** the backend starts and serves requests without contacting telemetry endpoints and retains structured stdout logging

#### Scenario: Invalid context or configuration
- **WHEN** incoming trace context is malformed
- **THEN** it is ignored without rejecting the request or granting authority

#### Scenario: Invalid enabled exporter configuration
- **WHEN** enabled telemetry configuration is malformed
- **THEN** startup fails with a sanitized setting diagnostic before listening

#### Scenario: Export outage or saturation
- **WHEN** an exporter is unavailable or its queue fills
- **THEN** request processing and readiness remain independent, telemetry resource use remains bounded, and shutdown remains within its total deadline

#### Scenario: Sensitive request and database data
- **WHEN** requests or dependency failures contain secret canaries or arbitrary high-cardinality input
- **THEN** exported telemetry and structured logs omit these values and use only allowed bounded attributes

### Requirement: Optional local Jaeger

Docker Compose SHALL provide an independently selectable observability profile with Jaeger for development trace inspection. It SHALL preserve existing profile behavior and SHALL NOT make identity-service availability depend on Jaeger.

#### Scenario: Local trace inspection
- **WHEN** the observability profile runs and the customer backend exports a sampled trace to its configured local endpoint
- **THEN** the trace is queryable in Jaeger and its UI is available through a loopback-bound port

#### Scenario: Jaeger-only setup
- **WHEN** the documented local Jaeger example is used
- **THEN** traces go to Jaeger, metrics are not sent to its trace endpoint, and documentation explains ephemeral trace storage and how to configure a separate metrics receiver

#### Scenario: Existing profiles
- **WHEN** an existing Compose profile runs without observability selected
- **THEN** Jaeger is not required and existing service behavior remains unchanged
