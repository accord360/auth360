# Service Health Specification

## Purpose

Define health behavior used by local development, orchestration, and deployment
checks.

## Requirements

### Requirement: API health reflects database availability

The API health endpoint SHALL report success only when the API can communicate
with PostgreSQL.

#### Scenario: Database is available

- **WHEN** a client requests the API health endpoint and PostgreSQL responds
- **THEN** the API returns a successful response containing `ok`

#### Scenario: Database is unavailable

- **WHEN** a client requests the API health endpoint and PostgreSQL cannot be queried
- **THEN** the API returns a server-error response

### Requirement: UI server health is available

The UI server SHALL expose a health endpoint for orchestration checks.

#### Scenario: UI server is running

- **WHEN** a client requests the UI server health endpoint
- **THEN** the UI server returns a successful response containing `ok`

### Requirement: Readiness reflects configured product mode
The API SHALL report ready only when database migrations, deployment-mode configuration, bootstrap state, and required Realm protocol dependencies are valid for the selected standalone or managed mode.

#### Scenario: Standalone IdP is ready
- **WHEN** PostgreSQL is available, bootstrap is complete, exactly one Realm is configured, and signing and protocol dependencies are usable
- **THEN** readiness succeeds

#### Scenario: Standalone IdP has no usable Realm
- **WHEN** the configured Realm, issuer, signing material, or required protocol dependency is unavailable
- **THEN** readiness fails while liveness remains available

#### Scenario: Managed control plane is misconfigured
- **WHEN** managed mode lacks required Tenant or multi-Realm control-plane configuration
- **THEN** readiness fails and protected traffic is not served
