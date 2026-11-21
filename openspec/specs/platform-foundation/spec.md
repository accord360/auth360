# platform-foundation Specification

## Purpose
Establish a fresh independently operated Auth360 control plane while preserving legacy deployments and reusable product boundaries.

## Requirements

### Requirement: Legacy preservation

The repository SHALL preserve the existing API and web apps under auth360-api-old and auth360-web-old and expose separately runnable legacy targets. New platform defaults SHALL NOT reuse legacy databases, migration history, cookies or image identities.

#### Scenario: Rename compatibility
- **WHEN** the legacy targets build and run after the rename
- **THEN** their managed/standalone behavior and original data remain available through documented legacy commands

#### Scenario: Wrong database
- **WHEN** the new platform is configured with a legacy or customer schema
- **THEN** startup rejects it without modifying or adopting its tables

### Requirement: Independent platform contracts

The platform SHALL own its schema, migration history, generated API contracts and configuration. Root local deployment SHALL share one PostgreSQL database between the platform and its authentication product, using separate non-superuser roles and mutually inaccessible schemas. Its UI SHALL call its API, and product integrations SHALL use explicit product APIs rather than product database access. Reusable code SHALL NOT share identities or secrets.

#### Scenario: Contract generation
- **WHEN** platform contracts are generated
- **THEN** the output is deterministic and independent from customer and legacy contracts

#### Scenario: Product isolation
- **WHEN** the platform manages a customer deployment
- **THEN** no platform process requires that product database credentials for querying identity data

### Requirement: Atomic platform operations

Platform security mutations SHALL atomically persist current authorization checks, state, audit and required job intent. Scoped references SHALL prevent cross-workspace relationships and mutable resources SHALL use revisions.

#### Scenario: Audit failure
- **WHEN** required audit persistence fails
- **THEN** the mutation and job intent roll back

#### Scenario: Stale revision
- **WHEN** a mutation submits an outdated revision
- **THEN** it returns conflict without overwriting current state

### Requirement: Truthful runtime health

Platform API, UI and worker SHALL expose bounded liveness/readiness and sanitized dependency failures. Missing configuration SHALL fail closed; telemetry outages SHALL not change authorization correctness.

#### Scenario: Dependency failure
- **WHEN** the worker loses Docker access
- **THEN** worker readiness and deployment progress show the failure without claiming successful provisioning

#### Scenario: Secret canaries
- **WHEN** a request or dependency error contains credentials
- **THEN** logs, traces, metrics and public errors omit them

### Requirement: Shared local database isolation

The root platform PostgreSQL service SHALL host `platform` and `platform_auth` schemas in one `auth360` database. Each service SHALL resolve migrations and installation checks only in its selected schema. Application roles SHALL NOT access the sibling schema or create objects in public. Existing standalone product deployments SHALL retain their default-schema compatibility.

#### Scenario: Independent migration histories
- **WHEN** both services initialize and restart against the shared database
- **THEN** each maintains its own installation marker and migration history without adopting or modifying the sibling schema

#### Scenario: Existing separate data
- **WHEN** existing platform material still points to the prior separate database
- **THEN** startup requires explicit migration or reset and does not silently adopt an empty replacement
