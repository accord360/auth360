# customer-ui-delivery Specification

## Purpose

Run and verify the unified customer UI independently with secure runtime configuration and reproducible browser acceptance evidence.

## Requirements

### Requirement: Independent runtime deployment

The UI SHALL ship an independently runnable non-root container and optional customer Compose profile requiring only its customer API. API-only deployment SHALL remain supported. Secrets and internal API URLs SHALL be runtime server-only settings and SHALL NOT enter browser assets or image layers.

#### Scenario: Customer-only stack
- **WHEN** the operator starts the documented customer UI profile
- **THEN** the UI and customer API work without platform/workforce services

#### Scenario: Missing security configuration
- **WHEN** production starts with missing session keys or unsafe origins/cookies
- **THEN** startup fails with sanitized diagnostics

#### Scenario: Replicas and restart
- **WHEN** requests move between UI replicas sharing configuration or a replica restarts
- **THEN** valid sealed sessions remain usable subject to current API validation without sticky sessions

### Requirement: Safe operations and graceful failure

The UI SHALL expose secret-free liveness/readiness, bounded API requests and graceful shutdown. Logs/traces SHALL omit identity PII, credentials, callback queries and response bodies; metric dimensions SHALL be bounded. Telemetry failure SHALL NOT change authentication correctness.

#### Scenario: API outage
- **WHEN** the API becomes unavailable
- **THEN** liveness remains available, readiness reports dependency failure, and protected pages show safe errors

#### Scenario: Collector outage
- **WHEN** the collector fails or stalls
- **THEN** requests remain bounded and authentication results remain correct

### Requirement: Acceptance evidence

Completion SHALL require production-built real-API browser journeys for both planes, multiple directories, external sign-in, organizations and an independent RP, plus SSR/accessibility/secret-leak checks, generated contract checks and independent container startup. Test fixtures SHALL NOT be presented as the production UI.

#### Scenario: Security regression
- **WHEN** a customer cookie, stale request, foreign directory or forged action attempts to cross contexts
- **THEN** tests verify denial without data leakage

#### Scenario: Complete release review
- **WHEN** all planned screens are reported complete
- **THEN** each inventory row has executed positive/negative evidence and limitations of external infrastructure checks are recorded
