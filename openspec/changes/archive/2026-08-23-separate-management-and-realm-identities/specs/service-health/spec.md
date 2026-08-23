## ADDED Requirements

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
