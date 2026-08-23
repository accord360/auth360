# standalone-idp-deployment Specification

## Purpose
Defines the complete self-hostable single-Realm Auth360 IdP product and the shared core used by managed Auth360 deployments.

## Requirements

### Requirement: Ship a complete single-Realm IdP
A standalone deployment SHALL provide one Realm's administration API, Realm administration UI, hosted application login and consent UI, discovery, signing-key publication, authorization, and token endpoints without requiring Tenant configuration.

Standalone Realm administration SHALL use the `/realm/*` API surface. Managed
Realm administration SHALL remain Tenant-scoped under
`/tenants/{tenant_id}/realms/{realm_id}/*`.

#### Scenario: Operator starts the standalone image
- **WHEN** the database, external issuer, Realm configuration, and bootstrap inputs are valid
- **THEN** the deployment exposes a usable single-Realm IdP and its administration UI

#### Scenario: Standalone request uses a Tenant operation
- **WHEN** a caller requests Tenant, billing, Realm-list, or multi-Realm provisioning behavior from a standalone deployment
- **THEN** the deployment returns unavailable or not-found and reveals no managed control-plane state

#### Scenario: Standalone administrator uses Realm administration
- **WHEN** an authenticated standalone administrator requests `/realm/*`
- **THEN** Auth360 resolves authority over the one configured Realm without a Tenant mapping

### Requirement: Reuse the IdP core in managed Auth360
Managed Auth360 SHALL use the same Realm protocol, authentication, administration API, and Realm administration UI behavior as standalone deployments and SHALL add Tenant and multi-Realm orchestration around that core.

#### Scenario: Managed administrator configures a Realm
- **WHEN** an authorized management User changes a managed Realm
- **THEN** the change passes through the same Realm administration behavior and validation available to a standalone administrator

### Requirement: Keep deployment modes explicit
Auth360 SHALL start in an explicitly configured standalone or managed mode and SHALL fail closed when required mode-specific configuration is missing or contradictory.

#### Scenario: Standalone mode has multiple Realm configurations
- **WHEN** startup resolves more than one configured Realm in standalone mode
- **THEN** readiness fails and Auth360 does not serve protocol or administration traffic
