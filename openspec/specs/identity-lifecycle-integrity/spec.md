# identity-lifecycle-integrity Specification

## Purpose

Several OAuth references carry Realm/User context but are enforced only by single-ID foreign keys, and expired records have no general cleanup lifecycle. Stronger database invariants and bounded cleanup keep the platform safe as additional identity methods and integrations arrive.

## Requirements

### Requirement: Enforce contextual OAuth relationships in persistence
Persistence SHALL reject OAuth session references whose Realm or User differs from the authorization, and refresh successor references outside the original Realm and family.

#### Scenario: Wrong User session
- **WHEN** direct SQL links an authorization code to another User's session
- **THEN** the database rejects the row without relying on handler validation

#### Scenario: Cross-family successor
- **WHEN** direct SQL assigns a successor from another refresh family
- **THEN** the database rejects the relationship

### Requirement: Preserve lifecycle revocation semantics
Disabling a User or revoking a session SHALL prevent subsequent use of the affected session and refresh authorization; offline access-token validation limits SHALL be documented and SHALL NOT be presented as immediate revocation.

#### Scenario: Refresh after disable
- **WHEN** a User is disabled before their next refresh
- **THEN** the refresh fails without issuing a replacement token

#### Scenario: Independent JWT validation
- **WHEN** an application verifies an already-issued JWT without online status checking
- **THEN** documentation states that access can persist until token expiry

### Requirement: Clean expired records without losing security evidence
Cleanup SHALL use bounded resumable batches and SHALL retain active records, required replay evidence, append-only audit history and migration provenance.

#### Scenario: Consumed token has live descendants
- **WHEN** cleanup examines an expired consumed refresh token with an active descendant lineage
- **THEN** the necessary replay evidence is retained

#### Scenario: Worker interrupted
- **WHEN** a cleanup batch is interrupted and retried
- **THEN** the worker resumes safely without deleting live authorization or unboundedly locking tables

### Requirement: Migrate forward without reassigning identities
New constraints SHALL be introduced through forward-only migrations after a safe existing-data preflight and SHALL never silently move an identity or authorization to another context.

#### Scenario: Preflight finds invalid rows
- **WHEN** an upgrade encounters inconsistent existing OAuth context
- **THEN** the upgrade reports safe remediation information and does not rewrite ownership

#### Scenario: Valid machine issuance
- **WHEN** a Client-principal issued token has no human subject
- **THEN** the strengthened schema continues to accept the valid machine-token shape
