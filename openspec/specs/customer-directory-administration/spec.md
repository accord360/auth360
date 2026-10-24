# customer-directory-administration Specification

## Purpose

Define isolated Identity Directories and independent, explicitly authorized product administration.

## Requirements

### Requirement: Directory isolation and vocabulary

The customer API SHALL use Identity Directory terminology and support multiple independently scoped directories. Every application identity and owned resource SHALL belong to exactly one directory, with persistence constraints and non-disclosing cross-directory access checks.

#### Scenario: Independent duplicate identifiers
- **WHEN** the same normalized email is registered in two directories
- **THEN** two unrelated identities, credentials and lifecycles exist

#### Scenario: Foreign reference
- **WHEN** an operation or direct database write references an object in another directory
- **THEN** the API denies without disclosure and the database rejects inconsistent ownership

#### Scenario: New naming
- **WHEN** customer API contracts and migrations are published
- **THEN** they use identity-directory terminology without renaming the legacy API

### Requirement: One-time administrator bootstrap

Bootstrap SHALL atomically create one deployment owner from validated out-of-band secret inputs, require initial credential rotation and never reset completed bootstrap on restart. Administrator identities, sessions and permissions SHALL be separate from application identities.

#### Scenario: Concurrent bootstrap
- **WHEN** two fresh instances bootstrap concurrently
- **THEN** one owner and one completion record commit with audit

#### Scenario: Restart and conflicting inputs
- **WHEN** bootstrap has completed or conflicting direct/file inputs are provided
- **THEN** restart preserves credentials and conflicting inputs fail without partial changes

#### Scenario: Cross-plane login
- **WHEN** an application session is submitted to an administration operation
- **THEN** access is denied without administrator authority

#### Scenario: Initial rotation
- **WHEN** a bootstrap owner authenticates before replacing the initial credential
- **THEN** only rotation and bounded recovery are permitted

### Requirement: Scoped product administration

Administration SHALL enforce current deployment or directory grants, revision checks, permission-subset delegation and last-owner protection. Offline recovery SHALL be explicitly operator-authorized and audited without relying on platform authentication.

#### Scenario: Directory lifecycle
- **WHEN** an authorized administrator creates or updates a directory at its current revision
- **THEN** validated settings commit atomically with audit and its issuer remains immutable

#### Scenario: Escalation or final-owner removal
- **WHEN** a caller grants authority they lack, changes a foreign directory or removes the final effective deployment owner
- **THEN** the operation is denied and no partial mutation commits

#### Scenario: Retirement
- **WHEN** an authorized owner retires a directory
- **THEN** new issuance and online authority stop while required audit and replay evidence remain
