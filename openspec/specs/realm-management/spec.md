# Realm Management Specification

## Purpose

Defines isolated logical authorization-server realms and the control-plane behavior required to create and safely administer their trust configuration.

## Requirements

### Requirement: Create an isolated realm
The control plane SHALL create a realm with an opaque identifier, unique slug,
globally unique issuer URI, active lifecycle state, security configuration, and
initial configuration revision.

#### Scenario: Create a realm with valid configuration
- **WHEN** an authenticated administrator submits a valid unused slug, issuer, and supported security configuration
- **THEN** the system persists and returns an active realm with revision `1`

#### Scenario: Reject a duplicate issuer
- **WHEN** an administrator submits an issuer already assigned to any realm
- **THEN** the system returns a conflict response and creates no realm

#### Scenario: Reject an invalid issuer
- **WHEN** an administrator submits an issuer that is not an absolute HTTPS URI outside an explicitly enabled local-development profile
- **THEN** the system returns a validation error and creates no realm

### Requirement: Read and update realm configuration
The control plane SHALL return realms by identifier and SHALL apply valid
updates using optimistic revision checks.

#### Scenario: Read an existing realm
- **WHEN** an authenticated administrator requests an existing realm
- **THEN** the system returns its current lifecycle state, issuer, security configuration, and revision

#### Scenario: Read an unknown realm
- **WHEN** an authenticated administrator requests a realm identifier that does not exist
- **THEN** the system returns a not-found response

#### Scenario: Update the current revision
- **WHEN** an authenticated administrator submits a valid update against the current realm revision
- **THEN** the system applies the update atomically and increments the revision

#### Scenario: Reject a stale update
- **WHEN** an administrator submits an update against an older realm revision
- **THEN** the system returns a conflict response without overwriting the current configuration

### Requirement: Enforce the realm boundary
Every realm-owned control-plane lookup and mutation SHALL constrain the target
object by the resolved realm and SHALL reject cross-realm references.

#### Scenario: Reference an object from another realm
- **WHEN** a request in one realm supplies an identifier owned by another realm
- **THEN** the system returns a not-found or validation response without revealing the foreign object

### Requirement: Protect the bootstrap control plane
All `/v1` control-plane operations SHALL require either a current authenticated
operator with the exact action and scope permission or the narrowly defined
first-operator bootstrap capability. Missing, invalid, stale, or insufficient
credentials SHALL be rejected and no credential SHALL appear in logs or
responses.

#### Scenario: Call the control plane without a credential
- **WHEN** a caller requests a control-plane operation without a valid operator session or allowed initialization credential
- **THEN** the system rejects the request without performing or disclosing the protected operation

#### Scenario: Operator lacks realm permission
- **WHEN** an authenticated operator requests a realm operation outside their assigned permissions
- **THEN** the API denies or normalizes the request according to the non-disclosure policy and changes no state

#### Scenario: Start without safe administration configuration
- **WHEN** the control plane is enabled outside local development without operator authentication, management authorization, and safe bootstrap state
- **THEN** the API refuses to enable the control-plane routes

#### Scenario: Bootstrap has been disabled
- **WHEN** a caller presents the former bootstrap credential after the first-operator handoff is disabled
- **THEN** the API rejects it without revealing bootstrap or operator state
