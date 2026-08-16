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

### Requirement: Own every Realm through one Workspace
Every Realm SHALL belong to exactly one immutable Workspace and SHALL be created, discovered, read, and changed only through an authorized User context for that Workspace.

#### Scenario: Workspace User creates a Realm
- **WHEN** an active User with `realm:write` submits valid Realm configuration in the selected Workspace
- **THEN** Auth360 creates the Realm in that Workspace and attributes the User as creator

#### Scenario: User addresses a Realm in another Workspace
- **WHEN** a User supplies a foreign Realm identifier
- **THEN** Auth360 applies its non-disclosure policy and changes no state

