# Resource Scope Management Specification

## Purpose

Defines the protected-resource audiences and coarse permission vocabulary that bound what registered clients may request in later token flows.

## Requirements

### Requirement: Register a resource server
The control plane SHALL register a protected resource with an audience unique
within its realm, lifecycle state, token profile, and proof-of-possession policy.

#### Scenario: Register a resource audience
- **WHEN** an authenticated administrator submits a valid unused audience in a realm
- **THEN** the system creates and returns the active resource server

#### Scenario: Reject a duplicate audience
- **WHEN** an administrator submits an audience already registered in the same realm
- **THEN** the system returns a conflict response and creates no resource server

#### Scenario: Read an unknown resource server
- **WHEN** an administrator requests a resource server not present in the resolved realm
- **THEN** the system returns a not-found response

### Requirement: Register resource scopes
The control plane SHALL register uniquely named scopes within their applicable
resource namespace and SHALL require a non-empty description.

#### Scenario: Register a resource scope
- **WHEN** an authenticated administrator adds a valid scope name and description to an existing resource server
- **THEN** the system creates and returns the scope associated with that resource

#### Scenario: Reject a duplicate scope
- **WHEN** an administrator submits a scope name already present in the same namespace
- **THEN** the system returns a conflict response and creates no duplicate scope

#### Scenario: Reject a foreign resource reference
- **WHEN** a scope registration references a resource server owned by another realm
- **THEN** the system rejects the request without revealing the foreign resource

### Requirement: Constrain client scopes
The control plane SHALL maintain an explicit set of scopes each client is
allowed to request and SHALL accept only client and scope references from the
same realm.

#### Scenario: Allow a scope for a client
- **WHEN** an authenticated administrator assigns a same-realm scope to a client
- **THEN** the client-to-scope association is persisted and returned

#### Scenario: Assign a cross-realm scope
- **WHEN** an administrator attempts to assign a scope from another realm to a client
- **THEN** the system rejects the association and leaves both realms unchanged

#### Scenario: Remove an allowed scope
- **WHEN** an administrator removes an existing allowed-scope association
- **THEN** the client is no longer allowed to request that scope in future protocol operations
