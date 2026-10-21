# Resource Scope Management Specification

## Purpose

Defines the protected-resource audiences and coarse permission vocabulary that bound what registered clients may request in later token flows.

## Requirements

### Requirement: Register a resource server
The control plane SHALL register a protected resource with an audience unique
within its Realm, an immutable Realm-unique slug, lifecycle state, token profile, and proof-of-possession policy. Slugs SHALL contain 1-63 lowercase ASCII letters, digits or hyphens, start with a letter, and end with a letter or digit. Invalid slugs SHALL be rejected; duplicate slugs SHALL return conflict.

#### Scenario: Register a resource audience
- **WHEN** an authenticated administrator submits a valid unused audience and valid unused slug in a Realm
- **THEN** the system creates and returns the active resource server

#### Scenario: Reject a duplicate audience
- **WHEN** an administrator submits an audience already registered in the same realm
- **THEN** the system returns a conflict response and creates no resource server

#### Scenario: Read an unknown resource server
- **WHEN** an administrator requests a resource server not present in the resolved realm
- **THEN** the system returns a not-found response

### Requirement: Register resource scopes
The control plane SHALL register immutable local scope names unique within their Resource Server namespace and SHALL require a non-empty description. Scope projections SHALL expose `qualified_name` as `<resource-slug>:<local-name>`. All OAuth API scope references SHALL use this exact case-sensitive qualified name; unqualified aliases SHALL NOT be accepted. Local names retain the existing validation and can contain colons; the first colon separates the Resource Server slug.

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

### Requirement: Preserve stable scope namespace identity
Auth360 SHALL reject edits to a Resource Server slug or local Scope name while allowing supported descriptive metadata edits. Changing a capability wire identity SHALL require explicit creation of a replacement scope and new grants.

#### Scenario: Same local name exists on different APIs
- **WHEN** two same-Realm Resource Servers with distinct slugs each define a local scope named `read`
- **THEN** Auth360 distinguishes their IDs and qualified names and does not transfer authority or audiences between them

#### Scenario: Immutable identity is edited
- **WHEN** an administrator attempts to change a Resource Server slug or existing Scope local name
- **THEN** Auth360 rejects the edit without changing the namespace or existing grants

#### Scenario: Description is edited
- **WHEN** an authorized administrator updates only a Scope description
- **THEN** Auth360 preserves the scope ID, local name and qualified name

### Requirement: Protect referenced scopes from deletion
Scope deletion SHALL return conflict while the scope is referenced by a Role or Client membership. Removed/recreated scopes SHALL have distinct identity and SHALL NOT inherit existing authorization grants.

#### Scenario: Role still grants a scope
- **WHEN** an administrator attempts to delete a scope still included in a Role
- **THEN** Auth360 returns conflict and retains the scope and memberships

#### Scenario: Client still allows a scope
- **WHEN** an administrator attempts to delete a scope still allowed for a Client
- **THEN** Auth360 returns conflict until the Client mapping is removed

#### Scenario: Scope is recreated under the same name
- **WHEN** an unreferenced scope is deleted and another scope is created with the same qualified name
- **THEN** a stored grant referencing the deleted scope ID cannot authorize the new scope
