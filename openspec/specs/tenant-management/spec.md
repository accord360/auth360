# tenant-management Specification

## Purpose
Defines the managed control-plane boundary that groups customer-owned Realms and maps global management Users and Groups to Tenant-scoped authority.

## Requirements

### Requirement: Own managed Realms through Tenants
In managed mode, every customer Realm SHALL belong to exactly one Tenant, and Tenant ownership SHALL determine billing, visibility, and the boundary for management authorization.

#### Scenario: Tenant creates a Realm
- **WHEN** a User with Tenant-scoped `realm:write` creates a valid Realm
- **THEN** Auth360 records the Realm as owned by that Tenant and exposes it only through authorized Tenant context

#### Scenario: User addresses a foreign Realm
- **WHEN** a User attempts to address a Realm owned by another Tenant
- **THEN** Auth360 applies non-disclosure behavior and changes no state

### Requirement: Map Users to multiple Tenants
Auth360 SHALL associate global management Users with Tenants through explicit, independently revocable Tenant User mappings.

#### Scenario: Existing User joins another Tenant
- **WHEN** an invitation is accepted by an already verified management User
- **THEN** Auth360 creates a Tenant User mapping without copying that User's identifiers or credentials

#### Scenario: Tenant mapping is revoked
- **WHEN** an authorized administrator revokes a Tenant User mapping
- **THEN** the User immediately loses Tenant-derived authority while retaining access to other mapped Tenants

### Requirement: Scope management Groups to one Tenant
Every management Group SHALL belong to exactly one Tenant, and Group membership SHALL include only Users with an active mapping to that Tenant.

#### Scenario: Add a mapped User to a Group
- **WHEN** an authorized administrator adds an active Tenant User to a Group owned by that Tenant
- **THEN** Auth360 creates the Group User mapping and resolves its management authority

#### Scenario: Add a foreign User to a Group
- **WHEN** a request attempts to add a User without an active mapping to the Group's Tenant
- **THEN** Auth360 rejects the request without exposing foreign Tenant state

### Requirement: Name associative persistence as mappings
Every physical table whose purpose is to represent a many-to-many relationship SHALL use a name ending in `_mappings`.

#### Scenario: Add a many-to-many relationship
- **WHEN** Auth360 persists a new association between two independently owned entity sets
- **THEN** its associative table is named with the `_mappings` suffix and enforces uniqueness of the mapped pair

### Requirement: Remove an unused Tenant Group safely
Auth360 SHALL allow an authorized administrator to remove a Tenant Group only when the Group has no active member or Role mappings, and SHALL preserve global management Users and their independent Tenant mappings.

#### Scenario: Administrator removes an unused Tenant Group
- **WHEN** an authorized administrator confirms removal of a Tenant Group with no member or Role mappings
- **THEN** Auth360 deletes the Group, records the management audit event, and the console removes it from the current Tenant directory

#### Scenario: Administrator removes a referenced Tenant Group
- **WHEN** an administrator attempts to remove a Tenant Group that still has members or Role mappings
- **THEN** Auth360 returns a conflict that leaves the Group and its mappings unchanged

### Requirement: Invite a management User to the active Tenant
The management console SHALL let an authorized administrator invite a management User by email to the active Tenant, using the existing invitation lifecycle rather than creating or deleting a global management identity.

#### Scenario: Administrator invites a management User
- **WHEN** an administrator with management-User write authority submits a valid email, optional display name, and intended membership role
- **THEN** the console forwards the invitation, reports whether it is pending or activated, and refreshes the active Tenant's Management User directory

### Requirement: Administrator removes a management User from the Tenant
The management console SHALL let an authorized administrator revoke a Management User's active-Tenant membership without implying deletion of the User's global identity or other Tenant memberships.

#### Scenario: Administrator removes a management User from the Tenant
- **WHEN** an administrator revokes a Management User from the active Tenant
- **THEN** the console labels the action as Tenant membership removal and does not imply deletion of the User's global identity or other Tenant memberships
