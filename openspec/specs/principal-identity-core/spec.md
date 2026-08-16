# principal-identity-core Specification

## Purpose

Defines the canonical Realm-owned identity subject and lifecycle invariants that future User, Service, Agent, Workload, authentication, and authorization capabilities can reference safely.
## Requirements
### Requirement: Expose only implemented Principal kinds
This capability SHALL expose `user` as the only supported Principal kind and SHALL NOT advertise Service, Agent, or Workload lifecycle support until each corresponding backend capability exists.

#### Scenario: Inspect a User Principal
- **WHEN** a caller reads a Principal created by this capability
- **THEN** its kind is `user` and it has a matching User subtype

#### Scenario: Request an unsupported Principal kind
- **WHEN** a caller attempts to create a Service, Agent, or Workload Principal before its capability exists
- **THEN** Auth360 rejects the operation as unavailable and creates no generic placeholder Principal

### Requirement: Preserve lifecycle evidence without hard deletion
Principal lifecycle SHALL initially support only `active` and `disabled`, SHALL use revision-safe mutations, and SHALL preserve identity and audit references rather than providing hard deletion.

#### Scenario: Disable a Principal
- **WHEN** an authorized User lifecycle operation disables an active Principal at its current revision
- **THEN** the Principal becomes disabled, its revision advances, and the stable identity remains readable to authorized evidence workflows

#### Scenario: Request hard deletion
- **WHEN** a caller requests deletion of a User Principal
- **THEN** Auth360 rejects the unsupported operation and preserves the Principal and its audit history

#### Scenario: Future authentication evaluates lifecycle
- **WHEN** a later authentication capability evaluates a Realm Principal
- **THEN** it must treat only an `active` Principal as eligible without requiring a User identity migration

### Requirement: Prevent cross-Realm identity disclosure
Every Principal lookup, collection, mutation, and related-object link SHALL be constrained by the route Realm and the operator's current permission scope, following the established foreign-object non-disclosure policy.

#### Scenario: Read a foreign-Realm Principal by opaque ID
- **WHEN** an operator requests a valid Principal identifier through a different Realm route
- **THEN** Auth360 does not reveal whether that Principal exists in another Realm

#### Scenario: List Principals with a Realm assignment
- **WHEN** an operator has User read permission in one assigned Realm
- **THEN** every returned Principal belongs to that Realm and no result or count reveals another Realm's identities

### Requirement: Link Realm subjects to Workspace Users
Auth360 SHALL represent a human protocol subject in a Realm as a Realm-bound reference to exactly one active User in the Realm's owning Workspace, without duplicating that User's Account credentials.

#### Scenario: Workspace User enters a Realm
- **WHEN** an active Workspace User receives Realm membership or a Client assignment requiring a subject
- **THEN** Auth360 creates or resolves one stable Realm subject linked to that Workspace User

#### Scenario: Realm and User belong to different Workspaces
- **WHEN** an operation attempts to link a Realm subject to a User from another Workspace
- **THEN** Auth360 rejects it without revealing the foreign User

