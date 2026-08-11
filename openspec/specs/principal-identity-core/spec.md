# principal-identity-core Specification

## Purpose

Defines the canonical Realm-owned identity subject and lifecycle invariants that future User, Service, Agent, Workload, authentication, and authorization capabilities can reference safely.

## Requirements

### Requirement: Maintain a canonical Realm Principal
Auth360 SHALL represent every application identity subject as a Principal that belongs to exactly one Realm and has an opaque identifier, immutable kind, lifecycle status, revision, and creation and update timestamps.

#### Scenario: Create the first supported Principal kind
- **WHEN** an authorized operation creates a User in a Realm
- **THEN** Auth360 creates one User Principal whose Realm ownership, kind, and identifier cannot later be changed

#### Scenario: Attempt to move a Principal
- **WHEN** a request attempts to change a Principal's owning Realm or kind
- **THEN** Auth360 rejects the request and changes no identity state

### Requirement: Use one identity for a User and its Principal
A User's externally visible User identifier SHALL be the same opaque `usr_` identifier as its Principal identifier, and Auth360 SHALL NOT expose a second meaningless User identity key.

#### Scenario: Read a User
- **WHEN** an authorized operator reads a User
- **THEN** every returned User, Principal, identifier, credential-metadata, audit, and link reference uses the same stable `usr_` identity

#### Scenario: Generate a Principal identifier
- **WHEN** Auth360 creates a User Principal
- **THEN** it generates a globally opaque prefixed identifier that contains no Realm, email, name, or other user-selected data

### Requirement: Keep operators outside the Realm Principal namespace
Control-plane Operator Principals SHALL remain distinct from Realm Principals and Users, and no User lifecycle operation SHALL mutate, disable, delete, authenticate, or assign an Operator Principal.

#### Scenario: User and operator share an email-shaped login value
- **WHEN** one Realm User has an identifier equal to an Operator's login value
- **THEN** both identities remain independently addressable and lifecycle changes to either one do not affect the other

#### Scenario: Delete or disable a Realm
- **WHEN** a Realm is disabled or is subject to a future deletion process
- **THEN** its Realm Principals follow Realm-domain behavior without deleting or disabling global Operator Principals

### Requirement: Expose only implemented Principal kinds
This capability SHALL expose `user` as the only supported Principal kind and SHALL NOT advertise Service, Agent, or Workload lifecycle support until each corresponding backend capability exists.

#### Scenario: Inspect a User Principal
- **WHEN** a caller reads a Principal created by this capability
- **THEN** its kind is `user` and it has a matching User subtype

#### Scenario: Request an unsupported Principal kind
- **WHEN** a caller attempts to create a Service, Agent, or Workload Principal before its capability exists
- **THEN** Auth360 rejects the operation as unavailable and creates no generic placeholder Principal

### Requirement: Enforce subtype and Realm consistency
Every User subtype and every Principal-owned identifier or credential SHALL reference the same Principal and Realm, and Auth360 SHALL reject mismatched, missing, or cross-Realm subtype relationships.

#### Scenario: Persist a matching User subtype
- **WHEN** a User Principal is created successfully
- **THEN** exactly one User subtype exists for that Principal in the same Realm

#### Scenario: Reference a Principal from another Realm
- **WHEN** a User, identifier, or credential operation supplies a Principal belonging to another Realm
- **THEN** Auth360 returns the established non-disclosing response and creates or changes no relationship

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
