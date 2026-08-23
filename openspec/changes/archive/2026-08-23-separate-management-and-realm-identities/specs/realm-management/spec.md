## MODIFIED Requirements

### Requirement: Create an isolated realm
In managed mode, the control plane SHALL create Tenant-owned Realms with opaque identifiers, unique slugs and issuers, lifecycle state, security configuration, and initial revision. In standalone mode, initialization SHALL configure exactly one Realm and SHALL not expose runtime Realm creation.

#### Scenario: Create a realm with valid configuration
- **WHEN** an authorized Tenant User submits valid unused Realm configuration
- **THEN** Auth360 creates an active Realm owned by the selected Tenant with revision `1`

#### Scenario: Initialize a standalone Realm
- **WHEN** a fresh standalone deployment receives valid single-Realm configuration
- **THEN** Auth360 configures exactly one active Realm and makes no Tenant record

#### Scenario: Reject a duplicate issuer
- **WHEN** configuration uses an issuer already assigned to another Realm in the deployment
- **THEN** Auth360 returns a conflict and creates no Realm

#### Scenario: Reject an invalid issuer
- **WHEN** an issuer is not absolute HTTPS outside explicit local development
- **THEN** Auth360 returns a validation error and changes no Realm

### Requirement: Read and update realm configuration
The Realm administration API SHALL return the resolved Realm and apply authorized valid updates using optimistic revision checks in both standalone and managed modes.

#### Scenario: Read an existing realm
- **WHEN** an authorized administrator requests the resolved Realm
- **THEN** Auth360 returns its lifecycle, issuer, security configuration, and revision

#### Scenario: Read an unknown realm
- **WHEN** an administrator requests an unavailable Realm identifier
- **THEN** Auth360 returns a non-disclosing not-found response

#### Scenario: Update the current revision
- **WHEN** an authorized administrator submits a valid update at the current revision
- **THEN** Auth360 applies it atomically and increments the revision

#### Scenario: Reject a stale update
- **WHEN** an administrator submits an older revision
- **THEN** Auth360 returns a conflict without overwriting current configuration

### Requirement: Own every Realm through one Workspace
Every managed Realm SHALL belong to exactly one immutable Tenant and SHALL be accessed only through authorized Tenant context. A standalone Realm SHALL have no Tenant owner.

#### Scenario: Workspace User creates a Realm
- **WHEN** a User with `realm:write` creates valid Realm configuration in a selected Tenant
- **THEN** Auth360 creates the Realm for that Tenant and attributes the management User as creator

#### Scenario: User addresses a Realm in another Workspace
- **WHEN** a User supplies a Realm owned by another Tenant
- **THEN** Auth360 applies non-disclosure behavior and changes no state
