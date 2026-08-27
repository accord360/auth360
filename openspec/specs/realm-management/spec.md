# Realm Management Specification

## Purpose

Defines isolated logical authorization-server realms and the control-plane behavior required to create and safely administer their trust configuration.

## Requirements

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
The Realm administration API SHALL return the resolved Realm and apply authorized valid updates using optimistic revision checks in both standalone and managed modes, and SHALL successfully read a Realm whose stored security configuration is minimal, legacy-shaped, or missing fields introduced by a later change, applying the same documented defaults every other consumer of that configuration uses.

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

#### Scenario: Read a realm with minimal stored security configuration
- **WHEN** an authorized administrator requests a Realm whose stored security configuration omits fields added by a later change (for example a freshly bootstrapped Realm seeded with an empty configuration object)
- **THEN** Auth360 returns the Realm using documented default values for the missing fields rather than failing the request

### Requirement: Enforce the realm boundary
Every realm-owned control-plane lookup and mutation SHALL constrain the target
object by the resolved realm and SHALL reject cross-realm references.

#### Scenario: Reference an object from another realm
- **WHEN** a request in one realm supplies an identifier owned by another realm
- **THEN** the system returns a not-found or validation response without revealing the foreign object

### Requirement: Own every Realm through one Workspace
Every managed Realm SHALL belong to exactly one immutable Tenant and SHALL be accessed only through authorized Tenant context. A standalone Realm SHALL have no Tenant owner.

#### Scenario: Workspace User creates a Realm
- **WHEN** a User with `realm:write` creates valid Realm configuration in a selected Tenant
- **THEN** Auth360 creates the Realm for that Tenant and attributes the management User as creator

#### Scenario: User addresses a Realm in another Workspace
- **WHEN** a User supplies a Realm owned by another Tenant
- **THEN** Auth360 applies non-disclosure behavior and changes no state

### Requirement: Administer managed Realm lifecycle from the console
The managed console SHALL let an authorized administrator read, rename, disable, and re-enable a Tenant-owned Realm using its current configuration revision, while keeping Realm ownership immutable.

#### Scenario: Administrator updates a managed Realm
- **WHEN** an authorized administrator submits a new name or lifecycle state at the Realm's current configuration revision
- **THEN** the console applies the update, shows the returned revision and lifecycle, and refreshes affected navigation

#### Scenario: Administrator submits a stale Realm update
- **WHEN** the Realm changed after it was displayed and the administrator saves an older revision
- **THEN** the console reports the conflict and does not overwrite the newer configuration
