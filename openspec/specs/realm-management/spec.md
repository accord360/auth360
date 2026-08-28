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

### Requirement: Configure complete Realm token policy
The Realm security configuration SHALL define validated lifetimes for access tokens, refresh tokens, agent tokens, and authorization codes, require refresh-token rotation, and retain the Realm DPoP and supported OIDC policy. Existing Realms SHALL retain the current secure default of a fourteen-day refresh-token lifetime unless an administrator changes it.

#### Scenario: Read mandatory security defaults
- **WHEN** an administrator opens a Realm overview
- **THEN** the console shows the effective access-token and refresh-token lifetimes as mandatory settings and summarizes the remaining advanced policy

#### Scenario: Open advanced security settings
- **WHEN** an authorized administrator chooses to customize Realm security
- **THEN** the console shows every supported policy with its effective value, sensible default, allowed range, and security consequence

#### Scenario: Save valid policy
- **WHEN** an administrator submits supported policy values against the current Realm revision
- **THEN** Auth360 applies all values atomically, increments the revision, and uses them for subsequent protocol operations

#### Scenario: Submit unsafe policy
- **WHEN** an administrator submits a lifetime outside its server-enforced range, disables mandatory refresh rotation, or enables an unsupported capability
- **THEN** Auth360 returns a validation error and leaves the Realm policy unchanged

#### Scenario: Submit a stale Realm revision
- **WHEN** an administrator saves policy using an older Realm revision
- **THEN** Auth360 returns a conflict and preserves the newer policy

### Requirement: Manage a Resource Server and its scopes from a dedicated detail page
Every Resource Server SHALL have a dedicated detail page where an authorized administrator can rename it, change its audience or DPoP requirement, disable or re-enable it, and rename, describe, or delete one of its scopes, each protected by a revision check. Auth360 SHALL refuse to delete a Resource Server that still has any scope and refuse to delete a scope still allowed to any Client, so a live Client's token audience or requestable scopes can never be narrowed as a side effect of an unrelated deletion.

#### Scenario: Update a Resource Server
- **WHEN** an administrator submits a new name, audience, or DPoP requirement against the current Resource Server revision
- **THEN** Auth360 applies the change atomically and increments the revision

#### Scenario: Disable a Resource Server
- **WHEN** an administrator disables an active Resource Server
- **THEN** Auth360 marks it disabled and subsequent issuance against its audience is refused the same way an unknown audience always is

#### Scenario: Submit a stale Resource Server revision
- **WHEN** an administrator updates a Resource Server using an older revision
- **THEN** Auth360 returns a conflict without overwriting the newer configuration

#### Scenario: Delete a Resource Server that still has scopes
- **WHEN** an administrator attempts to delete a Resource Server that still has one or more scopes
- **THEN** Auth360 rejects the deletion and changes nothing until every scope is removed first

#### Scenario: Delete a Resource Server with no remaining scopes
- **WHEN** an administrator deletes a Resource Server that has no scopes left
- **THEN** Auth360 removes it

#### Scenario: Rename or redescribe a scope
- **WHEN** an administrator updates a scope's name or description
- **THEN** Auth360 applies the change and every Client already granted that scope keeps its grant under the updated name

#### Scenario: Delete a scope still allowed to a Client
- **WHEN** an administrator attempts to delete a scope that is currently allowed to any Client
- **THEN** Auth360 rejects the deletion and directs the administrator to revoke the Client-side grant first

#### Scenario: Delete a scope with no remaining Client grants
- **WHEN** an administrator deletes a scope that no Client currently has allowed
- **THEN** Auth360 removes it

#### Scenario: Mutate another Realm's Resource Server or scope
- **WHEN** an update, delete, or scope mutation references a Resource Server outside the resolved Realm
- **THEN** Auth360 returns a non-disclosing not-found response and changes nothing
