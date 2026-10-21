# realm-application-authorization Specification

## Purpose
Defines Realm-owned application roles, permissions, User and Group role mappings, and the bounded claims resolved for application tokens.

## Requirements

### Requirement: Define Realm application roles
Each Realm SHALL define application Roles composed of 1-100 distinct Resource Server scope IDs from the same Realm, including scopes from multiple Resource Servers. Roles and their memberships SHALL remain independent of Auth360 management authority. Create/update contracts SHALL use `scope_ids`, and Role responses SHALL expose scope summaries with Resource Server identity and qualified names instead of a separate application permission set.

#### Scenario: Realm administrator creates an application role
- **WHEN** an authorized administrator creates a Role from Resource Server scopes defined in the Realm
- **THEN** Auth360 stores the role for that Realm and makes it available for Realm User and Realm Group mappings

#### Scenario: Management permission is added to an application role
- **WHEN** a request attempts to add an Auth360 management permission, an intrinsic OIDC scope, or a foreign or nonexistent scope to a Realm Role
- **THEN** Auth360 rejects the request and changes no role

### Requirement: Map roles to Realm Users and Groups
Auth360 SHALL map Realm application roles directly to Realm Users or Realm Groups in the same Realm and SHALL resolve effective API scopes as the deduplicated union of direct and active Group-derived Role memberships for an active Realm User, excluding disabled Resource Servers.

#### Scenario: Realm Group receives a role
- **WHEN** a role is mapped to a Realm Group
- **THEN** every active Realm User in that Group resolves the role without an individual role mapping

#### Scenario: Foreign Realm role is mapped
- **WHEN** a request attempts to map a role, User, or Group across Realm boundaries
- **THEN** Auth360 returns a non-disclosing failure and creates no mapping

### Requirement: Issue bounded application claims
Access tokens SHALL carry API authority only through approved qualified `scope` values and SHALL include `authz_model: "resource_scopes_v1"`. They SHALL omit `roles` and `permissions` claims and SHALL never contain Tenant mappings or management authority. Existing protocol identity, expiry, revocation and proof-of-possession claims SHALL remain applicable.

#### Scenario: Realm User receives an access token
- **WHEN** an active Realm User completes authorization with approved scopes
- **THEN** Auth360 includes only application claims authorized within that Realm and scope set

#### Scenario: Management User administers the Realm
- **WHEN** a management User holds management authority over the Realm
- **THEN** that authority produces no application token claim and no Realm User subject

### Requirement: Update a custom Realm application Role
Auth360 SHALL allow an authorized Realm administrator to update a custom application Role's name and scope-ID set using optimistic version checks, without accepting non-scope or cross-Realm references or changing direct or Group-derived mappings.

#### Scenario: Administrator updates a custom Realm Role
- **WHEN** an authorized administrator submits a valid Realm-local scope-ID set at the Role's current version
- **THEN** Auth360 atomically updates the Role, advances its version, and the console shows the updated scope summary

#### Scenario: Administrator submits an invalid Realm Role update
- **WHEN** a request contains an invalid scope reference, duplicate scope ID, stale Role version, or a Role from another Realm
- **THEN** Auth360 rejects the request and leaves the existing Role and mappings unchanged

### Requirement: Retire the Application Permissions catalog
Auth360 SHALL remove standalone Application Permission collection, directory and detail operations from both deployment modes and SHALL reject legacy Role `permissions` payloads rather than interpret their strings as scopes. Effective-authority responses SHALL expose resolved scope identities and qualified names.

#### Scenario: Legacy permission operation is called
- **WHEN** an administrator requests a retired Application Permission URL after cutover
- **THEN** Auth360 returns its normal non-disclosing not-found response and performs no mutation

#### Scenario: Legacy Role body is submitted
- **WHEN** an administrator submits a Role body containing `permissions` instead of `scope_ids`
- **THEN** Auth360 rejects the body and changes no Role

#### Scenario: Effective scopes are previewed
- **WHEN** an authorized administrator previews an active User with overlapping direct and Group Role scopes
- **THEN** the response lists each effective scope once with its owning Resource Server and matches the resolver used for issuance

### Requirement: Browse scopes for Role composition
Auth360 SHALL expose a bounded, cursor-paginated `/roles/scope-catalog` operation in both deployment modes guarded by Realm Role-read authority. It SHALL return same-Realm scope summaries with their Resource Server identity, qualified name and resource status without requiring separate Resource Server-management authority. The response SHALL identify pending scope cutover so editors can distinguish migration from an empty catalog.

#### Scenario: Role administrator browses scope choices
- **WHEN** an authorized Role reader requests scope choices with a valid cursor
- **THEN** Auth360 returns only that Realm's scope summaries in stable qualified-name order with a next cursor when applicable

#### Scenario: Caller requests foreign Realm choices
- **WHEN** a caller lacks Role-read authority in the resolved Realm
- **THEN** Auth360 returns its existing non-disclosing authorization failure and no scope metadata
