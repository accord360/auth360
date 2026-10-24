# customer-application-access Specification

## Purpose

Define directory-local groups, resource scopes and application access with one consistent effective-authority contract.

## Requirements

### Requirement: Scoped groups and roles

Directory administrators SHALL manage groups, memberships and roles containing same-directory resource-scope IDs. Effective scopes SHALL be the deduplicated union of active direct and group-derived roles, excluding disabled resources.

#### Scenario: Group-derived role
- **WHEN** an active customer belongs to a group mapped to a role
- **THEN** effective authority includes that role once

#### Scenario: Invalid role payload
- **WHEN** a role references foreign scopes, intrinsic OIDC scopes, legacy permissions or duplicate IDs
- **THEN** the mutation is rejected without changes

#### Scenario: Membership removal
- **WHEN** group membership is removed before an authorization decision
- **THEN** the removed membership contributes no authority

### Requirement: Client access and scope ceilings

Client assignment and effective scope entitlement SHALL remain separate gates. Requested API scopes SHALL be permitted by both client and user; consent SHALL NOT grant missing authority. Preview and issuance SHALL use the same resolution semantics.

#### Scenario: Allowed application access
- **WHEN** an assigned active customer requests client-allowed scopes they hold
- **THEN** the request can proceed to consent with only that authority

#### Scenario: Excessive scope
- **WHEN** a client requests a scope outside client allowance or current user entitlement
- **THEN** authorization fails rather than silently granting or narrowing it

#### Scenario: Preview parity
- **WHEN** an administrator previews authority and issuance resolves the same state
- **THEN** both agree on effective resource-qualified scope identities

### Requirement: Safe resource lifecycle

Resource servers, scope catalogs, role mappings and assignments SHALL be paginated, revision-checked and directory-scoped. Deletion SHALL respect live dependencies and prevent grants from gaining authority through name reuse.

#### Scenario: Stale resource update
- **WHEN** a resource is updated using an old revision
- **THEN** the update conflicts without overwriting current state

#### Scenario: Referenced scope deletion
- **WHEN** a scope still granted to a client is deleted
- **THEN** deletion is refused until the explicit grant is removed

#### Scenario: Recreated scope name
- **WHEN** a removed scope name is reused with a new identity
- **THEN** old consent and refresh grants cannot acquire the new scope
