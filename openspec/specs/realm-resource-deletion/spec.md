# realm-resource-deletion Specification

## Purpose
Provide predictable deletion controls for Realm assets while preserving authorization, historical audit and isolation between Realms.

## Requirements

### Requirement: Consistent detail actions
Every Realm user, group, role, OAuth client and resource server detail page SHALL expose a consistently placed Delete action to authorized administrators in both deployment modes. Confirmation SHALL name the asset and explain consequences. Cancellation SHALL perform no mutation.

#### Scenario: Confirm deletion
- **WHEN** an authorized administrator confirms deletion of an eligible asset
- **THEN** the console deletes it, returns to the scoped collection and announces success

#### Scenario: Cancel or fail
- **WHEN** confirmation is cancelled or the API rejects deletion
- **THEN** the detail remains, cancellation sends no mutation, and an API failure displays an actionable error without claiming success

### Requirement: Realm user and client retirement
Deleting a Realm user or OAuth client SHALL remove it from active directories and make it unavailable for authentication and new token issuance. It SHALL revoke associated server-side sessions, refresh families and pending authorization interactions atomically with the deletion audit event. Existing self-contained access tokens SHALL retain their documented expiry behavior. Historical audit SHALL remain available.

#### Scenario: Deleted subject attempts access
- **WHEN** a deleted user or client attempts login, code exchange or refresh
- **THEN** the operation is rejected and no new tokens are issued

#### Scenario: Recreate identity
- **WHEN** an administrator recreates a deleted user's email or client name
- **THEN** the new asset has a distinct identity and inherits no previous grants or credentials

### Requirement: Dependency protection
Deletion SHALL preserve existing group, role and resource dependency restrictions. User group memberships and role grants, and client access assignments and allowed scopes, SHALL be removed explicitly before deletion; blocking dependencies SHALL return conflict with useful categories and console navigation to resolve them. Intrinsic credentials and callbacks SHALL NOT require manual removal.

#### Scenario: Referenced asset
- **WHEN** an administrator deletes an asset with blocking assignments
- **THEN** the API returns conflict, makes no partial changes and the console explains the dependencies

### Requirement: Authorization and isolation
Deletion SHALL enforce current resource-scoped management authority in the API and target only the resolved Realm. Unknown or already deleted assets SHALL return not found; unauthorized requests SHALL follow existing non-disclosure rules. Concurrent assignment or token issuance SHALL NOT bypass deletion checks.

#### Scenario: Foreign Realm identifier
- **WHEN** a request targets an asset from a different Realm
- **THEN** no asset is changed and no foreign details are disclosed

#### Scenario: Audit write fails
- **WHEN** recording the deletion audit fails
- **THEN** deletion and revocation are rolled back together
