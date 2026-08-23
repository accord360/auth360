# realm-group-directory Specification

## Purpose
Defines Realm-local application Groups and memberships used to grant Client access and application authorization without conferring Auth360 management authority.

## Requirements

### Requirement: Own every Realm Group through one Realm
Every Realm Group SHALL belong to exactly one Realm and SHALL contain only Realm Users owned by that Realm.

#### Scenario: Add a User from the same Realm
- **WHEN** an authorized administrator adds an active Realm User to a Realm Group in the same Realm
- **THEN** Auth360 creates the Realm Group User mapping

#### Scenario: Add a User from another Realm
- **WHEN** a request attempts to add a Realm User owned by another Realm
- **THEN** Auth360 rejects the request without exposing the foreign User

### Requirement: Keep Realm Groups out of management authorization
Realm Group membership and roles SHALL affect only application access and application authorization and SHALL confer no Tenant or Realm management permission.

#### Scenario: Realm Group holds application access
- **WHEN** a Realm User receives Client access or an application role through a Realm Group
- **THEN** Auth360 resolves that application authority without granting access to protected management operations

### Requirement: Remove an unused Realm Group safely
Auth360 SHALL allow an authorized Realm administrator to remove a Realm Group only when it has no Realm User, Client-access, or application-Role mappings.

#### Scenario: Administrator removes an unused Realm Group
- **WHEN** an authorized administrator confirms removal of an empty, unmapped Realm Group
- **THEN** Auth360 deletes that Realm Group and the console removes it from the Realm directory

#### Scenario: Administrator removes a referenced Realm Group
- **WHEN** an administrator attempts to remove a Realm Group with Users, Client access, or application-Role mappings
- **THEN** Auth360 returns a conflict and leaves the Group and mappings unchanged
