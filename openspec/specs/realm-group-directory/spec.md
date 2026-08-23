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
