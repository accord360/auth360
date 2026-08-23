## ADDED Requirements

### Requirement: Update a custom Realm application Role
Auth360 SHALL allow an authorized Realm administrator to update a custom application Role's name and permission set using optimistic version checks, without accepting management permissions or changing direct or Group-derived mappings.

#### Scenario: Administrator updates a custom Realm Role
- **WHEN** an authorized administrator submits a valid Realm-local permission set at the Role's current version
- **THEN** Auth360 atomically updates the Role, advances its version, and the console shows the updated permission summary

#### Scenario: Administrator submits an invalid Realm Role update
- **WHEN** a request contains a management permission, stale Role version, or a Role from another Realm
- **THEN** Auth360 rejects the request and leaves the existing Role and mappings unchanged
