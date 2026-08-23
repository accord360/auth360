# client-user-assignment Specification

## Purpose
Defines explicit, revocable application access for Workspace Users independently from their administration roles and management permissions.

## Requirements

### Requirement: Separate application access from administration
Auth360 SHALL model Client access for Realm Users and Realm Groups independently from management Users, Tenant Groups, and management permissions, and SHALL infer no relationship between the two identity planes.

#### Scenario: Administrator is not assigned to an application
- **WHEN** a management User may administer a Client but has no Realm User in its Realm
- **THEN** the User may manage the Client and cannot authenticate to it as an application User

#### Scenario: Client User has no administration role
- **WHEN** a Realm User receives Client access without management identity or permissions
- **THEN** the Realm User may authenticate to the Client and is denied protected management operations

#### Scenario: Group confers access but not authority
- **WHEN** a Realm User belongs to a Realm Group holding Client access
- **THEN** the User receives application access and no management authority

### Requirement: Require an active exact Client assignment
Interactive authorization SHALL require an active Realm User in the Client's Realm and active Client access held directly or through an active Realm Group, without creating or resolving a management identity.

#### Scenario: Assigned User starts login
- **WHEN** an active Realm User with exact Client access submits a valid authorization request
- **THEN** Auth360 permits hosted authentication subject to Realm and Client policy

#### Scenario: Assignment is absent or revoked
- **WHEN** a Realm User requests a Client for which it has no direct or Group-derived access
- **THEN** Auth360 denies access without revealing foreign Realm state

#### Scenario: Access is held only through a Group
- **WHEN** a Realm User's only access path is an active Realm Group mapping
- **THEN** Auth360 permits authorization without creating another identity

### Requirement: Manage assignment lifecycle explicitly
Authorized Realm administrators SHALL list, create, update, and revoke Client access mappings for Realm Users and Realm Groups with revision checks and attributed audit evidence, and listings SHALL distinguish direct and Group-derived access.

#### Scenario: Assignment is revoked
- **WHEN** an authorized administrator revokes the current access mapping
- **THEN** Auth360 prevents new authorization and applies the documented revocation policy

#### Scenario: Foreign User is assigned
- **WHEN** a request attempts to map a Realm User outside the Client's Realm
- **THEN** Auth360 returns a non-disclosing response and changes no state

#### Scenario: Listing shows how access is held
- **WHEN** a Realm User holds Client access both directly and through a Realm Group
- **THEN** the response distinguishes both paths and names the conferring Realm Group
