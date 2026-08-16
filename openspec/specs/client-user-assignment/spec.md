# client-user-assignment Specification

## Purpose
Defines explicit, revocable application access for Workspace Users independently from their administration roles and management permissions.
## Requirements
### Requirement: Separate application access from administration
Auth360 SHALL model Client assignment, whether direct or Group-derived, independently from Workspace, Realm, or Client management roles, and SHALL NOT infer one relationship from the other.

#### Scenario: Administrator is not assigned to an application
- **WHEN** a Workspace administrator lacks an active assignment to a Client
- **THEN** the administrator may manage the Client when authorized but cannot authenticate to it as a Client User

#### Scenario: Client User has no administration role
- **WHEN** an active Workspace User is assigned to a Client without management permissions
- **THEN** the User may authenticate to that Client but cannot access protected console management operations

#### Scenario: Group confers access but not authority
- **WHEN** a User is a member of a Group holding a Client assignment and no administration role
- **THEN** the User may authenticate to that Client and is denied every protected management operation

### Requirement: Require an active exact Client assignment
Interactive User authorization SHALL require an active Workspace User and an active assignment to the requesting Client, held either directly or through active membership of an assigned Group, together with a Realm subject that Auth360 creates or resolves within the authorizing transaction.

#### Scenario: Assigned User starts login
- **WHEN** an active assigned User submits a valid authorization request for the exact active Client
- **THEN** Auth360 permits the hosted authentication flow to continue subject to Realm and Client policy

#### Scenario: Assignment is absent or revoked
- **WHEN** a User requests authorization for a Client it holds no direct or Group-derived assignment to
- **THEN** Auth360 denies access without revealing assignments, Groups, or Users from another Workspace or Realm

#### Scenario: Access is held only through a Group
- **WHEN** a User's only assignment path is active membership of a Group assigned to the Client
- **THEN** Auth360 permits authorization and resolves or creates the User's Realm subject as part of the same transaction

### Requirement: Manage assignment lifecycle explicitly
Authorized administrators SHALL be able to list, create, update, and revoke Client assignments for Users and for Groups with revision checks and attributed audit evidence, and listings SHALL distinguish direct assignment from Group-derived access.

#### Scenario: Assignment is revoked
- **WHEN** an authorized administrator revokes the current assignment
- **THEN** Auth360 prevents new authorization and invalidates assignment-dependent active authorization state according to the documented revocation policy

#### Scenario: Foreign User is assigned
- **WHEN** a request attempts to assign a User outside the Client's Workspace
- **THEN** Auth360 returns a non-disclosing validation or not-found response and changes no state

#### Scenario: Listing shows how access is held
- **WHEN** an authorized administrator lists a User's access to a Client held both directly and through a Group
- **THEN** the response distinguishes the direct assignment from the Group-derived path and names the conferring Group

