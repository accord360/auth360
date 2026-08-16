# client-user-assignment Specification

## Purpose
Defines explicit, revocable application access for Workspace Users independently from their administration roles and management permissions.
## Requirements
### Requirement: Separate application access from administration
Auth360 SHALL model Client assignment independently from Workspace, Realm, or Client management roles and SHALL NOT infer one relationship from the other.

#### Scenario: Administrator is not assigned to an application
- **WHEN** a Workspace administrator lacks an active assignment to a Client
- **THEN** the administrator may manage the Client when authorized but cannot authenticate to it as an application User

#### Scenario: Client User has no administration role
- **WHEN** an active Workspace User is assigned to a Client without management permissions
- **THEN** the User may authenticate to that Client but cannot access protected console management operations

### Requirement: Require an active exact Client assignment
Interactive User authorization SHALL require an active Workspace User, a compatible Realm subject or membership, and an active assignment to the requesting Client.

#### Scenario: Assigned User starts login
- **WHEN** an active assigned User submits a valid authorization request for the exact active Client
- **THEN** Auth360 permits the hosted authentication flow to continue subject to Realm and Client policy

#### Scenario: Assignment is absent or revoked
- **WHEN** a User requests authorization for an unassigned Client
- **THEN** Auth360 denies access without revealing assignments or Users from another Workspace or Realm

### Requirement: Manage assignment lifecycle explicitly
Authorized administrators SHALL be able to list, create, update, and revoke Client assignments with revision checks and attributed audit evidence.

#### Scenario: Assignment is revoked
- **WHEN** an authorized administrator revokes the current assignment
- **THEN** Auth360 prevents new authorization and invalidates assignment-dependent active authorization state according to the documented revocation policy

#### Scenario: Foreign User is assigned
- **WHEN** a request attempts to assign a User outside the Client's Workspace
- **THEN** Auth360 returns a non-disclosing validation or not-found response and changes no state

