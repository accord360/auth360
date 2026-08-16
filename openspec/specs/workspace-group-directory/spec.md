# workspace-group-directory Specification

## Purpose
Defines Workspace-owned Groups that bundle Workspace Users for assignment at scale, the membership lifecycle, and Group-based Client access, without allowing a Group to become a second source of administration authority.
## Requirements
### Requirement: Own Groups at Workspace scope
Auth360 SHALL model a Group as a named collection owned by exactly one Workspace, with an explicit status, an optimistic revision, a creator, and attributed audit evidence. Every member of a Group SHALL belong to the same Workspace as the Group.

#### Scenario: Administrator creates a Group
- **WHEN** an authorized administrator creates a Group with a name unique within the Workspace
- **THEN** Auth360 persists the Group as active, records its creator, and returns it with its initial revision

#### Scenario: Group name is reused within a Workspace
- **WHEN** a request creates a Group whose name already exists in that Workspace
- **THEN** Auth360 returns a validation error and creates no Group

#### Scenario: Group name is reused in another Workspace
- **WHEN** a Group is created with a name already used in a different Workspace
- **THEN** Auth360 accepts it, because Group names are unique only within their owning Workspace

#### Scenario: Group is disabled
- **WHEN** an authorized administrator disables an active Group
- **THEN** Auth360 stops conferring any access the Group granted and retains the Group and its membership history

### Requirement: Manage Group membership explicitly
Auth360 SHALL add and remove Workspace Users to and from Groups as explicit, individually authorized, audited operations, and SHALL reject membership that would cross a Workspace boundary.

#### Scenario: Administrator adds a member
- **WHEN** an authorized administrator adds an active Workspace User to a Group in the same Workspace
- **THEN** the User becomes a member, the operation is attributed to the acting Account and Workspace User, and access the Group confers takes effect

#### Scenario: Administrator removes a member
- **WHEN** an authorized administrator removes a member from a Group
- **THEN** Auth360 stops conferring the Group's access to that User and advances the authorization state that depended on it

#### Scenario: Foreign User is added
- **WHEN** a request attempts to add a User from another Workspace to a Group
- **THEN** Auth360 returns a non-disclosing validation or not-found response and changes no membership

#### Scenario: Member is added twice
- **WHEN** a request adds a User who is already a member
- **THEN** Auth360 leaves the membership unchanged and does not create a duplicate

### Requirement: Grant Client access through Groups
Auth360 SHALL support assigning a Group to a Client, and SHALL resolve a User's effective Client access as the union of an active direct assignment and active membership of an actively assigned Group.

#### Scenario: Member gains access through a Group
- **WHEN** an active Workspace User is a member of a Group that holds an active assignment to an active Client
- **THEN** Auth360 permits that User's authorization request for that Client without requiring a direct assignment

#### Scenario: Member loses access when removed
- **WHEN** a User's only path to a Client was membership of an assigned Group and that membership is removed
- **THEN** Auth360 denies new authorization for that Client and invalidates assignment-dependent authorization state

#### Scenario: Direct assignment survives Group revocation
- **WHEN** a User holds both a direct assignment and Group-derived access, and the Group assignment is revoked
- **THEN** the User retains access through the direct assignment

#### Scenario: Group is assigned across a Workspace boundary
- **WHEN** a request assigns a Group to a Client owned by another Workspace
- **THEN** Auth360 returns a non-disclosing response and creates no assignment

### Requirement: Resolve Realm subjects just in time
When a Workspace User first exercises Client access earned through a Group, Auth360 SHALL create or resolve exactly one stable Realm subject for that User in the Client's Realm within the authorizing transaction. Resolving a subject SHALL NOT change the status of one that already exists.

#### Scenario: First authorization through a Group
- **WHEN** a User with Group-derived access authorizes to a Client in a Realm where the User has no subject
- **THEN** Auth360 creates one subject bound to that User and Realm and proceeds with it

#### Scenario: Concurrent first authorizations
- **WHEN** two authorization requests for the same User and Realm resolve a subject at the same time
- **THEN** exactly one subject exists afterward and both requests observe the same subject identifier

#### Scenario: Subject was disabled in that Realm
- **WHEN** a User with Group-derived access authorizes to a Client in a Realm where that User's subject is disabled
- **THEN** Auth360 denies access and leaves the subject disabled, because Group membership must not reactivate a subject an administrator disabled

### Requirement: Preserve the subject a direct assignment names
A direct Client assignment SHALL authorize only the Realm subject recorded on that assignment, and the addition of Group-derived access SHALL NOT widen it to any other subject for the same User and Realm.

#### Scenario: Assignment names a subject that is no longer active
- **WHEN** a User holds an active direct assignment whose recorded subject is disabled
- **THEN** Auth360 denies access through that assignment rather than substituting another subject

### Requirement: Keep Group access separate from administration
A Group assignment to a Client SHALL confer Client access only, and SHALL NOT confer any management permission.

#### Scenario: Client Group confers no administration
- **WHEN** a User is a member of a Group assigned to a Client and holds no administration role
- **THEN** the User may authenticate to that Client and is denied every protected management operation

#### Scenario: Group membership is not disclosed across Workspaces
- **WHEN** a caller requests Groups, members, or assignments outside its selected Workspace
- **THEN** Auth360 returns a non-disclosing response revealing no foreign identifiers or counts

