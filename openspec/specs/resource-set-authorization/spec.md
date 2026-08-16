# resource-set-authorization Specification

## Purpose
Defines named resource sets, the assignment of administration roles to Users and Groups over those sets, and Workspace-defined custom roles, so that delegated administration can cover a collection of resources without over-granting at Workspace scope.
## Requirements
### Requirement: Define resource sets as named collections
Auth360 SHALL model a resource set as a named, Workspace-owned collection of resource bindings, where each binding selects either one exact resource or every resource of a kind within the Workspace.

#### Scenario: Administrator creates an exact resource set
- **WHEN** an authorized administrator creates a resource set binding three named Clients
- **THEN** Auth360 persists the set with those three bindings and returns it with its initial revision

#### Scenario: Administrator creates a kind-wide resource set
- **WHEN** an authorized administrator creates a resource set binding every Realm in the Workspace
- **THEN** the set resolves to all current and future Realms in that Workspace without further edits

#### Scenario: Binding references a foreign resource
- **WHEN** a binding references a Realm, Client, or Group owned by another Workspace
- **THEN** Auth360 returns a non-disclosing response and persists no binding

#### Scenario: Bound resource is deleted or disabled
- **WHEN** a resource named by an exact binding becomes disabled
- **THEN** the set stops resolving to that resource and confers no permission over it

### Requirement: Assign roles over a resource set
Auth360 SHALL bind an administration role to a Workspace User or a Group together with exactly one resource set, and SHALL resolve effective permissions as the role's permissions applied to every resource the set resolves to.

#### Scenario: User receives a scoped administration role
- **WHEN** an authorized administrator assigns a Client administration role to a User over a resource set naming two Clients
- **THEN** the User may perform that role's operations on exactly those two Clients and is denied on every other resource

#### Scenario: Group receives an administration role
- **WHEN** an administration role is assigned to a Group over a resource set
- **THEN** every active member of that Group resolves the role's permissions over that set, and members added later resolve them without a further assignment

#### Scenario: Assignment is revoked
- **WHEN** an administrator revokes a role assignment from a User or Group
- **THEN** Auth360 advances the affected authorization revisions and denies subsequent operations that depended on it

#### Scenario: Permissions accumulate across assignments
- **WHEN** a User holds one role directly and another through a Group over overlapping resource sets
- **THEN** the User's effective permissions on a resource are the union of every assignment that resolves to it

### Requirement: Bound custom roles by the assigner's own permissions
Auth360 SHALL allow a Workspace to define custom roles composed of management permissions, and SHALL reject creating or assigning a role that carries a permission the acting administrator does not already hold over the target resource set.

#### Scenario: Administrator defines a permitted custom role
- **WHEN** an administrator composes a custom role from permissions it already holds
- **THEN** Auth360 persists the role as owned by that Workspace and available for assignment within it

#### Scenario: Administrator attempts privilege escalation
- **WHEN** an administrator composes or assigns a role carrying a permission it does not hold over the target set
- **THEN** Auth360 rejects the operation, creates no role or assignment, and discloses no permission the caller cannot see

#### Scenario: Custom role is scoped to its Workspace
- **WHEN** a caller references a custom role defined in another Workspace
- **THEN** Auth360 returns a non-disclosing not-found response

### Requirement: Provide a built-in administration role catalog
Auth360 SHALL publish built-in roles covering Workspace administration, Realm administration, Client administration, Group administration, and read-only administration, composed only from canonical permission codes and assignable over any resource set in the Workspace. Roles already published SHALL keep their codes and compositions; this catalog is extended rather than replaced.

#### Scenario: Built-in role is assigned
- **WHEN** an administrator assigns the read-only administration role over a Workspace-wide resource set
- **THEN** the assignee may read every resource in the Workspace and is denied every write operation

#### Scenario: Built-in role is modified
- **WHEN** a request attempts to change the permissions of a built-in role
- **THEN** Auth360 rejects the request and leaves the catalog unchanged

### Requirement: Preserve separation between administration and Client access
An administration role over a Client SHALL confer no ability to authenticate to it, and a Client assignment SHALL confer no management permission.

#### Scenario: Client administrator is not a Client user
- **WHEN** a User holds a Client administration role over a resource set containing a Client but has no assignment to it
- **THEN** the User may manage that Client and is denied authorization as a Client User

#### Scenario: Assigned user is not an administrator
- **WHEN** a User holds an active Client assignment and no administration role
- **THEN** the User may authenticate to that Client and is denied every protected management operation

