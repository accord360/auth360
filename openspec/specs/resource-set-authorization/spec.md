# resource-set-authorization Specification

## Purpose
Defines named resource sets, the assignment of administration roles to Users and Groups over those sets, and Workspace-defined custom roles, so that delegated administration can cover a collection of resources without over-granting at Workspace scope.

## Requirements

### Requirement: Define resource sets as named collections
Auth360 SHALL model a resource set as a named, Tenant-owned collection whose bindings select exact managed resources or all resources of one kind in that Tenant.

#### Scenario: Administrator creates an exact resource set
- **WHEN** an authorized administrator creates a resource set binding three Clients
- **THEN** Auth360 persists those bindings and returns the initial revision

#### Scenario: Administrator creates a kind-wide resource set
- **WHEN** an authorized administrator binds every Realm in the Tenant
- **THEN** the set resolves to current and future Realms in that Tenant

#### Scenario: Binding references a foreign resource
- **WHEN** a binding references a resource from another Tenant
- **THEN** Auth360 returns a non-disclosing response and persists no mapping

#### Scenario: Bound resource is deleted or disabled
- **WHEN** an exactly bound resource becomes disabled
- **THEN** the set stops conferring permission over it

### Requirement: Assign roles over a resource set
Auth360 SHALL map a management role to a management User or Tenant Group together with exactly one resource set and SHALL resolve the role's permissions over the resources in that set.

#### Scenario: User receives a scoped administration role
- **WHEN** a role is mapped to a User over two Clients
- **THEN** the User receives that role only over those Clients

#### Scenario: Group receives an administration role
- **WHEN** a role is mapped to a Tenant Group
- **THEN** active Group members resolve it without individual mappings

#### Scenario: Assignment is revoked
- **WHEN** a role mapping is revoked
- **THEN** Auth360 advances authorization revisions and denies dependent operations

#### Scenario: Permissions accumulate across assignments
- **WHEN** a User holds direct and Group-derived role mappings
- **THEN** effective management permissions are their union over each resolved resource

### Requirement: Bound custom roles by the assigner's own permissions
Auth360 SHALL allow a Tenant to define custom management roles and SHALL reject creating or mapping authority the acting User does not hold over the target resource set.

#### Scenario: Administrator defines a permitted custom role
- **WHEN** a User composes a role from held permissions
- **THEN** Auth360 persists it as Tenant-owned

#### Scenario: Administrator attempts privilege escalation
- **WHEN** a User creates or maps unheld authority
- **THEN** Auth360 rejects the operation and creates no mapping

#### Scenario: Custom role is scoped to its Workspace
- **WHEN** a caller references a custom role from another Tenant
- **THEN** Auth360 returns non-disclosing not-found

### Requirement: Provide a built-in administration role catalog
Auth360 SHALL publish immutable built-in management roles for Tenant, Realm, Client, Group, and read-only administration, assignable through resource sets without granting application OAuth scopes.

#### Scenario: Built-in role is assigned
- **WHEN** read-only administration is mapped over a Tenant-wide resource set
- **THEN** the assignee may read covered resources and perform no writes

#### Scenario: Built-in role is modified
- **WHEN** a request attempts to change a built-in role
- **THEN** Auth360 rejects it and leaves the catalog unchanged

### Requirement: Preserve separation between administration and Client access
A management role over a Client SHALL confer no application login or OAuth scope, and Realm User or Realm Group access SHALL confer no management permission.

#### Scenario: Client administrator is not a Client user
- **WHEN** a management User may administer a Client but has no Realm User identity
- **THEN** the User may manage the Client and cannot authenticate to it

#### Scenario: Assigned user is not an administrator
- **WHEN** a Realm User has Client access and no management identity
- **THEN** the Realm User may authenticate and is denied management operations

### Requirement: Publish a descriptive management permission catalog
Auth360 SHALL publish the complete management-permission catalog for custom Role composition with a stable code, human-readable title, description, and composability indicator, without representing those permissions as OAuth scopes.

#### Scenario: Authorized administrator requests the catalog
- **WHEN** an administrator authorized to manage Roles opens the Role composer
- **THEN** Auth360 returns every management permission with its code, title, description, and whether that administrator may compose it

#### Scenario: Administrator lacks permission to manage Roles
- **WHEN** a caller without Role-management authority requests the composition catalog
- **THEN** Auth360 denies the request without disclosing unavailable Tenant authority

### Requirement: Update an unreferenced custom management Role
Auth360 SHALL allow an authorized administrator to update a Tenant-owned custom management Role's name and permission set using optimistic version checks, while built-in Roles remain immutable.

#### Scenario: Administrator updates a custom Role
- **WHEN** an administrator submits an allowed permission set at the custom Role's current version
- **THEN** Auth360 atomically updates the Role, advances its version, and returns the updated Role

#### Scenario: Administrator updates a stale or built-in Role
- **WHEN** an administrator submits an old Role version or addresses a built-in Role for update
- **THEN** Auth360 rejects the request without changing the Role
