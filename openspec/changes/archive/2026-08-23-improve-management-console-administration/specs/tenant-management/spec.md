## ADDED Requirements

### Requirement: Remove an unused Tenant Group safely
Auth360 SHALL allow an authorized administrator to remove a Tenant Group only when the Group has no active member or Role mappings, and SHALL preserve global management Users and their independent Tenant mappings.

#### Scenario: Administrator removes an unused Tenant Group
- **WHEN** an authorized administrator confirms removal of a Tenant Group with no member or Role mappings
- **THEN** Auth360 deletes the Group, records the management audit event, and the console removes it from the current Tenant directory

#### Scenario: Administrator removes a referenced Tenant Group
- **WHEN** an administrator attempts to remove a Tenant Group that still has members or Role mappings
- **THEN** Auth360 returns a conflict that leaves the Group and its mappings unchanged

### Requirement: Invite a management User to the active Tenant
The management console SHALL let an authorized administrator invite a management User by email to the active Tenant, using the existing invitation lifecycle rather than creating or deleting a global management identity.

#### Scenario: Administrator invites a management User
- **WHEN** an administrator with management-User write authority submits a valid email, optional display name, and intended membership role
- **THEN** the console forwards the invitation, reports whether it is pending or activated, and refreshes the active Tenant's Management User directory

#### Scenario: Administrator removes a management User from the Tenant
- **WHEN** an administrator revokes a Management User from the active Tenant
- **THEN** the console labels the action as Tenant membership removal and does not imply deletion of the User's global identity or other Tenant memberships
