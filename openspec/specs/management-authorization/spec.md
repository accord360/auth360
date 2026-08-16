# Management Authorization Specification

## Purpose

Defines explicit platform- and realm-scoped authorization for every Auth360 management operation and the safe transition from bootstrap to normal operators.
## Requirements
### Requirement: Authorize the current Workspace User
Every protected management operation SHALL resolve the authenticated Account, selected active Workspace User, required permission, target resource, and current authorization revision before reading or mutating data. Effective permissions SHALL be resolved as the union of the User's direct role assignments and the role assignments held by every Group the User is an active member of, each applied over the resources its resource set resolves to.

#### Scenario: User has exact target permission
- **WHEN** the selected Workspace User resolves the required permission over the target resource through any direct or Group-derived assignment
- **THEN** Auth360 performs the action and attributes it to both Account and Workspace User

#### Scenario: User targets a foreign Workspace
- **WHEN** the Account lacks an active User membership or permission in the target Workspace
- **THEN** Auth360 denies the request without revealing foreign objects

#### Scenario: Legacy single-target assignment is presented
- **WHEN** a stored assignment still carries the retired single-target `target_type`, `realm_id`, or `client_id` shape rather than a `resource_set_id`
- **THEN** Auth360 resolves it through the single-binding resource set backfilled for it and grants no permission the single-target assignment did not already grant

#### Scenario: Group membership changes during a session
- **WHEN** a User is removed from a Group that supplied the permission for an in-flight operation
- **THEN** Auth360 re-checks authorization inside the mutation transaction and fails closed on the stale revision

#### Scenario: Permission is required over an unbound resource
- **WHEN** a User holds a role whose resource set does not resolve to the target resource
- **THEN** Auth360 denies the operation without revealing whether the resource exists

### Requirement: Grant administration through roles and scoped assignments
Auth360 SHALL compose administration roles from explicit permissions and bind them to Workspace Users, Groups, or service principals over a resource set, without an `is_admin` flag and without a single-target assignment shape.

#### Scenario: Workspace owner is created
- **WHEN** signup creates the first Workspace User
- **THEN** Auth360 assigns the immutable owner relationship and its documented administration role atomically

#### Scenario: Role is assigned to a Group
- **WHEN** an authorized administrator assigns a role to a Group over a resource set
- **THEN** every active member resolves that role's permissions over that set without an individual assignment

#### Scenario: Management permission vocabulary covers directory administration
- **WHEN** an administrator manages Workspace Users, Groups, or custom roles
- **THEN** Auth360 requires the canonical `user:read`, `user:write`, `group:read`, `group:write`, `role:read`, or `role:write` permission for the operation

### Requirement: Expose bounded Account and Workspace context
The management API SHALL return only the authenticated Account summary, visible Workspace memberships, selected Workspace User, effective permissions, and relevant revision state.

#### Scenario: Role or membership changes
- **WHEN** a role, grant, membership, or owner relationship changes
- **THEN** Auth360 advances authorization revision state and stale contexts or tokens fail closed

### Requirement: Separate creator visibility from ownership
Auth360 SHALL record creators for attribution while deriving ownership from the Workspace and visibility from owner or explicit grant rules.

#### Scenario: Delegated User creates a Client
- **WHEN** a User with Realm-scoped Client write permission creates a Client
- **THEN** the Client belongs to the Realm's Workspace, records that User as creator, and remains visible only through effective Workspace or target grants

