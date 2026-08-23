# Management Authorization Specification

## Purpose

Defines explicit platform- and realm-scoped authorization for every Auth360 management operation and the safe transition from bootstrap to normal operators.

## Requirements

### Requirement: Authorize the current Workspace User
Every protected management operation SHALL resolve the authenticated management User, selected active Tenant User mapping, required management permission, target resource, and current authorization revision before reading or mutating data. Effective permissions SHALL be the union of direct role mappings and role mappings held by active management Groups in the selected Tenant.

#### Scenario: User has exact target permission
- **WHEN** the selected User resolves the required permission over the target through any direct or Group-derived role mapping
- **THEN** Auth360 performs the action and attributes it to the management User and Tenant

#### Scenario: User targets a foreign Workspace
- **WHEN** the User lacks an active mapping or permission in the target Tenant
- **THEN** Auth360 denies the request without revealing foreign objects

#### Scenario: Legacy single-target assignment is presented
- **WHEN** migrated authorization still carries a retired assignment shape
- **THEN** Auth360 resolves its parity-preserving mapping and grants no additional permission

#### Scenario: Group membership changes during a session
- **WHEN** a User is removed from a management Group that supplied permission for an in-flight operation
- **THEN** Auth360 re-checks authorization inside the mutation transaction and fails closed

#### Scenario: Permission is required over an unbound resource
- **WHEN** a role's resource set does not resolve to the target resource
- **THEN** Auth360 denies the operation without revealing whether the resource exists

### Requirement: Grant administration through roles and scoped assignments
Auth360 SHALL compose management roles from explicit management permissions and map them to management Users or Tenant Groups over one resource set, without `is_admin` flags and without using Realm Users, Realm Groups, or OAuth scopes.

#### Scenario: Workspace owner is created
- **WHEN** onboarding creates the first Tenant User mapping
- **THEN** Auth360 creates the immutable owner relationship and documented administration role mapping atomically

#### Scenario: Role is assigned to a Group
- **WHEN** an authorized User maps a management role to a Tenant Group over a resource set
- **THEN** every active Group member resolves those permissions without an individual role mapping

#### Scenario: Management permission vocabulary covers directory administration
- **WHEN** an administrator manages management Users, Tenant Groups, or custom roles
- **THEN** Auth360 requires the applicable canonical management permission

### Requirement: Expose bounded Account and Workspace context
The management API SHALL return only the authenticated management User summary, visible Tenant mappings, selected Tenant, effective management permissions, and relevant revision state.

#### Scenario: Role or membership changes
- **WHEN** a role, mapping, Group membership, or owner relationship changes
- **THEN** Auth360 advances authorization revision state and stale contexts or sessions fail closed

### Requirement: Separate creator visibility from ownership
Auth360 SHALL record the management User creator for attribution while deriving managed resource ownership from the Tenant and visibility from effective management permissions.

#### Scenario: Delegated User creates a Client
- **WHEN** a User with Realm-scoped Client write permission creates a Client
- **THEN** the Client belongs to the Realm's Tenant, records that User as creator, and remains visible only through effective Tenant authority

### Requirement: Authorize standalone administration without a Tenant
In standalone mode, Auth360 SHALL map the initial management User directly to an immutable built-in Realm-administrator role over the configured Realm without creating a Tenant, Tenant User mapping, or resource set.

#### Scenario: Standalone administrator manages the Realm
- **WHEN** the bootstrap User authenticates after required credential rotation
- **THEN** Auth360 live-checks the direct Realm-administrator mapping and permits covered operations on the one configured Realm

#### Scenario: Standalone administrator requests platform authority
- **WHEN** the standalone User requests Tenant, multi-Realm, or platform-operator behavior
- **THEN** Auth360 denies the operation because those managed capabilities are unavailable
