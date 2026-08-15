## ADDED Requirements

### Requirement: Authorize the current Workspace User
Every protected management operation SHALL resolve the authenticated Account, selected active Workspace User, required permission, target scope, and current authorization revision before reading or mutating data.

#### Scenario: User has exact target permission
- **WHEN** the selected Workspace User has the required permission for the target Workspace, Realm, or Client
- **THEN** Auth360 performs the action and attributes it to both Account and Workspace User

#### Scenario: User targets a foreign Workspace
- **WHEN** the Account lacks an active User membership or permission in the target Workspace
- **THEN** Auth360 denies the request without revealing foreign objects

### Requirement: Grant administration through roles and scoped assignments
Auth360 SHALL compose administration roles from explicit permissions and bind them to Users or service principals at Workspace, Realm, or Client scope without an `is_admin` flag.

#### Scenario: Workspace owner is created
- **WHEN** signup creates the first Workspace User
- **THEN** Auth360 assigns the immutable owner relationship and its documented administration role atomically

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

## REMOVED Requirements

### Requirement: Authorize every management action explicitly
**Reason**: Replaced by Workspace User authorization above.
**Migration**: Preserve action-level enforcement while replacing Operator context.

### Requirement: Compose roles from permissions and assignments
**Reason**: Replaced by User role and scoped assignment behavior above.
**Migration**: Rebind compatible role assignments to migrated Workspace Users.

### Requirement: Expose bounded operator context
**Reason**: Operator context is replaced by Account and Workspace User context.
**Migration**: Replace contracts and invalidate stale Operator contexts at cutover.

### Requirement: Bound first-operator bootstrap
**Reason**: Verified signup creates a Workspace owner; platform bootstrap is no longer a customer identity path.
**Migration**: Convert an existing initial Platform Administrator to an Account/User role assignment and permanently disable the former bootstrap credential.

### Requirement: Define separable built-in operator roles
**Reason**: Built-in administration roles apply to Users and service principals.
**Migration**: Preserve permission composition while renaming and rebinding assignments.

