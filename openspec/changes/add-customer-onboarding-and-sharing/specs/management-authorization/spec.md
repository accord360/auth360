## ADDED Requirements

### Requirement: Resolve customer ownership and direct grants
Every protected management operation SHALL resolve the authenticated Operator, required existing permission code, exact platform, workspace, Realm, or Client target, current ownership or grant state, and authorization revision before returning or mutating customer data.

#### Scenario: Workspace owner manages owned data
- **WHEN** an active customer owner invokes a supported management operation within the owner's workspace
- **THEN** Auth360 authorizes the applicable non-platform permission without granting authority over another workspace

#### Scenario: Direct grantee invokes an allowed action
- **WHEN** an active operator holds the exact permission on a covering Realm or Client grant
- **THEN** Auth360 performs only the action and target covered by that grant and attributes it to the grantee

#### Scenario: Public signup requests platform authority
- **WHEN** a self-service signup completes
- **THEN** Auth360 creates no platform-scoped role assignment and grants no `platform_manage`

### Requirement: Expose ownership-aware operator context
The operator context SHALL return only the caller's customer workspace memberships, owned or shared Realm/Client targets, and effective permissions, while preserving authorization and Session revisions as non-authoritative UI inputs.

#### Scenario: Customer context is requested
- **WHEN** a customer operator resolves the current console context
- **THEN** the response excludes undiscoverable workspaces and resources and distinguishes owned from shared targets

#### Scenario: Ownership or grant changes
- **WHEN** workspace membership, ownership, or a direct grant changes
- **THEN** the authorization revision advances and stale management authority fails closed

### Requirement: Preserve global platform administration
Existing Platform Administrator assignments SHALL retain explicit global platform and Realm authority for deployment administration and migration recovery, and that authority SHALL remain distinguishable from customer ownership.

#### Scenario: Platform Administrator inspects customer workspaces
- **WHEN** an active Platform Administrator performs an allowed platform operation
- **THEN** Auth360 authorizes it through the existing platform assignment and attributes the action without fabricating customer ownership

