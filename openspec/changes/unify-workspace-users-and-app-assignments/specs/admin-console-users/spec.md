## ADDED Requirements

### Requirement: Present one human identity model
The console SHALL present Accounts and Workspace Users without Operator terminology or duplicate administrator/application-user profiles.

#### Scenario: Administrator opens a User detail
- **WHEN** an authorized administrator opens a Workspace User
- **THEN** the console shows its Account-safe profile, Workspace roles, Realm subjects, Client assignments, lifecycle, and attributed activity permitted by the API

### Requirement: Switch Workspace context explicitly
The console SHALL require an active Workspace selection for Workspace-owned management views and SHALL refresh server-derived permissions when the selection changes.

#### Scenario: Account switches Workspaces
- **WHEN** an Account selects another active Workspace membership
- **THEN** the console discards prior Workspace state and loads only the new Workspace's authorized navigation and data

### Requirement: Manage roles and application assignments separately
The console SHALL use distinct controls and explanations for administration roles and Client assignments.

#### Scenario: Administrator edits Client access
- **WHEN** an authorized administrator changes a User's Client assignment
- **THEN** the console does not imply or modify management authority unless a separate role operation is submitted

### Requirement: Preserve the BFF security boundary
The console SHALL keep Account credentials and management tokens out of SSR output, hydration data, URLs, browser storage, logs, and raw inspectors.

#### Scenario: Login completes
- **WHEN** the browser completes Account authentication
- **THEN** it receives only the opaque HttpOnly BFF session handle required for subsequent same-origin requests

## REMOVED Requirements

### Requirement: Gate User administration by capability and permission
**Reason**: Replaced by Workspace-aware capability and permission gating above.
**Migration**: Preserve fail-closed API enforcement while changing identity context.

### Requirement: Provide a production User collection
**Reason**: Realm User collection is replaced by Workspace User collection.
**Migration**: Move the route and presentation to selected Workspace context.

### Requirement: Create Users with a focused secret-safe flow
**Reason**: Workspace onboarding and invitations replace Realm User creation.
**Migration**: Retain secret-safe form behavior in the replacement flows.

### Requirement: Present only backed User detail sections
**Reason**: Replaced by the unified User detail requirement.
**Migration**: Continue capability-gating unavailable sections.

### Requirement: Manage User lifecycle with accurate confirmation
**Reason**: Account and Workspace User lifecycle have different consequences.
**Migration**: Present the exact affected Workspaces, Realms, assignments, and sessions before confirmation.

### Requirement: Manage password credentials without revealing secrets
**Reason**: Password security moves to the Account rather than Workspace User detail.
**Migration**: Retain redaction and one-time secret handling.

### Requirement: Show attributed User activity from append-only audit
**Reason**: Activity now combines Account and Workspace User attribution.
**Migration**: Preserve prior events through compatibility references.

### Requirement: Preserve the BFF as a presentation boundary
**Reason**: Replaced by the unified BFF security requirement above.
**Migration**: No weakening of the existing boundary is permitted.

### Requirement: Unlock only User-specific admin-console dependency gates
**Reason**: Dependency gates are reorganized around the unified Workspace User capabilities.
**Migration**: Keep unsupported future capabilities disabled.

