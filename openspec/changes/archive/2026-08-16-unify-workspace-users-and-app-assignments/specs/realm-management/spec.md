## ADDED Requirements

### Requirement: Own every Realm through one Workspace
Every Realm SHALL belong to exactly one immutable Workspace and SHALL be created, discovered, read, and changed only through an authorized User context for that Workspace.

#### Scenario: Workspace User creates a Realm
- **WHEN** an active User with `realm:write` submits valid Realm configuration in the selected Workspace
- **THEN** Auth360 creates the Realm in that Workspace and attributes the User as creator

#### Scenario: User addresses a Realm in another Workspace
- **WHEN** a User supplies a foreign Realm identifier
- **THEN** Auth360 applies its non-disclosure policy and changes no state

## REMOVED Requirements

### Requirement: Protect the bootstrap control plane
**Reason**: Account authentication and Workspace User authorization replace Operator/bootstrap access.
**Migration**: Disable the former bootstrap path after migrating the initial administrator.

