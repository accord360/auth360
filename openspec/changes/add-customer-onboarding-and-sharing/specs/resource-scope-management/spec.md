## ADDED Requirements

### Requirement: Enforce workspace ownership and Realm Resource grants
Resource Server, Scope, and Client-to-Scope management operations SHALL require workspace-owner authority or covering Realm-level `resource_read` or `resource_manage` permission as applicable. An exact Client grant SHALL NOT independently grant Resource management.

#### Scenario: Owner manages Realm Resources
- **WHEN** a workspace owner manages a Resource Server or Scope in an owned Realm
- **THEN** Auth360 performs the allowed operation without exposing Resources from another workspace

#### Scenario: Realm grantee reads Resources
- **WHEN** an operator holds `resource_read` on one Realm
- **THEN** Auth360 returns only Resource Servers and Scopes inside that Realm

#### Scenario: Client grantee targets a Resource
- **WHEN** an operator holding only an exact Client grant requests Resource Server or Scope details
- **THEN** Auth360 denies the Resource request while allowing only the safe allowed-scope context required by the granted Client view

### Requirement: Attribute Resource creation without changing ownership
A Resource Server or Scope created through a valid Realm grant SHALL remain owned by the Realm's customer workspace and SHALL identify the authenticated creator.

#### Scenario: Realm grantee creates a Resource Server
- **WHEN** an operator with covering `resource_read` and `resource_manage` creates a valid Resource Server
- **THEN** Auth360 returns the workspace-owned Resource with truthful creator attribution and preserves owner visibility

