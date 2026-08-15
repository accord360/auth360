## ADDED Requirements

### Requirement: Enforce workspace ownership and Client grants
Client collection, detail, credential, redirect, allowed-scope, and lifecycle operations SHALL require workspace-owner authority, a covering Realm grant, or an exact Client grant with the existing required permission.

#### Scenario: Owner manages a Client
- **WHEN** a workspace owner performs a permitted Client operation in an owned Realm
- **THEN** Auth360 performs it without exposing Clients from another workspace

#### Scenario: Client grantee reads one Client
- **WHEN** an operator holds `client_read` for one exact Client
- **THEN** Auth360 returns that Client and its safe management sections without returning sibling Clients

#### Scenario: Client grantee mutates without manage permission
- **WHEN** an operator holds `client_read` but not `client_manage` for the target Client
- **THEN** Auth360 rejects every Client, credential, redirect, and allowed-scope mutation

### Requirement: Attribute Client creation without changing ownership
A Client created through a valid Realm-level grant SHALL belong to the Realm's customer workspace and SHALL record the authenticated operator as creator.

#### Scenario: Realm grantee creates a Client
- **WHEN** an operator with covering `client_read` and `client_manage` creates a valid Client
- **THEN** Auth360 returns the workspace-owned Client with truthful creator attribution and preserves owner visibility

