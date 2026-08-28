## ADDED Requirements

### Requirement: Gate client management actions on the caller's actual granted permission
The console SHALL offer OAuth Client configuration editing, callback-URI removal, and resource-scope grant/revoke controls to a caller exactly when that caller's currently granted permissions, as returned by the authorization server, include the realm-write permission — using the same canonical permission code the authorization server issues, not a legacy or alternate spelling of it.

#### Scenario: Authorized administrator opens a Client
- **WHEN** a caller who holds the realm-write permission over the Client's realm opens that Client's detail page
- **THEN** the console offers controls to edit the Client's configuration, remove a callback URI, and grant or revoke an allowed resource scope

#### Scenario: Read-only caller opens a Client
- **WHEN** a caller who does not hold the realm-write permission over the Client's realm opens that Client's detail page
- **THEN** the console shows the Client's configuration, callback URIs, and allowed scopes without offering edit, removal, or grant/revoke controls

#### Scenario: Permission code returned by the authorization server is honored
- **WHEN** the console evaluates whether to offer a Client management control
- **THEN** it compares the caller's granted permissions against the exact permission code the authorization server issues for realm-write authority, and does not require a legacy or alternate spelling of that code to be present
