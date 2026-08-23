## MODIFIED Requirements

### Requirement: Present one human identity model
The console SHALL present management Users and Realm Users as separate directories with distinct identifiers, credentials, sessions, Groups, roles, and lifecycle operations, and SHALL not imply that one is the profile of the other.

#### Scenario: Administrator opens a User detail
- **WHEN** an authorized administrator opens a management User
- **THEN** the console shows that User's Tenant mappings, management Groups, management roles, lifecycle, and attributed management activity

#### Scenario: Administrator opens a Realm User detail
- **WHEN** an authorized administrator opens a Realm User
- **THEN** the console shows only that Realm User's Realm-local profile, identifiers, Groups, Client access, application roles, lifecycle, and permitted activity

### Requirement: Switch Workspace context explicitly
The managed console SHALL require an active Tenant selection for Tenant-owned views and SHALL refresh server-derived permissions when the selection changes. A standalone Realm administration UI SHALL not expose Tenant selection.

#### Scenario: Account switches Workspaces
- **WHEN** a management User selects another active Tenant mapping
- **THEN** the console discards prior Tenant state and loads only the new Tenant's authorized navigation and data

#### Scenario: Standalone administrator opens the console
- **WHEN** an authenticated administrator opens a standalone deployment
- **THEN** the UI loads its one Realm directly without Tenant or Realm fleet navigation

### Requirement: Preserve the BFF security boundary
The console SHALL keep management and Realm credentials, management API credentials, OAuth tokens, and session verifiers out of SSR output, hydration data, URLs, browser storage, logs, and raw inspectors.

#### Scenario: Login completes
- **WHEN** the browser completes management User authentication
- **THEN** it receives only the opaque HttpOnly BFF session handle required for same-origin requests

### Requirement: Make user-useful values consistently copyable
The console SHALL present a shared Dioxus clipboard-icon control on displayed identifiers, issuers, URLs, commands, JSON or code blocks, and intentionally displayed one-time values. Credentials, session handles, stored verifiers, tokens, and prohibited values SHALL remain absent.

#### Scenario: User copies a JSON block
- **WHEN** the console renders a JSON or code block
- **THEN** a clipboard-icon control copies the exact displayed content and reports bounded success

#### Scenario: User copies a useful scalar value
- **WHEN** the console displays a transferable identifier, issuer, URL, command, or allowed one-time value
- **THEN** the same shared control copies the exact value with an accessible label

#### Scenario: A secret is not permitted in the browser
- **WHEN** a credential, session handle, stored verifier, token, or other non-displayable secret exists on the server
- **THEN** the console does not render or hydrate it and provides no copy control

### Requirement: Manage roles and Client assignments separately
The console SHALL use distinct controls for management roles and Realm application access and SHALL identify whether each authority path is direct or Group-derived without implying that one identity plane confers access in the other.

#### Scenario: Administrator edits Client access
- **WHEN** an authorized administrator changes a Realm User's Client access
- **THEN** the console changes no management User, Tenant mapping, or management permission

#### Scenario: Administrator views inherited access
- **WHEN** a Realm User holds Client access through Realm Group membership
- **THEN** the console names the conferring Realm Group and presents the access as inherited

#### Scenario: Administrator removes inherited access
- **WHEN** an administrator attempts to revoke access held only through a Realm Group
- **THEN** the console directs the action to the Realm Group access or membership mapping

#### Scenario: Administrator assigns a role over a resource set
- **WHEN** an administrator maps a management role to a management User or Tenant Group
- **THEN** the console requires an explicit resource set and previews the covered resources
