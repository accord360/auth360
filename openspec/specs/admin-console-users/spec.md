# admin-console-users Specification

## Purpose

Defines the capability-gated Dioxus administration experience for backed Realm User lifecycle and password operations through the existing secure server-function BFF.

## Requirements

### Requirement: Gate User administration by capability and permission
The console SHALL enable User navigation and routes only when the API advertises the corresponding User capability and the signed-in operator has `user_read` in the current Realm, and SHALL distinguish absent capability, forbidden access, unavailable backend, and failed request states.

#### Scenario: User capability and permission are present
- **WHEN** the API advertises User read support and the operator has `user_read` in the selected Realm
- **THEN** the Users navigation entry and canonical collection route are available

#### Scenario: Capability is absent
- **WHEN** the API does not advertise User read support
- **THEN** the future Users entry remains unavailable and the console does not infer support from a Principal enum value

#### Scenario: Permission is absent
- **WHEN** User read capability exists but the operator lacks `user_read`
- **THEN** the console renders the established forbidden state and the API remains authoritative for every direct request

#### Scenario: API is temporarily unavailable
- **WHEN** capability or User data cannot be fetched because the API is unavailable
- **THEN** the console renders the established unavailable or retryable error state rather than presenting an empty collection

### Requirement: Provide a production User collection
The console SHALL provide `/realms/:realm_id/users` using the existing Realm shell, typed routing, BFF, cursor pagination, URL-backed supported filters, stable ordering, loading, empty, error, forbidden, and unavailable patterns.

#### Scenario: Render a User page
- **WHEN** the BFF returns a bounded User collection page
- **THEN** the table shows display name, primary email, copyable User ID, status, created and updated times, and canonical detail links from safe contract fields

#### Scenario: Navigate a collection cursor or filter
- **WHEN** the operator changes the page, status filter, or exact email filter
- **THEN** the URL and server query preserve only allowlisted state and the table renders the corresponding server-side result

#### Scenario: Unsupported future data is absent
- **WHEN** the User list renders
- **THEN** it does not show last login, Session count, roles, grants, effective permissions, Agents, or Delegations

### Requirement: Create Users with a focused secret-safe flow
The console SHALL provide a Realm-explicit create flow for display name, primary email, and an optional initial password, and SHALL keep password input browser-ephemeral and outside SSR loaders, hydration state, URLs, persistence, logs, toast detail, and response models.

#### Scenario: Create without a password
- **WHEN** an operator with `user_manage` submits valid profile and email fields
- **THEN** the BFF creates the User and the console navigates to its canonical detail route

#### Scenario: Create with an initial password
- **WHEN** the password capability is advertised and the operator also has `user_credentials_manage`
- **THEN** the password field is available, is sent once through the protected mutation server function, and is cleared without redisplay after the response

#### Scenario: Backend returns field validation
- **WHEN** email, password, or display-name validation fails
- **THEN** the console maps safe structured errors to the matching fields without including the secret in UI diagnostics

#### Scenario: Password permission is absent
- **WHEN** an operator can manage Users but cannot manage credentials
- **THEN** the create flow omits the initial-password control and a crafted request remains denied by the API

### Requirement: Present only backed User detail sections
The console SHALL provide `/realms/:realm_id/users/:user_id` with Overview, Identifiers, Credentials, Activity, and Raw sections only to the extent their API capability and permission are present.

#### Scenario: Render Overview
- **WHEN** a User detail loads
- **THEN** the page shows display name, User/Principal ID, Realm, status, revision, and actual created and updated timestamps

#### Scenario: Render Identifiers
- **WHEN** identifier management is available
- **THEN** the page shows safe identifier kind, display value, primary and verification state, lifecycle metadata, and only backed add, update, promote, or remove operations

#### Scenario: Render Raw
- **WHEN** the operator opens the Raw section
- **THEN** the existing JSON inspector receives only the safe public management representation and no request or credential secret

#### Scenario: Future systems are absent
- **WHEN** no Roles, Grants, effective-access, Sessions, Agents, or Delegations backend exists
- **THEN** the User detail does not render fake or disabled tabs for those domains

### Requirement: Manage User lifecycle with accurate confirmation
The console SHALL use the existing destructive-action confirmation pattern for disablement, show Realm, display identity, stable User ID, and current consequences, and SHALL provide explicit re-enable when permitted.

#### Scenario: Confirm disablement
- **WHEN** an operator initiates disable for an active User
- **THEN** the dialog states that the User will no longer be considered active, that audit history remains, and that no general application Sessions currently exist to revoke

#### Scenario: Disable succeeds
- **WHEN** the operator confirms with the expected revision and the API commits the change
- **THEN** the console refreshes the canonical User state and does not optimistically claim success before the response

#### Scenario: Revision conflict occurs
- **WHEN** the User changed after the dialog opened
- **THEN** the console preserves the conflict, reloads current state when requested, and requires a new informed confirmation

### Requirement: Manage password credentials without revealing secrets
The Credentials section SHALL show only safe credential metadata and, when capability and `user_credentials_manage` permit, provide set or replace password and revoke credential operations through protected server-function mutations.

#### Scenario: Set or replace a password
- **WHEN** an authorized operator submits matching valid password fields
- **THEN** the BFF forwards the secret once, returns only safe metadata, clears local input, and reports success without redisplaying the password

#### Scenario: Revoke a password credential
- **WHEN** an authorized operator confirms revocation
- **THEN** the dialog says that the User's password credential will be removed without claiming application sign-in or Session effects

#### Scenario: Inspect credential metadata
- **WHEN** the credential has never been used by an authentication system
- **THEN** the console shows no fabricated last-used timestamp or authentication status

### Requirement: Show attributed User activity from append-only audit
The User detail SHALL provide an Activity section by querying existing Realm audit records with the User ID as object filter and SHALL link to the canonical audit experience without exposing secret or identifier values.

#### Scenario: Review User activity
- **WHEN** the operator opens Activity for a User with lifecycle events
- **THEN** the console displays the matching attributed events in established newest-first pagination and can navigate to the Realm audit route with the User object filter

#### Scenario: Auditor opens a User
- **WHEN** an Auditor with `user_read` and audit permission opens the page
- **THEN** safe Overview and Activity data are visible while all mutation controls remain unavailable and crafted mutations remain API-denied

### Requirement: Preserve the BFF as a presentation boundary
The Dioxus server SHALL forward typed User management requests with short-lived operator authority, CSRF and Realm checks, and established error mapping, and SHALL NOT query identity tables, hash passwords, normalize identifiers, enforce lifecycle rules, or decide management authorization.

#### Scenario: Realm route and response disagree
- **WHEN** a BFF response or requested User resolves outside the selected Realm
- **THEN** the BFF fails closed and does not render or cache the foreign User

#### Scenario: Browser mutation lacks CSRF protection
- **WHEN** a User or credential mutation does not satisfy the existing same-origin CSRF policy
- **THEN** the BFF rejects it before forwarding to the API

### Requirement: Unlock only User-specific admin-console dependency gates
After this change is implemented and validated, the active admin-console plan SHALL reconcile only its User collection, create, detail, lifecycle, credential, and activity work and SHALL leave unrelated future-domain gates incomplete.

#### Scenario: User vertical slice is validated
- **WHEN** the API, BFF, UI, security, and browser tests for Users pass
- **THEN** the active admin-console artifacts may mark the corresponding User-specific dependency work satisfied

#### Scenario: Other future systems remain absent
- **WHEN** User administration is complete but Sessions, Roles, Grants, Services, Workloads, Agents, or Delegations are not implemented
- **THEN** their routes, tabs, navigation gates, and active admin-console tasks remain unavailable or incomplete
