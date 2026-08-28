# OAuth Client Management Specification

## Purpose

Defines secure registration and lifecycle behavior for software clients that will participate in later OAuth authorization and token flows.

## Requirements

### Requirement: Register OAuth clients
The control plane SHALL register public or confidential clients within exactly
one realm using allowlisted grant types and token-endpoint authentication
methods.

#### Scenario: Register a public client
- **WHEN** an authenticated administrator registers a public client with the `none` authentication method and supported grants
- **THEN** the system returns the client without creating a client secret

#### Scenario: Register a confidential client
- **WHEN** an authenticated administrator registers a confidential client with a supported confidential authentication method
- **THEN** the system persists and returns the client in that realm

#### Scenario: Reject an inconsistent client type
- **WHEN** a registration asks a public client to use a confidential client authentication method
- **THEN** the system returns a validation error and creates no client

#### Scenario: Reject an unsupported grant or authentication method
- **WHEN** a registration contains a grant or authentication method outside the platform allowlist
- **THEN** the system returns a validation error identifying the unsupported value

### Requirement: Manage exact redirect URIs
The control plane SHALL store redirect URIs exactly, SHALL reject wildcard,
fragment-bearing, malformed, or otherwise unsupported redirect URIs, and the
console SHALL correctly reflect a successful registration rather than
misreporting an empty success response as an error.

#### Scenario: Register a valid redirect URI
- **WHEN** an administrator adds a valid redirect URI to a client in the same realm
- **THEN** the URI becomes an exact registered value for that client

#### Scenario: Reject a wildcard redirect URI
- **WHEN** an administrator submits a redirect URI containing wildcard matching
- **THEN** the system returns a validation error and does not store the URI

#### Scenario: Compare a redirect URI
- **WHEN** a caller checks a redirect URI that differs from the registered value by path, query, case-sensitive component, or trailing slash
- **THEN** the system treats it as non-matching except for a separately specified standards-defined native loopback rule

#### Scenario: Console registers a callback URI through onboarding
- **WHEN** an administrator successfully registers a callback URI through the onboarding quick start, and the API responds with an empty success body
- **THEN** the console reflects the registration as successful and does not surface a decode or protocol error

### Requirement: Rotate confidential client secrets
The control plane SHALL display a newly generated client secret only in its
creation response, store only verification material, support overlapping active
credentials, permit individual credential revocation, and SHALL prevent a
concurrent client-type change from leaving a public client with an active
credential or a credential creation from succeeding against a client that has
concurrently become public.

#### Scenario: Create a client secret
- **WHEN** an authenticated administrator creates a secret for a confidential client
- **THEN** the system returns the secret exactly once and persists only non-recoverable verification material

#### Scenario: Read client details after secret creation
- **WHEN** an administrator later reads the client or credential metadata
- **THEN** the system returns credential identifiers and lifecycle metadata without returning the secret

#### Scenario: Revoke one rotating credential
- **WHEN** an administrator revokes one of multiple active client credentials
- **THEN** that credential becomes unusable while the other active credentials remain unchanged

#### Scenario: Request a secret for a public client
- **WHEN** an administrator attempts to create a client secret for a public client
- **THEN** the system rejects the request and creates no credential

#### Scenario: Concurrent type change and credential creation race
- **WHEN** a request changing a client to public and a request creating a new credential for that same client are submitted concurrently
- **THEN** the system serializes the two operations so the client never ends up public with an active credential, rejecting whichever operation observes the other's committed state as invalid

### Requirement: Disable a client
The control plane SHALL allow a client to be disabled while retaining its
configuration and credential history.

#### Scenario: Disable an active client
- **WHEN** an authenticated administrator disables an active client
- **THEN** the client is returned as disabled and is ineligible for future protocol operations

#### Scenario: Manage an unknown client
- **WHEN** an administrator targets a client that does not exist in the resolved realm
- **THEN** the system returns a not-found response

### Requirement: Manage Client User assignments
Authorized Workspace Users SHALL be able to manage explicit assignments between Users and Clients in the same Workspace with bounded collection, revision, non-disclosure, and audit behavior.

#### Scenario: Assign a User to a Client
- **WHEN** an administrator with the required Client assignment permission selects an active User in the same Workspace
- **THEN** Auth360 creates or reactivates the exact Client assignment and returns safe metadata

#### Scenario: Assignment references a foreign User
- **WHEN** the supplied User does not belong to the Client's Workspace
- **THEN** Auth360 returns a non-disclosing not-found or validation response

### Requirement: Create Clients from application presets
The console SHALL offer Native, Single-Page Web Application, Regular Web Application, and Machine-to-Machine presets and SHALL submit an explicit, valid OAuth configuration for the selected use case.

#### Scenario: Create a Native Client
- **WHEN** an administrator selects Native and supplies its required name and exact callback URI
- **THEN** Auth360 creates a public Client using authorization code, S256 PKCE, no token-endpoint Client authentication, and refresh-token rotation

#### Scenario: Create a Single-Page Web Client
- **WHEN** an administrator selects Single-Page Web Application and supplies its required name and exact callback URI
- **THEN** Auth360 creates a public Client using authorization code, S256 PKCE, no token-endpoint Client authentication, and refresh-token rotation

#### Scenario: Create a Regular Web Client
- **WHEN** an administrator selects Regular Web Application and supplies its required name and exact callback URI
- **THEN** Auth360 creates a confidential Client using authorization code, S256 PKCE, refresh-token rotation, and a supported confidential token-endpoint authentication method

#### Scenario: Create a Machine Client
- **WHEN** an administrator selects Machine-to-Machine
- **THEN** Auth360 creates a confidential Client using client credentials, requires no callback URI or Realm User, and offers a one-time Client credential

### Requirement: Retain application type separately from protocol configuration
Auth360 SHALL retain the selected application type as safe Client metadata independently from the Client's editable protocol fields so Native and SPA Clients remain distinguishable even when their OAuth settings match.

#### Scenario: Read a preset-created Client
- **WHEN** an administrator reopens a Client created from an application preset
- **THEN** the console identifies its application type and shows the effective grants, Client authentication, PKCE, DPoP, callbacks, scopes, and lifecycle

### Requirement: Edit supported Client protocol configuration safely
Authorized administrators SHALL be able to update a Client's application type, allowlisted grant types, compatible token-endpoint authentication method, mandatory-PKCE state, and DPoP requirement after creation using a revision check. Auth360 SHALL reject configurations that violate OAuth 2.1 safety or conflict with live credentials.

#### Scenario: Change compatible advanced settings
- **WHEN** an administrator submits supported settings against the current Client revision
- **THEN** Auth360 atomically applies the configuration, increments its revision, and returns the effective Client

#### Scenario: Disable PKCE for authorization code
- **WHEN** an administrator attempts to configure authorization code without S256 PKCE
- **THEN** Auth360 rejects the update and leaves the Client unchanged

#### Scenario: Make a public Client confidential
- **WHEN** an administrator changes a public Client to a compatible confidential authentication method
- **THEN** Auth360 saves the configuration but does not consider the Client usable until a new one-time credential is created

#### Scenario: Make a credentialed Client public
- **WHEN** an administrator attempts to change a Client with active confidential credentials to public
- **THEN** Auth360 rejects the update until those credentials are explicitly revoked

#### Scenario: Submit a stale Client revision
- **WHEN** an administrator updates protocol settings using an older revision
- **THEN** Auth360 returns a conflict without overwriting the newer configuration

#### Scenario: Change a Client in another Realm
- **WHEN** an update references a Client outside the resolved Realm
- **THEN** Auth360 returns a non-disclosing not-found response and changes no Client

### Requirement: Manage a Client's callbacks, credentials, and allowed scopes from its own detail page
Every OAuth Client SHALL have a dedicated detail page exposing its full configuration, callback list, credential list, and allowed-scope list, with authorized administrators able to remove a callback, create an additional one-time credential, revoke an existing credential, and grant or revoke an allowed scope — all without leaving that Client's page.

#### Scenario: Remove a callback URI
- **WHEN** an administrator removes one of a Client's callback URIs
- **THEN** Auth360 deletes only that callback and the Client's remaining callbacks are unaffected

#### Scenario: Create an additional credential
- **WHEN** an administrator with credential-management permission creates a new one-time credential for a Client that already has one
- **THEN** Auth360 issues it through the same immediate no-store response as the first credential and the prior credential remains independently valid until explicitly revoked

#### Scenario: View a Client's credentials without exposing secrets
- **WHEN** an administrator opens a Client's detail page
- **THEN** Auth360 lists each credential's identifier, status, creation time, expiry, and revocation time, and never includes a secret or verifier

#### Scenario: Revoke a credential
- **WHEN** an administrator revokes one of a Client's credentials
- **THEN** Auth360 marks only that credential revoked, tokens already issued from it remain governed by the existing revocation/introspection model, and the Client's other credentials remain usable

#### Scenario: Grant an allowed scope
- **WHEN** an administrator grants one of the Realm's scopes to a Client
- **THEN** Auth360 records the grant and the Client may subsequently request that scope, subject to every other issuance check already in force

#### Scenario: Revoke an allowed scope
- **WHEN** an administrator revokes a scope previously granted to a Client
- **THEN** Auth360 removes the grant and a subsequent token request for that scope is refused the same way an ungranted scope always is

#### Scenario: Mutate another Realm's Client from its detail page
- **WHEN** a callback removal, credential action, or scope grant/revoke references a Client outside the resolved Realm
- **THEN** Auth360 returns a non-disclosing not-found response and changes nothing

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
