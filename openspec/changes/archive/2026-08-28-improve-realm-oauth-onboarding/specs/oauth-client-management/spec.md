## ADDED Requirements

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

