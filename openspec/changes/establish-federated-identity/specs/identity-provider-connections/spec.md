## Purpose

Defines secure Realm-scoped external identity-provider Connection administration, credential lifecycle, exact callbacks, readiness, and incident controls.

## ADDED Requirements

### Requirement: Manage provider Connections per Realm
The control plane SHALL create, read, update, disable, and enable external identity-provider Connections within exactly one Realm using an allowlisted provider type and configuration schema.

#### Scenario: Create a Google Connection
- **WHEN** an authorized administrator submits valid Google issuer, Client, callback, scope, and secret configuration for a Realm
- **THEN** the system stores the Connection disabled or pending until validation succeeds and returns only safe metadata

#### Scenario: Provider type or configuration is unsupported
- **WHEN** a request contains an unknown provider type, endpoint, scope, or field
- **THEN** the system rejects it without persisting a partial Connection

### Requirement: Protect provider credentials
Provider Client secrets and any retained provider credentials SHALL be encrypted or verifier-protected at rest as appropriate and SHALL never be returned after initial submission or appear in logs, audit, metrics, SSR, hydration, browser storage, or raw inspectors.

#### Scenario: Read a Connection after creation
- **WHEN** an authorized operator opens Connection details
- **THEN** only credential presence, version, creation, rotation, and safe status metadata are returned

### Requirement: Validate exact trusted provider endpoints
Connections SHALL use trusted HTTPS provider endpoints and exact externally configured Auth360 callback URIs, with no endpoint derived from untrusted request host headers.

#### Scenario: Callback differs from registered value
- **WHEN** a provider callback or Connection update uses a URI outside the exact configured Auth360 callback set
- **THEN** the request is rejected and no login state is consumed

### Requirement: Test and disable Connections safely
Authorized operators SHALL be able to test safe provider readiness and disable a Connection without deleting identity links or audit history.

#### Scenario: Provider is unavailable
- **WHEN** a readiness test times out or receives invalid metadata
- **THEN** the Connection reports bounded failure status without leaking credentials and is not advertised for login

#### Scenario: Connection is disabled during an incident
- **WHEN** an administrator disables a Connection
- **THEN** new logins through it stop while canonical Users, links, Sessions from other methods, and audit history remain intact

