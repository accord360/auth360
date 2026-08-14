## Purpose

Defines the Realm-aware hosted User login experience and its secure continuation contract before any general-user OAuth or OpenID Connect protocol is enabled.

## ADDED Requirements

### Requirement: Preserve the Realm authentication boundary
The hosted login experience SHALL display the trusted Realm context and SHALL submit authentication only to an opaque interaction issued for that same Realm.

#### Scenario: Open a valid login interaction
- **WHEN** a browser opens an unexpired hosted-login interaction
- **THEN** the page identifies the Realm using trusted server data and offers only enabled authentication methods

#### Scenario: Interaction is missing or expired
- **WHEN** a browser opens an unknown, consumed, expired, or malformed interaction
- **THEN** the page shows a safe restart state and does not reveal identity or interaction internals

### Requirement: Keep password state browser-ephemeral
The hosted login experience SHALL keep password input out of SSR, hydration payloads, URLs, client persistence, diagnostics, and returned server-function data.

#### Scenario: Submit a password
- **WHEN** a User submits the hosted password form
- **THEN** the password is sent only through the protected authentication request and is cleared after the terminal response

### Requirement: Continue only to server-bound destinations
Authentication completion SHALL return only through an opaque, server-validated continuation bound when the interaction was created.

#### Scenario: Untrusted continuation is supplied
- **WHEN** a caller attempts to replace the interaction continuation with an external or cross-Realm destination
- **THEN** the system rejects it and emits no credential or Session material to that destination

