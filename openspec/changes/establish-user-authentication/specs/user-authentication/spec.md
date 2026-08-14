## Purpose

Defines secure Realm User password authentication and opaque authentication interactions without introducing OAuth or OpenID Connect token issuance.

## ADDED Requirements

### Requirement: Authenticate only active Realm Users
The system SHALL authenticate a User only when the requested Realm, Principal, User subtype, identifier, and password credential are active and the submitted password verifies.

#### Scenario: Valid password authentication
- **WHEN** an active User submits a valid active identifier and password in the correct active Realm
- **THEN** the system completes the authentication interaction for that stable User Principal

#### Scenario: User or credential is inactive
- **WHEN** the Realm, User Principal, identifier, or password credential is disabled, revoked, expired, or otherwise inactive
- **THEN** authentication fails and no User Session is created

### Requirement: Resist identity and Realm enumeration
Authentication failures SHALL use bounded, generic external responses and SHALL NOT disclose whether a Realm, identifier, User, or credential exists.

#### Scenario: Unknown and wrong-password attempts
- **WHEN** callers submit an unknown identifier and a known identifier with an incorrect password
- **THEN** externally observable status, response shape, and safe error detail do not distinguish the two cases

#### Scenario: Cross-Realm identifier attempt
- **WHEN** an identifier exists in another Realm but not the requested Realm
- **THEN** the system behaves as if no matching active credential exists

### Requirement: Protect password material
Passwords, password hashes, salts, peppers, and verification details SHALL NOT appear in responses, logs, audit metadata, metrics labels, URLs, browser storage, SSR output, or hydration state.

#### Scenario: Authentication fails internally
- **WHEN** password verification or persistence fails
- **THEN** operators receive safe correlation evidence without password material or verifier detail

### Requirement: Bound abusive authentication attempts
The system SHALL enforce Realm- and source-aware authentication attempt limits without using raw identifiers as telemetry labels or disclosing limit internals.

#### Scenario: Repeated failed attempts
- **WHEN** a caller exceeds the configured bounded authentication-attempt policy
- **THEN** further attempts are rejected or delayed with a generic response and auditable safe evidence

